use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, RwLock};

use serde_json::Value as JsonValue;

use crate::crypto::constant_time_secret_eq;
use crate::traits::{
    Auth, BlobStore, Clock, DomainStore, DomainVerifier, KvStore, MemberStore, MetaStore,
    TokenStore,
};
use crate::types::{
    Artifact, DomainBinding, Error, KvWriteOutcome, MemberRecord, OAuthCodeRecord, Principal,
    TokenRecord,
};
use crate::validate::{BlobKey, Domain, Email, SecretString, Slug};

pub const SESSION_COOKIE_NAME: &str = "twenty_session";

fn lock_poisoned(name: &str) -> Error {
    Error::Storage(format!("{name} lock poisoned"))
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

#[cfg(not(target_arch = "wasm32"))]
impl Clock for SystemClock {
    #[allow(clippy::disallowed_methods)]
    fn now_unix(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|dur| i64::try_from(dur.as_secs()).ok())
            .unwrap_or(0)
    }
}

/// Deterministic clock for tests, with interior mutability so callers can advance time.
#[derive(Debug)]
pub struct FixedClock(AtomicI64);

impl FixedClock {
    pub fn new(unix: i64) -> Self {
        Self(AtomicI64::new(unix))
    }

    pub fn set(&self, unix: i64) {
        self.0.store(unix, Ordering::Relaxed);
    }

    pub fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::Relaxed);
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
pub struct InMemoryBlobStore {
    entries: RwLock<BTreeMap<BlobKey, (Vec<u8>, String)>>,
}

impl InMemoryBlobStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl BlobStore for InMemoryBlobStore {
    async fn put(&self, key: &BlobKey, bytes: &[u8], content_type: &str) -> Result<(), Error> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| lock_poisoned("blob store"))?;
        guard.insert(key.clone(), (bytes.to_vec(), content_type.to_string()));
        Ok(())
    }

    async fn get(&self, key: &BlobKey) -> Result<Option<(Vec<u8>, String)>, Error> {
        let guard = self
            .entries
            .read()
            .map_err(|_| lock_poisoned("blob store"))?;
        Ok(guard.get(key).cloned())
    }

    async fn delete(&self, key: &BlobKey) -> Result<(), Error> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| lock_poisoned("blob store"))?;
        guard.remove(key);
        Ok(())
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<BlobKey>, Error> {
        let guard = self
            .entries
            .read()
            .map_err(|_| lock_poisoned("blob store"))?;
        Ok(guard
            .keys()
            .filter(|key| key.as_str().starts_with(prefix))
            .cloned()
            .collect())
    }

    async fn delete_prefix(&self, slug: &Slug) -> Result<(), Error> {
        let prefix = format!("{slug}/");
        let mut guard = self
            .entries
            .write()
            .map_err(|_| lock_poisoned("blob store"))?;
        guard.retain(|key, _| !key.as_str().starts_with(&prefix));
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct InMemoryMetaStore {
    artifacts: RwLock<BTreeMap<Slug, Artifact>>,
}

impl InMemoryMetaStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MetaStore for InMemoryMetaStore {
    async fn put(&self, artifact: &Artifact) -> Result<(), Error> {
        let mut guard = self
            .artifacts
            .write()
            .map_err(|_| lock_poisoned("meta store"))?;
        guard.insert(artifact.slug.clone(), artifact.clone());
        Ok(())
    }

    async fn get(&self, slug: &Slug) -> Result<Option<Artifact>, Error> {
        let guard = self
            .artifacts
            .read()
            .map_err(|_| lock_poisoned("meta store"))?;
        Ok(guard.get(slug).cloned())
    }

    async fn list(&self, owner: Option<&str>) -> Result<Vec<Artifact>, Error> {
        let guard = self
            .artifacts
            .read()
            .map_err(|_| lock_poisoned("meta store"))?;
        let items = guard
            .values()
            .filter(|artifact| owner.map_or(true, |id| artifact.owner == id))
            .cloned()
            .collect();
        Ok(items)
    }

    async fn delete(&self, slug: &Slug) -> Result<(), Error> {
        let mut guard = self
            .artifacts
            .write()
            .map_err(|_| lock_poisoned("meta store"))?;
        guard.remove(slug);
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct InMemoryDomainStore {
    bindings: RwLock<BTreeMap<Domain, DomainBinding>>,
}

impl InMemoryDomainStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl DomainStore for InMemoryDomainStore {
    async fn put_domain(&self, binding: &DomainBinding) -> Result<(), Error> {
        let mut guard = self
            .bindings
            .write()
            .map_err(|_| lock_poisoned("domain store"))?;
        guard.insert(binding.domain.clone(), binding.clone());
        Ok(())
    }

    async fn get_domain(&self, domain: &Domain) -> Result<Option<DomainBinding>, Error> {
        let guard = self
            .bindings
            .read()
            .map_err(|_| lock_poisoned("domain store"))?;
        Ok(guard.get(domain).cloned())
    }

    async fn list_domains_for_slug(&self, slug: &Slug) -> Result<Vec<DomainBinding>, Error> {
        let guard = self
            .bindings
            .read()
            .map_err(|_| lock_poisoned("domain store"))?;
        Ok(guard
            .values()
            .filter(|binding| &binding.slug == slug)
            .cloned()
            .collect())
    }

    async fn delete_domain(&self, domain: &Domain) -> Result<bool, Error> {
        let mut guard = self
            .bindings
            .write()
            .map_err(|_| lock_poisoned("domain store"))?;
        Ok(guard.remove(domain).is_some())
    }

    async fn delete_domains_for_slug(&self, slug: &Slug) -> Result<(), Error> {
        let mut guard = self
            .bindings
            .write()
            .map_err(|_| lock_poisoned("domain store"))?;
        guard.retain(|_, binding| &binding.slug != slug);
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct InMemoryKvStore {
    rows: RwLock<BTreeMap<(String, String), JsonValue>>,
}

impl InMemoryKvStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KvStore for InMemoryKvStore {
    async fn kv_get(&self, slug: &str, key: &str) -> Result<Option<JsonValue>, Error> {
        let guard = self.rows.read().map_err(|_| lock_poisoned("kv store"))?;
        Ok(guard.get(&(slug.to_string(), key.to_string())).cloned())
    }

    async fn kv_set(&self, slug: &str, key: &str, value: &JsonValue) -> Result<(), Error> {
        let mut guard = self.rows.write().map_err(|_| lock_poisoned("kv store"))?;
        guard.insert((slug.to_string(), key.to_string()), value.clone());
        Ok(())
    }

    async fn kv_set_capped(
        &self,
        slug: &str,
        key: &str,
        value: &JsonValue,
        if_absent: bool,
        max_rows: Option<usize>,
    ) -> Result<KvWriteOutcome, Error> {
        let mut guard = self.rows.write().map_err(|_| lock_poisoned("kv store"))?;
        let composite = (slug.to_string(), key.to_string());
        let exists = guard.contains_key(&composite);
        if exists && if_absent {
            return Ok(KvWriteOutcome::AlreadyExists);
        }
        if !exists && !key.starts_with("_tok:") {
            if let Some(limit) = max_rows {
                let count = guard
                    .keys()
                    .filter(|(row_slug, row_key)| row_slug == slug && !row_key.starts_with("_tok:"))
                    .count();
                if count >= limit {
                    return Ok(KvWriteOutcome::LimitExceeded);
                }
            }
        }
        guard.insert(composite, value.clone());
        Ok(KvWriteOutcome::Written)
    }

    async fn kv_list(&self, slug: &str, prefix: &str) -> Result<Vec<(String, JsonValue)>, Error> {
        let guard = self.rows.read().map_err(|_| lock_poisoned("kv store"))?;
        Ok(guard
            .iter()
            .filter(|((row_slug, key), _)| row_slug == slug && key.starts_with(prefix))
            .map(|((_, key), value)| (key.clone(), value.clone()))
            .collect())
    }

    async fn kv_delete(&self, slug: &str, key: &str) -> Result<bool, Error> {
        let mut guard = self.rows.write().map_err(|_| lock_poisoned("kv store"))?;
        Ok(guard.remove(&(slug.to_string(), key.to_string())).is_some())
    }

    async fn kv_delete_slug(&self, slug: &str) -> Result<(), Error> {
        let mut guard = self.rows.write().map_err(|_| lock_poisoned("kv store"))?;
        guard.retain(|(row_slug, _), _| row_slug != slug);
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct InMemoryMemberStore {
    members: RwLock<BTreeMap<Email, MemberRecord>>,
}

impl InMemoryMemberStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MemberStore for InMemoryMemberStore {
    async fn add_member(
        &self,
        email: &Email,
        role: &str,
        scopes: &[String],
        created_at: i64,
    ) -> Result<(), Error> {
        let role_trimmed = role.trim();
        if role_trimmed.is_empty() {
            return Err(Error::InvalidInput(
                "member role must not be empty".to_string(),
            ));
        }
        let mut guard = self
            .members
            .write()
            .map_err(|_| lock_poisoned("member store"))?;
        let existing_created_at = guard
            .get(email)
            .map_or(created_at, |record| record.created_at);
        guard.insert(
            email.clone(),
            MemberRecord {
                email: email.clone(),
                role: role_trimmed.to_string(),
                scopes: scopes.to_vec(),
                created_at: existing_created_at,
            },
        );
        Ok(())
    }

    async fn remove_member(&self, email: &Email) -> Result<bool, Error> {
        let mut guard = self
            .members
            .write()
            .map_err(|_| lock_poisoned("member store"))?;
        Ok(guard.remove(email).is_some())
    }

    async fn get_member(&self, email: &Email) -> Result<Option<MemberRecord>, Error> {
        let guard = self
            .members
            .read()
            .map_err(|_| lock_poisoned("member store"))?;
        Ok(guard.get(email).cloned())
    }

    async fn list_members(&self) -> Result<Vec<MemberRecord>, Error> {
        let guard = self
            .members
            .read()
            .map_err(|_| lock_poisoned("member store"))?;
        Ok(guard.values().cloned().collect())
    }

    async fn is_member(&self, email: &Email) -> Result<bool, Error> {
        let guard = self
            .members
            .read()
            .map_err(|_| lock_poisoned("member store"))?;
        Ok(guard.contains_key(email))
    }
}

#[derive(Debug, Default)]
pub struct StaticDomainVerifier {
    records: Mutex<BTreeMap<String, Vec<String>>>,
}

impl StaticDomainVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_txt_records(
        &self,
        txt_host: impl Into<String>,
        values: Vec<String>,
    ) -> Result<(), Error> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| lock_poisoned("domain verifier"))?;
        guard.insert(txt_host.into().to_ascii_lowercase(), values);
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl DomainVerifier for StaticDomainVerifier {
    async fn has_txt_record(&self, txt_host: &str, expected_value: &str) -> Result<bool, Error> {
        let guard = self
            .records
            .lock()
            .map_err(|_| lock_poisoned("domain verifier"))?;
        let key = txt_host.to_ascii_lowercase();
        Ok(guard
            .get(&key)
            .is_some_and(|values| values.iter().any(|v| v == expected_value)))
    }
}

#[derive(Debug, Clone, Default)]
pub struct BearerAuth {
    tokens: Vec<(SecretString, Principal)>,
}

impl BearerAuth {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_token(mut self, token: SecretString, principal_id: impl Into<String>) -> Self {
        self.tokens.push((token, Principal::new(principal_id)));
        self
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Auth for BearerAuth {
    async fn identify(&self, headers: &[(String, String)]) -> Result<Option<Principal>, Error> {
        let Some((_, value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        else {
            return Ok(None);
        };

        let Some((scheme, rest)) = value.split_once(' ') else {
            return Ok(None);
        };
        let candidate = rest.trim();
        if !scheme.eq_ignore_ascii_case("bearer") || candidate.is_empty() {
            return Ok(None);
        }

        // Scan all configured tokens without early return to avoid timing leaks.
        let mut matched: Option<Principal> = None;
        for (stored_token, principal) in &self.tokens {
            if constant_time_secret_eq(stored_token.as_str(), candidate) {
                matched = Some(principal.clone());
            }
        }
        Ok(matched)
    }
}

#[derive(Debug, Default)]
struct TokenStoreState {
    tokens_by_hash: BTreeMap<String, TokenRecord>,
    hash_by_id: BTreeMap<String, String>,
    oauth_codes: BTreeMap<String, OAuthCodeRecord>,
}

/// In-memory [`TokenStore`] for tests and local development.
#[derive(Debug, Default)]
pub struct InMemoryTokenStore {
    state: RwLock<TokenStoreState>,
}

impl InMemoryTokenStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl TokenStore for InMemoryTokenStore {
    async fn create_token(&self, token_hash: &str, record: &TokenRecord) -> Result<(), Error> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| lock_poisoned("token store"))?;
        guard
            .hash_by_id
            .insert(record.id.clone(), token_hash.to_string());
        guard
            .tokens_by_hash
            .insert(token_hash.to_string(), record.clone());
        Ok(())
    }

    async fn lookup_token_by_hash(&self, token_hash: &str) -> Result<Option<TokenRecord>, Error> {
        let guard = self
            .state
            .read()
            .map_err(|_| lock_poisoned("token store"))?;
        // Constant-time scan over stored hashes to avoid timing leaks on in-memory lookups.
        let mut matched: Option<TokenRecord> = None;
        for (stored_hash, record) in &guard.tokens_by_hash {
            if constant_time_secret_eq(stored_hash, token_hash) {
                matched = Some(record.clone());
            }
        }
        Ok(matched)
    }

    async fn list_tokens(&self) -> Result<Vec<TokenRecord>, Error> {
        let guard = self
            .state
            .read()
            .map_err(|_| lock_poisoned("token store"))?;
        let mut list: Vec<TokenRecord> = guard.tokens_by_hash.values().cloned().collect();
        list.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(list)
    }

    async fn revoke_token(&self, id: &str, revoked_at: i64) -> Result<bool, Error> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| lock_poisoned("token store"))?;
        let Some(hash) = guard.hash_by_id.get(id).cloned() else {
            return Ok(false);
        };
        let Some(record) = guard.tokens_by_hash.get_mut(&hash) else {
            return Ok(false);
        };
        if record.revoked_at.is_some() {
            return Ok(false);
        }
        record.revoked_at = Some(revoked_at);
        Ok(true)
    }

    async fn revoke_tokens_for_principal(
        &self,
        principal_email: &str,
        revoked_at: i64,
    ) -> Result<u64, Error> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| lock_poisoned("token store"))?;
        let mut count = 0_u64;
        for record in guard.tokens_by_hash.values_mut() {
            if record.revoked_at.is_none() && record.principal.eq_ignore_ascii_case(principal_email)
            {
                record.revoked_at = Some(revoked_at);
                count = count.saturating_add(1);
            }
        }
        guard
            .oauth_codes
            .retain(|_, code| !code.principal.eq_ignore_ascii_case(principal_email));
        Ok(count)
    }

    async fn put_oauth_code(&self, code: &OAuthCodeRecord) -> Result<(), Error> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| lock_poisoned("token store"))?;
        guard
            .oauth_codes
            .retain(|_, existing| existing.expires_at > code.created_at);
        guard
            .oauth_codes
            .insert(code.code_hash.clone(), code.clone());
        Ok(())
    }

    async fn consume_oauth_code(
        &self,
        code_hash: &str,
        now_unix: i64,
    ) -> Result<Option<OAuthCodeRecord>, Error> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| lock_poisoned("token store"))?;
        let Some(record) = guard.oauth_codes.remove(code_hash) else {
            return Ok(None);
        };
        if record.expires_at <= now_unix {
            return Ok(None);
        }
        Ok(Some(record))
    }
}
