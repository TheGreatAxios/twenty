use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value as JsonValue;

use crate::rate_limit::FixedWindowRateLimiter;
use crate::traits::{AssetStore, ClockFn, StateStore};
use crate::types::{
    Artifact, DeletePasskeyOutcome, Error, MemberRecord, OAuthCodeRecord, PasskeyDeletionPolicy,
    PasskeyRecord, RateLimitDecision, TokenRecord, WebAuthnChallenge,
};
use crate::validate::{BlobKey, Email, Slug};

const MAX_WEBAUTHN_CHALLENGES_PER_PURPOSE: usize = 10_000;

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::disallowed_methods)]
pub fn system_clock() -> ClockFn {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0)
    })
}

/// Returns a controllable clock handle and its [`ClockFn`] for deterministic tests.
pub fn fixed_clock(initial_unix: i64) -> (Arc<AtomicI64>, ClockFn) {
    let now = Arc::new(AtomicI64::new(initial_unix));
    let reader = Arc::clone(&now);
    #[cfg(target_arch = "wasm32")]
    #[allow(clippy::arc_with_non_send_sync)]
    let clock: ClockFn = Arc::new(move || reader.load(Ordering::Relaxed));
    #[cfg(not(target_arch = "wasm32"))]
    let clock: ClockFn = Arc::new(move || reader.load(Ordering::Relaxed));
    (now, clock)
}

#[derive(Debug, Default)]
pub struct InMemoryAssets {
    inner: RwLock<BTreeMap<BlobKey, (Vec<u8>, String)>>,
}

impl InMemoryAssets {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl AssetStore for InMemoryAssets {
    async fn put(&self, key: &BlobKey, bytes: &[u8], content_type: &str) -> Result<(), Error> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| Error::Storage("asset store lock poisoned".to_string()))?;
        guard.insert(key.clone(), (bytes.to_vec(), content_type.to_string()));
        Ok(())
    }

    async fn get(&self, key: &BlobKey) -> Result<Option<(Vec<u8>, String)>, Error> {
        let guard = self
            .inner
            .read()
            .map_err(|_| Error::Storage("asset store lock poisoned".to_string()))?;
        Ok(guard.get(key).cloned())
    }

    async fn delete(&self, key: &BlobKey) -> Result<(), Error> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| Error::Storage("asset store lock poisoned".to_string()))?;
        guard.remove(key);
        Ok(())
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<BlobKey>, Error> {
        let guard = self
            .inner
            .read()
            .map_err(|_| Error::Storage("asset store lock poisoned".to_string()))?;
        Ok(guard
            .keys()
            .filter(|k| k.as_str().starts_with(prefix))
            .cloned()
            .collect())
    }

    async fn delete_prefix(&self, slug: &Slug) -> Result<(), Error> {
        let prefix = format!("{slug}/");
        let mut guard = self
            .inner
            .write()
            .map_err(|_| Error::Storage("asset store lock poisoned".to_string()))?;
        guard.retain(|k, _| !k.as_str().starts_with(&prefix));
        Ok(())
    }
}

#[derive(Debug, Default)]
struct StateInner {
    artifacts: BTreeMap<Slug, Artifact>,
    members: BTreeMap<Email, MemberRecord>,
    tokens_by_hash: BTreeMap<String, TokenRecord>,
    oauth_codes: BTreeMap<String, OAuthCodeRecord>,
    passkeys: BTreeMap<String, PasskeyRecord>,
    webauthn_challenges: BTreeMap<String, WebAuthnChallenge>,
    rate_limiter: FixedWindowRateLimiter,
    kv: BTreeMap<String, BTreeMap<String, JsonValue>>,
}

#[derive(Debug, Default)]
pub struct InMemoryState {
    inner: RwLock<StateInner>,
}

impl InMemoryState {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl StateStore for InMemoryState {
    async fn put_artifact(&self, artifact: &Artifact) -> Result<(), Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        g.artifacts.insert(artifact.slug.clone(), artifact.clone());
        Ok(())
    }

    async fn get_artifact(&self, slug: &Slug) -> Result<Option<Artifact>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.artifacts.get(slug).cloned())
    }

    async fn list_artifacts(&self, owner: Option<&str>) -> Result<Vec<Artifact>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.artifacts
            .values()
            .filter(|a| owner.map_or(true, |o| a.owner == o))
            .cloned()
            .collect())
    }

    async fn delete_artifact(&self, slug: &Slug) -> Result<(), Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        g.artifacts.remove(slug);
        Ok(())
    }

    async fn put_member(&self, member: &MemberRecord) -> Result<(), Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        g.members.insert(member.email.clone(), member.clone());
        Ok(())
    }

    async fn get_member(&self, email: &Email) -> Result<Option<MemberRecord>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.members.get(email).cloned())
    }

    async fn list_members(&self) -> Result<Vec<MemberRecord>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.members.values().cloned().collect())
    }

    async fn delete_member(&self, email: &Email) -> Result<bool, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.members.remove(email).is_some())
    }

    async fn create_token(&self, token_hash: &str, record: &TokenRecord) -> Result<(), Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        g.tokens_by_hash
            .insert(token_hash.to_string(), record.clone());
        Ok(())
    }

    async fn lookup_token_by_hash(&self, token_hash: &str) -> Result<Option<TokenRecord>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.tokens_by_hash.get(token_hash).cloned())
    }

    async fn list_tokens(&self) -> Result<Vec<TokenRecord>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        let mut list: Vec<TokenRecord> = g.tokens_by_hash.values().cloned().collect();
        list.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(list)
    }

    async fn revoke_token(&self, id: &str, revoked_at: i64) -> Result<bool, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        for record in g.tokens_by_hash.values_mut() {
            if record.id == id && record.revoked_at.is_none() {
                record.revoked_at = Some(revoked_at);
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn revoke_tokens_for_principal(
        &self,
        principal_email: &str,
        revoked_at: i64,
    ) -> Result<u64, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        let mut count = 0_u64;
        for record in g.tokens_by_hash.values_mut() {
            if record.principal.eq_ignore_ascii_case(principal_email) && record.revoked_at.is_none()
            {
                record.revoked_at = Some(revoked_at);
                count = count.saturating_add(1);
            }
        }
        g.oauth_codes
            .retain(|_, code| !code.principal.eq_ignore_ascii_case(principal_email));
        g.passkeys
            .retain(|_, pk| !pk.email.eq_ignore_ascii_case(principal_email));
        g.webauthn_challenges.retain(|_, ch| {
            !ch.email
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(principal_email))
        });
        Ok(count)
    }

    async fn put_oauth_code(&self, code: &OAuthCodeRecord) -> Result<(), Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        g.oauth_codes.insert(code.code_hash.clone(), code.clone());
        Ok(())
    }

    async fn consume_oauth_code(
        &self,
        code_hash: &str,
        now_unix: i64,
    ) -> Result<Option<OAuthCodeRecord>, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        let Some(record) = g.oauth_codes.remove(code_hash) else {
            return Ok(None);
        };
        if record.expires_at <= now_unix {
            return Ok(None);
        }
        Ok(Some(record))
    }

    async fn put_webauthn_challenge(
        &self,
        challenge: &WebAuthnChallenge,
        now_unix: i64,
    ) -> Result<(), Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        g.webauthn_challenges
            .retain(|_, existing| existing.expires_at > now_unix);
        let same_purpose_count = g
            .webauthn_challenges
            .iter()
            .filter(|(key, existing)| {
                existing.purpose == challenge.purpose && key.as_str() != challenge.challenge
            })
            .count();
        if same_purpose_count >= MAX_WEBAUTHN_CHALLENGES_PER_PURPOSE {
            let evict = same_purpose_count
                .saturating_sub(MAX_WEBAUTHN_CHALLENGES_PER_PURPOSE)
                .saturating_add(1);
            let mut oldest: Vec<(i64, String)> = g
                .webauthn_challenges
                .iter()
                .filter(|(key, existing)| {
                    existing.purpose == challenge.purpose && key.as_str() != challenge.challenge
                })
                .map(|(key, existing)| (existing.expires_at, key.clone()))
                .collect();
            oldest.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for (_, key) in oldest.into_iter().take(evict) {
                g.webauthn_challenges.remove(&key);
            }
        }
        g.webauthn_challenges
            .insert(challenge.challenge.clone(), challenge.clone());
        Ok(())
    }

    async fn consume_webauthn_challenge(
        &self,
        challenge: &str,
        expected_purpose: &str,
        now_unix: i64,
    ) -> Result<Option<WebAuthnChallenge>, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        let Some(record) = g.webauthn_challenges.remove(challenge) else {
            return Ok(None);
        };
        if record.expires_at <= now_unix || record.purpose != expected_purpose {
            return Ok(None);
        }
        Ok(Some(record))
    }

    async fn create_passkey(&self, record: &PasskeyRecord) -> Result<bool, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        if g.passkeys.contains_key(&record.credential_id) {
            return Ok(false);
        }
        g.passkeys
            .insert(record.credential_id.clone(), record.clone());
        Ok(true)
    }

    async fn get_passkey(&self, credential_id: &str) -> Result<Option<PasskeyRecord>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.passkeys.get(credential_id).cloned())
    }

    async fn list_passkeys_for_email(&self, email: &str) -> Result<Vec<PasskeyRecord>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        let mut list: Vec<PasskeyRecord> = g
            .passkeys
            .values()
            .filter(|pk| pk.email.eq_ignore_ascii_case(email))
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.credential_id.cmp(&b.credential_id))
        });
        Ok(list)
    }

    async fn update_passkey_sign_count(
        &self,
        credential_id: &str,
        sign_count: u32,
    ) -> Result<bool, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        let Some(record) = g.passkeys.get_mut(credential_id) else {
            return Ok(false);
        };
        if sign_count == 0 || sign_count <= record.sign_count {
            return Ok(false);
        }
        record.sign_count = sign_count;
        Ok(true)
    }

    async fn check_rate_limit(
        &self,
        key: &str,
        limit: u32,
        window_secs: i64,
        now_unix: i64,
    ) -> Result<RateLimitDecision, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.rate_limiter.check(key, limit, window_secs, now_unix))
    }

    async fn delete_passkey_for_email(
        &self,
        credential_id: &str,
        email: &str,
    ) -> Result<bool, Error> {
        let outcome = self
            .delete_passkey_for_email_with_policy(
                credential_id,
                email,
                PasskeyDeletionPolicy::AllowLast,
            )
            .await?;
        Ok(outcome == DeletePasskeyOutcome::Deleted)
    }

    async fn delete_passkey_for_email_with_policy(
        &self,
        credential_id: &str,
        email: &str,
        policy: PasskeyDeletionPolicy,
    ) -> Result<DeletePasskeyOutcome, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        let owns = g
            .passkeys
            .get(credential_id)
            .is_some_and(|pk| pk.email.eq_ignore_ascii_case(email));
        if !owns {
            return Ok(DeletePasskeyOutcome::NotFound);
        }
        if policy == PasskeyDeletionPolicy::KeepAtLeastOne {
            let owned_count = g
                .passkeys
                .values()
                .filter(|pk| pk.email.eq_ignore_ascii_case(email))
                .count();
            if owned_count <= 1 {
                return Ok(DeletePasskeyOutcome::LastPasskeyBlocked);
            }
        }
        Ok(if g.passkeys.remove(credential_id).is_some() {
            DeletePasskeyOutcome::Deleted
        } else {
            DeletePasskeyOutcome::NotFound
        })
    }

    async fn kv_get(&self, slug: &str, key: &str) -> Result<Option<JsonValue>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.kv.get(slug).and_then(|m| m.get(key)).cloned())
    }

    async fn kv_set(&self, slug: &str, key: &str, value: &JsonValue) -> Result<(), Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        g.kv.entry(slug.to_string())
            .or_default()
            .insert(key.to_string(), value.clone());
        Ok(())
    }

    async fn kv_list(&self, slug: &str, prefix: &str) -> Result<Vec<(String, JsonValue)>, Error> {
        let g = self
            .inner
            .read()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        let Some(map) = g.kv.get(slug) else {
            return Ok(Vec::new());
        };
        Ok(map
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    async fn kv_delete(&self, slug: &str, key: &str) -> Result<bool, Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        Ok(g.kv.get_mut(slug).is_some_and(|m| m.remove(key).is_some()))
    }

    async fn kv_delete_slug(&self, slug: &str) -> Result<(), Error> {
        let mut g = self
            .inner
            .write()
            .map_err(|_| Error::Storage("state lock poisoned".to_string()))?;
        g.kv.remove(slug);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::passkey::{PURPOSE_LOGIN, PURPOSE_REGISTER};

    #[tokio::test]
    async fn webauthn_challenge_eviction_is_partitioned_by_purpose() {
        let state = InMemoryState::new();
        let now = 1_700_000_000;

        state
            .put_webauthn_challenge(
                &WebAuthnChallenge {
                    challenge: "reg-active-1".to_string(),
                    email: Some("admin@example.com".to_string()),
                    purpose: PURPOSE_REGISTER.to_string(),
                    expires_at: now + 300,
                },
                now,
            )
            .await
            .expect("put register challenge");

        let overflow = MAX_WEBAUTHN_CHALLENGES_PER_PURPOSE + 25;
        for idx in 0..overflow {
            state
                .put_webauthn_challenge(
                    &WebAuthnChallenge {
                        challenge: format!("login-{idx:05}"),
                        email: None,
                        purpose: PURPOSE_LOGIN.to_string(),
                        expires_at: now + 300 + i64::try_from(idx).expect("idx"),
                    },
                    now,
                )
                .await
                .expect("put login challenge");
        }

        let reg = state
            .consume_webauthn_challenge("reg-active-1", PURPOSE_REGISTER, now)
            .await
            .expect("consume register challenge");
        assert!(reg.is_some());

        let oldest = state
            .consume_webauthn_challenge("login-00000", PURPOSE_LOGIN, now)
            .await
            .expect("consume oldest login challenge");
        assert!(oldest.is_none());

        let newest_id = format!("login-{:05}", overflow - 1);
        let newest = state
            .consume_webauthn_challenge(&newest_id, PURPOSE_LOGIN, now)
            .await
            .expect("consume newest login challenge");
        assert!(newest.is_some());
    }

    #[tokio::test]
    async fn concurrent_last_two_passkey_deletions_keep_one_passkey() {
        let state = InMemoryState::new();
        for credential_id in ["cred-1", "cred-2"] {
            let inserted = state
                .create_passkey(&PasskeyRecord {
                    credential_id: credential_id.to_string(),
                    email: "admin@example.com".to_string(),
                    pubkey_sec1_b64: "unused".to_string(),
                    sign_count: 0,
                    label: "test".to_string(),
                    created_at: 1_700_000_000,
                })
                .await
                .expect("create passkey");
            assert!(inserted);
        }

        let (first, second) = tokio::join!(
            state.delete_passkey_for_email_with_policy(
                "cred-1",
                "admin@example.com",
                PasskeyDeletionPolicy::KeepAtLeastOne,
            ),
            state.delete_passkey_for_email_with_policy(
                "cred-2",
                "admin@example.com",
                PasskeyDeletionPolicy::KeepAtLeastOne,
            ),
        );
        let outcomes = [first.expect("delete first"), second.expect("delete second")];
        assert!(outcomes.contains(&DeletePasskeyOutcome::Deleted));
        assert!(outcomes.contains(&DeletePasskeyOutcome::LastPasskeyBlocked));

        let remaining = state
            .list_passkeys_for_email("admin@example.com")
            .await
            .expect("list passkeys");
        assert_eq!(remaining.len(), 1);
    }
}
