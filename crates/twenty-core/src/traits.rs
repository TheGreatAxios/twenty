use std::sync::Arc;

use serde_json::Value as JsonValue;

use crate::types::{
    Artifact, DeletePasskeyOutcome, Error, MemberRecord, OAuthCodeRecord, PasskeyDeletionPolicy,
    PasskeyRecord, RateLimitDecision, TokenRecord, WebAuthnChallenge,
};
use crate::validate::{BlobKey, Email, Slug};

/// Static byte storage for published artifact files (R2 in production, in-memory in tests).
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait AssetStore {
    async fn put(&self, key: &BlobKey, bytes: &[u8], content_type: &str) -> Result<(), Error>;
    async fn get(&self, key: &BlobKey) -> Result<Option<(Vec<u8>, String)>, Error>;
    async fn delete(&self, key: &BlobKey) -> Result<(), Error>;
    async fn list_prefix(&self, prefix: &str) -> Result<Vec<BlobKey>, Error>;
    async fn delete_prefix(&self, slug: &Slug) -> Result<(), Error>;
}

/// Structured state storage (DO SQLite in production, in-memory in tests) holding
/// artifact metadata, scoped members, revocable API tokens, PKCE OAuth codes, and per-slug JSON KV.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait StateStore {
    async fn put_artifact(&self, artifact: &Artifact) -> Result<(), Error>;
    async fn get_artifact(&self, slug: &Slug) -> Result<Option<Artifact>, Error>;
    async fn list_artifacts(&self, owner: Option<&str>) -> Result<Vec<Artifact>, Error>;
    async fn delete_artifact(&self, slug: &Slug) -> Result<(), Error>;

    async fn put_member(&self, member: &MemberRecord) -> Result<(), Error>;
    async fn get_member(&self, email: &Email) -> Result<Option<MemberRecord>, Error>;
    async fn list_members(&self) -> Result<Vec<MemberRecord>, Error>;
    async fn delete_member(&self, email: &Email) -> Result<bool, Error>;

    async fn create_token(&self, token_hash: &str, record: &TokenRecord) -> Result<(), Error>;
    async fn lookup_token_by_hash(&self, token_hash: &str) -> Result<Option<TokenRecord>, Error>;
    async fn list_tokens(&self) -> Result<Vec<TokenRecord>, Error>;
    async fn revoke_token(&self, id: &str, revoked_at: i64) -> Result<bool, Error>;
    async fn revoke_tokens_for_principal(
        &self,
        principal_email: &str,
        revoked_at: i64,
    ) -> Result<u64, Error>;

    async fn put_oauth_code(&self, code: &OAuthCodeRecord) -> Result<(), Error>;
    async fn consume_oauth_code(
        &self,
        code_hash: &str,
        now_unix: i64,
    ) -> Result<Option<OAuthCodeRecord>, Error>;

    async fn put_webauthn_challenge(
        &self,
        challenge: &WebAuthnChallenge,
        now_unix: i64,
    ) -> Result<(), Error>;
    async fn consume_webauthn_challenge(
        &self,
        challenge: &str,
        expected_purpose: &str,
        now_unix: i64,
    ) -> Result<Option<WebAuthnChallenge>, Error>;

    async fn create_passkey(&self, record: &PasskeyRecord) -> Result<bool, Error>;
    async fn get_passkey(&self, credential_id: &str) -> Result<Option<PasskeyRecord>, Error>;
    async fn list_passkeys_for_email(&self, email: &str) -> Result<Vec<PasskeyRecord>, Error>;
    async fn update_passkey_sign_count(
        &self,
        credential_id: &str,
        sign_count: u32,
    ) -> Result<bool, Error>;
    /// Deletes a passkey while preventing removal of an account's final passkey.
    async fn delete_passkey_for_email(
        &self,
        credential_id: &str,
        email: &str,
    ) -> Result<bool, Error>;

    /// Deletes a passkey according to the account's fallback-login policy.
    async fn delete_passkey_for_email_with_policy(
        &self,
        credential_id: &str,
        email: &str,
        policy: PasskeyDeletionPolicy,
    ) -> Result<DeletePasskeyOutcome, Error> {
        let owned = self.list_passkeys_for_email(email).await?;
        if !owned
            .iter()
            .any(|passkey| passkey.credential_id == credential_id)
        {
            return Ok(DeletePasskeyOutcome::NotFound);
        }
        if policy == PasskeyDeletionPolicy::KeepAtLeastOne && owned.len() <= 1 {
            return Ok(DeletePasskeyOutcome::LastPasskeyBlocked);
        }
        if self.delete_passkey_for_email(credential_id, email).await? {
            Ok(DeletePasskeyOutcome::Deleted)
        } else {
            Ok(DeletePasskeyOutcome::NotFound)
        }
    }

    async fn check_rate_limit(
        &self,
        bucket: &str,
        key: &str,
        limit: u32,
        window_secs: i64,
        now_unix: i64,
    ) -> Result<RateLimitDecision, Error> {
        let _ = now_unix;
        if bucket.trim().is_empty() || key.trim().is_empty() || limit == 0 || window_secs <= 0 {
            return Err(Error::InvalidInput(
                "invalid rate limit parameters".to_string(),
            ));
        }
        Err(Error::Storage(
            "state store does not support rate limiting".to_string(),
        ))
    }

    async fn kv_get(&self, slug: &str, key: &str) -> Result<Option<JsonValue>, Error>;
    async fn kv_set(&self, slug: &str, key: &str, value: &JsonValue) -> Result<(), Error>;
    async fn kv_list(&self, slug: &str, prefix: &str) -> Result<Vec<(String, JsonValue)>, Error>;
    async fn kv_delete(&self, slug: &str, key: &str) -> Result<bool, Error>;
    async fn kv_delete_slug(&self, slug: &str) -> Result<(), Error>;
}

#[cfg(not(target_arch = "wasm32"))]
pub type DynAssetStore = Arc<dyn AssetStore + Send + Sync>;
#[cfg(target_arch = "wasm32")]
pub type DynAssetStore = Arc<dyn AssetStore>;

#[cfg(not(target_arch = "wasm32"))]
pub type DynStateStore = Arc<dyn StateStore + Send + Sync>;
#[cfg(target_arch = "wasm32")]
pub type DynStateStore = Arc<dyn StateStore>;

#[cfg(not(target_arch = "wasm32"))]
pub type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;
#[cfg(target_arch = "wasm32")]
pub type ClockFn = Arc<dyn Fn() -> i64>;
