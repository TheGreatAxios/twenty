use std::fmt;

use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use twenty_core::{
    Artifact, DeletePasskeyOutcome, Email, Error, MemberRecord, OAuthCodeRecord,
    PasskeyDeletionPolicy, PasskeyRecord, RateLimitDecision, Slug, StateStore, TokenRecord,
    WebAuthnChallenge,
};
use wasm_bindgen::JsValue;
use worker::send::SendWrapper;
use worker::{Bucket, Headers, Method, ObjectNamespace, Request, RequestInit, Stub, Url};

const AUTH_DO_NAME: &str = "_auth";
const DO_BASE_URL: &str = "https://artifact.internal";
const FLAG_MIGRATED_ARTIFACTS: &str = "migrated_r2_artifacts_v1";
const FLAG_MIGRATED_MEMBERS: &str = "migrated_r2_members_v1";

#[derive(Debug, Deserialize)]
struct KvGetResponse {
    found: bool,
    #[serde(default)]
    value: JsonValue,
}

#[derive(Debug, Deserialize)]
struct KvDeleteResponse {
    deleted: bool,
}

#[derive(Debug, Deserialize)]
struct KvListItem {
    key: String,
    value: JsonValue,
}

#[derive(Debug, Deserialize)]
struct KvListResponse {
    items: Vec<KvListItem>,
}

#[derive(Debug, Deserialize)]
struct ArtifactGetResponse {
    artifact: Option<Artifact>,
}

#[derive(Debug, Deserialize)]
struct ArtifactListResponse {
    artifacts: Vec<Artifact>,
}

#[derive(Debug, Deserialize)]
struct MemberGetResponse {
    member: Option<MemberRecord>,
}

#[derive(Debug, Deserialize)]
struct MemberListResponse {
    members: Vec<MemberRecord>,
}

#[derive(Debug, Deserialize)]
struct FlagGetResponse {
    value: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthLookupTokenResponse {
    record: Option<TokenRecord>,
}

#[derive(Debug, Deserialize)]
struct AuthListTokensResponse {
    tokens: Vec<TokenRecord>,
}

#[derive(Debug, Deserialize)]
struct AuthRevokeTokenResponse {
    revoked: bool,
}

#[derive(Debug, Deserialize)]
struct AuthRevokePrincipalTokensResponse {
    revoked: u64,
}

#[derive(Debug, Deserialize)]
struct AuthConsumeOAuthCodeResponse {
    record: Option<OAuthCodeRecord>,
}

#[derive(Debug, Deserialize)]
struct AuthConsumeWebAuthnChallengeResponse {
    record: Option<WebAuthnChallenge>,
}

#[derive(Debug, Deserialize)]
struct AuthCreatePasskeyResponse {
    inserted: bool,
}

#[derive(Debug, Deserialize)]
struct AuthGetPasskeyResponse {
    record: Option<PasskeyRecord>,
}

#[derive(Debug, Deserialize)]
struct AuthListPasskeysResponse {
    passkeys: Vec<PasskeyRecord>,
}

#[derive(Debug, Deserialize)]
struct AuthRateLimitCheckResponse {
    decision: RateLimitDecision,
}

#[derive(Debug, Deserialize)]
struct AuthDeletePasskeyResponse {
    outcome: DeletePasskeyOutcome,
}

#[derive(Debug, Deserialize)]
struct AuthUpdatePasskeySignCountResponse {
    updated: bool,
}

fn passkey_policy_param(policy: PasskeyDeletionPolicy) -> &'static str {
    match policy {
        PasskeyDeletionPolicy::KeepAtLeastOne => "keep_at_least_one",
        PasskeyDeletionPolicy::AllowLast => "allow_last",
    }
}

fn build_url_with_query(base: &str, params: &[(&str, &str)]) -> Result<String, Error> {
    let mut url = Url::parse(base)
        .map_err(|err| Error::Storage(format!("failed to parse internal URL '{base}': {err}")))?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    Ok(url.into())
}

fn build_json_request(method: Method, url: &str, body: &JsonValue) -> Result<Request, Error> {
    let encoded = serde_json::to_string(body)
        .map_err(|err| Error::Storage(format!("failed to encode DO request body: {err}")))?;
    let headers = Headers::new();
    headers
        .set("Content-Type", "application/json")
        .map_err(|err| Error::Storage(format!("failed to set DO request header: {err}")))?;
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_body(Some(JsValue::from_str(&encoded)));
    Request::new_with_init(url, &init)
        .map_err(|err| Error::Storage(format!("failed to construct DO request: {err}")))
}

fn build_empty_request(method: Method, url: &str) -> Result<Request, Error> {
    let mut init = RequestInit::new();
    init.with_method(method);
    Request::new_with_init(url, &init)
        .map_err(|err| Error::Storage(format!("failed to construct DO request: {err}")))
}

/// Cloudflare Durable Object SQLite implementation of [`StateStore`].
#[derive(Clone)]
pub(crate) struct DoStateStore {
    namespace: SendWrapper<ObjectNamespace>,
    legacy_bucket: SendWrapper<Bucket>,
}

impl fmt::Debug for DoStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoStateStore").finish_non_exhaustive()
    }
}

impl DoStateStore {
    pub(crate) fn new(namespace: ObjectNamespace, legacy_bucket: Bucket) -> Self {
        Self {
            namespace: SendWrapper::new(namespace),
            legacy_bucket: SendWrapper::new(legacy_bucket),
        }
    }

    fn stub_for(&self, name: &str) -> Result<Stub, Error> {
        let id = self
            .namespace
            .id_from_name(name)
            .map_err(|err| Error::Storage(format!("failed to derive DO id for '{name}': {err}")))?;
        id.get_stub()
            .map_err(|err| Error::Storage(format!("failed to get DO stub for '{name}': {err}")))
    }

    async fn send_do_request(&self, name: &str, req: Request) -> Result<Vec<u8>, Error> {
        let stub = self.stub_for(name)?;
        let mut resp = stub
            .fetch_with_request(req)
            .await
            .map_err(|err| Error::Storage(format!("DO fetch failed for '{name}': {err}")))?;
        let status = resp.status_code();
        let bytes = resp.bytes().await.map_err(|err| {
            Error::Storage(format!("DO response read failed for '{name}': {err}"))
        })?;
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&bytes);
            return Err(Error::Storage(format!(
                "DO returned HTTP {status} for '{name}': {text}"
            )));
        }
        Ok(bytes)
    }

    async fn delete_passkey_request(
        &self,
        credential_id: &str,
        email: &str,
        policy: PasskeyDeletionPolicy,
    ) -> Result<DeletePasskeyOutcome, Error> {
        let url = build_url_with_query(
            &format!("{DO_BASE_URL}/auth/passkeys/delete"),
            &[
                ("credential_id", credential_id),
                ("email", email),
                ("policy", passkey_policy_param(policy)),
            ],
        )?;
        let req = build_empty_request(Method::Delete, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthDeletePasskeyResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO passkey delete: {err}")))?;
        Ok(parsed.outcome)
    }

    async fn get_flag(&self, key: &str) -> Result<Option<String>, Error> {
        let url = build_url_with_query(&format!("{DO_BASE_URL}/sys/flags/get"), &[("key", key)])?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: FlagGetResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode flag: {err}")))?;
        Ok(parsed.value)
    }

    async fn set_flag(&self, key: &str, value: &str) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/sys/flags/set");
        let req = build_json_request(Method::Post, &url, &json!({ "key": key, "value": value }))?;
        let _ = self.send_do_request(AUTH_DO_NAME, req).await?;
        Ok(())
    }

    /// One-time idempotent migration from legacy R2 `_meta/*.json` into DO SQLite `artifacts`.
    async fn maybe_migrate_legacy_artifacts(&self) -> Result<(), Error> {
        if self.get_flag(FLAG_MIGRATED_ARTIFACTS).await?.is_some() {
            return Ok(());
        }
        let listed = self
            .legacy_bucket
            .list()
            .prefix("_meta/".to_string())
            .execute()
            .await
            .map_err(|err| Error::Storage(format!("legacy R2 _meta list failed: {err}")))?;
        for obj in listed.objects() {
            let key = obj.key();
            if !std::path::Path::new(&key)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                continue;
            }
            if let Some(found) = self
                .legacy_bucket
                .get(&key)
                .execute()
                .await
                .map_err(|err| Error::Storage(format!("legacy R2 get '{key}' failed: {err}")))?
            {
                if let Some(body) = found.body() {
                    if let Ok(raw) = body.bytes().await {
                        if let Ok(artifact) = serde_json::from_slice::<Artifact>(&raw) {
                            self.put_artifact(&artifact).await?;
                        }
                    }
                }
            }
        }
        self.set_flag(FLAG_MIGRATED_ARTIFACTS, "1").await
    }

    /// One-time idempotent migration from legacy R2 `_sys/members/*.json` into DO SQLite `members`.
    async fn maybe_migrate_legacy_members(&self) -> Result<(), Error> {
        if self.get_flag(FLAG_MIGRATED_MEMBERS).await?.is_some() {
            return Ok(());
        }
        let listed = self
            .legacy_bucket
            .list()
            .prefix("_sys/members/".to_string())
            .execute()
            .await
            .map_err(|err| Error::Storage(format!("legacy R2 _sys/members list failed: {err}")))?;
        for obj in listed.objects() {
            let key = obj.key();
            if !std::path::Path::new(&key)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                continue;
            }
            if let Some(found) = self
                .legacy_bucket
                .get(&key)
                .execute()
                .await
                .map_err(|err| Error::Storage(format!("legacy R2 get '{key}' failed: {err}")))?
            {
                if let Some(body) = found.body() {
                    if let Ok(raw) = body.bytes().await {
                        if let Ok(member) = serde_json::from_slice::<MemberRecord>(&raw) {
                            self.put_member(&member).await?;
                        }
                    }
                }
            }
        }
        self.set_flag(FLAG_MIGRATED_MEMBERS, "1").await
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl StateStore for DoStateStore {
    async fn put_artifact(&self, artifact: &Artifact) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/sys/artifacts/put");
        let body = serde_json::to_value(artifact)
            .map_err(|err| Error::Storage(format!("failed to encode artifact: {err}")))?;
        let req = build_json_request(Method::Post, &url, &body)?;
        let _ = self.send_do_request(AUTH_DO_NAME, req).await?;
        Ok(())
    }

    async fn get_artifact(&self, slug: &Slug) -> Result<Option<Artifact>, Error> {
        let url = build_url_with_query(
            &format!("{DO_BASE_URL}/sys/artifacts/get"),
            &[("slug", slug.as_str())],
        )?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: ArtifactGetResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode artifact: {err}")))?;
        if parsed.artifact.is_some() {
            return Ok(parsed.artifact);
        }
        self.maybe_migrate_legacy_artifacts().await?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: ArtifactGetResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode artifact: {err}")))?;
        Ok(parsed.artifact)
    }

    async fn list_artifacts(&self, owner: Option<&str>) -> Result<Vec<Artifact>, Error> {
        self.maybe_migrate_legacy_artifacts().await?;
        let url = match owner {
            Some(o) => build_url_with_query(
                &format!("{DO_BASE_URL}/sys/artifacts/list"),
                &[("owner", o)],
            )?,
            None => format!("{DO_BASE_URL}/sys/artifacts/list"),
        };
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: ArtifactListResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode artifact list: {err}")))?;
        Ok(parsed.artifacts)
    }

    async fn delete_artifact(&self, slug: &Slug) -> Result<(), Error> {
        let url = build_url_with_query(
            &format!("{DO_BASE_URL}/sys/artifacts/delete"),
            &[("slug", slug.as_str())],
        )?;
        let req = build_empty_request(Method::Delete, &url)?;
        let _ = self.send_do_request(AUTH_DO_NAME, req).await?;
        Ok(())
    }

    async fn put_member(&self, member: &MemberRecord) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/sys/members/put");
        let body = serde_json::to_value(member)
            .map_err(|err| Error::Storage(format!("failed to encode member: {err}")))?;
        let req = build_json_request(Method::Post, &url, &body)?;
        let _ = self.send_do_request(AUTH_DO_NAME, req).await?;
        Ok(())
    }

    async fn get_member(&self, email: &Email) -> Result<Option<MemberRecord>, Error> {
        let url = build_url_with_query(
            &format!("{DO_BASE_URL}/sys/members/get"),
            &[("email", email.as_str())],
        )?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: MemberGetResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode member: {err}")))?;
        if parsed.member.is_some() {
            return Ok(parsed.member);
        }
        self.maybe_migrate_legacy_members().await?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: MemberGetResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode member: {err}")))?;
        Ok(parsed.member)
    }

    async fn list_members(&self) -> Result<Vec<MemberRecord>, Error> {
        self.maybe_migrate_legacy_members().await?;
        let url = format!("{DO_BASE_URL}/sys/members/list");
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: MemberListResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode member list: {err}")))?;
        Ok(parsed.members)
    }

    async fn delete_member(&self, email: &Email) -> Result<bool, Error> {
        let url = build_url_with_query(
            &format!("{DO_BASE_URL}/sys/members/delete"),
            &[("email", email.as_str())],
        )?;
        let req = build_empty_request(Method::Delete, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: KvDeleteResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode member delete: {err}")))?;
        Ok(parsed.deleted)
    }

    async fn create_token(&self, token_hash: &str, record: &TokenRecord) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/create");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "token_hash": token_hash, "record": record }),
        )?;
        let _ = self.send_do_request(AUTH_DO_NAME, req).await?;
        Ok(())
    }

    async fn lookup_token_by_hash(&self, token_hash: &str) -> Result<Option<TokenRecord>, Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/lookup");
        let req = build_json_request(Method::Post, &url, &json!({ "token_hash": token_hash }))?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthLookupTokenResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO token lookup: {err}")))?;
        Ok(parsed.record)
    }

    async fn list_tokens(&self) -> Result<Vec<TokenRecord>, Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/list");
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthListTokensResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO token list: {err}")))?;
        Ok(parsed.tokens)
    }

    async fn revoke_token(&self, id: &str, revoked_at: i64) -> Result<bool, Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/revoke");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "id": id, "revoked_at": revoked_at }),
        )?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthRevokeTokenResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO token revoke: {err}")))?;
        Ok(parsed.revoked)
    }

    async fn revoke_tokens_for_principal(
        &self,
        principal_email: &str,
        revoked_at: i64,
    ) -> Result<u64, Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/revoke-principal");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "principal": principal_email, "revoked_at": revoked_at }),
        )?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthRevokePrincipalTokensResponse =
            serde_json::from_slice(&bytes).map_err(|err| {
                Error::Storage(format!("failed to decode DO principal token revoke: {err}"))
            })?;
        Ok(parsed.revoked)
    }

    async fn put_oauth_code(&self, code: &OAuthCodeRecord) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/auth/oauth/put");
        let body = serde_json::to_value(code)
            .map_err(|err| Error::Storage(format!("failed to encode oauth code: {err}")))?;
        let req = build_json_request(Method::Post, &url, &body)?;
        let _ = self.send_do_request(AUTH_DO_NAME, req).await?;
        Ok(())
    }

    async fn consume_oauth_code(
        &self,
        code_hash: &str,
        now_unix: i64,
    ) -> Result<Option<OAuthCodeRecord>, Error> {
        let url = format!("{DO_BASE_URL}/auth/oauth/consume");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "code_hash": code_hash, "now_unix": now_unix }),
        )?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthConsumeOAuthCodeResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO oauth consume: {err}")))?;
        Ok(parsed.record)
    }

    async fn put_webauthn_challenge(
        &self,
        challenge: &WebAuthnChallenge,
        now_unix: i64,
    ) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/auth/webauthn/challenges/put");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "challenge": challenge, "now_unix": now_unix }),
        )?;
        let _ = self.send_do_request(AUTH_DO_NAME, req).await?;
        Ok(())
    }

    async fn consume_webauthn_challenge(
        &self,
        challenge: &str,
        expected_purpose: &str,
        now_unix: i64,
    ) -> Result<Option<WebAuthnChallenge>, Error> {
        let url = format!("{DO_BASE_URL}/auth/webauthn/challenges/consume");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({
                "challenge": challenge,
                "expected_purpose": expected_purpose,
                "now_unix": now_unix,
            }),
        )?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthConsumeWebAuthnChallengeResponse =
            serde_json::from_slice(&bytes).map_err(|err| {
                Error::Storage(format!(
                    "failed to decode DO webauthn challenge consume: {err}"
                ))
            })?;
        Ok(parsed.record)
    }

    async fn create_passkey(&self, record: &PasskeyRecord) -> Result<bool, Error> {
        let url = format!("{DO_BASE_URL}/auth/passkeys/create");
        let body = serde_json::to_value(record)
            .map_err(|err| Error::Storage(format!("failed to encode passkey: {err}")))?;
        let req = build_json_request(Method::Post, &url, &body)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthCreatePasskeyResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO passkey create: {err}")))?;
        Ok(parsed.inserted)
    }

    async fn get_passkey(&self, credential_id: &str) -> Result<Option<PasskeyRecord>, Error> {
        let url = build_url_with_query(
            &format!("{DO_BASE_URL}/auth/passkeys/get"),
            &[("credential_id", credential_id)],
        )?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthGetPasskeyResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO passkey get: {err}")))?;
        Ok(parsed.record)
    }

    async fn list_passkeys_for_email(&self, email: &str) -> Result<Vec<PasskeyRecord>, Error> {
        let url = build_url_with_query(
            &format!("{DO_BASE_URL}/auth/passkeys/list"),
            &[("email", email)],
        )?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthListPasskeysResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO passkey list: {err}")))?;
        Ok(parsed.passkeys)
    }

    async fn update_passkey_sign_count(
        &self,
        credential_id: &str,
        sign_count: u32,
    ) -> Result<bool, Error> {
        let url = format!("{DO_BASE_URL}/auth/passkeys/sign-count");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "credential_id": credential_id, "sign_count": sign_count }),
        )?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthUpdatePasskeySignCountResponse =
            serde_json::from_slice(&bytes).map_err(|err| {
                Error::Storage(format!(
                    "failed to decode DO passkey sign_count update: {err}"
                ))
            })?;
        Ok(parsed.updated)
    }

    async fn check_rate_limit(
        &self,
        key: &str,
        limit: u32,
        window_secs: i64,
        now_unix: i64,
    ) -> Result<RateLimitDecision, Error> {
        let url = format!("{DO_BASE_URL}/auth/rate-limit/check");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({
                "key": key,
                "limit": limit,
                "window_secs": window_secs,
                "now_unix": now_unix,
            }),
        )?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthRateLimitCheckResponse = serde_json::from_slice(&bytes).map_err(|err| {
            Error::Storage(format!("failed to decode DO rate limit check: {err}"))
        })?;
        Ok(parsed.decision)
    }

    async fn delete_passkey_for_email(
        &self,
        credential_id: &str,
        email: &str,
    ) -> Result<bool, Error> {
        let outcome = self
            .delete_passkey_request(credential_id, email, PasskeyDeletionPolicy::AllowLast)
            .await?;
        Ok(outcome == DeletePasskeyOutcome::Deleted)
    }

    async fn delete_passkey_for_email_with_policy(
        &self,
        credential_id: &str,
        email: &str,
        policy: PasskeyDeletionPolicy,
    ) -> Result<DeletePasskeyOutcome, Error> {
        self.delete_passkey_request(credential_id, email, policy)
            .await
    }

    async fn kv_get(&self, slug: &str, key: &str) -> Result<Option<JsonValue>, Error> {
        let url = build_url_with_query(&format!("{DO_BASE_URL}/kv/get"), &[("key", key)])?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(slug, req).await?;
        let parsed: KvGetResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO kv_get: {err}")))?;
        if parsed.found {
            Ok(Some(parsed.value))
        } else {
            Ok(None)
        }
    }

    async fn kv_set(&self, slug: &str, key: &str, value: &JsonValue) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/kv/put");
        let req = build_json_request(Method::Post, &url, &json!({ "key": key, "value": value }))?;
        let _ = self.send_do_request(slug, req).await?;
        Ok(())
    }

    async fn kv_list(&self, slug: &str, prefix: &str) -> Result<Vec<(String, JsonValue)>, Error> {
        let url = build_url_with_query(&format!("{DO_BASE_URL}/kv/list"), &[("prefix", prefix)])?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(slug, req).await?;
        let parsed: KvListResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO kv_list: {err}")))?;
        Ok(parsed
            .items
            .into_iter()
            .map(|item| (item.key, item.value))
            .collect())
    }

    async fn kv_delete(&self, slug: &str, key: &str) -> Result<bool, Error> {
        let url = build_url_with_query(&format!("{DO_BASE_URL}/kv/delete"), &[("key", key)])?;
        let req = build_empty_request(Method::Delete, &url)?;
        let bytes = self.send_do_request(slug, req).await?;
        let parsed: KvDeleteResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO kv_delete: {err}")))?;
        Ok(parsed.deleted)
    }

    async fn kv_delete_slug(&self, slug: &str) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/kv/delete-all");
        let req = build_empty_request(Method::Delete, &url)?;
        let _ = self.send_do_request(slug, req).await?;
        Ok(())
    }
}
