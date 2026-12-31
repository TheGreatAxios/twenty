use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use twenty_core::{
    webauthn_challenge_quota, Artifact, DeletePasskeyOutcome, Email, MemberRecord, OAuthCodeRecord,
    PasskeyRecord, RateLimitDecision, TokenRecord, WebAuthnChallenge,
};
use worker::{
    durable_object, Date, DurableObject, Env, Method, Request, Response, Result, SqlStorageValue,
    State,
};

const MAX_AUTH_TOKENS_LIST: i64 = 200;
const MAX_COMPOSITE_KV_KEY_LEN: usize = 256;
const MAX_KV_BODY_BYTES: usize = 1_048_576;
const MAX_KV_LIST_LIMIT: i64 = 1000;
const MAX_RATE_LIMIT_ENTRIES: i64 = 10_000;
const PRUNE_TOKEN_AGE_SECS: i64 = 30 * 24 * 60 * 60;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KvPutRequest {
    key: String,
    value: JsonValue,
}

#[derive(Debug, Serialize)]
struct KvListItem {
    key: String,
    value: JsonValue,
}

#[derive(Debug, Deserialize)]
struct SqlKvRow {
    key: String,
    value_json: String,
}

#[derive(Debug, Deserialize)]
struct SqlArtifactRow {
    json: String,
}

#[derive(Debug, Deserialize)]
struct SqlMemberRow {
    email: String,
    role: String,
    scopes_json: String,
    created_at: i64,
}

#[derive(Debug, Deserialize)]
struct SqlFlagRow {
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetFlagRequest {
    key: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthCreateTokenRequest {
    token_hash: String,
    record: TokenRecord,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthLookupTokenRequest {
    token_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthRevokeTokenRequest {
    id: String,
    revoked_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthRevokePrincipalTokensRequest {
    principal: String,
    revoked_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthConsumeOAuthCodeRequest {
    code_hash: String,
    now_unix: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthPutWebAuthnChallengeRequest {
    challenge: WebAuthnChallenge,
    now_unix: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthConsumeWebAuthnChallengeRequest {
    challenge: String,
    expected_purpose: String,
    now_unix: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthCheckRateLimitRequest {
    bucket: String,
    key: String,
    limit: u32,
    window_secs: i64,
    now_unix: i64,
}

#[derive(Debug, Deserialize)]
struct SqlRateLimitRow {
    count: i64,
    window_start: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthUpdatePasskeySignCountRequest {
    credential_id: String,
    sign_count: u32,
}

#[derive(Debug, Deserialize)]
struct SqlPasskeyRow {
    credential_id: String,
    email: String,
    pubkey_sec1_b64: String,
    sign_count: i64,
    label: String,
    created_at: i64,
}

impl SqlPasskeyRow {
    fn into_record(self) -> Result<PasskeyRecord> {
        let sign_count = u32::try_from(self.sign_count).map_err(|_| {
            worker::Error::RustError("corrupt passkey sign_count out of u32 range".to_string())
        })?;
        Ok(PasskeyRecord {
            credential_id: self.credential_id,
            email: self.email,
            pubkey_sec1_b64: self.pubkey_sec1_b64,
            sign_count,
            label: self.label,
            created_at: self.created_at,
        })
    }
}

#[derive(Debug, Deserialize)]
struct SqlWebAuthnChallengeRow {
    challenge: String,
    email: Option<String>,
    purpose: String,
    expires_at: i64,
}

impl SqlWebAuthnChallengeRow {
    fn into_record(self) -> WebAuthnChallenge {
        WebAuthnChallenge {
            challenge: self.challenge,
            email: self.email,
            purpose: self.purpose,
            expires_at: self.expires_at,
        }
    }
}

#[derive(Debug, Deserialize)]
struct SqlTokenRow {
    id: String,
    name: String,
    principal: String,
    scopes_json: String,
    created_at: i64,
    expires_at: Option<i64>,
    revoked_at: Option<i64>,
}

impl SqlTokenRow {
    fn into_record(self) -> Result<TokenRecord> {
        let scopes: Vec<String> = serde_json::from_str(&self.scopes_json)
            .map_err(|err| worker::Error::RustError(format!("corrupt token scopes JSON: {err}")))?;
        Ok(TokenRecord {
            id: self.id,
            name: self.name,
            principal: self.principal,
            scopes,
            created_at: self.created_at,
            expires_at: self.expires_at,
            revoked_at: self.revoked_at,
        })
    }
}

#[derive(Debug, Deserialize)]
struct SqlOAuthCodeRow {
    code_hash: String,
    client_id: String,
    principal: String,
    scopes_json: String,
    redirect_uri: String,
    code_challenge: String,
    created_at: i64,
    expires_at: i64,
}

#[derive(Debug, Deserialize)]
struct SqlTableInfoRow {
    name: String,
}

#[derive(Debug, Deserialize)]
struct SqlCountRow {
    count: i64,
}

impl SqlOAuthCodeRow {
    fn into_record(self) -> Result<OAuthCodeRecord> {
        let scopes: Vec<String> = serde_json::from_str(&self.scopes_json)
            .map_err(|err| worker::Error::RustError(format!("corrupt oauth scopes JSON: {err}")))?;
        Ok(OAuthCodeRecord {
            code_hash: self.code_hash,
            client_id: self.client_id,
            principal: self.principal,
            scopes,
            redirect_uri: self.redirect_uri,
            code_challenge: self.code_challenge,
            created_at: self.created_at,
            expires_at: self.expires_at,
        })
    }
}

fn validate_kv_key(key: &str) -> std::result::Result<(), &'static str> {
    if key.is_empty() || key.len() > MAX_COMPOSITE_KV_KEY_LEN {
        return Err("key must be between 1 and 256 characters");
    }
    if key.starts_with('/')
        || key.ends_with('/')
        || key.contains("//")
        || key.contains("..")
        || key.contains('\\')
        || key.bytes().any(|b| b.is_ascii_control())
    {
        return Err("key contains disallowed characters");
    }
    Ok(())
}

fn validate_kv_prefix(prefix: &str) -> std::result::Result<(), &'static str> {
    if prefix.len() > MAX_COMPOSITE_KV_KEY_LEN {
        return Err("prefix exceeds 256 characters");
    }
    if prefix.contains("..")
        || prefix.contains('\\')
        || prefix.bytes().any(|b| b.is_ascii_control())
    {
        return Err("prefix contains disallowed characters");
    }
    Ok(())
}

fn query_param(req: &Request, name: &str) -> Result<Option<String>> {
    let url = req.url()?;
    Ok(url
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned()))
}

async fn read_json_body<T: DeserializeOwned>(
    req: &mut Request,
) -> Result<std::result::Result<T, Response>> {
    let raw = req.bytes().await?;
    if raw.len() > MAX_KV_BODY_BYTES {
        return Ok(Err(Response::error("payload exceeds 1 MiB limit", 413)?));
    }
    match serde_json::from_slice(&raw) {
        Ok(parsed) => Ok(Ok(parsed)),
        Err(err) => Ok(Err(Response::error(
            format!("invalid JSON body: {err}"),
            400,
        )?)),
    }
}

/// Durable Object backed by SQLite storing:
/// - `_auth` instance: artifacts, members, `api_tokens`, `oauth_codes`, `sys_flags`
/// - per-slug instances: `kv_items`
#[durable_object]
pub struct ArtifactDO {
    state: State,
    _env: Env,
}

impl fmt::Debug for ArtifactDO {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactDO").finish_non_exhaustive()
    }
}

impl DurableObject for ArtifactDO {
    fn new(state: State, env: Env) -> Self {
        Self { state, _env: env }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        let path = req.path();
        let method = req.method();

        match (method, path.as_str()) {
            (Method::Get, "/kv/get") => self.handle_kv_get(&req),
            (Method::Post, "/kv/put") => self.handle_kv_put(&mut req).await,
            (Method::Get, "/kv/list") => self.handle_kv_list(&req),
            (Method::Delete, "/kv/delete") => self.handle_kv_delete(&req),
            (Method::Delete, "/kv/delete-all") => self.handle_kv_delete_all(),

            (Method::Post, "/sys/artifacts/put") => self.handle_artifact_put(&mut req).await,
            (Method::Get, "/sys/artifacts/get") => self.handle_artifact_get(&req),
            (Method::Get, "/sys/artifacts/list") => self.handle_artifact_list(&req),
            (Method::Delete, "/sys/artifacts/delete") => self.handle_artifact_delete(&req),

            (Method::Post, "/sys/members/put") => self.handle_member_put(&mut req).await,
            (Method::Get, "/sys/members/get") => self.handle_member_get(&req),
            (Method::Get, "/sys/members/list") => self.handle_member_list(),
            (Method::Delete, "/sys/members/delete") => self.handle_member_delete(&req),

            (Method::Get, "/sys/flags/get") => self.handle_flag_get(&req),
            (Method::Post, "/sys/flags/set") => self.handle_flag_set(&mut req).await,

            (Method::Post, "/auth/tokens/create") => self.handle_auth_create_token(&mut req).await,
            (Method::Post, "/auth/tokens/lookup") => self.handle_auth_lookup_token(&mut req).await,
            (Method::Get, "/auth/tokens/list") => self.handle_auth_list_tokens(),
            (Method::Post, "/auth/tokens/revoke") => self.handle_auth_revoke_token(&mut req).await,
            (Method::Post, "/auth/tokens/revoke-principal") => {
                self.handle_auth_revoke_tokens_for_principal(&mut req).await
            }
            (Method::Post, "/auth/oauth/put") => self.handle_auth_put_oauth_code(&mut req).await,
            (Method::Post, "/auth/oauth/consume") => {
                self.handle_auth_consume_oauth_code(&mut req).await
            }
            (Method::Post, "/auth/webauthn/challenges/put") => {
                self.handle_auth_put_webauthn_challenge(&mut req).await
            }
            (Method::Post, "/auth/webauthn/challenges/consume") => {
                self.handle_auth_consume_webauthn_challenge(&mut req).await
            }
            (Method::Post, "/auth/rate-limit/check") => {
                self.handle_auth_check_rate_limit(&mut req).await
            }
            (Method::Post, "/auth/passkeys/create") => {
                self.handle_auth_create_passkey(&mut req).await
            }
            (Method::Get, "/auth/passkeys/get") => self.handle_auth_get_passkey(&req),
            (Method::Get, "/auth/passkeys/list") => self.handle_auth_list_passkeys(&req),
            (Method::Post, "/auth/passkeys/sign-count") => {
                self.handle_auth_update_passkey_sign_count(&mut req).await
            }
            (Method::Delete, "/auth/passkeys/delete") => self.handle_auth_delete_passkey(&req),
            _ => Response::error("not found", 404),
        }
    }
}

impl ArtifactDO {
    fn ensure_kv_table(&self) -> Result<()> {
        let sql = self.state.storage().sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS kv_items (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            )",
            None,
        )?;
        Ok(())
    }

    fn ensure_sys_tables(&self) -> Result<()> {
        let sql = self.state.storage().sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS artifacts (
                slug TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS members (
                email TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS sys_flags (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS api_tokens (
                id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                principal TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER,
                revoked_at INTEGER
            )",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash)",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS oauth_codes (
                code_hash TEXT PRIMARY KEY,
                client_id TEXT NOT NULL DEFAULT 'twenty-cli',
                principal TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                code_challenge TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            )",
            None,
        )?;
        let cols: Vec<SqlTableInfoRow> = sql
            .exec("PRAGMA table_info(oauth_codes)", None)?
            .to_array()?;
        if !cols.iter().any(|col| col.name == "client_id") {
            sql.exec(
                "ALTER TABLE oauth_codes ADD COLUMN client_id TEXT NOT NULL DEFAULT 'twenty-cli'",
                None,
            )?;
        }
        self.ensure_webauthn_tables()?;
        self.ensure_rate_limit_tables()
    }

    fn ensure_webauthn_tables(&self) -> Result<()> {
        let sql = self.state.storage().sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS passkeys (
                credential_id TEXT PRIMARY KEY,
                email TEXT NOT NULL,
                pubkey_sec1_b64 TEXT NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0,
                label TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            )",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS idx_passkeys_email ON passkeys(lower(email))",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS webauthn_challenges (
                challenge TEXT PRIMARY KEY,
                email TEXT,
                purpose TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            )",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires_at ON webauthn_challenges(expires_at)",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_purpose_expires_at ON webauthn_challenges(purpose, expires_at)",
            None,
        )?;
        Ok(())
    }

    fn ensure_rate_limit_tables(&self) -> Result<()> {
        let sql = self.state.storage().sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS rate_limits (
                bucket TEXT NOT NULL,
                key TEXT NOT NULL,
                count INTEGER NOT NULL,
                window_start INTEGER NOT NULL,
                PRIMARY KEY (bucket, key)
            )",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS idx_rate_limits_window_start ON rate_limits(window_start)",
            None,
        )?;
        Ok(())
    }

    fn handle_kv_get(&self, req: &Request) -> Result<Response> {
        let Some(key) = query_param(req, "key")? else {
            return Response::error("missing 'key' query parameter", 400);
        };
        if let Err(msg) = validate_kv_key(&key) {
            return Response::error(msg, 400);
        }
        self.ensure_kv_table()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlKvRow> = sql
            .exec(
                "SELECT key, value_json FROM kv_items WHERE key = ? LIMIT 1",
                vec![SqlStorageValue::from(key)],
            )?
            .to_array()?;
        let value = match rows.into_iter().next() {
            Some(row) => {
                let parsed: JsonValue = serde_json::from_str(&row.value_json).map_err(|err| {
                    worker::Error::RustError(format!("corrupt KV JSON value: {err}"))
                })?;
                Some(parsed)
            }
            None => None,
        };
        Response::from_json(&json!({ "found": value.is_some(), "value": value }))
    }

    async fn handle_kv_put(&self, req: &mut Request) -> Result<Response> {
        let body: KvPutRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        if let Err(msg) = validate_kv_key(&body.key) {
            return Response::error(msg, 400);
        }
        self.ensure_kv_table()?;
        let encoded = serde_json::to_string(&body.value)
            .map_err(|err| worker::Error::RustError(format!("failed to encode KV JSON: {err}")))?;
        let sql = self.state.storage().sql();
        sql.exec(
            "INSERT INTO kv_items (key, value_json) VALUES (?, ?)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            vec![
                SqlStorageValue::from(body.key),
                SqlStorageValue::from(encoded),
            ],
        )?;
        Response::from_json(&json!({ "ok": true }))
    }

    fn handle_kv_list(&self, req: &Request) -> Result<Response> {
        let prefix = query_param(req, "prefix")?.unwrap_or_default();
        if let Err(msg) = validate_kv_prefix(&prefix) {
            return Response::error(msg, 400);
        }
        self.ensure_kv_table()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlKvRow> = if prefix.is_empty() {
            sql.exec(
                "SELECT key, value_json FROM kv_items ORDER BY key ASC LIMIT ?",
                vec![SqlStorageValue::from(MAX_KV_LIST_LIMIT)],
            )?
            .to_array()?
        } else {
            let prefix_len = i64::try_from(prefix.chars().count()).unwrap_or(0);
            sql.exec(
                "SELECT key, value_json FROM kv_items WHERE substr(key, 1, ?) = ? ORDER BY key ASC LIMIT ?",
                vec![
                    SqlStorageValue::from(prefix_len),
                    SqlStorageValue::from(prefix),
                    SqlStorageValue::from(MAX_KV_LIST_LIMIT),
                ],
            )?
            .to_array()?
        };
        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let value: JsonValue = serde_json::from_str(&row.value_json)
                .map_err(|err| worker::Error::RustError(format!("corrupt KV JSON value: {err}")))?;
            items.push(KvListItem {
                key: row.key,
                value,
            });
        }
        Response::from_json(&json!({ "items": items }))
    }

    fn handle_kv_delete(&self, req: &Request) -> Result<Response> {
        let Some(key) = query_param(req, "key")? else {
            return Response::error("missing 'key' query parameter", 400);
        };
        if let Err(msg) = validate_kv_key(&key) {
            return Response::error(msg, 400);
        }
        self.ensure_kv_table()?;
        let sql = self.state.storage().sql();
        let cursor = sql.exec(
            "DELETE FROM kv_items WHERE key = ?",
            vec![SqlStorageValue::from(key)],
        )?;
        Response::from_json(&json!({ "deleted": cursor.rows_written() > 0 }))
    }

    fn handle_kv_delete_all(&self) -> Result<Response> {
        self.ensure_kv_table()?;
        let sql = self.state.storage().sql();
        sql.exec("DELETE FROM kv_items", None)?;
        Response::from_json(&json!({ "ok": true }))
    }

    async fn handle_artifact_put(&self, req: &mut Request) -> Result<Response> {
        let artifact: Artifact = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let encoded = serde_json::to_string(&artifact)
            .map_err(|err| worker::Error::RustError(format!("failed to encode artifact: {err}")))?;
        let sql = self.state.storage().sql();
        sql.exec(
            "INSERT INTO artifacts (slug, owner, json, created_at) VALUES (?, ?, ?, ?)
             ON CONFLICT(slug) DO UPDATE SET owner = excluded.owner, json = excluded.json, created_at = excluded.created_at",
            vec![
                SqlStorageValue::from(artifact.slug.as_str().to_string()),
                SqlStorageValue::from(artifact.owner),
                SqlStorageValue::from(encoded),
                SqlStorageValue::from(artifact.created_at),
            ],
        )?;
        Response::from_json(&json!({ "ok": true }))
    }

    fn handle_artifact_get(&self, req: &Request) -> Result<Response> {
        let Some(slug) = query_param(req, "slug")? else {
            return Response::error("missing 'slug' query parameter", 400);
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlArtifactRow> = sql
            .exec(
                "SELECT json FROM artifacts WHERE slug = ? LIMIT 1",
                vec![SqlStorageValue::from(slug)],
            )?
            .to_array()?;
        let artifact = match rows.into_iter().next() {
            Some(row) => {
                let parsed: Artifact = serde_json::from_str(&row.json).map_err(|err| {
                    worker::Error::RustError(format!("corrupt artifact JSON: {err}"))
                })?;
                Some(parsed)
            }
            None => None,
        };
        Response::from_json(&json!({ "artifact": artifact }))
    }

    fn handle_artifact_list(&self, req: &Request) -> Result<Response> {
        let owner = query_param(req, "owner")?;
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlArtifactRow> = if let Some(owner) = owner {
            sql.exec(
                "SELECT json FROM artifacts WHERE owner = ? ORDER BY slug ASC",
                vec![SqlStorageValue::from(owner)],
            )?
            .to_array()?
        } else {
            sql.exec("SELECT json FROM artifacts ORDER BY slug ASC", None)?
                .to_array()?
        };
        let mut artifacts = Vec::with_capacity(rows.len());
        for row in rows {
            let parsed: Artifact = serde_json::from_str(&row.json)
                .map_err(|err| worker::Error::RustError(format!("corrupt artifact JSON: {err}")))?;
            artifacts.push(parsed);
        }
        Response::from_json(&json!({ "artifacts": artifacts }))
    }

    fn handle_artifact_delete(&self, req: &Request) -> Result<Response> {
        let Some(slug) = query_param(req, "slug")? else {
            return Response::error("missing 'slug' query parameter", 400);
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        sql.exec(
            "DELETE FROM artifacts WHERE slug = ?",
            vec![SqlStorageValue::from(slug)],
        )?;
        Response::from_json(&json!({ "ok": true }))
    }

    async fn handle_member_put(&self, req: &mut Request) -> Result<Response> {
        let member: MemberRecord = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let scopes_json = serde_json::to_string(&member.scopes).map_err(|err| {
            worker::Error::RustError(format!("failed to encode member scopes: {err}"))
        })?;
        let sql = self.state.storage().sql();
        sql.exec(
            "INSERT INTO members (email, role, scopes_json, created_at) VALUES (?, ?, ?, ?)
             ON CONFLICT(email) DO UPDATE SET role = excluded.role, scopes_json = excluded.scopes_json, created_at = excluded.created_at",
            vec![
                SqlStorageValue::from(member.email.as_str().to_string()),
                SqlStorageValue::from(member.role),
                SqlStorageValue::from(scopes_json),
                SqlStorageValue::from(member.created_at),
            ],
        )?;
        Response::from_json(&json!({ "ok": true }))
    }

    fn handle_member_get(&self, req: &Request) -> Result<Response> {
        let Some(email) = query_param(req, "email")? else {
            return Response::error("missing 'email' query parameter", 400);
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlMemberRow> = sql
            .exec(
                "SELECT email, role, scopes_json, created_at FROM members WHERE email = ? LIMIT 1",
                vec![SqlStorageValue::from(email)],
            )?
            .to_array()?;
        let member = match rows.into_iter().next() {
            Some(row) => Some(decode_member_row(row)?),
            None => None,
        };
        Response::from_json(&json!({ "member": member }))
    }

    fn handle_member_list(&self) -> Result<Response> {
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlMemberRow> = sql
            .exec(
                "SELECT email, role, scopes_json, created_at FROM members ORDER BY email ASC",
                None,
            )?
            .to_array()?;
        let mut members = Vec::with_capacity(rows.len());
        for row in rows {
            members.push(decode_member_row(row)?);
        }
        Response::from_json(&json!({ "members": members }))
    }

    fn handle_member_delete(&self, req: &Request) -> Result<Response> {
        let Some(email) = query_param(req, "email")? else {
            return Response::error("missing 'email' query parameter", 400);
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let cursor = sql.exec(
            "DELETE FROM members WHERE email = ?",
            vec![SqlStorageValue::from(email)],
        )?;
        Response::from_json(&json!({ "deleted": cursor.rows_written() > 0 }))
    }

    fn handle_flag_get(&self, req: &Request) -> Result<Response> {
        let Some(key) = query_param(req, "key")? else {
            return Response::error("missing 'key' query parameter", 400);
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlFlagRow> = sql
            .exec(
                "SELECT value FROM sys_flags WHERE key = ? LIMIT 1",
                vec![SqlStorageValue::from(key)],
            )?
            .to_array()?;
        let value = rows.into_iter().next().map(|r| r.value);
        Response::from_json(&json!({ "value": value }))
    }

    async fn handle_flag_set(&self, req: &mut Request) -> Result<Response> {
        let body: SetFlagRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        sql.exec(
            "INSERT INTO sys_flags (key, value) VALUES (?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            vec![
                SqlStorageValue::from(body.key),
                SqlStorageValue::from(body.value),
            ],
        )?;
        Response::from_json(&json!({ "ok": true }))
    }

    fn prune_stale_tokens(&self, now_unix: i64) -> Result<()> {
        let cutoff = now_unix.saturating_sub(PRUNE_TOKEN_AGE_SECS);
        let sql = self.state.storage().sql();
        sql.exec(
            "DELETE FROM api_tokens
             WHERE (revoked_at IS NOT NULL AND revoked_at <= ?)
                OR (expires_at IS NOT NULL AND expires_at <= ?)",
            vec![SqlStorageValue::from(cutoff), SqlStorageValue::from(cutoff)],
        )?;
        Ok(())
    }

    async fn handle_auth_create_token(&self, req: &mut Request) -> Result<Response> {
        let body: AuthCreateTokenRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        self.prune_stale_tokens(body.record.created_at)?;
        let scopes_json = serde_json::to_string(&body.record.scopes).map_err(|err| {
            worker::Error::RustError(format!("failed to encode token scopes: {err}"))
        })?;
        let sql = self.state.storage().sql();
        sql.exec(
            "INSERT INTO api_tokens (id, token_hash, name, principal, scopes_json, created_at, expires_at, revoked_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                SqlStorageValue::from(body.record.id),
                SqlStorageValue::from(body.token_hash),
                SqlStorageValue::from(body.record.name),
                SqlStorageValue::from(body.record.principal),
                SqlStorageValue::from(scopes_json),
                SqlStorageValue::from(body.record.created_at),
                SqlStorageValue::from(body.record.expires_at),
                SqlStorageValue::from(body.record.revoked_at),
            ],
        )?;
        Response::from_json(&json!({ "ok": true }))
    }

    async fn handle_auth_lookup_token(&self, req: &mut Request) -> Result<Response> {
        let body: AuthLookupTokenRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlTokenRow> = sql
            .exec(
                "SELECT id, name, principal, scopes_json, created_at, expires_at, revoked_at
                 FROM api_tokens WHERE token_hash = ? LIMIT 1",
                vec![SqlStorageValue::from(body.token_hash)],
            )?
            .to_array()?;
        let record = match rows.into_iter().next() {
            Some(row) => Some(row.into_record()?),
            None => None,
        };
        Response::from_json(&json!({ "record": record }))
    }

    fn handle_auth_list_tokens(&self) -> Result<Response> {
        self.ensure_sys_tables()?;
        let now_unix = i64::try_from(Date::now().as_millis() / 1_000).unwrap_or(0);
        self.prune_stale_tokens(now_unix)?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlTokenRow> = sql
            .exec(
                "SELECT id, name, principal, scopes_json, created_at, expires_at, revoked_at
                 FROM api_tokens ORDER BY created_at DESC, id ASC LIMIT ?",
                vec![SqlStorageValue::from(MAX_AUTH_TOKENS_LIST)],
            )?
            .to_array()?;
        let mut tokens = Vec::with_capacity(rows.len());
        for row in rows {
            tokens.push(row.into_record()?);
        }
        Response::from_json(&json!({ "tokens": tokens }))
    }

    async fn handle_auth_revoke_token(&self, req: &mut Request) -> Result<Response> {
        let body: AuthRevokeTokenRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let cursor = sql.exec(
            "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            vec![
                SqlStorageValue::from(body.revoked_at),
                SqlStorageValue::from(body.id),
            ],
        )?;
        Response::from_json(&json!({ "revoked": cursor.rows_written() > 0 }))
    }

    async fn handle_auth_revoke_tokens_for_principal(&self, req: &mut Request) -> Result<Response> {
        let body: AuthRevokePrincipalTokensRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let cursor = sql.exec(
            "UPDATE api_tokens SET revoked_at = ? WHERE lower(principal) = lower(?) AND revoked_at IS NULL",
            vec![
                SqlStorageValue::from(body.revoked_at),
                SqlStorageValue::from(body.principal.clone()),
            ],
        )?;
        sql.exec(
            "DELETE FROM oauth_codes WHERE lower(principal) = lower(?)",
            vec![SqlStorageValue::from(body.principal.clone())],
        )?;
        sql.exec(
            "DELETE FROM passkeys WHERE lower(email) = lower(?)",
            vec![SqlStorageValue::from(body.principal.clone())],
        )?;
        sql.exec(
            "DELETE FROM webauthn_challenges WHERE email IS NOT NULL AND lower(email) = lower(?)",
            vec![SqlStorageValue::from(body.principal)],
        )?;
        let revoked = u64::try_from(cursor.rows_written()).unwrap_or(0);
        Response::from_json(&json!({ "revoked": revoked }))
    }

    async fn handle_auth_put_oauth_code(&self, req: &mut Request) -> Result<Response> {
        let code: OAuthCodeRecord = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let scopes_json = serde_json::to_string(&code.scopes).map_err(|err| {
            worker::Error::RustError(format!("failed to encode oauth scopes: {err}"))
        })?;
        let sql = self.state.storage().sql();
        sql.exec(
            "DELETE FROM oauth_codes WHERE expires_at <= ?",
            vec![SqlStorageValue::from(code.created_at)],
        )?;
        sql.exec(
            "INSERT INTO oauth_codes (code_hash, client_id, principal, scopes_json, redirect_uri, code_challenge, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                SqlStorageValue::from(code.code_hash),
                SqlStorageValue::from(code.client_id),
                SqlStorageValue::from(code.principal),
                SqlStorageValue::from(scopes_json),
                SqlStorageValue::from(code.redirect_uri),
                SqlStorageValue::from(code.code_challenge),
                SqlStorageValue::from(code.created_at),
                SqlStorageValue::from(code.expires_at),
            ],
        )?;
        Response::from_json(&json!({ "ok": true }))
    }

    async fn handle_auth_consume_oauth_code(&self, req: &mut Request) -> Result<Response> {
        let body: AuthConsumeOAuthCodeRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        // Synchronous SELECT + DELETE with no await between them guarantees atomic single-use burn.
        let rows: Vec<SqlOAuthCodeRow> = sql
            .exec(
                "SELECT code_hash, client_id, principal, scopes_json, redirect_uri, code_challenge, created_at, expires_at
                 FROM oauth_codes WHERE code_hash = ? LIMIT 1",
                vec![SqlStorageValue::from(body.code_hash.clone())],
            )?
            .to_array()?;
        sql.exec(
            "DELETE FROM oauth_codes WHERE code_hash = ?",
            vec![SqlStorageValue::from(body.code_hash)],
        )?;
        let record = match rows.into_iter().next() {
            Some(row) if row.expires_at > body.now_unix => Some(row.into_record()?),
            _ => None,
        };
        Response::from_json(&json!({ "record": record }))
    }

    async fn handle_auth_put_webauthn_challenge(&self, req: &mut Request) -> Result<Response> {
        let body: AuthPutWebAuthnChallengeRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        let Some(max_for_purpose) = webauthn_challenge_quota(&body.challenge.purpose) else {
            return Response::error("unsupported webauthn challenge purpose", 400);
        };
        let max_for_purpose_i64 = i64::try_from(max_for_purpose).unwrap_or(i64::MAX);
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        sql.exec(
            "DELETE FROM webauthn_challenges WHERE expires_at <= ?",
            vec![SqlStorageValue::from(body.now_unix)],
        )?;
        let existing_rows: Vec<SqlWebAuthnChallengeRow> = sql
            .exec(
                "SELECT challenge, email, purpose, expires_at
                 FROM webauthn_challenges WHERE challenge = ? LIMIT 1",
                vec![SqlStorageValue::from(body.challenge.challenge.clone())],
            )?
            .to_array()?;
        let already_exists_for_purpose = match existing_rows.first() {
            Some(existing) if existing.purpose != body.challenge.purpose => {
                return Response::error("challenge collides with a different purpose", 409);
            }
            Some(_) => true,
            None => false,
        };
        if !already_exists_for_purpose {
            let count_rows: Vec<SqlCountRow> = sql
                .exec(
                    "SELECT COUNT(*) AS count FROM webauthn_challenges WHERE purpose = ?",
                    vec![SqlStorageValue::from(body.challenge.purpose.clone())],
                )?
                .to_array()?;
            let current_count = count_rows.first().map_or(0, |row| row.count);
            if current_count >= max_for_purpose_i64 {
                let evict = current_count
                    .saturating_sub(max_for_purpose_i64)
                    .saturating_add(1);
                sql.exec(
                    "DELETE FROM webauthn_challenges WHERE challenge IN (
                        SELECT challenge FROM webauthn_challenges
                        WHERE purpose = ?
                        ORDER BY expires_at ASC, challenge ASC
                        LIMIT ?
                    )",
                    vec![
                        SqlStorageValue::from(body.challenge.purpose.clone()),
                        SqlStorageValue::from(evict),
                    ],
                )?;
            }
        }
        sql.exec(
            "INSERT INTO webauthn_challenges (challenge, email, purpose, expires_at)
             VALUES (?, ?, ?, ?)
             ON CONFLICT(challenge) DO UPDATE
             SET email = excluded.email, purpose = excluded.purpose, expires_at = excluded.expires_at
             WHERE webauthn_challenges.purpose = excluded.purpose",
            vec![
                SqlStorageValue::from(body.challenge.challenge),
                SqlStorageValue::from(body.challenge.email),
                SqlStorageValue::from(body.challenge.purpose),
                SqlStorageValue::from(body.challenge.expires_at),
            ],
        )?;
        Response::from_json(&json!({ "ok": true }))
    }

    async fn handle_auth_consume_webauthn_challenge(&self, req: &mut Request) -> Result<Response> {
        let body: AuthConsumeWebAuthnChallengeRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        // Synchronous SELECT + DELETE with no await between them guarantees atomic single-use burn.
        let rows: Vec<SqlWebAuthnChallengeRow> = sql
            .exec(
                "SELECT challenge, email, purpose, expires_at
                 FROM webauthn_challenges WHERE challenge = ? LIMIT 1",
                vec![SqlStorageValue::from(body.challenge.clone())],
            )?
            .to_array()?;
        sql.exec(
            "DELETE FROM webauthn_challenges WHERE challenge = ?",
            vec![SqlStorageValue::from(body.challenge)],
        )?;
        let record = match rows.into_iter().next() {
            Some(row) if row.expires_at > body.now_unix && row.purpose == body.expected_purpose => {
                Some(row.into_record())
            }
            _ => None,
        };
        Response::from_json(&json!({ "record": record }))
    }

    async fn handle_auth_check_rate_limit(&self, req: &mut Request) -> Result<Response> {
        let body: AuthCheckRateLimitRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        let bucket = body.bucket.trim().to_string();
        let key = body.key.trim().to_string();
        if bucket.is_empty() || key.is_empty() || body.limit == 0 || body.window_secs <= 0 {
            return Response::error("invalid rate limit parameters", 400);
        }
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let cutoff = body.now_unix.saturating_sub(body.window_secs);
        sql.exec(
            "DELETE FROM rate_limits WHERE bucket = ? AND window_start <= ?",
            vec![
                SqlStorageValue::from(bucket.clone()),
                SqlStorageValue::from(cutoff),
            ],
        )?;
        let rows: Vec<SqlRateLimitRow> = sql
            .exec(
                "SELECT count, window_start FROM rate_limits WHERE bucket = ? AND key = ? LIMIT 1",
                vec![
                    SqlStorageValue::from(bucket.clone()),
                    SqlStorageValue::from(key.clone()),
                ],
            )?
            .to_array()?;
        let limit_i64 = i64::from(body.limit);
        if let Some(row) = rows.into_iter().next() {
            if row.window_start.saturating_add(body.window_secs) > body.now_unix {
                if row.count >= limit_i64 {
                    let retry_after_secs = row
                        .window_start
                        .saturating_add(body.window_secs)
                        .saturating_sub(body.now_unix)
                        .max(1);
                    return Response::from_json(&RateLimitDecision::Limited {
                        retry_after_secs,
                    });
                }
                sql.exec(
                    "UPDATE rate_limits SET count = count + 1 WHERE bucket = ? AND key = ?",
                    vec![
                        SqlStorageValue::from(bucket),
                        SqlStorageValue::from(key),
                    ],
                )?;
                return Response::from_json(&RateLimitDecision::Allowed);
            }
            sql.exec(
                "UPDATE rate_limits SET count = 1, window_start = ? WHERE bucket = ? AND key = ?",
                vec![
                    SqlStorageValue::from(body.now_unix),
                    SqlStorageValue::from(bucket),
                    SqlStorageValue::from(key),
                ],
            )?;
            return Response::from_json(&RateLimitDecision::Allowed);
        }

        let count_rows: Vec<SqlCountRow> = sql
            .exec("SELECT COUNT(*) AS count FROM rate_limits", None)?
            .to_array()?;
        let current_count = count_rows.first().map_or(0, |row| row.count);
        if current_count >= MAX_RATE_LIMIT_ENTRIES {
            let evict = current_count
                .saturating_sub(MAX_RATE_LIMIT_ENTRIES)
                .saturating_add(1);
            sql.exec(
                "DELETE FROM rate_limits WHERE rowid IN (
                    SELECT rowid FROM rate_limits
                    ORDER BY window_start ASC, bucket ASC, key ASC
                    LIMIT ?
                )",
                vec![SqlStorageValue::from(evict)],
            )?;
        }
        sql.exec(
            "INSERT INTO rate_limits (bucket, key, count, window_start) VALUES (?, ?, 1, ?)",
            vec![
                SqlStorageValue::from(bucket),
                SqlStorageValue::from(key),
                SqlStorageValue::from(body.now_unix),
            ],
        )?;
        Response::from_json(&RateLimitDecision::Allowed)
    }

    async fn handle_auth_create_passkey(&self, req: &mut Request) -> Result<Response> {
        let record: PasskeyRecord = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let cursor = sql.exec(
            "INSERT OR IGNORE INTO passkeys (credential_id, email, pubkey_sec1_b64, sign_count, label, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
            vec![
                SqlStorageValue::from(record.credential_id),
                SqlStorageValue::from(record.email),
                SqlStorageValue::from(record.pubkey_sec1_b64),
                SqlStorageValue::from(i64::from(record.sign_count)),
                SqlStorageValue::from(record.label),
                SqlStorageValue::from(record.created_at),
            ],
        )?;
        Response::from_json(&json!({ "inserted": cursor.rows_written() > 0 }))
    }

    fn handle_auth_get_passkey(&self, req: &Request) -> Result<Response> {
        let Some(credential_id) = query_param(req, "credential_id")? else {
            return Response::error("missing 'credential_id' query parameter", 400);
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlPasskeyRow> = sql
            .exec(
                "SELECT credential_id, email, pubkey_sec1_b64, sign_count, label, created_at
                 FROM passkeys WHERE credential_id = ? LIMIT 1",
                vec![SqlStorageValue::from(credential_id)],
            )?
            .to_array()?;
        let record = match rows.into_iter().next() {
            Some(row) => Some(row.into_record()?),
            None => None,
        };
        Response::from_json(&json!({ "record": record }))
    }

    fn handle_auth_list_passkeys(&self, req: &Request) -> Result<Response> {
        let Some(email) = query_param(req, "email")? else {
            return Response::error("missing 'email' query parameter", 400);
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let rows: Vec<SqlPasskeyRow> = sql
            .exec(
                "SELECT credential_id, email, pubkey_sec1_b64, sign_count, label, created_at
                 FROM passkeys WHERE lower(email) = lower(?)
                 ORDER BY created_at DESC, credential_id ASC",
                vec![SqlStorageValue::from(email)],
            )?
            .to_array()?;
        let mut passkeys = Vec::with_capacity(rows.len());
        for row in rows {
            passkeys.push(row.into_record()?);
        }
        Response::from_json(&json!({ "passkeys": passkeys }))
    }

    async fn handle_auth_update_passkey_sign_count(&self, req: &mut Request) -> Result<Response> {
        let body: AuthUpdatePasskeySignCountRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        if body.sign_count == 0 {
            return Response::from_json(&json!({ "updated": false }));
        }
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        let count_i64 = i64::from(body.sign_count);
        let cursor = sql.exec(
            "UPDATE passkeys SET sign_count = ?
             WHERE credential_id = ? AND sign_count < ?",
            vec![
                SqlStorageValue::from(count_i64),
                SqlStorageValue::from(body.credential_id),
                SqlStorageValue::from(count_i64),
            ],
        )?;
        Response::from_json(&json!({ "updated": cursor.rows_written() > 0 }))
    }

    fn handle_auth_delete_passkey(&self, req: &Request) -> Result<Response> {
        let Some(credential_id) = query_param(req, "credential_id")? else {
            return Response::error("missing 'credential_id' query parameter", 400);
        };
        let Some(email) = query_param(req, "email")? else {
            return Response::error("missing 'email' query parameter", 400);
        };
        let allow_delete_last = match query_param(req, "allow_delete_last")?.as_deref() {
            Some("true") => true,
            Some("false") | None => false,
            Some(_) => return Response::error("invalid 'allow_delete_last' query parameter", 400),
        };
        self.ensure_sys_tables()?;
        let sql = self.state.storage().sql();
        // Synchronous ownership check + count check + DELETE guarantees atomic lockout protection.
        let owned_rows: Vec<SqlCountRow> = sql
            .exec(
                "SELECT COUNT(*) AS count FROM passkeys WHERE credential_id = ? AND lower(email) = lower(?)",
                vec![
                    SqlStorageValue::from(credential_id.clone()),
                    SqlStorageValue::from(email.clone()),
                ],
            )?
            .to_array()?;
        if owned_rows.first().map_or(0, |row| row.count) == 0 {
            return Response::from_json(&json!({ "outcome": DeletePasskeyOutcome::NotFound }));
        }
        if !allow_delete_last {
            let total_rows: Vec<SqlCountRow> = sql
                .exec(
                    "SELECT COUNT(*) AS count FROM passkeys WHERE lower(email) = lower(?)",
                    vec![SqlStorageValue::from(email.clone())],
                )?
                .to_array()?;
            if total_rows.first().map_or(0, |row| row.count) <= 1 {
                return Response::from_json(
                    &json!({ "outcome": DeletePasskeyOutcome::LastPasskeyBlocked }),
                );
            }
        }
        let cursor = sql.exec(
            "DELETE FROM passkeys WHERE credential_id = ? AND lower(email) = lower(?)",
            vec![
                SqlStorageValue::from(credential_id),
                SqlStorageValue::from(email),
            ],
        )?;
        let outcome = if cursor.rows_written() > 0 {
            DeletePasskeyOutcome::Deleted
        } else {
            DeletePasskeyOutcome::NotFound
        };
        Response::from_json(&json!({ "outcome": outcome }))
    }
}

fn decode_member_row(row: SqlMemberRow) -> Result<MemberRecord> {
    let email = Email::try_from(row.email)
        .map_err(|err| worker::Error::RustError(format!("corrupt member email: {err}")))?;
    let scopes: Vec<String> = serde_json::from_str(&row.scopes_json)
        .map_err(|err| worker::Error::RustError(format!("corrupt member scopes JSON: {err}")))?;
    Ok(MemberRecord {
        email,
        role: row.role,
        scopes,
        created_at: row.created_at,
    })
}
