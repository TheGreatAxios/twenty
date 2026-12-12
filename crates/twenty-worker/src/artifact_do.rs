use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use twenty_core::{OAuthCodeRecord, TokenRecord};
use worker::{
    durable_object, Date, DurableObject, Env, ListOptions, Method, Request, Response, Result,
    SqlStorageValue, State,
};

const INTERNAL_TOKEN_PREFIX: &str = "_tok:";
const KV_COUNT_KEY: &str = "_sys:kv:count";
const KV_PREFIX: &str = "kv:";
const MAX_AUTH_TOKENS_LIST: i64 = 200;
const MAX_COMPOSITE_KV_KEY_LEN: usize = 256;
const MAX_DELETE_BATCH: usize = 128;
const MAX_KV_BODY_BYTES: usize = 1_048_576;
const MAX_KV_LIST_LIMIT: usize = 1000;
const PRUNE_TOKEN_AGE_SECS: i64 = 30 * 24 * 60 * 60;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KvKeyedWriteRequest {
    key: String,
    value: JsonValue,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KvCappedWriteRequest {
    key: String,
    value: JsonValue,
    #[serde(default)]
    if_absent: bool,
    #[serde(default)]
    max_rows: Option<usize>,
}

#[derive(Debug, Serialize)]
struct KvListItem {
    key: String,
    value: JsonValue,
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

fn is_counted_kv_key(key: &str) -> bool {
    !key.starts_with(INTERNAL_TOKEN_PREFIX)
}

fn validate_composite_kv_key(key: &str) -> std::result::Result<(), &'static str> {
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

/// Per-slug Durable Object providing transactional KV storage.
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
            (Method::Get, "/kv/get") => self.handle_kv_get_query(&req).await,
            (Method::Post, "/kv/put") => self.handle_kv_put_body(&mut req).await,
            (Method::Post, "/kv/put-capped") => self.handle_kv_put_capped(&mut req).await,
            (Method::Get, "/kv/list") => self.handle_kv_list_prefix(&req).await,
            (Method::Delete, "/kv/delete") => self.handle_kv_delete_query(&req).await,
            (Method::Delete, "/kv/delete-all") => self.handle_kv_delete_all().await,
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
            _ => Response::error("not found", 404),
        }
    }
}

async fn read_json_body<T: DeserializeOwned>(
    req: &mut Request,
) -> Result<std::result::Result<T, Response>> {
    let raw = req.bytes().await?;
    if raw.len() > MAX_KV_BODY_BYTES {
        return Ok(Err(Response::error("KV payload exceeds 1 MiB limit", 413)?));
    }
    match serde_json::from_slice(&raw) {
        Ok(parsed) => Ok(Ok(parsed)),
        Err(err) => Ok(Err(Response::error(
            format!("invalid JSON body: {err}"),
            400,
        )?)),
    }
}

async fn storage_get_json(storage: &worker::Storage, full_key: &str) -> Result<Option<JsonValue>> {
    let Some(raw) = storage.get::<String>(full_key).await? else {
        return Ok(None);
    };
    let parsed: JsonValue = serde_json::from_str(&raw)
        .map_err(|err| worker::Error::RustError(format!("corrupt KV JSON value: {err}")))?;
    Ok(Some(parsed))
}

async fn storage_put_json(
    storage: &worker::Storage,
    full_key: &str,
    value: &JsonValue,
) -> Result<()> {
    let encoded = serde_json::to_string(value)
        .map_err(|err| worker::Error::RustError(format!("failed to encode KV JSON: {err}")))?;
    storage.put(full_key, encoded).await
}

async fn get_or_init_kv_count(storage: &worker::Storage) -> Result<u64> {
    if let Some(count) = storage.get::<u64>(KV_COUNT_KEY).await? {
        return Ok(count);
    }
    let entries = storage
        .list_with_options(ListOptions::new().prefix(KV_PREFIX))
        .await?;
    let mut count = 0_u64;
    for js_key in entries.keys().into_iter().flatten() {
        if let Some(raw) = js_key.as_string() {
            if let Some(stripped) = raw.strip_prefix(KV_PREFIX) {
                if is_counted_kv_key(stripped) {
                    count = count.saturating_add(1);
                }
            }
        }
    }
    storage.put(KV_COUNT_KEY, count).await?;
    Ok(count)
}

async fn increment_kv_count_if_present(storage: &worker::Storage) -> Result<()> {
    if let Some(count) = storage.get::<u64>(KV_COUNT_KEY).await? {
        storage.put(KV_COUNT_KEY, count.saturating_add(1)).await?;
    }
    Ok(())
}

async fn decrement_kv_count_if_present(storage: &worker::Storage) -> Result<()> {
    if let Some(count) = storage.get::<u64>(KV_COUNT_KEY).await? {
        storage.put(KV_COUNT_KEY, count.saturating_sub(1)).await?;
    }
    Ok(())
}

impl ArtifactDO {
    async fn handle_kv_get_query(&self, req: &Request) -> Result<Response> {
        let Some(key) = query_param(req, "key")? else {
            return Response::error("missing 'key' query parameter", 400);
        };
        if let Err(msg) = validate_composite_kv_key(&key) {
            return Response::error(msg, 400);
        }
        let storage = self.state.storage();
        let full_key = format!("{KV_PREFIX}{key}");
        let value = storage_get_json(&storage, &full_key).await?;
        Response::from_json(&json!({
            "found": value.is_some(),
            "value": value,
        }))
    }

    async fn handle_kv_put_body(&self, req: &mut Request) -> Result<Response> {
        let body: KvKeyedWriteRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        if let Err(msg) = validate_composite_kv_key(&body.key) {
            return Response::error(msg, 400);
        }
        let storage = self.state.storage();
        let full_key = format!("{KV_PREFIX}{}", body.key);
        let exists = storage.get::<String>(&full_key).await?.is_some();
        storage_put_json(&storage, &full_key, &body.value).await?;
        if !exists && is_counted_kv_key(&body.key) {
            increment_kv_count_if_present(&storage).await?;
        }
        Response::from_json(&json!({ "ok": true }))
    }

    async fn handle_kv_put_capped(&self, req: &mut Request) -> Result<Response> {
        let body: KvCappedWriteRequest = match read_json_body(req).await? {
            Ok(parsed) => parsed,
            Err(resp) => return Ok(resp),
        };
        if let Err(msg) = validate_composite_kv_key(&body.key) {
            return Response::error(msg, 400);
        }
        let storage = self.state.storage();
        let full_key = format!("{KV_PREFIX}{}", body.key);
        let exists = storage.get::<String>(&full_key).await?.is_some();
        if exists && body.if_absent {
            return Response::from_json(&json!({ "outcome": "already_exists" }));
        }
        if exists {
            storage_put_json(&storage, &full_key, &body.value).await?;
        } else if is_counted_kv_key(&body.key) {
            let count = get_or_init_kv_count(&storage).await?;
            if let Some(limit) = body.max_rows {
                if usize::try_from(count).unwrap_or(usize::MAX) >= limit {
                    return Response::from_json(&json!({ "outcome": "limit_exceeded" }));
                }
            }
            storage_put_json(&storage, &full_key, &body.value).await?;
            storage.put(KV_COUNT_KEY, count.saturating_add(1)).await?;
        } else {
            storage_put_json(&storage, &full_key, &body.value).await?;
        }
        Response::from_json(&json!({ "outcome": "written" }))
    }

    async fn handle_kv_list_prefix(&self, req: &Request) -> Result<Response> {
        let prefix = query_param(req, "prefix")?.unwrap_or_default();
        if let Err(msg) = validate_kv_prefix(&prefix) {
            return Response::error(msg, 400);
        }
        let storage = self.state.storage();
        let full_prefix = format!("{KV_PREFIX}{prefix}");
        let entries = storage
            .list_with_options(
                ListOptions::new()
                    .prefix(&full_prefix)
                    .limit(MAX_KV_LIST_LIMIT),
            )
            .await?;
        let mut items = Vec::new();
        for entry in entries.entries().into_iter().flatten() {
            let pair = worker::js_sys::Array::from(&entry);
            let Some(raw_key) = pair.get(0).as_string() else {
                continue;
            };
            let Some(stripped) = raw_key.strip_prefix(KV_PREFIX) else {
                continue;
            };
            let Some(raw_val) = pair.get(1).as_string() else {
                continue;
            };
            let value: JsonValue = serde_json::from_str(&raw_val)
                .map_err(|err| worker::Error::RustError(format!("corrupt KV JSON value: {err}")))?;
            items.push(KvListItem {
                key: stripped.to_string(),
                value,
            });
        }
        items.sort_by(|a, b| a.key.cmp(&b.key));
        Response::from_json(&json!({ "items": items }))
    }

    async fn handle_kv_delete_query(&self, req: &Request) -> Result<Response> {
        let Some(key) = query_param(req, "key")? else {
            return Response::error("missing 'key' query parameter", 400);
        };
        if let Err(msg) = validate_composite_kv_key(&key) {
            return Response::error(msg, 400);
        }
        let storage = self.state.storage();
        let full_key = format!("{KV_PREFIX}{key}");
        let deleted = storage.delete(&full_key).await?;
        if deleted && is_counted_kv_key(&key) {
            decrement_kv_count_if_present(&storage).await?;
        }
        Response::from_json(&json!({ "deleted": deleted }))
    }

    async fn handle_kv_delete_all(&self) -> Result<Response> {
        let storage = self.state.storage();
        let entries = storage
            .list_with_options(ListOptions::new().prefix(KV_PREFIX))
            .await?;
        let mut keys = Vec::new();
        for js_key in entries.keys().into_iter().flatten() {
            if let Some(raw) = js_key.as_string() {
                keys.push(raw);
            }
        }
        for chunk in keys.chunks(MAX_DELETE_BATCH) {
            storage.delete_multiple(chunk.to_vec()).await?;
        }
        storage.put(KV_COUNT_KEY, 0_u64).await?;
        Response::from_json(&json!({ "ok": true }))
    }

    fn ensure_auth_tables(&self) -> Result<()> {
        let sql = self.state.storage().sql();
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
        Ok(())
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
        self.ensure_auth_tables()?;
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
        self.ensure_auth_tables()?;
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
        self.ensure_auth_tables()?;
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
        self.ensure_auth_tables()?;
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
        self.ensure_auth_tables()?;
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
        self.ensure_auth_tables()?;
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
        self.ensure_auth_tables()?;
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
}
