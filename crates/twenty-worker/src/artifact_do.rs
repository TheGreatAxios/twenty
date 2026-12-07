use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};
use worker::{
    durable_object, DurableObject, Env, ListOptions, Method, Request, Response, Result, State,
};

const INTERNAL_TOKEN_PREFIX: &str = "_tok:";
const KV_COUNT_KEY: &str = "_sys:kv:count";
const KV_PREFIX: &str = "kv:";
const MAX_COMPOSITE_KV_KEY_LEN: usize = 256;
const MAX_DELETE_BATCH: usize = 128;
const MAX_KV_BODY_BYTES: usize = 1_048_576;
const MAX_KV_LIST_LIMIT: usize = 1000;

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
}
