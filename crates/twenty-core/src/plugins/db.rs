use std::collections::BTreeMap;
use std::fmt;

use crate::{
    constant_time_secret_eq, generate_capability_token, sha256_hex, DynKvStore, Error,
    KvWriteOutcome, Plugin, PluginContext, PublishRequest, Slug,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};

use super::util::{
    decode_json_body, encode_json_response, is_owner, parse_max_bytes_from_policy,
    policy_max_mb_f64,
};

pub(crate) const DB_PLUGIN_ID: &str = "db";
const DEFAULT_DB_MAX_MB: u64 = 5;
const MAX_IDENT_LEN: usize = 64;

/// Slug-scoped JSON key-value document plugin backed by [`crate::KvStore`].
#[derive(Clone)]
pub struct DbPlugin {
    store: DynKvStore,
}

impl fmt::Debug for DbPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbPlugin").finish_non_exhaustive()
    }
}

impl DbPlugin {
    pub fn new(store: DynKvStore) -> Self {
        Self { store }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CollectionMode {
    ReadWrite,
    PublicRead,
    AppendOnly,
    PublicAppend,
    TokenOwned,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawDbPolicy {
    collections: Option<BTreeMap<String, CollectionMode>>,
    token_collections: Option<BTreeMap<String, String>>,
    max_rows: Option<u64>,
    #[serde(rename = "max_mb")]
    _max_mb: Option<JsonValue>,
    #[serde(rename = "allow")]
    _allow: Option<JsonValue>,
    #[serde(rename = "exports")]
    _exports: Option<JsonValue>,
}

#[derive(Debug, Default)]
struct DbPolicy {
    collections: BTreeMap<String, CollectionMode>,
    token_collections: BTreeMap<String, String>,
    max_rows: Option<usize>,
}

impl DbPolicy {
    fn mode_for(&self, collection: &str) -> CollectionMode {
        self.collections
            .get(collection)
            .copied()
            .unwrap_or(CollectionMode::ReadWrite)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DbPutRequest {
    collection: String,
    key: String,
    value: JsonValue,
    #[serde(default)]
    write_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DbKeyRequest {
    collection: String,
    key: String,
    #[serde(default)]
    write_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DbListRequest {
    collection: String,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    write_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CollectionItem {
    pub(crate) key: String,
    pub(crate) value: JsonValue,
}

pub(crate) fn validate_identifier(label: &str, value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > MAX_IDENT_LEN {
        return Err(Error::InvalidInput(format!(
            "{label} length must be between 1 and {MAX_IDENT_LEN} characters"
        )));
    }
    if value == "." || value == ".." || value.contains("..") {
        return Err(Error::InvalidInput(format!(
            "{label} must not contain '..'"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidInput(format!(
            "{label} must contain only ASCII letters, digits, '-', '_', or '.'"
        )));
    }
    Ok(())
}

pub(crate) async fn list_collection_items(
    store: &DynKvStore,
    slug: &str,
    collection: &str,
    prefix: Option<&str>,
) -> Result<Vec<CollectionItem>, Error> {
    let collection_prefix = format!("{collection}/");
    let list_prefix = match prefix {
        Some(p) => format!("{collection_prefix}{p}"),
        None => collection_prefix.clone(),
    };
    let rows = store.kv_list(slug, &list_prefix).await?;
    Ok(rows
        .into_iter()
        .filter_map(|(stored_key, value)| {
            stored_key
                .strip_prefix(&collection_prefix)
                .map(|key| CollectionItem {
                    key: key.to_string(),
                    value,
                })
        })
        .collect())
}

fn parse_db_policy(policy: &JsonValue) -> Result<DbPolicy, Error> {
    let raw: RawDbPolicy = serde_json::from_value(policy.clone())
        .map_err(|err| Error::InvalidInput(format!("invalid db grant policy: {err}")))?;
    let collections = raw.collections.unwrap_or_default();
    for name in collections.keys() {
        validate_identifier("collection", name)?;
    }
    let token_collections = raw.token_collections.unwrap_or_default();
    for (child, owner) in &token_collections {
        validate_identifier("collection", child)?;
        validate_identifier("collection", owner)?;
        if collections.get(owner) != Some(&CollectionMode::TokenOwned) {
            return Err(Error::InvalidInput(format!(
                "db token_collections['{child}'] owner '{owner}' must have mode 'token_owned'"
            )));
        }
    }
    let max_rows =
        match raw.max_rows {
            None => None,
            Some(0) => {
                return Err(Error::InvalidInput(
                    "db max_rows must be at least 1".to_string(),
                ));
            }
            Some(count) => Some(usize::try_from(count).map_err(|_| {
                Error::InvalidInput("db max_rows exceeds platform limit".to_string())
            })?),
        };
    Ok(DbPolicy {
        collections,
        token_collections,
        max_rows,
    })
}

fn row_limit_exceeded(max_rows: Option<usize>) -> Error {
    let max = u64::try_from(max_rows.unwrap_or(0)).unwrap_or(u64::MAX);
    Error::PayloadTooLarge {
        size: max.saturating_add(1),
        max,
    }
}

fn composite_key(collection: &str, key: &str) -> Result<String, Error> {
    validate_identifier("collection", collection)?;
    validate_identifier("key", key)?;
    Ok(format!("{collection}/{key}"))
}

fn token_storage_key(collection: &str, key: &str) -> String {
    format!("_tok:{collection}:{key}")
}

fn owner_key_segment(value: &str) -> Option<&str> {
    let seg = value.split('.').next().unwrap_or(value);
    if seg.is_empty() {
        None
    } else {
        Some(seg)
    }
}

enum AppendOnlyScope<'a> {
    Key(&'a str),
    Prefix(Option<&'a str>),
}

impl DbPlugin {
    async fn verify_write_token(
        &self,
        slug: &str,
        collection: &str,
        key: &str,
        provided: Option<&str>,
    ) -> Result<bool, Error> {
        let Some(token) = provided else {
            return Ok(false);
        };
        let Some(stored) = self
            .store
            .kv_get(slug, &token_storage_key(collection, key))
            .await?
        else {
            return Ok(false);
        };
        let Some(stored_hash) = stored.as_str() else {
            return Ok(false);
        };
        Ok(constant_time_secret_eq(
            &sha256_hex(token.as_bytes()),
            stored_hash,
        ))
    }

    async fn authorize_append_only_read(
        &self,
        ctx: &PluginContext,
        policy: &DbPolicy,
        collection: &str,
        scope: AppendOnlyScope<'_>,
        write_token: Option<&str>,
    ) -> Result<(), Error> {
        let Some(owner_col) = policy.token_collections.get(collection) else {
            return Err(Error::Forbidden(format!(
                "collection '{collection}' is append-only for non-owner callers"
            )));
        };
        let owner_key = match scope {
            AppendOnlyScope::Key(key) => owner_key_segment(key),
            AppendOnlyScope::Prefix(prefix) => {
                let Some(prefix) = prefix else {
                    return Err(Error::Forbidden(format!(
                        "collection '{collection}' is append-only for non-owner callers"
                    )));
                };
                let Some((owner_key, _)) = prefix.split_once('.') else {
                    return Err(Error::Forbidden(format!(
                        "collection '{collection}' list prefix must include '.' delimiter"
                    )));
                };
                if owner_key.is_empty() {
                    None
                } else {
                    Some(owner_key)
                }
            }
        };
        if let Some(owner_key) = owner_key {
            if self
                .verify_write_token(ctx.slug.as_str(), owner_col, owner_key, write_token)
                .await?
            {
                return Ok(());
            }
        }
        Err(Error::Forbidden(format!(
            "collection '{collection}' is append-only for non-owner callers"
        )))
    }

    async fn write_kv_capped(
        &self,
        ctx: &PluginContext,
        full_key: &str,
        req: &DbPutRequest,
        if_absent: bool,
        max_rows: Option<usize>,
    ) -> Result<(), Error> {
        match self
            .store
            .kv_set_capped(ctx.slug.as_str(), full_key, &req.value, if_absent, max_rows)
            .await?
        {
            KvWriteOutcome::Written => Ok(()),
            KvWriteOutcome::AlreadyExists => Err(Error::Forbidden(format!(
                "collection '{}' does not allow overwriting existing entries",
                req.collection
            ))),
            KvWriteOutcome::LimitExceeded => Err(row_limit_exceeded(max_rows)),
        }
    }

    async fn mint_and_store_token(
        &self,
        ctx: &PluginContext,
        collection: &str,
        key: &str,
    ) -> Result<String, Error> {
        let write_token = generate_capability_token()?;
        let token_hash = sha256_hex(write_token.as_bytes());
        self.store
            .kv_set(
                ctx.slug.as_str(),
                &token_storage_key(collection, key),
                &json!(token_hash),
            )
            .await?;
        Ok(write_token)
    }

    async fn handle_put(
        &self,
        ctx: &PluginContext,
        policy: &DbPolicy,
        is_owner: bool,
        req: DbPutRequest,
    ) -> Result<Vec<u8>, Error> {
        let full_key = composite_key(&req.collection, &req.key)?;
        let max_bytes = parse_max_bytes_from_policy(&ctx.grant_policy, DEFAULT_DB_MAX_MB)?;
        let encoded = serde_json::to_vec(&req.value)
            .map_err(|err| Error::InvalidInput(format!("failed to serialize db value: {err}")))?;
        if encoded.len() > max_bytes {
            let size = u64::try_from(encoded.len()).unwrap_or(u64::MAX);
            let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
            return Err(Error::PayloadTooLarge { size, max });
        }

        match policy.mode_for(&req.collection) {
            CollectionMode::ReadWrite => {
                self.write_kv_capped(ctx, &full_key, &req, false, policy.max_rows)
                    .await?;
            }
            CollectionMode::PublicRead => {
                if !is_owner {
                    return Err(Error::Forbidden(format!(
                        "collection '{}' is read-only for non-owner callers",
                        req.collection
                    )));
                }
                self.write_kv_capped(ctx, &full_key, &req, false, policy.max_rows)
                    .await?;
            }
            CollectionMode::AppendOnly | CollectionMode::PublicAppend => {
                self.write_kv_capped(ctx, &full_key, &req, !is_owner, policy.max_rows)
                    .await?;
            }
            CollectionMode::TokenOwned => {
                return self
                    .handle_token_owned_put(ctx, policy, is_owner, &full_key, req)
                    .await;
            }
        }

        encode_json_response(&json!({
            "ok": true,
            "collection": req.collection,
            "key": req.key,
        }))
    }

    async fn handle_token_owned_put(
        &self,
        ctx: &PluginContext,
        policy: &DbPolicy,
        is_owner: bool,
        full_key: &str,
        req: DbPutRequest,
    ) -> Result<Vec<u8>, Error> {
        if req.write_token.is_some() {
            let valid = self
                .verify_write_token(
                    ctx.slug.as_str(),
                    &req.collection,
                    &req.key,
                    req.write_token.as_deref(),
                )
                .await?;
            if !valid && !is_owner {
                return Err(Error::Forbidden(format!(
                    "invalid write_token for '{}/{}'",
                    req.collection, req.key
                )));
            }
            self.write_kv_capped(ctx, full_key, &req, false, policy.max_rows)
                .await?;
            return encode_json_response(&json!({
                "ok": true,
                "collection": req.collection,
                "key": req.key,
            }));
        }

        match self
            .store
            .kv_set_capped(
                ctx.slug.as_str(),
                full_key,
                &req.value,
                true,
                policy.max_rows,
            )
            .await?
        {
            KvWriteOutcome::Written => {
                let write_token = self
                    .mint_and_store_token(ctx, &req.collection, &req.key)
                    .await?;
                encode_json_response(&json!({
                    "ok": true,
                    "collection": req.collection,
                    "key": req.key,
                    "write_token": write_token,
                }))
            }
            KvWriteOutcome::AlreadyExists => {
                if !is_owner {
                    return Err(Error::Forbidden(format!(
                        "collection '{}' requires a valid write_token to overwrite existing entries",
                        req.collection
                    )));
                }
                self.write_kv_capped(ctx, full_key, &req, false, policy.max_rows)
                    .await?;
                encode_json_response(&json!({
                    "ok": true,
                    "collection": req.collection,
                    "key": req.key,
                }))
            }
            KvWriteOutcome::LimitExceeded => Err(row_limit_exceeded(policy.max_rows)),
        }
    }

    async fn handle_get(
        &self,
        ctx: &PluginContext,
        policy: &DbPolicy,
        is_owner: bool,
        req: DbKeyRequest,
    ) -> Result<Vec<u8>, Error> {
        let full_key = composite_key(&req.collection, &req.key)?;
        if !is_owner && policy.mode_for(&req.collection) == CollectionMode::AppendOnly {
            self.authorize_append_only_read(
                ctx,
                policy,
                &req.collection,
                AppendOnlyScope::Key(&req.key),
                req.write_token.as_deref(),
            )
            .await?;
        }
        let value = self.store.kv_get(ctx.slug.as_str(), &full_key).await?;
        encode_json_response(&json!({
            "found": value.is_some(),
            "value": value,
        }))
    }

    async fn handle_list(
        &self,
        ctx: &PluginContext,
        policy: &DbPolicy,
        is_owner: bool,
        req: DbListRequest,
    ) -> Result<Vec<u8>, Error> {
        validate_identifier("collection", &req.collection)?;
        let prefix_filter = req.prefix.as_deref().filter(|p| !p.is_empty());
        if let Some(p) = prefix_filter {
            validate_identifier("prefix", p)?;
        }
        if !is_owner && policy.mode_for(&req.collection) == CollectionMode::AppendOnly {
            self.authorize_append_only_read(
                ctx,
                policy,
                &req.collection,
                AppendOnlyScope::Prefix(prefix_filter),
                req.write_token.as_deref(),
            )
            .await?;
        }
        let items = list_collection_items(
            &self.store,
            ctx.slug.as_str(),
            &req.collection,
            prefix_filter,
        )
        .await?;
        encode_json_response(&json!({ "items": items }))
    }

    async fn handle_delete(
        &self,
        ctx: &PluginContext,
        policy: &DbPolicy,
        is_owner: bool,
        req: DbKeyRequest,
    ) -> Result<Vec<u8>, Error> {
        let full_key = composite_key(&req.collection, &req.key)?;
        let mode = policy.mode_for(&req.collection);
        match mode {
            CollectionMode::ReadWrite => {}
            CollectionMode::PublicRead
            | CollectionMode::AppendOnly
            | CollectionMode::PublicAppend => {
                if !is_owner {
                    return Err(Error::Forbidden(format!(
                        "collection '{}' does not allow non-owner deletes",
                        req.collection
                    )));
                }
            }
            CollectionMode::TokenOwned => {
                if !is_owner {
                    let valid = self
                        .verify_write_token(
                            ctx.slug.as_str(),
                            &req.collection,
                            &req.key,
                            req.write_token.as_deref(),
                        )
                        .await?;
                    if !valid {
                        return Err(Error::Forbidden(format!(
                            "collection '{}' requires a valid write_token to delete",
                            req.collection
                        )));
                    }
                }
            }
        }
        let deleted = self.store.kv_delete(ctx.slug.as_str(), &full_key).await?;
        if mode == CollectionMode::TokenOwned {
            let _ = self
                .store
                .kv_delete(
                    ctx.slug.as_str(),
                    &token_storage_key(&req.collection, &req.key),
                )
                .await?;
        }
        encode_json_response(&json!({ "deleted": deleted }))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for DbPlugin {
    fn id(&self) -> &'static str {
        DB_PLUGIN_ID
    }

    async fn before_publish(&self, req: &mut PublishRequest) -> Result<(), Error> {
        if let Some(policy) = req.grants.get(DB_PLUGIN_ID) {
            parse_max_bytes_from_policy(policy, DEFAULT_DB_MAX_MB)?;
            parse_db_policy(policy)?;
        }
        Ok(())
    }

    async fn on_delete(&self, slug: &Slug) -> Result<(), Error> {
        self.store.kv_delete_slug(slug.as_str()).await
    }

    fn capabilities_schema(&self, policy: &JsonValue) -> JsonValue {
        let max_mb = policy_max_mb_f64(policy, DEFAULT_DB_MAX_MB);
        let parsed = parse_db_policy(policy).unwrap_or_default();
        json!({
            "max_mb": max_mb,
            "collections": parsed.collections,
            "token_collections": parsed.token_collections,
            "max_rows": parsed.max_rows,
            "policy": {
                "max_mb": "number?",
                "collections": "Record<string, 'read_write' | 'public_read' | 'append_only' | 'public_append' | 'token_owned'>?",
                "token_collections": "Record<string, string>?",
                "max_rows": "integer?"
            },
            "methods": {
                "put": {
                    "description": "Stores a JSON value under a collection and key scoped to the artifact slug.",
                    "input": { "collection": "string", "key": "string", "value": "any", "write_token": "string?" }
                },
                "get": {
                    "description": "Reads a JSON value by collection and key scoped to the artifact slug.",
                    "input": { "collection": "string", "key": "string", "write_token": "string?" }
                },
                "list": {
                    "description": "Lists key-value items in a collection scoped to the artifact slug, optionally filtered by key prefix.",
                    "input": { "collection": "string", "prefix": "string?", "write_token": "string?" }
                },
                "delete": {
                    "description": "Deletes a key from a collection scoped to the artifact slug.",
                    "input": { "collection": "string", "key": "string", "write_token": "string?" }
                }
            }
        })
    }

    async fn handle(
        &self,
        ctx: PluginContext,
        method: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let policy = parse_db_policy(&ctx.grant_policy)?;
        let caller_is_owner = is_owner(&ctx);
        match method {
            "put" => {
                let req: DbPutRequest = decode_json_body(body)?;
                self.handle_put(&ctx, &policy, caller_is_owner, req).await
            }
            "get" => {
                let req: DbKeyRequest = decode_json_body(body)?;
                self.handle_get(&ctx, &policy, caller_is_owner, req).await
            }
            "list" => {
                let req: DbListRequest = decode_json_body(body)?;
                self.handle_list(&ctx, &policy, caller_is_owner, req).await
            }
            "delete" => {
                let req: DbKeyRequest = decode_json_body(body)?;
                self.handle_delete(&ctx, &policy, caller_is_owner, req)
                    .await
            }
            _ => Err(Error::NotFound(format!(
                "unknown method '{method}' on plugin '{DB_PLUGIN_ID}'"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::{CallerKind, InMemoryKvStore, KvStore, Slug};

    use super::*;

    fn ctx(slug: &str, policy: JsonValue) -> PluginContext {
        PluginContext {
            slug: Slug::try_from(slug).expect("slug"),
            owner: "owner@example.com".to_string(),
            principal: None,
            caller: CallerKind::Viewer,
            grant_policy: policy,
        }
    }

    #[tokio::test]
    async fn slug_isolation_crud_and_size_cap() {
        let store: DynKvStore = Arc::new(InMemoryKvStore::new());
        let plugin = DbPlugin::new(store);

        let put_body = serde_json::to_vec(&json!({
            "collection": "notes",
            "key": "item-1",
            "value": { "title": "alpha" }
        }))
        .expect("put body");
        plugin
            .handle(ctx("slug-a", json!({})), "put", &put_body)
            .await
            .expect("put slug-a");

        let get_body =
            serde_json::to_vec(&json!({ "collection": "notes", "key": "item-1" })).expect("get");
        let slug_b_get: JsonValue = serde_json::from_slice(
            &plugin
                .handle(ctx("slug-b", json!({})), "get", &get_body)
                .await
                .expect("get slug-b"),
        )
        .expect("json");
        assert_eq!(slug_b_get, json!({ "found": false, "value": null }));

        let list_body = serde_json::to_vec(&json!({ "collection": "notes" })).expect("list");
        let slug_b_list: JsonValue = serde_json::from_slice(
            &plugin
                .handle(ctx("slug-b", json!({})), "list", &list_body)
                .await
                .expect("list slug-b"),
        )
        .expect("json");
        assert_eq!(slug_b_list, json!({ "items": [] }));

        let slug_a_get: JsonValue = serde_json::from_slice(
            &plugin
                .handle(ctx("slug-a", json!({})), "get", &get_body)
                .await
                .expect("get slug-a"),
        )
        .expect("json");
        assert_eq!(
            slug_a_get,
            json!({ "found": true, "value": { "title": "alpha" } })
        );

        let alpha_list: JsonValue = serde_json::from_slice(
            &plugin
                .handle(ctx("slug-a", json!({})), "list", &list_body)
                .await
                .expect("list slug-a"),
        )
        .expect("json");
        assert_eq!(
            alpha_list,
            json!({ "items": [{ "key": "item-1", "value": { "title": "alpha" } }] })
        );

        let deleted: JsonValue = serde_json::from_slice(
            &plugin
                .handle(ctx("slug-a", json!({})), "delete", &get_body)
                .await
                .expect("delete slug-a"),
        )
        .expect("json");
        assert_eq!(deleted, json!({ "deleted": true }));

        let big_string = "x".repeat(2048);
        let big_put = serde_json::to_vec(&json!({
            "collection": "notes",
            "key": "too-big",
            "value": big_string
        }))
        .expect("big put");
        let err = plugin
            .handle(ctx("slug-a", json!({ "max_mb": 0.001 })), "put", &big_put)
            .await
            .expect_err("expected payload too large");
        assert_eq!(err.status_code(), 413);

        let bad_key = serde_json::to_vec(&json!({
            "collection": "bad/col",
            "key": "item-1"
        }))
        .expect("bad");
        assert!(matches!(
            plugin
                .handle(ctx("slug-a", json!({})), "get", &bad_key)
                .await,
            Err(Error::InvalidInput(_))
        ));
    }

    #[tokio::test]
    async fn before_publish_validates_policy_and_on_delete_wipes_slug_kv_rows() {
        use crate::Visibility;
        use std::collections::BTreeMap;

        let store = Arc::new(InMemoryKvStore::new());
        let plugin = DbPlugin::new(store.clone());

        let mut grants = BTreeMap::new();
        grants.insert(DB_PLUGIN_ID.to_string(), json!({ "max_mb": -1 }));
        let mut bad_req = PublishRequest {
            slug: Slug::try_from("slug-a").expect("slug"),
            visibility: Visibility::Public,
            grants,
            assets: Vec::new(),
        };
        let err = plugin
            .before_publish(&mut bad_req)
            .await
            .expect_err("invalid db max_mb must fail at publish time");
        assert_eq!(err.status_code(), 400);

        store
            .kv_set("slug-a", "notes/k1", &json!({ "v": 1 }))
            .await
            .expect("kv a");
        store
            .kv_set("slug-b", "notes/k1", &json!({ "v": 2 }))
            .await
            .expect("kv b");

        plugin
            .on_delete(&Slug::try_from("slug-a").expect("slug"))
            .await
            .expect("on_delete");

        assert_eq!(
            store.kv_get("slug-a", "notes/k1").await.expect("get a"),
            None
        );
        assert_eq!(
            store.kv_get("slug-b", "notes/k1").await.expect("get b"),
            Some(json!({ "v": 2 }))
        );
    }

    async fn call_json(
        plugin: &DbPlugin,
        ctx: PluginContext,
        method: &str,
        body: &[u8],
    ) -> JsonValue {
        let bytes = plugin.handle(ctx, method, body).await.expect(method);
        serde_json::from_slice(&bytes).expect("json")
    }

    #[tokio::test]
    async fn append_only_restricts_public_reads_deletes_and_overwrites() {
        use crate::{Principal, Visibility};
        use std::collections::BTreeMap;

        let store: DynKvStore = Arc::new(InMemoryKvStore::new());
        let plugin = DbPlugin::new(store);
        let policy = json!({ "collections": { "leads": "append_only" } });

        let mut bad_req = PublishRequest {
            slug: Slug::try_from("slug-a").expect("slug"),
            visibility: Visibility::Public,
            grants: BTreeMap::from([(
                DB_PLUGIN_ID.to_string(),
                json!({ "append_only": ["leads"] }),
            )]),
            assets: Vec::new(),
        };
        let bad_err = plugin
            .before_publish(&mut bad_req)
            .await
            .expect_err("legacy append_only field must fail");
        assert_eq!(bad_err.status_code(), 400);
        let caps = plugin.capabilities_schema(&policy);
        assert!(caps.get("append_only").is_none());
        assert_eq!(
            caps.get("collections"),
            Some(&json!({ "leads": "append_only" }))
        );

        let body = |v: JsonValue| serde_json::to_vec(&v).expect("json body");
        let lead_put = body(
            json!({ "collection": "leads", "key": "lead-1", "value": { "email": "alice@example.com" } }),
        );
        let lead_key = body(json!({ "collection": "leads", "key": "lead-1" }));
        let lead_list = body(json!({ "collection": "leads" }));

        call_json(&plugin, ctx("slug-a", policy.clone()), "put", &lead_put).await;
        for (method, payload) in [
            ("put", &lead_put),
            ("get", &lead_key),
            ("list", &lead_list),
            ("delete", &lead_key),
        ] {
            let err = plugin
                .handle(ctx("slug-a", policy.clone()), method, payload)
                .await
                .expect_err("public call must be forbidden");
            assert_eq!(err.status_code(), 403, "method {method} should return 403");
        }

        let note_put = body(json!({ "collection": "notes", "key": "n1", "value": { "ok": true } }));
        let note_key = body(json!({ "collection": "notes", "key": "n1" }));
        call_json(&plugin, ctx("slug-a", policy.clone()), "put", &note_put).await;
        let note_get = call_json(&plugin, ctx("slug-a", policy.clone()), "get", &note_key).await;
        assert_eq!(note_get.get("found"), Some(&json!(true)));

        let auth = || PluginContext {
            slug: Slug::try_from("slug-a").expect("slug"),
            owner: "owner@example.com".to_string(),
            principal: Some(Principal {
                id: "owner@example.com".to_string(),
            }),
            caller: CallerKind::Viewer,
            grant_policy: policy.clone(),
        };
        assert_eq!(
            call_json(&plugin, auth(), "get", &lead_key).await,
            json!({ "found": true, "value": { "email": "alice@example.com" } })
        );
        let auth_list = call_json(&plugin, auth(), "list", &lead_list).await;
        assert_eq!(
            auth_list
                .get("items")
                .and_then(JsonValue::as_array)
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(
            call_json(&plugin, auth(), "delete", &lead_key).await,
            json!({ "deleted": true })
        );
    }

    #[tokio::test]
    async fn append_only_blocks_logged_in_non_owner_members() {
        use crate::Principal;

        let store: DynKvStore = Arc::new(InMemoryKvStore::new());
        let plugin = DbPlugin::new(store);
        let policy = json!({ "collections": { "leads": "append_only" } });
        let body = |v: JsonValue| serde_json::to_vec(&v).expect("json body");
        let lead_put = body(
            json!({ "collection": "leads", "key": "lead-1", "value": { "email": "alice@example.com" } }),
        );
        let lead_key = body(json!({ "collection": "leads", "key": "lead-1" }));
        let lead_list = body(json!({ "collection": "leads" }));

        call_json(&plugin, ctx("slug-a", policy.clone()), "put", &lead_put).await;

        let non_owner = || PluginContext {
            slug: Slug::try_from("slug-a").expect("slug"),
            owner: "owner@example.com".to_string(),
            principal: Some(Principal {
                id: "other-member@example.com".to_string(),
            }),
            caller: CallerKind::Viewer,
            grant_policy: policy.clone(),
        };
        for (method, payload) in [
            ("put", &lead_put),
            ("get", &lead_key),
            ("list", &lead_list),
            ("delete", &lead_key),
        ] {
            let err = plugin
                .handle(non_owner(), method, payload)
                .await
                .expect_err("non-owner logged-in member must be forbidden");
            assert_eq!(
                err.status_code(),
                403,
                "non-owner method {method} should return 403"
            );
        }
    }

    #[tokio::test]
    async fn max_rows_validates_publish_caps_inserts_and_allows_updates() {
        use crate::Visibility;
        use std::collections::BTreeMap;

        let store: DynKvStore = Arc::new(InMemoryKvStore::new());
        let plugin = DbPlugin::new(store);

        for bad_policy in [
            json!({ "max_rows": 0 }),
            json!({ "max_rows": -1 }),
            json!({ "max_rows": 1.5 }),
            json!({ "max_rows": "2" }),
        ] {
            let mut bad_req = PublishRequest {
                slug: Slug::try_from("slug-a").expect("slug"),
                visibility: Visibility::Public,
                grants: BTreeMap::from([(DB_PLUGIN_ID.to_string(), bad_policy.clone())]),
                assets: Vec::new(),
            };
            let err = plugin
                .before_publish(&mut bad_req)
                .await
                .expect_err("invalid max_rows must fail before_publish");
            assert_eq!(
                err.status_code(),
                400,
                "policy {bad_policy} must return 400"
            );
        }

        let policy = json!({ "max_rows": 2 });
        let mut ok_req = PublishRequest {
            slug: Slug::try_from("slug-a").expect("slug"),
            visibility: Visibility::Public,
            grants: BTreeMap::from([(DB_PLUGIN_ID.to_string(), policy.clone())]),
            assets: Vec::new(),
        };
        plugin
            .before_publish(&mut ok_req)
            .await
            .expect("valid max_rows passes before_publish");
        assert_eq!(
            plugin
                .capabilities_schema(&policy)
                .get("policy")
                .and_then(|p| p.get("max_rows"))
                .and_then(JsonValue::as_str),
            Some("integer?")
        );

        let body = |v: JsonValue| serde_json::to_vec(&v).expect("json body");
        let put_k1 = body(json!({ "collection": "leads", "key": "k1", "value": { "n": 1 } }));
        let put_k2 = body(json!({ "collection": "leads", "key": "k2", "value": { "n": 2 } }));
        let put_k3 = body(json!({ "collection": "leads", "key": "k3", "value": { "n": 3 } }));
        let update_k1 = body(json!({ "collection": "leads", "key": "k1", "value": { "n": 10 } }));

        call_json(&plugin, ctx("slug-a", policy.clone()), "put", &put_k1).await;
        call_json(&plugin, ctx("slug-a", policy.clone()), "put", &put_k2).await;

        let err = plugin
            .handle(ctx("slug-a", policy.clone()), "put", &put_k3)
            .await
            .expect_err("inserting past max_rows must fail with 413");
        assert_eq!(err.status_code(), 413);

        let put_other_col =
            body(json!({ "collection": "other", "key": "k1", "value": { "n": 4 } }));
        let cross_col_err = plugin
            .handle(ctx("slug-a", policy.clone()), "put", &put_other_col)
            .await
            .expect_err("max_rows must apply across all collections in the slug");
        assert_eq!(cross_col_err.status_code(), 413);

        call_json(&plugin, ctx("slug-a", policy.clone()), "put", &update_k1).await;
        let get_k1 = body(json!({ "collection": "leads", "key": "k1" }));
        assert_eq!(
            call_json(&plugin, ctx("slug-a", policy), "get", &get_k1).await,
            json!({ "found": true, "value": { "n": 10 } })
        );
    }

    #[tokio::test]
    async fn public_read_allows_visitor_reads_and_restricts_writes_to_owner() {
        use crate::Principal;

        let store: DynKvStore = Arc::new(InMemoryKvStore::new());
        let plugin = DbPlugin::new(store);
        let policy = json!({ "collections": { "config": "public_read" } });
        let body = |v: JsonValue| serde_json::to_vec(&v).expect("json body");
        let owner_ctx = || PluginContext {
            slug: Slug::try_from("slug-a").expect("slug"),
            owner: "owner@example.com".to_string(),
            principal: Some(Principal {
                id: "owner@example.com".to_string(),
            }),
            caller: CallerKind::Viewer,
            grant_policy: policy.clone(),
        };

        let put_body = body(json!({ "collection": "config", "key": "k1", "value": { "v": 1 } }));
        let key_body = body(json!({ "collection": "config", "key": "k1" }));
        let list_body = body(json!({ "collection": "config" }));

        let put_err = plugin
            .handle(ctx("slug-a", policy.clone()), "put", &put_body)
            .await
            .expect_err("visitor put on public_read must fail");
        assert_eq!(put_err.status_code(), 403);

        call_json(&plugin, owner_ctx(), "put", &put_body).await;

        assert_eq!(
            call_json(&plugin, ctx("slug-a", policy.clone()), "get", &key_body).await,
            json!({ "found": true, "value": { "v": 1 } })
        );
        let listed = call_json(&plugin, ctx("slug-a", policy.clone()), "list", &list_body).await;
        assert_eq!(
            listed
                .get("items")
                .and_then(JsonValue::as_array)
                .map(Vec::len),
            Some(1)
        );

        let del_err = plugin
            .handle(ctx("slug-a", policy.clone()), "delete", &key_body)
            .await
            .expect_err("visitor delete on public_read must fail");
        assert_eq!(del_err.status_code(), 403);

        assert_eq!(
            call_json(&plugin, owner_ctx(), "delete", &key_body).await,
            json!({ "deleted": true })
        );
    }

    #[tokio::test]
    async fn public_append_allows_single_insert_and_reads_but_blocks_overwrites_and_deletes() {
        use crate::Principal;

        let store: DynKvStore = Arc::new(InMemoryKvStore::new());
        let plugin = DbPlugin::new(store);
        let policy = json!({ "collections": { "posts": "public_append" } });
        let body = |v: JsonValue| serde_json::to_vec(&v).expect("json body");
        let owner_ctx = || PluginContext {
            slug: Slug::try_from("slug-a").expect("slug"),
            owner: "owner@example.com".to_string(),
            principal: Some(Principal {
                id: "owner@example.com".to_string(),
            }),
            caller: CallerKind::Viewer,
            grant_policy: policy.clone(),
        };

        let put_body =
            body(json!({ "collection": "posts", "key": "p1", "value": { "msg": "hi" } }));
        let key_body = body(json!({ "collection": "posts", "key": "p1" }));
        let list_body = body(json!({ "collection": "posts" }));

        call_json(&plugin, ctx("slug-a", policy.clone()), "put", &put_body).await;

        assert_eq!(
            call_json(&plugin, ctx("slug-a", policy.clone()), "get", &key_body).await,
            json!({ "found": true, "value": { "msg": "hi" } })
        );
        let listed = call_json(&plugin, ctx("slug-a", policy.clone()), "list", &list_body).await;
        assert_eq!(
            listed
                .get("items")
                .and_then(JsonValue::as_array)
                .map(Vec::len),
            Some(1)
        );

        let overwrite_err = plugin
            .handle(ctx("slug-a", policy.clone()), "put", &put_body)
            .await
            .expect_err("visitor overwrite on public_append must fail");
        assert_eq!(overwrite_err.status_code(), 403);

        let del_err = plugin
            .handle(ctx("slug-a", policy.clone()), "delete", &key_body)
            .await
            .expect_err("visitor delete on public_append must fail");
        assert_eq!(del_err.status_code(), 403);

        assert_eq!(
            call_json(&plugin, owner_ctx(), "delete", &key_body).await,
            json!({ "deleted": true })
        );
    }

    #[tokio::test]
    async fn token_owned_and_token_collections_enforce_scoped_writes_and_prefix_reads() {
        let store = Arc::new(InMemoryKvStore::new());
        let plugin = DbPlugin::new(store.clone());
        let policy = json!({
            "collections": { "games": "token_owned", "guesses": "append_only" },
            "token_collections": { "guesses": "games" }
        });
        let body = |v: JsonValue| serde_json::to_vec(&v).expect("json body");

        let g1 = call_json(
            &plugin,
            ctx("slug-a", policy.clone()),
            "put",
            &body(json!({ "collection": "games", "key": "g1", "value": { "round": 1 } })),
        )
        .await;
        let tok1 = g1
            .get("write_token")
            .and_then(JsonValue::as_str)
            .expect("write_token")
            .to_string();
        assert_eq!(tok1.len(), 64);

        let wrong_err = plugin
            .handle(
                ctx("slug-a", policy.clone()),
                "put",
                &body(json!({ "collection": "games", "key": "g1", "value": { "round": 2 }, "write_token": "bad" })),
            )
            .await
            .expect_err("wrong write_token must fail");
        assert_eq!(wrong_err.status_code(), 403);

        let updated = call_json(
            &plugin,
            ctx("slug-a", policy.clone()),
            "put",
            &body(json!({ "collection": "games", "key": "g1", "value": { "round": 2 }, "write_token": tok1 })),
        )
        .await;
        assert!(updated.get("write_token").is_none());

        for (key, n) in [("g1.alice", 42), ("g2.bob", 99)] {
            call_json(
                &plugin,
                ctx("slug-a", policy.clone()),
                "put",
                &body(json!({ "collection": "guesses", "key": key, "value": { "n": n } })),
            )
            .await;
        }

        let g1_guesses = call_json(
            &plugin,
            ctx("slug-a", policy.clone()),
            "list",
            &body(json!({ "collection": "guesses", "prefix": "g1.", "write_token": tok1 })),
        )
        .await;
        assert_eq!(
            g1_guesses,
            json!({ "items": [{ "key": "g1.alice", "value": { "n": 42 } }] })
        );
        assert_eq!(
            call_json(
                &plugin,
                ctx("slug-a", policy.clone()),
                "get",
                &body(json!({ "collection": "guesses", "key": "g1.alice", "write_token": tok1 })),
            )
            .await,
            json!({ "found": true, "value": { "n": 42 } })
        );

        for forbidden_list in [
            json!({ "collection": "guesses", "prefix": "g2.", "write_token": tok1 }),
            json!({ "collection": "guesses", "write_token": tok1 }),
        ] {
            let err = plugin
                .handle(ctx("slug-a", policy.clone()), "list", &body(forbidden_list))
                .await
                .expect_err("out-of-scope list must fail");
            assert_eq!(err.status_code(), 403);
        }

        let del = call_json(
            &plugin,
            ctx("slug-a", policy),
            "delete",
            &body(json!({ "collection": "games", "key": "g1", "write_token": tok1 })),
        )
        .await;
        assert_eq!(del, json!({ "deleted": true }));
        assert_eq!(
            store.kv_get("slug-a", "_tok:games:g1").await.expect("tok"),
            None
        );
    }

    #[tokio::test]
    async fn token_collection_list_prefix_requires_dot_to_prevent_sibling_leak() {
        let store = Arc::new(InMemoryKvStore::new());
        let plugin = DbPlugin::new(store);
        let policy = json!({
            "collections": { "games": "token_owned", "guesses": "append_only" },
            "token_collections": { "guesses": "games" }
        });
        let body = |v: JsonValue| serde_json::to_vec(&v).expect("json body");

        let g1 = call_json(
            &plugin,
            ctx("slug-a", policy.clone()),
            "put",
            &body(json!({ "collection": "games", "key": "g1", "value": { "round": 1 } })),
        )
        .await;
        let tok1 = g1
            .get("write_token")
            .and_then(JsonValue::as_str)
            .expect("write_token")
            .to_string();

        for (key, n) in [("g1.alice", 42), ("g10.eve", 99)] {
            call_json(
                &plugin,
                ctx("slug-a", policy.clone()),
                "put",
                &body(json!({ "collection": "guesses", "key": key, "value": { "n": n } })),
            )
            .await;
        }

        let no_dot_err = plugin
            .handle(
                ctx("slug-a", policy.clone()),
                "list",
                &body(json!({ "collection": "guesses", "prefix": "g1", "write_token": tok1 })),
            )
            .await
            .expect_err("prefix without trailing dot must be forbidden");
        assert!(matches!(no_dot_err, Error::Forbidden(_)));

        let dotted = call_json(
            &plugin,
            ctx("slug-a", policy),
            "list",
            &body(json!({ "collection": "guesses", "prefix": "g1.", "write_token": tok1 })),
        )
        .await;
        assert_eq!(
            dotted,
            json!({ "items": [{ "key": "g1.alice", "value": { "n": 42 } }] })
        );
    }

    #[tokio::test]
    async fn before_publish_rejects_invalid_policies_and_token_links() {
        use crate::Visibility;

        let plugin = DbPlugin::new(Arc::new(InMemoryKvStore::new()));
        for bad_policy in [
            json!(true),
            json!({ "append_only": ["games"] }),
            json!({
                "collections": { "games": "public_read", "guesses": "append_only" },
                "token_collections": { "guesses": "games" }
            }),
        ] {
            let mut req = PublishRequest {
                slug: Slug::try_from("slug-a").expect("slug"),
                visibility: Visibility::Public,
                grants: BTreeMap::from([(DB_PLUGIN_ID.to_string(), bad_policy)]),
                assets: Vec::new(),
            };
            assert_eq!(
                plugin
                    .before_publish(&mut req)
                    .await
                    .expect_err("invalid policy must fail")
                    .status_code(),
                400
            );
        }
    }
}
