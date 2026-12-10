use std::fmt;

use crate::service::can_access_private_artifact;
use crate::{
    validate_slug, Artifact, DynKvStore, DynMemberStore, DynMetaStore, Email, Error, Plugin,
    PluginContext, PublishRequest, Slug, Visibility,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value as JsonValue};

use super::db::{list_collection_items, validate_identifier, DB_PLUGIN_ID};
use super::util::{decode_json_body, encode_json_response, is_owner, validate_empty_body};

const APPS_PLUGIN_ID: &str = "apps";

/// Cross-app discovery and read-only exported-data plugin (`twenty.apps`).
#[derive(Clone)]
pub struct AppsPlugin {
    meta: DynMetaStore,
    kv: DynKvStore,
    base_domain: String,
    members: Option<DynMemberStore>,
    admins: Vec<Email>,
}

impl fmt::Debug for AppsPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppsPlugin")
            .field("base_domain", &self.base_domain)
            .finish_non_exhaustive()
    }
}

impl AppsPlugin {
    pub fn new(meta: DynMetaStore, kv: DynKvStore, base_domain: impl Into<String>) -> Self {
        Self {
            meta,
            kv,
            base_domain: base_domain.into().trim().trim_end_matches('.').to_string(),
            members: None,
            admins: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_members(mut self, members: DynMemberStore, admins: Vec<Email>) -> Self {
        self.members = Some(members);
        self.admins = admins;
        self
    }

    async fn is_visible(&self, artifact: &Artifact, ctx: &PluginContext) -> Result<bool, Error> {
        if artifact.visibility == Visibility::Public {
            return Ok(true);
        }
        if ctx.owner != artifact.owner {
            return Ok(false);
        }
        if is_owner(ctx)
            && ctx
                .principal
                .as_ref()
                .is_some_and(|principal| principal.allows_scope(artifact.slug.as_str()))
        {
            return Ok(true);
        }
        if artifact.visibility != Visibility::Private {
            return Ok(false);
        }
        let (Some(store), Some(principal)) = (&self.members, &ctx.principal) else {
            return Ok(false);
        };
        can_access_private_artifact(artifact, principal, &self.admins, Some(store)).await
    }

    async fn resolve_exported_collection(
        &self,
        ctx: &PluginContext,
        raw_slug: &str,
        collection: &str,
    ) -> Result<(Slug, JsonValue), Error> {
        let slug = Slug::try_from(raw_slug)?;
        validate_identifier("collection", collection)?;

        let allow_list = AllowList::from_policy(&ctx.grant_policy)?;
        if !allow_list.allows(slug.as_str()) {
            return Err(Error::Forbidden(format!(
                "app '{slug}' is not allowed by grant policy"
            )));
        }

        let artifact = match self.meta.get(&slug).await? {
            Some(art) if self.is_visible(&art, ctx).await? => art,
            _ => return Err(Error::NotFound(format!("app '{slug}' not found"))),
        };

        let export_entry = exported_collection_entry(&artifact, collection).ok_or_else(|| {
            Error::Forbidden(format!(
                "collection '{collection}' is not exported by app '{slug}'"
            ))
        })?;

        let schema = export_entry
            .as_object()
            .and_then(|obj| obj.get("schema"))
            .cloned()
            .unwrap_or(JsonValue::Null);

        Ok((slug, schema))
    }

    async fn handle_get(&self, ctx: &PluginContext, body: &[u8]) -> Result<Vec<u8>, Error> {
        let req: AppsGetRequest = decode_json_body(body)?;
        if let Some(k) = req.key {
            if req.prefix.is_some() {
                return Err(Error::InvalidInput(
                    "cannot specify both key and prefix".to_string(),
                ));
            }
            validate_identifier("key", &k)?;
            let (slug, schema) = self
                .resolve_exported_collection(ctx, &req.slug, &req.collection)
                .await?;
            let full_key = format!("{}/{k}", req.collection);
            let doc = self.kv.kv_get(slug.as_str(), &full_key).await?;
            let (found, value) = match (&doc, &req.path) {
                (None, _) => (false, JsonValue::Null),
                (Some(val), None) => (true, val.clone()),
                (Some(val), Some(path)) => match resolve_json_path(val, path) {
                    Some(resolved) => (true, resolved.clone()),
                    None => (false, JsonValue::Null),
                },
            };
            return encode_json_response(&json!({
                "found": found,
                "slug": slug.as_str(),
                "collection": req.collection,
                "key": k,
                "path": req.path,
                "value": value,
                "schema": schema,
            }));
        }

        if req.path.is_some() {
            return Err(Error::InvalidInput("path requires key".to_string()));
        }
        let prefix_filter = req.prefix.as_deref().filter(|p| !p.is_empty());
        if let Some(p) = prefix_filter {
            validate_identifier("prefix", p)?;
        }
        let (slug, schema) = self
            .resolve_exported_collection(ctx, &req.slug, &req.collection)
            .await?;
        let items =
            list_collection_items(&self.kv, slug.as_str(), &req.collection, prefix_filter).await?;
        encode_json_response(&json!({
            "slug": slug.as_str(),
            "collection": req.collection,
            "schema": schema,
            "items": items,
        }))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawAppsPolicy {
    slugs: Option<Vec<String>>,
    #[serde(rename = "allow")]
    _allow: Option<JsonValue>,
}

enum AllowList {
    Any,
    Slugs(Vec<String>),
}

impl AllowList {
    fn from_policy(policy: &JsonValue) -> Result<Self, Error> {
        let raw: RawAppsPolicy = serde_json::from_value(policy.clone())
            .map_err(|err| Error::InvalidInput(format!("invalid apps grant policy: {err}")))?;
        let Some(entries) = raw.slugs else {
            return Ok(Self::Any);
        };
        let mut has_wildcard = false;
        let mut slugs = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry == "*" {
                has_wildcard = true;
            } else {
                validate_slug(&entry)?;
                slugs.push(entry);
            }
        }
        if has_wildcard {
            return Ok(Self::Any);
        }
        Ok(Self::Slugs(slugs))
    }

    fn allows(&self, slug: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Slugs(allowed) => allowed.iter().any(|item| item == slug),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppsGetRequest {
    slug: String,
    collection: String,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Serialize)]
struct AppSummary {
    slug: String,
    url: String,
    visibility: &'static str,
    created_at: i64,
    exports: JsonMap<String, JsonValue>,
}

fn visibility_label(visibility: &Visibility) -> &'static str {
    match visibility {
        Visibility::Public => "public",
        Visibility::Private => "private",
        Visibility::Signed { .. } => "signed",
    }
}

fn db_exports_object(artifact: &Artifact) -> Option<&JsonMap<String, JsonValue>> {
    artifact
        .grants
        .get(DB_PLUGIN_ID)
        .and_then(JsonValue::as_object)
        .and_then(|db_grant| db_grant.get("exports"))
        .and_then(JsonValue::as_object)
}

fn exported_collection_entry<'a>(
    artifact: &'a Artifact,
    collection: &str,
) -> Option<&'a JsonValue> {
    db_exports_object(artifact)?.get(collection)
}

fn extract_db_exports(artifact: &Artifact) -> JsonMap<String, JsonValue> {
    let mut out = JsonMap::new();
    let Some(exports_obj) = db_exports_object(artifact) else {
        return out;
    };
    for (collection, entry) in exports_obj {
        let schema = entry
            .as_object()
            .and_then(|obj| obj.get("schema"))
            .cloned()
            .unwrap_or(JsonValue::Null);
        out.insert(collection.clone(), json!({ "schema": schema }));
    }
    out
}

fn resolve_json_path<'a>(root: &'a JsonValue, path: &str) -> Option<&'a JsonValue> {
    if path.is_empty() {
        return None;
    }
    let mut current = root;
    for segment in path.split('.') {
        if segment.is_empty() {
            return None;
        }
        current = match current {
            JsonValue::Object(map) => map.get(segment)?,
            JsonValue::Array(items) => {
                let idx = segment.parse::<usize>().ok()?;
                items.get(idx)?
            }
            _ => return None,
        };
    }
    Some(current)
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for AppsPlugin {
    fn id(&self) -> &'static str {
        APPS_PLUGIN_ID
    }

    async fn before_publish(&self, req: &mut PublishRequest) -> Result<(), Error> {
        if let Some(policy) = req.grants.get(APPS_PLUGIN_ID) {
            AllowList::from_policy(policy)?;
        }
        Ok(())
    }

    fn capabilities_schema(&self, policy: &JsonValue) -> JsonValue {
        let slugs = policy
            .as_object()
            .and_then(|obj| obj.get("slugs"))
            .cloned()
            .unwrap_or_else(|| json!(["*"]));

        json!({
            "slugs": slugs,
            "methods": {
                "list": {
                    "description": "Lists visible apps allowed by grant policy along with their exported db collections and schemas.",
                    "input": {},
                    "output": {
                        "apps": "Array<{ slug, url, visibility, created_at, exports }>"
                    }
                },
                "get": {
                    "description": "Reads an exported db collection (all items or filtered by prefix) or a single document/dot-path field by key from a visible app.",
                    "input": {
                        "slug": "string",
                        "collection": "string",
                        "key": "string?",
                        "prefix": "string?",
                        "path": "string?"
                    },
                    "output": {
                        "slug": "string",
                        "collection": "string",
                        "schema": "any",
                        "items": "Array<{ key, value }> (when key is omitted)",
                        "found": "boolean (when key is provided)",
                        "key": "string (when key is provided)",
                        "path": "string | null (when key is provided)",
                        "value": "any (when key is provided)"
                    }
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
        match method {
            "list" => {
                validate_empty_body(body)?;
                let allow_list = AllowList::from_policy(&ctx.grant_policy)?;
                let artifacts = self.meta.list(None).await?;
                let mut apps = Vec::new();
                for artifact in artifacts {
                    if !allow_list.allows(artifact.slug.as_str()) {
                        continue;
                    }
                    if !self.is_visible(&artifact, &ctx).await? {
                        continue;
                    }
                    apps.push(AppSummary {
                        url: format!("https://{}.{}", artifact.slug.as_str(), self.base_domain),
                        visibility: visibility_label(&artifact.visibility),
                        created_at: artifact.created_at,
                        exports: extract_db_exports(&artifact),
                        slug: artifact.slug.as_str().to_string(),
                    });
                }
                encode_json_response(&json!({ "apps": apps }))
            }
            "get" => self.handle_get(&ctx, body).await,
            _ => Err(Error::NotFound(format!(
                "unknown method '{method}' on plugin '{APPS_PLUGIN_ID}'"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use crate::{CallerKind, InMemoryKvStore, InMemoryMetaStore, KvStore, Principal};

    use super::*;

    fn ctx_with_owner(
        slug: &str,
        owner: &str,
        principal: Option<&str>,
        policy: JsonValue,
    ) -> PluginContext {
        PluginContext {
            slug: Slug::try_from(slug).expect("slug"),
            owner: owner.to_string(),
            principal: principal.map(Principal::new),
            caller: CallerKind::Viewer,
            grant_policy: policy,
        }
    }

    fn ctx(slug: &str, principal: Option<&str>, policy: JsonValue) -> PluginContext {
        ctx_with_owner(slug, "alice@example.com", principal, policy)
    }

    async fn seed_app(
        meta: &DynMetaStore,
        slug: &str,
        owner: &str,
        visibility: Visibility,
        db_grant: JsonValue,
        created_at: i64,
    ) {
        let mut grants = BTreeMap::new();
        grants.insert("db".to_string(), db_grant);
        meta.put(&Artifact {
            slug: Slug::try_from(slug).expect("slug"),
            content_type: "text/html".to_string(),
            size_bytes: 128,
            visibility,
            owner: owner.to_string(),
            grants,
            created_at,
        })
        .await
        .expect("put artifact");
    }

    async fn call_json(
        plugin: &AppsPlugin,
        principal: Option<&str>,
        policy: JsonValue,
        method: &str,
        body: &JsonValue,
    ) -> JsonValue {
        let bytes = serde_json::to_vec(body).expect("encode body");
        let resp = plugin
            .handle(ctx("consumer", principal, policy), method, &bytes)
            .await
            .expect("plugin call");
        serde_json::from_slice(&resp).expect("decode response")
    }

    async fn call_err(
        plugin: &AppsPlugin,
        principal: Option<&str>,
        policy: JsonValue,
        method: &str,
        body: &JsonValue,
    ) -> Error {
        let bytes = serde_json::to_vec(body).expect("encode body");
        plugin
            .handle(ctx("consumer", principal, policy), method, &bytes)
            .await
            .expect_err("expected plugin error")
    }

    fn setup_plugin() -> (Arc<InMemoryKvStore>, DynMetaStore, AppsPlugin) {
        let kv = Arc::new(InMemoryKvStore::new());
        let meta: DynMetaStore = Arc::new(InMemoryMetaStore::new());
        let plugin = AppsPlugin::new(Arc::clone(&meta), kv.clone(), "twenty.example");
        (kv, meta, plugin)
    }

    #[tokio::test]
    async fn default_deny_enforces_visibility_exports_and_allowlist() {
        let (store, meta, plugin) = setup_plugin();
        let pub_grant =
            json!({ "exports": { "roadmap": { "schema": { "fields": ["title", "status"] } } } });
        let priv_grant = json!({ "exports": { "secrets": { "schema": {} } } });
        seed_app(
            &meta,
            "public-kit",
            "alice@example.com",
            Visibility::Public,
            pub_grant,
            1001,
        )
        .await;
        seed_app(
            &meta,
            "private-vault",
            "alice@example.com",
            Visibility::Private,
            priv_grant,
            1002,
        )
        .await;
        store
            .kv_set("public-kit", "internal/item-1", &json!({ "secret": true }))
            .await
            .expect("kv");
        store
            .kv_set("private-vault", "secrets/item-1", &json!({ "pin": 42 }))
            .await
            .expect("kv");

        let list_json = call_json(&plugin, None, json!({}), "list", &json!({})).await;
        let slugs: Vec<&str> = list_json
            .get("apps")
            .and_then(JsonValue::as_array)
            .expect("apps array")
            .iter()
            .filter_map(|app| app.get("slug").and_then(JsonValue::as_str))
            .collect();
        assert_eq!(slugs, vec!["public-kit"]);

        let q_priv = json!({ "slug": "private-vault", "collection": "secrets" });
        let private_err =
            call_err(&plugin, Some("bob@example.com"), json!({}), "get", &q_priv).await;
        assert_eq!(private_err.status_code(), 404);

        let q_internal = json!({ "slug": "public-kit", "collection": "internal" });
        let unexported_err = call_err(&plugin, None, json!({}), "get", &q_internal).await;
        assert_eq!(unexported_err.status_code(), 403);

        let restricted = json!({ "slugs": ["other-app"] });
        assert_eq!(
            call_json(&plugin, None, restricted.clone(), "list", &json!({})).await,
            json!({ "apps": [] })
        );
        let q_pub = json!({ "slug": "public-kit", "collection": "roadmap" });
        let restricted_err = call_err(&plugin, None, restricted, "get", &q_pub).await;
        assert_eq!(restricted_err.status_code(), 403);

        let owner_list = call_json(
            &plugin,
            Some("alice@example.com"),
            json!({ "slugs": ["*"] }),
            "list",
            &json!({}),
        )
        .await;
        let owner_count = owner_list
            .get("apps")
            .and_then(JsonValue::as_array)
            .expect("apps")
            .len();
        assert_eq!(owner_count, 2);
    }

    #[tokio::test]
    async fn cross_owner_app_cannot_read_private_apps_with_ambient_session() {
        let (store, meta, plugin) = setup_plugin();
        let priv_grant = json!({ "exports": { "secrets": { "schema": {} } } });
        seed_app(
            &meta,
            "alice-private",
            "alice@example.com",
            Visibility::Private,
            priv_grant,
            1002,
        )
        .await;
        store
            .kv_set("alice-private", "secrets/key-1", &json!({ "pin": 42 }))
            .await
            .expect("kv");

        // Bob's public app is viewed by Alice (ambient session cookie sets ctx.principal = alice).
        let bob_ctx = ctx_with_owner(
            "bob-public-app",
            "bob@example.com",
            Some("alice@example.com"),
            json!({ "slugs": ["*"] }),
        );

        let list_bytes = plugin
            .handle(bob_ctx.clone(), "list", b"{}")
            .await
            .expect("list");
        let list_json: JsonValue = serde_json::from_slice(&list_bytes).expect("json");
        assert_eq!(list_json, json!({ "apps": [] }));

        let list_collection_body =
            serde_json::to_vec(&json!({ "slug": "alice-private", "collection": "secrets" }))
                .expect("body");
        let list_collection_err = plugin
            .handle(bob_ctx.clone(), "get", &list_collection_body)
            .await
            .expect_err("bob app must not list alice private collection");
        assert_eq!(list_collection_err.status_code(), 404);

        let get_body = serde_json::to_vec(
            &json!({ "slug": "alice-private", "collection": "secrets", "key": "key-1" }),
        )
        .expect("body");
        let get_err = plugin
            .handle(bob_ctx, "get", &get_body)
            .await
            .expect_err("bob app must not get from alice private app");
        assert_eq!(get_err.status_code(), 404);
    }

    #[tokio::test]
    async fn exported_list_get_and_deep_path_extraction() {
        let (store, meta, plugin) = setup_plugin();
        let schema = json!({ "type": "object", "properties": { "status": { "type": "string" } } });
        let db_grant = json!({ "exports": { "table-rows-roadmap": { "schema": schema } } });
        seed_app(
            &meta,
            "kit",
            "alice@example.com",
            Visibility::Public,
            db_grant,
            1_700_000_100,
        )
        .await;

        let row_doc = json!({ "status": "shipped", "nested": { "field": "v4", "tags": ["rust"] } });
        store
            .kv_set("kit", "table-rows-roadmap/row-1", &row_doc)
            .await
            .expect("kv");

        let list_json = call_json(
            &plugin,
            None,
            json!({ "slugs": ["kit"] }),
            "list",
            &json!({}),
        )
        .await;
        assert_eq!(
            list_json,
            json!({
                "apps": [{
                    "slug": "kit",
                    "url": "https://kit.twenty.example",
                    "visibility": "public",
                    "created_at": 1_700_000_100_i64,
                    "exports": { "table-rows-roadmap": { "schema": schema } }
                }]
            })
        );

        let q = json!({ "slug": "kit", "collection": "table-rows-roadmap" });
        assert_eq!(
            call_json(&plugin, None, json!({}), "get", &q).await,
            json!({
                "slug": "kit",
                "collection": "table-rows-roadmap",
                "schema": schema,
                "items": [{ "key": "row-1", "value": row_doc }]
            })
        );

        let full_req = json!({ "slug": "kit", "collection": "table-rows-roadmap", "key": "row-1" });
        let full_get = call_json(&plugin, None, json!({}), "get", &full_req).await;
        assert_eq!(full_get.get("found"), Some(&json!(true)));
        assert_eq!(full_get.get("value"), Some(&row_doc));

        let get_path = |path: &str| json!({ "slug": "kit", "collection": "table-rows-roadmap", "key": "row-1", "path": path });
        let status_get = call_json(&plugin, None, json!({}), "get", &get_path("status")).await;
        assert_eq!(status_get.get("found"), Some(&json!(true)));
        assert_eq!(status_get.get("value"), Some(&json!("shipped")));

        let nested_get =
            call_json(&plugin, None, json!({}), "get", &get_path("nested.field")).await;
        assert_eq!(nested_get.get("found"), Some(&json!(true)));
        assert_eq!(nested_get.get("value"), Some(&json!("v4")));

        let missing_get =
            call_json(&plugin, None, json!({}), "get", &get_path("nested.missing")).await;
        assert_eq!(missing_get.get("found"), Some(&json!(false)));
        assert_eq!(missing_get.get("value"), Some(&JsonValue::Null));

        store
            .kv_set(
                "kit",
                "table-rows-roadmap/other-1",
                &json!({ "status": "draft" }),
            )
            .await
            .expect("kv");
        let q_prefix = json!({
            "slug": "kit",
            "collection": "table-rows-roadmap",
            "prefix": "row-"
        });
        assert_eq!(
            call_json(&plugin, None, json!({}), "get", &q_prefix).await,
            json!({
                "slug": "kit",
                "collection": "table-rows-roadmap",
                "schema": schema,
                "items": [{ "key": "row-1", "value": row_doc }]
            })
        );

        assert!(plugin.client_snippet(&json!({})).is_none());
    }

    #[tokio::test]
    async fn get_rejects_conflicting_params_and_query_method_is_removed() {
        let (_store, meta, plugin) = setup_plugin();
        let caps = plugin.capabilities_schema(&json!({}));
        let method_names: Vec<&str> = caps
            .get("methods")
            .and_then(JsonValue::as_object)
            .expect("methods object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(method_names, vec!["get", "list"]);
        let db_grant = json!({ "exports": { "roadmap": { "schema": {} } } });
        seed_app(
            &meta,
            "kit",
            "alice@example.com",
            Visibility::Public,
            db_grant,
            1_700_000_100,
        )
        .await;

        let key_and_prefix_err = call_err(
            &plugin,
            None,
            json!({}),
            "get",
            &json!({
                "slug": "kit",
                "collection": "roadmap",
                "key": "row-1",
                "prefix": "row-"
            }),
        )
        .await;
        assert_eq!(key_and_prefix_err.status_code(), 400);

        let path_without_key_err = call_err(
            &plugin,
            None,
            json!({}),
            "get",
            &json!({
                "slug": "kit",
                "collection": "roadmap",
                "path": "status"
            }),
        )
        .await;
        assert_eq!(path_without_key_err.status_code(), 400);

        let query_removed_err = call_err(
            &plugin,
            None,
            json!({}),
            "query",
            &json!({ "slug": "kit", "collection": "roadmap" }),
        )
        .await;
        assert_eq!(query_removed_err.status_code(), 404);
    }

    fn build_apps_service() -> (Arc<InMemoryKvStore>, DynMetaStore, crate::Twenty) {
        use crate::{BearerAuth, FixedClock, InMemoryBlobStore, SecretString, ServiceConfig};

        let kv = Arc::new(InMemoryKvStore::new());
        let meta: DynMetaStore = Arc::new(InMemoryMetaStore::new());
        let plugin = Arc::new(AppsPlugin::new(
            Arc::clone(&meta),
            kv.clone(),
            "twenty.example",
        ));
        let service = crate::Twenty::new(
            ServiceConfig::new(
                "twenty.example",
                SecretString::new("test-signing-secret").expect("secret"),
            ),
            Arc::new(InMemoryBlobStore::new()),
            Arc::clone(&meta),
            Arc::new(BearerAuth::new().with_token(
                SecretString::new("tok").expect("secret"),
                "alice@example.com",
            )),
            Arc::new(FixedClock::new(1_700_000_200)),
        )
        .expect("service")
        .with_plugin(plugin);
        (kv, meta, service)
    }

    fn simple_publish_request(slug: &str, grants: BTreeMap<String, JsonValue>) -> PublishRequest {
        use crate::{AssetPath, PublishAsset};
        PublishRequest {
            slug: Slug::try_from(slug).expect("slug"),
            visibility: Visibility::Public,
            grants,
            assets: vec![PublishAsset {
                path: AssetPath::try_from("index.html").expect("path"),
                content_type: "text/html".to_string(),
                bytes: b"<h1>ok</h1>".to_vec(),
            }],
        }
    }

    #[tokio::test]
    async fn before_publish_rejects_invalid_slugs_allowlist() {
        let (_store, _meta, service) = build_apps_service();
        let auth = vec![("authorization".to_string(), "Bearer tok".to_string())];

        for bad_policy in [
            json!({ "allow": ["viewer"], "slugs": "not-an-array" }),
            json!({ "slugs": ["BAD SLUG"] }),
            json!({ "slugs": ["*", 123] }),
        ] {
            let bad_grants = BTreeMap::from([(APPS_PLUGIN_ID.to_string(), bad_policy)]);
            let err = service
                .publish(&auth, simple_publish_request("bad-consumer", bad_grants))
                .await
                .expect_err("bad apps.slugs must fail at publish time");
            assert_eq!(err.status_code(), 400);
        }
    }

    #[tokio::test]
    async fn publish_and_invoke_end_to_end_separates_caller_allow_from_slugs() {
        use crate::PluginCall;

        let (store, meta, service) = build_apps_service();
        let auth = vec![("authorization".to_string(), "Bearer tok".to_string())];

        let exp = json!({ "exports": { "roadmap": { "schema": { "type": "object" } } } });
        seed_app(
            &meta,
            "kit",
            "alice@example.com",
            Visibility::Public,
            exp.clone(),
            100,
        )
        .await;
        seed_app(
            &meta,
            "other",
            "alice@example.com",
            Visibility::Public,
            exp,
            101,
        )
        .await;
        store
            .kv_set("kit", "roadmap/item-1", &json!({ "status": "shipped" }))
            .await
            .expect("kv");

        let consumer_slug = Slug::try_from("consumer").expect("slug");
        let consumer_grants = BTreeMap::from([(
            APPS_PLUGIN_ID.to_string(),
            json!({ "allow": ["viewer"], "slugs": ["kit"] }),
        )]);
        service
            .publish(&auth, simple_publish_request("consumer", consumer_grants))
            .await
            .expect("publish consumer");

        let invoke = |method, caller, body| PluginCall {
            slug: &consumer_slug,
            plugin_id: APPS_PLUGIN_ID,
            method,
            caller,
            body,
        };
        let list_bytes = service
            .invoke_plugin(invoke("list", CallerKind::Viewer, b"{}"), &[], None)
            .await
            .expect("viewer apps/list");
        let list_json: JsonValue = serde_json::from_slice(&list_bytes).expect("json");
        let slugs: Vec<&str> = list_json
            .get("apps")
            .and_then(JsonValue::as_array)
            .expect("apps")
            .iter()
            .filter_map(|a| a.get("slug").and_then(JsonValue::as_str))
            .collect();
        assert_eq!(slugs, vec!["kit"]);

        let get_kit =
            serde_json::to_vec(&json!({ "slug": "kit", "collection": "roadmap" })).expect("body");
        let get_bytes = service
            .invoke_plugin(invoke("get", CallerKind::Viewer, &get_kit), &[], None)
            .await
            .expect("viewer apps/get kit");
        let get_json: JsonValue = serde_json::from_slice(&get_bytes).expect("json");
        assert_eq!(
            get_json.get("items"),
            Some(&json!([{ "key": "item-1", "value": { "status": "shipped" } }]))
        );

        let get_other =
            serde_json::to_vec(&json!({ "slug": "other", "collection": "roadmap" })).expect("body");
        assert_eq!(
            service
                .invoke_plugin(invoke("get", CallerKind::Viewer, &get_other), &[], None)
                .await
                .expect_err("unlisted slug must be forbidden")
                .status_code(),
            403
        );
        assert_eq!(
            service
                .invoke_plugin(invoke("list", CallerKind::Agent, b"{}"), &[], None)
                .await
                .expect_err("agent caller must be forbidden")
                .status_code(),
            403
        );
    }

    #[tokio::test]
    async fn scoped_owner_token_cannot_access_other_owned_apps() {
        let (store, meta, plugin) = setup_plugin();
        let db_grant = json!({ "exports": { "secrets": { "schema": {} } } });
        seed_app(
            &meta,
            "slug-a",
            "alice@example.com",
            Visibility::Private,
            db_grant.clone(),
            1001,
        )
        .await;
        seed_app(
            &meta,
            "slug-b",
            "alice@example.com",
            Visibility::Private,
            db_grant,
            1002,
        )
        .await;
        store
            .kv_set("slug-b", "secrets/k1", &json!({ "pin": 99 }))
            .await
            .expect("kv");

        let scoped_ctx = PluginContext {
            slug: Slug::try_from("slug-a").expect("slug"),
            owner: "alice@example.com".to_string(),
            principal: Some(Principal::with_scopes(
                "alice@example.com",
                vec!["slug-a".to_string()],
            )),
            caller: CallerKind::Viewer,
            grant_policy: json!({ "slugs": ["*"] }),
        };

        let list_bytes = plugin
            .handle(scoped_ctx.clone(), "list", b"{}")
            .await
            .expect("list");
        let list_json: JsonValue = serde_json::from_slice(&list_bytes).expect("json");
        let slugs: Vec<&str> = list_json
            .get("apps")
            .and_then(JsonValue::as_array)
            .expect("apps")
            .iter()
            .filter_map(|app| app.get("slug").and_then(JsonValue::as_str))
            .collect();
        assert_eq!(slugs, vec!["slug-a"]);

        let get_b = serde_json::to_vec(&json!({ "slug": "slug-b", "collection": "secrets" }))
            .expect("body");
        let err = plugin
            .handle(scoped_ctx, "get", &get_b)
            .await
            .expect_err("token scoped to slug-a must not read slug-b");
        assert_eq!(err.status_code(), 404);
    }
}
