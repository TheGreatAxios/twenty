use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
use crate::SystemClock;
use crate::{
    sha256_hex, AssetPath, BlobKey, CallerKind, DynBlobStore, DynClock, Error, Plugin,
    PluginContext, PublishRequest, Slug,
};
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};

use super::util::{
    decode_json_body, delete_blob_prefix, encode_json_response, is_owner, validate_empty_body,
};

const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
const MAX_SELF_WRITE_HTML_BYTES: usize = 2 * 1024 * 1024;
const SELF_WRITE_PLUGIN_ID: &str = "self";

/// Self-editing plugin with collision-free immutable version snapshots and rollback.
#[derive(Clone)]
pub struct SelfWritePlugin {
    blobs: DynBlobStore,
    clock: DynClock,
}

impl fmt::Debug for SelfWritePlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfWritePlugin").finish_non_exhaustive()
    }
}

impl SelfWritePlugin {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(blobs: DynBlobStore) -> Self {
        Self::new_with_clock(blobs, Arc::new(SystemClock))
    }

    pub fn new_with_clock(blobs: DynBlobStore, clock: DynClock) -> Self {
        Self { blobs, clock }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SelfWritePolicy {
    public_write: Option<bool>,
    #[serde(rename = "allow")]
    _allow: Option<JsonValue>,
}

impl SelfWritePolicy {
    fn parse(policy: &JsonValue) -> Result<Self, Error> {
        serde_json::from_value(policy.clone())
            .map_err(|err| Error::InvalidInput(format!("invalid self plugin grant policy: {err}")))
    }

    fn is_public_write(&self) -> bool {
        self.public_write.unwrap_or(false)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelfWriteRequest {
    html: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelfRollbackRequest {
    version: String,
}

fn validate_html_l0(html: &str) -> Result<(), Error> {
    if html.trim().is_empty() {
        return Err(Error::InvalidInput("html must not be empty".to_string()));
    }
    if html.len() > MAX_SELF_WRITE_HTML_BYTES {
        return Err(Error::PayloadTooLarge {
            size: u64::try_from(html.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_SELF_WRITE_HTML_BYTES).unwrap_or(u64::MAX),
        });
    }
    let lower = html.to_ascii_lowercase();
    let has_open = lower.contains("<html") || lower.contains("<!doctype");
    let has_close = lower.contains("</html>");
    if !has_open || !has_close {
        return Err(Error::InvalidInput(
            "html must contain '<html' or '<!doctype' and a closing '</html>' tag".to_string(),
        ));
    }
    Ok(())
}

fn live_index_key(slug: &Slug) -> Result<BlobKey, Error> {
    let index = AssetPath::try_from("index.html")?;
    Ok(BlobKey::artifact(slug, &index))
}

fn make_version_id(now_unix: i64, html: &[u8]) -> String {
    let now_ms = u64::try_from(now_unix).unwrap_or(0).saturating_mul(1_000);
    let hash = sha256_hex(html);
    let hash8 = hash.get(..8).unwrap_or(&hash);
    format!("{now_ms}-{hash8}")
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for SelfWritePlugin {
    fn id(&self) -> &'static str {
        SELF_WRITE_PLUGIN_ID
    }

    async fn before_publish(&self, req: &mut PublishRequest) -> Result<(), Error> {
        if let Some(policy) = req.grants.get(SELF_WRITE_PLUGIN_ID) {
            SelfWritePolicy::parse(policy)?;
        }
        Ok(())
    }

    async fn on_delete(&self, slug: &Slug) -> Result<(), Error> {
        delete_blob_prefix(&self.blobs, &format!("_versions/{slug}/")).await
    }

    fn capabilities_schema(&self, policy: &JsonValue) -> JsonValue {
        let parsed = SelfWritePolicy::parse(policy).unwrap_or_default();
        json!({
            "max_html_bytes": MAX_SELF_WRITE_HTML_BYTES,
            "public_write": parsed.is_public_write(),
            "policy": {
                "public_write": "boolean?"
            },
            "methods": {
                "read": {
                    "description": "Reads the current live index.html for the artifact.",
                    "input": {}
                },
                "write": {
                    "description": "Validates HTML, saves an immutable version snapshot, and updates live index.html.",
                    "input": { "html": "string" }
                },
                "versions": {
                    "description": "Lists saved immutable version snapshot identifiers.",
                    "input": {}
                },
                "rollback": {
                    "description": "Restores a previously saved immutable version snapshot to live index.html.",
                    "input": { "version": "string" }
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
        let policy = SelfWritePolicy::parse(&ctx.grant_policy)?;
        match ctx.caller {
            CallerKind::Agent => {}
            CallerKind::Viewer => {
                if !is_owner(&ctx) && !policy.is_public_write() {
                    return Err(Error::Forbidden(
                        "self plugin requires app owner or public_write: true".to_string(),
                    ));
                }
            }
        }
        match method {
            "read" => {
                validate_empty_body(body)?;
                let key = live_index_key(&ctx.slug)?;
                let Some((bytes, content_type)) = self.blobs.get(&key).await? else {
                    return Err(Error::NotFound(format!(
                        "live index.html not found for '{}'",
                        ctx.slug
                    )));
                };
                let html = String::from_utf8(bytes).map_err(|err| {
                    Error::Storage(format!("live index.html is not valid UTF-8: {err}"))
                })?;
                encode_json_response(&json!({
                    "html": html,
                    "content_type": content_type,
                    "size_bytes": html.len(),
                }))
            }
            "write" => {
                let req: SelfWriteRequest = decode_json_body(body)?;
                validate_html_l0(&req.html)?;

                let version_id = make_version_id(self.clock.now_unix(), req.html.as_bytes());
                let snapshot_key = BlobKey::version(&ctx.slug, &version_id)?;
                self.blobs
                    .put(&snapshot_key, req.html.as_bytes(), HTML_CONTENT_TYPE)
                    .await?;
                self.blobs
                    .put(
                        &live_index_key(&ctx.slug)?,
                        req.html.as_bytes(),
                        HTML_CONTENT_TYPE,
                    )
                    .await?;

                encode_json_response(&json!({
                    "ok": true,
                    "version": version_id,
                    "size_bytes": req.html.len(),
                }))
            }
            "versions" => {
                validate_empty_body(body)?;
                let prefix = format!("_versions/{}/", ctx.slug);
                let keys = self.blobs.list_prefix(&prefix).await?;
                let versions: Vec<String> = keys
                    .iter()
                    .filter_map(|key| {
                        key.as_str()
                            .strip_prefix(&prefix)?
                            .strip_suffix("/index.html")
                            .map(str::to_string)
                    })
                    .collect();
                encode_json_response(&json!({ "versions": versions }))
            }
            "rollback" => {
                let req: SelfRollbackRequest = decode_json_body(body)?;
                let snapshot_key = BlobKey::version(&ctx.slug, &req.version)?;
                let Some((bytes, content_type)) = self.blobs.get(&snapshot_key).await? else {
                    return Err(Error::NotFound(format!(
                        "version '{}' not found for '{}'",
                        req.version, ctx.slug
                    )));
                };
                self.blobs
                    .put(&live_index_key(&ctx.slug)?, &bytes, &content_type)
                    .await?;

                encode_json_response(&json!({
                    "ok": true,
                    "restored_version": req.version,
                    "size_bytes": bytes.len(),
                }))
            }
            _ => Err(Error::NotFound(format!(
                "unknown method '{method}' on plugin '{SELF_WRITE_PLUGIN_ID}'"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::{
        BearerAuth, CallerKind, FixedClock, InMemoryBlobStore, InMemoryMetaStore, PluginCall,
        PublishAsset, PublishRequest, SecretString, ServiceConfig, Twenty, Visibility,
    };

    use super::*;

    type Headers = Vec<(String, String)>;

    async fn call_self(
        service: &Twenty,
        slug: &Slug,
        caller: CallerKind,
        headers: &[(String, String)],
        method: &str,
        body: &[u8],
    ) -> Result<JsonValue, Error> {
        let raw = service
            .invoke_plugin(
                PluginCall {
                    slug,
                    plugin_id: SELF_WRITE_PLUGIN_ID,
                    method,
                    body,
                    caller,
                },
                headers,
                None,
            )
            .await?;
        Ok(serde_json::from_slice(&raw).expect("json"))
    }

    async fn call_self_json(service: &Twenty, slug: &Slug, method: &str, body: &[u8]) -> JsonValue {
        call_self(service, slug, CallerKind::Agent, &[], method, body)
            .await
            .expect("agent call")
    }

    fn make_service(blobs: DynBlobStore, clock: Arc<FixedClock>) -> (Twenty, Headers, Headers) {
        let self_plugin = Arc::new(SelfWritePlugin::new_with_clock(
            Arc::clone(&blobs),
            clock.clone(),
        ));
        let service = Twenty::new(
            ServiceConfig::new(
                "share.example.com",
                SecretString::new("test-signing-secret").expect("secret"),
            ),
            blobs,
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(
                BearerAuth::new()
                    .with_token(
                        SecretString::new("owner-tok").expect("secret"),
                        "owner@example.com",
                    )
                    .with_token(
                        SecretString::new("other-tok").expect("secret"),
                        "other@example.com",
                    ),
            ),
            clock,
        )
        .expect("service")
        .with_plugin(self_plugin);
        let owner_headers = vec![("authorization".to_string(), "Bearer owner-tok".to_string())];
        let other_headers = vec![("authorization".to_string(), "Bearer other-tok".to_string())];
        (service, owner_headers, other_headers)
    }

    async fn publish_html(
        service: &Twenty,
        headers: &[(String, String)],
        slug: &Slug,
        policy: JsonValue,
    ) {
        service
            .publish(
                headers,
                PublishRequest {
                    slug: slug.clone(),
                    visibility: Visibility::Public,
                    grants: BTreeMap::from([(SELF_WRITE_PLUGIN_ID.to_string(), policy)]),
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html".to_string(),
                        bytes: b"<!doctype html><html><body>v0</body></html>".to_vec(),
                    }],
                },
            )
            .await
            .expect("publish");
    }

    #[tokio::test]
    async fn read_write_versions_invalid_html_rollback_on_delete_and_viewer_403() {
        let blobs: DynBlobStore = Arc::new(InMemoryBlobStore::new());
        let clock = Arc::new(FixedClock::new(1_700_000_000));
        let (service, auth_headers, _) = make_service(Arc::clone(&blobs), clock.clone());
        let editable = Slug::try_from("editable-doc").expect("slug");

        publish_html(
            &service,
            &auth_headers,
            &editable,
            json!({ "allow": ["agent"] }),
        )
        .await;

        let viewer_err = call_self(&service, &editable, CallerKind::Viewer, &[], "read", b"{}")
            .await
            .expect_err("viewer must get 403");
        assert_eq!(viewer_err.status_code(), 403);

        let owner_viewer_err = call_self(
            &service,
            &editable,
            CallerKind::Viewer,
            &auth_headers,
            "read",
            b"{}",
        )
        .await
        .expect_err("allow: [agent] must lock out even owner viewer");
        assert_eq!(owner_viewer_err.status_code(), 403);

        let read_v0 = call_self_json(&service, &editable, "read", b"{}").await;
        assert_eq!(
            read_v0.get("html"),
            Some(&json!("<!doctype html><html><body>v0</body></html>"))
        );

        let bad_html =
            serde_json::to_vec(&json!({ "html": "<div>missing tags</div>" })).expect("bad html");
        let invalid_err = call_self(
            &service,
            &editable,
            CallerKind::Agent,
            &[],
            "write",
            &bad_html,
        )
        .await
        .expect_err("invalid html must fail");
        assert_eq!(invalid_err.status_code(), 400);

        verify_versions_rollback_and_delete(&service, &blobs, &clock, &editable, &auth_headers)
            .await;
    }

    async fn verify_versions_rollback_and_delete(
        service: &Twenty,
        blobs: &DynBlobStore,
        clock: &FixedClock,
        editable: &Slug,
        auth_headers: &[(String, String)],
    ) {
        let v1_html = "<!doctype html><html><body>v1</body></html>";
        let v2_html = "<!doctype html><html><body>v2</body></html>";
        clock.set(1_700_000_004);
        let w1_body = serde_json::to_vec(&json!({ "html": v1_html })).expect("v1");
        let w1 = call_self_json(service, editable, "write", &w1_body).await;
        let v1_id = w1
            .get("version")
            .and_then(JsonValue::as_str)
            .expect("v1 string")
            .to_string();
        assert!(v1_id.starts_with("1700000004000-"));

        assert!(blobs
            .get(&BlobKey::version(editable, &v1_id).expect("key"))
            .await
            .expect("raw snapshot")
            .is_some());
        assert!(blobs
            .get(&BlobKey::try_from("_versions/editable-doc/_latest").expect("key"))
            .await
            .expect("no mutable counter")
            .is_none());

        clock.set(1_700_000_005);
        let w2_body = serde_json::to_vec(&json!({ "html": v2_html })).expect("v2");
        let w2 = call_self_json(service, editable, "write", &w2_body).await;
        let v2_id = w2
            .get("version")
            .and_then(JsonValue::as_str)
            .expect("v2 string")
            .to_string();
        assert_ne!(v1_id, v2_id);

        let listed = call_self_json(service, editable, "versions", b"{}").await;
        assert_eq!(listed.get("versions"), Some(&json!([v1_id, v2_id])));

        let rb_body = serde_json::to_vec(&json!({ "version": v1_id })).expect("rb");
        let rb = call_self_json(service, editable, "rollback", &rb_body).await;
        assert_eq!(rb.get("restored_version"), Some(&json!(v1_id)));

        let after_rb = call_self_json(service, editable, "read", b"{}").await;
        assert_eq!(after_rb.get("html"), Some(&json!(v1_html)));

        service
            .delete(editable, auth_headers)
            .await
            .expect("delete artifact");
        assert_eq!(
            blobs
                .list_prefix("_versions/editable-doc/")
                .await
                .expect("list versions"),
            Vec::<BlobKey>::new()
        );
    }

    #[tokio::test]
    async fn default_empty_grant_allows_owner_viewer_and_agent_and_rejects_anon_viewer() {
        let blobs: DynBlobStore = Arc::new(InMemoryBlobStore::new());
        let clock = Arc::new(FixedClock::new(1_700_000_010));
        let plugin = SelfWritePlugin::new(Arc::clone(&blobs));
        let (service, owner_headers, other_headers) = make_service(blobs, clock);
        let slug = Slug::try_from("owner-editable").expect("slug");

        publish_html(&service, &owner_headers, &slug, json!({})).await;

        let anon_err = call_self(&service, &slug, CallerKind::Viewer, &[], "read", b"{}")
            .await
            .expect_err("anonymous viewer must get 403");
        assert!(matches!(anon_err, Error::Forbidden(_)));

        let other_err = call_self(
            &service,
            &slug,
            CallerKind::Viewer,
            &other_headers,
            "read",
            b"{}",
        )
        .await
        .expect_err("non-owner viewer must get 403");
        assert!(matches!(other_err, Error::Forbidden(_)));

        let owner_read = call_self(
            &service,
            &slug,
            CallerKind::Viewer,
            &owner_headers,
            "read",
            b"{}",
        )
        .await
        .expect("owner viewer read");
        assert_eq!(
            owner_read.get("html"),
            Some(&json!("<!doctype html><html><body>v0</body></html>"))
        );

        let agent_read = call_self_json(&service, &slug, "read", b"{}").await;
        assert_eq!(
            agent_read.get("html"),
            Some(&json!("<!doctype html><html><body>v0</body></html>"))
        );

        let caps = plugin.capabilities_schema(&json!({}));
        assert_eq!(caps.get("public_write"), Some(&json!(false)));
        assert_eq!(
            caps.get("policy").and_then(|p| p.get("public_write")),
            Some(&json!("boolean?"))
        );
    }

    #[tokio::test]
    async fn public_write_true_allows_anonymous_viewer_lifecycle() {
        let blobs: DynBlobStore = Arc::new(InMemoryBlobStore::new());
        let clock = Arc::new(FixedClock::new(1_700_000_020));
        let plugin = SelfWritePlugin::new(Arc::clone(&blobs));
        let (service, owner_headers, _) = make_service(blobs, clock.clone());
        let slug = Slug::try_from("public-editable").expect("slug");

        let policy = json!({ "public_write": true });
        publish_html(&service, &owner_headers, &slug, policy.clone()).await;

        let read_v0 = call_self(&service, &slug, CallerKind::Viewer, &[], "read", b"{}")
            .await
            .expect("anon read");
        assert_eq!(
            read_v0.get("html"),
            Some(&json!("<!doctype html><html><body>v0</body></html>"))
        );

        let v1_html = "<!doctype html><html><body>v1</body></html>";
        let w1_body = serde_json::to_vec(&json!({ "html": v1_html })).expect("v1");
        let w1 = call_self(&service, &slug, CallerKind::Viewer, &[], "write", &w1_body)
            .await
            .expect("anon write v1");
        let v1_id = w1
            .get("version")
            .and_then(JsonValue::as_str)
            .expect("v1 id")
            .to_string();

        clock.set(1_700_000_021);
        let v2_html = "<!doctype html><html><body>v2</body></html>";
        let w2_body = serde_json::to_vec(&json!({ "html": v2_html })).expect("v2");
        let w2 = call_self(&service, &slug, CallerKind::Viewer, &[], "write", &w2_body)
            .await
            .expect("anon write v2");
        let v2_id = w2
            .get("version")
            .and_then(JsonValue::as_str)
            .expect("v2 id")
            .to_string();

        let listed = call_self(&service, &slug, CallerKind::Viewer, &[], "versions", b"{}")
            .await
            .expect("anon versions");
        assert_eq!(listed.get("versions"), Some(&json!([v1_id, v2_id])));

        let rb_body = serde_json::to_vec(&json!({ "version": v1_id })).expect("rb");
        let rb = call_self(
            &service,
            &slug,
            CallerKind::Viewer,
            &[],
            "rollback",
            &rb_body,
        )
        .await
        .expect("anon rollback");
        assert_eq!(rb.get("restored_version"), Some(&json!(v1_id)));

        let after_rb = call_self(&service, &slug, CallerKind::Viewer, &[], "read", b"{}")
            .await
            .expect("anon read after rollback");
        assert_eq!(after_rb.get("html"), Some(&json!(v1_html)));

        let caps = plugin.capabilities_schema(&policy);
        assert_eq!(caps.get("public_write"), Some(&json!(true)));
    }

    #[tokio::test]
    async fn before_publish_validates_public_write_policy() {
        let blobs: DynBlobStore = Arc::new(InMemoryBlobStore::new());
        let plugin = SelfWritePlugin::new(blobs);

        for bad_policy in [json!({ "public_write": "yes" }), json!(true)] {
            let mut req = PublishRequest {
                slug: Slug::try_from("editable-doc").expect("slug"),
                visibility: Visibility::Public,
                grants: BTreeMap::from([(SELF_WRITE_PLUGIN_ID.to_string(), bad_policy.clone())]),
                assets: Vec::new(),
            };
            let err = plugin
                .before_publish(&mut req)
                .await
                .expect_err("invalid self policy must fail before_publish");
            assert!(
                matches!(err, Error::InvalidInput(_)),
                "policy {bad_policy} must return InvalidInput"
            );
        }

        for ok_policy in [
            json!({}),
            json!({ "public_write": null }),
            json!({ "public_write": false }),
            json!({ "public_write": true }),
            json!({ "allow": ["agent"] }),
        ] {
            let mut req = PublishRequest {
                slug: Slug::try_from("editable-doc").expect("slug"),
                visibility: Visibility::Public,
                grants: BTreeMap::from([(SELF_WRITE_PLUGIN_ID.to_string(), ok_policy)]),
                assets: Vec::new(),
            };
            plugin
                .before_publish(&mut req)
                .await
                .expect("valid self policy must pass before_publish");
        }
    }
}
