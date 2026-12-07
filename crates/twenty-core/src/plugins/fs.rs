use std::fmt;

use crate::{
    validate_content_type, AssetPath, BlobKey, DynBlobStore, Error, Plugin, PluginContext,
    PublishRequest, Slug,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};

use super::util::{
    decode_json_body, delete_blob_prefix, encode_json_response, parse_max_bytes_from_policy,
    policy_max_mb_f64,
};

const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";
const DEFAULT_FS_MAX_MB: u64 = 10;
const FS_PLUGIN_ID: &str = "fs";

/// Slug-scoped upload storage plugin backed by any [`crate::BlobStore`].
#[derive(Clone)]
pub struct FsPlugin {
    blobs: DynBlobStore,
}

impl fmt::Debug for FsPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FsPlugin").finish_non_exhaustive()
    }
}

impl FsPlugin {
    pub fn new(blobs: DynBlobStore) -> Self {
        Self { blobs }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFsPutRequest {
    path: AssetPath,
    #[serde(default = "default_content_type")]
    content_type: String,
    #[serde(default)]
    data_base64: Option<String>,
    #[serde(default)]
    data: Option<String>,
}

#[derive(Debug)]
enum FsPayload {
    Base64(String),
    Text(String),
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "RawFsPutRequest")]
struct FsPutRequest {
    path: AssetPath,
    content_type: String,
    payload: FsPayload,
}

impl TryFrom<RawFsPutRequest> for FsPutRequest {
    type Error = Error;

    fn try_from(raw: RawFsPutRequest) -> Result<Self, Self::Error> {
        let payload = match (raw.data_base64, raw.data) {
            (Some(b64), None) => FsPayload::Base64(b64),
            (None, Some(text)) => FsPayload::Text(text),
            (Some(_), Some(_)) => {
                return Err(Error::InvalidInput(
                    "provide either 'data_base64' or 'data', not both".to_string(),
                ));
            }
            (None, None) => {
                return Err(Error::InvalidInput(
                    "request must include 'data_base64' or 'data'".to_string(),
                ));
            }
        };
        Ok(Self {
            path: raw.path,
            content_type: raw.content_type,
            payload,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FsPathRequest {
    path: AssetPath,
}

#[derive(Serialize)]
struct FsGetResponse<'a> {
    path: &'a AssetPath,
    content_type: &'a str,
    size_bytes: usize,
    data_base64: &'a str,
    data: Option<&'a str>,
}

fn default_content_type() -> String {
    DEFAULT_CONTENT_TYPE.to_string()
}

fn decode_put_bytes(payload: &FsPayload, max_bytes: usize) -> Result<Vec<u8>, Error> {
    match payload {
        FsPayload::Base64(b64) => {
            // Bound encoded length before allocating decode buffer.
            let max_b64_len = base64::encoded_len(max_bytes, true).unwrap_or(usize::MAX);
            if b64.len() > max_b64_len {
                let estimated =
                    u64::try_from(base64::decoded_len_estimate(b64.len())).unwrap_or(u64::MAX);
                let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
                return Err(Error::PayloadTooLarge {
                    size: estimated,
                    max,
                });
            }
            let bytes = STANDARD
                .decode(b64)
                .map_err(|err| Error::InvalidInput(format!("invalid base64 payload: {err}")))?;
            if bytes.len() > max_bytes {
                let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
                return Err(Error::PayloadTooLarge { size, max });
            }
            Ok(bytes)
        }
        FsPayload::Text(text) => {
            let bytes = text.as_bytes();
            if bytes.len() > max_bytes {
                let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
                return Err(Error::PayloadTooLarge { size, max });
            }
            Ok(bytes.to_vec())
        }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for FsPlugin {
    fn id(&self) -> &'static str {
        FS_PLUGIN_ID
    }

    async fn before_publish(&self, req: &mut PublishRequest) -> Result<(), Error> {
        if let Some(policy) = req.grants.get(FS_PLUGIN_ID) {
            parse_max_bytes_from_policy(policy, DEFAULT_FS_MAX_MB)?;
        }
        Ok(())
    }

    async fn on_delete(&self, slug: &Slug) -> Result<(), Error> {
        delete_blob_prefix(&self.blobs, &format!("_uploads/{slug}/")).await
    }

    fn capabilities_schema(&self, policy: &JsonValue) -> JsonValue {
        let max_mb = policy_max_mb_f64(policy, DEFAULT_FS_MAX_MB);
        json!({
            "max_mb": max_mb,
            "methods": {
                "put": {
                    "description": "Uploads a file under the artifact's uploads prefix.",
                    "input": {
                        "path": "string",
                        "content_type": "string?",
                        "data_base64": "string?",
                        "data": "string?"
                    }
                },
                "get": {
                    "description": "Reads an uploaded file from the artifact's uploads prefix.",
                    "input": { "path": "string" }
                },
                "delete": {
                    "description": "Deletes an uploaded file from the artifact's uploads prefix.",
                    "input": { "path": "string" }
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
            "put" => {
                let req: FsPutRequest = decode_json_body(body)?;
                let key = BlobKey::upload(&ctx.slug, &req.path);
                let content_type = req.content_type.trim();
                validate_content_type(content_type)?;
                let max_bytes = parse_max_bytes_from_policy(&ctx.grant_policy, DEFAULT_FS_MAX_MB)?;
                let bytes = decode_put_bytes(&req.payload, max_bytes)?;
                self.blobs.put(&key, &bytes, content_type).await?;
                encode_json_response(&json!({
                    "ok": true,
                    "path": req.path,
                    "content_type": content_type,
                    "size_bytes": bytes.len(),
                }))
            }
            "get" => {
                let req: FsPathRequest = decode_json_body(body)?;
                let key = BlobKey::upload(&ctx.slug, &req.path);
                let Some((bytes, content_type)) = self.blobs.get(&key).await? else {
                    return Err(Error::NotFound(format!("upload '{}' not found", req.path)));
                };
                let data_base64 = STANDARD.encode(&bytes);
                let data = std::str::from_utf8(&bytes).ok();
                encode_json_response(&FsGetResponse {
                    path: &req.path,
                    content_type: &content_type,
                    size_bytes: bytes.len(),
                    data_base64: &data_base64,
                    data,
                })
            }
            "delete" => {
                let req: FsPathRequest = decode_json_body(body)?;
                let key = BlobKey::upload(&ctx.slug, &req.path);
                let existed = self.blobs.get(&key).await?.is_some();
                if existed {
                    self.blobs.delete(&key).await?;
                }
                encode_json_response(&json!({ "deleted": existed }))
            }
            _ => Err(Error::NotFound(format!(
                "unknown method '{method}' on plugin '{FS_PLUGIN_ID}'"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use crate::{
        BearerAuth, CallerKind, FixedClock, InMemoryBlobStore, InMemoryMetaStore, PublishAsset,
        PublishRequest, SecretString, ServiceConfig, Twenty, Visibility,
    };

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
    async fn upload_get_delete_on_delete_and_reject_traversal() {
        let blobs: DynBlobStore = Arc::new(InMemoryBlobStore::new());
        let plugin = Arc::new(FsPlugin::new(Arc::clone(&blobs)));
        let my_site = Slug::try_from("my-site").expect("slug");

        let put_body = serde_json::to_vec(&json!({
            "path": "images/hello.html",
            "content_type": "text/html",
            "data_base64": STANDARD.encode(b"<script>alert(1)</script>")
        }))
        .expect("put body");
        plugin
            .handle(ctx("my-site", json!({})), "put", &put_body)
            .await
            .expect("put");

        let raw_upload_key = BlobKey::upload(
            &my_site,
            &AssetPath::try_from("images/hello.html").expect("path"),
        );
        assert!(blobs.get(&raw_upload_key).await.expect("raw get").is_some());

        let service = Twenty::new(
            ServiceConfig::new(
                "share.example.com",
                SecretString::new("test-signing-secret").expect("secret"),
            ),
            Arc::clone(&blobs),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(BearerAuth::new().with_token(
                SecretString::new("tok").expect("secret"),
                "alice@example.com",
            )),
            Arc::new(FixedClock::new(1_700_000_000)),
        )
        .expect("service")
        .with_plugin(plugin.clone());

        let auth_headers = vec![("authorization".to_string(), "Bearer tok".to_string())];
        service
            .publish(
                &auth_headers,
                PublishRequest {
                    slug: my_site.clone(),
                    visibility: Visibility::Public,
                    grants: BTreeMap::new(),
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html".to_string(),
                        bytes: b"<h1>ok</h1>".to_vec(),
                    }],
                },
            )
            .await
            .expect("publish");

        let direct_err = service
            .serve(
                &my_site,
                &AssetPath::try_from("uploads/images/hello.html").expect("path"),
                &[],
                None,
            )
            .await
            .expect_err("uploads path must not be served");
        assert_eq!(direct_err.status_code(), 404);

        let get_body = serde_json::to_vec(&json!({ "path": "images/hello.html" })).expect("get");
        let fetched: JsonValue = serde_json::from_slice(
            &plugin
                .handle(ctx("my-site", json!({})), "get", &get_body)
                .await
                .expect("get"),
        )
        .expect("json");
        assert_eq!(
            fetched.get("data"),
            Some(&json!("<script>alert(1)</script>"))
        );
        assert_eq!(fetched.get("content_type"), Some(&json!("text/html")));

        verify_delete_and_traversal(
            &plugin,
            &service,
            &blobs,
            &my_site,
            &auth_headers,
            &put_body,
            &get_body,
            &raw_upload_key,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_delete_and_traversal(
        plugin: &FsPlugin,
        service: &Twenty,
        blobs: &DynBlobStore,
        my_site: &Slug,
        auth_headers: &[(String, String)],
        put_body: &[u8],
        get_body: &[u8],
        raw_upload_key: &BlobKey,
    ) {
        let del: JsonValue = serde_json::from_slice(
            &plugin
                .handle(ctx("my-site", json!({})), "delete", get_body)
                .await
                .expect("delete"),
        )
        .expect("json");
        assert_eq!(del, json!({ "deleted": true }));
        assert!(blobs.get(raw_upload_key).await.expect("raw gone").is_none());

        plugin
            .handle(ctx("my-site", json!({})), "put", put_body)
            .await
            .expect("re-put");
        service
            .delete(my_site, auth_headers)
            .await
            .expect("delete artifact");
        assert_eq!(
            blobs.list_prefix("_uploads/my-site/").await.expect("list"),
            Vec::<BlobKey>::new()
        );

        for bad_path in [
            "../index.html",
            "a/../../secret.txt",
            "/etc/passwd",
            "a\\b",
            "_meta.json",
        ] {
            let bad_put = serde_json::to_vec(&json!({
                "path": bad_path,
                "data": "evil"
            }))
            .expect("bad put");
            let err = plugin
                .handle(ctx("my-site", json!({})), "put", &bad_put)
                .await
                .expect_err("expected traversal error");
            assert_eq!(err.status_code(), 400);
        }

        for bad_body in [
            json!({ "path": "a.txt", "content_type": "text/plain\r\nX-Evil: 1", "data": "ok" }),
            json!({ "path": "a.txt", "content_type": "   ", "data": "ok" }),
            json!({ "path": "a.txt", "data": "a", "data_base64": STANDARD.encode(b"a") }),
            json!({ "path": "a.txt" }),
        ] {
            let bytes = serde_json::to_vec(&bad_body).expect("bad body");
            let err = plugin
                .handle(ctx("my-site", json!({})), "put", &bytes)
                .await
                .expect_err("invalid put request must fail");
            assert_eq!(err.status_code(), 400);
        }

        let mut bad_grants = BTreeMap::new();
        bad_grants.insert(FS_PLUGIN_ID.to_string(), json!({ "max_mb": 0 }));
        let mut bad_publish = PublishRequest {
            slug: my_site.clone(),
            visibility: Visibility::Public,
            grants: bad_grants,
            assets: Vec::new(),
        };
        let pub_err = plugin
            .before_publish(&mut bad_publish)
            .await
            .expect_err("invalid fs max_mb must fail at publish time");
        assert_eq!(pub_err.status_code(), 400);
    }
}
