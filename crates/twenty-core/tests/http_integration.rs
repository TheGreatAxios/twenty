#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use serde_json::{json, Value as JsonValue};
use tower::ServiceExt;
use twenty_core::http::{build_router, HttpOptions};
use twenty_core::{
    AssetPath, BearerAuth, Error, FixedClock, InMemoryBlobStore, InMemoryMetaStore, Plugin,
    PluginContext, PublishAsset, PublishRequest, PublishResponse, SecretString,
    SecurityHeadersPlugin, ServiceConfig, Slug, Twenty, Visibility,
};

struct EchoPlugin;

#[async_trait::async_trait]
impl Plugin for EchoPlugin {
    fn id(&self) -> &'static str {
        "echo"
    }

    fn capabilities_schema(&self, _policy: &JsonValue) -> JsonValue {
        json!({ "methods": ["ping"] })
    }

    async fn handle(
        &self,
        ctx: PluginContext,
        method: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if method != "ping" {
            return Err(Error::NotFound(format!("unknown method '{method}'")));
        }
        let payload = json!({
            "slug": ctx.slug,
            "caller": ctx.caller,
            "bytes": body.len(),
        });
        serde_json::to_vec(&payload).map_err(|err| Error::Plugin(err.to_string()))
    }
}

fn test_router_with_domain(base_domain: &str, now_unix: i64) -> axum::Router {
    let config = ServiceConfig::new(
        base_domain,
        SecretString::new("test-secret-key-for-http-suite").expect("secret"),
    );
    let auth = BearerAuth::new().with_token(
        SecretString::new("owner-token").expect("secret"),
        "alice@example.com",
    );
    let service = Twenty::new(
        config,
        Arc::new(InMemoryBlobStore::new()),
        Arc::new(InMemoryMetaStore::new()),
        Arc::new(auth),
        Arc::new(FixedClock::new(now_unix)),
    )
    .expect("service")
    .with_plugin(Arc::new(SecurityHeadersPlugin::new()))
    .with_plugin(Arc::new(EchoPlugin));

    let opts = HttpOptions::new();
    build_router(Arc::new(service), opts)
}

fn test_router(now_unix: i64) -> axum::Router {
    test_router_with_domain("example.com", now_unix)
}

async fn body_bytes(resp: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body")
        .to_vec()
}

#[tokio::test]
async fn healthz_and_full_lifecycle_subdomain_and_path_fallback() {
    let now = 1_700_000_000;
    let app = test_router(now);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .header(header::HOST, "example.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let json_val: JsonValue = serde_json::from_slice(&body_bytes(resp).await).expect("json");
    assert_eq!(json_val, json!({ "status": "ok" }));

    let mut grants = BTreeMap::new();
    grants.insert("echo".to_string(), json!({ "allow": ["viewer"] }));
    let pub_req = PublishRequest {
        slug: Slug::try_from("demo-public").expect("slug"),
        visibility: Visibility::Public,
        grants,
        assets: vec![
            PublishAsset {
                path: AssetPath::try_from("index.html").expect("path"),
                content_type: "text/html".to_string(),
                bytes: b"<h1>Public</h1>".to_vec(),
            },
            PublishAsset {
                path: AssetPath::try_from("style.css").expect("path"),
                content_type: "text/css".to_string(),
                bytes: b"body{color:black}".to_vec(),
            },
        ],
    };

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/publish")
                .header(header::HOST, "example.com")
                .header(header::AUTHORIZATION, "Bearer owner-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&pub_req).expect("encode")))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let published: PublishResponse =
        serde_json::from_slice(&body_bytes(resp).await).expect("decode publish");
    assert_eq!(published.artifact.slug, "demo-public");
    assert_eq!(published.url, "https://demo-public.example.com/");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "demo-public.example.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/html")
    );
    assert!(resp.headers().contains_key("content-security-policy"));
    assert_eq!(body_bytes(resp).await, b"<h1>Public</h1>");

    verify_non_localhost_path_fallback_disabled(&app).await;
    verify_client_js_and_plugins(&app).await;
    verify_list_and_delete(&app).await;
}

async fn verify_non_localhost_path_fallback_disabled(app: &axum::Router) {
    for (host, uri) in [
        ("example.com", "/d/demo-public/style.css"),
        ("localhost:8080", "/d/demo-public/style.css"),
        ("example.com", "/d/demo-public/client/twenty.js"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, host)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected /d/ fallback disabled on non-localhost for host={host} uri={uri}"
        );
    }
}

async fn verify_client_js_and_plugins(app: &axum::Router) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/client/twenty.js")
                .header(header::HOST, "demo-public.example.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let script = String::from_utf8(body_bytes(resp).await).expect("utf8");
    assert!(script.contains("window.twenty"));
    assert!(script.contains("echo"));

    // CSRF guard: missing Content-Type must be rejected.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/_plugins/echo/ping")
                .header(header::HOST, "demo-public.example.com")
                .body(Body::from(r#"{"hi":true}"#))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // CSRF guard: wrong Content-Type must be rejected.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/_plugins/echo/ping")
                .header(header::HOST, "demo-public.example.com")
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from(r#"{"hi":true}"#))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // CSRF guard: cross-origin Origin header must be rejected with 403.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/_plugins/echo/ping")
                .header(header::HOST, "demo-public.example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "https://other.example.com")
                .body(Body::from(r#"{"hi":true}"#))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Valid same-origin JSON plugin call succeeds (including charset param).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/_plugins/echo/ping")
                .header(header::HOST, "demo-public.example.com")
                .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                .header(header::ORIGIN, "https://demo-public.example.com")
                .body(Body::from(r#"{"hi":true}"#))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let val: JsonValue = serde_json::from_slice(&body_bytes(resp).await).expect("json");
    assert_eq!(val.get("slug"), Some(&json!("demo-public")));
    assert_eq!(val.get("caller"), Some(&json!("viewer")));
}

async fn verify_list_and_delete(app: &axum::Router) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/docs")
                .header(header::HOST, "example.com")
                .header(header::AUTHORIZATION, "Bearer owner-token")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let docs: Vec<JsonValue> = serde_json::from_slice(&body_bytes(resp).await).expect("json");
    assert_eq!(docs.len(), 1);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/docs/demo-public")
                .header(header::HOST, "example.com")
                .header(header::AUTHORIZATION, "Bearer owner-token")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/d/demo-public")
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let err_json: JsonValue = serde_json::from_slice(&body_bytes(resp).await).expect("json");
    assert!(err_json.get("error").and_then(JsonValue::as_str).is_some());
}

#[tokio::test]
async fn private_and_signed_visibility_enforcement() {
    let now = 1_700_000_000;
    let app = test_router(now);

    // Missing Host/authority must fail closed (404) on API routes.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/docs")
                .header(header::AUTHORIZATION, "Bearer owner-token")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let private_req = PublishRequest {
        slug: Slug::try_from("secret-doc").expect("slug"),
        visibility: Visibility::Private,
        grants: BTreeMap::new(),
        assets: vec![PublishAsset {
            path: AssetPath::try_from("index.html").expect("path"),
            content_type: "text/html".to_string(),
            bytes: b"private-body".to_vec(),
        }],
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/publish")
                .header(header::HOST, "example.com")
                .header(header::AUTHORIZATION, "Bearer owner-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&private_req).expect("encode"),
                ))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "secret-doc.example.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "secret-doc.example.com")
                .header(header::AUTHORIZATION, "Bearer owner-token")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_bytes(resp).await, b"private-body");

    verify_signed_doc(&app, now).await;
}

#[tokio::test]
async fn localhost_path_fallback_serves_assets_and_plugins() {
    let app = test_router_with_domain("localhost", 1_700_000_000);
    let mut grants = BTreeMap::new();
    grants.insert("echo".to_string(), json!({ "allow": ["viewer"] }));
    let pub_req = PublishRequest {
        slug: Slug::try_from("local-demo").expect("slug"),
        visibility: Visibility::Public,
        grants,
        assets: vec![PublishAsset {
            path: AssetPath::try_from("index.html").expect("path"),
            content_type: "text/html".to_string(),
            bytes: b"<h1>Local</h1>".to_vec(),
        }],
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/publish")
                .header(header::HOST, "localhost:8787")
                .header(header::AUTHORIZATION, "Bearer owner-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&pub_req).expect("encode")))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/d/local-demo/")
                .header(header::HOST, "localhost:8787")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_bytes(resp).await, b"<h1>Local</h1>");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/d/local-demo/_plugins/echo/ping")
                .header(header::HOST, "localhost:8787")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"ok":true}"#))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
}

async fn verify_signed_doc(app: &axum::Router, now: i64) {
    let signed_req = PublishRequest {
        slug: Slug::try_from("signed-doc").expect("slug"),
        visibility: Visibility::Signed {
            expires_at: now + 600,
        },
        grants: BTreeMap::new(),
        assets: vec![PublishAsset {
            path: AssetPath::try_from("index.html").expect("path"),
            content_type: "text/html".to_string(),
            bytes: b"signed-body".to_vec(),
        }],
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/publish")
                .header(header::HOST, "example.com")
                .header(header::AUTHORIZATION, "Bearer owner-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&signed_req).expect("encode")))
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    let published: PublishResponse =
        serde_json::from_slice(&body_bytes(resp).await).expect("decode");
    let signed_url = published.signed_url.expect("signed url");
    let query = signed_url.split_once('?').expect("query").1;

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "signed-doc.example.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/?{query}"))
                .header(header::HOST, "signed-doc.example.com")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_bytes(resp).await, b"signed-body");
}
