#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value as JsonValue};
use twenty_core::{
    AssetPath, BearerAuth, CallerKind, Error, FixedClock, InMemoryBlobStore, InMemoryMetaStore,
    Plugin, PluginCall, PluginContext, PublishAsset, PublishRequest, SecretString,
    SecurityHeadersPlugin, ServiceConfig, SignedQuery, Slug, Twenty, Visibility, GRANTED_CSP,
    STRICT_CSP,
};

struct EchoPlugin {
    id: &'static str,
    snippet: Option<&'static str>,
    deleted: Arc<Mutex<Vec<Slug>>>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for EchoPlugin {
    fn id(&self) -> &'static str {
        self.id
    }

    async fn on_delete(&self, slug: &Slug) -> Result<(), Error> {
        self.deleted
            .lock()
            .map_err(|_| Error::Plugin("lock poisoned".to_string()))?
            .push(slug.clone());
        Ok(())
    }

    fn capabilities_schema(&self, policy: &JsonValue) -> JsonValue {
        json!({
            "methods": ["ping"],
            "policy": policy,
        })
    }

    fn client_snippet(&self, _policy: &JsonValue) -> Option<String> {
        self.snippet.map(ToString::to_string)
    }

    async fn handle(
        &self,
        ctx: PluginContext,
        method: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let payload = json!({
            "plugin": self.id,
            "slug": ctx.slug,
            "method": method,
            "caller": ctx.caller,
            "body": String::from_utf8_lossy(body),
        });
        serde_json::to_vec(&payload).map_err(|err| Error::Plugin(err.to_string()))
    }
}

fn auth_header(token: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Bearer {token}"))]
}

fn slug(s: &str) -> Slug {
    Slug::try_from(s).expect("valid slug")
}

fn asset_path(s: &str) -> AssetPath {
    AssetPath::try_from(s).expect("valid asset path")
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s).expect("valid secret")
}

fn make_service(
    max_upload_bytes: Option<u64>,
    now: i64,
) -> (Twenty, Arc<FixedClock>, Arc<Mutex<Vec<Slug>>>) {
    let mut config = ServiceConfig::new("example.test", secret("test-signing-secret-0123456789"));
    if let Some(limit) = max_upload_bytes {
        config = config.with_max_upload_bytes(limit);
    }
    let auth = BearerAuth::new()
        .with_token(secret("alice-token"), "alice")
        .with_token(secret("bob-token"), "bob");
    let clock = Arc::new(FixedClock::new(now));
    let dyn_clock: twenty_core::DynClock = clock.clone();
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let svc = Twenty::new(
        config,
        Arc::new(InMemoryBlobStore::new()),
        Arc::new(InMemoryMetaStore::new()),
        Arc::new(auth),
        dyn_clock,
    )
    .expect("valid service config")
    .with_plugin(Arc::new(SecurityHeadersPlugin::new()))
    .with_plugin(Arc::new(EchoPlugin {
        id: "db",
        snippet: None,
        deleted: Arc::clone(&deleted),
    }))
    .with_plugin(Arc::new(EchoPlugin {
        id: "local-ai",
        snippet: Some("{ ready: () => true }"),
        deleted: Arc::new(Mutex::new(Vec::new())),
    }))
    .with_plugin(Arc::new(EchoPlugin {
        id: "self-write",
        snippet: None,
        deleted: Arc::new(Mutex::new(Vec::new())),
    }));
    (svc, clock, deleted)
}

fn sample_asset(path: &str, body: &[u8]) -> PublishAsset {
    PublishAsset {
        path: asset_path(path),
        content_type: "text/html; charset=utf-8".to_string(),
        bytes: body.to_vec(),
    }
}

fn parse_signed_query(signed_url: &str) -> SignedQuery {
    let query = signed_url
        .split_once('?')
        .expect("signed url must contain query string")
        .1;
    let mut exp = None;
    let mut sig = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "exp" => exp = Some(v.parse::<i64>().expect("valid integer exp")),
                "sig" => sig = Some(v.to_string()),
                _ => {}
            }
        }
    }
    SignedQuery {
        exp: exp.expect("exp param"),
        sig: sig.expect("sig param"),
    }
}

#[tokio::test]
async fn publish_and_serve_visibility_modes_and_security_headers() {
    let now = 1_700_000_000;
    let (svc, clock, _) = make_service(None, now);

    let pub_res = svc
        .publish(
            &auth_header("alice-token"),
            PublishRequest {
                slug: slug("demo-public"),
                visibility: Visibility::Public,
                grants: BTreeMap::new(),
                assets: vec![sample_asset("index.html", b"<h1>Public</h1>")],
            },
        )
        .await
        .expect("publish public");
    assert_eq!(pub_res.url, "https://demo-public.example.test/");
    assert!(pub_res.signed_url.is_none());

    let served = svc
        .serve(&slug("demo-public"), &asset_path("index.html"), &[], None)
        .await
        .expect("serve public without auth");
    assert_eq!(served.bytes, b"<h1>Public</h1>");
    assert!(served
        .headers
        .iter()
        .any(|(k, v)| k == "X-Content-Type-Options" && v == "nosniff"));
    assert!(served
        .headers
        .iter()
        .any(|(k, v)| k == "Referrer-Policy" && v == "no-referrer"));
    assert!(served
        .headers
        .iter()
        .any(|(k, v)| k == "X-Robots-Tag" && v == "noindex"));
    assert!(served
        .headers
        .iter()
        .any(|(k, v)| k == "Content-Security-Policy" && v == STRICT_CSP));

    svc.publish(
        &auth_header("alice-token"),
        PublishRequest {
            slug: slug("demo-private"),
            visibility: Visibility::Private,
            grants: BTreeMap::new(),
            assets: vec![sample_asset("index.html", b"<h1>Private</h1>")],
        },
    )
    .await
    .expect("publish private");

    let unauthed = svc
        .serve(&slug("demo-private"), &asset_path("index.html"), &[], None)
        .await
        .expect_err("private without auth must fail");
    assert_eq!(unauthed.status_code(), 401);

    let authed = svc
        .serve(
            &slug("demo-private"),
            &asset_path("index.html"),
            &auth_header("bob-token"),
            None,
        )
        .await
        .expect("private with auth must succeed");
    assert_eq!(authed.bytes, b"<h1>Private</h1>");

    verify_signed_visibility(&svc, &clock, now).await;
}

async fn verify_signed_visibility(svc: &Twenty, clock: &FixedClock, now: i64) {
    let signed_res = svc
        .publish(
            &auth_header("alice-token"),
            PublishRequest {
                slug: slug("demo-signed"),
                visibility: Visibility::Signed {
                    expires_at: now + 60,
                },
                grants: BTreeMap::new(),
                assets: vec![sample_asset("index.html", b"<h1>Signed</h1>")],
            },
        )
        .await
        .expect("publish signed");
    let signed_url = signed_res.signed_url.expect("signed_url must be minted");
    let valid_query = parse_signed_query(&signed_url);

    clock.set(now + 10);
    let served_signed = svc
        .serve(
            &slug("demo-signed"),
            &asset_path("index.html"),
            &[],
            Some(&valid_query),
        )
        .await
        .expect("valid signed link must succeed");
    assert_eq!(served_signed.bytes, b"<h1>Signed</h1>");

    clock.set(now + 60);
    let expired_err = svc
        .serve(
            &slug("demo-signed"),
            &asset_path("index.html"),
            &[],
            Some(&valid_query),
        )
        .await
        .expect_err("expired signed link must fail");
    assert_eq!(expired_err.status_code(), 401);

    clock.set(now + 10);
    let mut tampered = valid_query.clone();
    let flipped_prefix = if tampered.sig.starts_with("00") {
        "ff"
    } else {
        "00"
    };
    tampered.sig = format!("{flipped_prefix}{}", tampered.sig.get(2..).unwrap_or(""));
    let tampered_err = svc
        .serve(
            &slug("demo-signed"),
            &asset_path("index.html"),
            &[],
            Some(&tampered),
        )
        .await
        .expect_err("tampered signature must fail");
    assert_eq!(tampered_err.status_code(), 401);
}

#[tokio::test]
async fn slug_validation_path_traversal_size_cap_and_redaction() {
    let (svc, _, _) = make_service(Some(32), 1_700_000_000);

    assert!(Slug::try_from("ui").is_ok());
    for bad_slug in ["a", "-abc", "abc-", "BadSlug", "bad_slug", &"a".repeat(65)] {
        let err = Slug::try_from(bad_slug).expect_err("invalid slug must be rejected");
        assert_eq!(err.status_code(), 400, "slug={bad_slug}");
    }

    for bad_path in [
        "../secret.txt",
        "assets/../../etc/passwd",
        "/etc/passwd",
        "dir\\file.js",
        "file\0.html",
        "",
    ] {
        let err = AssetPath::try_from(bad_path).expect_err("invalid asset path must be rejected");
        assert_eq!(err.status_code(), 400, "path={bad_path}");
    }

    let too_big = svc
        .publish(
            &auth_header("alice-token"),
            PublishRequest {
                slug: slug("valid-slug"),
                visibility: Visibility::Public,
                grants: BTreeMap::new(),
                assets: vec![sample_asset("index.html", &[b'x'; 33])],
            },
        )
        .await
        .expect_err("oversized upload must fail");
    assert_eq!(too_big.status_code(), 413);

    let cfg_debug = format!("{:?}", svc.config());
    assert!(!cfg_debug.contains("test-signing-secret"));
    assert!(cfg_debug.contains("[REDACTED]"));

    let auth_debug = format!(
        "{:?}",
        BearerAuth::new().with_token(secret("super-secret"), "alice")
    );
    assert!(!auth_debug.contains("super-secret"));
    assert!(auth_debug.contains("[REDACTED]"));

    let unknown_cfg: Result<ServiceConfig, _> = serde_json::from_value(json!({
        "base_domain": "example.test",
        "signing_secret": "s",
        "extra_field": true
    }));
    assert!(unknown_cfg.is_err());
}

#[tokio::test]
async fn grants_audience_enforcement_and_client_js_generation() {
    let (svc, _, _) = make_service(None, 1_700_000_000);
    let app_slug = slug("agent-app");

    let mut grants = BTreeMap::new();
    grants.insert("local-ai".to_string(), json!({ "model": "tiny" }));
    grants.insert(
        "self-write".to_string(),
        json!({ "allow": ["agent"], "max_revisions": 5 }),
    );

    svc.publish(
        &auth_header("alice-token"),
        PublishRequest {
            slug: app_slug.clone(),
            visibility: Visibility::Public,
            grants,
            assets: vec![sample_asset("index.html", b"<p>app</p>")],
        },
    )
    .await
    .expect("publish with grants");

    let served = svc
        .serve(&app_slug, &asset_path("index.html"), &[], None)
        .await
        .expect("serve granted app");
    assert!(served
        .headers
        .iter()
        .any(|(k, v)| k == "Content-Security-Policy" && v == GRANTED_CSP));

    let ungranted = svc
        .invoke_plugin(
            PluginCall {
                slug: &app_slug,
                plugin_id: "db",
                method: "ping",
                body: b"{}",
                caller: CallerKind::Agent,
            },
            &[],
            None,
        )
        .await
        .expect_err("ungranted plugin must be 403");
    assert_eq!(ungranted.status_code(), 403);

    let viewer_denied = svc
        .invoke_plugin(
            PluginCall {
                slug: &app_slug,
                plugin_id: "self-write",
                method: "ping",
                body: b"hello",
                caller: CallerKind::Viewer,
            },
            &[],
            None,
        )
        .await
        .expect_err("viewer must be denied agent-only plugin");
    assert_eq!(viewer_denied.status_code(), 403);

    let agent_ok = svc
        .invoke_plugin(
            PluginCall {
                slug: &app_slug,
                plugin_id: "self-write",
                method: "ping",
                body: b"hello",
                caller: CallerKind::Agent,
            },
            &[],
            None,
        )
        .await
        .expect("agent must be allowed agent-only plugin");
    let decoded: JsonValue = serde_json::from_slice(&agent_ok).expect("valid json response");
    assert_eq!(decoded.get("plugin"), Some(&json!("self-write")));
    assert_eq!(decoded.get("caller"), Some(&json!("agent")));
    assert_eq!(decoded.get("slug"), Some(&json!("agent-app")));

    let js = svc
        .client_js(&app_slug, &[], None)
        .await
        .expect("generate client_js");
    assert!(js.contains("capabilities:async()=>"));
    assert!(js.contains("twenty[\"local-ai\"] = ({ ready: () => true });"));
    assert!(!js.contains("self-write"));
    assert!(!js.contains("\"db\""));
}

#[tokio::test]
async fn list_and_delete_enforce_ownership_and_invoke_on_delete() {
    let now = 1_700_000_000;
    let (svc, clock, deleted) = make_service(None, now);
    let alice_slug = slug("alice-site");
    let bob_slug = slug("bob-site");

    let signed_res = svc
        .publish(
            &auth_header("alice-token"),
            PublishRequest {
                slug: alice_slug.clone(),
                visibility: Visibility::Signed {
                    expires_at: now + 300,
                },
                grants: BTreeMap::new(),
                assets: vec![sample_asset("index.html", b"alice")],
            },
        )
        .await
        .expect("alice publish");

    svc.publish(
        &auth_header("bob-token"),
        PublishRequest {
            slug: bob_slug.clone(),
            visibility: Visibility::Public,
            grants: BTreeMap::new(),
            assets: vec![sample_asset("index.html", b"bob")],
        },
    )
    .await
    .expect("bob publish");

    assert_eq!(
        svc.list(&[])
            .await
            .expect_err("unauthed list")
            .status_code(),
        401
    );
    assert_eq!(
        svc.delete(&alice_slug, &[])
            .await
            .expect_err("unauthed delete")
            .status_code(),
        401
    );

    let alice_list = svc
        .list(&auth_header("alice-token"))
        .await
        .expect("alice list");
    assert_eq!(alice_list.len(), 1);
    assert_eq!(
        alice_list.first().expect("alice artifact").slug,
        "alice-site"
    );

    let bob_list = svc.list(&auth_header("bob-token")).await.expect("bob list");
    assert_eq!(bob_list.len(), 1);
    assert_eq!(bob_list.first().expect("bob artifact").slug, "bob-site");

    let bob_del = svc
        .delete(&alice_slug, &auth_header("bob-token"))
        .await
        .expect_err("non-owner delete must be 403");
    assert_eq!(bob_del.status_code(), 403);

    let bob_overwrite = svc
        .publish(
            &auth_header("bob-token"),
            PublishRequest {
                slug: alice_slug.clone(),
                visibility: Visibility::Public,
                grants: BTreeMap::new(),
                assets: vec![sample_asset("index.html", b"hijack")],
            },
        )
        .await
        .expect_err("non-owner overwrite must be 403");
    assert_eq!(bob_overwrite.status_code(), 403);

    svc.delete(&alice_slug, &auth_header("alice-token"))
        .await
        .expect("owner delete succeeds");
    assert_eq!(*deleted.lock().expect("lock"), vec![alice_slug.clone()]);

    clock.set(now + 10);
    let query = parse_signed_query(signed_res.signed_url.as_deref().expect("signed url"));
    let after_del = svc
        .serve(&alice_slug, &asset_path("index.html"), &[], Some(&query))
        .await
        .expect_err("deleted artifact must return 404");
    assert_eq!(after_del.status_code(), 404);
}

#[tokio::test]
async fn clean_directory_index_and_extensionless_html_resolution() {
    let (svc, _, _) = make_service(None, 1_700_000_000);
    let site = slug("static-blog");

    svc.publish(
        &auth_header("alice-token"),
        PublishRequest {
            slug: site.clone(),
            visibility: Visibility::Public,
            grants: BTreeMap::new(),
            assets: vec![
                sample_asset("index.html", b"<h1>Home</h1>"),
                sample_asset("blog/post/index.html", b"<h1>Post</h1>"),
                sample_asset("about.html", b"<h1>About</h1>"),
                sample_asset("style.css.html", b"<h1>Should Not Match</h1>"),
            ],
        },
    )
    .await
    .expect("publish static blog");

    let post_clean = svc
        .serve(&site, &asset_path("blog/post"), &[], None)
        .await
        .expect("resolve blog/post to blog/post/index.html");
    assert_eq!(post_clean.bytes, b"<h1>Post</h1>");

    let post_explicit = svc
        .serve(&site, &asset_path("blog/post/index.html"), &[], None)
        .await
        .expect("resolve explicit blog/post/index.html");
    assert_eq!(post_explicit.bytes, b"<h1>Post</h1>");

    let about_clean = svc
        .serve(&site, &asset_path("about"), &[], None)
        .await
        .expect("resolve about to about.html");
    assert_eq!(about_clean.bytes, b"<h1>About</h1>");

    let missing_css = svc
        .serve(&site, &asset_path("style.css"), &[], None)
        .await
        .expect_err("dotted path must not resolve to style.css.html");
    assert_eq!(missing_css.status_code(), 404);
}
