#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value as JsonValue};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use twenty_core::{
    build_router, fixed_clock, sign_session_cookie, AssetPath, Email, HttpOptions, InMemoryAssets,
    InMemoryState, MagicLinkConfig, MailSender, PublishAsset, PublishRequest, SecretString,
    ServiceConfig, Slug, Twenty, Visibility, DEFAULT_SESSION_TTL_SECS, DEFAULT_TOKEN_TTL_SECS,
    SESSION_COOKIE_NAME,
};

const SECRET: &str = "test-signing-secret-at-least-32-bytes";
const ADMIN_TOKEN: &str = "admin-static-token";
const ADMIN_EMAIL: &str = "admin@example.com";
const MEMBER_EMAIL: &str = "member@example.com";
const BASE_DOMAIN: &str = "twenty.test";

type SentMail = Arc<Mutex<Vec<(String, String, String)>>>;

fn test_app() -> (axum::Router, Arc<std::sync::atomic::AtomicI64>, SentMail) {
    let (now, clock) = fixed_clock(1_700_000_000);
    let assets = Arc::new(InMemoryAssets::new());
    let state = Arc::new(InMemoryState::new());
    let secret = SecretString::new(SECRET).expect("secret");
    let config = ServiceConfig::new(BASE_DOMAIN, secret.clone());
    let service = Twenty::new(config, assets, state, clock)
        .expect("service")
        .with_admins(vec![Email::try_from(ADMIN_EMAIL).expect("admin email")])
        .with_static_token(SecretString::new(ADMIN_TOKEN).expect("token"), ADMIN_EMAIL);

    let sent = Arc::new(Mutex::new(Vec::new()));
    let sent_clone = Arc::clone(&sent);
    let mailer: MailSender = Arc::new(move |to, subject, body| {
        let sent_inner = Arc::clone(&sent_clone);
        Box::pin(async move {
            sent_inner.lock().expect("lock").push((to, subject, body));
            Ok(())
        })
    });

    let opts = HttpOptions::new()
        .with_magic_link(MagicLinkConfig {
            signing_secret: secret,
            base_url: format!("https://{BASE_DOMAIN}"),
            token_ttl_secs: DEFAULT_TOKEN_TTL_SECS,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
        })
        .with_mailer(mailer);

    (build_router(Arc::new(service), opts), now, sent)
}

async fn send_json(
    router: &axum::Router,
    method: Method,
    host: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<JsonValue>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, host);
    if let Some(a) = auth {
        if a.starts_with(SESSION_COOKIE_NAME) {
            builder = builder.header(header::COOKIE, a);
        } else {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {a}"));
        }
    }
    let req = if let Some(val) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&val).expect("json")))
            .expect("req")
    } else {
        builder.body(Body::empty()).expect("req")
    };
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("bytes")
        .to_vec();
    (status, headers, bytes)
}

fn publish_payload(
    slug: &str,
    visibility: Visibility,
    grants: BTreeMap<String, JsonValue>,
) -> JsonValue {
    let req = PublishRequest {
        slug: Slug::try_from(slug).expect("slug"),
        visibility,
        grants,
        assets: vec![PublishAsset {
            path: AssetPath::try_from("index.html").expect("path"),
            content_type: "text/html; charset=utf-8".to_string(),
            bytes: b"<h1>hello</h1>".to_vec(),
        }],
    };
    serde_json::to_value(req).expect("serialize publish")
}

#[tokio::test]
async fn publish_serve_signed_links_and_security_headers() {
    let (router, now, _) = test_app();

    // Public artifact with security-headers grant
    let mut grants = BTreeMap::new();
    grants.insert(
        "security-headers".to_string(),
        json!({ "indexable": true, "cache_max_age": 3600 }),
    );
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        BASE_DOMAIN,
        "/api/publish",
        Some(ADMIN_TOKEN),
        Some(publish_payload("pub-app", Visibility::Public, grants)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, headers, body) = send_json(
        &router,
        Method::GET,
        &format!("pub-app.{BASE_DOMAIN}"),
        "/",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>hello</h1>");
    assert!(headers.contains_key("content-security-policy"));
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("public, max-age=3600")
    );
    assert!(!headers.contains_key("x-robots-tag"));

    // Signed artifact: valid query works, tampered/expired fails
    let exp = now.load(Ordering::Relaxed) + 300;
    let (status, _, body) = send_json(
        &router,
        Method::POST,
        BASE_DOMAIN,
        "/api/publish",
        Some(ADMIN_TOKEN),
        Some(publish_payload(
            "signed-app",
            Visibility::Signed { expires_at: exp },
            BTreeMap::new(),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed: JsonValue = serde_json::from_slice(&body).expect("json");
    let signed_url = parsed
        .get("signed_url")
        .and_then(JsonValue::as_str)
        .expect("signed_url");
    let query = signed_url.split_once('?').expect("query").1;

    let (status, _, _) = send_json(
        &router,
        Method::GET,
        &format!("signed-app.{BASE_DOMAIN}"),
        "/",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send_json(
        &router,
        Method::GET,
        &format!("signed-app.{BASE_DOMAIN}"),
        &format!("/?{query}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Advance clock past expiration
    now.store(exp + 1, Ordering::Relaxed);
    let (status, _, _) = send_json(
        &router,
        Method::GET,
        &format!("signed-app.{BASE_DOMAIN}"),
        &format!("/?{query}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn members_scoped_tokens_and_magic_link_auth() {
    let (router, now, sent) = test_app();

    // Publish two private apps
    for slug in ["alpha", "beta"] {
        let (status, _, _) = send_json(
            &router,
            Method::POST,
            BASE_DOMAIN,
            "/api/publish",
            Some(ADMIN_TOKEN),
            Some(publish_payload(slug, Visibility::Private, BTreeMap::new())),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Add member scoped only to "alpha"
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        BASE_DOMAIN,
        "/api/admin/members",
        Some(ADMIN_TOKEN),
        Some(json!({ "email": MEMBER_EMAIL, "role": "member", "scopes": ["alpha"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Request magic link and verify -> sets session cookie
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        BASE_DOMAIN,
        "/api/auth/magic-link",
        None,
        Some(json!({ "email": MEMBER_EMAIL })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let mail_body = sent.lock().expect("lock").first().expect("mail").2.clone();
    let token = mail_body.split("token=").nth(1).expect("token").trim();

    let (status, headers, _) = send_json(
        &router,
        Method::GET,
        BASE_DOMAIN,
        &format!("/api/auth/verify?token={token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let cookie = headers
        .get(header::SET_COOKIE)
        .expect("set-cookie")
        .to_str()
        .expect("str")
        .split(';')
        .next()
        .expect("cookie kv")
        .to_string();

    // Member can access alpha, forbidden on beta
    let (status, _, _) = send_json(
        &router,
        Method::GET,
        &format!("alpha.{BASE_DOMAIN}"),
        "/",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_json(
        &router,
        Method::GET,
        &format!("beta.{BASE_DOMAIN}"),
        "/",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Mint revocable scoped API token, test scope, then revoke
    let (status, _, body) = send_json(
        &router,
        Method::POST,
        BASE_DOMAIN,
        "/api/admin/tokens",
        Some(ADMIN_TOKEN),
        Some(json!({ "name": "ci", "scopes": ["alpha"], "ttl_seconds": 3600 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let minted: JsonValue = serde_json::from_slice(&body).expect("json");
    let tok_id = minted.get("id").and_then(JsonValue::as_str).expect("id");
    let raw_tok = minted
        .get("token")
        .and_then(JsonValue::as_str)
        .expect("token");

    let (status, _, _) = send_json(
        &router,
        Method::GET,
        &format!("alpha.{BASE_DOMAIN}"),
        "/",
        Some(raw_tok),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_json(
        &router,
        Method::GET,
        &format!("beta.{BASE_DOMAIN}"),
        "/",
        Some(raw_tok),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &router,
        Method::DELETE,
        BASE_DOMAIN,
        &format!("/api/admin/tokens/{tok_id}"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_json(
        &router,
        Method::GET,
        &format!("alpha.{BASE_DOMAIN}"),
        "/",
        Some(raw_tok),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let _ = now;
}

#[tokio::test]
async fn pkce_oauth_flow_supports_twenty_cli_and_spur_cli() {
    let (router, now, _) = test_app();
    let secret = SecretString::new(SECRET).expect("secret");
    let admin_cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        sign_session_cookie(
            &secret,
            &Email::try_from(ADMIN_EMAIL).expect("email"),
            now.load(Ordering::Relaxed) + 3600,
        )
        .expect("cookie")
    );

    for client_id in ["twenty-cli", "spur-cli"] {
        let verifier = "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCD";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let redirect_uri = "http://127.0.0.1:43210/callback";
        let state = "state-xyz-123";

        let auth_url = format!(
            "/api/oauth/authorize?client_id={client_id}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state={state}",
            twenty_core::percent_encode(redirect_uri),
        );
        let (status, _, body) = send_json(
            &router,
            Method::GET,
            BASE_DOMAIN,
            &auth_url,
            Some(&admin_cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let html = String::from_utf8(body).expect("utf8");
        let csrf = html
            .split("name=\"csrf_token\" value=\"")
            .nth(1)
            .expect("csrf input")
            .split('"')
            .next()
            .expect("csrf val");

        let (status, headers, _) = send_json(
            &router,
            Method::POST,
            BASE_DOMAIN,
            "/api/oauth/authorize",
            Some(&admin_cookie),
            Some(json!({
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state,
                "csrf_token": csrf,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FOUND);
        let loc = headers
            .get(header::LOCATION)
            .expect("loc")
            .to_str()
            .expect("str");
        let code = loc
            .split("code=")
            .nth(1)
            .expect("code")
            .split('&')
            .next()
            .expect("code val");

        let (status, _, body) = send_json(
            &router,
            Method::POST,
            BASE_DOMAIN,
            "/api/oauth/token",
            None,
            Some(json!({
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let token_resp: JsonValue = serde_json::from_slice(&body).expect("json");
        let access_token = token_resp
            .get("access_token")
            .and_then(JsonValue::as_str)
            .expect("access_token");

        // Replay must fail (single-use burn)
        let (replay_status, _, _) = send_json(
            &router,
            Method::POST,
            BASE_DOMAIN,
            "/api/oauth/token",
            None,
            Some(json!({
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
            })),
        )
        .await;
        assert_eq!(replay_status, StatusCode::UNAUTHORIZED);

        // /api/me works with minted token
        let (me_status, _, me_body) = send_json(
            &router,
            Method::GET,
            BASE_DOMAIN,
            "/api/me",
            Some(access_token),
            None,
        )
        .await;
        assert_eq!(me_status, StatusCode::OK);
        let me: JsonValue = serde_json::from_slice(&me_body).expect("me");
        assert_eq!(
            me.get("principal").and_then(JsonValue::as_str),
            Some(ADMIN_EMAIL)
        );
        assert_eq!(me.get("is_admin").and_then(JsonValue::as_bool), Some(true));
    }
}

#[tokio::test]
async fn db_three_modes_and_root_api_work_end_to_end() {
    let (router, _, _) = test_app();

    let mut grants = BTreeMap::new();
    grants.insert(
        "db".to_string(),
        json!({
            "collections": {
                "notes": "private",
                "feed": "public_read",
                "guestbook": "public_write"
            },
            "max_rows": 3
        }),
    );
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        BASE_DOMAIN,
        "/api/publish",
        Some(ADMIN_TOKEN),
        Some(publish_payload("db-app", Visibility::Public, grants)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Owner writes to feed via /api/db/{slug}/{collection}
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        BASE_DOMAIN,
        "/api/db/db-app/feed",
        Some(ADMIN_TOKEN),
        Some(json!({ "key": "post-1", "value": { "title": "hi" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let sub_host = format!("db-app.{BASE_DOMAIN}");

    // Public caller can read public_read, cannot write
    let (status, _, body) = send_json(
        &router,
        Method::GET,
        &sub_host,
        "/_db/feed/post-1",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let got: JsonValue = serde_json::from_slice(&body).expect("json");
    assert_eq!(
        got.get("value")
            .and_then(|v| v.get("title"))
            .and_then(JsonValue::as_str),
        Some("hi")
    );

    let (status, _, _) = send_json(
        &router,
        Method::POST,
        &sub_host,
        "/_db/feed",
        None,
        Some(json!({ "key": "post-2", "value": {} })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Public caller cannot read private
    let (status, _, _) = send_json(&router, Method::GET, &sub_host, "/_db/notes", None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Public caller can write & list & delete public_write
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        &sub_host,
        "/_db/guestbook",
        None,
        Some(json!({ "key": "m1", "value": { "msg": "nice" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, body) = send_json(
        &router,
        Method::GET,
        &sub_host,
        "/_db/guestbook",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let list: JsonValue = serde_json::from_slice(&body).expect("json");
    assert_eq!(
        list.get("items")
            .and_then(JsonValue::as_array)
            .expect("items")
            .len(),
        1
    );

    let (status, _, _) = send_json(
        &router,
        Method::DELETE,
        &sub_host,
        "/_db/guestbook/m1",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}
