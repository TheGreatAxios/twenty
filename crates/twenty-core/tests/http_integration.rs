#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::too_many_arguments
)]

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
    build_router, fixed_clock, sign_session_cookie, AssetPath, ClientIpSource, Email, HttpOptions,
    InMemoryAssets, InMemoryState, MagicLinkConfig, MailSender, PublishAsset, PublishRequest,
    SecretString, ServiceConfig, Slug, StateStore, Twenty, Visibility, WebAuthnChallenge,
    DEFAULT_SESSION_TTL_SECS, DEFAULT_TOKEN_TTL_SECS, MAX_WEBAUTHN_LOGIN_CHALLENGES, PURPOSE_LOGIN,
    PURPOSE_REGISTER, SESSION_COOKIE_NAME,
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

async fn send_json_with_headers(
    router: &axum::Router,
    method: Method,
    host: &str,
    path: &str,
    auth: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<JsonValue>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, host);
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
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

async fn send_json(
    router: &axum::Router,
    method: Method,
    host: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<JsonValue>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    send_json_with_headers(router, method, host, path, auth, &[], body).await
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

fn cbor_uint(out: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val < 24 {
        out.push(m | u8::try_from(val).expect("u8"));
    } else if let Ok(v) = u8::try_from(val) {
        out.push(m | 0x18);
        out.push(v);
    } else if let Ok(v) = u16::try_from(val) {
        out.push(m | 0x19);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(m | 0x1a);
        out.extend_from_slice(&u32::try_from(val).expect("u32").to_be_bytes());
    }
}

fn build_test_attestation(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    cred_id: &[u8],
    signing_key: &p256::ecdsa::SigningKey,
) -> String {
    let point = signing_key.verifying_key().to_encoded_point(false);
    let x = point.x().expect("x").as_slice();
    let y = point.y().expect("y").as_slice();

    let mut cose = Vec::new();
    cbor_uint(&mut cose, 5, 5);
    cbor_uint(&mut cose, 0, 1);
    cbor_uint(&mut cose, 0, 2);
    cbor_uint(&mut cose, 0, 3);
    cbor_uint(&mut cose, 1, 6); // -7 ES256
    cbor_uint(&mut cose, 1, 0); // -1 crv
    cbor_uint(&mut cose, 0, 1); // P-256
    cbor_uint(&mut cose, 1, 1); // -2 x
    cbor_uint(&mut cose, 2, x.len() as u64);
    cose.extend_from_slice(x);
    cbor_uint(&mut cose, 1, 2); // -3 y
    cbor_uint(&mut cose, 2, y.len() as u64);
    cose.extend_from_slice(y);

    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&u16::try_from(cred_id.len()).expect("u16").to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose);

    let mut att = Vec::new();
    cbor_uint(&mut att, 5, 3);
    cbor_uint(&mut att, 3, 3);
    att.extend_from_slice(b"fmt");
    cbor_uint(&mut att, 3, 4);
    att.extend_from_slice(b"none");
    cbor_uint(&mut att, 3, 7);
    att.extend_from_slice(b"attStmt");
    cbor_uint(&mut att, 5, 0);
    cbor_uint(&mut att, 3, 8);
    att.extend_from_slice(b"authData");
    cbor_uint(&mut att, 2, auth_data.len() as u64);
    att.extend_from_slice(&auth_data);

    URL_SAFE_NO_PAD.encode(att)
}

fn build_test_assertion(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    challenge: &str,
    origin: &str,
    signing_key: &p256::ecdsa::SigningKey,
) -> (String, String, String) {
    use p256::ecdsa::signature::Signer;

    let client_data_json = json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
    })
    .to_string();
    let client_data_bytes = client_data_json.into_bytes();

    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data_bytes));
    let sig: p256::ecdsa::DerSignature = signing_key.sign(&signed);

    (
        URL_SAFE_NO_PAD.encode(&client_data_bytes),
        URL_SAFE_NO_PAD.encode(&auth_data),
        URL_SAFE_NO_PAD.encode(sig.as_bytes()),
    )
}

async fn fetch_login_challenge(router: &axum::Router, host: &str) -> String {
    let (status, headers, body) = send_json_with_headers(
        router,
        Method::POST,
        host,
        "/api/auth/passkey/login/options",
        None,
        &[("cf-connecting-ip", "203.0.113.10")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    serde_json::from_slice::<JsonValue>(&body)
        .expect("json")
        .get("challenge")
        .and_then(JsonValue::as_str)
        .expect("challenge")
        .to_string()
}

#[tokio::test]
async fn passkey_register_login_round_trip_and_security_rejections() {
    let (now, clock) = fixed_clock(1_700_000_000);
    let assets = Arc::new(InMemoryAssets::new());
    let state = Arc::new(InMemoryState::new());
    let secret = SecretString::new(SECRET).expect("secret");
    let base_domain = "example.com";
    let root_host = "portal.example.com";
    let origin = format!("https://{root_host}");

    let config = ServiceConfig::new(base_domain, secret.clone()).with_root_host(root_host);
    let service = Twenty::new(config, assets, state, clock)
        .expect("service")
        .with_admins(vec![Email::try_from(ADMIN_EMAIL).expect("admin email")])
        .with_static_token(SecretString::new(ADMIN_TOKEN).expect("token"), ADMIN_EMAIL);
    let router = build_router(Arc::new(service), HttpOptions::new());

    // Add a regular member so we can also test removed-member fail-closed behavior.
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/admin/members",
        Some(ADMIN_TOKEN),
        Some(json!({ "email": MEMBER_EMAIL, "role": "member", "scopes": ["*"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let admin_cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        sign_session_cookie(
            &secret,
            &Email::try_from(ADMIN_EMAIL).expect("admin email"),
            now.load(Ordering::Relaxed) + 3600,
        )
        .expect("cookie")
    );
    let member_cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        sign_session_cookie(
            &secret,
            &Email::try_from(MEMBER_EMAIL).expect("member email"),
            now.load(Ordering::Relaxed) + 3600,
        )
        .expect("cookie")
    );

    // Unauthenticated /api/me returns 401 with Cache-Control: no-store.
    let (status, headers, _) =
        send_json(&router, Method::GET, root_host, "/api/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // Before enrollment: /api/me reports mfa_enrolled = false and Cache-Control: no-store.
    let (status, headers, body) = send_json(
        &router,
        Method::GET,
        root_host,
        "/api/me",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let me: JsonValue = serde_json::from_slice(&body).expect("me");
    assert_eq!(
        me.get("mfa_enrolled").and_then(JsonValue::as_bool),
        Some(false)
    );

    // Request registration options for admin (requires browser session cookie).
    let (status, headers, body) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/register/options",
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let reg_opts: JsonValue = serde_json::from_slice(&body).expect("reg opts");
    let reg_challenge = reg_opts
        .get("challenge")
        .and_then(JsonValue::as_str)
        .expect("challenge")
        .to_string();
    assert_eq!(
        reg_opts
            .pointer("/authenticatorSelection/userVerification")
            .and_then(JsonValue::as_str),
        Some("required")
    );
    assert_eq!(
        reg_opts
            .pointer("/authenticatorSelection/residentKey")
            .and_then(JsonValue::as_str),
        Some("required")
    );
    assert_eq!(
        reg_opts.pointer("/rp/id").and_then(JsonValue::as_str),
        Some(base_domain)
    );

    let admin_key = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).expect("key");
    let admin_cred_id = b"admin-touch-id-credential-01";
    let admin_cred_b64 = URL_SAFE_NO_PAD.encode(admin_cred_id);

    // Registration missing UV flag (0x41 = UP|AT, no UV) must be REJECTED (burns challenge).
    let client_data_create = URL_SAFE_NO_PAD.encode(
        json!({
            "type": "webauthn.create",
            "challenge": reg_challenge,
            "origin": origin,
        })
        .to_string(),
    );
    let no_uv_att = build_test_attestation(base_domain, 0x41, 0, admin_cred_id, &admin_key);
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/register/verify",
        Some(&admin_cookie),
        Some(json!({
            "id": admin_cred_b64,
            "type": "public-key",
            "label": "MacBook Touch ID",
            "response": {
                "clientDataJSON": client_data_create,
                "attestationObject": no_uv_att,
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Get fresh registration challenge and register validly (flags = 0x45 = UP|UV|AT).
    let (_, _, body) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/register/options",
        Some(&admin_cookie),
        None,
    )
    .await;
    let reg_challenge2 = serde_json::from_slice::<JsonValue>(&body)
        .expect("json")
        .get("challenge")
        .and_then(JsonValue::as_str)
        .expect("challenge")
        .to_string();
    let client_data_create2 = URL_SAFE_NO_PAD.encode(
        json!({
            "type": "webauthn.create",
            "challenge": reg_challenge2,
            "origin": origin,
        })
        .to_string(),
    );
    let valid_att = build_test_attestation(base_domain, 0x45, 0, admin_cred_id, &admin_key);
    let (status, headers, body) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/register/verify",
        Some(&admin_cookie),
        Some(json!({
            "id": admin_cred_b64,
            "rawId": admin_cred_b64,
            "type": "public-key",
            "label": "MacBook Touch ID",
            "response": {
                "clientDataJSON": client_data_create2,
                "attestationObject": valid_att,
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let reg_resp: JsonValue = serde_json::from_slice(&body).expect("reg resp");
    assert_eq!(reg_resp.get("ok").and_then(JsonValue::as_bool), Some(true));

    // Replaying the same registration challenge must fail.
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/register/verify",
        Some(&admin_cookie),
        Some(json!({
            "id": admin_cred_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": client_data_create2,
                "attestationObject": valid_att,
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Duplicate credential_id with a fresh challenge must be rejected.
    let (_, _, body) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/register/options",
        Some(&admin_cookie),
        None,
    )
    .await;
    let dup_challenge = serde_json::from_slice::<JsonValue>(&body)
        .expect("json")
        .get("challenge")
        .and_then(JsonValue::as_str)
        .expect("challenge")
        .to_string();
    let dup_client_data = URL_SAFE_NO_PAD.encode(
        json!({
            "type": "webauthn.create",
            "challenge": dup_challenge,
            "origin": origin,
        })
        .to_string(),
    );
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/register/verify",
        Some(&admin_cookie),
        Some(json!({
            "id": admin_cred_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": dup_client_data,
                "attestationObject": valid_att,
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // /api/me now reports mfa_enrolled = true, and GET /api/auth/passkeys never leaks pubkey material.
    let (status, _, body) = send_json(
        &router,
        Method::GET,
        root_host,
        "/api/me",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let me: JsonValue = serde_json::from_slice(&body).expect("me");
    assert_eq!(
        me.get("mfa_enrolled").and_then(JsonValue::as_bool),
        Some(true)
    );

    let (status, headers, body) = send_json(
        &router,
        Method::GET,
        root_host,
        "/api/auth/passkeys",
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body_text = String::from_utf8(body.clone()).expect("utf8");
    assert!(!body_text.contains("pubkey"));
    let list_resp: JsonValue = serde_json::from_slice(&body).expect("list");
    assert_eq!(
        list_resp.get("mfa_enrolled").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        list_resp
            .get("passkeys")
            .and_then(JsonValue::as_array)
            .expect("passkeys")
            .len(),
        1
    );

    // 1. Valid login with sign_count = 5 sets Domain=.example.com cookie + host clear cookie.
    let login_ch1 = fetch_login_challenge(&router, root_host).await;
    let (cd1, ad1, sig1) =
        build_test_assertion(base_domain, 0x05, 5, &login_ch1, &origin, &admin_key);
    let (status, headers, body) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/login/verify",
        None,
        Some(json!({
            "id": admin_cred_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": cd1,
                "authenticatorData": ad1,
                "signature": sig1,
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let login_json: JsonValue = serde_json::from_slice(&body).expect("login json");
    assert_eq!(
        login_json.get("ok").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        login_json.get("email").and_then(JsonValue::as_str),
        Some(ADMIN_EMAIL)
    );
    assert_eq!(
        login_json.get("is_admin").and_then(JsonValue::as_bool),
        Some(true)
    );
    let set_cookies: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().expect("cookie").to_string())
        .collect();
    assert_eq!(set_cookies.len(), 2);
    let domain_cookie = set_cookies
        .iter()
        .find(|c| c.contains("; Domain=.example.com") && c.contains("; Secure"))
        .expect("domain cookie");
    let cookie_kv = domain_cookie.split(';').next().expect("kv");

    // Session cookie from passkey login authenticates /api/me.
    let (status, _, _) = send_json(
        &router,
        Method::GET,
        root_host,
        "/api/me",
        Some(cookie_kv),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 2. Replaying login_ch1 must be REJECTED.
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/login/verify",
        None,
        Some(json!({
            "id": admin_cred_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": cd1,
                "authenticatorData": ad1,
                "signature": sig1,
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. Missing UV flag on login (flags = 0x01) must be REJECTED.
    let ch = fetch_login_challenge(&router, root_host).await;
    let (cd, ad, sig) = build_test_assertion(base_domain, 0x01, 6, &ch, &origin, &admin_key);
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/login/verify",
        None,
        Some(json!({
            "id": admin_cred_b64,
            "response": { "clientDataJSON": cd, "authenticatorData": ad, "signature": sig }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 4. Wrong origin must be REJECTED.
    let ch = fetch_login_challenge(&router, root_host).await;
    let (cd, ad, sig) = build_test_assertion(
        base_domain,
        0x05,
        6,
        &ch,
        "https://evil.example.com",
        &admin_key,
    );
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/login/verify",
        None,
        Some(json!({
            "id": admin_cred_b64,
            "response": { "clientDataJSON": cd, "authenticatorData": ad, "signature": sig }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. Wrong rpIdHash must be REJECTED.
    let ch = fetch_login_challenge(&router, root_host).await;
    let (cd, ad, sig) = build_test_assertion("evil.com", 0x05, 6, &ch, &origin, &admin_key);
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/login/verify",
        None,
        Some(json!({
            "id": admin_cred_b64,
            "response": { "clientDataJSON": cd, "authenticatorData": ad, "signature": sig }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 6. Tampered signature must be REJECTED.
    let ch = fetch_login_challenge(&router, root_host).await;
    let (cd, ad, sig) = build_test_assertion(base_domain, 0x05, 6, &ch, &origin, &admin_key);
    let mut bad_sig_bytes = URL_SAFE_NO_PAD.decode(&sig).expect("sig");
    if let Some(last) = bad_sig_bytes.last_mut() {
        *last ^= 0x01;
    }
    let bad_sig = URL_SAFE_NO_PAD.encode(bad_sig_bytes);
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/login/verify",
        None,
        Some(json!({
            "id": admin_cred_b64,
            "response": { "clientDataJSON": cd, "authenticatorData": ad, "signature": bad_sig }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 7. Regressed sign_count (5 <= 5 and 4 <= 5) must be REJECTED.
    for regressed in [5_u32, 4_u32] {
        let ch = fetch_login_challenge(&router, root_host).await;
        let (cd, ad, sig) =
            build_test_assertion(base_domain, 0x05, regressed, &ch, &origin, &admin_key);
        let (status, _, _) = send_json(
            &router,
            Method::POST,
            root_host,
            "/api/auth/passkey/login/verify",
            None,
            Some(json!({
                "id": admin_cred_b64,
                "response": { "clientDataJSON": cd, "authenticatorData": ad, "signature": sig }
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // 8. Member enrolls passkey, then admin removes member -> passkey login MUST fail closed (403).
    let (_, _, body) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/register/options",
        Some(&member_cookie),
        None,
    )
    .await;
    let m_ch = serde_json::from_slice::<JsonValue>(&body)
        .expect("json")
        .get("challenge")
        .and_then(JsonValue::as_str)
        .expect("challenge")
        .to_string();
    let member_key = p256::ecdsa::SigningKey::from_slice(&[0x22; 32]).expect("key");
    let member_cred_id = b"member-passkey-01";
    let member_cred_b64 = URL_SAFE_NO_PAD.encode(member_cred_id);
    let member_client_data = URL_SAFE_NO_PAD.encode(
        json!({ "type": "webauthn.create", "challenge": m_ch, "origin": origin }).to_string(),
    );
    let m_att = build_test_attestation(base_domain, 0x45, 0, member_cred_id, &member_key);
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/register/verify",
        Some(&member_cookie),
        Some(json!({
            "id": member_cred_b64,
            "response": { "clientDataJSON": member_client_data, "attestationObject": m_att }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Member cannot delete admin's passkey.
    let (status, _, body) = send_json(
        &router,
        Method::DELETE,
        root_host,
        &format!("/api/auth/passkeys/{admin_cred_b64}"),
        Some(&member_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<JsonValue>(&body)
            .expect("json")
            .get("deleted")
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    // Admin removes member.
    let (status, _, _) = send_json(
        &router,
        Method::DELETE,
        root_host,
        &format!("/api/admin/members/{MEMBER_EMAIL}"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Removed member's passkey was wiped on removal -> rejected with 401 Unauthorized,
    // and remains wiped even if the member is later re-invited.
    let ch = fetch_login_challenge(&router, root_host).await;
    let (cd, ad, sig) = build_test_assertion(base_domain, 0x05, 1, &ch, &origin, &member_key);
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/login/verify",
        None,
        Some(json!({
            "id": member_cred_b64,
            "response": { "clientDataJSON": cd, "authenticatorData": ad, "signature": sig }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/admin/members",
        Some(ADMIN_TOKEN),
        Some(json!({ "email": MEMBER_EMAIL, "role": "member", "scopes": ["*"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let ch = fetch_login_challenge(&router, root_host).await;
    let (cd, ad, sig) = build_test_assertion(base_domain, 0x05, 2, &ch, &origin, &member_key);
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/auth/passkey/login/verify",
        None,
        Some(json!({
            "id": member_cred_b64,
            "response": { "clientDataJSON": cd, "authenticatorData": ad, "signature": sig }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Admin cannot delete their final passkey when no magic-link fallback is configured.
    let (status, _, _) = send_json(
        &router,
        Method::DELETE,
        root_host,
        &format!("/api/auth/passkeys/{admin_cred_b64}"),
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, _, body) = send_json(
        &router,
        Method::GET,
        root_host,
        "/api/me",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<JsonValue>(&body)
            .expect("json")
            .get("mfa_enrolled")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
}

#[tokio::test]
async fn passkey_management_rejects_bearer_tokens() {
    let (_now, clock) = fixed_clock(1_700_000_000);
    let assets = Arc::new(InMemoryAssets::new());
    let state = Arc::new(InMemoryState::new());
    let secret = SecretString::new(SECRET).expect("secret");
    let base_domain = "example.com";
    let root_host = "portal.example.com";

    let config = ServiceConfig::new(base_domain, secret.clone()).with_root_host(root_host);
    let service = Twenty::new(config, assets, state, clock)
        .expect("service")
        .with_admins(vec![Email::try_from(ADMIN_EMAIL).expect("admin email")])
        .with_static_token(SecretString::new(ADMIN_TOKEN).expect("token"), ADMIN_EMAIL);
    let router = build_router(Arc::new(service), HttpOptions::new());

    // Mint a scoped Bearer token and an unscoped Bearer token via admin API.
    let (status, _, body) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/admin/tokens",
        Some(ADMIN_TOKEN),
        Some(json!({ "name": "ci-scoped", "scopes": ["my-app"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let scoped_token = serde_json::from_slice::<JsonValue>(&body)
        .expect("json")
        .get("token")
        .and_then(JsonValue::as_str)
        .expect("scoped token")
        .to_string();

    let (status, _, body) = send_json(
        &router,
        Method::POST,
        root_host,
        "/api/admin/tokens",
        Some(ADMIN_TOKEN),
        Some(json!({ "name": "cli-unscoped", "scopes": ["*"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let unscoped_token = serde_json::from_slice::<JsonValue>(&body)
        .expect("json")
        .get("token")
        .and_then(JsonValue::as_str)
        .expect("unscoped token")
        .to_string();

    for bearer in [ADMIN_TOKEN, scoped_token.as_str(), unscoped_token.as_str()] {
        let (status, _, _) = send_json(
            &router,
            Method::POST,
            root_host,
            "/api/auth/passkey/register/options",
            Some(bearer),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, _) = send_json(
            &router,
            Method::POST,
            root_host,
            "/api/auth/passkey/register/verify",
            Some(bearer),
            Some(json!({
                "id": "fake-cred-id",
                "type": "public-key",
                "response": {
                    "clientDataJSON": "e30",
                    "attestationObject": "oA"
                }
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, _) = send_json(
            &router,
            Method::GET,
            root_host,
            "/api/auth/passkeys",
            Some(bearer),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _, _) = send_json(
            &router,
            Method::DELETE,
            root_host,
            "/api/auth/passkeys/fake-cred-id",
            Some(bearer),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn passkey_login_options_rate_limits_and_rejects_spoofed_xff() {
    let (now, clock) = fixed_clock(1_700_000_000);
    let config = ServiceConfig::new("example.com", SecretString::new(SECRET).expect("secret"))
        .with_root_host("portal.example.com");
    let service = Twenty::new(
        config,
        Arc::new(InMemoryAssets::new()),
        Arc::new(InMemoryState::new()),
        clock,
    )
    .expect("service");
    let router = build_router(
        Arc::new(service),
        HttpOptions::new().with_client_ip_source(ClientIpSource::XForwardedFor),
    );

    // Missing IP header fails closed (no shared "unknown" bucket).
    let (status, _, _) = send_json(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // CF-Connecting-IP is ignored in reverse-proxy mode and cannot supply a client identity.
    let (status, _, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[("cf-connecting-ip", "203.0.113.50")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Malformed rightmost X-Forwarded-For hop fails closed even when CF-Connecting-IP is valid.
    let (status, _, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[
            ("cf-connecting-ip", "203.0.113.50"),
            ("x-forwarded-for", "203.0.113.42, not-an-ip"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Rotating both the left-side X-Forwarded-For hop and CF-Connecting-IP cannot evade the
    // rightmost X-Forwarded-For bucket.
    for idx in 0..20 {
        let xff = format!("198.51.100.{idx}, 203.0.113.42");
        let cf = format!("192.0.2.{idx}");
        let (status, _, _) = send_json_with_headers(
            &router,
            Method::POST,
            "portal.example.com",
            "/api/auth/passkey/login/options",
            None,
            &[("x-forwarded-for", &xff), ("cf-connecting-ip", &cf)],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "request {idx} should succeed");
    }

    // 21st request with fresh spoofed left hop and CF-Connecting-IP is rate-limited.
    let (status, headers, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[
            ("x-forwarded-for", "192.0.2.99, 203.0.113.42"),
            ("cf-connecting-ip", "198.51.100.99"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(headers.get(header::RETRY_AFTER).is_some());

    // IPv4-mapped IPv6 rightmost hop shares the same canonical bucket.
    let (status, _, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[
            ("cf-connecting-ip", "203.0.113.200"),
            ("x-forwarded-for", "192.0.2.1, ::ffff:203.0.113.42"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Distinct client IP is unaffected.
    let (status, _, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[("x-forwarded-for", "203.0.113.99")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Advancing the clock past the window resets the bucket.
    now.fetch_add(60, Ordering::Relaxed);
    let (status, _, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[("x-forwarded-for", "203.0.113.42")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn passkey_login_options_cloudflare_mode_ignores_xff() {
    let (_now, clock) = fixed_clock(1_700_000_000);
    let config = ServiceConfig::new("example.com", SecretString::new(SECRET).expect("secret"))
        .with_root_host("portal.example.com");
    let service = Twenty::new(
        config,
        Arc::new(InMemoryAssets::new()),
        Arc::new(InMemoryState::new()),
        clock,
    )
    .expect("service");
    let router = build_router(
        Arc::new(service),
        HttpOptions::new().with_client_ip_source(ClientIpSource::Cloudflare),
    );

    // Cloudflare mode ignores X-Forwarded-For and fails closed when CF-Connecting-IP is missing.
    let (status, _, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[("x-forwarded-for", "203.0.113.50")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Malformed CF-Connecting-IP fails closed even when X-Forwarded-For is valid.
    let (status, _, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[
            ("cf-connecting-ip", "not-an-ip"),
            ("x-forwarded-for", "203.0.113.50"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Rotating X-Forwarded-For cannot evade the trusted CF-Connecting-IP bucket.
    for idx in 0..20 {
        let xff = format!("198.51.100.{idx}, 192.0.2.{idx}");
        let (status, _, _) = send_json_with_headers(
            &router,
            Method::POST,
            "portal.example.com",
            "/api/auth/passkey/login/options",
            None,
            &[
                ("cf-connecting-ip", "203.0.113.42"),
                ("x-forwarded-for", &xff),
            ],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "request {idx} should succeed");
    }

    let (status, _, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[
            ("cf-connecting-ip", "::ffff:203.0.113.42"),
            ("x-forwarded-for", "192.0.2.200"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Distinct edge IP is unaffected.
    let (status, _, _) = send_json_with_headers(
        &router,
        Method::POST,
        "portal.example.com",
        "/api/auth/passkey/login/options",
        None,
        &[("cf-connecting-ip", "203.0.113.99")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn passkey_deletion_blocks_last_passkey_without_working_fallback() {
    async fn register_test_passkey(
        router: &axum::Router,
        host: &str,
        cookie: &str,
        cred_id: &[u8],
        seed: u8,
    ) -> String {
        let origin = format!("https://{host}");
        let (status, _, body) = send_json(
            router,
            Method::POST,
            host,
            "/api/auth/passkey/register/options",
            Some(cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let challenge = serde_json::from_slice::<JsonValue>(&body)
            .expect("json")
            .get("challenge")
            .and_then(JsonValue::as_str)
            .expect("challenge")
            .to_string();
        let signing_key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).expect("key");
        let client_data = URL_SAFE_NO_PAD.encode(
            json!({
                "type": "webauthn.create",
                "challenge": challenge,
                "origin": origin,
            })
            .to_string(),
        );
        let att = build_test_attestation("example.com", 0x45, 0, cred_id, &signing_key);
        let cred_b64 = URL_SAFE_NO_PAD.encode(cred_id);
        let (status, _, _) = send_json(
            router,
            Method::POST,
            host,
            "/api/auth/passkey/register/verify",
            Some(cookie),
            Some(json!({
                "id": cred_b64,
                "response": { "clientDataJSON": client_data, "attestationObject": att }
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        cred_b64
    }

    let (now, clock) = fixed_clock(1_700_000_000);
    let secret = SecretString::new(SECRET).expect("secret");
    let root_host = "portal.example.com";
    let config = ServiceConfig::new("example.com", secret.clone()).with_root_host(root_host);
    let service = Arc::new(
        Twenty::new(
            config,
            Arc::new(InMemoryAssets::new()),
            Arc::new(InMemoryState::new()),
            clock,
        )
        .expect("service")
        .with_admins(vec![Email::try_from(ADMIN_EMAIL).expect("admin email")]),
    );
    let admin_cookie = format!(
        "{SESSION_COOKIE_NAME}={}",
        sign_session_cookie(
            &secret,
            &Email::try_from(ADMIN_EMAIL).expect("admin email"),
            now.load(Ordering::Relaxed) + 3600,
        )
        .expect("cookie")
    );

    // No magic link and no mailer: must block deleting final passkey.
    let router_no_fallback = build_router(Arc::clone(&service), HttpOptions::new());
    let cred1 = register_test_passkey(
        &router_no_fallback,
        root_host,
        &admin_cookie,
        b"pk-one",
        0x11,
    )
    .await;
    let cred2 = register_test_passkey(
        &router_no_fallback,
        root_host,
        &admin_cookie,
        b"pk-two",
        0x22,
    )
    .await;

    // Deleting one of two passkeys succeeds.
    let (status, _, body) = send_json(
        &router_no_fallback,
        Method::DELETE,
        root_host,
        &format!("/api/auth/passkeys/{cred1}"),
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<JsonValue>(&body)
            .expect("json")
            .get("deleted")
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    // Deleting a nonexistent credential returns deleted=false rather than leaking count via 409.
    let (status, _, body) = send_json(
        &router_no_fallback,
        Method::DELETE,
        root_host,
        "/api/auth/passkeys/does-not-exist",
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<JsonValue>(&body)
            .expect("json")
            .get("deleted")
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    // Deleting final passkey with no fallback is blocked (409 Conflict).
    let (status, _, _) = send_json(
        &router_no_fallback,
        Method::DELETE,
        root_host,
        &format!("/api/auth/passkeys/{cred2}"),
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // MagicLinkConfig without mailer still has no working email fallback -> 409 Conflict.
    let opts_no_mailer = HttpOptions::new().with_magic_link(MagicLinkConfig {
        signing_secret: secret.clone(),
        base_url: format!("https://{root_host}"),
        token_ttl_secs: DEFAULT_TOKEN_TTL_SECS,
        session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
    });
    let router_no_mailer = build_router(Arc::clone(&service), opts_no_mailer);
    let (status, _, _) = send_json(
        &router_no_mailer,
        Method::DELETE,
        root_host,
        &format!("/api/auth/passkeys/{cred2}"),
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // With MagicLinkConfig AND mailer configured, deleting the final passkey succeeds.
    let mailer: MailSender = Arc::new(|_, _, _| Box::pin(async { Ok(()) }));
    let opts_with_fallback = HttpOptions::new()
        .with_magic_link(MagicLinkConfig {
            signing_secret: secret,
            base_url: format!("https://{root_host}"),
            token_ttl_secs: DEFAULT_TOKEN_TTL_SECS,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
        })
        .with_mailer(mailer);
    let router_with_fallback = build_router(service, opts_with_fallback);
    let (status, _, body) = send_json(
        &router_with_fallback,
        Method::DELETE,
        root_host,
        &format!("/api/auth/passkeys/{cred2}"),
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<JsonValue>(&body)
            .expect("json")
            .get("deleted")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
}

#[tokio::test]
async fn webauthn_challenge_quotas_partitioned_by_purpose() {
    let state = InMemoryState::new();
    let now = 1_700_000_000;

    // Insert an active registration challenge with an early expiration.
    let reg = WebAuthnChallenge {
        challenge: "active-register-challenge".to_string(),
        email: Some(ADMIN_EMAIL.to_string()),
        purpose: PURPOSE_REGISTER.to_string(),
        expires_at: now + 60,
    };
    state
        .put_webauthn_challenge(&reg, now)
        .await
        .expect("put reg");

    // Reject unknown purpose and cross-purpose overwrite.
    let unknown = WebAuthnChallenge {
        challenge: "bad-purpose".to_string(),
        email: None,
        purpose: "other".to_string(),
        expires_at: now + 300,
    };
    assert!(matches!(
        state.put_webauthn_challenge(&unknown, now).await,
        Err(twenty_core::Error::InvalidInput(_))
    ));
    let collide = WebAuthnChallenge {
        challenge: "active-register-challenge".to_string(),
        email: None,
        purpose: PURPOSE_LOGIN.to_string(),
        expires_at: now + 300,
    };
    assert!(matches!(
        state.put_webauthn_challenge(&collide, now).await,
        Err(twenty_core::Error::Conflict(_))
    ));

    // Flood beyond the login quota with newer expirations.
    let total_login = MAX_WEBAUTHN_LOGIN_CHALLENGES + 25;
    for idx in 0..total_login {
        let ch = WebAuthnChallenge {
            challenge: format!("login-{idx}"),
            email: None,
            purpose: PURPOSE_LOGIN.to_string(),
            expires_at: now + 300 + i64::try_from(idx).expect("idx"),
        };
        state
            .put_webauthn_challenge(&ch, now)
            .await
            .expect("put login");
    }

    // Oldest login challenge was evicted; newest survives.
    assert!(state
        .consume_webauthn_challenge("login-0", PURPOSE_LOGIN, now)
        .await
        .expect("consume")
        .is_none());
    assert!(state
        .consume_webauthn_challenge(&format!("login-{}", total_login - 1), PURPOSE_LOGIN, now)
        .await
        .expect("consume")
        .is_some());

    // Registration challenge survived the login flood untouched.
    let consumed = state
        .consume_webauthn_challenge("active-register-challenge", PURPOSE_REGISTER, now)
        .await
        .expect("consume reg");
    assert_eq!(consumed, Some(reg));
}
