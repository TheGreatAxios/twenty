#![allow(clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use tokio::net::TcpListener;
use twenty_cli::cli::{ClientArgs, DevArgs, PushArgs};
use twenty_cli::push::push_artifact;
use twenty_core::{
    build_router, system_clock, HttpOptions, InMemoryAssets, InMemoryState, SecretString,
    ServiceConfig, Slug, Twenty, GRANTED_CSP, STRICT_CSP,
};

const TEST_SIGNING_SECRET: &str = "cli-test-signing-secret-32-bytes";
const TEST_TOKEN: &str = "cli-test-publish-token";

fn secret(s: &str) -> SecretString {
    SecretString::new(s).expect("secret")
}

fn test_client(server_url: &str) -> ClientArgs {
    ClientArgs {
        server: Some(server_url.to_string()),
        token: Some(secret(TEST_TOKEN)),
    }
}

async fn spawn_test_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let server_url = format!("http://{addr}");

    let config = ServiceConfig::new("localhost", secret(TEST_SIGNING_SECRET));
    let assets = Arc::new(InMemoryAssets::new());
    let state = Arc::new(InMemoryState::new());

    let service = Twenty::new(config, assets, state, system_clock())
        .expect("twenty service")
        .with_static_token(secret(TEST_TOKEN), "cli-test-owner");

    let router = build_router(Arc::new(service), HttpOptions::new());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    (server_url, handle)
}

#[tokio::test]
async fn push_and_serve_public_private_signed_and_directory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (server_url, server_handle) = spawn_test_server().await;

    let html_path = tmp.path().join("review.html");
    fs::write(&html_path, "<!doctype html><h1>CLI Proof</h1>").expect("write html");

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    verify_public_and_granted_push(&client, &server_url, &html_path).await;
    verify_private_and_signed_push(&client, &server_url, &html_path).await;
    verify_directory_push(&client, &server_url, tmp.path()).await;

    server_handle.abort();
}

async fn verify_public_and_granted_push(
    client: &reqwest::Client,
    server_url: &str,
    html_path: &std::path::Path,
) {
    let public_resp = push_artifact(&PushArgs {
        path: html_path.to_path_buf(),
        client: test_client(server_url),
        slug: Some(Slug::try_from("public-demo").expect("slug")),
        public: true,
        private: false,
        signed: None,
        grants: vec![],
    })
    .await
    .expect("push public");
    assert_eq!(public_resp.artifact.slug, "public-demo");
    assert!(public_resp.signed_url.is_none());

    let fetched_pub = client
        .get(format!("{server_url}/"))
        .header("host", "public-demo.localhost")
        .send()
        .await
        .expect("get public");
    assert_eq!(fetched_pub.status(), StatusCode::OK);
    assert_eq!(
        fetched_pub
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some(STRICT_CSP)
    );
    let body = fetched_pub.text().await.expect("public body");
    assert!(body.contains("CLI Proof"));

    let granted_resp = push_artifact(&PushArgs {
        path: html_path.to_path_buf(),
        client: test_client(server_url),
        slug: Some(Slug::try_from("granted-demo").expect("slug")),
        public: true,
        private: false,
        signed: None,
        grants: vec!["db={}".to_string()],
    })
    .await
    .expect("push granted");
    assert_eq!(granted_resp.artifact.slug, "granted-demo");

    let fetched_granted = client
        .get(format!("{server_url}/"))
        .header("host", "granted-demo.localhost")
        .send()
        .await
        .expect("get granted");
    assert_eq!(fetched_granted.status(), StatusCode::OK);
    assert_eq!(
        fetched_granted
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some(GRANTED_CSP)
    );
}

async fn verify_private_and_signed_push(
    client: &reqwest::Client,
    server_url: &str,
    html_path: &std::path::Path,
) {
    let private_resp = push_artifact(&PushArgs {
        path: html_path.to_path_buf(),
        client: test_client(server_url),
        slug: Some(Slug::try_from("private-demo").expect("slug")),
        public: false,
        private: true,
        signed: None,
        grants: vec![],
    })
    .await
    .expect("push private");
    assert_eq!(private_resp.artifact.slug, "private-demo");

    let unauth_priv = client
        .get(format!("{server_url}/"))
        .header("host", "private-demo.localhost")
        .send()
        .await
        .expect("get private unauth");
    assert_eq!(unauth_priv.status(), StatusCode::UNAUTHORIZED);

    let auth_priv = client
        .get(format!("{server_url}/"))
        .header("host", "private-demo.localhost")
        .bearer_auth(TEST_TOKEN)
        .send()
        .await
        .expect("get private auth");
    assert_eq!(auth_priv.status(), StatusCode::OK);
    assert!(auth_priv
        .text()
        .await
        .expect("priv body")
        .contains("CLI Proof"));

    let signed_resp = push_artifact(&PushArgs {
        path: html_path.to_path_buf(),
        client: test_client(server_url),
        slug: Some(Slug::try_from("signed-demo").expect("slug")),
        public: false,
        private: false,
        signed: Some(600),
        grants: vec![],
    })
    .await
    .expect("push signed");
    let signed_url = signed_resp
        .signed_url
        .as_deref()
        .expect("signed_url present");
    let (_, query_part) = signed_url.split_once('?').expect("signed query params");

    let unsigned_get = client
        .get(format!("{server_url}/"))
        .header("host", "signed-demo.localhost")
        .send()
        .await
        .expect("get signed without query");
    assert_eq!(unsigned_get.status(), StatusCode::UNAUTHORIZED);

    let signed_get = client
        .get(format!("{server_url}/?{query_part}"))
        .header("host", "signed-demo.localhost")
        .send()
        .await
        .expect("get signed with query");
    assert_eq!(signed_get.status(), StatusCode::OK);
}

async fn verify_directory_push(
    client: &reqwest::Client,
    server_url: &str,
    tmp_root: &std::path::Path,
) {
    let site_dir = tmp_root.join("my-site");
    fs::create_dir_all(site_dir.join("assets")).expect("mkdir assets");
    fs::create_dir_all(site_dir.join(".git")).expect("mkdir .git");
    fs::write(site_dir.join("index.html"), "<h1>Dir Site</h1>").expect("write index");
    fs::write(site_dir.join("assets/style.css"), "body{color:black}").expect("write css");
    fs::write(site_dir.join(".env"), "SECRET=nope").expect("write hidden file");
    fs::write(site_dir.join(".git/HEAD"), "ref: refs/heads/main").expect("write git");

    let dir_resp = push_artifact(&PushArgs {
        path: site_dir,
        client: test_client(server_url),
        slug: None,
        public: true,
        private: false,
        signed: None,
        grants: vec![],
    })
    .await
    .expect("push dir");
    assert_eq!(dir_resp.artifact.slug, "my-site");

    let css_resp = client
        .get(format!("{server_url}/assets/style.css"))
        .header("host", "my-site.localhost")
        .send()
        .await
        .expect("get css");
    assert_eq!(css_resp.status(), StatusCode::OK);
    assert_eq!(
        css_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/css; charset=utf-8")
    );

    let hidden_resp = client
        .get(format!("{server_url}/.env"))
        .header("host", "my-site.localhost")
        .send()
        .await
        .expect("get hidden");
    assert_eq!(hidden_resp.status(), StatusCode::NOT_FOUND);
}

#[test]
fn debug_redacts_secrets_in_cli_args() {
    let dev_args = DevArgs {
        port: 8787,
        config: PathBuf::from("deploy/cloudflare/wrangler.toml"),
        persist_to: PathBuf::from(".twenty-data"),
        token: "super-secret-dev-token".to_string(),
        signing_secret: "super-secret-dev-hmac-key".to_string(),
        admins: vec!["alice@example.test".to_string()],
    };
    let dev_dbg = format!("{dev_args:?}");
    assert!(!dev_dbg.contains("super-secret-dev-token"));
    assert!(!dev_dbg.contains("super-secret-dev-hmac-key"));
    assert!(dev_dbg.contains("[REDACTED]"));

    let push_args = PushArgs {
        path: PathBuf::from("index.html"),
        client: ClientArgs {
            server: Some("http://127.0.0.1:8787".to_string()),
            token: Some(secret("super-secret-push-token")),
        },
        slug: None,
        public: false,
        private: true,
        signed: None,
        grants: vec![],
    };
    let push_dbg = format!("{push_args:?}");
    assert!(!push_dbg.contains("super-secret-push-token"));
}
