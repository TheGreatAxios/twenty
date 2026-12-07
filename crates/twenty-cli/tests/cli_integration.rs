#![allow(clippy::expect_used)]

use std::fs;
use std::time::Duration;

use reqwest::StatusCode;
use tokio::net::TcpListener;
use twenty_cli::cli::{ClientArgs, DbKind, PushArgs, ServeArgs, StorageKind, DEFAULT_S3_REGION};
use twenty_cli::push::push_artifact;
use twenty_cli::serve::build_app;
use twenty_core::{SecretString, Slug, GRANTED_CSP, STRICT_CSP};

const TEST_SIGNING_SECRET: &str = "cli-test-signing-secret-32-bytes";
const TEST_TOKEN: &str = "cli-test-publish-token";

fn secret(s: &str) -> SecretString {
    SecretString::new(s).expect("secret")
}

fn test_client(server_url: &str) -> ClientArgs {
    ClientArgs {
        server: server_url.to_string(),
        token: Some(secret(TEST_TOKEN)),
    }
}

async fn spawn_test_server(data_dir: &std::path::Path) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let server_url = format!("http://{addr}");

    let args = ServeArgs {
        addr: addr.to_string(),
        base_domain: "localhost".to_string(),
        base_url: server_url.clone(),
        data_dir: data_dir.to_path_buf(),
        storage: StorageKind::Local,
        db: DbKind::Sqlite,
        token: Some(secret(&format!("  {TEST_TOKEN}  "))),
        dev_token: false,
        signing_secret: Some(secret(&format!("  {TEST_SIGNING_SECRET}  "))),
        admins: vec!["alice@example.test".to_string()],
        s3_endpoint: None,
        s3_bucket: None,
        s3_region: DEFAULT_S3_REGION.to_string(),
        s3_access_key_id: None,
        s3_secret_access_key: None,
        s3_prefix: None,
        mailer_url: None,
        mailer_token: None,
        mailer_from: None,
        domain_allow_secret: None,
    };

    let built = build_app(&args).await.expect("build_app");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, built.router).await;
    });

    (server_url, handle)
}

#[tokio::test]
async fn push_and_serve_public_private_signed_and_client_js() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    let (server_url, server_handle) = spawn_test_server(&data_dir).await;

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
        json: false,
    })
    .await
    .expect("push public");
    assert_eq!(public_resp.artifact.slug, "public-demo");
    assert!(public_resp.signed_url.is_none());

    let fetched_pub = client
        .get(format!("{server_url}/d/public-demo/"))
        .send()
        .await
        .expect("get public");
    assert_eq!(fetched_pub.status(), StatusCode::OK);
    let csp = fetched_pub
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("csp header");
    assert_eq!(csp, STRICT_CSP);
    assert_eq!(
        fetched_pub
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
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
        json: false,
    })
    .await
    .expect("push granted");
    assert_eq!(granted_resp.artifact.slug, "granted-demo");

    let fetched_granted = client
        .get(format!("{server_url}/d/granted-demo/"))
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

    let client_js_resp = client
        .get(format!("{server_url}/d/granted-demo/client/twenty.js"))
        .send()
        .await
        .expect("get client twenty.js");
    assert_eq!(client_js_resp.status(), StatusCode::OK);
    let js_ct = client_js_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .expect("js content-type");
    assert!(js_ct.contains("javascript"));
    let js_text = client_js_resp.text().await.expect("js body");
    assert!(js_text.contains("window.twenty"));
    assert!(js_text.contains("db"));

    let subdomain_js_resp = client
        .get(format!("{server_url}/client/twenty.js"))
        .header("host", "granted-demo.localhost")
        .send()
        .await
        .expect("get subdomain client twenty.js");
    assert_eq!(subdomain_js_resp.status(), StatusCode::OK);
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
        json: false,
    })
    .await
    .expect("push private");
    assert_eq!(private_resp.artifact.slug, "private-demo");

    let unauth_priv = client
        .get(format!("{server_url}/d/private-demo/"))
        .send()
        .await
        .expect("get private unauth");
    assert_eq!(unauth_priv.status(), StatusCode::UNAUTHORIZED);

    let auth_priv = client
        .get(format!("{server_url}/d/private-demo/"))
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
        json: false,
    })
    .await
    .expect("push signed");
    let signed_url = signed_resp
        .signed_url
        .as_deref()
        .expect("signed_url present");
    let (_, query_part) = signed_url.split_once('?').expect("signed query params");

    let unsigned_get = client
        .get(format!("{server_url}/d/signed-demo/"))
        .send()
        .await
        .expect("get signed without query");
    assert_eq!(unsigned_get.status(), StatusCode::UNAUTHORIZED);

    let signed_get = client
        .get(format!("{server_url}/d/signed-demo/?{query_part}"))
        .send()
        .await
        .expect("get signed with query");
    assert_eq!(signed_get.status(), StatusCode::OK);
    assert!(signed_get
        .text()
        .await
        .expect("signed body")
        .contains("CLI Proof"));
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
        json: false,
    })
    .await
    .expect("push dir");
    assert_eq!(dir_resp.artifact.slug, "my-site");

    let css_resp = client
        .get(format!("{server_url}/d/my-site/assets/style.css"))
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
        .get(format!("{server_url}/d/my-site/.env"))
        .send()
        .await
        .expect("get hidden");
    assert_eq!(hidden_resp.status(), StatusCode::NOT_FOUND);
}

#[test]
fn debug_redacts_secrets_in_cli_args() {
    let serve_args = ServeArgs {
        addr: "127.0.0.1:8787".to_string(),
        base_domain: "localhost".to_string(),
        base_url: "http://127.0.0.1:8787".to_string(),
        data_dir: std::path::PathBuf::from("./.twenty-data"),
        storage: StorageKind::Local,
        db: DbKind::Sqlite,
        token: Some(secret("super-secret-publish-token")),
        dev_token: false,
        signing_secret: Some(secret("super-secret-hmac-key")),
        admins: vec![],
        s3_endpoint: None,
        s3_bucket: None,
        s3_region: DEFAULT_S3_REGION.to_string(),
        s3_access_key_id: None,
        s3_secret_access_key: Some(secret("super-secret-s3-key")),
        s3_prefix: None,
        mailer_url: Some("https://mailer.example.test/send".to_string()),
        mailer_token: Some(secret("super-secret-mailer-token")),
        mailer_from: Some("noreply@example.test".to_string()),
        domain_allow_secret: Some(secret("super-secret-domain-allow")),
    };
    let serve_dbg = format!("{serve_args:?}");
    assert!(!serve_dbg.contains("super-secret-publish-token"));
    assert!(!serve_dbg.contains("super-secret-hmac-key"));
    assert!(!serve_dbg.contains("super-secret-s3-key"));
    assert!(!serve_dbg.contains("super-secret-mailer-token"));
    assert!(!serve_dbg.contains("super-secret-domain-allow"));

    let push_args = PushArgs {
        path: std::path::PathBuf::from("index.html"),
        client: ClientArgs {
            server: "http://127.0.0.1:8787".to_string(),
            token: Some(secret("super-secret-push-token")),
        },
        slug: None,
        public: false,
        private: true,
        signed: None,
        grants: vec![],
        json: false,
    };
    let push_dbg = format!("{push_args:?}");
    assert!(!push_dbg.contains("super-secret-push-token"));
}
