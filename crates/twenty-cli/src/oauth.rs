use std::process::Command;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Serialize;
use sha2::{Digest, Sha256};
use squelch::log::Logger;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use twenty_core::http::{percent_decode_form, percent_encode};
use twenty_core::{constant_time_secret_eq, system_clock, Error, OAuthTokenResponse};

use crate::cli::LoginArgs;
use crate::credentials::{normalize_server_url, save_host_credential, StoredCredential};
use crate::http_client::{build_default_client, decode_json_response, validate_http_url};

const OAUTH_CALLBACK_CONN_TIMEOUT_SECS: u64 = 5;
const OAUTH_CALLBACK_MAX_REQUEST_BYTES: usize = 8 * 1024;
const OAUTH_CALLBACK_TIMEOUT_SECS: u64 = 180;
const OAUTH_CLIENT_ID: &str = "twenty-cli";

const CALLBACK_SUCCESS_HTML: &str = "<!doctype html><meta charset=\"utf-8\"><title>twenty CLI authorized</title><body style=\"font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:420px;margin:80px auto;padding:0 20px;color:#1d1d1f\"><h1>Authorized</h1><p>You can close this tab and return to your terminal.</p></body>";
const CALLBACK_ERROR_HTML: &str = "<!doctype html><meta charset=\"utf-8\"><title>Authorization failed</title><body style=\"font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:420px;margin:80px auto;padding:0 20px;color:#1d1d1f\"><h1>Authorization failed</h1><p>Check your terminal for details.</p></body>";

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LoginResult {
    pub(crate) server: String,
    pub(crate) principal: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) expires_at: i64,
    pub(crate) credentials_path: String,
}

#[derive(Debug, Serialize)]
struct TokenExchangeRequest<'a> {
    grant_type: &'static str,
    code: &'a str,
    code_verifier: &'a str,
    redirect_uri: &'a str,
}

pub(crate) fn generate_code_verifier() -> Result<String, Error> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf)
        .map_err(|err| Error::Storage(format!("failed to generate PKCE verifier: {err}")))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

pub(crate) fn compute_code_challenge_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

pub(crate) fn generate_state() -> Result<String, Error> {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf)
        .map_err(|err| Error::Storage(format!("failed to generate OAuth state: {err}")))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

pub(crate) fn build_authorize_url(
    server_base: &str,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
) -> String {
    format!(
        "{server_base}/api/oauth/authorize?client_id={OAUTH_CLIENT_ID}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state={}",
        percent_encode(redirect_uri),
        percent_encode(code_challenge),
        percent_encode(state),
    )
}

fn parse_callback_target(request_head: &str) -> Option<&str> {
    let first_line = request_head.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    if method != "GET" {
        return None;
    }
    parts.next()
}

pub(crate) fn extract_callback_code(
    target: &str,
    expected_state: &str,
) -> Result<Option<String>, Error> {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/cb" {
        return Ok(None);
    }

    let mut code = None;
    let mut state = None;
    let mut error = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_form(k)?;
        let val = percent_decode_form(v)?;
        match key.as_str() {
            "code" => code = Some(val),
            "state" => state = Some(val),
            "error" => error = Some(val),
            _ => {}
        }
    }

    if let Some(err) = error {
        return Err(Error::Unauthorized(format!(
            "authorization denied by server: {err}"
        )));
    }
    let received_state = state
        .ok_or_else(|| Error::Unauthorized("OAuth callback missing state parameter".to_string()))?;
    if !constant_time_secret_eq(&received_state, expected_state) {
        return Err(Error::Unauthorized(
            "OAuth callback state mismatch".to_string(),
        ));
    }
    let auth_code = code.filter(|c| !c.is_empty()).ok_or_else(|| {
        Error::Unauthorized("OAuth callback missing authorization code".to_string())
    })?;
    Ok(Some(auth_code))
}

async fn write_http_response(stream: &mut tokio::net::TcpStream, status_line: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn read_callback_head(
    stream: &mut tokio::net::TcpStream,
    conn_timeout: Duration,
) -> Option<String> {
    let read_fut = async {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        while buf.len() < OAUTH_CALLBACK_MAX_REQUEST_BYTES {
            let remaining = OAUTH_CALLBACK_MAX_REQUEST_BYTES - buf.len();
            let slice_len = remaining.min(chunk.len());
            let Some(dst) = chunk.get_mut(..slice_len) else {
                break;
            };
            let n = match stream.read(dst).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => return None,
            };
            if let Some(read_bytes) = chunk.get(..n) {
                buf.extend_from_slice(read_bytes);
            }
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        if buf.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(&buf).into_owned())
    };
    tokio::time::timeout(conn_timeout, read_fut)
        .await
        .ok()
        .flatten()
}

async fn wait_for_callback(
    listener: TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<String, Error> {
    wait_for_callback_with_conn_timeout(
        listener,
        expected_state,
        timeout,
        Duration::from_secs(OAUTH_CALLBACK_CONN_TIMEOUT_SECS),
    )
    .await
}

async fn wait_for_callback_with_conn_timeout(
    listener: TcpListener,
    expected_state: &str,
    timeout: Duration,
    conn_timeout: Duration,
) -> Result<String, Error> {
    let wait_fut = async {
        loop {
            let (mut stream, _) = listener
                .accept()
                .await
                .map_err(|err| Error::Storage(format!("loopback accept failed: {err}")))?;

            let Some(head) = read_callback_head(&mut stream, conn_timeout).await else {
                let _ = stream.shutdown().await;
                continue;
            };

            let Some(target) = parse_callback_target(&head) else {
                write_http_response(&mut stream, "400 Bad Request", CALLBACK_ERROR_HTML).await;
                continue;
            };

            match extract_callback_code(target, expected_state) {
                Ok(Some(code)) => {
                    write_http_response(&mut stream, "200 OK", CALLBACK_SUCCESS_HTML).await;
                    return Ok(code);
                }
                Ok(None) => {
                    write_http_response(&mut stream, "404 Not Found", "").await;
                }
                Err(err) => {
                    write_http_response(&mut stream, "400 Bad Request", CALLBACK_ERROR_HTML).await;
                    return Err(err);
                }
            }
        }
    };

    tokio::time::timeout(timeout, wait_fut).await.map_err(|_| {
        Error::Unauthorized(format!(
            "timed out after {}s waiting for OAuth callback",
            timeout.as_secs()
        ))
    })?
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();

    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();

    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
}

pub(crate) async fn run_login(args: LoginArgs) -> Result<LoginResult, Error> {
    let server_base = normalize_server_url(&args.url);
    validate_http_url(&server_base, "login URL")?;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|err| Error::Storage(format!("failed to bind loopback callback port: {err}")))?;
    let port = listener
        .local_addr()
        .map_err(|err| Error::Storage(format!("failed to read loopback address: {err}")))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/cb");

    let verifier = generate_code_verifier()?;
    let challenge = compute_code_challenge_s256(&verifier);
    let state = generate_state()?;
    let authorize_url = build_authorize_url(&server_base, &redirect_uri, &challenge, &state);

    Logger::new().prefix("twenty").info(
        "open URL to authorize twenty CLI",
        &[("url", &authorize_url)],
    );
    if !args.no_browser {
        try_open_browser(&authorize_url);
    }

    let code = wait_for_callback(
        listener,
        &state,
        Duration::from_secs(OAUTH_CALLBACK_TIMEOUT_SECS),
    )
    .await?;

    let client = build_default_client()?;
    let token_endpoint = format!("{server_base}/api/oauth/token");
    let resp = client
        .post(&token_endpoint)
        .json(&TokenExchangeRequest {
            grant_type: "authorization_code",
            code: &code,
            code_verifier: &verifier,
            redirect_uri: &redirect_uri,
        })
        .send()
        .await
        .map_err(|err| Error::Storage(format!("OAuth token exchange failed: {err}")))?;

    let token_resp: OAuthTokenResponse = decode_json_response(resp, "oauth token exchange").await?;
    let now = (system_clock())();
    let expires_at = now.saturating_add(token_resp.expires_in);
    let saved_path = save_host_credential(
        &server_base,
        StoredCredential {
            token: token_resp.access_token,
            principal: token_resp.principal.clone(),
            scopes: token_resp.scopes.clone(),
            expires_at: Some(expires_at),
        },
    )?;

    Ok(LoginResult {
        server: server_base,
        principal: token_resp.principal,
        scopes: token_resp.scopes,
        expires_at,
        credentials_path: saved_path.display().to_string(),
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_code_challenge_s256(verifier), expected_challenge);

        let generated = generate_code_verifier().expect("verifier");
        assert!(
            (43..=128).contains(&generated.len()),
            "verifier length {} out of RFC 7636 bounds",
            generated.len()
        );
        let challenge = compute_code_challenge_s256(&generated);
        assert_eq!(challenge.len(), 43);
        assert!(twenty_core::verify_pkce_s256(&generated, &challenge));
    }

    #[test]
    fn extract_callback_code_validates_state_and_ignores_other_paths() {
        assert_eq!(
            extract_callback_code("/favicon.ico", "expected-state").expect("ignore favicon"),
            None
        );
        assert_eq!(
            extract_callback_code("/cb?code=abc123&state=expected-state", "expected-state")
                .expect("valid callback"),
            Some("abc123".to_string())
        );
        let mismatch = extract_callback_code("/cb?code=abc123&state=wrong", "expected-state")
            .expect_err("state mismatch must fail");
        assert_eq!(mismatch.status_code(), 401);
    }

    #[tokio::test]
    async fn wait_for_callback_skips_idle_preconnect_and_reads_chunked_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            wait_for_callback_with_conn_timeout(
                listener,
                "st-123",
                Duration::from_secs(5),
                Duration::from_millis(100),
            )
            .await
        });

        // Idle preconnect socket that never sends bytes.
        let _idle = tokio::net::TcpStream::connect(addr).await.expect("idle");
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Browser favicon probe followed by real chunked callback.
        let mut fav = tokio::net::TcpStream::connect(addr).await.expect("fav");
        fav.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("write fav");

        let mut cb = tokio::net::TcpStream::connect(addr).await.expect("cb");
        cb.write_all(b"GET /cb?code=chunked-ok")
            .await
            .expect("part 1");
        tokio::time::sleep(Duration::from_millis(20)).await;
        cb.write_all(b"&state=st-123 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("part 2");

        let code = server.await.expect("join").expect("callback code");
        assert_eq!(code, "chunked-ok");
    }
}
