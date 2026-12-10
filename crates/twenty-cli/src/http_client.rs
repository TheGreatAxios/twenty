use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use twenty_core::{Error, DEFAULT_MAX_UPLOAD_BYTES};

use crate::cli::ClientArgs;
use crate::credentials::resolve_server_and_token;

const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
const MAX_CLI_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Deserialize)]
pub(crate) struct ErrorEnvelope {
    pub(crate) error: String,
}

/// Builds a `reqwest::Client` with explicit connect/request timeouts and redirects disabled.
fn build_http_client(
    connect_timeout_secs: u64,
    request_timeout_secs: u64,
    label: &str,
) -> Result<reqwest::Client, Error> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(connect_timeout_secs))
        .timeout(Duration::from_secs(request_timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| Error::InvalidConfig(format!("failed to build {label} HTTP client: {err}")))
}

pub(crate) fn build_default_client() -> Result<reqwest::Client, Error> {
    build_http_client(
        DEFAULT_CONNECT_TIMEOUT_SECS,
        DEFAULT_REQUEST_TIMEOUT_SECS,
        "CLI",
    )
}

/// Validates that `raw` is a syntactically valid `http://` or `https://` URL with a host.
pub(crate) fn validate_http_url(raw: &str, label: &str) -> Result<reqwest::Url, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidConfig(format!("{label} must not be empty")));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|err| Error::InvalidConfig(format!("invalid {label}: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Error::InvalidConfig(format!(
            "{label} must use http or https scheme"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(Error::InvalidConfig(format!("{label} has no host")));
    }
    Ok(parsed)
}

/// Reads an HTTP response body up to `max_bytes`, failing closed with
/// `Error::PayloadTooLarge` if the upstream response exceeds the cap.
async fn read_body_limited(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, Error> {
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if let Some(len) = response.content_length() {
        if len > max_u64 {
            return Err(Error::PayloadTooLarge {
                size: len,
                max: max_u64,
            });
        }
    }

    let mut out = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| Error::Storage(format!("failed to read HTTP response chunk: {err}")))?
    {
        let next_len = out
            .len()
            .checked_add(chunk.len())
            .ok_or(Error::PayloadTooLarge {
                size: u64::MAX,
                max: max_u64,
            })?;
        if next_len > max_bytes {
            let size = u64::try_from(next_len).unwrap_or(u64::MAX);
            return Err(Error::PayloadTooLarge { size, max: max_u64 });
        }
        out.extend_from_slice(&chunk);
    }

    Ok(out)
}

pub(crate) fn prepare_client(
    client_args: &ClientArgs,
) -> Result<(String, String, reqwest::Client), Error> {
    let (server_base, token) = resolve_server_and_token(client_args)?;
    validate_http_url(&server_base, "--server URL")?;
    let client = build_default_client()?;
    Ok((server_base, token, client))
}

pub(crate) async fn check_empty_response(
    resp: reqwest::Response,
    action: &str,
) -> Result<(), Error> {
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let body_bytes = read_body_limited(resp, MAX_CLI_RESPONSE_BYTES).await?;
    let server_msg = serde_json::from_slice::<ErrorEnvelope>(&body_bytes).map_or_else(
        |_| format!("HTTP status {}", status.as_u16()),
        |env| env.error,
    );
    match status.as_u16() {
        400 => Err(Error::InvalidInput(server_msg)),
        401 => Err(Error::Unauthorized(server_msg)),
        403 => Err(Error::Forbidden(server_msg)),
        404 => Err(Error::NotFound(server_msg)),
        413 => Err(Error::PayloadTooLarge {
            size: DEFAULT_MAX_UPLOAD_BYTES.saturating_add(1),
            max: DEFAULT_MAX_UPLOAD_BYTES,
        }),
        code => Err(Error::Storage(format!(
            "{action} rejected with HTTP {code}: {server_msg}"
        ))),
    }
}

pub(crate) async fn decode_json_response<T: DeserializeOwned>(
    resp: reqwest::Response,
    action: &str,
) -> Result<T, Error> {
    let status = resp.status();
    let body_bytes = read_body_limited(resp, MAX_CLI_RESPONSE_BYTES).await?;
    if !status.is_success() {
        let server_msg = serde_json::from_slice::<ErrorEnvelope>(&body_bytes).map_or_else(
            |_| format!("HTTP status {}", status.as_u16()),
            |env| env.error,
        );
        return match status.as_u16() {
            400 => Err(Error::InvalidInput(server_msg)),
            401 => Err(Error::Unauthorized(server_msg)),
            403 => Err(Error::Forbidden(server_msg)),
            404 => Err(Error::NotFound(server_msg)),
            413 => Err(Error::PayloadTooLarge {
                size: DEFAULT_MAX_UPLOAD_BYTES.saturating_add(1),
                max: DEFAULT_MAX_UPLOAD_BYTES,
            }),
            code => Err(Error::Storage(format!(
                "{action} rejected with HTTP {code}: {server_msg}"
            ))),
        };
    }

    serde_json::from_slice::<T>(&body_bytes)
        .map_err(|err| Error::Storage(format!("failed to decode {action} response: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_http_url_accepts_http_https_and_rejects_other_schemes() {
        assert!(validate_http_url("https://api.example.test/v1", "endpoint").is_ok());
        assert!(validate_http_url("http://127.0.0.1:8787", "endpoint").is_ok());

        for bad in [
            "",
            "   ",
            "file:///etc/passwd",
            "ftp://files.example.test/data",
            "javascript:alert(1)",
            "data:text/plain,hello",
            "https://",
        ] {
            assert!(
                validate_http_url(bad, "endpoint").is_err(),
                "expected invalid outbound URL to be rejected: {bad:?}"
            );
        }
    }
}
