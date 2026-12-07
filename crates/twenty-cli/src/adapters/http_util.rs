use std::time::Duration;

use twenty_core::Error;

pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Builds a `reqwest::Client` with explicit connect/request timeouts and redirects disabled.
pub fn build_http_client(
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

/// Validates that `raw` is a syntactically valid `http://` or `https://` URL with a host.
pub fn validate_http_url(raw: &str, label: &str) -> Result<reqwest::Url, Error> {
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
pub async fn read_body_limited(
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
