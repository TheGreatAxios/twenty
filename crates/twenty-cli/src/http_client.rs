use serde::de::DeserializeOwned;
use serde::Deserialize;
use twenty_core::{Error, DEFAULT_MAX_UPLOAD_BYTES};

use crate::adapters::http_util::{
    build_http_client, read_body_limited, validate_http_url, DEFAULT_CONNECT_TIMEOUT_SECS,
    DEFAULT_REQUEST_TIMEOUT_SECS,
};
use crate::cli::ClientArgs;

const MAX_CLI_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Deserialize)]
pub(crate) struct ErrorEnvelope {
    pub(crate) error: String,
}

pub(crate) fn prepare_client(
    client_args: &ClientArgs,
) -> Result<(&str, &str, reqwest::Client), Error> {
    let server_base = client_args.server.trim().trim_end_matches('/');
    validate_http_url(server_base, "--server URL")?;

    let token = client_args
        .token
        .as_ref()
        .map(|t| t.as_str().trim())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            Error::InvalidConfig("missing publish token: set --token or TWENTY_TOKEN".to_string())
        })?;

    let client = build_http_client(
        DEFAULT_CONNECT_TIMEOUT_SECS,
        DEFAULT_REQUEST_TIMEOUT_SECS,
        "CLI",
    )?;

    Ok((server_base, token, client))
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
