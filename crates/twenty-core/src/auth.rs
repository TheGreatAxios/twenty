use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::types::Error;
use crate::validate::{Email, SecretString};

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "twenty_session";
pub const DEFAULT_SESSION_TTL_SECS: i64 = 7 * 24 * 60 * 60;
pub const DEFAULT_TOKEN_TTL_SECS: i64 = 15 * 60;
const MAGIC_DOMAIN_PREFIX: &str = "magic:";
const SESSION_DOMAIN_PREFIX: &str = "session:";

#[cfg(not(target_arch = "wasm32"))]
pub type MailFuture = Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>;
#[cfg(target_arch = "wasm32")]
pub type MailFuture = Pin<Box<dyn Future<Output = Result<(), Error>>>>;

#[cfg(not(target_arch = "wasm32"))]
pub type MailSender = Arc<dyn Fn(String, String, String) -> MailFuture + Send + Sync>;
#[cfg(target_arch = "wasm32")]
pub type MailSender = Arc<dyn Fn(String, String, String) -> MailFuture>;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MagicLinkConfig {
    pub signing_secret: SecretString,
    pub base_url: String,
    #[serde(default = "default_token_ttl")]
    pub token_ttl_secs: i64,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_secs: i64,
}

fn default_token_ttl() -> i64 {
    DEFAULT_TOKEN_TTL_SECS
}

fn default_session_ttl() -> i64 {
    DEFAULT_SESSION_TTL_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedTokenPayload {
    email: Email,
    exp: i64,
}

fn sign_token(
    secret: &SecretString,
    domain: &str,
    email: &Email,
    exp: i64,
) -> Result<String, Error> {
    let payload = SignedTokenPayload {
        email: email.clone(),
        exp,
    };
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|err| Error::InvalidConfig(format!("failed to serialize token payload: {err}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_bytes);

    let mut mac = HmacSha256::new_from_slice(secret.as_str().as_bytes())
        .map_err(|_| Error::InvalidConfig("failed to initialize HMAC key".to_string()))?;
    mac.update(domain.as_bytes());
    mac.update(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{payload_b64}.{sig_b64}"))
}

fn verify_token(
    secret: &SecretString,
    domain: &str,
    token: &str,
    now_unix: i64,
) -> Result<Option<Email>, Error> {
    let Some((payload_b64, sig_b64)) = token.split_once('.') else {
        return Ok(None);
    };
    if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
        return Ok(None);
    }
    let Ok(provided_sig) = URL_SAFE_NO_PAD.decode(sig_b64) else {
        return Ok(None);
    };
    let mut mac = HmacSha256::new_from_slice(secret.as_str().as_bytes())
        .map_err(|_| Error::InvalidConfig("failed to initialize HMAC key".to_string()))?;
    mac.update(domain.as_bytes());
    mac.update(payload_b64.as_bytes());
    if mac.verify_slice(&provided_sig).is_err() {
        return Ok(None);
    }
    let Ok(payload_bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return Ok(None);
    };
    let Ok(payload) = serde_json::from_slice::<SignedTokenPayload>(&payload_bytes) else {
        return Ok(None);
    };
    if payload.exp <= now_unix {
        return Ok(None);
    }
    Ok(Some(payload.email))
}

pub fn sign_magic_link_token(
    secret: &SecretString,
    email: &Email,
    expires_at: i64,
) -> Result<String, Error> {
    sign_token(secret, MAGIC_DOMAIN_PREFIX, email, expires_at)
}

pub fn verify_magic_link_token(
    secret: &SecretString,
    token: &str,
    now_unix: i64,
) -> Result<Option<Email>, Error> {
    verify_token(secret, MAGIC_DOMAIN_PREFIX, token, now_unix)
}

pub fn sign_session_cookie(
    secret: &SecretString,
    email: &Email,
    expires_at: i64,
) -> Result<String, Error> {
    sign_token(secret, SESSION_DOMAIN_PREFIX, email, expires_at)
}

pub fn verify_session_cookie(
    secret: &SecretString,
    cookie_value: &str,
    now_unix: i64,
) -> Result<Option<Email>, Error> {
    verify_token(secret, SESSION_DOMAIN_PREFIX, cookie_value, now_unix)
}

pub(crate) fn extract_bearer(headers: &[(String, String)]) -> Option<&str> {
    let (_, value) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))?;
    let (scheme, rest) = value.split_once(' ')?;
    let candidate = rest.trim();
    if scheme.eq_ignore_ascii_case("bearer") && !candidate.is_empty() {
        Some(candidate)
    } else {
        None
    }
}

pub(crate) fn extract_session_cookie(headers: &[(String, String)]) -> Option<&str> {
    let mut matched: Option<&str> = None;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in value.split(';') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if k.trim() == SESSION_COOKIE_NAME {
                if matched.is_some() {
                    return None;
                }
                matched = Some(v.trim());
            }
        }
    }
    matched
}

pub fn format_session_cookie(
    value: &str,
    max_age: i64,
    secure: bool,
    domain: Option<&str>,
) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    let domain_attr = match domain {
        Some(d) if !d.is_empty() => format!("; Domain=.{d}"),
        _ => String::new(),
    };
    format!(
        "{SESSION_COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure_attr}{domain_attr}"
    )
}

pub fn format_clear_host_session_cookie(secure: bool) -> String {
    format_session_cookie("", 0, secure, None)
}
