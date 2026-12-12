use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::types::{Error, SignedQuery};
use crate::validate::{Domain, SecretString, Slug};

type HmacSha256 = Hmac<Sha256>;

const API_TOKEN_HMAC_PREFIX: &str = "twenty-api-token:";
const OAUTH_CODE_HMAC_PREFIX: &str = "twenty-oauth-code:";
const OAUTH_CSRF_HMAC_PREFIX: &str = "twenty-oauth-csrf:";
const PKCE_VERIFIER_MIN_LEN: usize = 43;
const PKCE_VERIFIER_MAX_LEN: usize = 128;

fn init_hmac(secret: &SecretString, slug: &Slug, expires_at: i64) -> Result<HmacSha256, Error> {
    let mut mac = HmacSha256::new_from_slice(secret.as_str().as_bytes())
        .map_err(|_| Error::InvalidConfig("failed to initialize HMAC key".to_string()))?;
    mac.update(format!("{slug}:{expires_at}").as_bytes());
    Ok(mac)
}

pub fn sign_slug(secret: &SecretString, slug: &Slug, expires_at: i64) -> Result<String, Error> {
    let mac = init_hmac(secret, slug, expires_at)?;
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn verify_signed_query(
    secret: &SecretString,
    slug: &Slug,
    artifact_expires_at: i64,
    query: &SignedQuery,
    now_unix: i64,
) -> Result<(), Error> {
    if query.exp <= now_unix || query.exp > artifact_expires_at {
        return Err(Error::Unauthorized("signed link has expired".to_string()));
    }
    let provided = hex::decode(&query.sig)
        .map_err(|_| Error::Unauthorized("invalid signature".to_string()))?;
    let mac = init_hmac(secret, slug, query.exp)?;
    mac.verify_slice(&provided)
        .map_err(|_| Error::Unauthorized("invalid signature".to_string()))
}

/// Constant-time comparison of two secret strings via SHA-256 digests so token
/// length does not leak through timing.
pub fn constant_time_secret_eq(a: &str, b: &str) -> bool {
    let digest_a = Sha256::digest(a.as_bytes());
    let digest_b = Sha256::digest(b.as_bytes());
    bool::from(digest_a.as_slice().ct_eq(digest_b.as_slice()))
}

/// Generates a 32-hex-character (128-bit) CSPRNG-backed domain verification token.
pub fn generate_domain_challenge_token(
    secret: &SecretString,
    domain: &Domain,
    slug: &Slug,
    owner: &str,
    now_unix: i64,
    nonce: u64,
) -> Result<String, Error> {
    let mut entropy = [0u8; 32];
    getrandom::getrandom(&mut entropy)
        .map_err(|err| Error::Storage(format!("failed to generate random bytes: {err}")))?;

    let mut mac = HmacSha256::new_from_slice(secret.as_str().as_bytes())
        .map_err(|_| Error::InvalidConfig("failed to initialize HMAC key".to_string()))?;
    mac.update(
        format!("twenty-domain-verify:{domain}:{slug}:{owner}:{now_unix}:{nonce}:").as_bytes(),
    );
    mac.update(&entropy);
    let mut encoded = hex::encode(mac.finalize().into_bytes());
    encoded.truncate(32);
    Ok(encoded)
}

/// Returns the lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Generates a 64-hex-character (256-bit) CSPRNG capability token.
pub fn generate_capability_token() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| Error::Storage(format!("failed to generate random bytes: {err}")))?;
    Ok(hex::encode(bytes))
}

/// Generates a 256-bit CSPRNG API token prefixed with `tw_`.
pub fn generate_api_token() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| Error::Storage(format!("failed to generate random bytes: {err}")))?;
    Ok(format!("tw_{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Generates a 256-bit CSPRNG OAuth authorization code prefixed with `twc_`.
pub fn generate_oauth_code() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| Error::Storage(format!("failed to generate random bytes: {err}")))?;
    Ok(format!("twc_{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Generates a 128-bit CSPRNG token identifier prefixed with `tok_`.
pub fn generate_token_id() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| Error::Storage(format!("failed to generate random bytes: {err}")))?;
    Ok(format!("tok_{}", URL_SAFE_NO_PAD.encode(bytes)))
}

fn hmac_domain_hex(secret: &SecretString, prefix: &str, value: &str) -> Result<String, Error> {
    let mut mac = HmacSha256::new_from_slice(secret.as_str().as_bytes())
        .map_err(|_| Error::InvalidConfig("failed to initialize HMAC key".to_string()))?;
    mac.update(prefix.as_bytes());
    mac.update(value.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Computes the keyed HMAC-SHA256 hex digest of an API token for storage lookup.
pub fn hash_api_token(secret: &SecretString, raw_token: &str) -> Result<String, Error> {
    hmac_domain_hex(secret, API_TOKEN_HMAC_PREFIX, raw_token)
}

/// Computes the keyed HMAC-SHA256 hex digest of a single-use OAuth authorization code.
pub fn hash_oauth_code(secret: &SecretString, raw_code: &str) -> Result<String, Error> {
    hmac_domain_hex(secret, OAUTH_CODE_HMAC_PREFIX, raw_code)
}

/// Verifies an RFC 7636 PKCE `S256` `code_verifier` against `code_challenge` in constant time.
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    let len = code_verifier.len();
    if !(PKCE_VERIFIER_MIN_LEN..=PKCE_VERIFIER_MAX_LEN).contains(&len) {
        return false;
    }
    if !code_verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    if code_challenge.is_empty() {
        return false;
    }
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    constant_time_secret_eq(&computed, code_challenge)
}

/// Context fields bound into an OAuth consent CSRF token.
#[derive(Debug, Clone, Copy)]
pub struct OAuthCsrfContext<'a> {
    pub principal: &'a str,
    pub client_id: &'a str,
    pub state: &'a str,
    pub code_challenge: &'a str,
    pub redirect_uri: &'a str,
}

fn oauth_csrf_mac(
    secret: &SecretString,
    ctx: OAuthCsrfContext<'_>,
    exp: i64,
) -> Result<HmacSha256, Error> {
    let mut mac = HmacSha256::new_from_slice(secret.as_str().as_bytes())
        .map_err(|_| Error::InvalidConfig("failed to initialize HMAC key".to_string()))?;
    mac.update(OAUTH_CSRF_HMAC_PREFIX.as_bytes());
    mac.update(ctx.principal.as_bytes());
    mac.update(b"\0");
    mac.update(ctx.client_id.as_bytes());
    mac.update(b"\0");
    mac.update(ctx.state.as_bytes());
    mac.update(b"\0");
    mac.update(ctx.code_challenge.as_bytes());
    mac.update(b"\0");
    mac.update(ctx.redirect_uri.as_bytes());
    mac.update(b"\0");
    mac.update(exp.to_string().as_bytes());
    Ok(mac)
}

/// Signs a stateless CSRF token binding an OAuth consent form to the session principal and params.
pub fn sign_oauth_csrf(
    secret: &SecretString,
    ctx: OAuthCsrfContext<'_>,
    exp: i64,
) -> Result<String, Error> {
    let mac = oauth_csrf_mac(secret, ctx, exp)?;
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    Ok(format!("{exp}.{sig_hex}"))
}

/// Verifies a stateless OAuth consent CSRF token in constant time and checks expiration.
pub fn verify_oauth_csrf(
    secret: &SecretString,
    token: &str,
    ctx: OAuthCsrfContext<'_>,
    now_unix: i64,
) -> Result<bool, Error> {
    let Some((exp_str, sig_hex)) = token.split_once('.') else {
        return Ok(false);
    };
    let Ok(exp) = exp_str.parse::<i64>() else {
        return Ok(false);
    };
    if exp <= now_unix {
        return Ok(false);
    }
    let Ok(provided) = hex::decode(sig_hex) else {
        return Ok(false);
    };
    let mac = oauth_csrf_mac(secret, ctx, exp)?;
    Ok(mac.verify_slice(&provided).is_ok())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_and_capability_tokens_are_64_hex_chars_and_unique() {
        assert_eq!(sha256_hex(b"hello").len(), 64);
        let tok_a = generate_capability_token().expect("token a");
        let tok_b = generate_capability_token().expect("token b");
        assert_eq!(tok_a.len(), 64);
        assert_ne!(tok_a, tok_b);
    }

    #[test]
    fn api_token_generation_and_hmac_hashing() {
        let secret = SecretString::new("test-signing-secret-32-bytes-long").expect("secret");
        let tok_a = generate_api_token().expect("tok a");
        let tok_b = generate_api_token().expect("tok b");
        assert!(tok_a.starts_with("tw_"));
        assert_eq!(tok_a.len(), 46); // "tw_" + 43 base64url chars for 32 bytes
        assert_ne!(tok_a, tok_b);

        let hash_a1 = hash_api_token(&secret, &tok_a).expect("hash a1");
        let hash_a2 = hash_api_token(&secret, &tok_a).expect("hash a2");
        let hash_b = hash_api_token(&secret, &tok_b).expect("hash b");
        assert_eq!(hash_a1.len(), 64);
        assert_eq!(hash_a1, hash_a2);
        assert_ne!(hash_a1, hash_b);
    }

    #[test]
    fn pkce_s256_verifies_rfc7636_vector_and_rejects_invalid() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_pkce_s256(verifier, challenge));
        assert!(!verify_pkce_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl",
            challenge
        ));
        assert!(!verify_pkce_s256("too-short", challenge));
        assert!(!verify_pkce_s256(verifier, ""));
    }

    #[test]
    fn oauth_csrf_binds_params_and_expires() {
        let secret = SecretString::new("test-signing-secret-32-bytes-long").expect("secret");
        let ctx = OAuthCsrfContext {
            principal: "alice@example.com",
            client_id: "twenty-cli",
            state: "state-1",
            code_challenge: "challenge-1",
            redirect_uri: "http://127.0.0.1:8787/cb",
        };
        let token = sign_oauth_csrf(&secret, ctx, 2_000).expect("sign");

        assert!(verify_oauth_csrf(&secret, &token, ctx, 1_999).expect("verify"));
        let other_ctx = OAuthCsrfContext {
            principal: "bob@example.com",
            ..ctx
        };
        assert!(!verify_oauth_csrf(&secret, &token, other_ctx, 1_999).expect("wrong principal"));
        assert!(!verify_oauth_csrf(&secret, &token, ctx, 2_000).expect("expired"));
    }
}
