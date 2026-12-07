use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::types::{Error, SignedQuery};
use crate::validate::{Domain, SecretString, Slug};

type HmacSha256 = Hmac<Sha256>;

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
}
