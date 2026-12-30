//! Pure-Rust WebAuthn Passkey (ES256 / P-256) verification with mandatory hardware MFA (`UP` + `UV`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use p256::EncodedPoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::types::Error;

pub const WEBAUTHN_CHALLENGE_TTL_SECS: i64 = 5 * 60;
pub const PURPOSE_REGISTER: &str = "register";
pub const PURPOSE_LOGIN: &str = "login";
pub const MAX_WEBAUTHN_REGISTER_CHALLENGES: usize = 5_000;
pub const MAX_WEBAUTHN_LOGIN_CHALLENGES: usize = 5_000;

/// Returns the per-purpose maximum number of active WebAuthn challenges.
/// Returns `None` for unknown purposes so callers fail closed.
pub fn webauthn_challenge_quota(purpose: &str) -> Option<usize> {
    match purpose {
        PURPOSE_REGISTER => Some(MAX_WEBAUTHN_REGISTER_CHALLENGES),
        PURPOSE_LOGIN => Some(MAX_WEBAUTHN_LOGIN_CHALLENGES),
        _ => None,
    }
}

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

const MAX_CLIENT_DATA_BYTES: usize = 4096;
const MAX_ATTESTATION_OBJECT_BYTES: usize = 16_384;
const MAX_AUTH_DATA_BYTES: usize = 4096;
const MAX_SIGNATURE_BYTES: usize = 128;
const MAX_CREDENTIAL_ID_BYTES: usize = 1024;
const MAX_LABEL_LEN: usize = 128;
const MAX_CBOR_DEPTH: usize = 16;
const MAX_CBOR_ITEMS: usize = 128;

// ASN.1 DER SubjectPublicKeyInfo prefix for uncompressed EC P-256 public key (id-ecPublicKey, prime256v1).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySummary {
    pub credential_id: String,
    pub label: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRegistration {
    pub credential_id: String,
    pub pubkey_sec1_b64: String,
    pub sign_count: u32,
}

#[derive(Debug, Deserialize)]
struct CollectedClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

/// Generates a 256-bit CSPRNG WebAuthn challenge encoded as base64url without padding.
pub fn generate_challenge() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| Error::Storage(format!("failed to generate challenge: {err}")))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Derives a fixed-length 32-byte opaque base64url WebAuthn `user.id` handle from an email.
pub fn derive_user_handle(email: &str) -> String {
    let digest = Sha256::digest(email.trim().to_ascii_lowercase().as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Validates and trims an optional passkey display label.
pub fn validate_label(raw: Option<&str>) -> Result<String, Error> {
    let trimmed = raw.map_or("", str::trim);
    if trimmed.len() > MAX_LABEL_LEN {
        return Err(Error::InvalidInput(format!(
            "passkey label must be at most {MAX_LABEL_LEN} characters"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidInput(
            "passkey label contains disallowed control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Checks whether a WebAuthn `clientDataJSON.origin` matches the configured `root_host`.
pub fn is_valid_origin(origin: &str, root_host: &str) -> bool {
    let normalized_root = root_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized_root == "localhost" || normalized_root == "127.0.0.1" {
        for prefix in [
            "http://localhost",
            "https://localhost",
            "http://127.0.0.1",
            "https://127.0.0.1",
        ] {
            if origin == prefix {
                return true;
            }
            if let Some(rest) = origin.strip_prefix(prefix) {
                if let Some(port_str) = rest.strip_prefix(':') {
                    if !port_str.is_empty()
                        && port_str.bytes().all(|b| b.is_ascii_digit())
                        && port_str.parse::<u16>().is_ok_and(|port| port > 0)
                    {
                        return true;
                    }
                }
            }
        }
        return false;
    }
    origin == format!("https://{normalized_root}")
}

fn decode_b64url(input: &str, max_bytes: usize, label: &str) -> Result<Vec<u8>, Error> {
    if input.is_empty() {
        return Err(Error::InvalidInput(format!("{label} must not be empty")));
    }
    // Base64url expands 3 bytes to 4 chars; reject oversized strings before allocating.
    let max_encoded = max_bytes
        .saturating_mul(4)
        .saturating_div(3)
        .saturating_add(4);
    if input.len() > max_encoded {
        return Err(Error::InvalidInput(format!(
            "{label} exceeds maximum size of {max_bytes} bytes"
        )));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| Error::InvalidInput(format!("invalid base64url in {label}")))?;
    if decoded.is_empty() || decoded.len() > max_bytes {
        return Err(Error::InvalidInput(format!(
            "{label} decoded size out of bounds"
        )));
    }
    Ok(decoded)
}

/// Decodes and validates `clientDataJSON`, returning `(raw_bytes, challenge)`.
pub fn decode_and_verify_client_data(
    client_data_b64: &str,
    expected_type: &str,
    root_host: &str,
) -> Result<(Vec<u8>, String), Error> {
    let raw_bytes = decode_b64url(client_data_b64, MAX_CLIENT_DATA_BYTES, "clientDataJSON")?;
    let parsed: CollectedClientData = serde_json::from_slice(&raw_bytes)
        .map_err(|_| Error::InvalidInput("invalid clientDataJSON".to_string()))?;

    if parsed.kind != expected_type {
        return Err(Error::Unauthorized(format!(
            "unexpected clientDataJSON type '{}'",
            parsed.kind
        )));
    }
    if parsed.cross_origin == Some(true) {
        return Err(Error::Unauthorized(
            "cross-origin WebAuthn ceremonies are not allowed".to_string(),
        ));
    }
    if !is_valid_origin(&parsed.origin, root_host) {
        return Err(Error::Unauthorized(
            "clientDataJSON origin mismatch".to_string(),
        ));
    }
    if parsed.challenge.is_empty() || parsed.challenge.len() > 256 {
        return Err(Error::Unauthorized(
            "invalid challenge in clientDataJSON".to_string(),
        ));
    }
    Ok((raw_bytes, parsed.challenge))
}

fn verify_rp_id_hash(auth_data: &[u8], rp_id: &str) -> Result<(), Error> {
    let Some(rp_hash) = auth_data.get(0..32) else {
        return Err(Error::Unauthorized(
            "authenticatorData is too short".to_string(),
        ));
    };
    let expected = Sha256::digest(rp_id.as_bytes());
    if !bool::from(rp_hash.ct_eq(expected.as_slice())) {
        return Err(Error::Unauthorized(
            "authenticatorData rpIdHash mismatch".to_string(),
        ));
    }
    Ok(())
}

fn parse_sign_count(auth_data: &[u8]) -> Result<u32, Error> {
    let Some(slice) = auth_data.get(33..37) else {
        return Err(Error::Unauthorized(
            "authenticatorData missing signCount".to_string(),
        ));
    };
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| Error::Unauthorized("invalid signCount length".to_string()))?;
    Ok(u32::from_be_bytes(arr))
}

fn extract_registration_auth_data(
    attestation_object_b64: Option<&str>,
    authenticator_data_b64: Option<&str>,
) -> Result<Vec<u8>, Error> {
    if let Some(att_b64) = attestation_object_b64 {
        let att_bytes = decode_b64url(att_b64, MAX_ATTESTATION_OBJECT_BYTES, "attestationObject")?;
        extract_auth_data_from_attestation(&att_bytes)
    } else if let Some(auth_b64) = authenticator_data_b64 {
        decode_b64url(auth_b64, MAX_AUTH_DATA_BYTES, "authenticatorData")
    } else {
        Err(Error::InvalidInput(
            "missing attestationObject or authenticatorData".to_string(),
        ))
    }
}

/// Verifies a WebAuthn registration attestation and extracts the validated P-256 public key.
pub fn verify_registration_attestation(
    rp_id: &str,
    expected_cred_id: &str,
    raw_id: Option<&str>,
    attestation_object_b64: Option<&str>,
    authenticator_data_b64: Option<&str>,
    public_key_b64: Option<&str>,
) -> Result<VerifiedRegistration, Error> {
    if expected_cred_id.is_empty() {
        return Err(Error::InvalidInput(
            "credential id must not be empty".to_string(),
        ));
    }
    if let Some(raw) = raw_id {
        if raw != expected_cred_id {
            return Err(Error::InvalidInput(
                "credential rawId does not match id".to_string(),
            ));
        }
    }

    let auth_data = extract_registration_auth_data(attestation_object_b64, authenticator_data_b64)?;

    if auth_data.len() < 55 || auth_data.len() > MAX_AUTH_DATA_BYTES {
        return Err(Error::Unauthorized(
            "registration authenticatorData length invalid".to_string(),
        ));
    }
    verify_rp_id_hash(&auth_data, rp_id)?;

    let flags = *auth_data
        .get(32)
        .ok_or_else(|| Error::Unauthorized("authenticatorData missing flags".to_string()))?;
    if flags & FLAG_UP == 0 || flags & FLAG_UV == 0 || flags & FLAG_AT == 0 {
        return Err(Error::Unauthorized(
            "registration requires UP, UV (hardware MFA), and AT flags".to_string(),
        ));
    }

    let sign_count = parse_sign_count(&auth_data)?;
    let cred_len_arr: [u8; 2] = auth_data
        .get(53..55)
        .ok_or_else(|| Error::Unauthorized("missing credentialIdLength".to_string()))?
        .try_into()
        .map_err(|_| Error::Unauthorized("invalid credentialIdLength".to_string()))?;
    let cred_id_len = usize::from(u16::from_be_bytes(cred_len_arr));
    if cred_id_len == 0 || cred_id_len > MAX_CREDENTIAL_ID_BYTES {
        return Err(Error::Unauthorized(
            "credentialId length out of bounds".to_string(),
        ));
    }

    let cred_end = 55_usize
        .checked_add(cred_id_len)
        .ok_or_else(|| Error::Unauthorized("credentialId length overflow".to_string()))?;
    let cred_id_bytes = auth_data
        .get(55..cred_end)
        .ok_or_else(|| Error::Unauthorized("truncated credentialId".to_string()))?;
    let credential_id = URL_SAFE_NO_PAD.encode(cred_id_bytes);
    if credential_id != expected_cred_id {
        return Err(Error::Unauthorized(
            "attested credentialId does not match request id".to_string(),
        ));
    }

    let cose_slice = auth_data
        .get(cred_end..)
        .ok_or_else(|| Error::Unauthorized("missing credentialPublicKey".to_string()))?;
    let mut cursor = CborCursor::new(cose_slice);
    let sec1 = parse_cose_p256_public_key(&mut cursor)?;

    if flags & FLAG_ED != 0 {
        if cursor.remaining() == 0 {
            return Err(Error::Unauthorized(
                "ED flag set but extension data missing".to_string(),
            ));
        }
        cursor.skip_value(0)?;
    }
    if cursor.remaining() != 0 {
        return Err(Error::Unauthorized(
            "unexpected trailing bytes in authenticatorData".to_string(),
        ));
    }

    let point = EncodedPoint::from_bytes(sec1)
        .map_err(|_| Error::Unauthorized("invalid SEC1 P-256 point".to_string()))?;
    let _ = VerifyingKey::from_encoded_point(&point).map_err(|_| {
        Error::Unauthorized("public key is not a valid P-256 curve point".to_string())
    })?;

    if let Some(pk_b64) = public_key_b64 {
        let pk_bytes = decode_b64url(pk_b64, 256, "publicKey")?;
        let spki_sec1 = extract_sec1_from_spki(&pk_bytes)?;
        if !bool::from(spki_sec1.ct_eq(&sec1)) {
            return Err(Error::Unauthorized(
                "publicKey does not match attested COSE key".to_string(),
            ));
        }
    }

    Ok(VerifiedRegistration {
        credential_id,
        pubkey_sec1_b64: URL_SAFE_NO_PAD.encode(sec1),
        sign_count,
    })
}

/// Verifies a WebAuthn login assertion (flags, `rpIdHash`, `sign_count`, and ES256 DER signature).
/// Returns the incoming `sign_count` on success.
pub fn verify_login_assertion(
    rp_id: &str,
    client_data_bytes: &[u8],
    authenticator_data_b64: &str,
    signature_b64: &str,
    stored_pubkey_sec1_b64: &str,
    stored_sign_count: u32,
) -> Result<u32, Error> {
    let auth_data = decode_b64url(
        authenticator_data_b64,
        MAX_AUTH_DATA_BYTES,
        "authenticatorData",
    )?;
    if auth_data.len() < 37 {
        return Err(Error::Unauthorized(
            "login authenticatorData is too short".to_string(),
        ));
    }
    verify_rp_id_hash(&auth_data, rp_id)?;

    let flags = *auth_data
        .get(32)
        .ok_or_else(|| Error::Unauthorized("authenticatorData missing flags".to_string()))?;
    if flags & FLAG_UP == 0 {
        return Err(Error::Unauthorized(
            "user presence (UP) flag is required".to_string(),
        ));
    }
    if flags & FLAG_UV == 0 {
        return Err(Error::Unauthorized(
            "user verification (UV) hardware MFA flag is required".to_string(),
        ));
    }
    if flags & FLAG_AT != 0 {
        return Err(Error::Unauthorized(
            "unexpected AT flag in login assertion".to_string(),
        ));
    }

    if flags & FLAG_ED == 0 {
        if auth_data.len() != 37 {
            return Err(Error::Unauthorized(
                "unexpected trailing bytes in login authenticatorData".to_string(),
            ));
        }
    } else {
        let ext_slice = auth_data
            .get(37..)
            .ok_or_else(|| Error::Unauthorized("missing extension data".to_string()))?;
        if ext_slice.is_empty() {
            return Err(Error::Unauthorized(
                "ED flag set but extension data missing".to_string(),
            ));
        }
        let mut cursor = CborCursor::new(ext_slice);
        cursor.skip_value(0)?;
        if cursor.remaining() != 0 {
            return Err(Error::Unauthorized(
                "unexpected trailing bytes after extension data".to_string(),
            ));
        }
    }

    let incoming_sign_count = parse_sign_count(&auth_data)?;
    if (stored_sign_count > 0 || incoming_sign_count > 0)
        && incoming_sign_count <= stored_sign_count
    {
        return Err(Error::Unauthorized(
            "passkey sign_count regression detected".to_string(),
        ));
    }

    let sec1_bytes = decode_b64url(stored_pubkey_sec1_b64, 128, "stored public key")?;
    let point = EncodedPoint::from_bytes(&sec1_bytes)
        .map_err(|_| Error::Storage("corrupt stored passkey SEC1 point".to_string()))?;
    let verifying_key = VerifyingKey::from_encoded_point(&point)
        .map_err(|_| Error::Storage("corrupt stored passkey verifying key".to_string()))?;

    let sig_bytes = decode_b64url(signature_b64, MAX_SIGNATURE_BYTES, "signature")?;
    let der_sig = DerSignature::try_from(sig_bytes.as_slice())
        .map_err(|_| Error::Unauthorized("invalid DER ECDSA signature".to_string()))?;

    let client_data_hash = Sha256::digest(client_data_bytes);
    let mut signed_data = Vec::with_capacity(auth_data.len().saturating_add(32));
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    verifying_key
        .verify(&signed_data, &der_sig)
        .map_err(|_| Error::Unauthorized("invalid passkey signature".to_string()))?;

    Ok(incoming_sign_count)
}

fn extract_sec1_from_spki(spki: &[u8]) -> Result<[u8; 65], Error> {
    if spki.len() != P256_SPKI_PREFIX.len() + 65 {
        return Err(Error::Unauthorized(
            "invalid P-256 SPKI public key length".to_string(),
        ));
    }
    let Some(prefix) = spki.get(0..26) else {
        return Err(Error::Unauthorized("invalid SPKI prefix".to_string()));
    };
    if prefix != P256_SPKI_PREFIX {
        return Err(Error::Unauthorized(
            "unsupported SPKI public key algorithm (expected P-256)".to_string(),
        ));
    }
    let Some(sec1_slice) = spki.get(26..91) else {
        return Err(Error::Unauthorized("missing SPKI SEC1 point".to_string()));
    };
    let arr: [u8; 65] = sec1_slice
        .try_into()
        .map_err(|_| Error::Unauthorized("invalid SPKI SEC1 point".to_string()))?;
    if arr.first() != Some(&0x04) {
        return Err(Error::Unauthorized(
            "expected uncompressed P-256 SEC1 point".to_string(),
        ));
    }
    Ok(arr)
}

// ---------------------------------------------------------------------------
// Minimal, bounded, definite-length CBOR decoder for WebAuthn attestationObject & COSE_Key
// ---------------------------------------------------------------------------

struct CborCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> CborCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_byte(&mut self) -> Result<u8, Error> {
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(Error::Unauthorized("unexpected EOF in CBOR".to_string()));
        };
        self.pos = self.pos.saturating_add(1);
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Error::Unauthorized("CBOR length overflow".to_string()))?;
        let Some(slice) = self.bytes.get(self.pos..end) else {
            return Err(Error::Unauthorized("truncated CBOR payload".to_string()));
        };
        self.pos = end;
        Ok(slice)
    }

    fn read_head(&mut self) -> Result<(u8, u64), Error> {
        let first = self.read_byte()?;
        let major = first >> 5;
        let info = first & 0x1f;
        let arg = match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.read_byte()?),
            25 => {
                let b = self.read_exact(2)?;
                let arr: [u8; 2] = b
                    .try_into()
                    .map_err(|_| Error::Unauthorized("invalid CBOR u16".to_string()))?;
                u64::from(u16::from_be_bytes(arr))
            }
            26 => {
                let b = self.read_exact(4)?;
                let arr: [u8; 4] = b
                    .try_into()
                    .map_err(|_| Error::Unauthorized("invalid CBOR u32".to_string()))?;
                u64::from(u32::from_be_bytes(arr))
            }
            27 => {
                let b = self.read_exact(8)?;
                let arr: [u8; 8] = b
                    .try_into()
                    .map_err(|_| Error::Unauthorized("invalid CBOR u64".to_string()))?;
                u64::from_be_bytes(arr)
            }
            _ => {
                return Err(Error::Unauthorized(
                    "indefinite-length or reserved CBOR encoding is not allowed".to_string(),
                ));
            }
        };
        Ok((major, arg))
    }

    fn read_int(&mut self) -> Result<i64, Error> {
        let (major, arg) = self.read_head()?;
        match major {
            0 => i64::try_from(arg)
                .map_err(|_| Error::Unauthorized("CBOR unsigned int overflow".to_string())),
            1 => {
                let val = i128::from(arg);
                i64::try_from(-1_i128 - val)
                    .map_err(|_| Error::Unauthorized("CBOR negative int overflow".to_string()))
            }
            _ => Err(Error::Unauthorized("expected CBOR integer".to_string())),
        }
    }

    fn read_bytes(&mut self, max_len: usize) -> Result<&'a [u8], Error> {
        let (major, arg) = self.read_head()?;
        if major != 2 {
            return Err(Error::Unauthorized("expected CBOR byte string".to_string()));
        }
        let len = usize::try_from(arg)
            .map_err(|_| Error::Unauthorized("CBOR byte string length overflow".to_string()))?;
        if len > max_len {
            return Err(Error::Unauthorized(
                "CBOR byte string exceeds limit".to_string(),
            ));
        }
        self.read_exact(len)
    }

    fn read_text(&mut self, max_len: usize) -> Result<&'a str, Error> {
        let (major, arg) = self.read_head()?;
        if major != 3 {
            return Err(Error::Unauthorized("expected CBOR text string".to_string()));
        }
        let len = usize::try_from(arg)
            .map_err(|_| Error::Unauthorized("CBOR text string length overflow".to_string()))?;
        if len > max_len {
            return Err(Error::Unauthorized(
                "CBOR text string exceeds limit".to_string(),
            ));
        }
        let raw = self.read_exact(len)?;
        std::str::from_utf8(raw)
            .map_err(|_| Error::Unauthorized("invalid UTF-8 in CBOR text string".to_string()))
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), Error> {
        if depth >= MAX_CBOR_DEPTH {
            return Err(Error::Unauthorized(
                "CBOR nesting depth exceeded".to_string(),
            ));
        }
        let (major, arg) = self.read_head()?;
        match major {
            0 | 1 | 7 => Ok(()),
            2 | 3 => {
                let len = usize::try_from(arg)
                    .map_err(|_| Error::Unauthorized("CBOR length overflow".to_string()))?;
                if len > MAX_ATTESTATION_OBJECT_BYTES {
                    return Err(Error::Unauthorized("CBOR item exceeds limit".to_string()));
                }
                let _ = self.read_exact(len)?;
                Ok(())
            }
            4 => {
                let count = usize::try_from(arg)
                    .map_err(|_| Error::Unauthorized("CBOR array length overflow".to_string()))?;
                if count > MAX_CBOR_ITEMS {
                    return Err(Error::Unauthorized(
                        "CBOR array exceeds item limit".to_string(),
                    ));
                }
                for _ in 0..count {
                    self.skip_value(depth + 1)?;
                }
                Ok(())
            }
            5 => {
                let count = usize::try_from(arg)
                    .map_err(|_| Error::Unauthorized("CBOR map length overflow".to_string()))?;
                if count > MAX_CBOR_ITEMS {
                    return Err(Error::Unauthorized(
                        "CBOR map exceeds item limit".to_string(),
                    ));
                }
                for _ in 0..count {
                    self.skip_value(depth + 1)?;
                    self.skip_value(depth + 1)?;
                }
                Ok(())
            }
            6 => self.skip_value(depth + 1),
            _ => Err(Error::Unauthorized("invalid CBOR major type".to_string())),
        }
    }
}

fn extract_auth_data_from_attestation(att_bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut cursor = CborCursor::new(att_bytes);
    let (major, count_u64) = cursor.read_head()?;
    if major != 5 {
        return Err(Error::Unauthorized(
            "attestationObject must be a CBOR map".to_string(),
        ));
    }
    let count = usize::try_from(count_u64)
        .map_err(|_| Error::Unauthorized("attestationObject map length overflow".to_string()))?;
    if count > MAX_CBOR_ITEMS {
        return Err(Error::Unauthorized(
            "attestationObject map exceeds item limit".to_string(),
        ));
    }

    let mut auth_data: Option<Vec<u8>> = None;
    for _ in 0..count {
        let key = cursor.read_text(64)?;
        if key == "authData" {
            if auth_data.is_some() {
                return Err(Error::Unauthorized(
                    "duplicate authData key in attestationObject".to_string(),
                ));
            }
            let raw = cursor.read_bytes(MAX_AUTH_DATA_BYTES)?;
            auth_data = Some(raw.to_vec());
        } else {
            cursor.skip_value(0)?;
        }
    }

    if cursor.remaining() != 0 {
        return Err(Error::Unauthorized(
            "unexpected trailing bytes in attestationObject".to_string(),
        ));
    }

    auth_data
        .ok_or_else(|| Error::Unauthorized("attestationObject missing authData field".to_string()))
}

fn read_cose_coord(
    cursor: &mut CborCursor<'_>,
    slot: &mut Option<[u8; 32]>,
    name: &str,
) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::Unauthorized(format!("duplicate COSE {name}")));
    }
    let raw = cursor.read_bytes(64)?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| Error::Unauthorized(format!("COSE P-256 {name} must be 32 bytes")))?;
    *slot = Some(arr);
    Ok(())
}

fn parse_cose_p256_public_key(cursor: &mut CborCursor<'_>) -> Result<[u8; 65], Error> {
    let (major, count_u64) = cursor.read_head()?;
    if major != 5 {
        return Err(Error::Unauthorized(
            "COSE public key must be a CBOR map".to_string(),
        ));
    }
    let count = usize::try_from(count_u64)
        .map_err(|_| Error::Unauthorized("COSE map length overflow".to_string()))?;
    if count > MAX_CBOR_ITEMS {
        return Err(Error::Unauthorized(
            "COSE map exceeds item limit".to_string(),
        ));
    }

    let mut kty: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut crv: Option<i64> = None;
    let mut x_coord: Option<[u8; 32]> = None;
    let mut y_coord: Option<[u8; 32]> = None;

    for _ in 0..count {
        match cursor.read_int()? {
            1 if kty.is_none() => kty = Some(cursor.read_int()?),
            3 if alg.is_none() => alg = Some(cursor.read_int()?),
            -1 if crv.is_none() => crv = Some(cursor.read_int()?),
            1 | 3 | -1 => return Err(Error::Unauthorized("duplicate COSE parameter".to_string())),
            -2 => read_cose_coord(cursor, &mut x_coord, "x")?,
            -3 => read_cose_coord(cursor, &mut y_coord, "y")?,
            _ => cursor.skip_value(0)?,
        }
    }

    if kty != Some(2) || alg != Some(-7) || crv != Some(1) {
        return Err(Error::Unauthorized(
            "unsupported COSE key (expected EC2 / ES256 / P-256)".to_string(),
        ));
    }
    let (Some(x), Some(y)) = (x_coord, y_coord) else {
        return Err(Error::Unauthorized(
            "COSE P-256 key missing x or y coordinate".to_string(),
        ));
    };

    let mut sec1 = [0u8; 65];
    if let Some(first) = sec1.first_mut() {
        *first = 0x04;
    }
    if let Some(dst) = sec1.get_mut(1..33) {
        dst.copy_from_slice(&x);
    }
    if let Some(dst) = sec1.get_mut(33..65) {
        dst.copy_from_slice(&y);
    }
    Ok(sec1)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{DerSignature, SigningKey};

    use super::*;

    fn encode_cbor_uint(out: &mut Vec<u8>, major: u8, val: u64) {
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

    fn encode_cose_p256(x: &[u8], y: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_cbor_uint(&mut out, 5, 5); // map(5)
        encode_cbor_uint(&mut out, 0, 1); // 1 (kty)
        encode_cbor_uint(&mut out, 0, 2); // 2 (EC2)
        encode_cbor_uint(&mut out, 0, 3); // 3 (alg)
        encode_cbor_uint(&mut out, 1, 6); // -7 (ES256)
        encode_cbor_uint(&mut out, 1, 0); // -1 (crv)
        encode_cbor_uint(&mut out, 0, 1); // 1 (P-256)
        encode_cbor_uint(&mut out, 1, 1); // -2 (x)
        encode_cbor_uint(&mut out, 2, x.len() as u64);
        out.extend_from_slice(x);
        encode_cbor_uint(&mut out, 1, 2); // -3 (y)
        encode_cbor_uint(&mut out, 2, y.len() as u64);
        out.extend_from_slice(y);
        out
    }

    fn build_attestation_object(
        rp_id: &str,
        flags: u8,
        sign_count: u32,
        cred_id: &[u8],
        cose_key: &[u8],
    ) -> String {
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(&u16::try_from(cred_id.len()).expect("u16").to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(cose_key);

        let mut att = Vec::new();
        encode_cbor_uint(&mut att, 5, 3); // map(3)
        encode_cbor_uint(&mut att, 3, 3);
        att.extend_from_slice(b"fmt");
        encode_cbor_uint(&mut att, 3, 4);
        att.extend_from_slice(b"none");
        encode_cbor_uint(&mut att, 3, 7);
        att.extend_from_slice(b"attStmt");
        encode_cbor_uint(&mut att, 5, 0); // {}
        encode_cbor_uint(&mut att, 3, 8);
        att.extend_from_slice(b"authData");
        encode_cbor_uint(&mut att, 2, auth_data.len() as u64);
        att.extend_from_slice(&auth_data);

        URL_SAFE_NO_PAD.encode(att)
    }

    #[test]
    fn origin_validation_is_strict() {
        assert!(is_valid_origin(
            "https://portal.example.com",
            "portal.example.com"
        ));
        assert!(!is_valid_origin(
            "http://portal.example.com",
            "portal.example.com"
        ));
        assert!(!is_valid_origin(
            "https://evil.example.com",
            "portal.example.com"
        ));
        assert!(!is_valid_origin(
            "https://portal.example.com/",
            "portal.example.com"
        ));
        assert!(is_valid_origin("http://localhost:8787", "localhost"));
        assert!(is_valid_origin("http://localhost", "localhost"));
        assert!(!is_valid_origin("http://localhost.evil.com", "localhost"));
        assert!(!is_valid_origin("http://localhost:0", "localhost"));
        assert!(!is_valid_origin("http://localhost:8787/path", "localhost"));
    }

    #[test]
    fn rejects_invalid_curve_point_and_mismatched_spki() {
        let cred_id = b"cred-invalid-curve";
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id);
        // All-zero (x, y) is not on the P-256 curve.
        let bad_cose = encode_cose_p256(&[0u8; 32], &[0u8; 32]);
        let bad_att = build_attestation_object("example.com", 0x45, 0, cred_id, &bad_cose);
        assert!(verify_registration_attestation(
            "example.com",
            &cred_id_b64,
            None,
            Some(&bad_att),
            None,
            None,
        )
        .is_err());

        // Real P-256 keypair + matching SPKI succeeds, mismatched SPKI fails.
        let sk = SigningKey::from_slice(&[7u8; 32]).expect("signing key");
        let encoded = sk.verifying_key().to_encoded_point(false);
        let x = encoded.x().expect("x");
        let y = encoded.y().expect("y");
        let cose = encode_cose_p256(x.as_slice(), y.as_slice());
        let att = build_attestation_object("example.com", 0x45, 0, cred_id, &cose);

        let mut spki = Vec::with_capacity(91);
        spki.extend_from_slice(&P256_SPKI_PREFIX);
        spki.extend_from_slice(encoded.as_bytes());
        let spki_b64 = URL_SAFE_NO_PAD.encode(&spki);

        let verified = verify_registration_attestation(
            "example.com",
            &cred_id_b64,
            Some(&cred_id_b64),
            Some(&att),
            None,
            Some(&spki_b64),
        )
        .expect("valid registration");
        assert_eq!(verified.credential_id, cred_id_b64);

        // Flip a byte in SPKI -> rejected.
        let mut bad_spki = spki;
        if let Some(last) = bad_spki.last_mut() {
            *last ^= 0x01;
        }
        assert!(verify_registration_attestation(
            "example.com",
            &cred_id_b64,
            None,
            Some(&att),
            None,
            Some(&URL_SAFE_NO_PAD.encode(bad_spki)),
        )
        .is_err());

        // Verify a real DER assertion signature over authData || SHA256(clientDataJSON).
        let client_data =
            br#"{"type":"webauthn.get","challenge":"abc","origin":"https://example.com"}"#;
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(b"example.com"));
        auth_data.push(0x05); // UP + UV
        auth_data.extend_from_slice(&1_u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data));
        let sig: DerSignature = sk.sign(&signed);
        let count = verify_login_assertion(
            "example.com",
            client_data,
            &URL_SAFE_NO_PAD.encode(&auth_data),
            &URL_SAFE_NO_PAD.encode(sig.as_bytes()),
            &verified.pubkey_sec1_b64,
            0,
        )
        .expect("valid assertion");
        assert_eq!(count, 1);
    }
}
