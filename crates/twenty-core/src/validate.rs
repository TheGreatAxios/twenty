use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::crypto::constant_time_secret_eq;
use crate::types::{CallerKind, Error};

pub const MIN_SLUG_LEN: usize = 2;
pub const MAX_SLUG_LEN: usize = 64;
pub const MIN_DOMAIN_LEN: usize = 3;
pub const MAX_DOMAIN_LEN: usize = 253;
pub const MAX_DOMAIN_LABEL_LEN: usize = 63;
const MAX_EMAIL_LEN: usize = 254;

/// Non-empty secret string whose `Debug` output is always `[REDACTED]`.
#[derive(Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let s = value.into();
        if s.trim().is_empty() {
            return Err(Error::InvalidConfig("secret must not be empty".to_string()));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        constant_time_secret_eq(&self.0, &other.0)
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl TryFrom<String> for SecretString {
    type Error = Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for SecretString {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl FromStr for SecretString {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

macro_rules! string_newtype_common {
    ($name:ident) => {
        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl Deref for $name {
            type Target = str;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::try_from(s)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }

        impl PartialEq<String> for $name {
            fn eq(&self, other: &String) -> bool {
                self.0 == *other
            }
        }
    };
}

macro_rules! string_newtype {
    (
        $(#[$meta:meta])*
        pub struct $name:ident, serde, validate = $validator:ident;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        string_newtype_common!($name);

        impl TryFrom<String> for $name {
            type Error = Error;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                $validator(&value)?;
                Ok(Self(value))
            }
        }

        impl TryFrom<&str> for $name {
            type Error = Error;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                $validator(value)?;
                Ok(Self(value.to_string()))
            }
        }
    };
    (
        $(#[$meta:meta])*
        pub struct $name:ident, serde, normalize = $normalizer:ident;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        string_newtype_common!($name);

        impl TryFrom<String> for $name {
            type Error = Error;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::try_from(value.as_str())
            }
        }

        impl TryFrom<&str> for $name {
            type Error = Error;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                let normalized = $normalizer(value)?;
                Ok(Self(normalized))
            }
        }
    };
    (
        $(#[$meta:meta])*
        pub struct $name:ident, validate = $validator:ident;
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        string_newtype_common!($name);

        impl TryFrom<String> for $name {
            type Error = Error;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                $validator(&value)?;
                Ok(Self(value))
            }
        }

        impl TryFrom<&str> for $name {
            type Error = Error;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                $validator(value)?;
                Ok(Self(value.to_string()))
            }
        }
    };
}

string_newtype!(
    /// Validated artifact slug (`[a-z0-9-]`, 2..=64 chars, no leading/trailing `-`).
    pub struct Slug, serde, validate = validate_slug;
);

string_newtype!(
    /// Validated public asset path (no traversal, no leading `_`).
    pub struct AssetPath, serde, validate = validate_asset_path;
);

string_newtype!(
    /// Safe storage key with typed constructors for each namespace.
    pub struct BlobKey, validate = validate_blob_key;
);

string_newtype!(
    /// Validated, normalized (trimmed + lowercased) email address rejecting CR/LF.
    pub struct Email, serde, normalize = validate_email;
);

string_newtype!(
    /// Validated, normalized (trimmed + lowercased) ASCII DNS hostname.
    pub struct Domain, serde, normalize = validate_domain;
);

impl BlobKey {
    pub fn artifact(slug: &Slug, path: &AssetPath) -> Self {
        Self(format!("{slug}/{path}"))
    }

    pub fn meta(slug: &Slug) -> Self {
        Self(format!("_meta/{slug}.json"))
    }

    pub fn domain(domain: &Domain) -> Self {
        Self(format!("_domains/{domain}.json"))
    }

    pub fn member(email: &Email) -> Result<Self, Error> {
        let raw_email = email.as_str();
        if raw_email.contains('/') || raw_email.contains('\\') {
            return Err(Error::InvalidInput(
                "email address contains unsupported path separator".to_string(),
            ));
        }
        let raw = format!("_sys/members/{raw_email}.json");
        validate_blob_key(&raw)?;
        Ok(Self(raw))
    }

    pub fn upload(slug: &Slug, path: &AssetPath) -> Self {
        Self(format!("_uploads/{slug}/{path}"))
    }

    pub fn version(slug: &Slug, version_id: &str) -> Result<Self, Error> {
        if version_id.is_empty()
            || version_id.contains('/')
            || version_id == "."
            || version_id == ".."
        {
            return Err(Error::InvalidInput(
                "invalid version identifier".to_string(),
            ));
        }
        let raw = format!("_versions/{slug}/{version_id}/index.html");
        validate_blob_key(&raw)?;
        Ok(Self(raw))
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

fn validate_email(value: &str) -> Result<String, Error> {
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidInput(
            "email address must not contain control characters".to_string(),
        ));
    }
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > MAX_EMAIL_LEN
        || normalized
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b',' | b';'))
    {
        return Err(Error::InvalidInput("invalid email address".to_string()));
    }
    let Some((local, domain)) = normalized.split_once('@') else {
        return Err(Error::InvalidInput("invalid email address".to_string()));
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(Error::InvalidInput("invalid email address".to_string()));
    }
    validate_domain(domain)
        .map_err(|_| Error::InvalidInput("invalid email address".to_string()))?;
    Ok(normalized)
}

pub(crate) fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_DOMAIN_LABEL_LEN
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

pub fn validate_domain(domain: &str) -> Result<String, Error> {
    if domain.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidInput(
            "domain must not contain control characters".to_string(),
        ));
    }
    let normalized = domain.trim().to_ascii_lowercase();
    if normalized.len() < MIN_DOMAIN_LEN || normalized.len() > MAX_DOMAIN_LEN {
        return Err(Error::InvalidInput(format!(
            "domain length must be between {MIN_DOMAIN_LEN} and {MAX_DOMAIN_LEN} characters"
        )));
    }
    if normalized.starts_with('.') || normalized.ends_with('.') || normalized.contains("..") {
        return Err(Error::InvalidInput(
            "domain must not start or end with '.' or contain '..'".to_string(),
        ));
    }
    if !normalized.contains('.') {
        return Err(Error::InvalidInput(
            "domain must contain at least one '.'".to_string(),
        ));
    }
    let mut last_label = "";
    for label in normalized.split('.') {
        if !is_valid_dns_label(label) {
            return Err(Error::InvalidInput(format!(
                "domain label must be 1..={MAX_DOMAIN_LABEL_LEN} ASCII letters, digits, or '-' and not start or end with '-'"
            )));
        }
        last_label = label;
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidInput(
            "domain must not be an IPv4 literal or numeric TLD".to_string(),
        ));
    }
    Ok(normalized)
}

pub fn validate_slug(slug: &str) -> Result<(), Error> {
    let bytes = slug.as_bytes();
    if bytes.len() < MIN_SLUG_LEN || bytes.len() > MAX_SLUG_LEN {
        return Err(Error::InvalidInput(format!(
            "slug length must be between {MIN_SLUG_LEN} and {MAX_SLUG_LEN} characters"
        )));
    }
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return Err(Error::InvalidInput(
            "slug must not start or end with '-'".to_string(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(Error::InvalidInput(
            "slug must contain only lowercase ASCII letters, digits, or '-'".to_string(),
        ));
    }
    if slug == "www" {
        return Err(Error::InvalidInput("slug 'www' is reserved".to_string()));
    }
    Ok(())
}

pub fn validate_blob_key(key: &str) -> Result<(), Error> {
    if key.is_empty() {
        return Err(Error::InvalidInput(
            "blob key must not be empty".to_string(),
        ));
    }
    if key.contains('\\') || key.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidInput(
            "blob key must not contain backslashes or control characters".to_string(),
        ));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::InvalidInput(
                "blob key contains invalid traversal or empty segment".to_string(),
            ));
        }
    }
    Ok(())
}

pub fn validate_asset_path(path: &str) -> Result<(), Error> {
    validate_blob_key(path)?;
    if path.starts_with('_') {
        return Err(Error::InvalidInput(
            "asset path must not start with reserved prefix '_'".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_content_type(ct: &str) -> Result<(), Error> {
    if ct.trim().is_empty() {
        return Err(Error::InvalidInput(
            "content-type must not be empty".to_string(),
        ));
    }
    if ct.len() > 255 {
        return Err(Error::InvalidInput(
            "content-type must be at most 255 bytes".to_string(),
        ));
    }
    if !ct.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(Error::InvalidInput(
            "content-type must contain only printable ASCII characters".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_base_domain(domain: &str) -> Result<String, Error> {
    if domain.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidConfig(
            "base_domain must not contain control characters".to_string(),
        ));
    }
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > MAX_DOMAIN_LEN {
        return Err(Error::InvalidConfig(format!(
            "base_domain length must be between 1 and {MAX_DOMAIN_LEN} characters"
        )));
    }
    if normalized.starts_with('.') || normalized.contains("..") {
        return Err(Error::InvalidConfig(format!(
            "base_domain '{domain}' must be a valid DNS hostname"
        )));
    }
    if normalized != "localhost" && !normalized.contains('.') {
        return Err(Error::InvalidConfig(format!(
            "base_domain '{domain}' must contain at least one '.' or be 'localhost'"
        )));
    }
    for label in normalized.split('.') {
        if !is_valid_dns_label(label) {
            return Err(Error::InvalidConfig(format!(
                "base_domain '{domain}' must be a host-only domain without scheme, port, or path"
            )));
        }
    }
    Ok(normalized)
}

fn parse_grant_allow(policy: &JsonValue) -> Result<Option<Vec<CallerKind>>, Error> {
    let Some(allow) = policy.as_object().and_then(|map| map.get("allow")) else {
        return Ok(None);
    };
    serde_json::from_value::<Vec<CallerKind>>(allow.clone())
        .map(Some)
        .map_err(|_| {
            Error::InvalidInput(
                "grant 'allow' field must be an array of 'viewer' or 'agent'".to_string(),
            )
        })
}

pub fn validate_grant_policy(policy: &JsonValue) -> Result<(), Error> {
    parse_grant_allow(policy).map(|_| ())
}

pub fn grant_allows(policy: &JsonValue, caller: CallerKind) -> Result<bool, Error> {
    Ok(parse_grant_allow(policy)?.map_or(true, |entries| entries.contains(&caller)))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn validate_asset_path_rejects_reserved_underscore_prefix() {
        for reserved in [
            "_meta.json",
            "_meta/alpha.json",
            "_versions/v1/index.html",
            "_uploads/demo/a.html",
        ] {
            assert!(
                AssetPath::try_from(reserved).is_err(),
                "expected reserved path to be rejected: {reserved:?}"
            );
            assert!(
                BlobKey::try_from(reserved).is_ok(),
                "expected internal blob key to be allowed: {reserved:?}"
            );
        }
        assert!(AssetPath::try_from("index.html").is_ok());
        assert!(AssetPath::try_from("assets/_helper.js").is_ok());
    }

    #[test]
    fn email_and_secret_newtypes_enforce_invariants() {
        let email = Email::try_from("  Alice@Example.COM ").expect("valid email");
        assert_eq!(email.as_str(), "alice@example.com");
        assert!(Email::try_from("not-an-email").is_err());
        assert!(Email::try_from("alice@localhost").is_err());
        assert!(Email::try_from("alice@127.0.0.1").is_err());
        assert!(Email::try_from("alice@example.com\r\nBcc: evil@example.com").is_err());
        let too_long_email = format!("{}@example.com", "a".repeat(245));
        assert!(Email::try_from(too_long_email).is_err());

        let secret = SecretString::new("top-secret").expect("secret");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(secret.as_str(), "top-secret");
        assert_eq!(secret, SecretString::new("top-secret").expect("same"));
        assert_ne!(secret, SecretString::new("other").expect("different"));
        assert!(SecretString::new("   ").is_err());
    }

    #[test]
    fn validate_slug_allows_two_char_and_rejects_one_char() {
        assert!(Slug::try_from("ui").is_ok());
        assert!(Slug::try_from("ai").is_ok());
        assert!(Slug::try_from("a").is_err());
        assert!(Slug::try_from("-a").is_err());
        assert!(Slug::try_from("a-").is_err());
        assert!(Slug::try_from("www").is_err());
    }

    #[test]
    fn domain_and_base_domain_validation_enforce_dns_rules() {
        let d = Domain::try_from("  Docs.Example-Site.COM  ").expect("valid domain");
        assert_eq!(d.as_str(), "docs.example-site.com");
        assert!(Domain::try_from("a.b").is_ok());
        assert!(Domain::try_from("sub-1.app.example.test").is_ok());

        let long_label = format!("{}.example.com", "a".repeat(64));
        let too_long_domain = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(62),
            "b".repeat(62),
            "c".repeat(62),
            "d".repeat(65)
        );
        for bad in [
            "",
            "ab",
            "localhost",
            "127.0.0.1",
            "10.0.0.1",
            "example.123",
            ".example.com",
            "example.com.",
            "a..example.com",
            "*.example.com",
            "https://example.com",
            "example.com:8443",
            "example.com/path",
            "-bad.example.com",
            "bad-.example.com",
            "bad space.example.com",
            "bad_underscore.example.com",
            "bad\n.example.com",
            long_label.as_str(),
            too_long_domain.as_str(),
        ] {
            assert!(
                Domain::try_from(bad).is_err(),
                "expected invalid domain to be rejected: {bad:?}"
            );
        }

        assert_eq!(
            validate_base_domain("localhost").expect("localhost"),
            "localhost"
        );
        assert_eq!(
            validate_base_domain("Twenty.SH.").expect("base domain"),
            "twenty.sh"
        );
        assert!(validate_base_domain(too_long_domain.as_str()).is_err());
        assert!(validate_base_domain("singlelabel").is_err());
        assert!(validate_base_domain("bad_label.example.com").is_err());
    }
}
