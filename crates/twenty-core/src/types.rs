use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::validate::{AssetPath, Domain, Email, SecretString, Slug};

pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Private,
    Signed { expires_at: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
}

impl Principal {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            scopes: None,
        }
    }

    pub fn with_scopes(id: impl Into<String>, scopes: Vec<String>) -> Self {
        Self {
            id: id.into(),
            scopes: Some(scopes),
        }
    }

    pub fn allows_scope(&self, scope: &str) -> bool {
        match &self.scopes {
            None => true,
            Some(scopes) => scopes.iter().any(|s| s == "*" || s == scope),
        }
    }

    pub fn allows_admin(&self) -> bool {
        match &self.scopes {
            None => true,
            Some(scopes) => scopes.iter().any(|s| s == "*" || s == "admin"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalInfo {
    pub principal: String,
    pub is_admin: bool,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLinkResponse {
    pub signed_url: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRecord {
    pub id: String,
    pub name: String,
    pub principal: String,
    pub scopes: Vec<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedToken {
    pub id: String,
    pub name: String,
    pub token: String,
    pub principal: String,
    pub scopes: Vec<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

fn default_oauth_client_id() -> String {
    "twenty-cli".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthCodeRecord {
    pub code_hash: String,
    #[serde(default = "default_oauth_client_id")]
    pub client_id: String,
    pub principal: String,
    pub scopes: Vec<String>,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub principal: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    pub email: Email,
    pub role: String,
    pub scopes: Vec<String>,
    pub created_at: i64,
}

impl MemberRecord {
    pub fn allows_slug(&self, slug: &str) -> bool {
        self.scopes
            .iter()
            .any(|scope| scope == "*" || scope == slug)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallerKind {
    Viewer,
    Agent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DomainStatus {
    Pending {
        token: String,
        created_at: i64,
    },
    Verified {
        verified_at: i64,
        last_checked_at: i64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainBinding {
    pub domain: Domain,
    pub slug: Slug,
    pub owner: String,
    pub state: DomainStatus,
}

impl DomainBinding {
    pub fn is_verified(&self) -> bool {
        matches!(self.state, DomainStatus::Verified { .. })
    }

    pub fn txt_host(&self) -> String {
        format!("_twenty.{}", self.domain.as_str())
    }

    pub fn expected_txt_value(&self) -> Option<String> {
        match &self.state {
            DomainStatus::Pending { token, .. } => Some(format!("twenty-verify={token}")),
            DomainStatus::Verified { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Artifact {
    pub slug: Slug,
    pub content_type: String,
    pub size_bytes: u64,
    pub visibility: Visibility,
    pub owner: String,
    #[serde(default)]
    pub grants: BTreeMap<String, JsonValue>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishAsset {
    pub path: AssetPath,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    pub slug: Slug,
    pub visibility: Visibility,
    #[serde(default)]
    pub grants: BTreeMap<String, JsonValue>,
    pub assets: Vec<PublishAsset>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishResponse {
    pub artifact: Artifact,
    pub url: String,
    pub signed_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedQuery {
    pub exp: i64,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeResponse {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KvWriteOutcome {
    Written,
    AlreadyExists,
    LimitExceeded,
}

#[derive(Debug, Clone)]
pub struct PluginContext {
    pub slug: Slug,
    pub owner: String,
    pub principal: Option<Principal>,
    pub caller: CallerKind,
    pub grant_policy: JsonValue,
}

#[derive(Debug, Clone, Copy)]
pub struct PluginCall<'a> {
    pub slug: &'a Slug,
    pub plugin_id: &'a str,
    pub method: &'a str,
    pub body: &'a [u8],
    pub caller: CallerKind,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    pub base_domain: String,
    #[serde(default)]
    pub root_host: Option<String>,
    pub signing_secret: SecretString,
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: u64,
}

fn default_max_upload_bytes() -> u64 {
    DEFAULT_MAX_UPLOAD_BYTES
}

impl ServiceConfig {
    pub fn new(base_domain: impl Into<String>, signing_secret: SecretString) -> Self {
        Self {
            base_domain: base_domain.into(),
            root_host: None,
            signing_secret,
            max_upload_bytes: DEFAULT_MAX_UPLOAD_BYTES,
        }
    }

    #[must_use]
    pub fn with_root_host(mut self, root_host: impl Into<String>) -> Self {
        self.root_host = Some(root_host.into());
        self
    }

    #[must_use]
    pub fn with_max_upload_bytes(mut self, max_upload_bytes: u64) -> Self {
        self.max_upload_bytes = max_upload_bytes;
        self
    }

    pub fn effective_root_host(&self) -> &str {
        self.root_host.as_deref().unwrap_or(&self.base_domain)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("payload too large: {size} bytes exceeds limit of {max} bytes")]
    PayloadTooLarge { size: u64, max: u64 },
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("plugin error: {0}")]
    Plugin(String),
}

impl Error {
    pub fn status_code(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::PayloadTooLarge { .. } => 413,
            Self::InvalidConfig(_) | Self::Storage(_) | Self::Plugin(_) => 500,
        }
    }
}
