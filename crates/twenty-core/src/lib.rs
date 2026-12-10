#![forbid(unsafe_code)]

//! Pure, runtime-agnostic core protocol, plugins, and HTTP router for `twenty`.

pub mod auth;
pub mod blob_domain;
mod blob_json;
pub mod blob_member;
pub mod blob_meta;
pub mod builtin;
pub mod crypto;
pub mod dns;
pub mod http;
pub mod plugins;
pub mod security_headers;
pub mod service;
pub mod traits;
pub mod types;
pub mod validate;

pub use auth::{
    AllowlistSessionAuth, ChainedAuth, ConsoleMailer, DynEmailAllowlist, EmailAllowlist,
    MagicLinkConfig, MagicLinkManager, StaticAllowlist, TokenStoreAuth, DEFAULT_SESSION_TTL_SECS,
    DEFAULT_TOKEN_TTL_SECS,
};
pub use blob_domain::BlobDomainStore;
pub use blob_member::BlobMemberStore;
pub use blob_meta::BlobMetaStore;
#[cfg(not(target_arch = "wasm32"))]
pub use builtin::SystemClock;
pub use builtin::{
    BearerAuth, FixedClock, InMemoryBlobStore, InMemoryDomainStore, InMemoryKvStore,
    InMemoryMemberStore, InMemoryMetaStore, InMemoryTokenStore, StaticDomainVerifier,
    SESSION_COOKIE_NAME,
};
pub use crypto::{
    constant_time_secret_eq, generate_api_token, generate_capability_token,
    generate_domain_challenge_token, generate_oauth_code, generate_token_id, hash_api_token,
    hash_oauth_code, sha256_hex, sign_oauth_csrf, sign_slug, verify_oauth_csrf, verify_pkce_s256,
    verify_signed_query, OAuthCsrfContext,
};
pub use dns::{parse_doh_txt_match, DEFAULT_DOH_ENDPOINT, DOH_MAX_RESPONSE_BYTES};
pub use http::{
    build_router, extract_normalized_host, normalize_host, DynMagicLinkHandler, HttpOptions,
    MagicLinkHandler,
};
pub use plugins::{AppsPlugin, DbPlugin, FsPlugin, IdPlugin, InvitesPlugin, SelfWritePlugin};
pub use security_headers::{
    append_csp_directive_tokens, validate_csp_origin, SecurityHeadersPlugin, GRANTED_CSP,
    STRICT_CSP,
};
pub use service::{
    Twenty, DEFAULT_OAUTH_TOKEN_TTL_SECS, DEFAULT_SIGNED_LINK_TTL_SECS, MAX_SIGNED_LINK_TTL_SECS,
    OAUTH_CODE_TTL_SECS,
};
pub use traits::{
    Auth, BlobStore, Clock, DomainStore, DomainVerifier, DynAuth, DynBlobStore, DynClock,
    DynDomainStore, DynDomainVerifier, DynKvStore, DynMemberStore, DynMetaStore, DynPlugin,
    DynTokenStore, KvStore, Mailer, MemberStore, MetaStore, Plugin, TokenStore,
};
pub use types::{
    Artifact, CallerKind, DomainBinding, DomainStatus, Error, KvWriteOutcome, MemberRecord,
    MintedToken, OAuthCodeRecord, OAuthTokenResponse, PluginCall, PluginContext, Principal,
    PrincipalInfo, PublishAsset, PublishRequest, PublishResponse, ServeResponse, ServiceConfig,
    SignedLinkResponse, SignedQuery, TokenRecord, Visibility, DEFAULT_MAX_UPLOAD_BYTES,
};
pub use validate::{
    grant_allows, validate_asset_path, validate_base_domain, validate_blob_key,
    validate_content_type, validate_domain, validate_grant_policy, validate_slug, AssetPath,
    BlobKey, Domain, Email, SecretString, Slug, MAX_DOMAIN_LABEL_LEN, MAX_DOMAIN_LEN, MAX_SLUG_LEN,
    MIN_DOMAIN_LEN, MIN_SLUG_LEN,
};
