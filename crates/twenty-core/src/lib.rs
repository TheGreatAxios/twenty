#![forbid(unsafe_code)]

//! Pure, runtime-agnostic core protocol and HTTP router for `twenty`.

pub mod auth;
pub mod crypto;
pub mod db;
pub mod fs;
pub mod http;
pub mod memory;
pub mod passkey;
mod rate_limit;
pub mod security_headers;
pub mod service;
pub mod traits;
pub mod types;
pub mod validate;

pub use auth::{
    format_clear_host_session_cookie, format_session_cookie, sign_magic_link_token,
    sign_session_cookie, verify_magic_link_token, verify_session_cookie, MagicLinkConfig,
    MailFuture, MailSender, DEFAULT_SESSION_TTL_SECS, DEFAULT_TOKEN_TTL_SECS, SESSION_COOKIE_NAME,
};
pub use crypto::{
    constant_time_secret_eq, generate_api_token, generate_oauth_code, generate_token_id,
    hash_api_token, hash_oauth_code, sign_slug, verify_oauth_csrf, verify_pkce_s256,
    verify_signed_query, OAuthCsrfContext,
};
pub use db::{validate_identifier, CollectionItem, CollectionMode};
pub use fs::{
    fs_blob_key, parse_fs_policy, validate_fs_path, FsPolicy, DEFAULT_FS_MAX_MB, MAX_FS_MAX_MB,
    MAX_FS_PATH_LEN,
};
pub use http::{
    build_router, extract_normalized_host, normalize_host, parse_protected_prefixes,
    path_matches_protected_prefixes, percent_decode_form, percent_encode, ClientIpSource,
    HttpOptions,
};
#[cfg(not(target_arch = "wasm32"))]
pub use memory::system_clock;
pub use memory::{fixed_clock, InMemoryAssets, InMemoryState};
pub use passkey::{
    webauthn_challenge_quota, PasskeySummary, VerifiedRegistration, MAX_WEBAUTHN_LOGIN_CHALLENGES,
    MAX_WEBAUTHN_REGISTER_CHALLENGES, PURPOSE_LOGIN, PURPOSE_REGISTER, WEBAUTHN_CHALLENGE_TTL_SECS,
};
pub use security_headers::{build_security_headers, validate_csp_origin, GRANTED_CSP, STRICT_CSP};
pub use service::{
    Twenty, DEFAULT_OAUTH_TOKEN_TTL_SECS, DEFAULT_SIGNED_LINK_TTL_SECS, MAX_SIGNED_LINK_TTL_SECS,
    OAUTH_CODE_TTL_SECS, PASSKEY_LOGIN_OPTIONS_RATE_LIMIT, PASSKEY_LOGIN_OPTIONS_RATE_WINDOW_SECS,
};
pub use traits::{AssetStore, ClockFn, DynAssetStore, DynStateStore, StateStore};
pub use types::{
    Artifact, DeletePasskeyOutcome, Error, MemberRecord, MintedToken, OAuthCodeRecord,
    OAuthTokenResponse, PasskeyDeletionPolicy, PasskeyRecord, Principal, PrincipalInfo,
    PublishAsset, PublishRequest, PublishResponse, RateLimitDecision, ServeResponse, ServiceConfig,
    SignedLinkResponse, SignedQuery, TokenRecord, Visibility, WebAuthnChallenge,
    DEFAULT_MAX_UPLOAD_BYTES,
};
pub use validate::{
    validate_asset_path, validate_base_domain, validate_blob_key, validate_content_type,
    validate_domain, validate_slug, AssetPath, BlobKey, Email, SecretString, Slug,
    MAX_DOMAIN_LABEL_LEN, MAX_DOMAIN_LEN, MAX_SLUG_LEN, MIN_DOMAIN_LEN, MIN_SLUG_LEN,
};
