use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

#[cfg(not(target_arch = "wasm32"))]
use crate::SystemClock;
use crate::{
    hash_api_token, Auth, BlobMemberStore, DynAuth, DynClock, DynTokenStore, Email, Error,
    InMemoryMemberStore, MagicLinkHandler, Mailer, MemberStore, Principal, SecretString,
    SESSION_COOKIE_NAME,
};

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_SESSION_TTL_SECS: i64 = 7 * 24 * 60 * 60;
pub const DEFAULT_TOKEN_TTL_SECS: i64 = 15 * 60;
const MAGIC_DOMAIN_PREFIX: &str = "magic:";
const SESSION_DOMAIN_PREFIX: &str = "session:";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedTokenPayload {
    email: Email,
    exp: i64,
}

/// Checks whether an email address is allowed to authenticate.
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait EmailAllowlist: fmt::Debug {
    async fn is_allowed(&self, email: &Email) -> Result<bool, Error>;
}

#[cfg(not(target_arch = "wasm32"))]
pub type DynEmailAllowlist = Arc<dyn EmailAllowlist + Send + Sync>;

#[cfg(target_arch = "wasm32")]
pub type DynEmailAllowlist = Arc<dyn EmailAllowlist>;

/// In-memory static email allowlist.
#[derive(Debug, Clone, Default)]
pub struct StaticAllowlist {
    emails: BTreeSet<Email>,
}

impl StaticAllowlist {
    pub fn new<I>(emails: I) -> Self
    where
        I: IntoIterator<Item = Email>,
    {
        Self {
            emails: emails.into_iter().collect(),
        }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl EmailAllowlist for StaticAllowlist {
    async fn is_allowed(&self, email: &Email) -> Result<bool, Error> {
        Ok(self.emails.contains(email))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl EmailAllowlist for BlobMemberStore {
    async fn is_allowed(&self, email: &Email) -> Result<bool, Error> {
        <Self as MemberStore>::is_member(self, email).await
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl EmailAllowlist for InMemoryMemberStore {
    async fn is_allowed(&self, email: &Email) -> Result<bool, Error> {
        <Self as MemberStore>::is_member(self, email).await
    }
}

/// Evaluates multiple [`Auth`] providers in order and returns the first matched [`Principal`].
#[derive(Default)]
pub struct ChainedAuth {
    providers: Vec<DynAuth>,
}

impl fmt::Debug for ChainedAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainedAuth")
            .field("provider_count", &self.providers.len())
            .finish()
    }
}

impl ChainedAuth {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn with_provider<A>(mut self, provider: A) -> Self
    where
        A: Auth + Send + Sync + 'static,
    {
        self.providers.push(Arc::new(provider));
        self
    }

    #[cfg(target_arch = "wasm32")]
    #[must_use]
    pub fn with_provider<A>(mut self, provider: A) -> Self
    where
        A: Auth + 'static,
    {
        #[allow(clippy::arc_with_non_send_sync)]
        self.providers.push(Arc::new(provider));
        self
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Auth for ChainedAuth {
    async fn identify(&self, headers: &[(String, String)]) -> Result<Option<Principal>, Error> {
        for provider in &self.providers {
            if let Some(principal) = provider.identify(headers).await? {
                return Ok(Some(principal));
            }
        }
        Ok(None)
    }
}

/// Bearer token authenticator backed by a [`crate::TokenStore`] storing only HMAC-SHA256 hashes.
#[derive(Debug)]
pub struct TokenStoreAuth {
    signing_secret: SecretString,
    store: DynTokenStore,
    clock: DynClock,
}

impl TokenStoreAuth {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(signing_secret: SecretString, store: DynTokenStore) -> Self {
        Self::new_with_clock(signing_secret, store, Arc::new(SystemClock))
    }

    pub fn new_with_clock(
        signing_secret: SecretString,
        store: DynTokenStore,
        clock: DynClock,
    ) -> Self {
        Self {
            signing_secret,
            store,
            clock,
        }
    }

    #[must_use]
    pub fn with_clock(mut self, clock: DynClock) -> Self {
        self.clock = clock;
        self
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Auth for TokenStoreAuth {
    async fn identify(&self, headers: &[(String, String)]) -> Result<Option<Principal>, Error> {
        let Some((_, value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        else {
            return Ok(None);
        };
        let Some((scheme, rest)) = value.split_once(' ') else {
            return Ok(None);
        };
        let candidate = rest.trim();
        if !scheme.eq_ignore_ascii_case("bearer") || candidate.is_empty() {
            return Ok(None);
        }

        let token_hash = hash_api_token(&self.signing_secret, candidate)?;
        let Some(record) = self.store.lookup_token_by_hash(&token_hash).await? else {
            return Ok(None);
        };
        if record.revoked_at.is_some() {
            return Ok(None);
        }
        let now = self.clock.now_unix();
        if record.expires_at.is_some_and(|exp| exp <= now) {
            return Ok(None);
        }

        Ok(Some(Principal::with_scopes(
            record.principal,
            record.scopes,
        )))
    }
}

/// Cookie-based session authenticator verifying constant-time HMAC-SHA256 signed cookies
/// against an [`EmailAllowlist`].
#[derive(Debug)]
pub struct AllowlistSessionAuth {
    signing_secret: SecretString,
    cookie_name: String,
    allowlist: DynEmailAllowlist,
    clock: DynClock,
}

impl AllowlistSessionAuth {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(signing_secret: SecretString, allowlist: DynEmailAllowlist) -> Self {
        Self::new_with_clock(signing_secret, allowlist, Arc::new(SystemClock))
    }

    pub fn new_with_clock(
        signing_secret: SecretString,
        allowlist: DynEmailAllowlist,
        clock: DynClock,
    ) -> Self {
        Self {
            signing_secret,
            cookie_name: SESSION_COOKIE_NAME.to_string(),
            allowlist,
            clock,
        }
    }

    #[must_use]
    pub fn with_clock(mut self, clock: DynClock) -> Self {
        self.clock = clock;
        self
    }

    pub async fn verify_cookie_value(
        &self,
        cookie_value: &str,
        now_unix: i64,
    ) -> Result<Option<Principal>, Error> {
        let Some(payload) = verify_signed_token(
            &self.signing_secret,
            SESSION_DOMAIN_PREFIX,
            cookie_value,
            now_unix,
        )?
        else {
            return Ok(None);
        };

        if !self.allowlist.is_allowed(&payload.email).await? {
            return Ok(None);
        }

        Ok(Some(Principal::new(payload.email)))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Auth for AllowlistSessionAuth {
    async fn identify(&self, headers: &[(String, String)]) -> Result<Option<Principal>, Error> {
        let mut matched_value: Option<&str> = None;
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("cookie") {
                continue;
            }
            for pair in value.split(';') {
                let Some((k, v)) = pair.split_once('=') else {
                    continue;
                };
                if k.trim() == self.cookie_name {
                    if matched_value.is_some() {
                        return Ok(None);
                    }
                    matched_value = Some(v.trim());
                }
            }
        }
        let Some(cookie_value) = matched_value else {
            return Ok(None);
        };
        let now_unix = self.clock.now_unix();
        self.verify_cookie_value(cookie_value, now_unix).await
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MagicLinkConfig {
    pub signing_secret: SecretString,
    pub base_url: String,
    #[serde(default = "default_token_ttl_secs")]
    pub token_ttl_secs: i64,
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_secs: i64,
}

fn default_token_ttl_secs() -> i64 {
    DEFAULT_TOKEN_TTL_SECS
}

fn default_session_ttl_secs() -> i64 {
    DEFAULT_SESSION_TTL_SECS
}

fn validate_magic_link_base_url(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(Error::InvalidConfig(
            "magic link base_url must not contain whitespace or control characters".to_string(),
        ));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| {
            Error::InvalidConfig(
                "magic link base_url must start with http:// or https://".to_string(),
            )
        })?;
    if rest.contains('?') || rest.contains('#') {
        return Err(Error::InvalidConfig(
            "magic link base_url must not contain query parameters or fragments".to_string(),
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(Error::InvalidConfig(
            "magic link base_url must include a non-empty host".to_string(),
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Mints short-lived HMAC magic-link tokens for allowlisted emails, delivers them via
/// a [`Mailer`], and exchanges valid tokens for signed session cookie values.
#[derive(Debug)]
pub struct MagicLinkManager<M> {
    config: MagicLinkConfig,
    base_url: String,
    allowlist: DynEmailAllowlist,
    mailer: M,
}

impl<M: Mailer> MagicLinkManager<M> {
    pub fn new(
        config: MagicLinkConfig,
        allowlist: DynEmailAllowlist,
        mailer: M,
    ) -> Result<Self, Error> {
        let base_url = validate_magic_link_base_url(&config.base_url)?;
        if config.token_ttl_secs <= 0 || config.session_ttl_secs <= 0 {
            return Err(Error::InvalidConfig(
                "magic link TTLs must be positive".to_string(),
            ));
        }
        Ok(Self {
            config,
            base_url,
            allowlist,
            mailer,
        })
    }

    pub async fn mint_token(&self, email: &Email, now_unix: i64) -> Result<String, Error> {
        if !self.allowlist.is_allowed(email).await? {
            return Err(Error::Forbidden(
                "email address is not on the allowlist".to_string(),
            ));
        }
        let exp = now_unix
            .checked_add(self.config.token_ttl_secs)
            .ok_or_else(|| Error::InvalidInput("token expiration overflow".to_string()))?;
        sign_token(&self.config.signing_secret, MAGIC_DOMAIN_PREFIX, email, exp)
    }

    pub async fn send_magic_link(&self, email: &Email, now_unix: i64) -> Result<(), Error> {
        let token = self.mint_token(email, now_unix).await?;
        let verify_url = format!("{}/api/auth/verify?token={token}", self.base_url);
        let subject = "Your sign-in link";
        let body = format!(
            "Use this link to sign in (expires in {} minutes):\n\n{verify_url}\n",
            (self.config.token_ttl_secs / 60).max(1)
        );
        self.mailer.send(email.as_str(), subject, &body).await
    }

    pub async fn verify_and_issue_session(
        &self,
        token: &str,
        now_unix: i64,
    ) -> Result<(Principal, String), Error> {
        let Some(payload) = verify_signed_token(
            &self.config.signing_secret,
            MAGIC_DOMAIN_PREFIX,
            token,
            now_unix,
        )?
        else {
            return Err(Error::Unauthorized(
                "invalid or expired magic link token".to_string(),
            ));
        };

        if !self.allowlist.is_allowed(&payload.email).await? {
            return Err(Error::Forbidden(
                "email address is no longer on the allowlist".to_string(),
            ));
        }

        let session_exp = now_unix
            .checked_add(self.config.session_ttl_secs)
            .ok_or_else(|| Error::InvalidInput("session expiration overflow".to_string()))?;
        let cookie_value = sign_token(
            &self.config.signing_secret,
            SESSION_DOMAIN_PREFIX,
            &payload.email,
            session_exp,
        )?;

        Ok((Principal::new(payload.email), cookie_value))
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[async_trait::async_trait]
impl<M: Mailer + Send + Sync> MagicLinkHandler for MagicLinkManager<M> {
    async fn request_link(&self, email: &Email, now_unix: i64) -> Result<(), Error> {
        self.send_magic_link(email, now_unix).await
    }

    async fn verify_token(&self, token: &str, now_unix: i64) -> Result<(Principal, String), Error> {
        self.verify_and_issue_session(token, now_unix).await
    }
}

#[cfg(target_arch = "wasm32")]
#[async_trait::async_trait(?Send)]
impl<M: Mailer> MagicLinkHandler for MagicLinkManager<M> {
    async fn request_link(&self, email: &Email, now_unix: i64) -> Result<(), Error> {
        self.send_magic_link(email, now_unix).await
    }

    async fn verify_token(&self, token: &str, now_unix: i64) -> Result<(Principal, String), Error> {
        self.verify_and_issue_session(token, now_unix).await
    }
}

/// Development mailer that writes outgoing messages to `stderr`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConsoleMailer;

impl ConsoleMailer {
    pub fn new() -> Self {
        Self
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Mailer for ConsoleMailer {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), Error> {
        eprintln!("[twenty-mailer] to={to} subject={subject:?}\n{body}");
        Ok(())
    }
}

fn init_token_mac(
    secret: &SecretString,
    domain_prefix: &str,
    payload_b64: &str,
) -> Result<HmacSha256, Error> {
    let mut mac = HmacSha256::new_from_slice(secret.as_str().as_bytes())
        .map_err(|_| Error::InvalidConfig("failed to initialize token HMAC".to_string()))?;
    mac.update(domain_prefix.as_bytes());
    mac.update(payload_b64.as_bytes());
    Ok(mac)
}

fn sign_token(
    secret: &SecretString,
    domain_prefix: &str,
    email: &Email,
    exp: i64,
) -> Result<String, Error> {
    let payload = SignedTokenPayload {
        email: email.clone(),
        exp,
    };
    let json_bytes = serde_json::to_vec(&payload)
        .map_err(|err| Error::Storage(format!("failed to encode token payload: {err}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(json_bytes);
    let mac = init_token_mac(secret, domain_prefix, &payload_b64)?;
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    Ok(format!("{payload_b64}.{sig_hex}"))
}

fn verify_signed_token(
    secret: &SecretString,
    domain_prefix: &str,
    token: &str,
    now_unix: i64,
) -> Result<Option<SignedTokenPayload>, Error> {
    let Some((payload_b64, sig_hex)) = token.split_once('.') else {
        return Ok(None);
    };
    if payload_b64.is_empty() || sig_hex.is_empty() || sig_hex.contains('.') {
        return Ok(None);
    }
    let Ok(provided_sig) = hex::decode(sig_hex) else {
        return Ok(None);
    };
    let mac = init_token_mac(secret, domain_prefix, payload_b64)?;
    if mac.verify_slice(&provided_sig).is_err() {
        return Ok(None);
    }

    let Ok(decoded) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return Ok(None);
    };
    let Ok(payload) = serde_json::from_slice::<SignedTokenPayload>(&decoded) else {
        return Ok(None);
    };
    if payload.exp <= now_unix {
        return Ok(None);
    }
    Ok(Some(payload))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::sync::Mutex;

    use crate::{BearerAuth, FixedClock};

    use super::*;

    #[derive(Debug, Default)]
    struct RecordingMailer {
        sent: Mutex<Vec<(String, String, String)>>,
    }

    #[async_trait::async_trait]
    impl Mailer for RecordingMailer {
        async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), Error> {
            self.sent.lock().expect("lock").push((
                to.to_string(),
                subject.to_string(),
                body.to_string(),
            ));
            Ok(())
        }
    }

    fn email(s: &str) -> Email {
        Email::try_from(s).expect("valid email")
    }

    fn secret(s: &str) -> SecretString {
        SecretString::new(s).expect("valid secret")
    }

    #[tokio::test]
    async fn magic_link_and_session_auth_valid_expired_and_tampered() {
        let signing_secret = secret("test-signing-secret-32-bytes-long");
        let allowlist: DynEmailAllowlist =
            Arc::new(StaticAllowlist::new([email("alice@example.com")]));
        let mailer = RecordingMailer::default();
        let manager = MagicLinkManager::new(
            MagicLinkConfig {
                signing_secret: signing_secret.clone(),
                base_url: "https://share.example.com".to_string(),
                token_ttl_secs: 300,
                session_ttl_secs: 3600,
            },
            Arc::clone(&allowlist),
            mailer,
        )
        .expect("manager");

        let now = 1_700_000_000;

        assert!(matches!(
            manager
                .mint_token(&email("intruder@example.com"), now)
                .await,
            Err(Error::Forbidden(_))
        ));

        let token = manager
            .mint_token(&email("Alice@Example.com"), now)
            .await
            .expect("mint");
        let (principal, session_cookie) = manager
            .verify_and_issue_session(&token, now + 60)
            .await
            .expect("verify");
        assert_eq!(principal.id, "alice@example.com");

        assert!(matches!(
            manager.verify_and_issue_session(&token, now + 301).await,
            Err(Error::Unauthorized(_))
        ));

        let mut tampered = token.clone();
        tampered.push('0');
        assert!(matches!(
            manager.verify_and_issue_session(&tampered, now + 10).await,
            Err(Error::Unauthorized(_))
        ));

        let session_auth =
            AllowlistSessionAuth::new(signing_secret.clone(), Arc::clone(&allowlist))
                .with_clock(Arc::new(FixedClock::new(now + 60)));
        let magic_as_cookie = vec![(
            "cookie".to_string(),
            format!("{SESSION_COOKIE_NAME}={token}"),
        )];
        assert_eq!(
            session_auth.identify(&magic_as_cookie).await.expect("id"),
            None
        );

        let valid_headers = vec![(
            "cookie".to_string(),
            format!("other=1; {SESSION_COOKIE_NAME}={session_cookie}"),
        )];
        assert_eq!(
            session_auth.identify(&valid_headers).await.expect("id"),
            Some(Principal::new("alice@example.com"))
        );

        let expired_auth = AllowlistSessionAuth::new(signing_secret, Arc::clone(&allowlist))
            .with_clock(Arc::new(FixedClock::new(now + 4000)));
        assert_eq!(
            expired_auth.identify(&valid_headers).await.expect("id"),
            None
        );

        let chained = ChainedAuth::new()
            .with_provider(BearerAuth::new().with_token(secret("api-token"), "bot@example.com"))
            .with_provider(session_auth);

        assert_eq!(
            chained
                .identify(&valid_headers)
                .await
                .expect("chained cookie"),
            Some(Principal::new("alice@example.com"))
        );
        let bearer_headers = vec![("authorization".to_string(), "Bearer api-token".to_string())];
        assert_eq!(
            chained
                .identify(&bearer_headers)
                .await
                .expect("chained bearer"),
            Some(Principal::new("bot@example.com"))
        );
    }

    #[tokio::test]
    async fn duplicate_session_cookies_fail_closed() {
        let signing_secret = secret("test-signing-secret-32-bytes-long");
        let allowlist: DynEmailAllowlist =
            Arc::new(StaticAllowlist::new([email("alice@example.com")]));
        let now = 1_700_000_000;
        let manager = MagicLinkManager::new(
            MagicLinkConfig {
                signing_secret: signing_secret.clone(),
                base_url: "https://share.example.com".to_string(),
                token_ttl_secs: 300,
                session_ttl_secs: 3600,
            },
            Arc::clone(&allowlist),
            RecordingMailer::default(),
        )
        .expect("manager");
        let token = manager
            .mint_token(&email("alice@example.com"), now)
            .await
            .expect("mint");
        let (_, session_cookie) = manager
            .verify_and_issue_session(&token, now + 10)
            .await
            .expect("issue");

        let session_auth = AllowlistSessionAuth::new(signing_secret, allowlist)
            .with_clock(Arc::new(FixedClock::new(now + 20)));

        let duplicate_single_header = vec![(
            "cookie".to_string(),
            format!("{SESSION_COOKIE_NAME}=tossed; {SESSION_COOKIE_NAME}={session_cookie}"),
        )];
        assert_eq!(
            session_auth
                .identify(&duplicate_single_header)
                .await
                .expect("duplicate in single header"),
            None
        );

        let duplicate_multi_header = vec![
            (
                "cookie".to_string(),
                format!("{SESSION_COOKIE_NAME}={session_cookie}"),
            ),
            (
                "Cookie".to_string(),
                format!("{SESSION_COOKIE_NAME}={session_cookie}"),
            ),
        ];
        assert_eq!(
            session_auth
                .identify(&duplicate_multi_header)
                .await
                .expect("duplicate across headers"),
            None
        );
    }

    #[test]
    fn debug_redacts_secrets_and_validates_base_url() {
        let allowlist: DynEmailAllowlist =
            Arc::new(StaticAllowlist::new([email("alice@example.com")]));
        let session =
            AllowlistSessionAuth::new(secret("secret-session-key"), Arc::clone(&allowlist));
        assert!(!format!("{session:?}").contains("secret-session-key"));
        assert!(format!("{session:?}").contains("[REDACTED]"));

        for bad_url in [
            "javascript:alert(1)",
            "https://share.example.com?foo=bar",
            "https://share.example.com#frag",
            "https://",
            "http://:8080",
        ] {
            assert!(matches!(
                MagicLinkManager::new(
                    MagicLinkConfig {
                        signing_secret: secret("secret-session-key"),
                        base_url: bad_url.to_string(),
                        token_ttl_secs: 300,
                        session_ttl_secs: 3600,
                    },
                    Arc::clone(&allowlist),
                    ConsoleMailer::new(),
                ),
                Err(Error::InvalidConfig(_))
            ));
        }
    }

    #[tokio::test]
    async fn token_store_auth_verifies_revokes_and_expires() {
        use crate::{generate_api_token, InMemoryTokenStore, TokenRecord, TokenStore};

        let signing_secret = secret("test-signing-secret-32-bytes-long");
        let store = Arc::new(InMemoryTokenStore::new());
        let clock = Arc::new(FixedClock::new(1_700_000_000));
        let raw_token = generate_api_token().expect("gen token");
        let token_hash = hash_api_token(&signing_secret, &raw_token).expect("hash");

        store
            .create_token(
                &token_hash,
                &TokenRecord {
                    id: "tok_1".to_string(),
                    name: "cli".to_string(),
                    principal: "alice@example.com".to_string(),
                    scopes: vec!["demo".to_string()],
                    created_at: 1_700_000_000,
                    expires_at: Some(1_700_003_600),
                    revoked_at: None,
                },
            )
            .await
            .expect("create");

        let auth = TokenStoreAuth::new_with_clock(
            signing_secret,
            Arc::clone(&store) as DynTokenStore,
            Arc::clone(&clock) as DynClock,
        );
        let headers = vec![("Authorization".to_string(), format!("Bearer {raw_token}"))];

        assert_eq!(
            auth.identify(&headers).await.expect("identify"),
            Some(Principal::with_scopes(
                "alice@example.com",
                vec!["demo".to_string()]
            ))
        );

        let wrong_headers = vec![("Authorization".to_string(), "Bearer tw_wrong".to_string())];
        assert_eq!(auth.identify(&wrong_headers).await.expect("wrong"), None);

        // Expires at exact boundary
        clock.set(1_700_003_600);
        assert_eq!(auth.identify(&headers).await.expect("expired"), None);

        // Back before expiry, then revoke
        clock.set(1_700_000_100);
        assert!(store
            .revoke_token("tok_1", 1_700_000_100)
            .await
            .expect("revoke"));
        assert_eq!(auth.identify(&headers).await.expect("revoked"), None);
    }
}
