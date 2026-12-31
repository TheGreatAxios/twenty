use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use serde_json::{json, Value as JsonValue};

use crate::auth::{
    extract_bearer, extract_session_cookie, sign_magic_link_token, sign_session_cookie,
    verify_magic_link_token, verify_session_cookie, MagicLinkConfig, MailSender,
};
use crate::crypto::{
    constant_time_secret_eq, generate_api_token, generate_oauth_code, generate_token_id,
    hash_api_token, hash_oauth_code, sign_slug, verify_pkce_s256, verify_signed_query,
};
use crate::db::{
    composite_key, parse_db_policy, validate_identifier, validate_value_size, CollectionItem,
    CollectionMode, DbPolicy,
};
use crate::fs::{fs_blob_key, parse_fs_policy, FsPolicy};
use crate::passkey::{
    decode_and_verify_client_data, derive_user_handle, generate_challenge, validate_label,
    verify_login_assertion, verify_registration_attestation, PasskeySummary, PURPOSE_LOGIN,
    PURPOSE_REGISTER, WEBAUTHN_CHALLENGE_TTL_SECS,
};
use crate::rate_limit::rate_limit_client_key;
use crate::security_headers::{build_security_headers, validate_security_headers_policy};
use crate::traits::{ClockFn, DynAssetStore, DynStateStore};
use crate::types::{
    Artifact, DeletePasskeyOutcome, Error, MemberRecord, MintedToken, OAuthCodeRecord,
    OAuthTokenResponse, PasskeyDeletionPolicy, PasskeyRecord, Principal, PrincipalInfo,
    PublishRequest, PublishResponse, RateLimitDecision, ServeResponse, ServiceConfig,
    SignedLinkResponse, SignedQuery, TokenRecord, Visibility, WebAuthnChallenge,
};
use crate::validate::{
    validate_base_domain, validate_content_type, validate_slug, AssetPath, BlobKey, Email,
    SecretString, Slug,
};

pub const DEFAULT_OAUTH_TOKEN_TTL_SECS: i64 = 90 * 24 * 60 * 60;
pub const DEFAULT_SIGNED_LINK_TTL_SECS: u64 = 30 * 24 * 60 * 60;
pub const MAX_SIGNED_LINK_TTL_SECS: u64 = 365 * 24 * 60 * 60;
pub const OAUTH_CODE_TTL_SECS: i64 = 60;
pub const PASSKEY_LOGIN_OPTIONS_RATE_LIMIT: u32 = 20;
pub const PASSKEY_LOGIN_OPTIONS_RATE_WINDOW_SECS: i64 = 60;
const PASSKEY_LOGIN_OPTIONS_RATE_BUCKET: &str = "passkey_login_options";
const MAX_TOKEN_NAME_LEN: usize = 128;

fn validate_token_scopes(scopes: &[String]) -> Result<Vec<String>, Error> {
    if scopes.is_empty() {
        return Err(Error::InvalidInput(
            "token scopes must not be empty".to_string(),
        ));
    }
    let mut validated = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let trimmed = scope.trim();
        if trimmed != "*" && trimmed != "admin" {
            validate_slug(trimmed)?;
        }
        let normalized = trimmed.to_string();
        if !validated.contains(&normalized) {
            validated.push(normalized);
        }
    }
    Ok(validated)
}

#[derive(Debug, Clone, Copy)]
pub struct PasskeyRegisterVerifyInput<'a> {
    pub id: &'a str,
    pub raw_id: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub client_data_json: &'a str,
    pub attestation_object: Option<&'a str>,
    pub authenticator_data: Option<&'a str>,
    pub public_key: Option<&'a str>,
    pub label: Option<&'a str>,
}

#[derive(Debug, Clone, Copy)]
pub struct PasskeyLoginVerifyInput<'a> {
    pub id: &'a str,
    pub raw_id: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub client_data_json: &'a str,
    pub authenticator_data: &'a str,
    pub signature: &'a str,
}

pub struct Twenty {
    config: ServiceConfig,
    assets: DynAssetStore,
    state: DynStateStore,
    clock: ClockFn,
    admins: Vec<Email>,
    static_tokens: Vec<(SecretString, String)>,
}

impl fmt::Debug for Twenty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Twenty")
            .field("config", &self.config)
            .field("admin_count", &self.admins.len())
            .field("static_token_count", &self.static_tokens.len())
            .finish_non_exhaustive()
    }
}

impl Twenty {
    pub fn new(
        mut config: ServiceConfig,
        assets: DynAssetStore,
        state: DynStateStore,
        clock: ClockFn,
    ) -> Result<Self, Error> {
        config.base_domain = validate_base_domain(&config.base_domain)?;
        if let Some(root_host) = config.root_host {
            config.root_host = Some(validate_base_domain(&root_host)?);
        }
        Ok(Self {
            config,
            assets,
            state,
            clock,
            admins: Vec::new(),
            static_tokens: Vec::new(),
        })
    }

    #[must_use]
    pub fn with_admins(mut self, admins: Vec<Email>) -> Self {
        self.admins = admins;
        self
    }

    #[must_use]
    pub fn with_static_token(mut self, token: SecretString, principal: impl Into<String>) -> Self {
        self.static_tokens.push((token, principal.into()));
        self
    }

    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    pub fn now_unix(&self) -> i64 {
        (self.clock)()
    }

    fn is_admin_email(&self, email: &Email) -> bool {
        self.admins.iter().any(|admin| admin == email)
    }

    pub fn is_admin_principal(&self, principal: &Principal) -> bool {
        if !principal.allows_admin() {
            return false;
        }
        let normalized = principal.id.trim().to_ascii_lowercase();
        if self.admins.iter().any(|admin| admin.as_str() == normalized) {
            return true;
        }
        self.admins.is_empty() && Email::try_from(principal.id.as_str()).is_err()
    }

    async fn is_email_allowed(&self, email: &Email) -> Result<bool, Error> {
        if self.is_admin_email(email) {
            return Ok(true);
        }
        Ok(self.state.get_member(email).await?.is_some())
    }

    pub async fn identify_principal(
        &self,
        headers: &[(String, String)],
    ) -> Result<Option<Principal>, Error> {
        if let Some(bearer) = extract_bearer(headers) {
            for (secret, principal_id) in &self.static_tokens {
                if constant_time_secret_eq(secret.as_str(), bearer) {
                    return Ok(Some(Principal::new(principal_id.clone())));
                }
            }
            let token_hash = hash_api_token(&self.config.signing_secret, bearer)?;
            if let Some(record) = self.state.lookup_token_by_hash(&token_hash).await? {
                let now = self.now_unix();
                if record.revoked_at.is_none() && !record.expires_at.is_some_and(|exp| exp <= now) {
                    return Ok(Some(Principal::with_scopes(
                        record.principal,
                        record.scopes,
                    )));
                }
            }
        }

        if let Some(cookie) = extract_session_cookie(headers) {
            let now = self.now_unix();
            if let Some(email) = verify_session_cookie(&self.config.signing_secret, cookie, now)? {
                if self.is_email_allowed(&email).await? {
                    return Ok(Some(Principal::new(email)));
                }
            }
        }

        Ok(None)
    }

    async fn require_principal(
        &self,
        headers: &[(String, String)],
        action: &str,
    ) -> Result<Principal, Error> {
        self.identify_principal(headers)
            .await?
            .ok_or_else(|| Error::Unauthorized(format!("authentication required to {action}")))
    }

    async fn require_session_email(
        &self,
        headers: &[(String, String)],
        action: &str,
    ) -> Result<Email, Error> {
        if extract_bearer(headers).is_some() {
            return Err(Error::Unauthorized(format!(
                "browser session required to {action}; API tokens are not accepted"
            )));
        }
        let cookie = extract_session_cookie(headers)
            .ok_or_else(|| Error::Unauthorized(format!("browser session required to {action}")))?;
        let now = self.now_unix();
        let email =
            verify_session_cookie(&self.config.signing_secret, cookie, now)?.ok_or_else(|| {
                Error::Unauthorized(format!("invalid or expired browser session to {action}"))
            })?;
        if !self.is_email_allowed(&email).await? {
            return Err(Error::Forbidden("account is not authorized".to_string()));
        }
        Ok(email)
    }

    async fn require_admin(
        &self,
        headers: &[(String, String)],
        action: &str,
    ) -> Result<Principal, Error> {
        let principal = self.require_principal(headers, action).await?;
        if !self.is_admin_principal(&principal) {
            return Err(Error::Forbidden(format!(
                "admin access required to {action}"
            )));
        }
        Ok(principal)
    }

    async fn load_artifact(&self, slug: &Slug) -> Result<Artifact, Error> {
        self.state
            .get_artifact(slug)
            .await?
            .ok_or_else(|| Error::NotFound(format!("artifact '{slug}' not found")))
    }

    async fn can_access_private(
        &self,
        artifact: &Artifact,
        principal: &Principal,
    ) -> Result<bool, Error> {
        if !principal.allows_scope(artifact.slug.as_str()) {
            return Ok(false);
        }
        if artifact.owner == principal.id || self.is_admin_principal(principal) {
            return Ok(true);
        }
        let Ok(email) = Email::try_from(principal.id.as_str()) else {
            return Ok(false);
        };
        let Some(member) = self.state.get_member(&email).await? else {
            return Ok(false);
        };
        Ok(member.allows_slug(artifact.slug.as_str()))
    }

    async fn enforce_visibility(
        &self,
        artifact: &Artifact,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
        now_unix: i64,
    ) -> Result<Option<Principal>, Error> {
        match artifact.visibility {
            Visibility::Public => self.identify_principal(headers).await,
            Visibility::Private => {
                let principal = self.identify_principal(headers).await?.ok_or_else(|| {
                    Error::Unauthorized("authentication required for private artifact".to_string())
                })?;
                if !self.can_access_private(artifact, &principal).await? {
                    return Err(Error::Forbidden(format!(
                        "principal '{}' does not have access to private artifact '{}'",
                        principal.id, artifact.slug
                    )));
                }
                Ok(Some(principal))
            }
            Visibility::Signed { expires_at } => {
                if let Some(query) = signed_query {
                    verify_signed_query(
                        &self.config.signing_secret,
                        &artifact.slug,
                        expires_at,
                        query,
                        now_unix,
                    )?;
                    return self.identify_principal(headers).await;
                }
                if let Some(principal) = self.identify_principal(headers).await? {
                    if (artifact.owner == principal.id
                        && principal.allows_scope(artifact.slug.as_str()))
                        || self.is_admin_principal(&principal)
                    {
                        return Ok(Some(principal));
                    }
                }
                Err(Error::Unauthorized(
                    "signed link query parameters required".to_string(),
                ))
            }
        }
    }

    fn validate_publish_request(&self, req: &PublishRequest, now_unix: i64) -> Result<u64, Error> {
        if req.assets.is_empty() {
            return Err(Error::InvalidInput(
                "publish request must include at least one asset".to_string(),
            ));
        }
        if let Visibility::Signed { expires_at } = req.visibility {
            if expires_at <= now_unix {
                return Err(Error::InvalidInput(
                    "signed visibility expires_at must be in the future".to_string(),
                ));
            }
        }

        let mut seen_paths = BTreeSet::new();
        let mut total_bytes: u64 = 0;
        for asset in &req.assets {
            validate_content_type(&asset.content_type)?;
            if !seen_paths.insert(asset.path.as_str()) {
                return Err(Error::InvalidInput(format!(
                    "duplicate asset path '{}'",
                    asset.path
                )));
            }
            let asset_len =
                u64::try_from(asset.bytes.len()).map_err(|_| Error::PayloadTooLarge {
                    size: u64::MAX,
                    max: self.config.max_upload_bytes,
                })?;
            total_bytes = total_bytes
                .checked_add(asset_len)
                .ok_or(Error::PayloadTooLarge {
                    size: u64::MAX,
                    max: self.config.max_upload_bytes,
                })?;
            if total_bytes > self.config.max_upload_bytes {
                return Err(Error::PayloadTooLarge {
                    size: total_bytes,
                    max: self.config.max_upload_bytes,
                });
            }
        }

        for (grant_id, policy) in &req.grants {
            match grant_id.as_str() {
                "db" => {
                    let _ = parse_db_policy(policy)?;
                }
                "fs" => {
                    let _ = parse_fs_policy(policy)?;
                }
                "security-headers" => {
                    validate_security_headers_policy(policy)?;
                }
                other => {
                    return Err(Error::InvalidInput(format!("unknown grant '{other}'")));
                }
            }
        }

        Ok(total_bytes)
    }

    pub async fn publish(
        &self,
        headers: &[(String, String)],
        req: PublishRequest,
    ) -> Result<PublishResponse, Error> {
        let now_unix = self.now_unix();
        let principal = self.require_principal(headers, "publish").await?;
        if !principal.allows_scope(req.slug.as_str()) {
            return Err(Error::Forbidden(format!(
                "token scope does not allow publishing '{}'",
                req.slug
            )));
        }

        let total_bytes = self.validate_publish_request(&req, now_unix)?;
        let existing = self.state.get_artifact(&req.slug).await?;
        if let Some(ref prev) = existing {
            if prev.owner != principal.id && !self.is_admin_principal(&principal) {
                return Err(Error::Forbidden(
                    "artifact slug is owned by another principal".to_string(),
                ));
            }
        }

        let old_keys = if existing.is_some() {
            self.assets.list_prefix(&format!("{}/", req.slug)).await?
        } else {
            Vec::new()
        };

        let mut new_keys = BTreeSet::new();
        for asset in &req.assets {
            let key = BlobKey::artifact(&req.slug, &asset.path);
            self.assets
                .put(&key, &asset.bytes, &asset.content_type)
                .await?;
            new_keys.insert(key);
        }

        let primary_content_type = req
            .assets
            .iter()
            .find(|asset| asset.path == "index.html")
            .or_else(|| req.assets.first())
            .map_or_else(
                || "application/octet-stream".to_string(),
                |asset| asset.content_type.clone(),
            );

        let artifact = Artifact {
            slug: req.slug,
            content_type: primary_content_type,
            size_bytes: total_bytes,
            visibility: req.visibility,
            owner: principal.id,
            grants: req.grants,
            created_at: now_unix,
        };
        self.state.put_artifact(&artifact).await?;

        for old_key in old_keys {
            if !new_keys.contains(&old_key) {
                self.assets.delete(&old_key).await?;
            }
        }

        let url = format!("https://{}.{}/", artifact.slug, self.config.base_domain);
        let signed_url = match artifact.visibility {
            Visibility::Signed { expires_at } => {
                let sig = sign_slug(&self.config.signing_secret, &artifact.slug, expires_at)?;
                Some(format!("{url}?exp={expires_at}&sig={sig}"))
            }
            Visibility::Public | Visibility::Private => None,
        };

        Ok(PublishResponse {
            artifact,
            url,
            signed_url,
        })
    }

    async fn resolve_asset(
        &self,
        slug: &Slug,
        path: &AssetPath,
    ) -> Result<(Vec<u8>, String), Error> {
        let exact_key = BlobKey::artifact(slug, path);
        if let Some(found) = self.assets.get(&exact_key).await? {
            return Ok(found);
        }

        let path_str = path.as_str();
        if path_str != "index.html" && !path_str.ends_with("/index.html") {
            if let Ok(index_path) = AssetPath::try_from(format!("{path_str}/index.html")) {
                let index_key = BlobKey::artifact(slug, &index_path);
                if let Some(found) = self.assets.get(&index_key).await? {
                    return Ok(found);
                }
            }
        }

        let last_segment = path_str.rsplit('/').next().unwrap_or(path_str);
        if !last_segment.contains('.') {
            if let Ok(html_path) = AssetPath::try_from(format!("{path_str}.html")) {
                let html_key = BlobKey::artifact(slug, &html_path);
                if let Some(found) = self.assets.get(&html_key).await? {
                    return Ok(found);
                }
            }
        }

        Err(Error::NotFound(format!("asset '{path}' not found")))
    }

    pub async fn serve(
        &self,
        slug: &Slug,
        path: &AssetPath,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<ServeResponse, Error> {
        let now_unix = self.now_unix();
        let artifact = self.load_artifact(slug).await?;
        self.enforce_visibility(&artifact, headers, signed_query, now_unix)
            .await?;

        let (bytes, content_type) = self.resolve_asset(slug, path).await?;
        let response_headers = build_security_headers(&artifact)?;

        Ok(ServeResponse {
            bytes,
            content_type,
            headers: response_headers,
        })
    }

    async fn resolve_scopes_for_principal(
        &self,
        principal: &Principal,
    ) -> Result<Vec<String>, Error> {
        if let Some(scopes) = &principal.scopes {
            return Ok(scopes.clone());
        }
        if self.is_admin_principal(principal) {
            return Ok(vec!["*".to_string()]);
        }
        if let Ok(email) = Email::try_from(principal.id.as_str()) {
            return Ok(self
                .state
                .get_member(&email)
                .await?
                .map(|record| record.scopes)
                .unwrap_or_default());
        }
        Ok(Vec::new())
    }

    pub async fn me(&self, headers: &[(String, String)]) -> Result<PrincipalInfo, Error> {
        let principal = self.require_principal(headers, "read session").await?;
        let is_admin = self.is_admin_principal(&principal);
        let scopes = self.resolve_scopes_for_principal(&principal).await?;
        let mfa_enrolled = !self
            .state
            .list_passkeys_for_email(&principal.id)
            .await?
            .is_empty();
        Ok(PrincipalInfo {
            principal: principal.id,
            is_admin,
            scopes,
            mfa_enrolled,
        })
    }

    pub async fn list(&self, headers: &[(String, String)]) -> Result<Vec<Artifact>, Error> {
        let principal = self.require_principal(headers, "list").await?;
        if self.is_admin_principal(&principal) {
            if self.admins.is_empty() {
                return self.state.list_artifacts(Some(&principal.id)).await;
            }
            return self.state.list_artifacts(None).await;
        }
        let all = self.state.list_artifacts(None).await?;
        let mut visible = Vec::new();
        for artifact in all {
            let allowed = match artifact.visibility {
                Visibility::Public => true,
                Visibility::Private => self.can_access_private(&artifact, &principal).await?,
                Visibility::Signed { .. } => {
                    artifact.owner == principal.id && principal.allows_scope(artifact.slug.as_str())
                }
            };
            if allowed {
                visible.push(artifact);
            }
        }
        Ok(visible)
    }

    pub async fn delete(&self, slug: &Slug, headers: &[(String, String)]) -> Result<(), Error> {
        let principal = self.require_principal(headers, "delete").await?;
        if !principal.allows_scope(slug.as_str()) {
            return Err(Error::Forbidden(format!(
                "token scope does not allow accessing '{slug}'"
            )));
        }
        let artifact = self.load_artifact(slug).await?;
        if artifact.owner != principal.id && !self.is_admin_principal(&principal) {
            return Err(Error::Forbidden(
                "only the artifact owner can delete it".to_string(),
            ));
        }

        self.state.kv_delete_slug(slug.as_str()).await?;
        self.assets.delete_prefix(slug).await?;
        let fs_keys = self.assets.list_prefix(&format!("_fs/{slug}/")).await?;
        for key in fs_keys {
            self.assets.delete(&key).await?;
        }
        self.state.delete_artifact(slug).await?;
        Ok(())
    }

    pub async fn admin_sign_artifact(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        ttl_seconds: Option<u64>,
    ) -> Result<SignedLinkResponse, Error> {
        self.require_admin(headers, "sign artifact link").await?;
        let ttl = ttl_seconds.unwrap_or(DEFAULT_SIGNED_LINK_TTL_SECS);
        if ttl == 0 || ttl > MAX_SIGNED_LINK_TTL_SECS {
            return Err(Error::InvalidInput(format!(
                "ttl_seconds must be between 1 and {MAX_SIGNED_LINK_TTL_SECS}"
            )));
        }
        let ttl_i64 = i64::try_from(ttl)
            .map_err(|_| Error::InvalidInput("ttl_seconds overflow".to_string()))?;
        let expires_at = self
            .now_unix()
            .checked_add(ttl_i64)
            .ok_or_else(|| Error::InvalidInput("signed link expiration overflow".to_string()))?;

        let mut artifact = self.load_artifact(slug).await?;
        if let Visibility::Signed {
            expires_at: existing,
        } = artifact.visibility
        {
            if expires_at > existing {
                artifact.visibility = Visibility::Signed { expires_at };
                self.state.put_artifact(&artifact).await?;
            }
        }

        let sig = sign_slug(&self.config.signing_secret, &artifact.slug, expires_at)?;
        let signed_url = format!(
            "https://{}.{}/?exp={expires_at}&sig={sig}",
            artifact.slug, self.config.base_domain
        );
        Ok(SignedLinkResponse {
            signed_url,
            expires_at,
        })
    }

    pub async fn admin_list_members(
        &self,
        headers: &[(String, String)],
    ) -> Result<Vec<MemberRecord>, Error> {
        self.require_admin(headers, "list members").await?;
        self.state.list_members().await
    }

    pub async fn admin_add_member(
        &self,
        headers: &[(String, String)],
        email: &Email,
        role: &str,
        scopes: &[String],
    ) -> Result<MemberRecord, Error> {
        self.require_admin(headers, "add member").await?;
        let role = role.trim();
        if role.is_empty() {
            return Err(Error::InvalidInput(
                "member role must not be empty".to_string(),
            ));
        }
        let mut validated_scopes = Vec::with_capacity(scopes.len());
        for scope in scopes {
            let trimmed = scope.trim();
            if trimmed != "*" {
                validate_slug(trimmed)?;
            }
            let normalized = trimmed.to_string();
            if !validated_scopes.contains(&normalized) {
                validated_scopes.push(normalized);
            }
        }
        let record = MemberRecord {
            email: email.clone(),
            role: role.to_string(),
            scopes: validated_scopes,
            created_at: self.now_unix(),
        };
        self.state.put_member(&record).await?;
        Ok(record)
    }

    pub async fn admin_remove_member(
        &self,
        headers: &[(String, String)],
        email: &Email,
    ) -> Result<bool, Error> {
        self.require_admin(headers, "remove member").await?;
        let removed = self.state.delete_member(email).await?;
        let _ = self
            .state
            .revoke_tokens_for_principal(email.as_str(), self.now_unix())
            .await?;
        Ok(removed)
    }

    pub async fn admin_create_token(
        &self,
        headers: &[(String, String)],
        name: &str,
        scopes: Option<Vec<String>>,
        ttl_seconds: Option<u64>,
    ) -> Result<MintedToken, Error> {
        let principal = self.require_admin(headers, "create api token").await?;
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.len() > MAX_TOKEN_NAME_LEN {
            return Err(Error::InvalidInput(format!(
                "token name must be between 1 and {MAX_TOKEN_NAME_LEN} characters"
            )));
        }
        let raw_scopes = scopes.unwrap_or_else(|| vec!["*".to_string()]);
        let validated_scopes = validate_token_scopes(&raw_scopes)?;
        let now_unix = self.now_unix();
        let expires_at =
            match ttl_seconds {
                Some(0) => {
                    return Err(Error::InvalidInput(
                        "ttl_seconds must be positive".to_string(),
                    ));
                }
                Some(ttl) => {
                    let ttl_i64 = i64::try_from(ttl)
                        .map_err(|_| Error::InvalidInput("ttl_seconds overflow".to_string()))?;
                    Some(now_unix.checked_add(ttl_i64).ok_or_else(|| {
                        Error::InvalidInput("token expiration overflow".to_string())
                    })?)
                }
                None => None,
            };

        let id = generate_token_id()?;
        let raw_token = generate_api_token()?;
        let token_hash = hash_api_token(&self.config.signing_secret, &raw_token)?;
        let record = TokenRecord {
            id: id.clone(),
            name: trimmed_name.to_string(),
            principal: principal.id.clone(),
            scopes: validated_scopes.clone(),
            created_at: now_unix,
            expires_at,
            revoked_at: None,
        };
        self.state.create_token(&token_hash, &record).await?;

        Ok(MintedToken {
            id,
            name: trimmed_name.to_string(),
            token: raw_token,
            principal: principal.id,
            scopes: validated_scopes,
            created_at: now_unix,
            expires_at,
        })
    }

    pub async fn admin_list_tokens(
        &self,
        headers: &[(String, String)],
    ) -> Result<Vec<TokenRecord>, Error> {
        self.require_admin(headers, "list api tokens").await?;
        self.state.list_tokens().await
    }

    pub async fn admin_revoke_token(
        &self,
        headers: &[(String, String)],
        id: &str,
    ) -> Result<bool, Error> {
        self.require_admin(headers, "revoke api token").await?;
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidInput(
                "token id must not be empty".to_string(),
            ));
        }
        self.state.revoke_token(trimmed, self.now_unix()).await
    }

    pub async fn request_magic_link(
        &self,
        email: &Email,
        config: &MagicLinkConfig,
        mailer: Option<&MailSender>,
    ) -> Result<(), Error> {
        if !self.is_email_allowed(email).await? {
            return Ok(());
        }
        let exp = self
            .now_unix()
            .checked_add(config.token_ttl_secs)
            .ok_or_else(|| Error::InvalidConfig("magic link expiration overflow".to_string()))?;
        let token = sign_magic_link_token(&config.signing_secret, email, exp)?;
        let base = config.base_url.trim_end_matches('/');
        let verify_url = format!("{base}/api/auth/verify?token={token}");
        let subject = "Your twenty sign-in link".to_string();
        let body = format!("Sign in to twenty:\n\n{verify_url}\n");
        if let Some(send) = mailer {
            send(email.as_str().to_string(), subject, body).await?;
        }
        Ok(())
    }

    pub async fn verify_magic_link(
        &self,
        token: &str,
        config: &MagicLinkConfig,
    ) -> Result<(Principal, String), Error> {
        let now = self.now_unix();
        let Some(email) = verify_magic_link_token(&config.signing_secret, token, now)? else {
            return Err(Error::Unauthorized(
                "invalid or expired magic link".to_string(),
            ));
        };
        if !self.is_email_allowed(&email).await? {
            return Err(Error::Forbidden("email is not allowed".to_string()));
        }
        let exp = now
            .checked_add(config.session_ttl_secs)
            .ok_or_else(|| Error::InvalidConfig("session expiration overflow".to_string()))?;
        let session = sign_session_cookie(&config.signing_secret, &email, exp)?;
        Ok((Principal::new(email), session))
    }

    pub async fn list_passkeys(
        &self,
        headers: &[(String, String)],
    ) -> Result<Vec<PasskeySummary>, Error> {
        let email = self.require_session_email(headers, "list passkeys").await?;
        let records = self.state.list_passkeys_for_email(email.as_str()).await?;
        Ok(records
            .into_iter()
            .map(|r| PasskeySummary {
                credential_id: r.credential_id,
                label: r.label,
                created_at: r.created_at,
            })
            .collect())
    }

    /// Deletes a passkey owned by the session user, failing closed if it is the last passkey.
    pub async fn delete_passkey(
        &self,
        headers: &[(String, String)],
        credential_id: &str,
    ) -> Result<bool, Error> {
        self.delete_passkey_with_policy(
            headers,
            credential_id,
            PasskeyDeletionPolicy::KeepAtLeastOne,
        )
        .await
    }

    /// Deletes a passkey owned by the session user under an explicit lockout policy.
    pub async fn delete_passkey_with_policy(
        &self,
        headers: &[(String, String)],
        credential_id: &str,
        policy: PasskeyDeletionPolicy,
    ) -> Result<bool, Error> {
        let email = self
            .require_session_email(headers, "delete passkey")
            .await?;
        let trimmed = credential_id.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidInput(
                "credential_id must not be empty".to_string(),
            ));
        }
        match self
            .state
            .delete_passkey_for_email_with_policy(trimmed, email.as_str(), policy)
            .await?
        {
            DeletePasskeyOutcome::Deleted => Ok(true),
            DeletePasskeyOutcome::NotFound => Ok(false),
            DeletePasskeyOutcome::LastPasskeyBlocked => Err(Error::Conflict(
                "cannot delete the last passkey without a fallback login method".to_string(),
            )),
        }
    }

    pub async fn passkey_register_options(
        &self,
        headers: &[(String, String)],
    ) -> Result<JsonValue, Error> {
        let email = self
            .require_session_email(headers, "register passkey")
            .await?;

        let now = self.now_unix();
        let expires_at = now
            .checked_add(WEBAUTHN_CHALLENGE_TTL_SECS)
            .ok_or_else(|| Error::InvalidConfig("challenge expiration overflow".to_string()))?;
        let challenge = generate_challenge()?;
        let challenge_record = WebAuthnChallenge {
            challenge: challenge.clone(),
            email: Some(email.as_str().to_string()),
            purpose: PURPOSE_REGISTER.to_string(),
            expires_at,
        };
        self.state
            .put_webauthn_challenge(&challenge_record, now)
            .await?;

        let existing = self.state.list_passkeys_for_email(email.as_str()).await?;
        let exclude_credentials: Vec<JsonValue> = existing
            .into_iter()
            .map(|pk| {
                json!({
                    "type": "public-key",
                    "id": pk.credential_id,
                })
            })
            .collect();

        Ok(json!({
            "challenge": challenge,
            "rp": {
                "id": self.config.base_domain,
                "name": "Twenty",
            },
            "user": {
                "id": derive_user_handle(email.as_str()),
                "name": email.as_str(),
                "displayName": email.as_str(),
            },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 }
            ],
            "timeout": WEBAUTHN_CHALLENGE_TTL_SECS * 1000,
            "attestation": "none",
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "required",
            },
            "excludeCredentials": exclude_credentials,
        }))
    }

    pub async fn passkey_register_verify(
        &self,
        headers: &[(String, String)],
        input: PasskeyRegisterVerifyInput<'_>,
    ) -> Result<PasskeySummary, Error> {
        let email = self
            .require_session_email(headers, "register passkey")
            .await?;
        if input.kind.is_some_and(|k| k != "public-key") {
            return Err(Error::InvalidInput(
                "credential type must be 'public-key'".to_string(),
            ));
        }

        let label = validate_label(input.label)?;
        let (_client_data_bytes, challenge) = decode_and_verify_client_data(
            input.client_data_json,
            "webauthn.create",
            self.config.effective_root_host(),
        )?;

        let now = self.now_unix();
        let Some(stored_challenge) = self
            .state
            .consume_webauthn_challenge(&challenge, PURPOSE_REGISTER, now)
            .await?
        else {
            return Err(Error::Unauthorized(
                "invalid or expired registration challenge".to_string(),
            ));
        };

        if !stored_challenge
            .email
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case(email.as_str()))
        {
            return Err(Error::Forbidden(
                "registration challenge does not belong to authenticated user".to_string(),
            ));
        }

        let verified = verify_registration_attestation(
            &self.config.base_domain,
            input.id,
            input.raw_id,
            input.attestation_object,
            input.authenticator_data,
            input.public_key,
        )?;

        let record = PasskeyRecord {
            credential_id: verified.credential_id.clone(),
            email: email.as_str().to_string(),
            pubkey_sec1_b64: verified.pubkey_sec1_b64,
            sign_count: verified.sign_count,
            label: label.clone(),
            created_at: now,
        };
        let inserted = self.state.create_passkey(&record).await?;
        if !inserted {
            return Err(Error::InvalidInput(
                "passkey credential is already registered".to_string(),
            ));
        }

        Ok(PasskeySummary {
            credential_id: verified.credential_id,
            label,
            created_at: now,
        })
    }

    pub async fn passkey_login_options(&self) -> Result<JsonValue, Error> {
        self.issue_passkey_login_options(self.now_unix()).await
    }

    /// Issues unauthenticated passkey login options after enforcing a per-client rate limit.
    pub async fn passkey_login_options_for_client(
        &self,
        client_ip: IpAddr,
    ) -> Result<JsonValue, Error> {
        let now = self.now_unix();
        let client_key = rate_limit_client_key(client_ip);
        match self
            .state
            .check_rate_limit(
                PASSKEY_LOGIN_OPTIONS_RATE_BUCKET,
                &client_key,
                PASSKEY_LOGIN_OPTIONS_RATE_LIMIT,
                PASSKEY_LOGIN_OPTIONS_RATE_WINDOW_SECS,
                now,
            )
            .await?
        {
            RateLimitDecision::Allowed => self.issue_passkey_login_options(now).await,
            RateLimitDecision::Limited { retry_after_secs } => Err(Error::TooManyRequests {
                message: "too many passkey login option requests".to_string(),
                retry_after_secs: u64::try_from(retry_after_secs.max(1)).unwrap_or(60),
            }),
        }
    }

    async fn issue_passkey_login_options(&self, now: i64) -> Result<JsonValue, Error> {
        let expires_at = now
            .checked_add(WEBAUTHN_CHALLENGE_TTL_SECS)
            .ok_or_else(|| Error::InvalidConfig("challenge expiration overflow".to_string()))?;
        let challenge = generate_challenge()?;
        let challenge_record = WebAuthnChallenge {
            challenge: challenge.clone(),
            email: None,
            purpose: PURPOSE_LOGIN.to_string(),
            expires_at,
        };
        self.state
            .put_webauthn_challenge(&challenge_record, now)
            .await?;

        Ok(json!({
            "challenge": challenge,
            "rpId": self.config.base_domain,
            "timeout": WEBAUTHN_CHALLENGE_TTL_SECS * 1000,
            "userVerification": "required",
            "allowCredentials": [],
        }))
    }

    pub async fn passkey_login_verify(
        &self,
        input: PasskeyLoginVerifyInput<'_>,
        session_ttl_secs: i64,
    ) -> Result<(Email, bool, String), Error> {
        if input.id.is_empty() {
            return Err(Error::InvalidInput(
                "credential id must not be empty".to_string(),
            ));
        }
        if input.kind.is_some_and(|k| k != "public-key") {
            return Err(Error::InvalidInput(
                "credential type must be 'public-key'".to_string(),
            ));
        }
        if let Some(raw) = input.raw_id {
            if raw != input.id {
                return Err(Error::InvalidInput(
                    "credential rawId does not match id".to_string(),
                ));
            }
        }

        let (client_data_bytes, challenge) = decode_and_verify_client_data(
            input.client_data_json,
            "webauthn.get",
            self.config.effective_root_host(),
        )?;

        let now = self.now_unix();
        let Some(_stored_challenge) = self
            .state
            .consume_webauthn_challenge(&challenge, PURPOSE_LOGIN, now)
            .await?
        else {
            return Err(Error::Unauthorized(
                "invalid or expired login challenge".to_string(),
            ));
        };

        let Some(record) = self.state.get_passkey(input.id).await? else {
            return Err(Error::Unauthorized(
                "unknown passkey credential".to_string(),
            ));
        };

        let incoming_sign_count = verify_login_assertion(
            &self.config.base_domain,
            &client_data_bytes,
            input.authenticator_data,
            input.signature,
            &record.pubkey_sec1_b64,
            record.sign_count,
        )?;

        if incoming_sign_count > 0 {
            let updated = self
                .state
                .update_passkey_sign_count(&record.credential_id, incoming_sign_count)
                .await?;
            if !updated {
                return Err(Error::Unauthorized(
                    "passkey sign_count regression detected".to_string(),
                ));
            }
        }

        let email = Email::try_from(record.email.as_str())
            .map_err(|_| Error::Forbidden("passkey account is invalid".to_string()))?;
        if !self.is_email_allowed(&email).await? {
            return Err(Error::Forbidden(
                "account is no longer authorized".to_string(),
            ));
        }

        let is_admin = self.is_admin_email(&email);
        let exp = now
            .checked_add(session_ttl_secs)
            .ok_or_else(|| Error::InvalidConfig("session expiration overflow".to_string()))?;
        let session = sign_session_cookie(&self.config.signing_secret, &email, exp)?;
        Ok((email, is_admin, session))
    }

    pub async fn oauth_create_code(
        &self,
        headers: &[(String, String)],
        client_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
    ) -> Result<String, Error> {
        let principal = self.require_principal(headers, "authorize oauth").await?;
        let scopes = self.resolve_scopes_for_principal(&principal).await?;
        let now_unix = self.now_unix();
        let expires_at = now_unix
            .checked_add(OAUTH_CODE_TTL_SECS)
            .ok_or_else(|| Error::InvalidInput("oauth code expiration overflow".to_string()))?;

        let raw_code = generate_oauth_code()?;
        let code_hash = hash_oauth_code(&self.config.signing_secret, &raw_code)?;
        let record = OAuthCodeRecord {
            code_hash,
            client_id: client_id.to_string(),
            principal: principal.id,
            scopes,
            redirect_uri: redirect_uri.to_string(),
            code_challenge: code_challenge.to_string(),
            created_at: now_unix,
            expires_at,
        };
        self.state.put_oauth_code(&record).await?;
        Ok(raw_code)
    }

    pub async fn oauth_exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
        client_id: Option<&str>,
    ) -> Result<OAuthTokenResponse, Error> {
        let now_unix = self.now_unix();
        let code_hash = hash_oauth_code(&self.config.signing_secret, code)?;
        let Some(record) = self.state.consume_oauth_code(&code_hash, now_unix).await? else {
            return Err(Error::Unauthorized(
                "invalid or expired authorization code".to_string(),
            ));
        };

        if let Some(expected_client_id) = client_id {
            if record.client_id != expected_client_id {
                return Err(Error::Unauthorized(
                    "authorization code client_id mismatch".to_string(),
                ));
            }
        }
        if record.redirect_uri != redirect_uri {
            return Err(Error::Unauthorized(
                "authorization code redirect_uri mismatch".to_string(),
            ));
        }
        if !verify_pkce_s256(code_verifier, &record.code_challenge) {
            return Err(Error::Unauthorized(
                "invalid PKCE code_verifier".to_string(),
            ));
        }

        let expires_at = now_unix
            .checked_add(DEFAULT_OAUTH_TOKEN_TTL_SECS)
            .ok_or_else(|| Error::InvalidInput("token expiration overflow".to_string()))?;
        let id = generate_token_id()?;
        let raw_token = generate_api_token()?;
        let token_hash = hash_api_token(&self.config.signing_secret, &raw_token)?;
        let token_name = if record.client_id.is_empty() {
            "twenty-cli".to_string()
        } else {
            record.client_id.clone()
        };
        let token_record = TokenRecord {
            id,
            name: token_name,
            principal: record.principal.clone(),
            scopes: record.scopes.clone(),
            created_at: now_unix,
            expires_at: Some(expires_at),
            revoked_at: None,
        };
        self.state.create_token(&token_hash, &token_record).await?;

        Ok(OAuthTokenResponse {
            access_token: raw_token,
            token_type: "Bearer".to_string(),
            expires_in: DEFAULT_OAUTH_TOKEN_TTL_SECS,
            principal: record.principal,
            scopes: record.scopes,
        })
    }

    async fn require_db_api_access(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        action: &str,
    ) -> Result<(), Error> {
        let principal = self.require_principal(headers, action).await?;
        if !principal.allows_scope(slug.as_str()) {
            return Err(Error::Forbidden(format!(
                "token scope does not allow accessing '{slug}'"
            )));
        }
        if self.is_admin_principal(&principal) {
            return Ok(());
        }
        let artifact = self.load_artifact(slug).await?;
        if artifact.owner == principal.id {
            return Ok(());
        }
        Err(Error::Forbidden(format!(
            "owner or admin access required to {action}"
        )))
    }

    async fn list_collection_raw(
        &self,
        slug: &Slug,
        collection: &str,
        prefix: Option<&str>,
    ) -> Result<Vec<CollectionItem>, Error> {
        validate_identifier("collection", collection)?;
        if let Some(p) = prefix {
            if !p.is_empty() {
                validate_identifier("prefix", p)?;
            }
        }
        let col_prefix = format!("{collection}/");
        let list_prefix = match prefix {
            Some(p) if !p.is_empty() => format!("{col_prefix}{p}"),
            _ => col_prefix.clone(),
        };
        let rows = self.state.kv_list(slug.as_str(), &list_prefix).await?;
        Ok(rows
            .into_iter()
            .filter_map(|(stored, value)| {
                stored.strip_prefix(&col_prefix).map(|key| CollectionItem {
                    key: key.to_string(),
                    value,
                })
            })
            .collect())
    }

    pub async fn db_api_list(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        collection: &str,
        prefix: Option<&str>,
    ) -> Result<Vec<CollectionItem>, Error> {
        self.require_db_api_access(headers, slug, "read collection")
            .await?;
        self.list_collection_raw(slug, collection, prefix).await
    }

    pub async fn db_api_get(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        collection: &str,
        key: &str,
    ) -> Result<Option<JsonValue>, Error> {
        self.require_db_api_access(headers, slug, "read collection")
            .await?;
        let full = composite_key(collection, key)?;
        self.state.kv_get(slug.as_str(), &full).await
    }

    pub async fn db_api_put(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        collection: &str,
        key: &str,
        value: &JsonValue,
    ) -> Result<(), Error> {
        self.require_db_api_access(headers, slug, "write collection")
            .await?;
        let full = composite_key(collection, key)?;
        validate_value_size(value)?;
        self.state.kv_set(slug.as_str(), &full, value).await
    }

    pub async fn db_api_delete(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        collection: &str,
        key: &str,
    ) -> Result<bool, Error> {
        self.require_db_api_access(headers, slug, "delete collection item")
            .await?;
        let full = composite_key(collection, key)?;
        self.state.kv_delete(slug.as_str(), &full).await
    }

    async fn authorize_subdomain_db(
        &self,
        slug: &Slug,
        collection: &str,
        is_write: bool,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<DbPolicy, Error> {
        let artifact = self.load_artifact(slug).await?;
        let principal = self
            .enforce_visibility(&artifact, headers, signed_query, self.now_unix())
            .await?;
        let raw_policy = artifact
            .grants
            .get("db")
            .ok_or_else(|| Error::Forbidden(format!("db grant is not enabled for '{slug}'")))?;
        let policy = parse_db_policy(raw_policy)?;
        let mode = policy.mode_for(collection);

        let is_privileged = principal.as_ref().is_some_and(|p| {
            (p.id == artifact.owner && p.allows_scope(slug.as_str())) || self.is_admin_principal(p)
        });
        let allowed = match (mode, is_write) {
            (CollectionMode::PublicWrite, _) | (CollectionMode::PublicRead, false) => true,
            (CollectionMode::Private, _) | (CollectionMode::PublicRead, true) => is_privileged,
        };
        if !allowed {
            return Err(Error::Forbidden(format!(
                "collection '{collection}' does not allow this operation"
            )));
        }
        Ok(policy)
    }

    pub async fn db_sub_list(
        &self,
        slug: &Slug,
        collection: &str,
        prefix: Option<&str>,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<Vec<CollectionItem>, Error> {
        validate_identifier("collection", collection)?;
        let _ = self
            .authorize_subdomain_db(slug, collection, false, headers, signed_query)
            .await?;
        self.list_collection_raw(slug, collection, prefix).await
    }

    pub async fn db_sub_get(
        &self,
        slug: &Slug,
        collection: &str,
        key: &str,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<Option<JsonValue>, Error> {
        let full = composite_key(collection, key)?;
        let _ = self
            .authorize_subdomain_db(slug, collection, false, headers, signed_query)
            .await?;
        self.state.kv_get(slug.as_str(), &full).await
    }

    pub async fn db_sub_put(
        &self,
        slug: &Slug,
        (collection, key): (&str, &str),
        value: &JsonValue,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<(), Error> {
        let full = composite_key(collection, key)?;
        validate_value_size(value)?;
        let policy = self
            .authorize_subdomain_db(slug, collection, true, headers, signed_query)
            .await?;
        if let Some(max_rows) = policy.max_rows {
            if self.state.kv_get(slug.as_str(), &full).await?.is_none() {
                let current = self.state.kv_list(slug.as_str(), "").await?.len();
                if current >= max_rows {
                    let max = u64::try_from(max_rows).unwrap_or(u64::MAX);
                    return Err(Error::PayloadTooLarge {
                        size: max.saturating_add(1),
                        max,
                    });
                }
            }
        }
        self.state.kv_set(slug.as_str(), &full, value).await
    }

    pub async fn db_sub_delete(
        &self,
        slug: &Slug,
        collection: &str,
        key: &str,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<bool, Error> {
        let full = composite_key(collection, key)?;
        let _ = self
            .authorize_subdomain_db(slug, collection, true, headers, signed_query)
            .await?;
        self.state.kv_delete(slug.as_str(), &full).await
    }

    async fn authorize_subdomain_fs(
        &self,
        slug: &Slug,
        is_write: bool,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<FsPolicy, Error> {
        let artifact = self.load_artifact(slug).await?;
        let principal = self
            .enforce_visibility(&artifact, headers, signed_query, self.now_unix())
            .await?;
        let raw_policy = artifact
            .grants
            .get("fs")
            .ok_or_else(|| Error::Forbidden(format!("fs grant is not enabled for '{slug}'")))?;
        let policy = parse_fs_policy(raw_policy)?;

        let is_privileged = principal.as_ref().is_some_and(|p| {
            (p.id == artifact.owner && p.allows_scope(slug.as_str())) || self.is_admin_principal(p)
        });
        let allowed = match (policy.mode, is_write) {
            (CollectionMode::PublicWrite, _) | (CollectionMode::PublicRead, false) => true,
            (CollectionMode::Private, _) | (CollectionMode::PublicRead, true) => is_privileged,
        };
        if !allowed {
            return Err(Error::Forbidden(
                "fs grant does not allow this operation".to_string(),
            ));
        }
        Ok(policy)
    }

    pub async fn fs_sub_put(
        &self,
        slug: &Slug,
        path: &str,
        (bytes, content_type): (&[u8], &str),
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<(), Error> {
        let key = fs_blob_key(slug, path)?;
        validate_content_type(content_type)?;
        let policy = self
            .authorize_subdomain_fs(slug, true, headers, signed_query)
            .await?;
        let max_bytes = policy.max_bytes();
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size > max_bytes {
            return Err(Error::PayloadTooLarge {
                size,
                max: max_bytes,
            });
        }
        self.assets.put(&key, bytes, content_type).await
    }

    pub async fn fs_sub_get(
        &self,
        slug: &Slug,
        path: &str,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<Option<(Vec<u8>, String)>, Error> {
        let key = fs_blob_key(slug, path)?;
        let _ = self
            .authorize_subdomain_fs(slug, false, headers, signed_query)
            .await?;
        self.assets.get(&key).await
    }

    pub async fn fs_sub_delete(
        &self,
        slug: &Slug,
        path: &str,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<(), Error> {
        let key = fs_blob_key(slug, path)?;
        let _ = self
            .authorize_subdomain_fs(slug, true, headers, signed_query)
            .await?;
        self.assets.delete(&key).await
    }

    pub async fn fs_admin_get(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        path: &str,
    ) -> Result<Option<(Vec<u8>, String)>, Error> {
        self.require_db_api_access(headers, slug, "read file")
            .await?;
        let key = fs_blob_key(slug, path)?;
        self.assets.get(&key).await
    }
}
