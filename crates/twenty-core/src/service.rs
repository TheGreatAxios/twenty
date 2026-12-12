use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value as JsonValue;

use crate::crypto::{
    generate_api_token, generate_domain_challenge_token, generate_oauth_code, generate_token_id,
    hash_api_token, hash_oauth_code, sign_slug, verify_pkce_s256, verify_signed_query,
};
use crate::plugins::{list_collection_items, validate_identifier, CollectionItem};
use crate::traits::{
    DynAuth, DynBlobStore, DynClock, DynDomainStore, DynDomainVerifier, DynKvStore, DynMemberStore,
    DynMetaStore, DynPlugin, DynTokenStore,
};
use crate::types::{
    Artifact, CallerKind, DomainBinding, DomainStatus, Error, MemberRecord, MintedToken,
    OAuthCodeRecord, OAuthTokenResponse, PluginCall, PluginContext, Principal, PrincipalInfo,
    PublishRequest, PublishResponse, ServeResponse, ServiceConfig, SignedLinkResponse, SignedQuery,
    TokenRecord, Visibility,
};
use crate::validate::{
    grant_allows, validate_base_domain, validate_content_type, validate_grant_policy,
    validate_slug, AssetPath, BlobKey, Domain, Email, Slug,
};

pub const DEFAULT_OAUTH_TOKEN_TTL_SECS: i64 = 90 * 24 * 60 * 60;
pub const DEFAULT_SIGNED_LINK_TTL_SECS: u64 = 30 * 24 * 60 * 60;
pub const MAX_SIGNED_LINK_TTL_SECS: u64 = 365 * 24 * 60 * 60;
pub const OAUTH_CODE_TTL_SECS: i64 = 60;
const MAX_ADMIN_DB_VALUE_BYTES: usize = 1_048_576;
const MAX_PLUGIN_METHOD_LEN: usize = 64;
const MAX_TOKEN_NAME_LEN: usize = 128;
const PENDING_DOMAIN_TTL_SECS: i64 = 3_600;

pub(crate) async fn can_access_private_artifact(
    artifact: &Artifact,
    principal: &Principal,
    admins: &[Email],
    members: Option<&DynMemberStore>,
) -> Result<bool, Error> {
    if !principal.allows_scope(artifact.slug.as_str()) {
        return Ok(false);
    }
    if artifact.owner == principal.id {
        return Ok(true);
    }
    let normalized = principal.id.trim().to_ascii_lowercase();
    if admins.iter().any(|admin| admin.as_str() == normalized) {
        return Ok(true);
    }
    let Some(store) = members else {
        return Ok(true);
    };
    let Ok(email) = Email::try_from(principal.id.as_str()) else {
        return Ok(false);
    };
    let Some(record) = store.get_member(&email).await? else {
        return Ok(false);
    };
    Ok(record.allows_slug(artifact.slug.as_str()))
}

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

pub struct Twenty {
    config: ServiceConfig,
    blobs: DynBlobStore,
    meta: DynMetaStore,
    auth: DynAuth,
    clock: DynClock,
    plugins: Vec<DynPlugin>,
    domains: Option<(DynDomainStore, DynDomainVerifier)>,
    kv: Option<DynKvStore>,
    members: Option<DynMemberStore>,
    tokens: Option<DynTokenStore>,
    admins: Vec<Email>,
    domain_nonce: AtomicU64,
}

impl fmt::Debug for Twenty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Twenty")
            .field("config", &self.config)
            .field("plugin_count", &self.plugins.len())
            .field("domains_enabled", &self.domains.is_some())
            .finish_non_exhaustive()
    }
}

impl Twenty {
    pub fn new(
        mut config: ServiceConfig,
        blobs: DynBlobStore,
        meta: DynMetaStore,
        auth: DynAuth,
        clock: DynClock,
    ) -> Result<Self, Error> {
        config.base_domain = validate_base_domain(&config.base_domain)?;
        if let Some(root_host) = config.root_host {
            config.root_host = Some(validate_base_domain(&root_host)?);
        }
        Ok(Self {
            config,
            blobs,
            meta,
            auth,
            clock,
            plugins: Vec::new(),
            domains: None,
            kv: None,
            members: None,
            tokens: None,
            admins: Vec::new(),
            domain_nonce: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn with_domains(mut self, store: DynDomainStore, verifier: DynDomainVerifier) -> Self {
        self.domains = Some((store, verifier));
        self
    }

    #[must_use]
    pub fn with_kv(mut self, kv: DynKvStore) -> Self {
        self.kv = Some(kv);
        self
    }

    #[must_use]
    pub fn with_members(mut self, members: DynMemberStore, admins: Vec<Email>) -> Self {
        self.members = Some(members);
        self.admins = admins;
        self
    }

    #[must_use]
    pub fn with_tokens(mut self, tokens: DynTokenStore) -> Self {
        self.tokens = Some(tokens);
        self
    }

    #[must_use]
    pub fn with_plugin(mut self, plugin: DynPlugin) -> Self {
        let id = plugin.id();
        if let Some(existing) = self.plugins.iter_mut().find(|p| p.id() == id) {
            *existing = plugin;
        } else {
            self.plugins.push(plugin);
        }
        self
    }

    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    pub fn clock(&self) -> &DynClock {
        &self.clock
    }

    fn find_plugin(&self, id: &str) -> Option<&DynPlugin> {
        self.plugins.iter().find(|plugin| plugin.id() == id)
    }

    async fn require_principal(
        &self,
        headers: &[(String, String)],
        action: &str,
    ) -> Result<Principal, Error> {
        self.auth
            .identify(headers)
            .await?
            .ok_or_else(|| Error::Unauthorized(format!("authentication required to {action}")))
    }

    async fn load_artifact(&self, slug: &Slug) -> Result<Artifact, Error> {
        self.meta
            .get(slug)
            .await?
            .ok_or_else(|| Error::NotFound(format!("artifact '{slug}' not found")))
    }

    async fn require_owned_artifact(
        &self,
        slug: &Slug,
        principal: &Principal,
        forbidden_msg: &str,
    ) -> Result<Artifact, Error> {
        if !principal.allows_scope(slug.as_str()) {
            return Err(Error::Forbidden(format!(
                "token scope does not allow accessing '{slug}'"
            )));
        }
        let artifact = self.load_artifact(slug).await?;
        if artifact.owner != principal.id {
            return Err(Error::Forbidden(forbidden_msg.to_string()));
        }
        Ok(artifact)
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
            if self.find_plugin(grant_id).is_none() {
                return Err(Error::InvalidInput(format!(
                    "unknown plugin grant '{grant_id}'"
                )));
            }
            validate_grant_policy(policy)?;
        }

        Ok(total_bytes)
    }

    async fn enforce_visibility(
        &self,
        artifact: &Artifact,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
        now_unix: i64,
    ) -> Result<Option<Principal>, Error> {
        match artifact.visibility {
            Visibility::Public => self.auth.identify(headers).await,
            Visibility::Private => {
                let principal = self.auth.identify(headers).await?.ok_or_else(|| {
                    Error::Unauthorized("authentication required for private artifact".to_string())
                })?;
                if !can_access_private_artifact(
                    artifact,
                    &principal,
                    &self.admins,
                    self.members.as_ref(),
                )
                .await?
                {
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
                    return self.auth.identify(headers).await;
                }
                if let Some(principal) = self.auth.identify(headers).await? {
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

    pub async fn publish(
        &self,
        headers: &[(String, String)],
        mut req: PublishRequest,
    ) -> Result<PublishResponse, Error> {
        let now_unix = self.clock.now_unix();
        let principal = self.require_principal(headers, "publish").await?;
        if !principal.allows_scope(req.slug.as_str()) {
            return Err(Error::Forbidden(format!(
                "token scope does not allow publishing '{}'",
                req.slug
            )));
        }

        self.validate_publish_request(&req, now_unix)?;

        let original_slug = req.slug.clone();
        let existing_before = self.meta.get(&req.slug).await?;
        if let Some(existing) = &existing_before {
            if existing.owner != principal.id {
                return Err(Error::Forbidden(
                    "artifact slug is owned by another principal".to_string(),
                ));
            }
        }

        for plugin in &self.plugins {
            plugin.before_publish(&mut req).await?;
        }

        let total_bytes = self.validate_publish_request(&req, now_unix)?;

        let has_existing = if req.slug == original_slug {
            existing_before.is_some()
        } else if let Some(existing) = self.meta.get(&req.slug).await? {
            if existing.owner != principal.id {
                return Err(Error::Forbidden(
                    "artifact slug is owned by another principal".to_string(),
                ));
            }
            true
        } else {
            false
        };

        let old_keys = if has_existing {
            self.blobs.list_prefix(&format!("{}/", req.slug)).await?
        } else {
            Vec::new()
        };

        let mut new_keys = BTreeSet::new();
        for asset in &req.assets {
            let key = BlobKey::artifact(&req.slug, &asset.path);
            self.blobs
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

        self.meta.put(&artifact).await?;

        for old_key in old_keys {
            if !new_keys.contains(&old_key) {
                self.blobs.delete(&old_key).await?;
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

        for plugin in &self.plugins {
            plugin.after_publish(&artifact).await?;
        }

        Ok(PublishResponse {
            artifact,
            url,
            signed_url,
        })
    }

    async fn resolve_asset_blob(
        &self,
        slug: &Slug,
        path: &AssetPath,
    ) -> Result<(Vec<u8>, String), Error> {
        let exact_key = BlobKey::artifact(slug, path);
        if let Some(found) = self.blobs.get(&exact_key).await? {
            return Ok(found);
        }

        let path_str = path.as_str();
        if path_str != "index.html" && !path_str.ends_with("/index.html") {
            if let Ok(index_path) = AssetPath::try_from(format!("{path_str}/index.html")) {
                let index_key = BlobKey::artifact(slug, &index_path);
                if let Some(found) = self.blobs.get(&index_key).await? {
                    return Ok(found);
                }
            }
        }

        let last_segment = path_str.rsplit('/').next().unwrap_or(path_str);
        if !last_segment.contains('.') {
            if let Ok(html_path) = AssetPath::try_from(format!("{path_str}.html")) {
                let html_key = BlobKey::artifact(slug, &html_path);
                if let Some(found) = self.blobs.get(&html_key).await? {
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
        let now_unix = self.clock.now_unix();
        let artifact = self.load_artifact(slug).await?;
        self.enforce_visibility(&artifact, headers, signed_query, now_unix)
            .await?;

        let (bytes, content_type) = self.resolve_asset_blob(slug, path).await?;

        let mut response_headers = Vec::new();
        for plugin in &self.plugins {
            plugin
                .before_serve(&artifact, &mut response_headers)
                .await?;
        }

        Ok(ServeResponse {
            bytes,
            content_type,
            headers: response_headers,
        })
    }

    pub async fn client_js(
        &self,
        slug: &Slug,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<String, Error> {
        let now_unix = self.clock.now_unix();
        let artifact = self.load_artifact(slug).await?;
        self.enforce_visibility(&artifact, headers, signed_query, now_unix)
            .await?;

        let mut capabilities = BTreeMap::<String, JsonValue>::new();
        let mut bindings = Vec::<String>::new();

        for (grant_id, policy) in &artifact.grants {
            if !grant_allows(policy, CallerKind::Viewer)? {
                continue;
            }
            let Some(plugin) = self.find_plugin(grant_id) else {
                continue;
            };
            capabilities.insert(grant_id.clone(), plugin.capabilities_schema(policy));
            let id_json = safe_js_json(grant_id)?;
            if let Some(snippet) = plugin.client_snippet(policy) {
                bindings.push(format!("twenty[{id_json}] = ({snippet});"));
            } else {
                bindings.push(format!("twenty[{id_json}] = makeClient({id_json});"));
            }
        }

        let caps_json = safe_js_json(&capabilities)?;
        let mut script = String::from(
            r#"(function(){const m=location.pathname.match(/^\/d\/([^/]+)(?:\/|$)/);const p=m?'/d/'+m[1]:'';const call=async(id,method,body)=>{const res=await fetch(`${p}/_plugins/${encodeURIComponent(id)}/${encodeURIComponent(method)}${location.search}`,{method:"POST",headers:{"content-type":"application/json"},body:body===undefined?"":JSON.stringify(body)});if(!res.ok){throw new Error(`plugin ${id}.${method} failed: ${res.status}`);}return res.json();};const makeClient=(id)=>new Proxy({},{get:(_,method)=>(body)=>call(id,String(method),body)});const twenty={capabilities:async()=>JSON.parse("#,
        );
        script.push_str(&safe_js_json(&caps_json)?);
        script.push_str(")};");
        for binding in bindings {
            script.push_str(&binding);
        }
        script.push_str("window.twenty=Object.freeze(twenty);})();");

        Ok(script)
    }

    pub async fn invoke_plugin(
        &self,
        call: PluginCall<'_>,
        headers: &[(String, String)],
        signed_query: Option<&SignedQuery>,
    ) -> Result<Vec<u8>, Error> {
        validate_plugin_method(call.method)?;

        let now_unix = self.clock.now_unix();
        let artifact = self.load_artifact(call.slug).await?;
        let principal = self
            .enforce_visibility(&artifact, headers, signed_query, now_unix)
            .await?;

        let policy = artifact.grants.get(call.plugin_id).ok_or_else(|| {
            Error::Forbidden(format!(
                "plugin '{}' is not granted for '{}'",
                call.plugin_id, call.slug
            ))
        })?;

        if !grant_allows(policy, call.caller)? {
            return Err(Error::Forbidden(format!(
                "plugin '{}' is not allowed for caller",
                call.plugin_id
            )));
        }

        let plugin = self.find_plugin(call.plugin_id).ok_or_else(|| {
            Error::Forbidden(format!(
                "plugin '{}' is not enabled on this host",
                call.plugin_id
            ))
        })?;

        let ctx = PluginContext {
            slug: artifact.slug,
            owner: artifact.owner,
            principal,
            caller: call.caller,
            grant_policy: policy.clone(),
        };

        plugin.handle(ctx, call.method, call.body).await
    }

    fn is_admin_principal(&self, principal: &Principal) -> bool {
        if !principal.allows_admin() {
            return false;
        }
        let normalized = principal.id.trim().to_ascii_lowercase();
        if self.admins.iter().any(|admin| admin.as_str() == normalized) {
            return true;
        }
        self.admins.is_empty()
            && (self.members.is_none() || Email::try_from(principal.id.as_str()).is_err())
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

    fn require_members(&self) -> Result<&DynMemberStore, Error> {
        self.members.as_ref().ok_or_else(|| {
            Error::InvalidConfig("member store is not configured on this host".to_string())
        })
    }

    fn require_tokens(&self) -> Result<&DynTokenStore, Error> {
        self.tokens.as_ref().ok_or_else(|| {
            Error::InvalidConfig("token store is not configured on this host".to_string())
        })
    }

    pub async fn identify_principal(
        &self,
        headers: &[(String, String)],
    ) -> Result<Option<Principal>, Error> {
        self.auth.identify(headers).await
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
        if let Some(store) = &self.members {
            if let Ok(email) = Email::try_from(principal.id.as_str()) {
                return Ok(store
                    .get_member(&email)
                    .await?
                    .map(|record| record.scopes)
                    .unwrap_or_default());
            }
        }
        Ok(Vec::new())
    }

    pub async fn me(&self, headers: &[(String, String)]) -> Result<PrincipalInfo, Error> {
        let principal = self.require_principal(headers, "read session").await?;
        let is_admin = self.is_admin_principal(&principal);
        let scopes = self.resolve_scopes_for_principal(&principal).await?;
        Ok(PrincipalInfo {
            principal: principal.id,
            is_admin,
            scopes,
        })
    }

    pub async fn list(&self, headers: &[(String, String)]) -> Result<Vec<Artifact>, Error> {
        let principal = self.require_principal(headers, "list").await?;
        if self.is_admin_principal(&principal) {
            if self.admins.is_empty() {
                return self.meta.list(Some(&principal.id)).await;
            }
            return self.meta.list(None).await;
        }
        let all = self.meta.list(None).await?;
        let mut visible = Vec::new();
        for artifact in all {
            let allowed = match artifact.visibility {
                Visibility::Public => true,
                Visibility::Private => {
                    can_access_private_artifact(
                        &artifact,
                        &principal,
                        &self.admins,
                        self.members.as_ref(),
                    )
                    .await?
                }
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

    pub(crate) async fn admin_list_collection(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        collection: &str,
    ) -> Result<Vec<CollectionItem>, Error> {
        self.require_admin(headers, "read collection").await?;
        validate_identifier("collection", collection)?;
        let kv = self.kv.as_ref().ok_or_else(|| {
            Error::InvalidConfig("kv store is not configured on this host".to_string())
        })?;
        list_collection_items(kv, slug.as_str(), collection, None).await
    }

    pub(crate) async fn admin_put_collection_item(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        collection: &str,
        key: &str,
        value: &JsonValue,
    ) -> Result<(), Error> {
        self.require_admin(headers, "write collection").await?;
        validate_identifier("collection", collection)?;
        validate_identifier("key", key)?;
        let serialized = serde_json::to_vec(value)
            .map_err(|err| Error::InvalidInput(format!("failed to serialize value: {err}")))?;
        if serialized.len() > MAX_ADMIN_DB_VALUE_BYTES {
            return Err(Error::PayloadTooLarge {
                size: u64::try_from(serialized.len()).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_ADMIN_DB_VALUE_BYTES).unwrap_or(1_048_576),
            });
        }
        let kv = self.kv.as_ref().ok_or_else(|| {
            Error::InvalidConfig("kv store is not configured on this host".to_string())
        })?;
        let composite_key = format!("{collection}/{key}");
        kv.kv_set(slug.as_str(), &composite_key, value).await
    }

    pub(crate) async fn admin_delete_collection_item(
        &self,
        headers: &[(String, String)],
        slug: &Slug,
        collection: &str,
        key: &str,
    ) -> Result<bool, Error> {
        self.require_admin(headers, "delete collection item")
            .await?;
        validate_identifier("collection", collection)?;
        validate_identifier("key", key)?;
        let kv = self.kv.as_ref().ok_or_else(|| {
            Error::InvalidConfig("kv store is not configured on this host".to_string())
        })?;
        let composite_key = format!("{collection}/{key}");
        kv.kv_delete(slug.as_str(), &composite_key).await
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
        let now_unix = self.clock.now_unix();
        let expires_at = now_unix
            .checked_add(ttl_i64)
            .ok_or_else(|| Error::InvalidInput("signed link expiration overflow".to_string()))?;

        let mut artifact = self.load_artifact(slug).await?;
        if let Visibility::Signed {
            expires_at: existing,
        } = artifact.visibility
        {
            if expires_at > existing {
                artifact.visibility = Visibility::Signed { expires_at };
                self.meta.put(&artifact).await?;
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

    pub async fn admin_create_token(
        &self,
        headers: &[(String, String)],
        name: &str,
        scopes: Option<Vec<String>>,
        ttl_seconds: Option<u64>,
    ) -> Result<MintedToken, Error> {
        let principal = self.require_admin(headers, "create api token").await?;
        let tokens = self.require_tokens()?;
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.len() > MAX_TOKEN_NAME_LEN {
            return Err(Error::InvalidInput(format!(
                "token name must be between 1 and {MAX_TOKEN_NAME_LEN} characters"
            )));
        }

        let raw_scopes = scopes.unwrap_or_else(|| vec!["*".to_string()]);
        let validated_scopes = validate_token_scopes(&raw_scopes)?;
        let now_unix = self.clock.now_unix();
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
        tokens.create_token(&token_hash, &record).await?;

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
        self.require_tokens()?.list_tokens().await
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
        let now_unix = self.clock.now_unix();
        self.require_tokens()?.revoke_token(trimmed, now_unix).await
    }

    pub async fn oauth_create_code(
        &self,
        headers: &[(String, String)],
        client_id: &str,
        redirect_uri: &str,
        code_challenge: &str,
    ) -> Result<String, Error> {
        let principal = self.require_principal(headers, "authorize oauth").await?;
        let tokens = self.require_tokens()?;
        let scopes = self.resolve_scopes_for_principal(&principal).await?;
        let now_unix = self.clock.now_unix();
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
        tokens.put_oauth_code(&record).await?;
        Ok(raw_code)
    }

    pub async fn oauth_exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
        client_id: Option<&str>,
    ) -> Result<OAuthTokenResponse, Error> {
        let tokens = self.require_tokens()?;
        let now_unix = self.clock.now_unix();
        let code_hash = hash_oauth_code(&self.config.signing_secret, code)?;
        let Some(record) = tokens.consume_oauth_code(&code_hash, now_unix).await? else {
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
        tokens.create_token(&token_hash, &token_record).await?;

        Ok(OAuthTokenResponse {
            access_token: raw_token,
            token_type: "Bearer".to_string(),
            expires_in: DEFAULT_OAUTH_TOKEN_TTL_SECS,
            principal: record.principal,
            scopes: record.scopes,
        })
    }

    pub async fn admin_list_members(
        &self,
        headers: &[(String, String)],
    ) -> Result<Vec<MemberRecord>, Error> {
        self.require_admin(headers, "list members").await?;
        self.require_members()?.list_members().await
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
        let created_at = self.clock.now_unix();
        self.require_members()?
            .add_member(email, role, &validated_scopes, created_at)
            .await?;
        Ok(MemberRecord {
            email: email.clone(),
            role: role.to_string(),
            scopes: validated_scopes,
            created_at,
        })
    }

    pub async fn admin_remove_member(
        &self,
        headers: &[(String, String)],
        email: &Email,
    ) -> Result<bool, Error> {
        self.require_admin(headers, "remove member").await?;
        let removed = self.require_members()?.remove_member(email).await?;
        if let Some(tokens) = &self.tokens {
            let _ = tokens
                .revoke_tokens_for_principal(email.as_str(), self.clock.now_unix())
                .await?;
        }
        Ok(removed)
    }

    pub async fn delete(&self, slug: &Slug, headers: &[(String, String)]) -> Result<(), Error> {
        let principal = self.require_principal(headers, "delete").await?;
        self.require_owned_artifact(slug, &principal, "only the artifact owner can delete it")
            .await?;

        for plugin in &self.plugins {
            plugin.on_delete(slug).await?;
        }
        if let Some((store, _)) = &self.domains {
            store.delete_domains_for_slug(slug).await?;
        }
        self.blobs.delete_prefix(slug).await?;
        self.meta.delete(slug).await?;
        Ok(())
    }

    fn require_domains(&self) -> Result<(&DynDomainStore, &DynDomainVerifier), Error> {
        self.domains
            .as_ref()
            .map(|(store, verifier)| (store, verifier))
            .ok_or_else(|| {
                Error::InvalidConfig("custom domains are not configured on this host".to_string())
            })
    }

    pub async fn request_domain(
        &self,
        auth_headers: &[(String, String)],
        slug: &Slug,
        domain: Domain,
    ) -> Result<DomainBinding, Error> {
        let (store, _) = self.require_domains()?;
        let principal = self
            .require_principal(auth_headers, "request custom domain")
            .await?;
        self.require_owned_artifact(
            slug,
            &principal,
            "only the artifact owner can bind a custom domain",
        )
        .await?;

        let base = self.config.base_domain.as_str();
        if domain.as_str() == base || domain.as_str().ends_with(&format!(".{base}")) {
            return Err(Error::InvalidInput(
                "cannot bind built-in base domain or its subdomains".to_string(),
            ));
        }
        if let Some(root) = self.config.root_host.as_deref() {
            if domain.as_str() == root || domain.as_str().ends_with(&format!(".{root}")) {
                return Err(Error::InvalidInput(
                    "cannot bind built-in root host or its subdomains".to_string(),
                ));
            }
        }

        let now = self.clock.now_unix();
        if let Some(existing) = store.get_domain(&domain).await? {
            if existing.owner != principal.id {
                match existing.state {
                    DomainStatus::Verified { .. } => {
                        return Err(Error::Forbidden(
                            "domain is already verified by another owner".to_string(),
                        ));
                    }
                    DomainStatus::Pending { created_at, .. }
                        if now.saturating_sub(created_at) < PENDING_DOMAIN_TTL_SECS =>
                    {
                        return Err(Error::Forbidden(
                            "domain has an active pending verification by another owner"
                                .to_string(),
                        ));
                    }
                    DomainStatus::Pending { .. } => {}
                }
            }
        }

        let nonce = self.domain_nonce.fetch_add(1, Ordering::Relaxed);
        let token = generate_domain_challenge_token(
            &self.config.signing_secret,
            &domain,
            slug,
            &principal.id,
            now,
            nonce,
        )?;

        let binding = DomainBinding {
            domain,
            slug: slug.clone(),
            owner: principal.id,
            state: DomainStatus::Pending {
                token,
                created_at: now,
            },
        };
        store.put_domain(&binding).await?;
        Ok(binding)
    }

    pub async fn verify_domain(
        &self,
        auth_headers: &[(String, String)],
        domain: &Domain,
    ) -> Result<DomainBinding, Error> {
        let (store, verifier) = self.require_domains()?;
        let principal = self
            .require_principal(auth_headers, "verify custom domain")
            .await?;
        let mut binding = store
            .get_domain(domain)
            .await?
            .ok_or_else(|| Error::NotFound(format!("domain '{domain}' not found")))?;

        if binding.owner != principal.id || !principal.allows_scope(binding.slug.as_str()) {
            return Err(Error::Forbidden(
                "only the domain owner can verify it".to_string(),
            ));
        }

        match &binding.state {
            DomainStatus::Verified { .. } => Ok(binding),
            DomainStatus::Pending { token, .. } => {
                let txt_host = binding.txt_host();
                let expected = format!("twenty-verify={token}");
                let txt_found = verifier.has_txt_record(&txt_host, &expected).await?;
                if !txt_found {
                    return Err(Error::Forbidden(format!(
                        "DNS TXT proof not found at {txt_host}"
                    )));
                }
                self.require_owned_artifact(
                    &binding.slug,
                    &principal,
                    "artifact is no longer owned by this principal",
                )
                .await?;
                let now = self.clock.now_unix();
                binding.state = DomainStatus::Verified {
                    verified_at: now,
                    last_checked_at: now,
                };
                store.put_domain(&binding).await?;
                Ok(binding)
            }
        }
    }

    pub async fn list_domains(
        &self,
        auth_headers: &[(String, String)],
        slug: &Slug,
    ) -> Result<Vec<DomainBinding>, Error> {
        let (store, _) = self.require_domains()?;
        let principal = self
            .require_principal(auth_headers, "list custom domains")
            .await?;
        self.require_owned_artifact(
            slug,
            &principal,
            "only the artifact owner can list custom domains",
        )
        .await?;

        store.list_domains_for_slug(slug).await
    }

    pub async fn delete_domain(
        &self,
        auth_headers: &[(String, String)],
        domain: &Domain,
    ) -> Result<bool, Error> {
        let (store, _) = self.require_domains()?;
        let principal = self
            .require_principal(auth_headers, "delete custom domain")
            .await?;
        let Some(binding) = store.get_domain(domain).await? else {
            return Ok(false);
        };

        if binding.owner != principal.id || !principal.allows_scope(binding.slug.as_str()) {
            return Err(Error::Forbidden(
                "only the domain owner can delete it".to_string(),
            ));
        }

        store.delete_domain(domain).await
    }

    pub async fn resolve_verified_domain(&self, host: &str) -> Result<Option<Slug>, Error> {
        let Some((store, _)) = &self.domains else {
            return Ok(None);
        };
        let Ok(domain) = Domain::try_from(host) else {
            return Ok(None);
        };
        let Some(binding) = store.get_domain(&domain).await? else {
            return Ok(None);
        };
        if binding.is_verified() {
            Ok(Some(binding.slug))
        } else {
            Ok(None)
        }
    }
}

fn validate_plugin_method(method: &str) -> Result<(), Error> {
    if method.is_empty() || method.len() > MAX_PLUGIN_METHOD_LEN {
        return Err(Error::InvalidInput(format!(
            "plugin method length must be between 1 and {MAX_PLUGIN_METHOD_LEN} characters"
        )));
    }
    if !method
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::InvalidInput(
            "plugin method must contain only ASCII letters, digits, '-', or '_'".to_string(),
        ));
    }
    Ok(())
}

fn safe_js_json<T: serde::Serialize>(value: &T) -> Result<String, Error> {
    let encoded = serde_json::to_string(value)
        .map_err(|err| Error::Plugin(format!("failed to serialize client payload: {err}")))?;
    Ok(encoded.replace('<', "\\u003c"))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::builtin::{
        BearerAuth, FixedClock, InMemoryBlobStore, InMemoryDomainStore, InMemoryMetaStore,
        StaticDomainVerifier,
    };
    use crate::types::PublishAsset;
    use crate::validate::SecretString;

    fn auth_header(token: &str) -> Vec<(String, String)> {
        vec![("Authorization".to_string(), format!("Bearer {token}"))]
    }

    fn setup_service() -> (Twenty, Arc<StaticDomainVerifier>, Arc<FixedClock>) {
        let config = ServiceConfig::new(
            "twenty.sh",
            SecretString::new("test-signing-secret-1234567890").expect("secret"),
        );
        let blobs = Arc::new(InMemoryBlobStore::new());
        let meta = Arc::new(InMemoryMetaStore::new());
        let auth = Arc::new(
            BearerAuth::new()
                .with_token(SecretString::new("alice-token").expect("alice"), "alice")
                .with_token(SecretString::new("bob-token").expect("bob"), "bob"),
        );
        let clock = Arc::new(FixedClock::new(1_700_000_000));
        let domain_store = Arc::new(InMemoryDomainStore::new());
        let verifier = Arc::new(StaticDomainVerifier::new());

        let svc = Twenty::new(config, blobs, meta, auth, clock.clone())
            .expect("service")
            .with_domains(domain_store, verifier.clone());
        (svc, verifier, clock)
    }

    async fn publish_site(svc: &Twenty, token: &str, slug: &str) -> Slug {
        let slug = Slug::try_from(slug).expect("valid slug");
        svc.publish(
            &auth_header(token),
            PublishRequest {
                slug: slug.clone(),
                visibility: Visibility::Public,
                grants: BTreeMap::new(),
                assets: vec![PublishAsset {
                    path: AssetPath::try_from("index.html").expect("path"),
                    content_type: "text/html".to_string(),
                    bytes: b"<h1>hello</h1>".to_vec(),
                }],
            },
        )
        .await
        .expect("publish");
        slug
    }

    #[tokio::test]
    async fn custom_domain_verification_lifecycle_and_cleanup() {
        let (svc, verifier, clock) = setup_service();
        let slug = publish_site(&svc, "alice-token", "demo-site").await;
        let bob_slug = publish_site(&svc, "bob-token", "bob-site").await;

        for forbidden in ["twenty.sh", "sub.twenty.sh"] {
            let err = svc
                .request_domain(
                    &auth_header("alice-token"),
                    &slug,
                    Domain::try_from(forbidden).expect("domain"),
                )
                .await
                .expect_err("base domain must be rejected");
            assert!(matches!(err, Error::InvalidInput(_)));
        }

        let custom = Domain::try_from("docs.example.test").expect("domain");
        let pending = svc
            .request_domain(&auth_header("alice-token"), &slug, custom.clone())
            .await
            .expect("request domain");
        assert!(!pending.is_verified());
        assert_eq!(pending.txt_host(), "_twenty.docs.example.test");
        let expected_txt = pending.expected_txt_value().expect("pending txt value");
        assert!(expected_txt.starts_with("twenty-verify="));
        assert_eq!(expected_txt.len(), "twenty-verify=".len() + 32);

        assert_eq!(
            svc.resolve_verified_domain("docs.example.test")
                .await
                .expect("resolve pending"),
            None
        );

        let verify_err = svc
            .verify_domain(&auth_header("alice-token"), &custom)
            .await
            .expect_err("verify without txt must fail");
        assert_eq!(verify_err.status_code(), 403);

        verifier
            .set_txt_records(pending.txt_host(), vec![expected_txt])
            .expect("set txt");
        clock.advance(60);
        let active_binding = svc
            .verify_domain(&auth_header("alice-token"), &custom)
            .await
            .expect("verify with txt");
        assert!(active_binding.is_verified());
        assert_eq!(active_binding.expected_txt_value(), None);

        assert_eq!(
            svc.resolve_verified_domain("DOCS.EXAMPLE.TEST")
                .await
                .expect("resolve verified"),
            Some(slug.clone())
        );

        let hijack_err = svc
            .request_domain(&auth_header("bob-token"), &bob_slug, custom.clone())
            .await
            .expect_err("hijack must fail");
        assert_eq!(hijack_err.status_code(), 403);

        let listed = svc
            .list_domains(&auth_header("alice-token"), &slug)
            .await
            .expect("list domains");
        assert_eq!(listed, vec![active_binding]);

        svc.delete(&slug, &auth_header("alice-token"))
            .await
            .expect("delete artifact");
        assert_eq!(
            svc.resolve_verified_domain("docs.example.test")
                .await
                .expect("resolve after delete"),
            None
        );
    }

    #[tokio::test]
    async fn pending_domain_cannot_be_overwritten_within_ttl() {
        let (svc, _verifier, clock) = setup_service();
        let alice_slug = publish_site(&svc, "alice-token", "alice-site").await;
        let bob_slug = publish_site(&svc, "bob-token", "bob-site").await;
        let custom = Domain::try_from("pending.example.test").expect("domain");

        svc.request_domain(&auth_header("alice-token"), &alice_slug, custom.clone())
            .await
            .expect("alice request");

        clock.advance(PENDING_DOMAIN_TTL_SECS - 1);
        let err = svc
            .request_domain(&auth_header("bob-token"), &bob_slug, custom.clone())
            .await
            .expect_err("bob must not overwrite active pending claim");
        assert_eq!(err.status_code(), 403);

        clock.advance(1);
        let claimed = svc
            .request_domain(&auth_header("bob-token"), &bob_slug, custom)
            .await
            .expect("bob may claim expired pending domain");
        assert_eq!(claimed.owner, "bob");
    }

    async fn setup_scoped_service() -> (Twenty, Arc<crate::InMemoryMemberStore>) {
        use crate::plugins::{AppsPlugin, IdPlugin};
        use crate::{InMemoryKvStore, InMemoryMemberStore, MemberStore};

        let config = ServiceConfig::new(
            "example.com",
            SecretString::new("test-signing-secret-1234567890").expect("secret"),
        );
        let blobs = Arc::new(InMemoryBlobStore::new());
        let meta: DynMetaStore = Arc::new(InMemoryMetaStore::new());
        let kv = Arc::new(InMemoryKvStore::new());
        let members = Arc::new(InMemoryMemberStore::new());
        let admins = vec![
            Email::try_from("owner@example.com").expect("owner"),
            Email::try_from("co-admin@example.com").expect("co-admin"),
        ];

        members
            .add_member(
                &Email::try_from("client@example.test").expect("alpha"),
                "member",
                &["alpha".to_string()],
                1_700_000_000,
            )
            .await
            .expect("add alpha member");
        members
            .add_member(
                &Email::try_from("all-access@example.com").expect("wildcard"),
                "member",
                &["*".to_string()],
                1_700_000_000,
            )
            .await
            .expect("add wildcard member");

        let auth = Arc::new(
            BearerAuth::new()
                .with_token(
                    SecretString::new("owner-token").expect("tok"),
                    "owner@example.com",
                )
                .with_token(
                    SecretString::new("co-admin-token").expect("tok"),
                    "co-admin@example.com",
                )
                .with_token(
                    SecretString::new("alpha-token").expect("tok"),
                    "client@example.test",
                )
                .with_token(
                    SecretString::new("wildcard-token").expect("tok"),
                    "all-access@example.com",
                ),
        );
        let clock = Arc::new(FixedClock::new(1_700_000_000));
        let members_dyn: DynMemberStore = members.clone();
        let apps_plugin = Arc::new(
            AppsPlugin::new(Arc::clone(&meta), kv, "example.com")
                .with_members(Arc::clone(&members_dyn), admins.clone()),
        );
        let svc = Twenty::new(config, blobs, meta, auth, clock)
            .expect("service")
            .with_members(members_dyn, admins)
            .with_plugin(Arc::new(IdPlugin::new()))
            .with_plugin(apps_plugin);

        for slug_str in ["alpha", "beta"] {
            let mut grants = BTreeMap::new();
            grants.insert("id".to_string(), serde_json::json!({}));
            grants.insert("apps".to_string(), serde_json::json!({ "slugs": ["*"] }));
            svc.publish(
                &auth_header("owner-token"),
                PublishRequest {
                    slug: Slug::try_from(slug_str).expect("slug"),
                    visibility: Visibility::Private,
                    grants,
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html".to_string(),
                        bytes: format!("<h1>{slug_str}</h1>").into_bytes(),
                    }],
                },
            )
            .await
            .expect("publish private");
        }
        (svc, members)
    }

    #[tokio::test]
    async fn member_scopes_isolate_private_artifacts() {
        let (svc, _members) = setup_scoped_service().await;
        let alpha = Slug::try_from("alpha").expect("slug");
        let beta = Slug::try_from("beta").expect("slug");
        let index = AssetPath::try_from("index.html").expect("path");
        let alpha_auth = auth_header("alpha-token");

        let ok = svc
            .serve(&alpha, &index, &alpha_auth, None)
            .await
            .expect("scoped member must access own private artifact");
        assert_eq!(ok.bytes, b"<h1>alpha</h1>");

        let forbidden_serve = svc
            .serve(&beta, &index, &alpha_auth, None)
            .await
            .expect_err("scoped member must get 403 on another client's private artifact");
        assert_eq!(forbidden_serve.status_code(), 403);

        let forbidden_plugin = svc
            .invoke_plugin(
                PluginCall {
                    slug: &beta,
                    plugin_id: "id",
                    method: "whoami",
                    body: b"{}",
                    caller: CallerKind::Viewer,
                },
                &alpha_auth,
                None,
            )
            .await
            .expect_err("scoped member must get 403 invoking plugin on another client's artifact");
        assert_eq!(forbidden_plugin.status_code(), 403);

        let apps_resp = svc
            .invoke_plugin(
                PluginCall {
                    slug: &alpha,
                    plugin_id: "apps",
                    method: "list",
                    body: b"{}",
                    caller: CallerKind::Viewer,
                },
                &alpha_auth,
                None,
            )
            .await
            .expect("apps list");
        let parsed: JsonValue = serde_json::from_slice(&apps_resp).expect("json");
        let visible_slugs: Vec<&str> = parsed
            .get("apps")
            .and_then(JsonValue::as_array)
            .expect("apps array")
            .iter()
            .filter_map(|app| app.get("slug").and_then(JsonValue::as_str))
            .collect();
        assert_eq!(visible_slugs, vec!["alpha"]);
    }

    #[tokio::test]
    async fn admin_and_wildcard_member_access_all_private_artifacts() {
        let (svc, _members) = setup_scoped_service().await;
        let alpha = Slug::try_from("alpha").expect("slug");
        let beta = Slug::try_from("beta").expect("slug");
        let index = AssetPath::try_from("index.html").expect("path");

        for token in ["co-admin-token", "wildcard-token"] {
            let hdrs = auth_header(token);
            for slug in [&alpha, &beta] {
                svc.serve(slug, &index, &hdrs, None)
                    .await
                    .expect("admin or wildcard member must access both private artifacts");
            }
        }
    }

    fn build_token_scoped_service() -> Twenty {
        use crate::{
            ChainedAuth, InMemoryDomainStore, InMemoryKvStore, InMemoryTokenStore,
            StaticDomainVerifier, TokenStoreAuth,
        };

        let tokens = Arc::new(InMemoryTokenStore::new());
        let signing = SecretString::new("test-signing-secret").expect("secret");
        let clock = Arc::new(FixedClock::new(1_700_000_000));
        let token_auth = TokenStoreAuth::new_with_clock(
            signing.clone(),
            Arc::clone(&tokens) as DynTokenStore,
            clock.clone(),
        );
        let static_auth = BearerAuth::new().with_token(
            SecretString::new("admin-token").expect("secret"),
            "alice@example.com",
        );

        Twenty::new(
            ServiceConfig::new("twenty.example", signing),
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(
                ChainedAuth::new()
                    .with_provider(static_auth)
                    .with_provider(token_auth),
            ),
            clock,
        )
        .expect("service")
        .with_tokens(tokens)
        .with_kv(Arc::new(InMemoryKvStore::new()))
        .with_domains(
            Arc::new(InMemoryDomainStore::new()),
            Arc::new(StaticDomainVerifier::default()),
        )
    }

    #[tokio::test]
    async fn scoped_owner_token_is_isolated_across_signed_delete_list_and_domains() {
        use crate::Domain;

        let svc = build_token_scoped_service();

        let admin = auth_header("admin-token");
        let slug_a = Slug::try_from("slug-a").expect("slug-a");
        let slug_b = Slug::try_from("slug-b").expect("slug-b");
        let index = AssetPath::try_from("index.html").expect("index");

        for slug in [&slug_a, &slug_b] {
            svc.publish(
                &admin,
                PublishRequest {
                    slug: slug.clone(),
                    visibility: Visibility::Signed {
                        expires_at: 1_800_000_000,
                    },
                    grants: BTreeMap::new(),
                    assets: vec![PublishAsset {
                        path: index.clone(),
                        content_type: "text/html".to_string(),
                        bytes: format!("<h1>{slug}</h1>").into_bytes(),
                    }],
                },
            )
            .await
            .expect("publish signed");
        }

        let domain_b = Domain::try_from("b.example.com").expect("domain");
        svc.request_domain(&admin, &slug_b, domain_b.clone())
            .await
            .expect("request domain for slug-b");

        let minted = svc
            .admin_create_token(&admin, "only-a", Some(vec!["slug-a".to_string()]), None)
            .await
            .expect("mint scoped token");
        let scoped = auth_header(&minted.token);

        // Allowed on slug-a; blocked on slug-b across serve, list, delete, sign, and domain ops
        svc.serve(&slug_a, &index, &scoped, None)
            .await
            .expect("scoped token may serve owned signed slug-a");

        assert_eq!(
            svc.serve(&slug_b, &index, &scoped, None)
                .await
                .expect_err("must not bypass signed visibility on slug-b")
                .status_code(),
            401
        );
        let listed = svc.list(&scoped).await.expect("list");
        let listed_slugs: Vec<&str> = listed.iter().map(|a| a.slug.as_str()).collect();
        assert_eq!(listed_slugs, vec!["slug-a"]);
        assert_eq!(
            svc.delete(&slug_b, &scoped)
                .await
                .expect_err("must not delete slug-b")
                .status_code(),
            403
        );
        assert_eq!(
            svc.admin_sign_artifact(&scoped, &slug_b, Some(60))
                .await
                .expect_err("must not sign slug-b")
                .status_code(),
            403
        );
        assert_eq!(
            svc.verify_domain(&scoped, &domain_b)
                .await
                .expect_err("must not verify domain on slug-b")
                .status_code(),
            403
        );
        assert_eq!(
            svc.delete_domain(&scoped, &domain_b)
                .await
                .expect_err("must not delete domain on slug-b")
                .status_code(),
            403
        );
    }

    #[tokio::test]
    async fn admin_put_collection_item_enforces_one_mib_cap() {
        use crate::InMemoryKvStore;

        let kv = Arc::new(InMemoryKvStore::new());
        let svc = Twenty::new(
            ServiceConfig::new(
                "twenty.example",
                SecretString::new("test-signing-secret").expect("secret"),
            ),
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(BearerAuth::new().with_token(
                SecretString::new("admin-token").expect("secret"),
                "alice@example.com",
            )),
            Arc::new(FixedClock::new(1_700_000_000)),
        )
        .expect("service")
        .with_kv(kv);

        let admin = auth_header("admin-token");
        let slug = Slug::try_from("acme").expect("slug");
        let oversized = serde_json::json!({ "blob": "x".repeat(1_048_577) });
        let err = svc
            .admin_put_collection_item(&admin, &slug, "notes", "big", &oversized)
            .await
            .expect_err("values over 1 MiB must be rejected");
        assert_eq!(err.status_code(), 413);
        assert!(matches!(err, Error::PayloadTooLarge { .. }));
    }

    #[tokio::test]
    async fn request_domain_rejects_root_host_and_its_subdomains() {
        use crate::{InMemoryDomainStore, StaticDomainVerifier};

        let svc = Twenty::new(
            ServiceConfig::new(
                "example.com",
                SecretString::new("test-signing-secret").expect("secret"),
            )
            .with_root_host("portal.example.org"),
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(BearerAuth::new().with_token(
                SecretString::new("admin-token").expect("secret"),
                "owner@example.com",
            )),
            Arc::new(FixedClock::new(1_700_000_000)),
        )
        .expect("service")
        .with_domains(
            Arc::new(InMemoryDomainStore::new()),
            Arc::new(StaticDomainVerifier::new()),
        );

        let admin = auth_header("admin-token");
        let slug = Slug::try_from("alpha").expect("slug");
        svc.publish(
            &admin,
            PublishRequest {
                slug: slug.clone(),
                visibility: Visibility::Public,
                grants: BTreeMap::new(),
                assets: vec![PublishAsset {
                    path: AssetPath::try_from("index.html").expect("path"),
                    content_type: "text/html".to_string(),
                    bytes: b"<h1>alpha</h1>".to_vec(),
                }],
            },
        )
        .await
        .expect("publish");

        for host in ["portal.example.org", "sub.portal.example.org"] {
            let domain = Domain::try_from(host).expect("domain");
            let err = svc
                .request_domain(&admin, &slug, domain)
                .await
                .expect_err("root host and subdomains must be rejected");
            assert_eq!(err.status_code(), 400);
        }
    }

    #[tokio::test]
    async fn removing_member_invalidates_unconsumed_oauth_code() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use sha2::{Digest, Sha256};

        use crate::{InMemoryMemberStore, InMemoryTokenStore, MemberStore};

        let members = Arc::new(InMemoryMemberStore::new());
        let tokens = Arc::new(InMemoryTokenStore::new());
        let admin_email = Email::try_from("admin@example.com").expect("admin email");
        let member_email = Email::try_from("member@example.com").expect("member email");
        members
            .add_member(&member_email, "member", &[], 1_700_000_000)
            .await
            .expect("add member");

        let svc = Twenty::new(
            ServiceConfig::new(
                "twenty.example",
                SecretString::new("test-signing-secret").expect("secret"),
            ),
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(
                BearerAuth::new()
                    .with_token(
                        SecretString::new("admin-token").expect("secret"),
                        "admin@example.com",
                    )
                    .with_token(
                        SecretString::new("member-token").expect("secret"),
                        "member@example.com",
                    ),
            ),
            Arc::new(FixedClock::new(1_700_000_000)),
        )
        .expect("service")
        .with_members(members, vec![admin_email])
        .with_tokens(tokens);

        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let redirect_uri = "http://127.0.0.1:41234/callback";
        let code = svc
            .oauth_create_code(
                &auth_header("member-token"),
                "twenty-cli",
                redirect_uri,
                &challenge,
            )
            .await
            .expect("create oauth code");

        let removed = svc
            .admin_remove_member(&auth_header("admin-token"), &member_email)
            .await
            .expect("remove member");
        assert!(removed);

        let err = svc
            .oauth_exchange_code(&code, verifier, redirect_uri, Some("twenty-cli"))
            .await
            .expect_err("removed member oauth code must not be exchangeable");
        assert_eq!(err.status_code(), 401);
    }
}
