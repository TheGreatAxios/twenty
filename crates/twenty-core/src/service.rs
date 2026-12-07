use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value as JsonValue;

use crate::crypto::{generate_domain_challenge_token, sign_slug, verify_signed_query};
use crate::traits::{
    DynAuth, DynBlobStore, DynClock, DynDomainStore, DynDomainVerifier, DynMetaStore, DynPlugin,
};
use crate::types::{
    Artifact, CallerKind, DomainBinding, DomainStatus, Error, PluginCall, PluginContext, Principal,
    PublishRequest, PublishResponse, ServeResponse, ServiceConfig, SignedQuery, Visibility,
};
use crate::validate::{
    grant_allows, validate_base_domain, validate_content_type, validate_grant_policy, AssetPath,
    BlobKey, Domain, Slug,
};

const PENDING_DOMAIN_TTL_SECS: i64 = 3_600;
const MAX_PLUGIN_METHOD_LEN: usize = 64;

pub struct Twenty {
    config: ServiceConfig,
    blobs: DynBlobStore,
    meta: DynMetaStore,
    auth: DynAuth,
    clock: DynClock,
    plugins: Vec<DynPlugin>,
    domains: Option<(DynDomainStore, DynDomainVerifier)>,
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
        Ok(Self {
            config,
            blobs,
            meta,
            auth,
            clock,
            plugins: Vec::new(),
            domains: None,
            domain_nonce: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn with_domains(mut self, store: DynDomainStore, verifier: DynDomainVerifier) -> Self {
        self.domains = Some((store, verifier));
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
                Ok(Some(principal))
            }
            Visibility::Signed { expires_at } => {
                let query = signed_query.ok_or_else(|| {
                    Error::Unauthorized("signed link query parameters required".to_string())
                })?;
                verify_signed_query(
                    &self.config.signing_secret,
                    &artifact.slug,
                    expires_at,
                    query,
                    now_unix,
                )?;
                self.auth.identify(headers).await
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

    pub async fn list(&self, headers: &[(String, String)]) -> Result<Vec<Artifact>, Error> {
        let principal = self.require_principal(headers, "list").await?;
        self.meta.list(Some(&principal.id)).await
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

        if binding.owner != principal.id {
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

        if binding.owner != principal.id {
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
}
