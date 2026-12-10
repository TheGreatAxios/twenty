#![forbid(unsafe_code)]

//! Cloudflare Workers and self-hosted `workerd` entrypoint for `twenty`.

pub mod artifact_do;
mod do_kv;
mod mailer;
mod r2;

use std::sync::Arc;

use axum::body::Body as AxumBody;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response as AxumResponse;
use tower_service::Service;
use twenty_core::http::{
    build_router, extract_normalized_host, is_admin_asset_path, normalize_host, HttpOptions,
    MagicLinkHandler,
};
use twenty_core::plugins::{
    AppsPlugin, DbPlugin, FsPlugin, IdPlugin, InvitesPlugin, SelfWritePlugin,
};
use twenty_core::{
    AllowlistSessionAuth, BearerAuth, BlobDomainStore, BlobMemberStore, BlobMetaStore, ChainedAuth,
    Clock, ConsoleMailer, DynAuth, DynBlobStore, DynClock, DynDomainStore, DynDomainVerifier,
    DynEmailAllowlist, DynKvStore, DynMemberStore, DynMetaStore, DynTokenStore, Email,
    EmailAllowlist, Error, MagicLinkConfig, MagicLinkManager, Principal, SecretString,
    SecurityHeadersPlugin, ServiceConfig, StaticAllowlist, TokenStoreAuth, Twenty,
    DEFAULT_SESSION_TTL_SECS, DEFAULT_TOKEN_TTL_SECS,
};
use worker::{event, Context, Date, Env, Error as WorkerError, HttpRequest, Result};

use crate::do_kv::{ArtifactDoKvStore, WorkerDohVerifier};
use crate::mailer::WorkerWebhookMailer;
use crate::r2::R2BlobStore;

const ARTIFACT_DO_BINDING: &str = "ARTIFACT_DO";
const ARTIFACTS_BUCKET_BINDING: &str = "ARTIFACTS";
const ASSETS_BINDING: &str = "ASSETS";
const DEFAULT_BASE_DOMAIN: &str = "localhost";
const ENV_ADMINS: &str = "TWENTY_ADMINS";
const ENV_BASE_DOMAIN: &str = "TWENTY_BASE_DOMAIN";
const ENV_BASE_URL: &str = "TWENTY_BASE_URL";
const ENV_DOMAIN_ALLOW_SECRET: &str = "TWENTY_DOMAIN_ALLOW_SECRET";
const ENV_MAILER_FROM: &str = "TWENTY_MAILER_FROM";
const ENV_MAILER_TOKEN: &str = "TWENTY_MAILER_TOKEN";
const ENV_MAILER_URL: &str = "TWENTY_MAILER_URL";
const ENV_ROOT_HOST: &str = "TWENTY_ROOT_HOST";
const ENV_SIGNING_SECRET: &str = "TWENTY_SIGNING_SECRET";
const ENV_TOKEN: &str = "TWENTY_TOKEN";
const WORKER_ONLY_PATH_PREFIXES: &[&str] = &["/api/", "/d/", "/_plugins/", "/client/"];
const WORKER_PRINCIPAL_ID: &str = "admin";

#[derive(Debug, Clone, Copy)]
struct WorkerClock;

impl Clock for WorkerClock {
    fn now_unix(&self) -> i64 {
        i64::try_from(Date::now().as_millis() / 1_000).unwrap_or(0)
    }
}

#[derive(Debug)]
struct AdminAndMemberAllowlist {
    admins: StaticAllowlist,
    members: BlobMemberStore,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl EmailAllowlist for AdminAndMemberAllowlist {
    async fn is_allowed(&self, email: &Email) -> std::result::Result<bool, Error> {
        if self.admins.is_allowed(email).await? {
            return Ok(true);
        }
        self.members.is_allowed(email).await
    }
}

fn read_secret_or_var(env: &Env, name: &str) -> Result<SecretString> {
    let raw = if let Ok(secret) = env.secret(name) {
        secret.to_string()
    } else {
        env.var(name)
            .map(|val| val.to_string())
            .map_err(|_| WorkerError::RustError(format!("missing required binding '{name}'")))?
    };
    SecretString::new(raw.trim()).map_err(|err| WorkerError::RustError(err.to_string()))
}

fn read_optional_secret_or_var(env: &Env, name: &str) -> Option<SecretString> {
    let raw = if let Ok(secret) = env.secret(name) {
        secret.to_string()
    } else {
        env.var(name).ok()?.to_string()
    };
    SecretString::new(raw.trim()).ok()
}

fn read_optional_var(env: &Env, name: &str) -> Option<String> {
    env.var(name)
        .ok()
        .map(|val| val.to_string())
        .filter(|val| !val.trim().is_empty())
}

fn parse_admins(env: &Env) -> Result<Vec<Email>> {
    let Some(raw) = read_optional_var(env, ENV_ADMINS) else {
        return Ok(Vec::new());
    };
    let mut admins = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let email = Email::try_from(trimmed)
            .map_err(|_| WorkerError::RustError(format!("invalid admin email '{trimmed}'")))?;
        if !admins.contains(&email) {
            admins.push(email);
        }
    }
    Ok(admins)
}

fn build_magic_link_handler(
    env: &Env,
    signing_secret: SecretString,
    base_url: String,
    allowlist: DynEmailAllowlist,
) -> Result<Arc<dyn MagicLinkHandler>> {
    let magic_config = MagicLinkConfig {
        signing_secret,
        base_url,
        token_ttl_secs: DEFAULT_TOKEN_TTL_SECS,
        session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
    };

    if let Some(mailer_url) = read_optional_var(env, ENV_MAILER_URL) {
        let mailer_token = read_secret_or_var(env, ENV_MAILER_TOKEN)?;
        let mailer_from = read_optional_var(env, ENV_MAILER_FROM).ok_or_else(|| {
            WorkerError::RustError(format!(
                "missing required binding '{ENV_MAILER_FROM}' when '{ENV_MAILER_URL}' is set"
            ))
        })?;
        let mailer = WorkerWebhookMailer::new(&mailer_url, mailer_token, mailer_from)
            .map_err(|err| WorkerError::RustError(err.to_string()))?;
        let manager = MagicLinkManager::new(magic_config, allowlist, mailer)
            .map_err(|err| WorkerError::RustError(err.to_string()))?;
        #[allow(clippy::arc_with_non_send_sync)]
        Ok(Arc::new(manager))
    } else {
        let manager = MagicLinkManager::new(magic_config, allowlist, ConsoleMailer::new())
            .map_err(|err| WorkerError::RustError(err.to_string()))?;
        #[allow(clippy::arc_with_non_send_sync)]
        Ok(Arc::new(manager))
    }
}

fn is_root_asset_host(host: &str, root_host: &str) -> bool {
    let root = normalize_host(root_host);
    if !root.is_empty() && (host == root || host == format!("www.{root}")) {
        return true;
    }
    host.strip_suffix(".workers.dev")
        .is_some_and(|prefix| !prefix.is_empty())
}

fn is_worker_only_path(path: &str) -> bool {
    path == "/healthz"
        || WORKER_ONLY_PATH_PREFIXES
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

fn collect_request_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        if let Ok(val_str) = value.to_str() {
            out.push((name.as_str().to_string(), val_str.to_string()));
        }
    }
    out
}

fn is_admin_principal(principal: &Principal, admins: &[Email]) -> bool {
    if !principal.allows_admin() {
        return false;
    }
    let normalized = principal.id.trim().to_ascii_lowercase();
    if admins.iter().any(|admin| admin.as_str() == normalized) {
        return true;
    }
    admins.is_empty() && normalized == WORKER_PRINCIPAL_ID
}

fn plain_text_response(status: StatusCode, body: &'static str) -> AxumResponse {
    let mut resp = AxumResponse::new(AxumBody::from(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp
}

async fn gate_admin_asset(req: &HttpRequest, env: &Env) -> Result<Option<AxumResponse>> {
    let token = read_secret_or_var(env, ENV_TOKEN)?;
    let signing_secret = read_secret_or_var(env, ENV_SIGNING_SECRET)?;
    let admins = parse_admins(env)?;
    let bucket = env.bucket(ARTIFACTS_BUCKET_BINDING)?;
    let do_ns = env.durable_object(ARTIFACT_DO_BINDING)?;

    #[allow(clippy::arc_with_non_send_sync)]
    let blobs: DynBlobStore = Arc::new(R2BlobStore::new(bucket));
    #[allow(clippy::arc_with_non_send_sync)]
    let tokens: DynTokenStore = Arc::new(ArtifactDoKvStore::new(do_ns));
    let member_store = BlobMemberStore::new(blobs);
    #[allow(clippy::arc_with_non_send_sync)]
    let allowlist: DynEmailAllowlist = Arc::new(AdminAndMemberAllowlist {
        admins: StaticAllowlist::new(admins.iter().cloned()),
        members: member_store,
    });
    #[allow(clippy::arc_with_non_send_sync)]
    let clock: DynClock = Arc::new(WorkerClock);

    let auth = build_worker_auth(token, signing_secret, &admins, allowlist, tokens, clock);
    let headers = collect_request_headers(req.headers());
    let principal = auth
        .identify(&headers)
        .await
        .map_err(|err| WorkerError::RustError(err.to_string()))?;

    match principal {
        None => Ok(Some(plain_text_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ))),
        Some(p) if !is_admin_principal(&p, &admins) => Ok(Some(plain_text_response(
            StatusCode::FORBIDDEN,
            "forbidden",
        ))),
        Some(_) => Ok(None),
    }
}

fn should_serve_static_asset(req: &HttpRequest, root_host: &str) -> bool {
    if is_worker_only_path(req.uri().path()) {
        return false;
    }
    extract_normalized_host(req.headers(), req.uri())
        .is_some_and(|host| is_root_asset_host(&host, root_host))
}

fn build_worker_auth(
    token: SecretString,
    signing_secret: SecretString,
    admins: &[Email],
    allowlist: DynEmailAllowlist,
    tokens: DynTokenStore,
    clock: DynClock,
) -> DynAuth {
    let owner_principal = admins.first().map_or_else(
        || WORKER_PRINCIPAL_ID.to_string(),
        |email| email.as_str().to_string(),
    );
    let bearer_auth = BearerAuth::new().with_token(token, owner_principal);
    let token_auth =
        TokenStoreAuth::new_with_clock(signing_secret.clone(), tokens, Arc::clone(&clock));
    let session_auth = AllowlistSessionAuth::new_with_clock(signing_secret, allowlist, clock);
    #[allow(clippy::arc_with_non_send_sync)]
    Arc::new(
        ChainedAuth::new()
            .with_provider(bearer_auth)
            .with_provider(token_auth)
            .with_provider(session_auth),
    )
}

fn build_worker_router(
    env: &Env,
    base_domain: String,
    root_host: Option<String>,
) -> Result<axum::Router> {
    let token = read_secret_or_var(env, ENV_TOKEN)?;
    let signing_secret = read_secret_or_var(env, ENV_SIGNING_SECRET)?;
    let domain_allow_secret = read_optional_secret_or_var(env, ENV_DOMAIN_ALLOW_SECRET);
    let admins = parse_admins(env)?;
    let effective_root_host = root_host.as_deref().unwrap_or(&base_domain);
    let base_url = read_optional_var(env, ENV_BASE_URL)
        .unwrap_or_else(|| format!("https://{effective_root_host}"));

    let bucket = env.bucket(ARTIFACTS_BUCKET_BINDING)?;
    let do_ns = env.durable_object(ARTIFACT_DO_BINDING)?;

    #[allow(clippy::arc_with_non_send_sync)]
    let blobs: DynBlobStore = Arc::new(R2BlobStore::new(bucket));
    #[allow(clippy::arc_with_non_send_sync)]
    let meta: DynMetaStore = Arc::new(BlobMetaStore::new(Arc::clone(&blobs)));
    #[allow(clippy::arc_with_non_send_sync)]
    let domains: DynDomainStore = Arc::new(BlobDomainStore::new(Arc::clone(&blobs)));
    #[allow(clippy::arc_with_non_send_sync)]
    let verifier: DynDomainVerifier = Arc::new(WorkerDohVerifier::new());
    let do_store = ArtifactDoKvStore::new(do_ns);
    #[allow(clippy::arc_with_non_send_sync)]
    let kv: DynKvStore = Arc::new(do_store.clone());
    #[allow(clippy::arc_with_non_send_sync)]
    let tokens: DynTokenStore = Arc::new(do_store);
    let member_store = BlobMemberStore::new(Arc::clone(&blobs));
    #[allow(clippy::arc_with_non_send_sync)]
    let members: DynMemberStore = Arc::new(member_store.clone());
    #[allow(clippy::arc_with_non_send_sync)]
    let allowlist: DynEmailAllowlist = Arc::new(AdminAndMemberAllowlist {
        admins: StaticAllowlist::new(admins.iter().cloned()),
        members: member_store,
    });
    #[allow(clippy::arc_with_non_send_sync)]
    let clock: DynClock = Arc::new(WorkerClock);

    let auth = build_worker_auth(
        token,
        signing_secret.clone(),
        &admins,
        Arc::clone(&allowlist),
        Arc::clone(&tokens),
        Arc::clone(&clock),
    );
    let magic_handler = build_magic_link_handler(env, signing_secret.clone(), base_url, allowlist)?;

    let mut config = ServiceConfig::new(base_domain.clone(), signing_secret);
    if let Some(root) = root_host {
        config = config.with_root_host(root);
    }
    #[allow(clippy::arc_with_non_send_sync)]
    let sec_plugin = Arc::new(SecurityHeadersPlugin::new());
    #[allow(clippy::arc_with_non_send_sync)]
    let id_plugin = Arc::new(IdPlugin::new());
    #[allow(clippy::arc_with_non_send_sync)]
    let fs_plugin = Arc::new(FsPlugin::new(Arc::clone(&blobs)));
    #[allow(clippy::arc_with_non_send_sync)]
    let self_plugin = Arc::new(SelfWritePlugin::new_with_clock(
        Arc::clone(&blobs),
        Arc::clone(&clock),
    ));
    #[allow(clippy::arc_with_non_send_sync)]
    let db_plugin = Arc::new(DbPlugin::new(Arc::clone(&kv)));
    #[allow(clippy::arc_with_non_send_sync)]
    let apps_plugin = Arc::new(
        AppsPlugin::new(Arc::clone(&meta), Arc::clone(&kv), base_domain)
            .with_members(Arc::clone(&members), admins.clone()),
    );
    #[allow(clippy::arc_with_non_send_sync)]
    let invites_plugin = Arc::new(
        InvitesPlugin::new_with_clock(Arc::clone(&members), admins.clone(), Arc::clone(&clock))
            .with_tokens(Arc::clone(&tokens)),
    );

    let service = Twenty::new(config, blobs, meta, auth, clock)
        .map_err(|err| WorkerError::RustError(err.to_string()))?
        .with_domains(domains, verifier)
        .with_kv(kv)
        .with_members(members, admins)
        .with_tokens(tokens)
        .with_plugin(sec_plugin)
        .with_plugin(id_plugin)
        .with_plugin(fs_plugin)
        .with_plugin(self_plugin)
        .with_plugin(db_plugin)
        .with_plugin(apps_plugin)
        .with_plugin(invites_plugin);

    let mut opts = HttpOptions::new().with_magic_link_handler(magic_handler);
    if let Some(secret) = domain_allow_secret {
        opts = opts.with_domain_allow_secret(secret);
    }
    #[allow(clippy::arc_with_non_send_sync)]
    let service = Arc::new(service);
    Ok(build_router(service, opts))
}

#[event(fetch)]
async fn fetch(req: HttpRequest, env: Env, _ctx: Context) -> Result<AxumResponse> {
    console_error_panic_hook::set_once();

    let base_domain =
        read_optional_var(&env, ENV_BASE_DOMAIN).unwrap_or_else(|| DEFAULT_BASE_DOMAIN.to_string());
    let root_host = read_optional_var(&env, ENV_ROOT_HOST);
    let effective_root_host = root_host.as_deref().unwrap_or(&base_domain);

    if should_serve_static_asset(&req, effective_root_host) {
        let Ok(is_admin_asset) = is_admin_asset_path(req.uri().path()) else {
            return Ok(plain_text_response(
                StatusCode::BAD_REQUEST,
                "invalid asset path",
            ));
        };
        if is_admin_asset {
            if let Some(rejection) = gate_admin_asset(&req, &env).await? {
                return Ok(rejection);
            }
        }
        if let Ok(assets) = env.assets(ASSETS_BINDING) {
            let mut resp = assets.fetch_request(req).await?.map(AxumBody::new);
            if is_admin_asset {
                resp.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                );
            }
            return Ok(resp);
        }
    }

    let mut router = build_worker_router(&env, base_domain, root_host)?;
    let axum_req = req.map(AxumBody::new);
    router
        .call(axum_req)
        .await
        .map_err(|infallible| match infallible {})
}
