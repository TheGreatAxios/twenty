#![forbid(unsafe_code)]

//! Cloudflare Workers and self-hosted `workerd` entrypoint for `twenty`.

pub mod artifact_do;
mod do_kv;
mod mailer;
mod r2;

use std::sync::Arc;

use axum::body::Body as AxumBody;
use axum::response::Response as AxumResponse;
use tower_service::Service;
use twenty_core::http::{
    build_router, extract_normalized_host, normalize_host, HttpOptions, MagicLinkHandler,
};
use twenty_core::plugins::{
    AppsPlugin, DbPlugin, FsPlugin, IdPlugin, InvitesPlugin, SelfWritePlugin,
};
use twenty_core::{
    AllowlistSessionAuth, BearerAuth, BlobDomainStore, BlobMemberStore, BlobMetaStore, ChainedAuth,
    Clock, ConsoleMailer, DynAuth, DynBlobStore, DynClock, DynDomainStore, DynDomainVerifier,
    DynEmailAllowlist, DynKvStore, DynMemberStore, DynMetaStore, Email, EmailAllowlist, Error,
    MagicLinkConfig, MagicLinkManager, SecretString, SecurityHeadersPlugin, ServiceConfig,
    StaticAllowlist, Twenty, DEFAULT_SESSION_TTL_SECS, DEFAULT_TOKEN_TTL_SECS,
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

fn is_root_asset_host(host: &str, base_domain: &str) -> bool {
    let base = normalize_host(base_domain);
    if !base.is_empty() && (host == base || host == format!("www.{base}")) {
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

fn should_serve_static_asset(req: &HttpRequest, base_domain: &str) -> bool {
    if is_worker_only_path(req.uri().path()) {
        return false;
    }
    extract_normalized_host(req.headers(), req.uri())
        .is_some_and(|host| is_root_asset_host(&host, base_domain))
}

fn build_worker_router(env: &Env, base_domain: String) -> Result<axum::Router> {
    let token = read_secret_or_var(env, ENV_TOKEN)?;
    let signing_secret = read_secret_or_var(env, ENV_SIGNING_SECRET)?;
    let domain_allow_secret = read_optional_secret_or_var(env, ENV_DOMAIN_ALLOW_SECRET);
    let admins = parse_admins(env)?;
    let base_url =
        read_optional_var(env, ENV_BASE_URL).unwrap_or_else(|| format!("https://{base_domain}"));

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
    #[allow(clippy::arc_with_non_send_sync)]
    let kv: DynKvStore = Arc::new(ArtifactDoKvStore::new(do_ns));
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

    let owner_principal = admins.first().map_or_else(
        || WORKER_PRINCIPAL_ID.to_string(),
        |email| email.as_str().to_string(),
    );
    let bearer_auth = BearerAuth::new().with_token(token, owner_principal);
    let session_auth = AllowlistSessionAuth::new_with_clock(
        signing_secret.clone(),
        Arc::clone(&allowlist),
        Arc::clone(&clock),
    );
    #[allow(clippy::arc_with_non_send_sync)]
    let auth: DynAuth = Arc::new(
        ChainedAuth::new()
            .with_provider(bearer_auth)
            .with_provider(session_auth),
    );

    let magic_handler = build_magic_link_handler(env, signing_secret.clone(), base_url, allowlist)?;

    let config = ServiceConfig::new(base_domain.clone(), signing_secret);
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
    let apps_plugin = Arc::new(AppsPlugin::new(Arc::clone(&meta), kv, base_domain));
    #[allow(clippy::arc_with_non_send_sync)]
    let invites_plugin = Arc::new(InvitesPlugin::new_with_clock(
        members,
        admins,
        Arc::clone(&clock),
    ));

    let service = Twenty::new(config, blobs, meta, auth, clock)
        .map_err(|err| WorkerError::RustError(err.to_string()))?
        .with_domains(domains, verifier)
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

    if should_serve_static_asset(&req, &base_domain) {
        if let Ok(assets) = env.assets(ASSETS_BINDING) {
            let resp = assets.fetch_request(req).await?;
            return Ok(resp.map(AxumBody::new));
        }
    }

    let mut router = build_worker_router(&env, base_domain)?;
    let axum_req = req.map(AxumBody::new);
    router
        .call(axum_req)
        .await
        .map_err(|infallible| match infallible {})
}
