#![forbid(unsafe_code)]

//! Cloudflare Workers runtime entrypoint for `twenty`.

pub mod artifact_do;
mod do_state;
mod mailer;
mod r2;

use std::sync::Arc;

use axum::body::Body as AxumBody;
use axum::response::Response as AxumResponse;
use tower_service::Service;
use twenty_core::{
    build_router, extract_normalized_host, normalize_host, ClockFn, DynAssetStore, DynStateStore,
    Email, HttpOptions, MagicLinkConfig, SecretString, ServiceConfig, Twenty,
    DEFAULT_SESSION_TTL_SECS, DEFAULT_TOKEN_TTL_SECS,
};
use worker::{event, Context, Date, Env, Error as WorkerError, HttpRequest, Result};

use crate::do_state::DoStateStore;
use crate::mailer::build_webhook_mailer;
use crate::r2::R2AssetStore;

const ARTIFACT_DO_BINDING: &str = "ARTIFACT_DO";
const ARTIFACTS_BUCKET_BINDING: &str = "ARTIFACTS";
const ASSETS_BINDING: &str = "ASSETS";
const DEFAULT_BASE_DOMAIN: &str = "localhost";
const ENV_ADMINS: &str = "TWENTY_ADMINS";
const ENV_BASE_DOMAIN: &str = "TWENTY_BASE_DOMAIN";
const ENV_BASE_URL: &str = "TWENTY_BASE_URL";
const ENV_MAILER_FROM: &str = "TWENTY_MAILER_FROM";
const ENV_MAILER_TOKEN: &str = "TWENTY_MAILER_TOKEN";
const ENV_MAILER_URL: &str = "TWENTY_MAILER_URL";
const ENV_ROOT_HOST: &str = "TWENTY_ROOT_HOST";
const ENV_SIGNING_SECRET: &str = "TWENTY_SIGNING_SECRET";
const ENV_TOKEN: &str = "TWENTY_TOKEN";
const WORKER_PRINCIPAL_ID: &str = "admin";

fn worker_clock() -> ClockFn {
    #[allow(clippy::arc_with_non_send_sync)]
    Arc::new(|| i64::try_from(Date::now().as_millis() / 1_000).unwrap_or(0))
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

fn is_root_asset_host(host: &str, root_host: &str) -> bool {
    let root = normalize_host(root_host);
    if !root.is_empty() && (host == root || host == format!("www.{root}")) {
        return true;
    }
    host.strip_suffix(".workers.dev")
        .is_some_and(|prefix| !prefix.is_empty())
}

fn should_serve_static_asset(req: &HttpRequest, root_host: &str) -> bool {
    let path = req.uri().path();
    if path == "/healthz" || path.starts_with("/api/") {
        return false;
    }
    extract_normalized_host(req.headers(), req.uri())
        .is_some_and(|host| is_root_asset_host(&host, root_host))
}

fn build_worker_router(
    env: &Env,
    base_domain: String,
    root_host: Option<String>,
) -> Result<axum::Router> {
    let token = read_secret_or_var(env, ENV_TOKEN)?;
    let signing_secret = read_secret_or_var(env, ENV_SIGNING_SECRET)?;
    let admins = parse_admins(env)?;
    let effective_root_host = root_host.as_deref().unwrap_or(&base_domain);
    let base_url = read_optional_var(env, ENV_BASE_URL)
        .unwrap_or_else(|| format!("https://{effective_root_host}"));

    let bucket = env.bucket(ARTIFACTS_BUCKET_BINDING)?;
    let legacy_bucket = env.bucket(ARTIFACTS_BUCKET_BINDING)?;
    let do_ns = env.durable_object(ARTIFACT_DO_BINDING)?;

    #[allow(clippy::arc_with_non_send_sync)]
    let assets: DynAssetStore = Arc::new(R2AssetStore::new(bucket));
    #[allow(clippy::arc_with_non_send_sync)]
    let state: DynStateStore = Arc::new(DoStateStore::new(do_ns, legacy_bucket));

    let owner_principal = admins.first().map_or_else(
        || WORKER_PRINCIPAL_ID.to_string(),
        |email| email.as_str().to_string(),
    );

    let mut config = ServiceConfig::new(base_domain, signing_secret.clone());
    if let Some(root) = root_host {
        config = config.with_root_host(root);
    }

    let service = Twenty::new(config, assets, state, worker_clock())
        .map_err(|err| WorkerError::RustError(err.to_string()))?
        .with_admins(admins)
        .with_static_token(token, owner_principal);

    let mut opts = HttpOptions::new().with_magic_link(MagicLinkConfig {
        signing_secret,
        base_url,
        token_ttl_secs: DEFAULT_TOKEN_TTL_SECS,
        session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
    });

    if let Some(mailer_url) = read_optional_var(env, ENV_MAILER_URL) {
        let mailer_token = read_secret_or_var(env, ENV_MAILER_TOKEN)?;
        let mailer_from = read_optional_var(env, ENV_MAILER_FROM).ok_or_else(|| {
            WorkerError::RustError(format!(
                "missing required binding '{ENV_MAILER_FROM}' when '{ENV_MAILER_URL}' is set"
            ))
        })?;
        let mailer = build_webhook_mailer(&mailer_url, mailer_token, mailer_from)
            .map_err(|err| WorkerError::RustError(err.to_string()))?;
        opts = opts.with_mailer(mailer);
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
        if let Ok(assets) = env.assets(ASSETS_BINDING) {
            return Ok(assets.fetch_request(req).await?.map(AxumBody::new));
        }
    }

    let mut router = build_worker_router(&env, base_domain, root_host)?;
    let axum_req = req.map(AxumBody::new);
    router
        .call(axum_req)
        .await
        .map_err(|infallible| match infallible {})
}
