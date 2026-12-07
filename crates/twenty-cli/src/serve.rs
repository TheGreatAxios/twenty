use std::fs;
use std::sync::Arc;

use axum::Router;
use tokio::net::TcpListener;
use twenty_core::http::{build_router, DynMagicLinkHandler, HttpOptions, MagicLinkHandler};
use twenty_core::plugins::{
    AppsPlugin, DbPlugin, FsPlugin, IdPlugin, InvitesPlugin, SelfWritePlugin,
};
use twenty_core::{
    BearerAuth, BlobMetaStore, Clock, DynBlobStore, DynDomainStore, DynKvStore, DynMemberStore,
    DynMetaStore, Email, Error, Mailer, MemberStore, Principal, SecretString,
    SecurityHeadersPlugin, ServiceConfig, SystemClock, Twenty,
};

use crate::adapters::http_util::{DEFAULT_CONNECT_TIMEOUT_SECS, DEFAULT_REQUEST_TIMEOUT_SECS};
use crate::adapters::{
    AllowlistSessionAuth, ChainedAuth, ConsoleMailer, DohDomainVerifier, EmailAllowlist,
    LocalFsBlobStore, MagicLinkConfig, MagicLinkManager, S3BlobStore, S3Config, SqliteStore,
    StaticAllowlist, WebhookMailer, DEFAULT_MAX_READ_BYTES, DEFAULT_SESSION_TTL_SECS,
    DEFAULT_TOKEN_TTL_SECS,
};
use crate::cli::{DbKind, ServeArgs, StorageKind};

const DEFAULT_OWNER_PRINCIPAL: &str = "owner@local";
const DEV_PUBLISH_TOKEN: &str = "dev-token";

struct MagicLinkHandlerAdapter<M> {
    manager: MagicLinkManager<M>,
}

#[async_trait::async_trait]
impl<M> MagicLinkHandler for MagicLinkHandlerAdapter<M>
where
    M: Mailer + Send + Sync,
{
    async fn request_link(&self, email: &Email, now_unix: i64) -> Result<(), Error> {
        self.manager.send_magic_link(email, now_unix).await
    }

    async fn verify_token(&self, token: &str, now_unix: i64) -> Result<(Principal, String), Error> {
        self.manager.verify_and_issue_session(token, now_unix).await
    }
}

/// Non-secret summary of a constructed twenty server.
#[derive(Debug, Clone)]
pub struct ServerSummary {
    pub base_domain: String,
    pub base_url: String,
    pub storage: StorageKind,
    pub db: DbKind,
    pub mailer: &'static str,
    pub plugins: Vec<&'static str>,
    pub admin_count: usize,
    pub using_dev_token: bool,
}

/// Built `axum::Router` paired with its non-secret startup summary.
#[derive(Debug)]
pub struct BuiltServer {
    pub router: Router,
    pub summary: ServerSummary,
}

/// Builds the complete `axum::Router` from CLI arguments and environment configuration.
pub async fn build_app(args: &ServeArgs) -> Result<BuiltServer, Error> {
    let base_domain = args.base_domain.trim().to_string();
    if base_domain.is_empty() {
        return Err(Error::InvalidConfig(
            "--base-domain must not be empty".to_string(),
        ));
    }

    let base_url = args.base_url.trim().trim_end_matches('/').to_string();
    if base_url.is_empty() {
        return Err(Error::InvalidConfig(
            "--base-url must not be empty".to_string(),
        ));
    }

    let signing_secret = trim_secret(args.signing_secret.as_ref()).ok_or_else(|| {
        Error::InvalidConfig(
            "missing signing secret: set --signing-secret or TWENTY_SIGNING_SECRET".to_string(),
        )
    })?;

    let (publish_token, using_dev_token) = match trim_secret(args.token.as_ref()) {
        Some(token) => (token, false),
        None if args.dev_token => (SecretString::new(DEV_PUBLISH_TOKEN)?, true),
        None => {
            return Err(Error::InvalidConfig(
                "missing publish token: set --token / TWENTY_TOKEN or pass --dev-token".to_string(),
            ));
        }
    };

    let admins = normalize_admins(&args.admins)?;
    let owner_principal = admins.first().map_or_else(
        || DEFAULT_OWNER_PRINCIPAL.to_string(),
        |email| email.as_str().to_string(),
    );

    let blobs = build_blob_store(args)?;
    let clock = Arc::new(SystemClock);
    let backend = build_persistence_backend(args, &blobs, &admins, clock.now_unix()).await?;
    let allowlist = backend.allowlist();

    let bearer_auth = BearerAuth::new().with_token(publish_token, owner_principal);
    let session_auth = AllowlistSessionAuth::new(signing_secret.clone(), Arc::clone(&allowlist));
    let auth = ChainedAuth::new()
        .with_provider(bearer_auth)
        .with_provider(session_auth);

    let service_config = ServiceConfig::new(base_domain.clone(), signing_secret.clone());
    let service = Twenty::new(
        service_config,
        Arc::clone(&blobs),
        backend.meta(),
        Arc::new(auth),
        clock,
    )?
    .with_plugin(Arc::new(SecurityHeadersPlugin::new()))
    .with_plugin(Arc::new(IdPlugin::new()))
    .with_plugin(Arc::new(FsPlugin::new(Arc::clone(&blobs))))
    .with_plugin(Arc::new(SelfWritePlugin::new(Arc::clone(&blobs))));

    let mut plugins = vec!["security-headers", "id", "fs", "self"];
    let service = attach_db_plugins(service, &backend, &base_domain, &admins, &mut plugins)?;

    let (magic_handler, mailer_kind) =
        build_magic_link_handler(args, signing_secret, &base_url, allowlist)?;

    let mut opts = HttpOptions::new().with_magic_link_handler(magic_handler);
    if let Some(secret) = trim_secret(args.domain_allow_secret.as_ref()) {
        opts = opts.with_domain_allow_secret(secret);
    }
    let router = build_router(Arc::new(service), opts);

    let summary = ServerSummary {
        base_domain,
        base_url,
        storage: args.storage,
        db: args.db,
        mailer: mailer_kind,
        plugins,
        admin_count: admins.len(),
        using_dev_token,
    };

    Ok(BuiltServer { router, summary })
}

enum PersistenceBackend {
    Sqlite(Arc<SqliteStore>),
    ZeroDb {
        meta: DynMetaStore,
        allowlist: Arc<dyn EmailAllowlist>,
    },
}

impl PersistenceBackend {
    fn meta(&self) -> DynMetaStore {
        match self {
            Self::Sqlite(sqlite) => sqlite.clone(),
            Self::ZeroDb { meta, .. } => Arc::clone(meta),
        }
    }

    fn allowlist(&self) -> Arc<dyn EmailAllowlist> {
        match self {
            Self::Sqlite(sqlite) => sqlite.clone(),
            Self::ZeroDb { allowlist, .. } => Arc::clone(allowlist),
        }
    }
}

async fn build_persistence_backend(
    args: &ServeArgs,
    blobs: &DynBlobStore,
    admins: &[Email],
    now: i64,
) -> Result<PersistenceBackend, Error> {
    match args.db {
        DbKind::Sqlite => {
            fs::create_dir_all(&args.data_dir).map_err(|err| {
                Error::Storage(format!(
                    "failed to create data directory '{}': {err}",
                    args.data_dir.display()
                ))
            })?;
            let db_path = args.data_dir.join("twenty.db");
            let sqlite = Arc::new(SqliteStore::open(&db_path)?);
            for admin in admins {
                sqlite.add_member(admin, "admin", &[], now).await?;
            }
            Ok(PersistenceBackend::Sqlite(sqlite))
        }
        DbKind::ZeroDb => {
            let meta: DynMetaStore = Arc::new(BlobMetaStore::new(Arc::clone(blobs)));
            let allowlist: Arc<dyn EmailAllowlist> =
                Arc::new(StaticAllowlist::new(admins.iter().cloned()));
            Ok(PersistenceBackend::ZeroDb { meta, allowlist })
        }
    }
}

fn attach_db_plugins(
    mut service: Twenty,
    backend: &PersistenceBackend,
    base_domain: &str,
    admins: &[Email],
    plugins: &mut Vec<&'static str>,
) -> Result<Twenty, Error> {
    match backend {
        PersistenceBackend::Sqlite(sqlite_arc) => {
            let meta: DynMetaStore = sqlite_arc.clone();
            let domain_store: DynDomainStore = sqlite_arc.clone();
            let kv_store: DynKvStore = sqlite_arc.clone();
            let member_store: DynMemberStore = sqlite_arc.clone();
            let domain_verifier = Arc::new(DohDomainVerifier::new()?);
            service = service
                .with_domains(domain_store, domain_verifier)
                .with_plugin(Arc::new(DbPlugin::new(Arc::clone(&kv_store))))
                .with_plugin(Arc::new(AppsPlugin::new(
                    meta,
                    Arc::clone(&kv_store),
                    base_domain,
                )))
                .with_plugin(Arc::new(InvitesPlugin::new(member_store, admins.to_vec())));
            plugins.push("db");
            plugins.push("apps");
            plugins.push("invites");
            Ok(service)
        }
        PersistenceBackend::ZeroDb { .. } => Ok(service),
    }
}

/// Starts the HTTP server and runs until Ctrl+C.
pub(crate) async fn run_serve(args: ServeArgs) -> Result<(), Error> {
    let built = build_app(&args).await?;
    let listener = TcpListener::bind(&args.addr).await.map_err(|err| {
        Error::Storage(format!("failed to bind listener on '{}': {err}", args.addr))
    })?;
    let local_addr = listener
        .local_addr()
        .map_err(|err| Error::Storage(format!("failed to read listener address: {err}")))?;

    eprintln!("twenty server listening on http://{local_addr}");
    eprintln!(
        "  base_domain={} base_url={}",
        built.summary.base_domain, built.summary.base_url
    );
    eprintln!(
        "  storage={} db={} mailer={} admins={}",
        built.summary.storage.as_str(),
        built.summary.db.as_str(),
        built.summary.mailer,
        built.summary.admin_count
    );
    eprintln!("  plugins=[{}]", built.summary.plugins.join(", "));
    if built.summary.using_dev_token {
        eprintln!("  warning: running with --dev-token (development mode only)");
    }

    axum::serve(listener, built.router)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|err| Error::Storage(format!("HTTP server exited with error: {err}")))
}

fn build_blob_store(args: &ServeArgs) -> Result<DynBlobStore, Error> {
    match args.storage {
        StorageKind::Local => {
            let blobs_dir = args.data_dir.join("blobs");
            Ok(Arc::new(LocalFsBlobStore::new(blobs_dir)?))
        }
        StorageKind::S3 => {
            let endpoint = trim_required(
                args.s3_endpoint.as_deref(),
                "--s3-endpoint / TWENTY_S3_ENDPOINT",
            )?;
            let bucket =
                trim_required(args.s3_bucket.as_deref(), "--s3-bucket / TWENTY_S3_BUCKET")?;
            let region = args.s3_region.trim().to_string();
            let access_key_id = trim_required(
                args.s3_access_key_id.as_deref(),
                "--s3-access-key-id / TWENTY_S3_ACCESS_KEY_ID",
            )?;
            let secret_access_key =
                trim_secret(args.s3_secret_access_key.as_ref()).ok_or_else(|| {
                    Error::InvalidConfig(
                        "missing required --s3-secret-access-key / TWENTY_S3_SECRET_ACCESS_KEY"
                            .to_string(),
                    )
                })?;
            let prefix = trim_optional(args.s3_prefix.as_deref());

            let config = S3Config {
                endpoint,
                bucket,
                region,
                access_key_id,
                secret_access_key,
                prefix,
                connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
                request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
                max_read_bytes: DEFAULT_MAX_READ_BYTES,
            };
            Ok(Arc::new(S3BlobStore::new(config)?))
        }
    }
}

fn build_magic_link_handler(
    args: &ServeArgs,
    signing_secret: SecretString,
    base_url: &str,
    allowlist: Arc<dyn EmailAllowlist>,
) -> Result<(DynMagicLinkHandler, &'static str), Error> {
    let config = MagicLinkConfig {
        signing_secret,
        base_url: base_url.to_string(),
        token_ttl_secs: DEFAULT_TOKEN_TTL_SECS,
        session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
    };

    if let Some(url) = trim_optional(args.mailer_url.as_deref()) {
        let token = trim_secret(args.mailer_token.as_ref()).ok_or_else(|| {
            Error::InvalidConfig(
                "missing required --mailer-token / TWENTY_MAILER_TOKEN when --mailer-url is set"
                    .to_string(),
            )
        })?;
        let from = trim_required(
            args.mailer_from.as_deref(),
            "--mailer-from / TWENTY_MAILER_FROM",
        )?;
        let mailer = WebhookMailer::new(&url, token, from)?;
        let manager = MagicLinkManager::new(config, allowlist, mailer)?;
        let handler: DynMagicLinkHandler = Arc::new(MagicLinkHandlerAdapter { manager });
        Ok((handler, "webhook"))
    } else {
        let manager = MagicLinkManager::new(config, allowlist, ConsoleMailer::new())?;
        let handler: DynMagicLinkHandler = Arc::new(MagicLinkHandlerAdapter { manager });
        Ok((handler, "console"))
    }
}

fn normalize_admins(raw_admins: &[String]) -> Result<Vec<Email>, Error> {
    let mut out = Vec::new();
    for entry in raw_admins {
        if entry.trim().is_empty() {
            continue;
        }
        let email = Email::try_from(entry.as_str())
            .map_err(|_| Error::InvalidConfig(format!("invalid admin email '{}'", entry.trim())))?;
        if !out.contains(&email) {
            out.push(email);
        }
    }
    Ok(out)
}

fn trim_secret(value: Option<&SecretString>) -> Option<SecretString> {
    value.and_then(|s| SecretString::new(s.as_str().trim()).ok())
}

fn trim_optional(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .map(str::to_string)
}

fn trim_required(value: Option<&str>, flag_name: &str) -> Result<String, Error> {
    trim_optional(value)
        .ok_or_else(|| Error::InvalidConfig(format!("missing required {flag_name}")))
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
