use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use twenty_core::{Domain, SecretString, Slug};

const DEFAULT_ADDR: &str = "127.0.0.1:8787";
const DEFAULT_BASE_DOMAIN: &str = "localhost";
const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8787";
const DEFAULT_DATA_DIR: &str = "./.twenty-data";
pub const DEFAULT_S3_REGION: &str = "auto";

/// Self-hostable artifact server and publisher for `twenty`.
#[derive(Debug, Parser)]
#[command(name = "twenty", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Start the twenty HTTP server.
    Serve(Box<ServeArgs>),
    /// Publish a single file or directory to a twenty server.
    Push(PushArgs),
    /// Manage custom domains bound to artifacts.
    Domain(DomainArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StorageKind {
    Local,
    S3,
}

impl StorageKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::S3 => "s3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DbKind {
    Sqlite,
    #[value(name = "zero-db")]
    ZeroDb,
}

impl DbKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::ZeroDb => "zero-db",
        }
    }
}

#[derive(Debug, Clone, Parser)]
pub struct ServeArgs {
    /// Socket address to bind the HTTP server to.
    #[arg(long, env = "TWENTY_ADDR", default_value = DEFAULT_ADDR)]
    pub addr: String,

    /// Base domain for wildcard subdomain routing (e.g. share.example.com or localhost).
    #[arg(long, env = "TWENTY_BASE_DOMAIN", default_value = DEFAULT_BASE_DOMAIN)]
    pub base_domain: String,

    /// Public base URL used for magic-link verification URLs.
    #[arg(long, env = "TWENTY_BASE_URL", default_value = DEFAULT_BASE_URL)]
    pub base_url: String,

    /// Local data directory for SQLite database and local blob storage.
    #[arg(long, env = "TWENTY_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
    pub data_dir: PathBuf,

    /// Blob storage backend.
    #[arg(long, env = "TWENTY_STORAGE", value_enum, default_value_t = StorageKind::Local)]
    pub storage: StorageKind,

    /// Metadata and plugin database backend.
    #[arg(long, env = "TWENTY_DB", value_enum, default_value_t = DbKind::Sqlite)]
    pub db: DbKind,

    /// Bearer publish token (required unless --dev-token is set).
    #[arg(long, env = "TWENTY_TOKEN", hide_env_values = true)]
    pub token: Option<SecretString>,

    /// Allow starting with a development publish token when --token is unset.
    #[arg(long, env = "TWENTY_DEV_TOKEN", default_value_t = false)]
    pub dev_token: bool,

    /// HMAC signing secret for signed links and session cookies (required).
    #[arg(long, env = "TWENTY_SIGNING_SECRET", hide_env_values = true)]
    pub signing_secret: Option<SecretString>,

    /// Admin email address (repeatable or comma-separated via `TWENTY_ADMINS`).
    #[arg(long = "admin", env = "TWENTY_ADMINS", value_delimiter = ',')]
    pub admins: Vec<String>,

    /// S3-compatible endpoint URL (required when --storage s3).
    #[arg(long, env = "TWENTY_S3_ENDPOINT", hide_env_values = true)]
    pub s3_endpoint: Option<String>,

    /// S3 bucket name (required when --storage s3).
    #[arg(long, env = "TWENTY_S3_BUCKET", hide_env_values = true)]
    pub s3_bucket: Option<String>,

    /// S3 region name.
    #[arg(long, env = "TWENTY_S3_REGION", default_value = DEFAULT_S3_REGION)]
    pub s3_region: String,

    /// S3 access key ID (required when --storage s3).
    #[arg(long, env = "TWENTY_S3_ACCESS_KEY_ID", hide_env_values = true)]
    pub s3_access_key_id: Option<String>,

    /// S3 secret access key (required when --storage s3).
    #[arg(long, env = "TWENTY_S3_SECRET_ACCESS_KEY", hide_env_values = true)]
    pub s3_secret_access_key: Option<SecretString>,

    /// Optional S3 key prefix.
    #[arg(long, env = "TWENTY_S3_PREFIX", hide_env_values = true)]
    pub s3_prefix: Option<String>,

    /// Webhook mailer endpoint URL for production magic-link email delivery.
    #[arg(long, env = "TWENTY_MAILER_URL", hide_env_values = true)]
    pub mailer_url: Option<String>,

    /// Bearer token for the webhook mailer (required when --mailer-url is set).
    #[arg(long, env = "TWENTY_MAILER_TOKEN", hide_env_values = true)]
    pub mailer_token: Option<SecretString>,

    /// Sender email address for webhook mailer messages (required when --mailer-url is set).
    #[arg(long, env = "TWENTY_MAILER_FROM", hide_env_values = true)]
    pub mailer_from: Option<String>,

    /// Shared secret required in X-Twenty-Domain-Allow for /api/domains/allow.
    #[arg(long, env = "TWENTY_DOMAIN_ALLOW_SECRET", hide_env_values = true)]
    pub domain_allow_secret: Option<SecretString>,
}

#[derive(Debug, Clone, Args)]
pub struct ClientArgs {
    /// Twenty server base URL.
    #[arg(long, env = "TWENTY_SERVER", default_value = DEFAULT_BASE_URL)]
    pub server: String,

    /// Bearer publish token.
    #[arg(long, env = "TWENTY_TOKEN", hide_env_values = true)]
    pub token: Option<SecretString>,
}

#[derive(Debug, Clone, Parser)]
pub struct PushArgs {
    /// Path to a single file (uploaded as index.html) or directory to publish.
    pub path: PathBuf,

    #[command(flatten)]
    pub client: ClientArgs,

    /// Explicit artifact slug (defaults to sanitized file/directory name).
    #[arg(long)]
    pub slug: Option<Slug>,

    /// Publish with public visibility.
    #[arg(long, conflicts_with_all = ["private", "signed"])]
    pub public: bool,

    /// Publish with private visibility (default).
    #[arg(long, conflicts_with_all = ["public", "signed"])]
    pub private: bool,

    /// Publish with signed-link visibility expiring after the given number of seconds.
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(i64).range(1..),
        conflicts_with_all = ["public", "private"]
    )]
    pub signed: Option<i64>,

    /// Plugin capability grant in `plugin=json` form (repeatable).
    #[arg(long = "grant", value_name = "PLUGIN=JSON")]
    pub grants: Vec<String>,

    /// Print full JSON publish response to stdout instead of only the live URL.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DomainArgs {
    #[command(subcommand)]
    pub(crate) command: DomainCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub(crate) enum DomainCommand {
    /// Request a custom domain binding for an artifact and print DNS TXT setup instructions.
    Add(DomainAddArgs),
    /// Verify DNS TXT ownership proof for a pending custom domain.
    Verify(DomainTargetArgs),
    /// List custom domain bindings for an artifact.
    List(DomainListArgs),
    /// Remove a custom domain binding.
    Remove(DomainTargetArgs),
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DomainAddArgs {
    /// Target artifact slug.
    pub(crate) slug: Slug,

    /// Custom hostname to bind (e.g. docs.example.com).
    pub(crate) domain: Domain,

    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DomainListArgs {
    /// Target artifact slug.
    pub(crate) slug: Slug,

    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DomainTargetArgs {
    /// Custom hostname (e.g. docs.example.com).
    pub(crate) domain: Domain,

    #[command(flatten)]
    pub(crate) client: ClientArgs,
}
