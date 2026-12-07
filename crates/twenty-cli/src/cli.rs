use std::fmt;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use twenty_core::{Domain, SecretString, Slug};

const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8787";
const DEFAULT_DATA_DIR: &str = ".twenty-data";
const DEFAULT_DEV_SIGNING_SECRET: &str = "dev-signing-secret";
const DEFAULT_DEV_TOKEN: &str = "dev-token";
const DEFAULT_PORT: u16 = 8787;
const DEFAULT_WRANGLER_CONFIG: &str = "deploy/cloudflare/wrangler.toml";

/// CLI publisher and local workerd dev runner for `twenty`.
#[derive(Debug, Parser)]
#[command(name = "twenty", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Start a local workerd dev server via wrangler.
    Dev(DevArgs),
    /// Publish a single file or directory to a twenty server.
    Push(PushArgs),
    /// Manage custom domains bound to artifacts.
    Domain(DomainArgs),
}

#[derive(Clone, Parser)]
pub struct DevArgs {
    /// Local port to bind wrangler dev to.
    #[arg(long, env = "TWENTY_PORT", default_value_t = DEFAULT_PORT)]
    pub port: u16,

    /// Path to wrangler.toml configuration file.
    #[arg(long, env = "TWENTY_WRANGLER_CONFIG", default_value = DEFAULT_WRANGLER_CONFIG)]
    pub config: PathBuf,

    /// Directory for persisted local workerd state.
    #[arg(long, env = "TWENTY_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
    pub persist_to: PathBuf,

    /// Bearer publish token passed to workerd.
    #[arg(
        long,
        env = "TWENTY_TOKEN",
        default_value = DEFAULT_DEV_TOKEN,
        hide_env_values = true
    )]
    pub token: String,

    /// HMAC signing secret passed to workerd.
    #[arg(
        long,
        env = "TWENTY_SIGNING_SECRET",
        default_value = DEFAULT_DEV_SIGNING_SECRET,
        hide_env_values = true
    )]
    pub signing_secret: String,

    /// Admin email address (repeatable or comma-separated via `TWENTY_ADMINS`).
    #[arg(long = "admin", env = "TWENTY_ADMINS", value_delimiter = ',')]
    pub admins: Vec<String>,
}

impl fmt::Debug for DevArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevArgs")
            .field("port", &self.port)
            .field("config", &self.config)
            .field("persist_to", &self.persist_to)
            .field("token", &"[REDACTED]")
            .field("signing_secret", &"[REDACTED]")
            .field("admins", &self.admins)
            .finish()
    }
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
