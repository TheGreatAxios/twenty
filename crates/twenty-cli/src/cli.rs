use std::fmt;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use squelch::SquelchArgs;
use twenty_core::{Domain, SecretString, Slug};

const DEFAULT_DATA_DIR: &str = ".twenty-data";
const DEFAULT_DEV_SIGNING_SECRET: &str = "dev-signing-secret";
const DEFAULT_DEV_TOKEN: &str = "dev-token";
const DEFAULT_PORT: u16 = 8787;
const DEFAULT_WRANGLER_CONFIG: &str = "deploy/cloudflare/wrangler.toml";

/// CLI publisher and local workerd dev runner for `twenty`.
#[derive(Debug, Parser)]
#[command(name = "twenty", version, about)]
pub struct Cli {
    #[command(flatten)]
    pub squelch: SquelchArgs,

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
    /// Authenticate with a twenty server via browser OAuth PKCE flow.
    Login(LoginArgs),
    /// Remove stored credentials for a twenty server.
    Logout(LogoutArgs),
    /// Show the currently authenticated principal and scopes.
    Whoami(WhoamiArgs),
    /// Manage revocable API tokens.
    Token(TokenArgs),
    /// List published artifacts visible to the current account.
    List(ListArgs),
    /// Delete a published artifact by slug.
    Delete(DeleteArgs),
    /// Mint a signed share link for an artifact.
    Sign(SignArgs),
    /// Inspect or mutate an artifact's plugin database collections.
    Db(DbArgs),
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
    /// Twenty server base URL (defaults to logged-in server or `<http://127.0.0.1:8787>`).
    #[arg(long, env = "TWENTY_SERVER")]
    pub server: Option<String>,

    /// Bearer API token (overrides stored credentials from `twenty login`).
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
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct LoginArgs {
    /// Twenty server base URL (for example, `<https://portal.example.com>`).
    pub(crate) url: String,

    /// Do not automatically open the system browser; print the authorization URL only.
    #[arg(long, default_value_t = false)]
    pub(crate) no_browser: bool,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct LogoutArgs {
    /// Server URL to log out of (defaults to the current default server).
    #[arg(long, env = "TWENTY_SERVER")]
    pub(crate) server: Option<String>,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct WhoamiArgs {
    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct ListArgs {
    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DeleteArgs {
    /// Artifact slug to delete.
    pub(crate) slug: Slug,

    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct SignArgs {
    /// Artifact slug to sign.
    pub(crate) slug: Slug,

    /// Signed link lifetime (for example, 30d, 24h, 3600s, or seconds).
    #[arg(long, value_name = "DURATION")]
    pub(crate) ttl: Option<String>,

    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct TokenArgs {
    #[command(subcommand)]
    pub(crate) command: TokenCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub(crate) enum TokenCommand {
    /// Mint a new revocable API token.
    Create(TokenCreateArgs),
    /// List API tokens.
    List(TokenListArgs),
    /// Revoke an API token by id.
    Revoke(TokenRevokeArgs),
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct TokenCreateArgs {
    /// Human-readable label for the token.
    #[arg(long)]
    pub(crate) name: String,

    /// Comma-separated scopes (slugs, `admin`, or `*`; defaults to `*`).
    #[arg(long, value_delimiter = ',')]
    pub(crate) scopes: Vec<String>,

    /// Optional token lifetime in days.
    #[arg(long, value_name = "DAYS")]
    pub(crate) expires_days: Option<u64>,

    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct TokenListArgs {
    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct TokenRevokeArgs {
    /// Token id to revoke.
    pub(crate) id: String,

    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DbArgs {
    #[command(subcommand)]
    pub(crate) command: DbCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub(crate) enum DbCommand {
    /// List all items in an artifact's db collection.
    List(DbListArgs),
    /// Read a single item by key from an artifact's db collection.
    Get(DbGetArgs),
    /// Write a JSON item (inline JSON or `@path/to/file.json`) to an artifact's db collection.
    Put(DbPutArgs),
    /// Delete an item by key from an artifact's db collection.
    Delete(DbDeleteArgs),
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DbListArgs {
    /// Target artifact slug.
    pub(crate) slug: Slug,
    /// Collection name.
    pub(crate) collection: String,
    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DbGetArgs {
    /// Target artifact slug.
    pub(crate) slug: Slug,
    /// Collection name.
    pub(crate) collection: String,
    /// Item key.
    pub(crate) key: String,
    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DbPutArgs {
    /// Target artifact slug.
    pub(crate) slug: Slug,
    /// Collection name.
    pub(crate) collection: String,
    /// Item key.
    pub(crate) key: String,
    /// JSON value inline or `@path/to/file.json`.
    pub(crate) value: String,
    #[command(flatten)]
    pub(crate) client: ClientArgs,
}

#[derive(Debug, Clone, Parser)]
pub(crate) struct DbDeleteArgs {
    /// Target artifact slug.
    pub(crate) slug: Slug,
    /// Collection name.
    pub(crate) collection: String,
    /// Item key.
    pub(crate) key: String,
    #[command(flatten)]
    pub(crate) client: ClientArgs,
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use clap::Parser;
    use squelch::Format;

    use super::*;

    #[test]
    fn parses_squelch_flags_and_all_v030_subcommands() {
        let cli = Cli::try_parse_from([
            "twenty",
            "--json",
            "--filter-output",
            "principal,scopes",
            "whoami",
        ])
        .expect("parse whoami");
        assert!(cli.squelch.json);
        assert_eq!(
            cli.squelch.filter_output.as_deref(),
            Some("principal,scopes")
        );
        assert!(matches!(cli.command, Command::Whoami(_)));

        let login = Cli::try_parse_from([
            "twenty",
            "login",
            "https://portal.example.com",
            "--no-browser",
        ])
        .expect("parse login");
        assert!(matches!(
            login.command,
            Command::Login(LoginArgs {
                ref url,
                no_browser: true
            }) if url == "https://portal.example.com"
        ));

        let tok = Cli::try_parse_from([
            "twenty",
            "token",
            "create",
            "--name",
            "ci",
            "--scopes",
            "slug-a,slug-b",
            "--expires-days",
            "30",
            "--format",
            "jsonl",
        ])
        .expect("parse token create");
        assert_eq!(tok.squelch.format, Some(Format::Jsonl));
        if let Command::Token(TokenArgs {
            command: TokenCommand::Create(args),
        }) = tok.command
        {
            assert_eq!(args.name, "ci");
            assert_eq!(args.scopes, vec!["slug-a", "slug-b"]);
            assert_eq!(args.expires_days, Some(30));
        } else {
            unreachable!("expected token create");
        }

        let sign =
            Cli::try_parse_from(["twenty", "sign", "demo-app", "--ttl", "7d"]).expect("parse sign");
        assert!(matches!(
            sign.command,
            Command::Sign(SignArgs { ref ttl, .. }) if ttl.as_deref() == Some("7d")
        ));

        let db_put = Cli::try_parse_from([
            "twenty",
            "db",
            "put",
            "demo-app",
            "notes",
            "k1",
            r#"{"a":1}"#,
        ])
        .expect("parse db put");
        assert!(matches!(
            db_put.command,
            Command::Db(DbArgs {
                command: DbCommand::Put(_)
            })
        ));

        let push = Cli::try_parse_from([
            "twenty",
            "push",
            "index.html",
            "--slug",
            "demo-app",
            "--public",
            "--json",
        ])
        .expect("parse push with global --json");
        assert!(push.squelch.json);
        assert!(matches!(push.command, Command::Push(_)));
    }
}
