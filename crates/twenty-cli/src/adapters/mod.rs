//! Native storage, metadata, DNS, and authentication adapters for `twenty`.

pub mod auth;
pub mod dns;
pub mod http_util;
pub mod local_fs;
pub mod s3;
pub mod sqlite;

pub use auth::{
    AllowlistSessionAuth, ChainedAuth, ConsoleMailer, EmailAllowlist, MagicLinkConfig,
    MagicLinkManager, StaticAllowlist, WebhookMailer, DEFAULT_SESSION_TTL_SECS,
    DEFAULT_TOKEN_TTL_SECS,
};
pub use dns::DohDomainVerifier;
pub use local_fs::LocalFsBlobStore;
pub use s3::{S3BlobStore, S3Config, DEFAULT_MAX_READ_BYTES};
pub use sqlite::SqliteStore;
