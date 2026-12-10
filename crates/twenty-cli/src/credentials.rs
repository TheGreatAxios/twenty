use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use twenty_core::Error;

use crate::cli::ClientArgs;

pub(crate) const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8787";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredCredential {
    pub(crate) token: String,
    pub(crate) principal: String,
    #[serde(default)]
    pub(crate) scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at: Option<i64>,
}

impl fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCredential")
            .field("token", &"[REDACTED]")
            .field("principal", &self.principal)
            .field("scopes", &self.scopes)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CredentialsStore {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_server: Option<String>,
    #[serde(default)]
    pub(crate) hosts: BTreeMap<String, StoredCredential>,
}

pub(crate) fn normalize_server_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

pub(crate) fn default_credentials_path() -> Result<PathBuf, Error> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed)
                .join("twenty")
                .join("credentials.json"));
        }
    }
    let home = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .map_err(|_| {
            Error::InvalidConfig(
                "cannot determine home directory for credentials store (set XDG_CONFIG_HOME)"
                    .to_string(),
            )
        })?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("twenty")
        .join("credentials.json"))
}

pub(crate) fn load_credentials_from(path: &Path) -> Result<CredentialsStore, Error> {
    if !path.exists() {
        return Ok(CredentialsStore::default());
    }
    let bytes = fs::read(path).map_err(|err| {
        Error::Storage(format!(
            "failed to read credentials file '{}': {err}",
            path.display()
        ))
    })?;
    serde_json::from_slice(&bytes).map_err(|err| {
        Error::InvalidConfig(format!(
            "failed to parse credentials file '{}': {err}",
            path.display()
        ))
    })
}

fn random_temp_path(target: &Path) -> Result<PathBuf, Error> {
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw)
        .map_err(|err| Error::Storage(format!("failed to generate temp file suffix: {err}")))?;
    let mut suffix = String::with_capacity(32);
    for byte in raw {
        let _ = write!(&mut suffix, "{byte:02x}");
    }
    let file_name = format!(".credentials.{suffix}.tmp");
    Ok(match target.parent() {
        Some(parent) => parent.join(file_name),
        None => PathBuf::from(file_name),
    })
}

pub(crate) fn save_credentials_to(path: &Path, store: &CredentialsStore) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            Error::Storage(format!(
                "failed to create credentials directory '{}': {err}",
                parent.display()
            ))
        })?;
        set_dir_permissions(parent)?;
    }

    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|err| Error::Storage(format!("failed to serialize credentials: {err}")))?;

    let tmp_path = random_temp_path(path)?;
    if let Err(err) = write_secret_file(&tmp_path, &bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        Error::Storage(format!(
            "failed to persist credentials file '{}': {err}",
            path.display()
        ))
    })?;
    set_file_permissions(path)?;
    Ok(())
}

#[cfg(unix)]
fn set_dir_permissions(dir: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
        Error::Storage(format!(
            "failed to set permissions on '{}': {err}",
            dir.display()
        ))
    })
}

#[cfg(not(unix))]
fn set_dir_permissions(_dir: &Path) -> Result<(), Error> {
    Ok(())
}

#[cfg(unix)]
fn set_file_permissions(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|err| {
        Error::Storage(format!(
            "failed to set permissions on '{}': {err}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn set_file_permissions(_path: &Path) -> Result<(), Error> {
    Ok(())
}

#[cfg(unix)]
fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| {
            Error::Storage(format!(
                "failed to open credentials file '{}': {err}",
                path.display()
            ))
        })?;
    file.write_all(bytes).map_err(|err| {
        Error::Storage(format!(
            "failed to write credentials file '{}': {err}",
            path.display()
        ))
    })?;
    file.flush().map_err(|err| {
        Error::Storage(format!(
            "failed to flush credentials file '{}': {err}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| {
            Error::Storage(format!(
                "failed to open credentials file '{}': {err}",
                path.display()
            ))
        })?;
    file.write_all(bytes).map_err(|err| {
        Error::Storage(format!(
            "failed to write credentials file '{}': {err}",
            path.display()
        ))
    })?;
    file.flush().map_err(|err| {
        Error::Storage(format!(
            "failed to flush credentials file '{}': {err}",
            path.display()
        ))
    })
}

pub(crate) fn save_host_credential(
    server_url: &str,
    credential: StoredCredential,
) -> Result<PathBuf, Error> {
    let path = default_credentials_path()?;
    let mut store = load_credentials_from(&path)?;
    let normalized = normalize_server_url(server_url);
    store.default_server = Some(normalized.clone());
    store.hosts.insert(normalized, credential);
    save_credentials_to(&path, &store)?;
    Ok(path)
}

pub(crate) fn remove_host_credential(server_url: Option<&str>) -> Result<(String, bool), Error> {
    let path = default_credentials_path()?;
    let mut store = load_credentials_from(&path)?;
    let target = match server_url
        .map(normalize_server_url)
        .filter(|s| !s.is_empty())
    {
        Some(url) => url,
        None => store.default_server.clone().ok_or_else(|| {
            Error::InvalidConfig("no logged-in server found; pass --server <url>".to_string())
        })?,
    };
    let removed = store.hosts.remove(&target).is_some();
    if store.default_server.as_deref() == Some(target.as_str()) {
        store.default_server = store.hosts.keys().next().cloned();
    }
    if removed {
        save_credentials_to(&path, &store)?;
    }
    Ok((target, removed))
}

pub(crate) fn resolve_server_and_token(
    client_args: &ClientArgs,
) -> Result<(String, String), Error> {
    let explicit_server = client_args
        .server
        .as_deref()
        .map(normalize_server_url)
        .filter(|s| !s.is_empty());
    let explicit_token = client_args
        .token
        .as_ref()
        .map(|t| t.as_str().trim().to_string())
        .filter(|t| !t.is_empty());

    if let (Some(server), Some(token)) = (&explicit_server, &explicit_token) {
        return Ok((server.clone(), token.clone()));
    }

    let store = default_credentials_path()
        .ok()
        .and_then(|path| load_credentials_from(&path).ok())
        .unwrap_or_default();

    let server = explicit_server
        .or(store.default_server)
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());

    let token = explicit_token
        .or_else(|| store.hosts.get(&server).map(|c| c.token.clone()))
        .ok_or_else(|| {
            Error::Unauthorized(format!(
                "missing authentication token for {server}: run 'twenty login {server}' or set --token / TWENTY_TOKEN"
            ))
        })?;

    Ok((server, token))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn save_and_load_credentials_sets_0600_permissions_and_redacts_debug() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("twenty").join("credentials.json");

        let mut store = CredentialsStore {
            default_server: Some("https://portal.example.com".to_string()),
            hosts: BTreeMap::new(),
        };
        store.hosts.insert(
            "https://portal.example.com".to_string(),
            StoredCredential {
                token: "tw_secret_token_value".to_string(),
                principal: "alice@example.com".to_string(),
                scopes: vec!["*".to_string()],
                expires_at: Some(1_800_000_000),
            },
        );

        save_credentials_to(&path, &store).expect("save credentials");
        let loaded = load_credentials_from(&path).expect("load credentials");
        assert_eq!(loaded, store);

        let debug_str = format!("{loaded:?}");
        assert!(!debug_str.contains("tw_secret_token_value"));
        assert!(debug_str.contains("[REDACTED]"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
