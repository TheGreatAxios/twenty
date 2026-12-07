use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};

use twenty_core::Error;

use crate::cli::DevArgs;

const MISSING_WRANGLER_MSG: &str =
    "wrangler not found on PATH — install with 'bun add -g wrangler' or 'npm i -g wrangler'";

#[derive(Debug, Clone, PartialEq, Eq)]
struct WranglerLauncher {
    program: OsString,
    prefix_args: Vec<OsString>,
}

/// Launches a local `workerd` development server via `wrangler dev`.
pub fn run_dev(args: &DevArgs) -> Result<(), Error> {
    let launcher = find_wrangler_launcher()?;
    let wrangler_args = build_wrangler_args(args);

    let mut command = Command::new(&launcher.program);
    command
        .args(&launcher.prefix_args)
        .args(&wrangler_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let status = command
        .status()
        .map_err(|err| Error::Storage(format!("failed to spawn wrangler dev: {err}")))?;

    if status.success() {
        return Ok(());
    }

    match status.code() {
        Some(code) => Err(Error::Storage(format!(
            "wrangler dev exited with status code {code}"
        ))),
        None => Err(Error::Storage(
            "wrangler dev terminated by signal".to_string(),
        )),
    }
}

fn find_wrangler_launcher() -> Result<WranglerLauncher, Error> {
    if let Some(wrangler) = find_on_path("wrangler") {
        return Ok(WranglerLauncher {
            program: wrangler,
            prefix_args: Vec::new(),
        });
    }
    if let Some(bunx) = find_on_path("bunx") {
        return Ok(WranglerLauncher {
            program: bunx,
            prefix_args: vec![OsString::from("wrangler")],
        });
    }
    if let Some(npx) = find_on_path("npx") {
        return Ok(WranglerLauncher {
            program: npx,
            prefix_args: vec![OsString::from("wrangler")],
        });
    }
    Err(Error::InvalidConfig(MISSING_WRANGLER_MSG.to_string()))
}

fn find_on_path(binary: &str) -> Option<OsString> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        if let Some(found) = check_candidate(&dir, binary) {
            return Some(found);
        }
    }
    None
}

fn check_candidate(dir: &Path, binary: &str) -> Option<OsString> {
    let candidate = dir.join(binary);
    if is_executable_file(&candidate) {
        return Some(candidate.into_os_string());
    }

    #[cfg(windows)]
    {
        for ext in [".cmd", ".exe", ".bat"] {
            let with_ext = dir.join(format!("{binary}{ext}"));
            if is_executable_file(&with_ext) {
                return Some(with_ext.into_os_string());
            }
        }
    }

    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }

    #[cfg(not(unix))]
    {
        true
    }
}

fn build_wrangler_args(args: &DevArgs) -> Vec<OsString> {
    let mut out = vec![
        OsString::from("dev"),
        OsString::from("--config"),
        args.config.as_os_str().to_os_string(),
        OsString::from("--port"),
        OsString::from(args.port.to_string()),
        OsString::from("--persist-to"),
        args.persist_to.as_os_str().to_os_string(),
        OsString::from("--var"),
        OsString::from("TWENTY_BASE_DOMAIN:localhost"),
        OsString::from("--var"),
        OsString::from(format!("TWENTY_TOKEN:{}", args.token)),
        OsString::from("--var"),
        OsString::from(format!("TWENTY_SIGNING_SECRET:{}", args.signing_secret)),
    ];

    let admins: Vec<&str> = args
        .admins
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .collect();
    if !admins.is_empty() {
        out.push(OsString::from("--var"));
        out.push(OsString::from(format!(
            "TWENTY_ADMINS:{}",
            admins.join(",")
        )));
    }

    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn build_wrangler_args_includes_required_flags_and_optional_admins() {
        let base_args = DevArgs {
            port: 8787,
            config: PathBuf::from("deploy/cloudflare/wrangler.toml"),
            persist_to: PathBuf::from(".twenty-data"),
            token: "dev-token".to_string(),
            signing_secret: "dev-signing-secret".to_string(),
            admins: Vec::new(),
        };
        let rendered: Vec<String> = build_wrangler_args(&base_args)
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            rendered,
            vec![
                "dev",
                "--config",
                "deploy/cloudflare/wrangler.toml",
                "--port",
                "8787",
                "--persist-to",
                ".twenty-data",
                "--var",
                "TWENTY_BASE_DOMAIN:localhost",
                "--var",
                "TWENTY_TOKEN:dev-token",
                "--var",
                "TWENTY_SIGNING_SECRET:dev-signing-secret",
            ]
        );

        let with_admins = DevArgs {
            admins: vec![
                "alice@example.test".to_string(),
                "bob@example.test".to_string(),
            ],
            ..base_args
        };
        let rendered_admins: Vec<String> = build_wrangler_args(&with_admins)
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(rendered_admins.ends_with(&[
            "--var".to_string(),
            "TWENTY_ADMINS:alice@example.test,bob@example.test".to_string(),
        ]));
    }
}
