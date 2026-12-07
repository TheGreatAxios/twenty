#![forbid(unsafe_code)]

mod boundaries;

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        print_usage();
        return ExitCode::FAILURE;
    };

    if args.next().is_some() {
        eprintln!("error: unexpected extra arguments");
        print_usage();
        return ExitCode::FAILURE;
    }

    let result = match command.as_str() {
        "boundaries" => workspace_root().and_then(|root| boundaries::run(&root)),
        "check" => workspace_root().and_then(|root| run_check(&root)),
        "--help" | "-h" | "help" => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        other => {
            eprintln!("error: unknown xtask command `{other}`");
            print_usage();
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn workspace_root() -> Result<PathBuf, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "failed to resolve workspace root from CARGO_MANIFEST_DIR".to_owned())
}

fn run_check(workspace_root: &Path) -> Result<(), String> {
    run_cargo(
        workspace_root,
        "Checking formatting (workspace)",
        &["fmt", "--all", "--", "--check"],
    )?;
    run_cargo(
        workspace_root,
        "Checking formatting (twenty-worker)",
        &[
            "fmt",
            "--manifest-path",
            "crates/twenty-worker/Cargo.toml",
            "--",
            "--check",
        ],
    )?;
    run_cargo(
        workspace_root,
        "Running clippy (workspace)",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    run_cargo(
        workspace_root,
        "Running clippy (twenty-worker wasm32)",
        &[
            "clippy",
            "--manifest-path",
            "crates/twenty-worker/Cargo.toml",
            "--target",
            "wasm32-unknown-unknown",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    run_cargo(
        workspace_root,
        "Running tests (workspace)",
        &["test", "--workspace"],
    )?;
    boundaries::run(workspace_root)?;

    println!("==> All checks passed!");
    Ok(())
}

fn run_cargo(workspace_root: &Path, label: &str, args: &[&str]) -> Result<(), String> {
    println!("==> {label}");
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let status = Command::new(&cargo)
        .current_dir(workspace_root)
        .args(args)
        .status()
        .map_err(|err| format!("failed to run `{cargo} {}`: {err}", args.join(" ")))?;

    if !status.success() {
        return Err(format!("step failed: {label}"));
    }

    Ok(())
}

fn print_usage() {
    eprintln!("Usage: cargo xtask <COMMAND>");
    eprintln!();
    eprintln!("Commands:");
    eprintln!("  boundaries  Verify crate dependency DAG and #![forbid(unsafe_code)] boundaries");
    eprintln!("  check       Run fmt, clippy (workspace + wasm32), tests, and boundary checks");
}
