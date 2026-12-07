use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

#[derive(Debug, Clone, Copy)]
struct CrateBoundary {
    name: &'static str,
    allowed_workspace_deps: &'static [&'static str],
    forbidden_external_deps: &'static [&'static str],
    require_forbid_unsafe: bool,
}

const BOUNDARIES: &[CrateBoundary] = &[
    CrateBoundary {
        name: "twenty-core",
        allowed_workspace_deps: &[],
        forbidden_external_deps: &["tokio", "rusqlite", "reqwest", "worker", "clap"],
        require_forbid_unsafe: true,
    },
    CrateBoundary {
        name: "twenty-cli",
        allowed_workspace_deps: &["twenty-core"],
        forbidden_external_deps: &["worker"],
        require_forbid_unsafe: true,
    },
    CrateBoundary {
        name: "twenty-worker",
        allowed_workspace_deps: &["twenty-core"],
        forbidden_external_deps: &["tokio", "rusqlite", "clap"],
        require_forbid_unsafe: true,
    },
    CrateBoundary {
        name: "xtask",
        allowed_workspace_deps: &[],
        forbidden_external_deps: &["tokio", "axum", "rusqlite", "worker"],
        require_forbid_unsafe: true,
    },
];

const WORKER_MANIFEST_REL: &str = "crates/twenty-worker/Cargo.toml";
const FORBID_UNSAFE_ATTR: &str = "#![forbid(unsafe_code)]";

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<PackageMetadata>,
}

#[derive(Debug, Deserialize)]
struct PackageMetadata {
    name: String,
    manifest_path: PathBuf,
    dependencies: Vec<DependencyMetadata>,
}

#[derive(Debug, Deserialize)]
struct DependencyMetadata {
    name: String,
    kind: Option<String>,
    path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BoundaryViolation {
    MissingDeclaration,
    ForbiddenWorkspaceDep {
        dep: String,
        allowed: &'static [&'static str],
    },
    ForbiddenExternalDep {
        dep: String,
    },
    InvalidManifestPath {
        path: PathBuf,
    },
    MissingForbidUnsafe {
        path: PathBuf,
    },
    ReadFailed {
        path: PathBuf,
        reason: String,
    },
    MissingCrateRoot {
        dir: PathBuf,
    },
}

impl std::fmt::Display for BoundaryViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingDeclaration => {
                f.write_str("missing CrateBoundary declaration in xtask/src/boundaries.rs")
            }
            Self::ForbiddenWorkspaceDep { dep, allowed } => {
                write!(
                    f,
                    "forbidden workspace dependency `{dep}` (allowed: {allowed:?})"
                )
            }
            Self::ForbiddenExternalDep { dep } => {
                write!(f, "forbidden external dependency `{dep}`")
            }
            Self::InvalidManifestPath { path } => {
                write!(f, "invalid manifest path `{}`", path.display())
            }
            Self::MissingForbidUnsafe { path } => {
                write!(f, "missing `{FORBID_UNSAFE_ATTR}` in {}", path.display())
            }
            Self::ReadFailed { path, reason } => {
                write!(f, "failed to read {}: {reason}", path.display())
            }
            Self::MissingCrateRoot { dir } => write!(
                f,
                "missing src/lib.rs or src/main.rs under {} to verify `{FORBID_UNSAFE_ATTR}`",
                dir.display()
            ),
        }
    }
}

#[derive(Debug)]
struct PackageReport {
    name: String,
    workspace_deps: Vec<String>,
    violations: Vec<BoundaryViolation>,
}

pub(crate) fn run(workspace_root: &Path) -> Result<(), String> {
    println!("==> Checking architecture boundaries");

    let manifests = [
        workspace_root.join("Cargo.toml"),
        workspace_root.join(WORKER_MANIFEST_REL),
    ];

    let mut packages = BTreeMap::new();
    for manifest in &manifests {
        let metadata = load_metadata(manifest)?;
        for pkg in metadata.packages {
            packages.entry(pkg.name.clone()).or_insert(pkg);
        }
    }

    let workspace_crates: BTreeSet<&str> = packages.keys().map(String::as_str).collect();
    let mut failure_count = 0usize;

    for pkg in packages.values() {
        let report = evaluate_package(pkg, &workspace_crates, BOUNDARIES, true);
        if report.violations.is_empty() {
            println!(
                "  ok: {} -> [{}]",
                report.name,
                report.workspace_deps.join(", ")
            );
        } else {
            for violation in &report.violations {
                eprintln!("FAIL: {}: {}", report.name, violation);
                failure_count += 1;
            }
        }
    }

    for entry in BOUNDARIES {
        if !workspace_crates.contains(entry.name) {
            eprintln!(
                "FAIL: {}: declared in BOUNDARIES but not found in workspace packages",
                entry.name
            );
            failure_count += 1;
        }
    }

    if failure_count > 0 {
        return Err(format!(
            "architecture boundary check failed with {failure_count} violation(s)"
        ));
    }

    Ok(())
}

fn load_metadata(manifest_path: &Path) -> Result<CargoMetadata, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(&cargo)
        .arg("metadata")
        .arg("--manifest-path")
        .arg(manifest_path)
        .arg("--no-deps")
        .arg("--format-version")
        .arg("1")
        .output()
        .map_err(|err| {
            format!(
                "failed to invoke cargo metadata for {}: {err}",
                manifest_path.display()
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "cargo metadata failed for {}: {}",
            manifest_path.display(),
            stderr.trim()
        ));
    }

    serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "failed to parse cargo metadata JSON for {}: {err}",
            manifest_path.display()
        )
    })
}

fn evaluate_package(
    pkg: &PackageMetadata,
    workspace_crates: &BTreeSet<&str>,
    boundaries: &[CrateBoundary],
    check_unsafe_attr: bool,
) -> PackageReport {
    let mut workspace_deps = BTreeSet::new();
    let mut violations = Vec::new();

    let Some(boundary) = boundaries.iter().find(|entry| entry.name == pkg.name) else {
        violations.push(BoundaryViolation::MissingDeclaration);
        return PackageReport {
            name: pkg.name.clone(),
            workspace_deps: Vec::new(),
            violations,
        };
    };

    for dep in &pkg.dependencies {
        if dep.kind.as_deref() == Some("dev") {
            continue;
        }

        let is_workspace_dep = workspace_crates.contains(dep.name.as_str()) || dep.path.is_some();

        if is_workspace_dep {
            workspace_deps.insert(dep.name.clone());
            if !boundary.allowed_workspace_deps.contains(&dep.name.as_str()) {
                violations.push(BoundaryViolation::ForbiddenWorkspaceDep {
                    dep: dep.name.clone(),
                    allowed: boundary.allowed_workspace_deps,
                });
            }
        } else if boundary
            .forbidden_external_deps
            .contains(&dep.name.as_str())
        {
            violations.push(BoundaryViolation::ForbiddenExternalDep {
                dep: dep.name.clone(),
            });
        }
    }

    if check_unsafe_attr && boundary.require_forbid_unsafe {
        check_forbid_unsafe(&pkg.manifest_path, &mut violations);
    }

    PackageReport {
        name: pkg.name.clone(),
        workspace_deps: workspace_deps.into_iter().collect(),
        violations,
    }
}

fn check_forbid_unsafe(manifest_path: &Path, violations: &mut Vec<BoundaryViolation>) {
    let Some(crate_dir) = manifest_path.parent() else {
        violations.push(BoundaryViolation::InvalidManifestPath {
            path: manifest_path.to_path_buf(),
        });
        return;
    };

    let candidates = [crate_dir.join("src/lib.rs"), crate_dir.join("src/main.rs")];
    let mut checked_any = false;

    for candidate in &candidates {
        if !candidate.exists() {
            continue;
        }
        checked_any = true;
        match fs::read_to_string(candidate) {
            Ok(source) => {
                if !source.lines().any(|line| line.trim() == FORBID_UNSAFE_ATTR) {
                    violations.push(BoundaryViolation::MissingForbidUnsafe {
                        path: candidate.clone(),
                    });
                }
            }
            Err(err) => {
                violations.push(BoundaryViolation::ReadFailed {
                    path: candidate.clone(),
                    reason: err.to_string(),
                });
            }
        }
    }

    if !checked_any {
        violations.push(BoundaryViolation::MissingCrateRoot {
            dir: crate_dir.to_path_buf(),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use super::{
        evaluate_package, BoundaryViolation, DependencyMetadata, PackageMetadata, BOUNDARIES,
    };

    fn workspace_crate_set() -> BTreeSet<&'static str> {
        BOUNDARIES.iter().map(|entry| entry.name).collect()
    }

    #[test]
    fn forbidden_workspace_dep_produces_violation() {
        let pkg = PackageMetadata {
            name: "twenty-core".to_owned(),
            manifest_path: PathBuf::from("crates/twenty-core/Cargo.toml"),
            dependencies: vec![DependencyMetadata {
                name: "twenty-cli".to_owned(),
                kind: None,
                path: Some(PathBuf::from("../twenty-cli")),
            }],
        };

        let report = evaluate_package(&pkg, &workspace_crate_set(), BOUNDARIES, false);
        assert_eq!(report.violations.len(), 1);
        assert!(matches!(
            report.violations.as_slice(),
            [BoundaryViolation::ForbiddenWorkspaceDep { dep, .. }] if dep == "twenty-cli"
        ));
    }

    #[test]
    fn forbidden_external_dep_produces_violation() {
        let pkg = PackageMetadata {
            name: "twenty-core".to_owned(),
            manifest_path: PathBuf::from("crates/twenty-core/Cargo.toml"),
            dependencies: vec![DependencyMetadata {
                name: "rusqlite".to_owned(),
                kind: None,
                path: None,
            }],
        };

        let report = evaluate_package(&pkg, &workspace_crate_set(), BOUNDARIES, false);
        assert_eq!(report.violations.len(), 1);
        assert!(matches!(
            report.violations.as_slice(),
            [BoundaryViolation::ForbiddenExternalDep { dep }] if dep == "rusqlite"
        ));
    }
}
