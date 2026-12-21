use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use serde_json::Value as JsonValue;
use squelch::style::{Card, Palette, Style};
use squelch::Squelch;
use twenty_core::{
    system_clock, AssetPath, Error, PublishAsset, PublishRequest, PublishResponse, Slug,
    Visibility, DEFAULT_MAX_UPLOAD_BYTES, MAX_SLUG_LEN, MIN_SLUG_LEN,
};

use crate::cli::PushArgs;
use crate::commands::render_visibility_badge;
use crate::http_client::{decode_json_response, prepare_client};
use crate::to_squelch_error;

const MAX_DIR_DEPTH: usize = 32;

/// Executes `twenty push`, emitting formatted output through `squelch`.
pub(crate) async fn run_push(io: &Squelch, args: PushArgs) -> ExitCode {
    let res = push_artifact(&args).await.map_err(to_squelch_error);
    io.finish(res, render_push_human)
}

fn render_push_human(response: &PublishResponse) -> String {
    let url = response.signed_url.as_deref().unwrap_or(&response.url);
    let label = |k: &str, v: &str| format!("{} {v}", Style::new().fg(Palette::MUTED).render(k));
    let card = Card::new("Published Artifact")
        .line(label("Slug:      ", response.artifact.slug.as_str()))
        .line(label(
            "Visibility:",
            &render_visibility_badge(&response.artifact.visibility),
        ))
        .line(label(
            "Size:      ",
            &format!("{}B", response.artifact.size_bytes),
        ))
        .render();
    format!("{card}\n{url}")
}

/// Collects assets, builds a [`PublishRequest`], and sends it to `<server>/api/publish`.
pub async fn push_artifact(args: &PushArgs) -> Result<PublishResponse, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;

    let slug = resolve_slug(&args.path, args.slug.as_ref())?;
    let visibility = Visibility::try_from(args)?;
    let grants = parse_grants(&args.grants)?;
    let assets = collect_assets(&args.path, DEFAULT_MAX_UPLOAD_BYTES)?;

    let request_body = PublishRequest {
        slug,
        visibility,
        grants,
        assets,
    };

    let endpoint = format!("{server_base}/api/publish");
    let resp = client
        .post(&endpoint)
        .bearer_auth(&token)
        .json(&request_body)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("publish request failed: {err}")))?;

    decode_json_response(resp, "publish").await
}

/// Detects an HTTP MIME type from a file path's extension.
fn detect_mime_type(path: &Path) -> &'static str {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return "application/octet-stream";
    };
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Derives and validates a slug from an explicit `--slug` override or the target path.
fn resolve_slug(path: &Path, explicit: Option<&Slug>) -> Result<Slug, Error> {
    if let Some(slug) = explicit {
        return Ok(slug.clone());
    }

    let raw_name = if path.is_file() {
        path.file_stem()
            .and_then(|s| s.to_str())
            .or_else(|| path.file_name().and_then(|s| s.to_str()))
    } else {
        path.file_name().and_then(|s| s.to_str())
    }
    .unwrap_or("doc");

    Slug::try_from(sanitize_slug(raw_name))
}

/// Sanitizes an arbitrary filename or directory name into a valid twenty slug.
fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SLUG_LEN));
    let mut prev_dash = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= MAX_SLUG_LEN {
            break;
        }
    }

    let mut trimmed = out.trim_matches('-').to_string();
    if trimmed.len() > MAX_SLUG_LEN {
        trimmed.truncate(MAX_SLUG_LEN);
        trimmed = trimmed.trim_end_matches('-').to_string();
    }

    if trimmed.len() < MIN_SLUG_LEN {
        if trimmed.is_empty() {
            return "doc".to_string();
        }
        return format!("doc-{trimmed}");
    }
    trimmed
}

/// Collects assets from a single file (uploaded as `index.html`) or recursively from a directory.
fn collect_assets(path: &Path, max_upload_bytes: u64) -> Result<Vec<PublishAsset>, Error> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        Error::InvalidInput(format!("failed to inspect '{}': {err}", path.display()))
    })?;

    if meta.file_type().is_symlink() {
        return Err(Error::InvalidInput(
            "refusing to publish a symlink target directly".to_string(),
        ));
    }

    if meta.is_file() {
        if meta.len() > max_upload_bytes {
            return Err(Error::PayloadTooLarge {
                size: meta.len(),
                max: max_upload_bytes,
            });
        }
        let bytes = fs::read(path)
            .map_err(|err| Error::Storage(format!("failed to read '{}': {err}", path.display())))?;
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if actual_len > max_upload_bytes {
            return Err(Error::PayloadTooLarge {
                size: actual_len,
                max: max_upload_bytes,
            });
        }
        let content_type = detect_mime_type(path).to_string();
        return Ok(vec![PublishAsset {
            path: AssetPath::try_from("index.html")?,
            content_type,
            bytes,
        }]);
    }

    if !meta.is_dir() {
        return Err(Error::InvalidInput(format!(
            "'{}' is neither a file nor a directory",
            path.display()
        )));
    }

    let mut assets = Vec::new();
    let mut total_bytes: u64 = 0;
    collect_dir_recursive(
        path,
        path,
        0,
        max_upload_bytes,
        &mut total_bytes,
        &mut assets,
    )?;

    if assets.is_empty() {
        return Err(Error::InvalidInput(format!(
            "directory '{}' contains no publishable files",
            path.display()
        )));
    }

    assets.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(assets)
}

fn collect_dir_recursive(
    root: &Path,
    current: &Path,
    depth: usize,
    max_upload_bytes: u64,
    total_bytes: &mut u64,
    assets: &mut Vec<PublishAsset>,
) -> Result<(), Error> {
    if depth > MAX_DIR_DEPTH {
        return Err(Error::InvalidInput(
            "directory nesting exceeds maximum supported depth".to_string(),
        ));
    }

    let entries = fs::read_dir(current).map_err(|err| {
        Error::Storage(format!(
            "failed to read directory '{}': {err}",
            current.display()
        ))
    })?;

    for entry_res in entries {
        let entry = entry_res
            .map_err(|err| Error::Storage(format!("failed to read directory entry: {err}")))?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }

        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path).map_err(|err| {
            Error::Storage(format!(
                "failed to inspect '{}': {err}",
                entry_path.display()
            ))
        })?;

        if meta.file_type().is_symlink() {
            continue;
        }

        if meta.is_dir() {
            collect_dir_recursive(
                root,
                &entry_path,
                depth + 1,
                max_upload_bytes,
                total_bytes,
                assets,
            )?;
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        let next_total = total_bytes
            .checked_add(meta.len())
            .ok_or(Error::PayloadTooLarge {
                size: u64::MAX,
                max: max_upload_bytes,
            })?;
        if next_total > max_upload_bytes {
            return Err(Error::PayloadTooLarge {
                size: next_total,
                max: max_upload_bytes,
            });
        }

        let rel = entry_path.strip_prefix(root).map_err(|err| {
            Error::Storage(format!(
                "failed to compute relative path for '{}': {err}",
                entry_path.display()
            ))
        })?;
        let asset_path = AssetPath::try_from(normalize_relative_path(rel)?)?;

        let bytes = fs::read(&entry_path).map_err(|err| {
            Error::Storage(format!("failed to read '{}': {err}", entry_path.display()))
        })?;
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        *total_bytes = total_bytes
            .checked_add(actual_len)
            .ok_or(Error::PayloadTooLarge {
                size: u64::MAX,
                max: max_upload_bytes,
            })?;
        if *total_bytes > max_upload_bytes {
            return Err(Error::PayloadTooLarge {
                size: *total_bytes,
                max: max_upload_bytes,
            });
        }

        assets.push(PublishAsset {
            path: asset_path,
            content_type: detect_mime_type(&entry_path).to_string(),
            bytes,
        });
    }

    Ok(())
}

fn normalize_relative_path(rel: &Path) -> Result<String, Error> {
    let mut parts = Vec::new();
    for component in rel.components() {
        let part = component
            .as_os_str()
            .to_str()
            .ok_or_else(|| Error::InvalidInput("asset path is not valid UTF-8".to_string()))?;
        parts.push(part);
    }
    Ok(parts.join("/"))
}

impl TryFrom<&PushArgs> for Visibility {
    type Error = Error;

    fn try_from(args: &PushArgs) -> Result<Self, Self::Error> {
        match (args.public, args.private, args.signed) {
            (true, false, None) => Ok(Self::Public),
            (false, _, None) => Ok(Self::Private),
            (false, false, Some(seconds)) => {
                if seconds <= 0 {
                    return Err(Error::InvalidInput(
                        "--signed duration in seconds must be positive".to_string(),
                    ));
                }
                let now = (system_clock())();
                let expires_at = now.checked_add(seconds).ok_or_else(|| {
                    Error::InvalidInput("signed expiration timestamp overflow".to_string())
                })?;
                Ok(Self::Signed { expires_at })
            }
            _ => Err(Error::InvalidInput(
                "conflicting visibility flags: specify at most one of --public, --private, or --signed"
                    .to_string(),
            )),
        }
    }
}

fn parse_grants(raw_grants: &[String]) -> Result<BTreeMap<String, JsonValue>, Error> {
    let mut grants = BTreeMap::new();
    for spec in raw_grants {
        let Some((plugin_raw, json_raw)) = spec.split_once('=') else {
            return Err(Error::InvalidInput(format!(
                "invalid --grant '{spec}': expected format plugin=json"
            )));
        };
        let plugin_id = plugin_raw.trim();
        if plugin_id.is_empty() {
            return Err(Error::InvalidInput(
                "grant plugin id must not be empty".to_string(),
            ));
        }
        let policy: JsonValue = serde_json::from_str(json_raw.trim()).map_err(|err| {
            Error::InvalidInput(format!("invalid JSON for grant '{plugin_id}': {err}"))
        })?;
        if !policy.is_object() {
            return Err(Error::InvalidInput(format!(
                "grant '{plugin_id}' policy must be a JSON object"
            )));
        }
        grants.insert(plugin_id.to_string(), policy);
    }
    Ok(grants)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_slug_handles_filenames_and_short_names() {
        assert_eq!(sanitize_slug("Review Report 2026"), "review-report-2026");
        assert_eq!(sanitize_slug("---Hello__World---"), "hello-world");
        assert_eq!(sanitize_slug("a"), "doc-a");
        assert_eq!(sanitize_slug("!!!"), "doc");
    }

    #[test]
    fn detect_mime_types_for_common_web_assets() {
        assert_eq!(
            detect_mime_type(Path::new("review.html")),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            detect_mime_type(Path::new("app.mjs")),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(detect_mime_type(Path::new("icon.svg")), "image/svg+xml");
        assert_eq!(detect_mime_type(Path::new("font.woff2")), "font/woff2");
        assert_eq!(
            detect_mime_type(Path::new("README.md")),
            "text/markdown; charset=utf-8"
        );
        assert_eq!(
            detect_mime_type(Path::new("blob.bin")),
            "application/octet-stream"
        );
    }

    #[test]
    fn parse_grants_accepts_valid_and_rejects_malformed() {
        let grants = parse_grants(&[
            "db={}".to_string(),
            r#"ai={"runners":["webgpu"],"allow":["viewer"]}"#.to_string(),
        ])
        .expect("parse grants");
        assert_eq!(grants.len(), 2);
        assert!(grants.contains_key("db"));
        assert!(grants.contains_key("ai"));

        assert!(matches!(
            parse_grants(&["missing-equals".to_string()]),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            parse_grants(&["=invalid".to_string()]),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            parse_grants(&["db=not-json".to_string()]),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn visibility_try_from_rejects_conflicting_flags() {
        use std::path::PathBuf;

        use crate::cli::ClientArgs;

        let make_args = |public: bool, private: bool, signed: Option<i64>| PushArgs {
            path: PathBuf::from("index.html"),
            client: ClientArgs {
                server: Some("http://127.0.0.1:8787".to_string()),
                token: None,
            },
            slug: None,
            public,
            private,
            signed,
            grants: Vec::new(),
        };

        assert_eq!(
            Visibility::try_from(&make_args(false, false, None)).expect("default private"),
            Visibility::Private
        );
        assert_eq!(
            Visibility::try_from(&make_args(false, true, None)).expect("explicit private"),
            Visibility::Private
        );
        assert_eq!(
            Visibility::try_from(&make_args(true, false, None)).expect("public"),
            Visibility::Public
        );
        assert!(matches!(
            Visibility::try_from(&make_args(false, false, Some(60))).expect("signed"),
            Visibility::Signed { .. }
        ));

        for (public, private, signed) in [
            (true, true, None),
            (true, false, Some(60)),
            (false, true, Some(60)),
            (true, true, Some(60)),
            (false, false, Some(0)),
            (false, false, Some(-10)),
        ] {
            let err = Visibility::try_from(&make_args(public, private, signed))
                .expect_err("conflicting or non-positive visibility must fail");
            assert_eq!(err.status_code(), 400);
        }
    }
}
