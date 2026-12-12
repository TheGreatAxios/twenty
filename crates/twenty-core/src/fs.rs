use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::db::CollectionMode;
use crate::types::Error;
use crate::validate::{BlobKey, Slug};

pub const DEFAULT_FS_MAX_MB: u64 = 10;
pub const MAX_FS_MAX_MB: u64 = 25;
pub const MAX_FS_PATH_LEN: usize = 128;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawFsPolicy {
    mode: CollectionMode,
    max_mb: Option<u64>,
}

/// Access and size policy for per-slug R2 file storage (`/_fs/{*path}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsPolicy {
    pub mode: CollectionMode,
    pub max_mb: u64,
}

impl Default for FsPolicy {
    fn default() -> Self {
        Self {
            mode: CollectionMode::Private,
            max_mb: DEFAULT_FS_MAX_MB,
        }
    }
}

impl FsPolicy {
    pub fn max_bytes(self) -> u64 {
        self.max_mb.saturating_mul(1024 * 1024)
    }
}

pub fn parse_fs_policy(policy: &JsonValue) -> Result<FsPolicy, Error> {
    let raw: RawFsPolicy = serde_json::from_value(policy.clone())
        .map_err(|err| Error::InvalidInput(format!("invalid fs grant policy: {err}")))?;
    let max_mb = raw.max_mb.unwrap_or(DEFAULT_FS_MAX_MB);
    if max_mb == 0 || max_mb > MAX_FS_MAX_MB {
        return Err(Error::InvalidInput(format!(
            "fs max_mb must be between 1 and {MAX_FS_MAX_MB}"
        )));
    }
    Ok(FsPolicy {
        mode: raw.mode,
        max_mb,
    })
}

pub fn validate_fs_path(path: &str) -> Result<(), Error> {
    if path.is_empty() || path.len() > MAX_FS_PATH_LEN {
        return Err(Error::InvalidInput(format!(
            "fs path length must be between 1 and {MAX_FS_PATH_LEN} bytes"
        )));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(Error::InvalidInput(
            "fs path must not start or end with '/'".to_string(),
        ));
    }
    if path.contains("..") {
        return Err(Error::InvalidInput(
            "fs path must not contain '..'".to_string(),
        ));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::InvalidInput(
                "fs path contains empty or traversal segment".to_string(),
            ));
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::InvalidInput(
                "fs path segments must contain only ASCII letters, digits, '.', '_', or '-'"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

pub fn fs_blob_key(slug: &Slug, path: &str) -> Result<BlobKey, Error> {
    validate_fs_path(path)?;
    BlobKey::try_from(format!("_fs/{slug}/{path}"))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use serde_json::json;

    use super::{parse_fs_policy, validate_fs_path, FsPolicy, DEFAULT_FS_MAX_MB, MAX_FS_PATH_LEN};
    use crate::crypto::sign_slug;
    use crate::db::CollectionMode;
    use crate::memory::{fixed_clock, InMemoryAssets, InMemoryState};
    use crate::service::Twenty;
    use crate::types::{
        Error, PublishAsset, PublishRequest, ServiceConfig, SignedQuery, Visibility,
    };
    use crate::validate::{AssetPath, SecretString, Slug};

    fn test_service() -> (Twenty, SecretString) {
        let (_now, clock) = fixed_clock(1_700_000_000);
        let secret = SecretString::new("test-signing-secret-at-least-32-bytes").expect("secret");
        let token = SecretString::new("admin-token-secret").expect("token");
        let config = ServiceConfig::new("example.com", secret.clone());
        let service = Twenty::new(
            config,
            Arc::new(InMemoryAssets::new()),
            Arc::new(InMemoryState::new()),
            clock,
        )
        .expect("service")
        .with_static_token(token, "admin");
        (service, secret)
    }

    #[tokio::test]
    async fn fs_policy_validation_path_traversal_and_payload_too_large() {
        let default_policy = parse_fs_policy(&json!({})).expect("default policy");
        assert_eq!(
            default_policy,
            FsPolicy {
                mode: CollectionMode::Private,
                max_mb: DEFAULT_FS_MAX_MB,
            }
        );
        let custom = parse_fs_policy(&json!({ "mode": "public_write", "max_mb": 25 }))
            .expect("custom policy");
        assert_eq!(custom.mode, CollectionMode::PublicWrite);
        assert_eq!(custom.max_mb, 25);

        assert!(parse_fs_policy(&json!({ "max_mb": 0 })).is_err());
        assert!(parse_fs_policy(&json!({ "max_mb": 26 })).is_err());
        assert!(parse_fs_policy(&json!({ "unknown": true })).is_err());

        assert!(validate_fs_path("uploads/file-1_test.pdf").is_ok());
        for bad in [
            "",
            "../secret",
            "uploads/../secret",
            "/leading/slash",
            "trailing/slash/",
            "double//slash",
            "has space.pdf",
            &"a".repeat(MAX_FS_PATH_LEN + 1),
        ] {
            assert!(validate_fs_path(bad).is_err(), "expected error for {bad:?}");
        }

        let (service, _secret) = test_service();
        let slug = Slug::try_from("client-portal").expect("slug");
        let admin_headers = vec![(
            "authorization".to_string(),
            "Bearer admin-token-secret".to_string(),
        )];
        let mut grants = BTreeMap::new();
        grants.insert(
            "fs".to_string(),
            json!({ "mode": "public_write", "max_mb": 1 }),
        );
        service
            .publish(
                &admin_headers,
                PublishRequest {
                    slug: slug.clone(),
                    visibility: Visibility::Public,
                    grants,
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html".to_string(),
                        bytes: b"<h1>hi</h1>".to_vec(),
                    }],
                },
            )
            .await
            .expect("publish");

        let oversized = vec![0_u8; 1024 * 1024 + 1];
        let err = service
            .fs_sub_put(
                &slug,
                "uploads/too-big.bin",
                (&oversized, "application/octet-stream"),
                &[],
                None,
            )
            .await
            .expect_err("must reject oversized upload");
        assert!(matches!(err, Error::PayloadTooLarge { .. }));
        assert_eq!(err.status_code(), 413);
    }

    #[tokio::test]
    async fn fs_subdomain_round_trip_and_republish_preserves_uploads() {
        let (service, secret) = test_service();
        let slug = Slug::try_from("example-site").expect("slug");
        let admin_headers = vec![(
            "authorization".to_string(),
            "Bearer admin-token-secret".to_string(),
        )];
        let expires_at = 1_700_003_600;
        let mut grants = BTreeMap::new();
        grants.insert(
            "fs".to_string(),
            json!({ "mode": "public_write", "max_mb": 10 }),
        );

        service
            .publish(
                &admin_headers,
                PublishRequest {
                    slug: slug.clone(),
                    visibility: Visibility::Signed { expires_at },
                    grants: grants.clone(),
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html".to_string(),
                        bytes: b"<h1>v1</h1>".to_vec(),
                    }],
                },
            )
            .await
            .expect("publish v1");

        let sig = sign_slug(&secret, &slug, expires_at).expect("sig");
        let signed = SignedQuery {
            exp: expires_at,
            sig,
        };
        let payload = b"%PDF-1.7 sample application".to_vec();

        service
            .fs_sub_put(
                &slug,
                "uploads/app.pdf",
                (&payload, "application/pdf"),
                &[],
                Some(&signed),
            )
            .await
            .expect("fs put");

        let (fetched, ct) = service
            .fs_sub_get(&slug, "uploads/app.pdf", &[], Some(&signed))
            .await
            .expect("fs get")
            .expect("blob exists");
        assert_eq!(fetched, payload);
        assert_eq!(ct, "application/pdf");

        let (admin_bytes, admin_ct) = service
            .fs_admin_get(&admin_headers, &slug, "uploads/app.pdf")
            .await
            .expect("admin get")
            .expect("admin blob exists");
        assert_eq!(admin_bytes, payload);
        assert_eq!(admin_ct, "application/pdf");

        // Re-publishing the artifact must NOT prune `_fs/{slug}/` uploads.
        service
            .publish(
                &admin_headers,
                PublishRequest {
                    slug: slug.clone(),
                    visibility: Visibility::Signed { expires_at },
                    grants,
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html".to_string(),
                        bytes: b"<h1>v2</h1>".to_vec(),
                    }],
                },
            )
            .await
            .expect("publish v2");

        let (still_there, _) = service
            .fs_sub_get(&slug, "uploads/app.pdf", &[], Some(&signed))
            .await
            .expect("fs get after republish")
            .expect("blob must survive republish");
        assert_eq!(still_there, payload);

        service
            .fs_sub_delete(&slug, "uploads/app.pdf", &[], Some(&signed))
            .await
            .expect("fs delete");

        let after_delete = service
            .fs_sub_get(&slug, "uploads/app.pdf", &[], Some(&signed))
            .await
            .expect("fs get after delete");
        assert!(after_delete.is_none());
    }
}
