use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use twenty_core::{BlobKey, BlobStore, Error, Slug};

const BLOB_MAGIC: &[u8; 4] = b"TW20";
const HEADER_PREFIX_LEN: usize = 6; // 4-byte magic + 2-byte big-endian content-type length
const TMP_PREFIX: &str = ".twenty-tmp.";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Path-safe local filesystem [`BlobStore`].
///
/// Stores each blob and its content-type in a single length-prefixed file written
/// atomically via temp file + rename under `<root>/<key>`, rejects path traversal and
/// symlink escapes, and offloads blocking filesystem I/O onto Tokio's blocking pool.
#[derive(Debug, Clone)]
pub struct LocalFsBlobStore {
    root: PathBuf,
}

impl LocalFsBlobStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, Error> {
        let root_ref = root.as_ref();
        fs::create_dir_all(root_ref).map_err(|err| {
            Error::Storage(format!("failed to create blob root directory: {err}"))
        })?;
        let canonical = fs::canonicalize(root_ref).map_err(|err| {
            Error::Storage(format!("failed to canonicalize blob root directory: {err}"))
        })?;
        Ok(Self { root: canonical })
    }

    async fn run_blocking<F, T>(&self, label: &'static str, f: F) -> Result<T, Error>
    where
        F: FnOnce(Self) -> Result<T, Error> + Send + 'static,
        T: Send + 'static,
    {
        let store = self.clone();
        tokio::task::spawn_blocking(move || f(store))
            .await
            .map_err(|err| Error::Storage(format!("blob {label} task failed: {err}")))?
    }

    fn resolve_key(&self, key: &BlobKey) -> Result<PathBuf, Error> {
        let target = self.root.join(key.as_str());
        self.ensure_within_root(&target)?;
        Ok(target)
    }

    fn ensure_within_root(&self, candidate: &Path) -> Result<(), Error> {
        // Walk up to the deepest existing ancestor (including dangling symlinks via
        // `symlink_metadata`) and verify its canonical path stays inside `self.root`.
        let mut current = candidate;
        loop {
            if fs::symlink_metadata(current).is_ok() {
                let canonical = fs::canonicalize(current).map_err(|err| {
                    Error::Storage(format!("failed to canonicalize storage path: {err}"))
                })?;
                if !canonical.starts_with(&self.root) {
                    return Err(Error::InvalidInput(
                        "resolved path escapes blob root".to_string(),
                    ));
                }
                return Ok(());
            }
            match current.parent() {
                Some(parent) => current = parent,
                None => {
                    return Err(Error::InvalidInput(
                        "resolved path has no root ancestor".to_string(),
                    ));
                }
            }
        }
    }

    fn atomic_write(&self, target: &Path, framed: &[u8]) -> Result<(), Error> {
        let parent = target
            .parent()
            .ok_or_else(|| Error::Storage("target path has no parent directory".to_string()))?;
        fs::create_dir_all(parent)
            .map_err(|err| Error::Storage(format!("failed to create parent directory: {err}")))?;
        self.ensure_within_root(parent)?;

        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_path = parent.join(format!("{TMP_PREFIX}{pid}.{seq}"));

        let write_result = (|| -> Result<(), Error> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|err| Error::Storage(format!("failed to create temp file: {err}")))?;
            file.write_all(framed)
                .map_err(|err| Error::Storage(format!("failed to write temp file: {err}")))?;
            file.sync_all()
                .map_err(|err| Error::Storage(format!("failed to sync temp file: {err}")))?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(Error::Storage(format!(
                "failed to atomically rename blob into place: {err}"
            )));
        }

        Ok(())
    }

    fn put_framed_blocking(&self, key: &BlobKey, framed: &[u8]) -> Result<(), Error> {
        let target = self.resolve_key(key)?;
        self.atomic_write(&target, framed)
    }

    fn get_blocking(&self, key: &BlobKey) -> Result<Option<(Vec<u8>, String)>, Error> {
        let target = self.root.join(key.as_str());
        let canonical = match fs::canonicalize(&target) {
            Ok(path) => path,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(Error::Storage(format!(
                    "failed to canonicalize blob path: {err}"
                )));
            }
        };
        if !canonical.starts_with(&self.root) {
            return Err(Error::InvalidInput(
                "resolved path escapes blob root".to_string(),
            ));
        }
        if canonical.is_dir() {
            return Ok(None);
        }

        let raw = match fs::read(&canonical) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(Error::Storage(format!("failed to read blob: {err}"))),
        };
        decode_framed_blob(&raw).map(Some)
    }

    fn delete_blocking(&self, key: &BlobKey) -> Result<(), Error> {
        let target = self.resolve_key(key)?;
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::InvalidInput(
                    "refusing to delete symlinked blob".to_string(),
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(Error::Storage(format!("failed to inspect blob: {err}")));
            }
        }
        match fs::remove_file(&target) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Error::Storage(format!("failed to remove blob: {err}"))),
        }
    }

    fn list_prefix_blocking(&self, prefix: &str) -> Result<Vec<BlobKey>, Error> {
        if prefix.contains("..") || prefix.contains('\\') || prefix.contains('\0') {
            return Err(Error::InvalidInput("invalid list prefix".to_string()));
        }
        let mut out = Vec::new();
        self.walk_dir(&self.root, prefix, &mut out)?;
        out.sort();
        Ok(out)
    }

    fn walk_dir(&self, dir: &Path, prefix: &str, out: &mut Vec<BlobKey>) -> Result<(), Error> {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(Error::Storage(format!(
                    "failed to read blob directory: {err}"
                )));
            }
        };

        for entry_res in entries {
            let entry = entry_res
                .map_err(|err| Error::Storage(format!("failed to read directory entry: {err}")))?;
            let file_name = entry.file_name();
            if let Some(name) = file_name.to_str() {
                if name.starts_with(TMP_PREFIX) {
                    continue;
                }
            }
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(Error::Storage(format!("failed to inspect path: {err}")));
                }
            };
            if meta.file_type().is_symlink() || (!meta.is_dir() && !meta.is_file()) {
                continue;
            }
            let rel = path.strip_prefix(&self.root).map_err(|err| {
                Error::Storage(format!("failed to compute relative blob key: {err}"))
            })?;
            let Some(joined) = rel
                .components()
                .map(|comp| comp.as_os_str().to_str())
                .collect::<Option<Vec<_>>>()
                .map(|parts| parts.join("/"))
            else {
                continue;
            };
            if meta.is_dir() {
                let dir_prefix = format!("{joined}/");
                if dir_prefix.starts_with(prefix) || prefix.starts_with(&dir_prefix) {
                    self.walk_dir(&path, prefix, out)?;
                }
            } else if joined.starts_with(prefix) {
                if let Ok(key) = BlobKey::try_from(joined) {
                    out.push(key);
                }
            }
        }
        Ok(())
    }

    fn delete_prefix_blocking(&self, slug: &Slug) -> Result<(), Error> {
        let target = self.root.join(slug.as_str());
        if target.parent() != Some(self.root.as_path()) {
            return Err(Error::InvalidInput(
                "delete_prefix target is not a direct child of root".to_string(),
            ));
        }
        let meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(Error::Storage(format!(
                    "failed to inspect slug directory: {err}"
                )));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(Error::InvalidInput(
                "refusing to delete symlinked slug directory".to_string(),
            ));
        }
        let canonical = match fs::canonicalize(&target) {
            Ok(path) => path,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(Error::Storage(format!(
                    "failed to canonicalize slug directory: {err}"
                )));
            }
        };
        if !canonical.starts_with(&self.root) || canonical == self.root {
            return Err(Error::InvalidInput(
                "delete_prefix target escapes blob root".to_string(),
            ));
        }
        match fs::remove_dir_all(&canonical) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Error::Storage(format!(
                "failed to remove slug directory: {err}"
            ))),
        }
    }
}

fn decode_framed_blob(raw: &[u8]) -> Result<(Vec<u8>, String), Error> {
    let header = raw
        .get(..HEADER_PREFIX_LEN)
        .ok_or_else(|| Error::Storage("corrupt blob header".to_string()))?;
    let (magic, len_bytes) = header.split_at(4);
    if magic != BLOB_MAGIC {
        return Err(Error::Storage("corrupt blob header".to_string()));
    }
    let ct_len_arr: [u8; 2] = len_bytes
        .try_into()
        .map_err(|_| Error::Storage("corrupt blob header".to_string()))?;
    let ct_len = usize::from(u16::from_be_bytes(ct_len_arr));
    let body_start = HEADER_PREFIX_LEN
        .checked_add(ct_len)
        .ok_or_else(|| Error::Storage("blob header length overflow".to_string()))?;
    let ct_bytes = raw
        .get(HEADER_PREFIX_LEN..body_start)
        .ok_or_else(|| Error::Storage("truncated blob header".to_string()))?;
    let body = raw
        .get(body_start..)
        .ok_or_else(|| Error::Storage("truncated blob header".to_string()))?;
    let content_type = std::str::from_utf8(ct_bytes)
        .map_err(|err| Error::Storage(format!("invalid blob content-type UTF-8: {err}")))?
        .to_string();
    Ok((body.to_vec(), content_type))
}

#[async_trait::async_trait]
impl BlobStore for LocalFsBlobStore {
    async fn put(&self, key: &BlobKey, bytes: &[u8], content_type: &str) -> Result<(), Error> {
        let ct_bytes = content_type.as_bytes();
        let ct_len = u16::try_from(ct_bytes.len())
            .map_err(|_| Error::InvalidInput("content-type header too long".to_string()))?;
        let mut framed = Vec::with_capacity(HEADER_PREFIX_LEN + ct_bytes.len() + bytes.len());
        framed.extend_from_slice(BLOB_MAGIC);
        framed.extend_from_slice(&ct_len.to_be_bytes());
        framed.extend_from_slice(ct_bytes);
        framed.extend_from_slice(bytes);

        let key = key.clone();
        self.run_blocking("put", move |store| store.put_framed_blocking(&key, &framed))
            .await
    }

    async fn get(&self, key: &BlobKey) -> Result<Option<(Vec<u8>, String)>, Error> {
        let key = key.clone();
        self.run_blocking("get", move |store| store.get_blocking(&key))
            .await
    }

    async fn delete(&self, key: &BlobKey) -> Result<(), Error> {
        let key = key.clone();
        self.run_blocking("delete", move |store| store.delete_blocking(&key))
            .await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<BlobKey>, Error> {
        let prefix = prefix.to_string();
        self.run_blocking("list_prefix", move |store| {
            store.list_prefix_blocking(&prefix)
        })
        .await
    }

    async fn delete_prefix(&self, slug: &Slug) -> Result<(), Error> {
        let slug = slug.clone();
        self.run_blocking("delete_prefix", move |store| {
            store.delete_prefix_blocking(&slug)
        })
        .await
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn key(s: &str) -> BlobKey {
        BlobKey::try_from(s).expect("valid key")
    }

    #[tokio::test]
    async fn roundtrip_list_delete_and_delete_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = LocalFsBlobStore::new(dir.path()).expect("store");

        store
            .put(&key("demo-site/index.html"), b"<h1>hi</h1>", "text/html")
            .await
            .expect("put index");
        store
            .put(
                &key("demo-site/assets/app.js"),
                b"console.log(1)",
                "application/javascript",
            )
            .await
            .expect("put js");
        store
            .put(&key("other-site/index.html"), b"keep", "text/html")
            .await
            .expect("put other");

        assert!(!dir.path().join("demo-site/.twenty-ct").exists());

        let (bytes, ct) = store
            .get(&key("demo-site/index.html"))
            .await
            .expect("get")
            .expect("present");
        assert_eq!(bytes, b"<h1>hi</h1>");
        assert_eq!(ct, "text/html");

        let listed = store.list_prefix("demo-site/").await.expect("list_prefix");
        assert_eq!(
            listed,
            vec![key("demo-site/assets/app.js"), key("demo-site/index.html")]
        );

        store
            .delete(&key("demo-site/assets/app.js"))
            .await
            .expect("delete single");
        assert_eq!(
            store
                .get(&key("demo-site/assets/app.js"))
                .await
                .expect("get deleted"),
            None
        );

        store
            .delete_prefix(&Slug::try_from("demo-site").expect("slug"))
            .await
            .expect("delete_prefix");
        assert_eq!(
            store
                .get(&key("demo-site/index.html"))
                .await
                .expect("get gone"),
            None
        );
        assert!(store
            .get(&key("other-site/index.html"))
            .await
            .expect("get other")
            .is_some());
    }

    #[tokio::test]
    async fn get_returns_none_for_directory_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = LocalFsBlobStore::new(dir.path()).expect("store");

        store
            .put(
                &key("demo-site/docs/index.html"),
                b"<h1>docs</h1>",
                "text/html",
            )
            .await
            .expect("put docs index");

        let result = store
            .get(&key("demo-site/docs"))
            .await
            .expect("get dir key");
        assert_eq!(result, None);
    }
}
