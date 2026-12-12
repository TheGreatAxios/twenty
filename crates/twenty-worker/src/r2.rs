use std::fmt;

use twenty_core::{AssetStore, BlobKey, Error, Slug};
use worker::send::SendWrapper;
use worker::{Bucket, HttpMetadata};

const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";
const MAX_DELETE_BATCH: usize = 1_000;
const MAX_LIST_PAGES: usize = 100;

/// Cloudflare R2 implementation of [`AssetStore`].
#[derive(Clone)]
pub(crate) struct R2AssetStore {
    bucket: SendWrapper<Bucket>,
}

impl fmt::Debug for R2AssetStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("R2AssetStore").finish_non_exhaustive()
    }
}

impl R2AssetStore {
    pub(crate) fn new(bucket: Bucket) -> Self {
        Self {
            bucket: SendWrapper::new(bucket),
        }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl AssetStore for R2AssetStore {
    async fn put(&self, key: &BlobKey, bytes: &[u8], content_type: &str) -> Result<(), Error> {
        let metadata = HttpMetadata {
            content_type: Some(content_type.to_string()),
            ..HttpMetadata::default()
        };
        self.bucket
            .put(key.as_str(), bytes.to_vec())
            .http_metadata(metadata)
            .execute()
            .await
            .map_err(|err| Error::Storage(format!("r2 put failed for '{key}': {err}")))?;
        Ok(())
    }

    async fn get(&self, key: &BlobKey) -> Result<Option<(Vec<u8>, String)>, Error> {
        let Some(object) = self
            .bucket
            .get(key.as_str())
            .execute()
            .await
            .map_err(|err| Error::Storage(format!("r2 get failed for '{key}': {err}")))?
        else {
            return Ok(None);
        };

        let content_type = object
            .http_metadata()
            .content_type
            .unwrap_or_else(|| DEFAULT_CONTENT_TYPE.to_string());
        let body = object
            .body()
            .ok_or_else(|| Error::Storage(format!("r2 object '{key}' missing body")))?;
        let bytes = body
            .bytes()
            .await
            .map_err(|err| Error::Storage(format!("r2 read body failed for '{key}': {err}")))?;
        Ok(Some((bytes, content_type)))
    }

    async fn delete(&self, key: &BlobKey) -> Result<(), Error> {
        self.bucket
            .delete(key.as_str())
            .await
            .map_err(|err| Error::Storage(format!("r2 delete failed for '{key}': {err}")))?;
        Ok(())
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<BlobKey>, Error> {
        let mut cursor: Option<String> = None;
        let mut out = Vec::new();

        for _ in 0..MAX_LIST_PAGES {
            let mut req = self.bucket.list().prefix(prefix.to_string());
            if let Some(ref cur) = cursor {
                req = req.cursor(cur.clone());
            }
            let listed = req
                .execute()
                .await
                .map_err(|err| Error::Storage(format!("r2 list failed for '{prefix}': {err}")))?;

            for obj in listed.objects() {
                if let Ok(key) = BlobKey::try_from(obj.key()) {
                    out.push(key);
                }
            }

            if !listed.truncated() {
                return Ok(out);
            }
            let Some(next_cursor) = listed.cursor() else {
                return Ok(out);
            };
            cursor = Some(next_cursor);
        }

        Err(Error::Storage(format!(
            "r2 list_prefix exceeded pagination limit for '{prefix}'"
        )))
    }

    async fn delete_prefix(&self, slug: &Slug) -> Result<(), Error> {
        let prefix = format!("{slug}/");
        let keys: Vec<String> = self
            .list_prefix(&prefix)
            .await?
            .into_iter()
            .map(BlobKey::into_string)
            .collect();
        for chunk in keys.chunks(MAX_DELETE_BATCH) {
            self.bucket
                .delete_multiple(chunk.to_vec())
                .await
                .map_err(|err| {
                    Error::Storage(format!("r2 delete_multiple failed for '{slug}': {err}"))
                })?;
        }
        Ok(())
    }
}
