use crate::{BlobKey, DynBlobStore, Error};
use serde::de::DeserializeOwned;
use serde::Serialize;

const JSON_CONTENT_TYPE: &str = "application/json";

pub(crate) async fn put_json<T: Serialize>(
    blobs: &DynBlobStore,
    key: &BlobKey,
    value: &T,
    label: &str,
) -> Result<(), Error> {
    let bytes = serde_json::to_vec(value)
        .map_err(|err| Error::Storage(format!("failed to serialize {label}: {err}")))?;
    blobs.put(key, &bytes, JSON_CONTENT_TYPE).await
}

pub(crate) async fn get_json<T: DeserializeOwned>(
    blobs: &DynBlobStore,
    key: &BlobKey,
    label: &str,
) -> Result<Option<T>, Error> {
    let Some((bytes, _)) = blobs.get(key).await? else {
        return Ok(None);
    };
    let parsed = serde_json::from_slice(&bytes)
        .map_err(|err| Error::Storage(format!("failed to deserialize {label}: {err}")))?;
    Ok(Some(parsed))
}

#[allow(clippy::case_sensitive_file_extension_comparisons)]
pub(crate) async fn list_json<T: DeserializeOwned>(
    blobs: &DynBlobStore,
    prefix: &str,
    label: &str,
) -> Result<Vec<T>, Error> {
    let keys = blobs.list_prefix(prefix).await?;
    let mut results = Vec::new();
    for key in keys {
        if !key.as_str().ends_with(".json") {
            continue;
        }
        if let Some(item) = get_json(blobs, &key, label).await? {
            results.push(item);
        }
    }
    Ok(results)
}
