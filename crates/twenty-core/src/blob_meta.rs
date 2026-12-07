use std::fmt;

use crate::blob_json::{get_json, list_json, put_json};
use crate::{Artifact, BlobKey, DynBlobStore, Error, MetaStore, Slug};

const META_PREFIX: &str = "_meta/";
const META_LABEL: &str = "artifact meta";

/// Zero-database [`MetaStore`] backed by any [`crate::BlobStore`].
///
/// Stores each artifact's metadata at `_meta/<slug>.json` (outside the served `<slug>/...`
/// namespace) and enumerates artifacts via `BlobStore::list_prefix("_meta/")`.
#[derive(Clone)]
pub struct BlobMetaStore {
    blobs: DynBlobStore,
}

impl fmt::Debug for BlobMetaStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobMetaStore").finish_non_exhaustive()
    }
}

impl BlobMetaStore {
    pub fn new(blobs: DynBlobStore) -> Self {
        Self { blobs }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MetaStore for BlobMetaStore {
    async fn put(&self, artifact: &Artifact) -> Result<(), Error> {
        let key = BlobKey::meta(&artifact.slug);
        put_json(&self.blobs, &key, artifact, META_LABEL).await
    }

    async fn get(&self, slug: &Slug) -> Result<Option<Artifact>, Error> {
        let key = BlobKey::meta(slug);
        get_json(&self.blobs, &key, META_LABEL).await
    }

    async fn list(&self, owner: Option<&str>) -> Result<Vec<Artifact>, Error> {
        let mut results: Vec<Artifact> = list_json(&self.blobs, META_PREFIX, META_LABEL).await?;
        if let Some(expected) = owner {
            results.retain(|artifact| artifact.owner == expected);
        }
        results.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(results)
    }

    async fn delete(&self, slug: &Slug) -> Result<(), Error> {
        let key = BlobKey::meta(slug);
        self.blobs.delete(&key).await
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use crate::{InMemoryBlobStore, Visibility};

    use super::*;

    fn sample_artifact(slug: &str, owner: &str) -> Artifact {
        Artifact {
            slug: Slug::try_from(slug).expect("slug"),
            content_type: "text/html".to_string(),
            size_bytes: 42,
            visibility: Visibility::Public,
            owner: owner.to_string(),
            grants: BTreeMap::new(),
            created_at: 1_700_000_000,
        }
    }

    #[tokio::test]
    async fn roundtrip_list_and_delete() {
        let blobs: DynBlobStore = Arc::new(InMemoryBlobStore::new());
        let store = BlobMetaStore::new(Arc::clone(&blobs));
        let a1 = sample_artifact("alpha-doc", "alice@example.com");
        let a2 = sample_artifact("beta-doc", "bob@example.com");

        store.put(&a1).await.expect("put a1");
        store.put(&a2).await.expect("put a2");

        assert!(blobs
            .get(&BlobKey::meta(&a1.slug))
            .await
            .expect("raw meta")
            .is_some());
        assert!(blobs
            .get(&BlobKey::try_from("_meta/_index.json").expect("key"))
            .await
            .expect("index must not exist")
            .is_none());

        assert_eq!(store.get(&a1.slug).await.expect("get a1"), Some(a1.clone()));
        assert_eq!(store.list(None).await.expect("list all").len(), 2);

        let alice_docs = store
            .list(Some("alice@example.com"))
            .await
            .expect("list alice");
        assert_eq!(alice_docs, vec![a1.clone()]);

        store.delete(&a1.slug).await.expect("delete a1");
        assert_eq!(store.get(&a1.slug).await.expect("get deleted"), None);
        assert!(blobs
            .get(&BlobKey::meta(&a1.slug))
            .await
            .expect("meta physically deleted")
            .is_none());
        assert_eq!(store.list(None).await.expect("list remaining"), vec![a2]);
    }
}
