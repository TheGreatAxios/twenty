use std::fmt;

use crate::blob_json::{get_json, list_json, put_json};
use crate::{BlobKey, Domain, DomainBinding, DomainStore, DynBlobStore, Error, Slug};

const DOMAIN_PREFIX: &str = "_domains/";
const DOMAIN_LABEL: &str = "domain binding";

/// Zero-database [`DomainStore`] backed by any [`crate::BlobStore`].
///
/// Stores each custom domain binding at `_domains/<domain>.json` (outside the served `<slug>/...`
/// namespace) and enumerates bindings via `BlobStore::list_prefix("_domains/")`.
#[derive(Clone)]
pub struct BlobDomainStore {
    blobs: DynBlobStore,
}

impl fmt::Debug for BlobDomainStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobDomainStore").finish_non_exhaustive()
    }
}

impl BlobDomainStore {
    pub fn new(blobs: DynBlobStore) -> Self {
        Self { blobs }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl DomainStore for BlobDomainStore {
    async fn put_domain(&self, binding: &DomainBinding) -> Result<(), Error> {
        let key = BlobKey::domain(&binding.domain);
        put_json(&self.blobs, &key, binding, DOMAIN_LABEL).await
    }

    async fn get_domain(&self, domain: &Domain) -> Result<Option<DomainBinding>, Error> {
        let key = BlobKey::domain(domain);
        get_json(&self.blobs, &key, DOMAIN_LABEL).await
    }

    async fn list_domains_for_slug(&self, slug: &Slug) -> Result<Vec<DomainBinding>, Error> {
        let mut results: Vec<DomainBinding> =
            list_json(&self.blobs, DOMAIN_PREFIX, DOMAIN_LABEL).await?;
        results.retain(|binding| binding.slug == *slug);
        results.sort_by(|a, b| a.domain.cmp(&b.domain));
        Ok(results)
    }

    async fn delete_domain(&self, domain: &Domain) -> Result<bool, Error> {
        let key = BlobKey::domain(domain);
        let existed = self.blobs.get(&key).await?.is_some();
        if existed {
            self.blobs.delete(&key).await?;
        }
        Ok(existed)
    }

    async fn delete_domains_for_slug(&self, slug: &Slug) -> Result<(), Error> {
        let bindings = self.list_domains_for_slug(slug).await?;
        for binding in bindings {
            let key = BlobKey::domain(&binding.domain);
            self.blobs.delete(&key).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use crate::{DomainStatus, InMemoryBlobStore};

    use super::*;

    fn sample_binding(domain: &str, slug: &str) -> DomainBinding {
        DomainBinding {
            domain: Domain::try_from(domain).expect("domain"),
            slug: Slug::try_from(slug).expect("slug"),
            owner: "alice@example.com".to_string(),
            state: DomainStatus::Pending {
                token: "tok-123".to_string(),
                created_at: 1_700_000_000,
            },
        }
    }

    #[tokio::test]
    async fn roundtrip_list_and_delete_domains() {
        let blobs: DynBlobStore = Arc::new(InMemoryBlobStore::new());
        let store = BlobDomainStore::new(Arc::clone(&blobs));

        let alpha = Slug::try_from("alpha").expect("slug");
        let beta = Slug::try_from("beta").expect("slug");
        let d1 = sample_binding("docs.example.test", "alpha");
        let d2 = sample_binding("app.example.test", "alpha");
        let d3 = sample_binding("beta.example.test", "beta");

        store.put_domain(&d1).await.expect("put d1");
        store.put_domain(&d2).await.expect("put d2");
        store.put_domain(&d3).await.expect("put d3");

        assert!(blobs
            .get(&BlobKey::domain(&d1.domain))
            .await
            .expect("raw blob")
            .is_some());
        assert_eq!(
            store.get_domain(&d1.domain).await.expect("get d1"),
            Some(d1.clone())
        );

        let alpha_domains = store
            .list_domains_for_slug(&alpha)
            .await
            .expect("list alpha");
        assert_eq!(alpha_domains, vec![d2.clone(), d1.clone()]);

        assert!(store.delete_domain(&d1.domain).await.expect("delete d1"));
        assert!(!store
            .delete_domain(&d1.domain)
            .await
            .expect("delete missing"));
        assert_eq!(store.get_domain(&d1.domain).await.expect("get gone"), None);

        store
            .delete_domains_for_slug(&alpha)
            .await
            .expect("delete alpha domains");
        assert_eq!(
            store
                .list_domains_for_slug(&alpha)
                .await
                .expect("alpha empty"),
            Vec::new()
        );
        assert_eq!(
            store.list_domains_for_slug(&beta).await.expect("beta kept"),
            vec![d3]
        );
    }
}
