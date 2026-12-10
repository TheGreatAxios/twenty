use std::fmt;

use crate::blob_json::{get_json, list_json, put_json};
use crate::{BlobKey, DynBlobStore, Email, Error, MemberRecord, MemberStore};

const MEMBER_LABEL: &str = "member record";
const MEMBER_PREFIX: &str = "_sys/members/";

/// Zero-database [`MemberStore`] backed by any [`crate::BlobStore`].
///
/// Stores each member record at `_sys/members/<email>.json` (outside the served `<slug>/...`
/// namespace) and enumerates members via `BlobStore::list_prefix("_sys/members/")`.
#[derive(Clone)]
pub struct BlobMemberStore {
    blobs: DynBlobStore,
}

impl fmt::Debug for BlobMemberStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobMemberStore").finish_non_exhaustive()
    }
}

impl BlobMemberStore {
    pub fn new(blobs: DynBlobStore) -> Self {
        Self { blobs }
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl MemberStore for BlobMemberStore {
    async fn add_member(
        &self,
        email: &Email,
        role: &str,
        scopes: &[String],
        created_at: i64,
    ) -> Result<(), Error> {
        let key = BlobKey::member(email)?;
        let record = MemberRecord {
            email: email.clone(),
            role: role.to_string(),
            scopes: scopes.to_vec(),
            created_at,
        };
        put_json(&self.blobs, &key, &record, MEMBER_LABEL).await
    }

    async fn remove_member(&self, email: &Email) -> Result<bool, Error> {
        let key = BlobKey::member(email)?;
        let existed = self.blobs.get(&key).await?.is_some();
        if existed {
            self.blobs.delete(&key).await?;
        }
        Ok(existed)
    }

    async fn get_member(&self, email: &Email) -> Result<Option<MemberRecord>, Error> {
        let key = BlobKey::member(email)?;
        get_json(&self.blobs, &key, MEMBER_LABEL).await
    }

    async fn list_members(&self) -> Result<Vec<MemberRecord>, Error> {
        let mut results: Vec<MemberRecord> =
            list_json(&self.blobs, MEMBER_PREFIX, MEMBER_LABEL).await?;
        results.sort_by(|a, b| a.email.cmp(&b.email));
        Ok(results)
    }

    async fn is_member(&self, email: &Email) -> Result<bool, Error> {
        Ok(self.get_member(email).await?.is_some())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use crate::InMemoryBlobStore;

    use super::*;

    #[tokio::test]
    async fn add_check_list_and_remove_members() {
        let blobs: DynBlobStore = Arc::new(InMemoryBlobStore::new());
        let store = BlobMemberStore::new(Arc::clone(&blobs));
        let alice = Email::try_from("Alice@Example.com").expect("alice");
        let bob = Email::try_from("bob@example.com").expect("bob");

        assert!(!store.is_member(&alice).await.expect("not yet member"));

        store
            .add_member(&bob, "member", &["read".to_string()], 1_700_000_001)
            .await
            .expect("add bob");
        store
            .add_member(&alice, "admin", &["publish".to_string()], 1_700_000_000)
            .await
            .expect("add alice");

        assert!(blobs
            .get(&BlobKey::member(&alice).expect("key"))
            .await
            .expect("raw blob")
            .is_some());
        assert!(store.is_member(&alice).await.expect("alice is member"));
        assert!(store.is_member(&bob).await.expect("bob is member"));

        let members = store.list_members().await.expect("list");
        assert_eq!(members.len(), 2);
        assert_eq!(
            members.first().map(|m| m.email.as_str()),
            Some("alice@example.com")
        );
        assert_eq!(
            members.get(1).map(|m| m.email.as_str()),
            Some("bob@example.com")
        );

        assert!(store.remove_member(&alice).await.expect("remove alice"));
        assert!(!store
            .remove_member(&alice)
            .await
            .expect("remove missing alice"));
        assert!(!store.is_member(&alice).await.expect("alice removed"));
        assert_eq!(store.list_members().await.expect("remaining").len(), 1);
    }
}
