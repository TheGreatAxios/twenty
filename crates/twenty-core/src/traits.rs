use std::fmt;
use std::sync::Arc;

use serde_json::Value as JsonValue;

use crate::types::{
    Artifact, DomainBinding, Error, KvWriteOutcome, MemberRecord, OAuthCodeRecord, PluginContext,
    Principal, PublishRequest, TokenRecord,
};
use crate::validate::{BlobKey, Domain, Email, Slug};

pub trait Clock: fmt::Debug {
    fn now_unix(&self) -> i64;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait BlobStore {
    async fn put(&self, key: &BlobKey, bytes: &[u8], content_type: &str) -> Result<(), Error>;
    async fn get(&self, key: &BlobKey) -> Result<Option<(Vec<u8>, String)>, Error>;
    async fn delete(&self, key: &BlobKey) -> Result<(), Error>;
    async fn list_prefix(&self, prefix: &str) -> Result<Vec<BlobKey>, Error>;
    async fn delete_prefix(&self, slug: &Slug) -> Result<(), Error>;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait MetaStore {
    async fn put(&self, artifact: &Artifact) -> Result<(), Error>;
    async fn get(&self, slug: &Slug) -> Result<Option<Artifact>, Error>;
    async fn list(&self, owner: Option<&str>) -> Result<Vec<Artifact>, Error>;
    async fn delete(&self, slug: &Slug) -> Result<(), Error>;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait DomainStore {
    async fn put_domain(&self, binding: &DomainBinding) -> Result<(), Error>;
    async fn get_domain(&self, domain: &Domain) -> Result<Option<DomainBinding>, Error>;
    async fn list_domains_for_slug(&self, slug: &Slug) -> Result<Vec<DomainBinding>, Error>;
    async fn delete_domain(&self, domain: &Domain) -> Result<bool, Error>;
    async fn delete_domains_for_slug(&self, slug: &Slug) -> Result<(), Error>;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait DomainVerifier {
    async fn has_txt_record(&self, txt_host: &str, expected_value: &str) -> Result<bool, Error>;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait Auth {
    async fn identify(&self, headers: &[(String, String)]) -> Result<Option<Principal>, Error>;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait Mailer {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), Error>;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait KvStore {
    async fn kv_get(&self, slug: &str, key: &str) -> Result<Option<JsonValue>, Error>;
    async fn kv_set(&self, slug: &str, key: &str, value: &JsonValue) -> Result<(), Error>;
    async fn kv_set_capped(
        &self,
        slug: &str,
        key: &str,
        value: &JsonValue,
        if_absent: bool,
        max_rows: Option<usize>,
    ) -> Result<KvWriteOutcome, Error>;
    async fn kv_list(&self, slug: &str, prefix: &str) -> Result<Vec<(String, JsonValue)>, Error>;
    async fn kv_delete(&self, slug: &str, key: &str) -> Result<bool, Error>;
    async fn kv_delete_slug(&self, slug: &str) -> Result<(), Error>;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait MemberStore {
    async fn add_member(
        &self,
        email: &Email,
        role: &str,
        scopes: &[String],
        created_at: i64,
    ) -> Result<(), Error>;
    async fn remove_member(&self, email: &Email) -> Result<bool, Error>;
    async fn get_member(&self, email: &Email) -> Result<Option<MemberRecord>, Error>;
    async fn list_members(&self) -> Result<Vec<MemberRecord>, Error>;
    async fn is_member(&self, email: &Email) -> Result<bool, Error>;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait TokenStore: fmt::Debug {
    async fn create_token(&self, token_hash: &str, record: &TokenRecord) -> Result<(), Error>;
    async fn lookup_token_by_hash(&self, token_hash: &str) -> Result<Option<TokenRecord>, Error>;
    async fn list_tokens(&self) -> Result<Vec<TokenRecord>, Error>;
    async fn revoke_token(&self, id: &str, revoked_at: i64) -> Result<bool, Error>;
    async fn revoke_tokens_for_principal(
        &self,
        principal_email: &str,
        revoked_at: i64,
    ) -> Result<u64, Error>;
    async fn put_oauth_code(&self, code: &OAuthCodeRecord) -> Result<(), Error>;
    async fn consume_oauth_code(
        &self,
        code_hash: &str,
        now_unix: i64,
    ) -> Result<Option<OAuthCodeRecord>, Error>;
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait Plugin {
    fn id(&self) -> &'static str;

    async fn before_publish(&self, _req: &mut PublishRequest) -> Result<(), Error> {
        Ok(())
    }

    async fn after_publish(&self, _artifact: &Artifact) -> Result<(), Error> {
        Ok(())
    }

    async fn on_delete(&self, _slug: &Slug) -> Result<(), Error> {
        Ok(())
    }

    async fn before_serve(
        &self,
        _artifact: &Artifact,
        _headers: &mut Vec<(String, String)>,
    ) -> Result<(), Error> {
        Ok(())
    }

    fn capabilities_schema(&self, _policy: &JsonValue) -> JsonValue {
        JsonValue::Null
    }

    fn client_snippet(&self, _policy: &JsonValue) -> Option<String> {
        None
    }

    async fn handle(
        &self,
        _ctx: PluginContext,
        _method: &str,
        _body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Err(Error::NotFound(format!(
            "plugin '{}' does not handle runtime calls",
            self.id()
        )))
    }
}

macro_rules! dyn_alias {
    ($($alias:ident => $trait:ident),+ $(,)?) => {
        $(
            #[cfg(not(target_arch = "wasm32"))]
            pub type $alias = Arc<dyn $trait + Send + Sync>;
            #[cfg(target_arch = "wasm32")]
            pub type $alias = Arc<dyn $trait>;
        )+
    };
}

dyn_alias!(
    DynBlobStore => BlobStore,
    DynMetaStore => MetaStore,
    DynAuth => Auth,
    DynClock => Clock,
    DynPlugin => Plugin,
    DynDomainStore => DomainStore,
    DynDomainVerifier => DomainVerifier,
    DynKvStore => KvStore,
    DynMemberStore => MemberStore,
    DynTokenStore => TokenStore,
);
