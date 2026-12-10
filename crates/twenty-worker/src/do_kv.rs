use std::fmt;

use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use twenty_core::{
    parse_doh_txt_match, DomainVerifier, Error, KvStore, KvWriteOutcome, OAuthCodeRecord,
    TokenRecord, TokenStore, DEFAULT_DOH_ENDPOINT, DOH_MAX_RESPONSE_BYTES,
};
use wasm_bindgen::JsValue;
use worker::send::SendWrapper;
use worker::{Fetch, Headers, Method, ObjectNamespace, Request, RequestInit, Stub, Url};

const AUTH_DO_NAME: &str = "_auth";
const DO_BASE_URL: &str = "https://artifact.internal";

#[derive(Debug, Deserialize)]
struct KvGetResponse {
    found: bool,
    #[serde(default)]
    value: JsonValue,
}

#[derive(Debug, Deserialize)]
struct KvCappedResponse {
    outcome: KvWriteOutcome,
}

#[derive(Debug, Deserialize)]
struct KvDeleteResponse {
    deleted: bool,
}

#[derive(Debug, Deserialize)]
struct KvListItem {
    key: String,
    value: JsonValue,
}

#[derive(Debug, Deserialize)]
struct KvListResponse {
    items: Vec<KvListItem>,
}

#[derive(Debug, Deserialize)]
struct AuthLookupTokenResponse {
    record: Option<TokenRecord>,
}

#[derive(Debug, Deserialize)]
struct AuthListTokensResponse {
    tokens: Vec<TokenRecord>,
}

#[derive(Debug, Deserialize)]
struct AuthRevokeTokenResponse {
    revoked: bool,
}

#[derive(Debug, Deserialize)]
struct AuthRevokePrincipalTokensResponse {
    revoked: u64,
}

#[derive(Debug, Deserialize)]
struct AuthConsumeOAuthCodeResponse {
    record: Option<OAuthCodeRecord>,
}

fn build_url_with_query(base: &str, params: &[(&str, &str)]) -> Result<String, Error> {
    let mut url = Url::parse(base)
        .map_err(|err| Error::Storage(format!("failed to parse internal URL '{base}': {err}")))?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    Ok(url.into())
}

fn build_json_request(method: Method, url: &str, body: &JsonValue) -> Result<Request, Error> {
    let encoded = serde_json::to_string(body)
        .map_err(|err| Error::Storage(format!("failed to encode DO request body: {err}")))?;
    let headers = Headers::new();
    headers
        .set("Content-Type", "application/json")
        .map_err(|err| Error::Storage(format!("failed to set DO request header: {err}")))?;
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_body(Some(JsValue::from_str(&encoded)));
    Request::new_with_init(url, &init)
        .map_err(|err| Error::Storage(format!("failed to construct DO request: {err}")))
}

fn build_empty_request(method: Method, url: &str) -> Result<Request, Error> {
    let mut init = RequestInit::new();
    init.with_method(method);
    Request::new_with_init(url, &init)
        .map_err(|err| Error::Storage(format!("failed to construct DO request: {err}")))
}

/// Cloudflare Durable Object implementation of [`KvStore`] keyed per artifact slug.
#[derive(Clone)]
pub(crate) struct ArtifactDoKvStore {
    namespace: SendWrapper<ObjectNamespace>,
}

impl fmt::Debug for ArtifactDoKvStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactDoKvStore").finish_non_exhaustive()
    }
}

impl ArtifactDoKvStore {
    pub(crate) fn new(namespace: ObjectNamespace) -> Self {
        Self {
            namespace: SendWrapper::new(namespace),
        }
    }

    fn stub_for_slug(&self, slug: &str) -> Result<Stub, Error> {
        let id = self
            .namespace
            .id_from_name(slug)
            .map_err(|err| Error::Storage(format!("failed to derive DO id for '{slug}': {err}")))?;
        id.get_stub()
            .map_err(|err| Error::Storage(format!("failed to get DO stub for '{slug}': {err}")))
    }

    async fn send_do_request(&self, slug: &str, req: Request) -> Result<Vec<u8>, Error> {
        let stub = self.stub_for_slug(slug)?;
        let mut resp = stub
            .fetch_with_request(req)
            .await
            .map_err(|err| Error::Storage(format!("DO fetch failed for '{slug}': {err}")))?;
        let status = resp.status_code();
        let bytes = resp.bytes().await.map_err(|err| {
            Error::Storage(format!("DO response read failed for '{slug}': {err}"))
        })?;
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&bytes);
            return Err(Error::Storage(format!(
                "DO returned HTTP {status} for '{slug}': {text}"
            )));
        }
        Ok(bytes)
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl KvStore for ArtifactDoKvStore {
    async fn kv_get(&self, slug: &str, key: &str) -> Result<Option<JsonValue>, Error> {
        let url = build_url_with_query(&format!("{DO_BASE_URL}/kv/get"), &[("key", key)])?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(slug, req).await?;
        let parsed: KvGetResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO kv_get: {err}")))?;
        if parsed.found {
            Ok(Some(parsed.value))
        } else {
            Ok(None)
        }
    }

    async fn kv_set(&self, slug: &str, key: &str, value: &JsonValue) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/kv/put");
        let req = build_json_request(Method::Post, &url, &json!({ "key": key, "value": value }))?;
        let _ = self.send_do_request(slug, req).await?;
        Ok(())
    }

    async fn kv_set_capped(
        &self,
        slug: &str,
        key: &str,
        value: &JsonValue,
        if_absent: bool,
        max_rows: Option<usize>,
    ) -> Result<KvWriteOutcome, Error> {
        let url = format!("{DO_BASE_URL}/kv/put-capped");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({
                "key": key,
                "value": value,
                "if_absent": if_absent,
                "max_rows": max_rows,
            }),
        )?;
        let bytes = self.send_do_request(slug, req).await?;
        let parsed: KvCappedResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO kv_set_capped: {err}")))?;
        Ok(parsed.outcome)
    }

    async fn kv_list(&self, slug: &str, prefix: &str) -> Result<Vec<(String, JsonValue)>, Error> {
        let url = build_url_with_query(&format!("{DO_BASE_URL}/kv/list"), &[("prefix", prefix)])?;
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(slug, req).await?;
        let parsed: KvListResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO kv_list: {err}")))?;
        Ok(parsed
            .items
            .into_iter()
            .map(|item| (item.key, item.value))
            .collect())
    }

    async fn kv_delete(&self, slug: &str, key: &str) -> Result<bool, Error> {
        let url = build_url_with_query(&format!("{DO_BASE_URL}/kv/delete"), &[("key", key)])?;
        let req = build_empty_request(Method::Delete, &url)?;
        let bytes = self.send_do_request(slug, req).await?;
        let parsed: KvDeleteResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO kv_delete: {err}")))?;
        Ok(parsed.deleted)
    }

    async fn kv_delete_slug(&self, slug: &str) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/kv/delete-all");
        let req = build_empty_request(Method::Delete, &url)?;
        let _ = self.send_do_request(slug, req).await?;
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl TokenStore for ArtifactDoKvStore {
    async fn create_token(&self, token_hash: &str, record: &TokenRecord) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/create");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "token_hash": token_hash, "record": record }),
        )?;
        let _ = self.send_do_request(AUTH_DO_NAME, req).await?;
        Ok(())
    }

    async fn lookup_token_by_hash(&self, token_hash: &str) -> Result<Option<TokenRecord>, Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/lookup");
        let req = build_json_request(Method::Post, &url, &json!({ "token_hash": token_hash }))?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthLookupTokenResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO token lookup: {err}")))?;
        Ok(parsed.record)
    }

    async fn list_tokens(&self) -> Result<Vec<TokenRecord>, Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/list");
        let req = build_empty_request(Method::Get, &url)?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthListTokensResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO token list: {err}")))?;
        Ok(parsed.tokens)
    }

    async fn revoke_token(&self, id: &str, revoked_at: i64) -> Result<bool, Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/revoke");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "id": id, "revoked_at": revoked_at }),
        )?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthRevokeTokenResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO token revoke: {err}")))?;
        Ok(parsed.revoked)
    }

    async fn revoke_tokens_for_principal(
        &self,
        principal_email: &str,
        revoked_at: i64,
    ) -> Result<u64, Error> {
        let url = format!("{DO_BASE_URL}/auth/tokens/revoke-principal");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "principal": principal_email, "revoked_at": revoked_at }),
        )?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthRevokePrincipalTokensResponse =
            serde_json::from_slice(&bytes).map_err(|err| {
                Error::Storage(format!("failed to decode DO principal token revoke: {err}"))
            })?;
        Ok(parsed.revoked)
    }

    async fn put_oauth_code(&self, code: &OAuthCodeRecord) -> Result<(), Error> {
        let url = format!("{DO_BASE_URL}/auth/oauth/put");
        let body = serde_json::to_value(code)
            .map_err(|err| Error::Storage(format!("failed to encode oauth code: {err}")))?;
        let req = build_json_request(Method::Post, &url, &body)?;
        let _ = self.send_do_request(AUTH_DO_NAME, req).await?;
        Ok(())
    }

    async fn consume_oauth_code(
        &self,
        code_hash: &str,
        now_unix: i64,
    ) -> Result<Option<OAuthCodeRecord>, Error> {
        let url = format!("{DO_BASE_URL}/auth/oauth/consume");
        let req = build_json_request(
            Method::Post,
            &url,
            &json!({ "code_hash": code_hash, "now_unix": now_unix }),
        )?;
        let bytes = self.send_do_request(AUTH_DO_NAME, req).await?;
        let parsed: AuthConsumeOAuthCodeResponse = serde_json::from_slice(&bytes)
            .map_err(|err| Error::Storage(format!("failed to decode DO oauth consume: {err}")))?;
        Ok(parsed.record)
    }
}

/// Cloudflare Workers DNS-over-HTTPS TXT verifier using `worker::Fetch`.
#[derive(Debug, Clone)]
pub(crate) struct WorkerDohVerifier {
    endpoint: String,
}

impl WorkerDohVerifier {
    pub(crate) fn new() -> Self {
        Self {
            endpoint: DEFAULT_DOH_ENDPOINT.to_string(),
        }
    }
}

impl Default for WorkerDohVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl DomainVerifier for WorkerDohVerifier {
    async fn has_txt_record(&self, txt_host: &str, expected_value: &str) -> Result<bool, Error> {
        let url = build_url_with_query(&self.endpoint, &[("name", txt_host), ("type", "TXT")])?;
        let headers = Headers::new();
        headers
            .set("Accept", "application/dns-json")
            .map_err(|err| Error::Storage(format!("failed to set DoH Accept header: {err}")))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get).with_headers(headers);
        let req = Request::new_with_init(&url, &init)
            .map_err(|err| Error::Storage(format!("failed to build DoH request: {err}")))?;

        let mut resp = Fetch::Request(req).send().await.map_err(|err| {
            Error::Storage(format!("DoH TXT lookup failed for {txt_host}: {err}"))
        })?;
        let status = resp.status_code();
        if !(200..300).contains(&status) {
            return Err(Error::Storage(format!(
                "DoH TXT lookup returned HTTP {status} for {txt_host}"
            )));
        }

        let bytes = resp.bytes().await.map_err(|err| {
            Error::Storage(format!("failed to read DoH response for {txt_host}: {err}"))
        })?;
        if bytes.len() > DOH_MAX_RESPONSE_BYTES {
            return Err(Error::Storage(format!(
                "DoH response exceeded {DOH_MAX_RESPONSE_BYTES} byte limit"
            )));
        }
        parse_doh_txt_match(&bytes, expected_value)
    }
}
