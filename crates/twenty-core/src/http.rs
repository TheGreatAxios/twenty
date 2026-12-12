//! Shared WASM and native `axum::Router` for `twenty`.

use std::fmt;
use std::sync::Arc;

use crate::{
    constant_time_secret_eq, sign_oauth_csrf, verify_oauth_csrf, AssetPath, CallerKind, Domain,
    DomainBinding, Email, Error, OAuthCsrfContext, PluginCall, Principal, PublishRequest,
    SecretString, ServeResponse, SignedQuery, Slug, Twenty, DEFAULT_MAX_UPLOAD_BYTES,
    SESSION_COOKIE_NAME,
};
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};

const ADMIN_ASSET_SEGMENT: &str = "data";
const DOMAIN_ALLOW_HEADER: &str = "x-twenty-domain-allow";
const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";
const JSON_CONTENT_TYPE: &str = "application/json";
const OAUTH_CONSENT_CSS: &str = r#":root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; background: #fbfbfd; color: #1d1d1f; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Helvetica Neue", sans-serif; -webkit-font-smoothing: antialiased; }
main { width: 100%; max-width: 420px; background: #ffffff; border: 1px solid #e5e5ea; border-radius: 16px; padding: 28px; box-shadow: 0 4px 20px rgba(0, 0, 0, 0.04); }
h1 { margin: 0 0 8px; font-size: 20px; font-weight: 600; letter-spacing: -0.02em; }
p { margin: 0 0 20px; font-size: 14px; line-height: 1.5; color: #6e6e73; }
.account { display: inline-block; margin-bottom: 20px; padding: 6px 12px; background: #f5f5f7; border: 1px solid #e5e5ea; border-radius: 999px; font-size: 13px; font-weight: 500; color: #1d1d1f; }
.actions { display: flex; gap: 10px; align-items: center; }
button { flex: 1; min-height: 44px; border: 0; border-radius: 10px; background: #1d1d1f; color: #ffffff; font-size: 14px; font-weight: 600; cursor: pointer; }
button:hover { background: #333336; }
a { display: inline-flex; align-items: center; justify-content: center; min-height: 44px; padding: 0 16px; border-radius: 10px; border: 1px solid #d2d2d7; color: #1d1d1f; text-decoration: none; font-size: 14px; font-weight: 500; }"#;
const OAUTH_CSRF_TTL_SECS: i64 = 600;
const OAUTH_MAX_STATE_LEN: usize = 256;

/// Optional hook for handling magic-link authentication routes (`/api/auth/magic-link` and
/// `/api/auth/verify`).
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
pub trait MagicLinkHandler {
    async fn request_link(&self, email: &Email, now_unix: i64) -> Result<(), Error>;
    async fn verify_token(&self, token: &str, now_unix: i64) -> Result<(Principal, String), Error>;
}

#[cfg(not(target_arch = "wasm32"))]
pub type DynMagicLinkHandler = Arc<dyn MagicLinkHandler + Send + Sync>;

#[cfg(target_arch = "wasm32")]
pub type DynMagicLinkHandler = Arc<send_wrapper::SendWrapper<Arc<dyn MagicLinkHandler>>>;

/// Configuration options for [`build_router`].
#[derive(Clone)]
pub struct HttpOptions {
    pub max_body_bytes: usize,
    pub magic_link_handler: Option<DynMagicLinkHandler>,
    pub domain_allow_secret: Option<SecretString>,
}

impl fmt::Debug for HttpOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpOptions")
            .field("max_body_bytes", &self.max_body_bytes)
            .field("has_magic_link_handler", &self.magic_link_handler.is_some())
            .field(
                "has_domain_allow_secret",
                &self.domain_allow_secret.is_some(),
            )
            .finish()
    }
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpOptions {
    pub fn new() -> Self {
        let raw_max = usize::try_from(DEFAULT_MAX_UPLOAD_BYTES).unwrap_or(10 * 1024 * 1024);
        let default_max = raw_max.saturating_mul(4).saturating_add(1024 * 1024);
        Self {
            max_body_bytes: default_max,
            magic_link_handler: None,
            domain_allow_secret: None,
        }
    }

    #[must_use]
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    #[must_use]
    pub fn with_domain_allow_secret(mut self, secret: SecretString) -> Self {
        self.domain_allow_secret = Some(secret);
        self
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn with_magic_link_handler(mut self, handler: DynMagicLinkHandler) -> Self {
        self.magic_link_handler = Some(handler);
        self
    }

    #[cfg(target_arch = "wasm32")]
    #[must_use]
    pub fn with_magic_link_handler(mut self, handler: Arc<dyn MagicLinkHandler>) -> Self {
        self.magic_link_handler = Some(Arc::new(send_wrapper::SendWrapper::new(handler)));
        self
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn run_compat<F>(fut: F) -> F
where
    F: std::future::Future + Send,
{
    fut
}

#[cfg(target_arch = "wasm32")]
fn run_compat<F>(fut: F) -> send_wrapper::SendWrapper<F>
where
    F: std::future::Future,
{
    send_wrapper::SendWrapper::new(fut)
}

#[derive(Clone)]
struct AppState {
    #[cfg(not(target_arch = "wasm32"))]
    service: Arc<Twenty>,
    #[cfg(target_arch = "wasm32")]
    service: send_wrapper::SendWrapper<Arc<Twenty>>,
    opts: HttpOptions,
}

impl AppState {
    fn new(service: Arc<Twenty>, opts: HttpOptions) -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            service,
            #[cfg(target_arch = "wasm32")]
            service: send_wrapper::SendWrapper::new(service),
            opts,
        }
    }

    fn service(&self) -> &Twenty {
        &self.service
    }

    fn base_domain(&self) -> &str {
        &self.service().config().base_domain
    }

    fn root_host(&self) -> &str {
        self.service().config().effective_root_host()
    }
}

#[derive(Debug, Default, Deserialize)]
struct OptionalSignedQuery {
    exp: Option<i64>,
    sig: Option<String>,
}

impl OptionalSignedQuery {
    fn into_signed_query(self) -> Option<SignedQuery> {
        match (self.exp, self.sig) {
            (Some(exp), Some(sig)) => Some(SignedQuery { exp, sig }),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MagicLinkRequest {
    email: Email,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyQuery {
    token: String,
    #[serde(default)]
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestDomainBody {
    domain: Domain,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainAllowQuery {
    domain: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminAddMemberBody {
    email: Email,
    #[serde(default = "default_member_role")]
    role: String,
    #[serde(default)]
    scopes: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignDocBody {
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminCreateTokenBody {
    name: String,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminDbPutBody {
    key: String,
    value: JsonValue,
}

#[derive(Debug, Deserialize)]
struct OAuthAuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    state: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OAuthAuthorizePost {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    state: String,
    csrf_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OAuthTokenRequest {
    grant_type: String,
    code: String,
    code_verifier: String,
    redirect_uri: String,
    #[serde(default)]
    client_id: Option<String>,
}

fn default_member_role() -> String {
    "member".to_string()
}

#[derive(Debug, Serialize)]
struct RequestDomainResponse {
    binding: DomainBinding,
    txt_host: String,
    txt_value: Option<String>,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

struct ApiError(Error);

impl From<Error> for ApiError {
    fn from(err: Error) -> Self {
        Self(err)
    }
}

impl ApiError {
    fn from_json_rejection(rejection: &JsonRejection, max_body_bytes: usize) -> Self {
        match rejection.status() {
            StatusCode::PAYLOAD_TOO_LARGE => {
                let max = u64::try_from(max_body_bytes).unwrap_or(u64::MAX);
                Self(Error::PayloadTooLarge {
                    size: max.saturating_add(1),
                    max,
                })
            }
            _ => Self(Error::InvalidInput(format!(
                "invalid JSON request: {}",
                rejection.body_text()
            ))),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let message = match &self.0 {
            Error::InvalidConfig(_) | Error::Storage(_) => "internal server error".to_string(),
            err => err.to_string(),
        };
        (status, Json(ErrorBody { error: message })).into_response()
    }
}

/// Builds the shared `axum::Router` supporting wildcard subdomain routing
/// (`Host: <slug>.<base_domain>`), verified custom domain routing, and localhost
/// path fallback (`/d/<slug>`).
pub fn build_router(service: Arc<Twenty>, opts: HttpOptions) -> Router {
    let max_body_bytes = opts.max_body_bytes;
    let state = AppState::new(service, opts);

    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/api/me", get(handle_me))
        .route("/api/publish", post(handle_publish))
        .route("/api/docs", get(handle_list))
        .route("/api/docs/{slug}", delete(handle_delete))
        .route("/api/docs/{slug}/sign", post(handle_sign_doc))
        .route(
            "/api/docs/{slug}/domains",
            post(handle_request_domain).get(handle_list_domains),
        )
        .route("/api/domains/allow", get(handle_domain_allow))
        .route("/api/domains/{domain}/verify", post(handle_verify_domain))
        .route("/api/domains/{domain}", delete(handle_delete_domain))
        .route("/api/auth/magic-link", post(handle_magic_link))
        .route("/api/auth/verify", get(handle_magic_verify))
        .route(
            "/api/oauth/authorize",
            get(handle_oauth_authorize_get).post(handle_oauth_authorize_post),
        )
        .route("/api/oauth/token", post(handle_oauth_token))
        .route(
            "/api/admin/db/{slug}/{collection}",
            get(handle_admin_db_list).post(handle_admin_db_put),
        )
        .route(
            "/api/admin/db/{slug}/{collection}/{key}",
            delete(handle_admin_db_delete),
        )
        .route(
            "/api/admin/members",
            get(handle_admin_list_members).post(handle_admin_add_member),
        )
        .route(
            "/api/admin/members/{email}",
            delete(handle_admin_remove_member),
        )
        .route(
            "/api/admin/tokens",
            get(handle_admin_list_tokens).post(handle_admin_create_token),
        )
        .route("/api/admin/tokens/{id}", delete(handle_admin_revoke_token))
        .route("/d/{slug}", get(handle_path_index))
        .route("/d/{slug}/", get(handle_path_index))
        .route("/d/{slug}/client/twenty.js", get(handle_path_client_js))
        .route("/d/{slug}/_plugins/{id}/{method}", post(handle_path_plugin))
        .route("/d/{slug}/{*path}", get(handle_path_asset))
        .route("/client/twenty.js", get(handle_subdomain_client_js))
        .route("/_plugins/{id}/{method}", post(handle_subdomain_plugin))
        .route("/", get(handle_subdomain_index))
        .route("/{*path}", get(handle_subdomain_asset))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .with_state(state)
}

fn reject_artifact_host(state: &AppState, headers: &HeaderMap, uri: &Uri) -> Result<(), ApiError> {
    if !is_root_host(headers, uri, state.root_host()) {
        return Err(Error::NotFound("route not found on artifact host".to_string()).into());
    }
    Ok(())
}

fn require_localhost_path_fallback(state: &AppState) -> Result<(), ApiError> {
    if !is_localhost(state.base_domain()) {
        return Err(Error::NotFound("path-based artifact routes are disabled".to_string()).into());
    }
    Ok(())
}

async fn handle_healthz(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<Response, ApiError> {
    if !is_root_host(&headers, &uri, state.root_host()) {
        return serve_asset(&state, None, "healthz", &headers, &uri, query).await;
    }
    Ok((StatusCode::OK, Json(json!({ "status": "ok" }))).into_response())
}

async fn handle_me(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let info = run_compat(state.service().me(&header_pairs)).await?;
    Ok((StatusCode::OK, Json(info)))
}

async fn handle_admin_db_list(
    State(state): State<AppState>,
    uri: Uri,
    Path((raw_slug, collection)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let header_pairs = collect_headers(&headers);
    let items = run_compat(state.service().admin_list_collection(
        &header_pairs,
        &slug,
        &collection,
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "slug": slug.as_str(),
            "collection": collection,
            "items": items,
        })),
    ))
}

async fn handle_admin_db_put(
    State(state): State<AppState>,
    uri: Uri,
    Path((raw_slug, collection)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<AdminDbPutBody>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let Json(body) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let header_pairs = collect_headers(&headers);
    run_compat(state.service().admin_put_collection_item(
        &header_pairs,
        &slug,
        &collection,
        &body.key,
        &body.value,
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "slug": slug.as_str(),
            "collection": collection,
            "key": body.key,
        })),
    ))
}

async fn handle_admin_db_delete(
    State(state): State<AppState>,
    uri: Uri,
    Path((raw_slug, collection, key)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let header_pairs = collect_headers(&headers);
    let deleted = run_compat(state.service().admin_delete_collection_item(
        &header_pairs,
        &slug,
        &collection,
        &key,
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "deleted": deleted,
            "slug": slug.as_str(),
            "collection": collection,
            "key": key,
        })),
    ))
}

async fn handle_sign_doc(
    State(state): State<AppState>,
    uri: Uri,
    Path(raw_slug): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let req = if body.is_empty() {
        SignDocBody::default()
    } else {
        serde_json::from_slice::<SignDocBody>(&body)
            .map_err(|err| Error::InvalidInput(format!("invalid JSON request: {err}")))?
    };
    let header_pairs = collect_headers(&headers);
    let signed = run_compat(state.service().admin_sign_artifact(
        &header_pairs,
        &slug,
        req.ttl_seconds,
    ))
    .await?;
    Ok((StatusCode::OK, Json(signed)))
}

async fn handle_admin_list_tokens(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let tokens = run_compat(state.service().admin_list_tokens(&header_pairs)).await?;
    Ok((StatusCode::OK, Json(json!({ "tokens": tokens }))))
}

async fn handle_admin_create_token(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    payload: Result<Json<AdminCreateTokenBody>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let Json(body) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let header_pairs = collect_headers(&headers);
    let minted = run_compat(state.service().admin_create_token(
        &header_pairs,
        &body.name,
        body.scopes,
        body.ttl_seconds,
    ))
    .await?;
    Ok((
        StatusCode::CREATED,
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        )],
        Json(minted),
    ))
}

async fn handle_admin_revoke_token(
    State(state): State<AppState>,
    uri: Uri,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let revoked = run_compat(state.service().admin_revoke_token(&header_pairs, &id)).await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "revoked": revoked,
            "id": id,
        })),
    ))
}

fn oauth_consent_csp(loopback_origin: &str) -> String {
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {loopback_origin}; frame-ancestors 'none'"
    )
}

fn validate_oauth_redirect_uri(raw: &str) -> Result<String, Error> {
    if raw.is_empty()
        || raw.contains('\\')
        || raw.contains('#')
        || raw.contains('@')
        || raw.contains('?')
        || raw.bytes().any(|b| !b.is_ascii_graphic())
    {
        return Err(Error::InvalidInput(
            "redirect_uri contains disallowed characters".to_string(),
        ));
    }
    if !raw.starts_with("http://") {
        return Err(Error::InvalidInput(
            "redirect_uri must use http:// on 127.0.0.1, [::1], or localhost".to_string(),
        ));
    }
    let parsed: Uri = raw
        .parse()
        .map_err(|_| Error::InvalidInput("redirect_uri is not a valid URI".to_string()))?;
    let Some(authority) = parsed.authority() else {
        return Err(Error::InvalidInput(
            "redirect_uri must include a host and port".to_string(),
        ));
    };
    let raw_host = authority.host();
    if raw_host != "127.0.0.1" && raw_host != "[::1]" && !raw_host.eq_ignore_ascii_case("localhost")
    {
        return Err(Error::InvalidInput(
            "redirect_uri host must be 127.0.0.1, [::1], or localhost".to_string(),
        ));
    }
    let Some(port) = authority.port_u16().filter(|port| *port != 0) else {
        return Err(Error::InvalidInput(
            "redirect_uri must include a valid port".to_string(),
        ));
    };
    let decoded_path = percent_decode_bytes(parsed.path(), false)?;
    if decoded_path.bytes().any(|b| b.is_ascii_control())
        || decoded_path.contains('\\')
        || decoded_path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err(Error::InvalidInput(
            "redirect_uri path contains disallowed characters or traversal".to_string(),
        ));
    }
    let host = raw_host.to_ascii_lowercase();
    Ok(format!("http://{host}:{port}"))
}

fn validate_oauth_client_id(client_id: &str) -> Result<&str, Error> {
    let bytes = client_id.as_bytes();
    if !(2..=32).contains(&bytes.len()) {
        return Err(Error::InvalidInput(
            "client_id must be 2 to 32 lowercase alphanumeric or hyphen characters".to_string(),
        ));
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return Err(Error::InvalidInput("client_id is empty".to_string()));
    };
    if !is_alnum(first) || !is_alnum(last) {
        return Err(Error::InvalidInput(
            "client_id must start and end with a lowercase letter or digit".to_string(),
        ));
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return Err(Error::InvalidInput(
                    "client_id must not contain consecutive hyphens".to_string(),
                ));
            }
            prev_hyphen = true;
        } else if is_alnum(b) {
            prev_hyphen = false;
        } else {
            return Err(Error::InvalidInput(
                "client_id contains disallowed characters".to_string(),
            ));
        }
    }
    Ok(client_id)
}

fn validate_oauth_authorize_params(
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    state: &str,
) -> Result<String, Error> {
    validate_oauth_client_id(client_id)?;
    let loopback_origin = validate_oauth_redirect_uri(redirect_uri)?;
    if code_challenge_method != "S256" {
        return Err(Error::InvalidInput(
            "code_challenge_method must be S256".to_string(),
        ));
    }
    if !(43..=128).contains(&code_challenge.len())
        || !code_challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::InvalidInput(
            "invalid PKCE code_challenge".to_string(),
        ));
    }
    if state.is_empty()
        || state.len() > OAUTH_MAX_STATE_LEN
        || state
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(Error::InvalidInput(
            "state must be 1 to 256 non-whitespace printable characters".to_string(),
        ));
    }
    Ok(loopback_origin)
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_bytes(input: &str, plus_as_space: bool) -> Result<String, Error> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        if plus_as_space && b == b'+' {
            out.push(b' ');
            idx += 1;
        } else if b == b'%' {
            let (Some(&hi), Some(&lo)) = (bytes.get(idx + 1), bytes.get(idx + 2)) else {
                return Err(Error::InvalidInput("invalid percent-encoding".to_string()));
            };
            let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo)) else {
                return Err(Error::InvalidInput("invalid hex escape".to_string()));
            };
            out.push((h << 4) | l);
            idx += 3;
        } else {
            out.push(b);
            idx += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::InvalidInput("input is not valid UTF-8".to_string()))
}

pub fn percent_decode_form(input: &str) -> Result<String, Error> {
    percent_decode_bytes(input, true)
}

pub fn normalize_asset_path_segments(path: &str) -> Result<Vec<String>, Error> {
    let decoded = percent_decode_bytes(path, false)?;
    if decoded.bytes().any(|b| b.is_ascii_control()) || decoded.contains('\\') {
        return Err(Error::InvalidInput(
            "asset path contains disallowed characters".to_string(),
        ));
    }
    let mut segments = Vec::new();
    for segment in decoded.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(Error::InvalidInput(
                "asset path traversal is not allowed".to_string(),
            ));
        }
        segments.push(segment.to_string());
    }
    Ok(segments)
}

pub fn is_admin_asset_path(path: &str) -> Result<bool, Error> {
    let segments = normalize_asset_path_segments(path)?;
    Ok(segments
        .first()
        .is_some_and(|first| first.eq_ignore_ascii_case(ADMIN_ASSET_SEGMENT)))
}

fn parse_oauth_authorize_post(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<OAuthAuthorizePost, Error> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .map_or("", str::trim);

    if content_type.eq_ignore_ascii_case("application/json") {
        return serde_json::from_slice::<OAuthAuthorizePost>(body)
            .map_err(|err| Error::InvalidInput(format!("invalid JSON request: {err}")));
    }

    let raw = std::str::from_utf8(body)
        .map_err(|_| Error::InvalidInput("form body is not valid UTF-8".to_string()))?;
    let mut client_id = None;
    let mut redirect_uri = None;
    let mut code_challenge = None;
    let mut code_challenge_method = None;
    let mut state = None;
    let mut csrf_token = None;

    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode_form(k)?;
        let val = percent_decode_form(v)?;
        match key.as_str() {
            "client_id" => client_id = Some(val),
            "redirect_uri" => redirect_uri = Some(val),
            "code_challenge" => code_challenge = Some(val),
            "code_challenge_method" => code_challenge_method = Some(val),
            "state" => state = Some(val),
            "csrf_token" => csrf_token = Some(val),
            _ => {}
        }
    }

    Ok(OAuthAuthorizePost {
        client_id: client_id.ok_or_else(|| Error::InvalidInput("missing client_id".to_string()))?,
        redirect_uri: redirect_uri
            .ok_or_else(|| Error::InvalidInput("missing redirect_uri".to_string()))?,
        code_challenge: code_challenge
            .ok_or_else(|| Error::InvalidInput("missing code_challenge".to_string()))?,
        code_challenge_method: code_challenge_method
            .ok_or_else(|| Error::InvalidInput("missing code_challenge_method".to_string()))?,
        state: state.ok_or_else(|| Error::InvalidInput("missing state".to_string()))?,
        csrf_token: csrf_token
            .ok_or_else(|| Error::InvalidInput("missing csrf_token".to_string()))?,
    })
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn render_oauth_consent_html(
    principal_id: &str,
    query: &OAuthAuthorizeQuery,
    csrf_token: &str,
) -> String {
    let email = html_escape(principal_id);
    let client_id = html_escape(&query.client_id);
    let redirect_uri = html_escape(&query.redirect_uri);
    let code_challenge = html_escape(&query.code_challenge);
    let code_challenge_method = html_escape(&query.code_challenge_method);
    let state = html_escape(&query.state);
    let csrf = html_escape(csrf_token);

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize {client_id}</title>
<style>{OAUTH_CONSENT_CSS}</style>
</head>
<body>
<main>
  <h1>Authorize {client_id}</h1>
  <p>This grants {client_id} a revocable access token for this account.</p>
  <div class="account">{email}</div>
  <form method="POST" action="/api/oauth/authorize">
    <input type="hidden" name="client_id" value="{client_id}">
    <input type="hidden" name="redirect_uri" value="{redirect_uri}">
    <input type="hidden" name="code_challenge" value="{code_challenge}">
    <input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
    <input type="hidden" name="state" value="{state}">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <div class="actions">
      <button type="submit">Authorize</button>
      <a href="/">Cancel</a>
    </div>
  </form>
</main>
</body>
</html>"#
    )
}

async fn handle_oauth_authorize_get(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<OAuthAuthorizeQuery>,
) -> Result<Response, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let loopback_origin = validate_oauth_authorize_params(
        &query.client_id,
        &query.redirect_uri,
        &query.code_challenge,
        &query.code_challenge_method,
        &query.state,
    )?;

    let header_pairs = collect_headers(&headers);
    let Some(principal) = run_compat(state.service().identify_principal(&header_pairs)).await?
    else {
        let next_path = uri
            .path_and_query()
            .map_or("/api/oauth/authorize", http::uri::PathAndQuery::as_str);
        let location = format!("/?next={}", percent_encode(next_path));
        let location_val =
            HeaderValue::from_str(&location).unwrap_or_else(|_| HeaderValue::from_static("/"));
        return Ok((StatusCode::FOUND, [(header::LOCATION, location_val)]).into_response());
    };

    let now_unix = state.service().clock().now_unix();
    let exp = now_unix.saturating_add(OAUTH_CSRF_TTL_SECS);
    let csrf_token = sign_oauth_csrf(
        &state.service().config().signing_secret,
        OAuthCsrfContext {
            principal: &principal.id,
            client_id: &query.client_id,
            state: &query.state,
            code_challenge: &query.code_challenge,
            redirect_uri: &query.redirect_uri,
        },
        exp,
    )?;
    let html = render_oauth_consent_html(&principal.id, &query, &csrf_token);
    let csp = oauth_consent_csp(&loopback_origin);
    let csp_val = HeaderValue::from_str(&csp)
        .map_err(|_| Error::InvalidInput("invalid oauth consent csp".to_string()))?;
    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(HTML_CONTENT_TYPE),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
            (header::CONTENT_SECURITY_POLICY, csp_val),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
        ],
        html,
    )
        .into_response())
}

async fn handle_oauth_authorize_post(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let form = parse_oauth_authorize_post(&headers, &body)?;
    validate_oauth_authorize_params(
        &form.client_id,
        &form.redirect_uri,
        &form.code_challenge,
        &form.code_challenge_method,
        &form.state,
    )?;

    let header_pairs = collect_headers(&headers);
    let principal = run_compat(state.service().identify_principal(&header_pairs))
        .await?
        .ok_or_else(|| {
            Error::Unauthorized("authentication required to authorize oauth".to_string())
        })?;

    let now_unix = state.service().clock().now_unix();
    let csrf_ok = verify_oauth_csrf(
        &state.service().config().signing_secret,
        &form.csrf_token,
        OAuthCsrfContext {
            principal: &principal.id,
            client_id: &form.client_id,
            state: &form.state,
            code_challenge: &form.code_challenge,
            redirect_uri: &form.redirect_uri,
        },
        now_unix,
    )?;
    if !csrf_ok {
        return Err(Error::Forbidden("invalid or expired oauth csrf token".to_string()).into());
    }

    let code = run_compat(state.service().oauth_create_code(
        &header_pairs,
        &form.client_id,
        &form.redirect_uri,
        &form.code_challenge,
    ))
    .await?;

    let sep = if form.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let location = format!(
        "{}{sep}code={}&state={}",
        form.redirect_uri,
        percent_encode(&code),
        percent_encode(&form.state)
    );
    let location_val = HeaderValue::from_str(&location)
        .map_err(|_| Error::InvalidInput("invalid oauth redirect location".to_string()))?;
    Ok((
        StatusCode::FOUND,
        [
            (header::LOCATION, location_val),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
        ],
    )
        .into_response())
}

async fn handle_oauth_token(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    payload: Result<Json<OAuthTokenRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let Json(req) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    if req.grant_type != "authorization_code" {
        return Err(
            Error::InvalidInput("grant_type must be authorization_code".to_string()).into(),
        );
    }
    if let Some(ref client_id) = req.client_id {
        validate_oauth_client_id(client_id)?;
    }
    validate_oauth_redirect_uri(&req.redirect_uri)?;
    let resp = run_compat(state.service().oauth_exchange_code(
        &req.code,
        &req.code_verifier,
        &req.redirect_uri,
        req.client_id.as_deref(),
    ))
    .await?;
    Ok((
        StatusCode::OK,
        [(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        )],
        Json(resp),
    ))
}

async fn handle_admin_list_members(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let members = run_compat(state.service().admin_list_members(&header_pairs)).await?;
    Ok((StatusCode::OK, Json(json!({ "members": members }))))
}

async fn handle_admin_add_member(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    payload: Result<Json<AdminAddMemberBody>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let Json(body) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let header_pairs = collect_headers(&headers);
    let member = run_compat(state.service().admin_add_member(
        &header_pairs,
        &body.email,
        &body.role,
        &body.scopes,
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "email": member.email,
            "role": member.role,
            "scopes": member.scopes,
            "created_at": member.created_at,
        })),
    ))
}

async fn handle_admin_remove_member(
    State(state): State<AppState>,
    uri: Uri,
    Path(raw_email): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let email = Email::try_from(raw_email)?;
    let header_pairs = collect_headers(&headers);
    let removed = run_compat(state.service().admin_remove_member(&header_pairs, &email)).await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "removed": removed,
            "email": email,
        })),
    ))
}

async fn handle_publish(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    payload: Result<Json<PublishRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let Json(req) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let header_pairs = collect_headers(&headers);
    let resp = run_compat(state.service().publish(&header_pairs, req)).await?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn handle_list(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let docs = run_compat(state.service().list(&header_pairs)).await?;
    Ok((StatusCode::OK, Json(docs)))
}

async fn handle_delete(
    State(state): State<AppState>,
    uri: Uri,
    Path(raw_slug): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let header_pairs = collect_headers(&headers);
    run_compat(state.service().delete(&slug, &header_pairs)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_request_domain(
    State(state): State<AppState>,
    uri: Uri,
    Path(raw_slug): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RequestDomainBody>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let Json(body) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let header_pairs = collect_headers(&headers);
    let binding = run_compat(
        state
            .service()
            .request_domain(&header_pairs, &slug, body.domain),
    )
    .await?;
    let txt_host = binding.txt_host();
    let txt_value = binding.expected_txt_value();
    Ok((
        StatusCode::CREATED,
        Json(RequestDomainResponse {
            binding,
            txt_host,
            txt_value,
        }),
    ))
}

async fn handle_list_domains(
    State(state): State<AppState>,
    uri: Uri,
    Path(raw_slug): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let header_pairs = collect_headers(&headers);
    let domains = run_compat(state.service().list_domains(&header_pairs, &slug)).await?;
    Ok((StatusCode::OK, Json(json!({ "domains": domains }))))
}

async fn handle_verify_domain(
    State(state): State<AppState>,
    uri: Uri,
    Path(raw_domain): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let domain = Domain::try_from(raw_domain)?;
    let header_pairs = collect_headers(&headers);
    let binding = run_compat(state.service().verify_domain(&header_pairs, &domain)).await?;
    Ok((StatusCode::OK, Json(json!({ "binding": binding }))))
}

async fn handle_delete_domain(
    State(state): State<AppState>,
    uri: Uri,
    Path(raw_domain): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let domain = Domain::try_from(raw_domain)?;
    let header_pairs = collect_headers(&headers);
    let deleted = run_compat(state.service().delete_domain(&header_pairs, &domain)).await?;
    Ok((StatusCode::OK, Json(json!({ "deleted": deleted }))))
}

async fn handle_domain_allow(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<DomainAllowQuery>,
) -> Result<StatusCode, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let Some(expected) = &state.opts.domain_allow_secret else {
        return Err(Error::NotFound("domain allow endpoint is disabled".to_string()).into());
    };
    let provided = headers
        .get(DOMAIN_ALLOW_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !constant_time_secret_eq(provided, expected.as_str()) {
        return Ok(StatusCode::FORBIDDEN);
    }
    let resolved = run_compat(state.service().resolve_verified_domain(&query.domain)).await?;
    if resolved.is_some() {
        Ok(StatusCode::OK)
    } else {
        Ok(StatusCode::FORBIDDEN)
    }
}

async fn handle_magic_link(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    payload: Result<Json<MagicLinkRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let handler =
        state.opts.magic_link_handler.as_ref().ok_or_else(|| {
            Error::NotFound("magic link authentication is not enabled".to_string())
        })?;
    let Json(req) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let now = state.service().clock().now_unix();
    run_compat(handler.request_link(&req.email, now)).await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "status": "sent" }))))
}

async fn handle_magic_verify(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<VerifyQuery>,
) -> Result<Response, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let handler =
        state.opts.magic_link_handler.as_ref().ok_or_else(|| {
            Error::NotFound("magic link authentication is not enabled".to_string())
        })?;
    let now = state.service().clock().now_unix();
    let (principal, cookie_value) = run_compat(handler.verify_token(&query.token, now)).await?;
    if accepts_html(&headers) {
        let cookie_val = build_session_cookie_header(&cookie_value, state.base_domain())?;
        let location = resolve_safe_next(
            query.next.as_deref(),
            state.base_domain(),
            state.root_host(),
        );
        let location_val =
            HeaderValue::from_str(&location).unwrap_or_else(|_| HeaderValue::from_static("/"));
        return Ok((
            StatusCode::FOUND,
            [
                (header::SET_COOKIE, cookie_val),
                (header::LOCATION, location_val),
            ],
        )
            .into_response());
    }
    build_session_cookie_response(&principal, &cookie_value, state.base_domain())
}

fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|part| {
            let mut segments = part.split(';').map(str::trim);
            let Some(media_type) = segments.next() else {
                return false;
            };
            if !media_type.eq_ignore_ascii_case("text/html") {
                return false;
            }
            !segments.any(|param| {
                param.split_once('=').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("q")
                        && v.trim().parse::<f32>().is_ok_and(|q| q <= 0.0)
                })
            })
        })
}

fn resolve_safe_next(next: Option<&str>, base_domain: &str, root_host: &str) -> String {
    let Some(raw) = next else {
        return "/".to_string();
    };
    if raw.is_empty()
        || raw.contains('\\')
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return "/".to_string();
    }
    if raw.starts_with('/') && !raw.starts_with("//") {
        return raw.to_string();
    }
    if raw.starts_with("https://") {
        if let Ok(parsed) = raw.parse::<Uri>() {
            if let Some(authority) = parsed.authority() {
                if !authority.as_str().contains('@') {
                    let host = normalize_host(authority.host());
                    if is_root_host_name(&host, root_host)
                        || extract_subdomain_from_host(&host, base_domain, root_host).is_some()
                    {
                        return raw.to_string();
                    }
                }
            }
        }
    }
    "/".to_string()
}

fn build_session_cookie_header(
    cookie_value: &str,
    base_domain: &str,
) -> Result<HeaderValue, ApiError> {
    let cookie = if is_localhost(base_domain) {
        format!("{SESSION_COOKIE_NAME}={cookie_value}; HttpOnly; SameSite=Lax; Path=/")
    } else {
        let domain = normalize_host(base_domain);
        format!(
            "{SESSION_COOKIE_NAME}={cookie_value}; HttpOnly; SameSite=Lax; Path=/; Domain=.{domain}; Secure"
        )
    };
    HeaderValue::from_str(&cookie).map_err(|_| {
        Error::InvalidConfig("failed to encode session Set-Cookie header".to_string()).into()
    })
}

fn build_session_cookie_response(
    principal: &Principal,
    cookie_value: &str,
    base_domain: &str,
) -> Result<Response, ApiError> {
    let val = build_session_cookie_header(cookie_value, base_domain)?;
    Ok((
        StatusCode::OK,
        [(header::SET_COOKIE, val)],
        Json(json!({ "principal": principal })),
    )
        .into_response())
}

async fn handle_path_index(
    State(state): State<AppState>,
    uri: Uri,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<Response, ApiError> {
    require_localhost_path_fallback(&state)?;
    reject_artifact_host(&state, &headers, &uri)?;
    serve_asset(&state, Some(slug), "index.html", &headers, &uri, query).await
}

async fn handle_path_asset(
    State(state): State<AppState>,
    uri: Uri,
    Path((slug, path)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<Response, ApiError> {
    require_localhost_path_fallback(&state)?;
    reject_artifact_host(&state, &headers, &uri)?;
    serve_asset(&state, Some(slug), &path, &headers, &uri, query).await
}

async fn handle_path_client_js(
    State(state): State<AppState>,
    uri: Uri,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<impl IntoResponse, ApiError> {
    require_localhost_path_fallback(&state)?;
    reject_artifact_host(&state, &headers, &uri)?;
    serve_client_js(&state, Some(slug), &headers, &uri, query).await
}

async fn handle_path_plugin(
    State(state): State<AppState>,
    uri: Uri,
    Path((slug, id, method)): Path<(String, String, String)>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    require_localhost_path_fallback(&state)?;
    reject_artifact_host(&state, &headers, &uri)?;
    serve_plugin(
        &state,
        Some(slug),
        (&id, &method, &body),
        &headers,
        &uri,
        query,
    )
    .await
}

async fn handle_subdomain_index(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<Response, ApiError> {
    serve_asset(&state, None, "index.html", &headers, &uri, query).await
}

async fn handle_subdomain_asset(
    State(state): State<AppState>,
    uri: Uri,
    Path(path): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<Response, ApiError> {
    serve_asset(&state, None, &path, &headers, &uri, query).await
}

async fn handle_subdomain_client_js(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<impl IntoResponse, ApiError> {
    serve_client_js(&state, None, &headers, &uri, query).await
}

async fn handle_subdomain_plugin(
    State(state): State<AppState>,
    uri: Uri,
    Path((id, method)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    serve_plugin(&state, None, (&id, &method, &body), &headers, &uri, query).await
}

async fn resolve_host_slug(
    state: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<Option<Slug>, ApiError> {
    let Some(host) = extract_normalized_host(headers, uri) else {
        return Ok(None);
    };
    if is_root_host_name(&host, state.root_host()) {
        return Ok(None);
    }
    if let Some(sub) = extract_subdomain_from_host(&host, state.base_domain(), state.root_host()) {
        return Ok(Some(Slug::try_from(sub)?));
    }
    let resolved = run_compat(state.service().resolve_verified_domain(&host)).await?;
    Ok(resolved)
}

async fn resolve_slug(
    state: &AppState,
    explicit: Option<String>,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<Slug, ApiError> {
    if let Some(raw) = explicit {
        return Ok(Slug::try_from(raw)?);
    }
    resolve_host_slug(state, headers, uri)
        .await?
        .ok_or_else(|| Error::NotFound("artifact route not found".to_string()).into())
}

async fn serve_asset(
    state: &AppState,
    explicit_slug: Option<String>,
    raw_path: &str,
    headers: &HeaderMap,
    uri: &Uri,
    query: OptionalSignedQuery,
) -> Result<Response, ApiError> {
    let slug = resolve_slug(state, explicit_slug, headers, uri).await?;
    let normalized = if let Some(dir) = raw_path.strip_suffix('/') {
        if dir.is_empty() {
            "index.html".to_string()
        } else {
            format!("{dir}/index.html")
        }
    } else {
        raw_path.to_string()
    };
    let path = AssetPath::try_from(normalized.as_str())?;
    let header_pairs = collect_headers(headers);
    let signed = query.into_signed_query();
    let served = run_compat(
        state
            .service()
            .serve(&slug, &path, &header_pairs, signed.as_ref()),
    )
    .await?;
    into_serve_response(served)
}

async fn serve_client_js(
    state: &AppState,
    explicit_slug: Option<String>,
    headers: &HeaderMap,
    uri: &Uri,
    query: OptionalSignedQuery,
) -> Result<([(HeaderName, HeaderValue); 1], String), ApiError> {
    let slug = resolve_slug(state, explicit_slug, headers, uri).await?;
    let header_pairs = collect_headers(headers);
    let signed = query.into_signed_query();
    let script = run_compat(
        state
            .service()
            .client_js(&slug, &header_pairs, signed.as_ref()),
    )
    .await?;
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(JS_CONTENT_TYPE),
        )],
        script,
    ))
}

fn default_scheme_port(scheme: Option<&str>) -> Option<u16> {
    match scheme {
        Some(s) if s.eq_ignore_ascii_case("http") => Some(80),
        Some(s) if s.eq_ignore_ascii_case("https") => Some(443),
        _ => None,
    }
}

fn validate_origin_matches_host(
    headers: &HeaderMap,
    uri: &Uri,
    mismatch_message: &str,
) -> Result<(), ApiError> {
    if let Some(origin_val) = headers.get(header::ORIGIN) {
        let origin_str = origin_val
            .to_str()
            .map_err(|_| Error::Forbidden("invalid Origin header".to_string()))?;
        let origin_uri: Uri = origin_str
            .trim()
            .parse()
            .map_err(|_| Error::Forbidden("invalid Origin header".to_string()))?;
        let origin_host = origin_uri
            .host()
            .map(normalize_host)
            .ok_or_else(|| Error::Forbidden("Origin header missing host".to_string()))?;
        let default_port = default_scheme_port(origin_uri.scheme_str());
        let origin_port = origin_uri.port_u16().or(default_port);
        let (request_host, request_port) = extract_request_host_and_port(headers, uri)
            .ok_or_else(|| Error::Forbidden("request host missing".to_string()))?;
        let port_matches = match request_port {
            Some(req_port) => origin_port == Some(req_port),
            None => origin_port.is_some() && origin_port == default_port,
        };
        if origin_host != request_host || !port_matches {
            return Err(Error::Forbidden(mismatch_message.to_string()).into());
        }
    }
    Ok(())
}

fn validate_api_csrf(headers: &HeaderMap, uri: &Uri) -> Result<(), ApiError> {
    validate_origin_matches_host(headers, uri, "cross-origin API request rejected")?;
    if !headers.contains_key(header::AUTHORIZATION) {
        if let Some(fetch_site) = headers.get("sec-fetch-site") {
            let site = fetch_site
                .to_str()
                .map_err(|_| Error::Forbidden("invalid Sec-Fetch-Site header".to_string()))?
                .trim();
            if !site.eq_ignore_ascii_case("same-origin") {
                return Err(Error::Forbidden("cross-site API request rejected".to_string()).into());
            }
        }
    }
    Ok(())
}

fn validate_plugin_csrf(headers: &HeaderMap, uri: &Uri) -> Result<(), ApiError> {
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|val| val.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .map_or("", str::trim);
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err(Error::InvalidInput(
            "plugin requests must use Content-Type: application/json".to_string(),
        )
        .into());
    }

    validate_origin_matches_host(headers, uri, "cross-origin plugin request rejected")
}

async fn serve_plugin(
    state: &AppState,
    explicit_slug: Option<String>,
    (plugin_id, method, body): (&str, &str, &[u8]),
    headers: &HeaderMap,
    uri: &Uri,
    query: OptionalSignedQuery,
) -> Result<([(HeaderName, HeaderValue); 1], Vec<u8>), ApiError> {
    validate_plugin_csrf(headers, uri)?;
    let slug = resolve_slug(state, explicit_slug, headers, uri).await?;
    let header_pairs = collect_headers(headers);
    let signed = query.into_signed_query();
    let call = PluginCall {
        slug: &slug,
        plugin_id,
        method,
        body,
        caller: CallerKind::Viewer,
    };
    let bytes = run_compat(
        state
            .service()
            .invoke_plugin(call, &header_pairs, signed.as_ref()),
    )
    .await?;
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(JSON_CONTENT_TYPE),
        )],
        bytes,
    ))
}

fn into_serve_response(served: ServeResponse) -> Result<Response, ApiError> {
    let ct = HeaderValue::from_str(&served.content_type)
        .map_err(|_| Error::InvalidConfig("invalid response content-type header".to_string()))?;
    let mut parsed_headers = Vec::with_capacity(served.headers.len());
    for (name, value) in served.headers {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Error::InvalidConfig("invalid response header name".to_string()))?;
        let header_val = HeaderValue::from_str(&value)
            .map_err(|_| Error::InvalidConfig("invalid response header value".to_string()))?;
        parsed_headers.push((header_name, header_val));
    }

    let mut resp = ([(header::CONTENT_TYPE, ct)], served.bytes).into_response();
    for (header_name, header_val) in parsed_headers {
        resp.headers_mut().insert(header_name, header_val);
    }
    Ok(resp)
}

fn collect_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        if let Ok(val_str) = value.to_str() {
            out.push((name.as_str().to_string(), val_str.to_string()));
        }
    }
    out
}

/// Normalizes a hostname by trimming whitespace and trailing dots and lowercasing ASCII.
pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn normalize_authority(authority: &http::uri::Authority) -> (String, Option<u16>) {
    (normalize_host(authority.host()), authority.port_u16())
}

fn extract_host_header_with_port(headers: &HeaderMap) -> Option<(String, Option<u16>)> {
    let mut iter = headers.get_all(header::HOST).iter();
    let first = iter.next()?.to_str().ok()?;
    let first_auth: http::uri::Authority = first.trim().parse().ok()?;
    let normalized = normalize_authority(&first_auth);
    for extra in iter {
        let extra_str = extra.to_str().ok()?;
        let extra_auth: http::uri::Authority = extra_str.trim().parse().ok()?;
        if normalize_authority(&extra_auth) != normalized {
            return None;
        }
    }
    Some(normalized)
}

fn extract_request_host_and_port(headers: &HeaderMap, uri: &Uri) -> Option<(String, Option<u16>)> {
    if headers.contains_key(header::HOST) {
        return extract_host_header_with_port(headers);
    }
    uri.authority().map(normalize_authority)
}

/// Extracts and normalizes the request host from the `Host` header (rejecting conflicting
/// duplicate `Host` headers) or falls back to the URI authority.
pub fn extract_normalized_host(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    extract_request_host_and_port(headers, uri).map(|(host, _)| host)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn is_root_host_name(host: &str, root_host: &str) -> bool {
    let root = normalize_host(root_host);
    (!root.is_empty() && host == root) || (is_localhost(&root) && is_loopback_host(host))
}

fn is_root_host(headers: &HeaderMap, uri: &Uri, root_host: &str) -> bool {
    let Some(host) = extract_normalized_host(headers, uri) else {
        return false;
    };
    is_root_host_name(&host, root_host)
}

fn extract_subdomain_from_host(host: &str, base_domain: &str, root_host: &str) -> Option<String> {
    if is_root_host_name(host, root_host) {
        return None;
    }
    let base = normalize_host(base_domain);
    if base.is_empty() {
        return None;
    }
    let suffix = format!(".{base}");
    let prefix = host.strip_suffix(&suffix)?;
    if prefix.is_empty() || prefix.contains('.') {
        return None;
    }
    Some(prefix.to_string())
}

fn is_localhost(base_domain: &str) -> bool {
    is_loopback_host(&normalize_host(base_domain))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_subdomain(headers: &HeaderMap, base_domain: &str) -> Option<String> {
        let (host, _) = extract_host_header_with_port(headers)?;
        extract_subdomain_from_host(&host, base_domain, base_domain)
    }

    #[test]
    fn extract_subdomain_handles_ports_ipv6_and_subdomains() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            HeaderValue::from_static("demo.example.com:8787"),
        );
        assert_eq!(
            extract_subdomain(&headers, "example.com"),
            Some("demo".to_string())
        );

        headers.insert(header::HOST, HeaderValue::from_static("DEMO.EXAMPLE.COM."));
        assert_eq!(
            extract_subdomain(&headers, "example.com"),
            Some("demo".to_string())
        );

        headers.insert(header::HOST, HeaderValue::from_static("[::1]:8787"));
        assert_eq!(extract_subdomain(&headers, "example.com"), None);
        assert_eq!(extract_subdomain(&headers, "::1"), None);

        headers.insert(header::HOST, HeaderValue::from_static("a.b.example.com"));
        assert_eq!(extract_subdomain(&headers, "example.com"), None);

        headers.insert(header::HOST, HeaderValue::from_static("example.com"));
        assert_eq!(extract_subdomain(&headers, "example.com"), None);
    }

    #[test]
    fn into_serve_response_fails_closed_on_invalid_header() {
        let bad_val = ServeResponse {
            bytes: b"<h1>ok</h1>".to_vec(),
            content_type: "text/html".to_string(),
            headers: vec![(
                "Content-Security-Policy".to_string(),
                "default-src 'none'\r\nX-Injected: 1".to_string(),
            )],
        };
        assert_eq!(
            into_serve_response(bad_val).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );

        let bad_name = ServeResponse {
            bytes: b"<h1>ok</h1>".to_vec(),
            content_type: "text/html".to_string(),
            headers: vec![("Bad Header Name".to_string(), "nosniff".to_string())],
        };
        assert_eq!(
            into_serve_response(bad_name).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );

        let bad_ct = ServeResponse {
            bytes: b"<h1>ok</h1>".to_vec(),
            content_type: "text/html\r\nX-Injected: 1".to_string(),
            headers: vec![],
        };
        assert_eq!(
            into_serve_response(bad_ct).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn session_cookie_sets_domain_and_fails_closed_on_invalid_header() {
        let principal = Principal::new("alice@example.com");
        let prod =
            build_session_cookie_response(&principal, "tok123", "EXAMPLE.COM.").into_response();
        assert_eq!(prod.status(), StatusCode::OK);
        let cookie = prod
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("set-cookie");
        assert!(cookie.contains("Domain=.example.com"));
        assert!(cookie.contains("Secure"));

        let local =
            build_session_cookie_response(&principal, "tok123", "localhost").into_response();
        let local_cookie = local
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("local set-cookie");
        assert!(!local_cookie.contains("Domain="));
        assert!(!local_cookie.contains("Secure"));

        let bad = build_session_cookie_response(&principal, "bad\r\nX-Evil: 1", "example.com")
            .into_response();
        assert_eq!(bad.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn subdomain_requests_cannot_access_api_or_path_fallback_routes() {
        use crate::{
            BearerAuth, FixedClock, InMemoryBlobStore, InMemoryMetaStore, SecretString,
            ServiceConfig,
        };
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let config = ServiceConfig::new(
            "example.com",
            SecretString::new("test-secret-key-subdomain-guard").expect("secret"),
        );
        let auth = BearerAuth::new().with_token(
            SecretString::new("owner-token").expect("secret"),
            "alice@example.com",
        );
        let service = Twenty::new(
            config,
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(auth),
            Arc::new(FixedClock::new(1_700_000_000)),
        )
        .expect("service");
        let app = build_router(Arc::new(service), HttpOptions::new());

        for uri in ["/api/docs", "/d/other-doc", "/d/other-doc/index.html"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, "untrusted.example.com")
                        .header(header::AUTHORIZATION, "Bearer owner-token")
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("oneshot");
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "expected 404 on artifact subdomain for {uri}"
            );
        }
    }

    async fn send_test_req_with_headers(
        app: &Router,
        method: http::Method,
        uri: &str,
        host: &str,
        extra_headers: &[(&str, &str)],
        json_body: Option<&str>,
    ) -> (StatusCode, Vec<u8>) {
        use axum::body::{to_bytes, Body};
        use axum::http::Request;
        use tower::ServiceExt;

        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, host);
        for (name, val) in extra_headers {
            builder = builder.header(*name, *val);
        }
        let body = if let Some(payload) = json_body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(payload.to_string())
        } else {
            Body::empty()
        };
        let resp = app
            .clone()
            .oneshot(builder.body(body).expect("req"))
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("body")
            .to_vec();
        (status, bytes)
    }

    async fn send_test_req(
        app: &Router,
        method: http::Method,
        uri: &str,
        host: &str,
        auth: Option<&str>,
        json_body: Option<&str>,
    ) -> (StatusCode, Vec<u8>) {
        let mut headers = Vec::new();
        if let Some(bearer) = auth {
            headers.push(("authorization", bearer));
        }
        send_test_req_with_headers(app, method, uri, host, &headers, json_body).await
    }

    async fn build_custom_domain_test_app(
        domain_allow_secret: Option<&str>,
    ) -> (Router, Arc<crate::StaticDomainVerifier>) {
        use crate::{
            BearerAuth, FixedClock, InMemoryBlobStore, InMemoryDomainStore, InMemoryMetaStore,
            PublishAsset, SecretString, ServiceConfig, StaticDomainVerifier, Visibility,
        };

        let config = ServiceConfig::new(
            "share.example.com",
            SecretString::new("test-secret-key-custom-domain").expect("secret"),
        );
        let auth = BearerAuth::new().with_token(
            SecretString::new("owner-token").expect("secret"),
            "alice@example.com",
        );
        let verifier = Arc::new(StaticDomainVerifier::new());
        let service = Twenty::new(
            config,
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(auth),
            Arc::new(FixedClock::new(1_700_000_000)),
        )
        .expect("service")
        .with_domains(Arc::new(InMemoryDomainStore::new()), verifier.clone());

        service
            .publish(
                &[(
                    "Authorization".to_string(),
                    "Bearer owner-token".to_string(),
                )],
                PublishRequest {
                    slug: Slug::try_from("my-site").expect("slug"),
                    visibility: Visibility::Public,
                    grants: std::collections::BTreeMap::new(),
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html; charset=utf-8".to_string(),
                        bytes: b"<h1>hello custom domain</h1>".to_vec(),
                    }],
                },
            )
            .await
            .expect("publish");

        let mut opts = HttpOptions::new();
        if let Some(secret) = domain_allow_secret {
            opts = opts.with_domain_allow_secret(SecretString::new(secret).expect("secret"));
        }

        (build_router(Arc::new(service), opts), verifier)
    }

    async fn assert_pending_domain_blocked(
        app: &Router,
        root: &str,
        custom: &str,
        bearer: Option<&str>,
        allow_uri: &str,
        allow_secret: &str,
    ) {
        use http::Method;
        assert_eq!(
            send_test_req(app, Method::GET, "/", custom, None, None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send_test_req(app, Method::GET, "/healthz", custom, None, None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send_test_req_with_headers(
                app,
                Method::GET,
                allow_uri,
                root,
                &[(DOMAIN_ALLOW_HEADER, allow_secret)],
                None
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send_test_req(
                app,
                Method::POST,
                "/api/domains/acme.example.com/verify",
                root,
                bearer,
                None
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }

    async fn send_allow_req(
        app: &Router,
        root: &str,
        allow_uri: &str,
        secret: Option<&str>,
    ) -> StatusCode {
        let mut headers = Vec::new();
        if let Some(val) = secret {
            headers.push((DOMAIN_ALLOW_HEADER, val));
        }
        send_test_req_with_headers(app, http::Method::GET, allow_uri, root, &headers, None)
            .await
            .0
    }

    async fn assert_verified_domain_and_delete(
        app: &Router,
        root: &str,
        custom: &str,
        bearer: Option<&str>,
        allow_uri: &str,
        allow_secret: &str,
    ) {
        use http::Method;
        use serde_json::Value as JsonValue;

        let (st_served, served_bytes) =
            send_test_req(app, Method::GET, "/", custom, None, None).await;
        assert_eq!(st_served, StatusCode::OK);
        assert_eq!(served_bytes.as_slice(), b"<h1>hello custom domain</h1>");

        for uri in ["/api/docs", allow_uri, "/d/my-site"] {
            assert_eq!(
                send_test_req(app, Method::GET, uri, custom, bearer, None)
                    .await
                    .0,
                StatusCode::NOT_FOUND
            );
        }
        assert_eq!(
            send_allow_req(app, root, allow_uri, None).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send_allow_req(app, root, allow_uri, Some("wrong-secret")).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send_allow_req(app, root, allow_uri, Some(allow_secret)).await,
            StatusCode::OK
        );

        let (st_list, list_body) = send_test_req(
            app,
            Method::GET,
            "/api/docs/my-site/domains",
            root,
            bearer,
            None,
        )
        .await;
        assert_eq!(st_list, StatusCode::OK);
        let list_json: JsonValue = serde_json::from_slice(&list_body).expect("json");
        assert_eq!(
            list_json
                .get("domains")
                .and_then(JsonValue::as_array)
                .map(Vec::len),
            Some(1)
        );

        let (st_del, del_body) = send_test_req(
            app,
            Method::DELETE,
            "/api/domains/acme.example.com",
            root,
            bearer,
            None,
        )
        .await;
        assert_eq!(st_del, StatusCode::OK);
        let del_json: JsonValue = serde_json::from_slice(&del_body).expect("json");
        assert_eq!(
            del_json.get("deleted").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            send_allow_req(app, root, allow_uri, Some(allow_secret)).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn custom_domain_verification_and_routing_flow() {
        use http::Method;
        use serde_json::Value as JsonValue;

        let root = "share.example.com";
        let custom = "acme.example.com";
        let bearer = Some("Bearer owner-token");
        let allow_uri = "/api/domains/allow?domain=acme.example.com";
        let allow_secret = "caddy-ask-shared-secret";

        // When domain_allow_secret is unset, /api/domains/allow returns 404.
        let (disabled_app, _) = build_custom_domain_test_app(None).await;
        assert_eq!(
            send_test_req(&disabled_app, Method::GET, allow_uri, root, None, None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );

        let (app, verifier) = build_custom_domain_test_app(Some(allow_secret)).await;

        let (st, body) = send_test_req(
            &app,
            Method::POST,
            "/api/docs/my-site/domains",
            root,
            bearer,
            Some(r#"{"domain":"acme.example.com"}"#),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let req_json: JsonValue = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            req_json
                .pointer("/binding/state/status")
                .and_then(JsonValue::as_str),
            Some("pending")
        );
        let txt_host = req_json
            .get("txt_host")
            .and_then(JsonValue::as_str)
            .expect("txt_host");
        let txt_value = req_json
            .get("txt_value")
            .and_then(JsonValue::as_str)
            .expect("txt_value");
        assert_eq!(txt_host, "_twenty.acme.example.com");
        assert!(txt_value.starts_with("twenty-verify="));

        assert_pending_domain_blocked(&app, root, custom, bearer, allow_uri, allow_secret).await;

        verifier
            .set_txt_records(txt_host, vec![txt_value.to_string()])
            .expect("set txt");
        let (st_ok, verify_body) = send_test_req(
            &app,
            Method::POST,
            "/api/domains/acme.example.com/verify",
            root,
            bearer,
            None,
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        let verify_json: JsonValue = serde_json::from_slice(&verify_body).expect("json");
        assert_eq!(
            verify_json
                .pointer("/binding/state/status")
                .and_then(JsonValue::as_str),
            Some("verified")
        );

        assert_verified_domain_and_delete(&app, root, custom, bearer, allow_uri, allow_secret)
            .await;
    }

    #[test]
    fn api_csrf_and_root_host_checks_block_cross_site_and_non_localhost_loopback() {
        let uri: Uri = "/api/publish".parse().expect("uri");

        // Cross-origin Origin header is rejected even with Authorization.
        let mut cross_origin = HeaderMap::new();
        cross_origin.insert(header::HOST, HeaderValue::from_static("share.example.com"));
        cross_origin.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.share.example.com"),
        );
        cross_origin.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok"),
        );
        assert!(validate_api_csrf(&cross_origin, &uri).is_err());

        // Sec-Fetch-Site: same-site without Authorization is rejected (subdomain CSRF).
        let mut same_site = HeaderMap::new();
        same_site.insert(header::HOST, HeaderValue::from_static("share.example.com"));
        same_site.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
        assert!(validate_api_csrf(&same_site, &uri).is_err());

        // Sec-Fetch-Site: same-origin without Authorization is allowed.
        let mut same_origin = HeaderMap::new();
        same_origin.insert(header::HOST, HeaderValue::from_static("share.example.com"));
        same_origin.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(validate_api_csrf(&same_origin, &uri).is_ok());

        // Sec-Fetch-Site: cross-site with Authorization is allowed (explicit Bearer).
        let mut with_auth = HeaderMap::new();
        with_auth.insert(header::HOST, HeaderValue::from_static("share.example.com"));
        with_auth.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        with_auth.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok"),
        );
        assert!(validate_api_csrf(&with_auth, &uri).is_ok());

        // Non-localhost base_domain must not treat localhost/127.0.0.1 as root host.
        assert!(!is_root_host_name("localhost", "share.example.com"));
        assert!(!is_root_host_name("127.0.0.1", "share.example.com"));
        assert!(is_root_host_name("share.example.com", "share.example.com"));
        assert!(is_root_host_name("127.0.0.1", "localhost"));
        assert!(is_root_host_name("localhost", "localhost"));
    }

    #[test]
    fn origin_check_rejects_cross_port_and_accepts_matching_or_default_ports() {
        let uri: Uri = "/api/publish".parse().expect("uri");

        for (host, origin, should_allow) in [
            ("localhost:8787", "http://localhost:9999", false),
            ("localhost:8787", "http://localhost", false),
            ("localhost", "http://localhost:9999", false),
            ("localhost:8787", "http://localhost:8787", true),
            ("localhost:80", "http://localhost", true),
            ("share.example.com:443", "https://share.example.com", true),
            ("share.example.com", "https://share.example.com", true),
            ("share.example.com", "https://share.example.com:443", true),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static(host));
            headers.insert(header::ORIGIN, HeaderValue::from_static(origin));
            let result = validate_origin_matches_host(&headers, &uri, "cross-origin rejected");
            assert_eq!(
                result.is_ok(),
                should_allow,
                "host={host} origin={origin} expected allow={should_allow}"
            );
        }
    }

    #[tokio::test]
    async fn clean_urls_resolve_directory_index_and_html_over_http() {
        use crate::{
            BearerAuth, FixedClock, InMemoryBlobStore, InMemoryMetaStore, PublishAsset,
            SecretString, ServiceConfig, Visibility,
        };
        use http::Method;

        let config = ServiceConfig::new(
            "share.example.com",
            SecretString::new("test-secret-key-clean-urls").expect("secret"),
        );
        let auth = BearerAuth::new().with_token(
            SecretString::new("owner-token").expect("secret"),
            "alice@example.com",
        );
        let service = Twenty::new(
            config,
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(auth),
            Arc::new(FixedClock::new(1_700_000_000)),
        )
        .expect("service");

        service
            .publish(
                &[(
                    "Authorization".to_string(),
                    "Bearer owner-token".to_string(),
                )],
                PublishRequest {
                    slug: Slug::try_from("blog").expect("slug"),
                    visibility: Visibility::Public,
                    grants: std::collections::BTreeMap::new(),
                    assets: vec![
                        PublishAsset {
                            path: AssetPath::try_from("index.html").expect("path"),
                            content_type: "text/html; charset=utf-8".to_string(),
                            bytes: b"<h1>Home</h1>".to_vec(),
                        },
                        PublishAsset {
                            path: AssetPath::try_from("blog/post/index.html").expect("path"),
                            content_type: "text/html; charset=utf-8".to_string(),
                            bytes: b"<h1>Post</h1>".to_vec(),
                        },
                        PublishAsset {
                            path: AssetPath::try_from("about.html").expect("path"),
                            content_type: "text/html; charset=utf-8".to_string(),
                            bytes: b"<h1>About</h1>".to_vec(),
                        },
                    ],
                },
            )
            .await
            .expect("publish");

        let app = build_router(Arc::new(service), HttpOptions::new());
        let host = "blog.share.example.com";

        for (uri, expected) in [
            ("/blog/post", b"<h1>Post</h1>".as_slice()),
            ("/blog/post/", b"<h1>Post</h1>".as_slice()),
            ("/about", b"<h1>About</h1>".as_slice()),
        ] {
            let (status, body) = send_test_req(&app, Method::GET, uri, host, None, None).await;
            assert_eq!(status, StatusCode::OK, "uri={uri}");
            assert_eq!(body, expected, "uri={uri}");
        }
    }

    #[tokio::test]
    async fn bearer_authenticated_external_worker_writes_public_read_collection() {
        use crate::plugins::DbPlugin;
        use crate::{
            BearerAuth, FixedClock, InMemoryBlobStore, InMemoryKvStore, InMemoryMetaStore,
            PublishAsset, SecretString, ServiceConfig, Visibility,
        };
        use http::Method;
        use serde_json::Value as JsonValue;

        let config = ServiceConfig::new(
            "share.example.com",
            SecretString::new("test-secret-key-external-worker").expect("secret"),
        );
        let auth = BearerAuth::new().with_token(
            SecretString::new("owner-token").expect("secret"),
            "alice@example.com",
        );
        let kv = Arc::new(InMemoryKvStore::new());
        let service = Twenty::new(
            config,
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(auth),
            Arc::new(FixedClock::new(1_700_000_000)),
        )
        .expect("service")
        .with_plugin(Arc::new(DbPlugin::new(kv)));

        let mut grants = std::collections::BTreeMap::new();
        grants.insert(
            "db".to_string(),
            json!({ "collections": { "entitlements": "public_read" } }),
        );
        service
            .publish(
                &[(
                    "Authorization".to_string(),
                    "Bearer owner-token".to_string(),
                )],
                PublishRequest {
                    slug: Slug::try_from("paid-app").expect("slug"),
                    visibility: Visibility::Public,
                    grants,
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html".to_string(),
                        bytes: b"<h1>Paid App</h1>".to_vec(),
                    }],
                },
            )
            .await
            .expect("publish");

        let app = build_router(Arc::new(service), HttpOptions::new());
        let host = "paid-app.share.example.com";
        let put_body = r#"{"collection":"entitlements","key":"order-1","value":{"plan":"pro"}}"#;
        let get_body = r#"{"collection":"entitlements","key":"order-1"}"#;

        let (st_put, _) = send_test_req(
            &app,
            Method::POST,
            "/_plugins/db/put",
            host,
            Some("Bearer owner-token"),
            Some(put_body),
        )
        .await;
        assert_eq!(st_put, StatusCode::OK);

        let (st_unauth_put, _) = send_test_req(
            &app,
            Method::POST,
            "/_plugins/db/put",
            host,
            None,
            Some(put_body),
        )
        .await;
        assert_eq!(st_unauth_put, StatusCode::FORBIDDEN);

        let (st_get, get_bytes) = send_test_req(
            &app,
            Method::POST,
            "/_plugins/db/get",
            host,
            None,
            Some(get_body),
        )
        .await;
        assert_eq!(st_get, StatusCode::OK);
        let parsed: JsonValue = serde_json::from_slice(&get_bytes).expect("json");
        assert_eq!(
            parsed.pointer("/value/plan").and_then(JsonValue::as_str),
            Some("pro")
        );
    }

    #[tokio::test]
    async fn magic_verify_redirects_for_html_and_rejects_open_redirects() {
        use crate::{
            BearerAuth, ConsoleMailer, FixedClock, InMemoryBlobStore, InMemoryMetaStore,
            MagicLinkConfig, MagicLinkManager, SecretString, ServiceConfig, StaticAllowlist,
        };
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let signing_secret = SecretString::new("test-secret-magic-verify-redirect").expect("sec");
        let allowlist = Arc::new(StaticAllowlist::new([
            Email::try_from("alice@example.com").expect("email")
        ]));
        let manager = Arc::new(
            MagicLinkManager::new(
                MagicLinkConfig {
                    signing_secret: signing_secret.clone(),
                    base_url: "https://portal.example.com".to_string(),
                    token_ttl_secs: 300,
                    session_ttl_secs: 3600,
                },
                allowlist,
                ConsoleMailer::new(),
            )
            .expect("manager"),
        );
        let now = 1_700_000_000;
        let token = manager
            .mint_token(&Email::try_from("alice@example.com").expect("email"), now)
            .await
            .expect("mint");

        let config =
            ServiceConfig::new("example.com", signing_secret).with_root_host("portal.example.com");
        let service = Twenty::new(
            config,
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(BearerAuth::new()),
            Arc::new(FixedClock::new(now + 10)),
        )
        .expect("service");
        let app = build_router(
            Arc::new(service),
            HttpOptions::new().with_magic_link_handler(manager),
        );

        // Root host is reserved for control plane, never treated as artifact slug "portal".
        assert_eq!(
            extract_subdomain_from_host("portal.example.com", "example.com", "portal.example.com"),
            None
        );
        assert_eq!(
            extract_subdomain_from_host("alpha.example.com", "example.com", "portal.example.com"),
            Some("alpha".to_string())
        );

        // Browser Accept: text/html gets 302 Found with session cookie and safe Location.
        for (query_next, expected_loc) in [
            (None, "/"),
            (Some("/dashboard"), "/dashboard"),
            (
                Some("https://alpha.example.com/overview"),
                "https://alpha.example.com/overview",
            ),
            (
                Some("https://portal.example.com/settings"),
                "https://portal.example.com/settings",
            ),
            (Some("https://evil.com"), "/"),
            (Some("//evil.com"), "/"),
            (Some("https://portal.example.com@evil.com"), "/"),
        ] {
            let uri = match query_next {
                Some(next) => format!("/api/auth/verify?token={token}&next={next}"),
                None => format!("/api/auth/verify?token={token}"),
            };
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::HOST, "portal.example.com")
                        .header(
                            header::ACCEPT,
                            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                        )
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("oneshot");
            assert_eq!(
                resp.status(),
                StatusCode::FOUND,
                "next={query_next:?} should return 302"
            );
            assert_eq!(
                resp.headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok()),
                Some(expected_loc),
                "next={query_next:?}"
            );
            let cookie = resp
                .headers()
                .get(header::SET_COOKIE)
                .and_then(|v| v.to_str().ok())
                .expect("set-cookie");
            assert!(cookie.contains("Domain=.example.com"));
        }

        // Non-HTML callers still get 200 OK JSON.
        let api_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/auth/verify?token={token}"))
                    .header(header::HOST, "portal.example.com")
                    .header(header::ACCEPT, "application/json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(api_resp.status(), StatusCode::OK);
    }

    async fn build_portal_admin_test_app() -> (Router, Arc<crate::InMemoryKvStore>) {
        use crate::{
            BearerAuth, FixedClock, InMemoryBlobStore, InMemoryKvStore, InMemoryMemberStore,
            InMemoryMetaStore, KvStore, MemberStore, PublishAsset, SecretString, ServiceConfig,
            Visibility,
        };

        let config = ServiceConfig::new(
            "example.com",
            SecretString::new("test-secret-key-portal-admin").expect("secret"),
        )
        .with_root_host("portal.example.com");

        let kv = Arc::new(InMemoryKvStore::new());
        let members = Arc::new(InMemoryMemberStore::new());
        members
            .add_member(
                &Email::try_from("client@example.test").expect("email"),
                "member",
                &["alpha".to_string()],
                1_700_000_000,
            )
            .await
            .expect("seed member");

        let auth = BearerAuth::new()
            .with_token(
                SecretString::new("admin-token").expect("secret"),
                "owner@example.com",
            )
            .with_token(
                SecretString::new("client-token").expect("secret"),
                "client@example.test",
            );

        let admins = vec![Email::try_from("owner@example.com").expect("admin email")];
        let service = Twenty::new(
            config,
            Arc::new(InMemoryBlobStore::new()),
            Arc::new(InMemoryMetaStore::new()),
            Arc::new(auth),
            Arc::new(FixedClock::new(1_700_000_100)),
        )
        .expect("service")
        .with_kv(kv.clone())
        .with_members(members, admins);

        let admin_hdr = vec![(
            "Authorization".to_string(),
            "Bearer admin-token".to_string(),
        )];
        for (slug, vis) in [
            ("alpha", Visibility::Private),
            ("beta", Visibility::Private),
            ("public-demo", Visibility::Public),
        ] {
            service
                .publish(
                    &admin_hdr,
                    PublishRequest {
                        slug: Slug::try_from(slug).expect("slug"),
                        visibility: vis,
                        grants: std::collections::BTreeMap::new(),
                        assets: vec![PublishAsset {
                            path: AssetPath::try_from("index.html").expect("path"),
                            content_type: "text/html; charset=utf-8".to_string(),
                            bytes: format!("<h1>{slug}</h1>").into_bytes(),
                        }],
                    },
                )
                .await
                .expect("publish");
        }

        kv.kv_set(
            "alpha",
            "comments/c-1",
            &json!({ "author": "Client", "body": "Looks great!" }),
        )
        .await
        .expect("seed kv");

        (build_router(Arc::new(service), HttpOptions::new()), kv)
    }

    #[tokio::test]
    async fn non_admin_member_me_scoped_docs_and_admin_endpoints_forbidden() {
        use http::Method;
        use serde_json::Value as JsonValue;

        let (app, _) = build_portal_admin_test_app().await;
        let root = "portal.example.com";
        let client = Some("Bearer client-token");

        let (unauth_status, _) =
            send_test_req(&app, Method::GET, "/api/me", root, None, None).await;
        assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

        let (me_status, me_body) =
            send_test_req(&app, Method::GET, "/api/me", root, client, None).await;
        assert_eq!(me_status, StatusCode::OK);
        let me_json: JsonValue = serde_json::from_slice(&me_body).expect("me json");
        assert_eq!(
            me_json,
            json!({
                "principal": "client@example.test",
                "is_admin": false,
                "scopes": ["alpha"]
            })
        );

        let (docs_status, docs_body) =
            send_test_req(&app, Method::GET, "/api/docs", root, client, None).await;
        assert_eq!(docs_status, StatusCode::OK);
        let docs_json: JsonValue = serde_json::from_slice(&docs_body).expect("docs json");
        let mut slugs: Vec<&str> = docs_json
            .as_array()
            .expect("docs array")
            .iter()
            .filter_map(|doc| doc.get("slug").and_then(JsonValue::as_str))
            .collect();
        slugs.sort_unstable();
        assert_eq!(slugs, vec!["alpha", "public-demo"]);

        for (method, uri, body) in [
            (Method::GET, "/api/admin/members", None),
            (
                Method::POST,
                "/api/admin/members",
                Some(r#"{"email":"other@example.com","scopes":["alpha"]}"#),
            ),
            (
                Method::DELETE,
                "/api/admin/members/client@example.test",
                None,
            ),
            (Method::GET, "/api/admin/db/alpha/comments", None),
        ] {
            let (st, _) = send_test_req(&app, method, uri, root, client, body).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 for {uri}");
        }
    }

    #[tokio::test]
    async fn admin_me_members_crud_and_db_collection_read() {
        use http::Method;
        use serde_json::Value as JsonValue;

        let (app, _) = build_portal_admin_test_app().await;
        let root = "portal.example.com";
        let admin = Some("Bearer admin-token");

        let (me_status, me_body) =
            send_test_req(&app, Method::GET, "/api/me", root, admin, None).await;
        assert_eq!(me_status, StatusCode::OK);
        let me_json: JsonValue = serde_json::from_slice(&me_body).expect("me json");
        assert_eq!(
            me_json,
            json!({
                "principal": "owner@example.com",
                "is_admin": true,
                "scopes": ["*"]
            })
        );

        let (docs_status, docs_body) =
            send_test_req(&app, Method::GET, "/api/docs", root, admin, None).await;
        assert_eq!(docs_status, StatusCode::OK);
        let docs_json: JsonValue = serde_json::from_slice(&docs_body).expect("docs json");
        assert_eq!(docs_json.as_array().map(Vec::len), Some(3));

        let (add_status, add_body) = send_test_req(
            &app,
            Method::POST,
            "/api/admin/members",
            root,
            admin,
            Some(r#"{"email":"new@beta.test","scopes":["beta"]}"#),
        )
        .await;
        assert_eq!(add_status, StatusCode::OK);
        let add_json: JsonValue = serde_json::from_slice(&add_body).expect("add json");
        assert_eq!(add_json.get("ok"), Some(&json!(true)));
        assert_eq!(add_json.get("email"), Some(&json!("new@beta.test")));

        let (list_status, list_body) =
            send_test_req(&app, Method::GET, "/api/admin/members", root, admin, None).await;
        assert_eq!(list_status, StatusCode::OK);
        let list_json: JsonValue = serde_json::from_slice(&list_body).expect("list json");
        assert_eq!(
            list_json
                .get("members")
                .and_then(JsonValue::as_array)
                .map(Vec::len),
            Some(2)
        );

        let (del_status, del_body) = send_test_req(
            &app,
            Method::DELETE,
            "/api/admin/members/new@beta.test",
            root,
            admin,
            None,
        )
        .await;
        assert_eq!(del_status, StatusCode::OK);
        let del_json: JsonValue = serde_json::from_slice(&del_body).expect("del json");
        assert_eq!(del_json.get("removed"), Some(&json!(true)));

        let (db_status, db_body) = send_test_req(
            &app,
            Method::GET,
            "/api/admin/db/alpha/comments",
            root,
            admin,
            None,
        )
        .await;
        assert_eq!(db_status, StatusCode::OK);
        let db_json: JsonValue = serde_json::from_slice(&db_body).expect("db json");
        assert_eq!(
            db_json,
            json!({
                "slug": "alpha",
                "collection": "comments",
                "items": [
                    {
                        "key": "c-1",
                        "value": { "author": "Client", "body": "Looks great!" }
                    }
                ]
            })
        );
    }

    async fn build_v030_test_app() -> (Router, Arc<crate::FixedClock>) {
        use crate::{
            BearerAuth, ChainedAuth, DynAuth, DynBlobStore, DynClock, DynKvStore, DynMemberStore,
            DynMetaStore, DynTokenStore, FixedClock, InMemoryBlobStore, InMemoryKvStore,
            InMemoryMemberStore, InMemoryMetaStore, InMemoryTokenStore, MemberStore, PublishAsset,
            ServiceConfig, TokenStoreAuth, Visibility,
        };

        let signing_secret =
            SecretString::new("v030-signing-secret-32-bytes-long").expect("secret");
        let blobs: DynBlobStore = Arc::new(InMemoryBlobStore::new());
        let meta: DynMetaStore = Arc::new(InMemoryMetaStore::new());
        let kv: DynKvStore = Arc::new(InMemoryKvStore::new());
        let members = Arc::new(InMemoryMemberStore::new());
        let tokens: DynTokenStore = Arc::new(InMemoryTokenStore::new());
        let clock = Arc::new(FixedClock::new(1_700_000_000));

        let admin_email = Email::try_from("owner@example.com").expect("admin");
        let client_email = Email::try_from("client@acme.test").expect("client");
        members
            .add_member(
                &client_email,
                "member",
                &["acme".to_string()],
                1_700_000_000,
            )
            .await
            .expect("add member");

        let bearer = BearerAuth::new()
            .with_token(
                SecretString::new("admin-token").expect("admin token"),
                admin_email.as_str(),
            )
            .with_token(
                SecretString::new("client-token").expect("client token"),
                client_email.as_str(),
            );
        let token_auth = TokenStoreAuth::new_with_clock(
            signing_secret.clone(),
            Arc::clone(&tokens),
            Arc::clone(&clock) as DynClock,
        );
        let auth: DynAuth = Arc::new(
            ChainedAuth::new()
                .with_provider(bearer)
                .with_provider(token_auth),
        );

        let config =
            ServiceConfig::new("example.com", signing_secret).with_root_host("portal.example.com");
        let service = Arc::new(
            Twenty::new(config, blobs, meta, auth, Arc::clone(&clock) as DynClock)
                .expect("service")
                .with_kv(kv)
                .with_members(members as DynMemberStore, vec![admin_email])
                .with_tokens(tokens),
        );

        let admin_hdr = vec![(
            "authorization".to_string(),
            "Bearer admin-token".to_string(),
        )];
        service
            .publish(
                &admin_hdr,
                PublishRequest {
                    slug: Slug::try_from("acme").expect("slug"),
                    visibility: Visibility::Signed {
                        expires_at: 1_700_000_100,
                    },
                    grants: std::collections::BTreeMap::new(),
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html".to_string(),
                        bytes: b"<h1>acme signed</h1>".to_vec(),
                    }],
                },
            )
            .await
            .expect("publish signed");

        (build_router(service, HttpOptions::new()), clock)
    }

    #[tokio::test]
    async fn signed_visibility_admin_bypass_and_one_click_sign_endpoint() {
        use http::Method;
        use serde_json::Value as JsonValue;

        let (app, clock) = build_v030_test_app().await;
        let root = "portal.example.com";
        let signed_host = "acme.example.com";
        let admin = Some("Bearer admin-token");
        let client = Some("Bearer client-token");

        // Anonymous and non-admin non-owner still get 401 without ?exp=&sig=
        let (anon_st, _) = send_test_req(&app, Method::GET, "/", signed_host, None, None).await;
        assert_eq!(anon_st, StatusCode::UNAUTHORIZED);
        let (client_st, _) = send_test_req(&app, Method::GET, "/", signed_host, client, None).await;
        assert_eq!(client_st, StatusCode::UNAUTHORIZED);

        // Admin/owner bypasses signed query requirement cleanly
        let (admin_st, admin_body) =
            send_test_req(&app, Method::GET, "/", signed_host, admin, None).await;
        assert_eq!(admin_st, StatusCode::OK);
        assert_eq!(admin_body, b"<h1>acme signed</h1>");

        // Non-admin cannot mint signed links
        let (forbid_st, _) = send_test_req(
            &app,
            Method::POST,
            "/api/docs/acme/sign",
            root,
            client,
            Some("{}"),
        )
        .await;
        assert_eq!(forbid_st, StatusCode::FORBIDDEN);

        // TTL > 1 year rejected
        let (bad_ttl_st, _) = send_test_req(
            &app,
            Method::POST,
            "/api/docs/acme/sign",
            root,
            admin,
            Some(r#"{"ttl_seconds":999999999}"#),
        )
        .await;
        assert_eq!(bad_ttl_st, StatusCode::BAD_REQUEST);

        // Default 30-day mint works with empty body and extends artifact expiry
        let (sign_st, sign_body) =
            send_test_req(&app, Method::POST, "/api/docs/acme/sign", root, admin, None).await;
        assert_eq!(sign_st, StatusCode::OK);
        let sign_json: JsonValue = serde_json::from_slice(&sign_body).expect("sign json");
        let signed_url = sign_json
            .get("signed_url")
            .and_then(JsonValue::as_str)
            .expect("signed_url");
        let expires_at = sign_json
            .get("expires_at")
            .and_then(JsonValue::as_i64)
            .expect("expires_at");
        assert_eq!(expires_at, 1_700_000_000 + 2_592_000);

        // Advance past original 100s expiry; newly minted 30-day URL still serves anonymously
        clock.set(1_700_005_000);
        let query = signed_url
            .split_once('?')
            .map(|(_, q)| format!("/?{q}"))
            .expect("query");
        let (served_st, served_body) =
            send_test_req(&app, Method::GET, &query, signed_host, None, None).await;
        assert_eq!(served_st, StatusCode::OK);
        assert_eq!(served_body, b"<h1>acme signed</h1>");
    }

    #[tokio::test]
    async fn admin_tokens_crud_auth_scoping_and_revocation() {
        use http::Method;
        use serde_json::Value as JsonValue;

        let (app, clock) = build_v030_test_app().await;
        let root = "portal.example.com";
        let admin = Some("Bearer admin-token");

        // Mint a scoped token
        let (create_st, create_body) = send_test_req(
            &app,
            Method::POST,
            "/api/admin/tokens",
            root,
            admin,
            Some(r#"{"name":"ci-deploy","scopes":["acme"],"ttl_seconds":3600}"#),
        )
        .await;
        assert_eq!(create_st, StatusCode::CREATED);
        let created: JsonValue = serde_json::from_slice(&create_body).expect("created json");
        let token_id = created
            .get("id")
            .and_then(JsonValue::as_str)
            .expect("id")
            .to_string();
        let raw_token = created
            .get("token")
            .and_then(JsonValue::as_str)
            .expect("token")
            .to_string();
        assert!(raw_token.starts_with("tw_"));

        // GET /api/admin/tokens NEVER returns raw token or token_hash
        let (list_st, list_body) =
            send_test_req(&app, Method::GET, "/api/admin/tokens", root, admin, None).await;
        assert_eq!(list_st, StatusCode::OK);
        let list_text = String::from_utf8_lossy(&list_body);
        assert!(!list_text.contains(&raw_token));
        assert!(!list_text.contains("token_hash"));

        // Scoped token authenticates /api/me with its scopes (and is NOT admin)
        let bearer = format!("Bearer {raw_token}");
        let (me_st, me_body) =
            send_test_req(&app, Method::GET, "/api/me", root, Some(&bearer), None).await;
        assert_eq!(me_st, StatusCode::OK);
        let me_json: JsonValue = serde_json::from_slice(&me_body).expect("me");
        assert_eq!(me_json.get("is_admin"), Some(&json!(false)));
        assert_eq!(me_json.get("scopes"), Some(&json!(["acme"])));

        // Scoped token cannot access admin endpoints
        let (forbid_st, _) = send_test_req(
            &app,
            Method::GET,
            "/api/admin/tokens",
            root,
            Some(&bearer),
            None,
        )
        .await;
        assert_eq!(forbid_st, StatusCode::FORBIDDEN);

        // Expires after TTL
        clock.set(1_700_003_600);
        let (exp_st, _) =
            send_test_req(&app, Method::GET, "/api/me", root, Some(&bearer), None).await;
        assert_eq!(exp_st, StatusCode::UNAUTHORIZED);

        // Before expiry, revoking immediately invalidates token
        clock.set(1_700_000_100);
        let (rev_st, rev_body) = send_test_req(
            &app,
            Method::DELETE,
            &format!("/api/admin/tokens/{token_id}"),
            root,
            admin,
            None,
        )
        .await;
        assert_eq!(rev_st, StatusCode::OK);
        let rev_json: JsonValue = serde_json::from_slice(&rev_body).expect("revoked");
        assert_eq!(rev_json.get("revoked"), Some(&json!(true)));

        let (after_rev_st, _) =
            send_test_req(&app, Method::GET, "/api/me", root, Some(&bearer), None).await;
        assert_eq!(after_rev_st, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn oauth_authorize_rejects_external_redirect_and_redirects_unauthenticated() {
        use axum::body::Body;
        use http::{Method, Request};
        use tower::ServiceExt;

        let (app, _) = build_v030_test_app().await;
        let root = "portal.example.com";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let redirect_uri = "http://127.0.0.1:49152/cb";

        for bad_redirect in [
            "https://evil.example.com/cb",
            "http://evil.example.com:8080/cb",
            "http://127.0.0.1/no-port",
            "http://user@127.0.0.1:8080/cb",
        ] {
            let uri = format!(
                "/api/oauth/authorize?client_id=twenty-cli&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=abc123",
                percent_encode(bad_redirect)
            );
            let (st, _) = send_test_req(&app, Method::GET, &uri, root, None, None).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "must reject {bad_redirect}");
        }

        let auth_uri = format!(
            "/api/oauth/authorize?client_id=twenty-cli&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=xyz789",
            percent_encode(redirect_uri)
        );
        let unauth_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(&auth_uri)
                    .header(header::HOST, root)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(unauth_resp.status(), StatusCode::FOUND);
        let loc = unauth_resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("location");
        assert!(loc.starts_with("/?next=%2Fapi%2Foauth%2Fauthorize"));
    }

    fn extract_hidden_input(html: &str, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start = html.find(&marker).expect("hidden field") + marker.len();
        let rest = html.get(start..).expect("field slice");
        let end = rest.find('"').expect("field end");
        rest.get(..end).expect("field value").to_string()
    }

    #[tokio::test]
    async fn oauth_pkce_exchange_mints_token_and_blocks_replay() {
        use axum::body::Body;
        use http::{Method, Request};
        use serde_json::Value as JsonValue;
        use tower::ServiceExt;

        let (app, _) = build_v030_test_app().await;
        let root = "portal.example.com";
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let redirect_uri = "http://127.0.0.1:49152/cb";
        let auth_uri = format!(
            "/api/oauth/authorize?client_id=twenty-cli&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=xyz789",
            percent_encode(redirect_uri)
        );

        let (consent_st, html_bytes) = send_test_req(
            &app,
            Method::GET,
            &auth_uri,
            root,
            Some("Bearer admin-token"),
            None,
        )
        .await;
        assert_eq!(consent_st, StatusCode::OK);
        let html = String::from_utf8(html_bytes).expect("utf8");
        assert!(html.contains("<form"));
        assert!(html.contains("action=\"/api/oauth/authorize\""));
        assert!(html.contains("name=\"csrf_token\""));
        let csrf_token = extract_hidden_input(&html, "csrf_token");

        let form_body = format!(
            "client_id=twenty-cli&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=xyz789&csrf_token={}",
            percent_encode(redirect_uri),
            percent_encode(&csrf_token)
        );
        let post_req = Request::builder()
            .method(Method::POST)
            .uri("/api/oauth/authorize")
            .header(header::HOST, root)
            .header(header::AUTHORIZATION, "Bearer admin-token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form_body))
            .expect("req");
        let post_resp = app.clone().oneshot(post_req).await.expect("resp");
        assert_eq!(post_resp.status(), StatusCode::FOUND);
        let code = post_resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|loc| loc.split_once("code="))
            .and_then(|(_, rest)| rest.split_once('&'))
            .map(|(c, _)| c)
            .expect("code");

        let exchange_body = json!({
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
        })
        .to_string();
        let (tok_st, tok_body) = send_test_req(
            &app,
            Method::POST,
            "/api/oauth/token",
            root,
            None,
            Some(&exchange_body),
        )
        .await;
        assert_eq!(tok_st, StatusCode::OK);
        let tok_json: JsonValue = serde_json::from_slice(&tok_body).expect("tok json");
        let access_token = tok_json
            .get("access_token")
            .and_then(JsonValue::as_str)
            .expect("access_token");
        assert!(access_token.starts_with("tw_"));
        assert_eq!(tok_json.get("token_type"), Some(&json!("Bearer")));

        let (replay_st, _) = send_test_req(
            &app,
            Method::POST,
            "/api/oauth/token",
            root,
            None,
            Some(&exchange_body),
        )
        .await;
        assert_eq!(replay_st, StatusCode::UNAUTHORIZED);

        let bearer = format!("Bearer {access_token}");
        let (me_st, _) =
            send_test_req(&app, Method::GET, "/api/me", root, Some(&bearer), None).await;
        assert_eq!(me_st, StatusCode::OK);
    }

    #[tokio::test]
    async fn oauth_authorize_rejects_invalid_client_ids() {
        use http::Method;

        let (app, _) = build_v030_test_app().await;
        let root = "portal.example.com";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let encoded_redirect = percent_encode("http://127.0.0.1:49152/cb");

        for bad in [
            "",
            "a",
            "../evil",
            "<script>",
            "UPPER",
            "a--b",
            "-lead",
            "trail-",
            "has space",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            let uri = format!(
                "/api/oauth/authorize?client_id={}&redirect_uri={encoded_redirect}&code_challenge={challenge}&code_challenge_method=S256&state=abc123",
                percent_encode(bad),
            );
            let (st, _) = send_test_req(&app, Method::GET, &uri, root, None, None).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "must reject '{bad}'");
        }
    }

    #[tokio::test]
    async fn oauth_pkce_accepts_spur_cli_and_names_token() {
        use axum::body::Body;
        use http::{Method, Request};
        use serde_json::Value as JsonValue;
        use tower::ServiceExt;

        let (app, _) = build_v030_test_app().await;
        let root = "portal.example.com";
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let redirect_uri = "http://127.0.0.1:49152/cb";
        let encoded_redirect = percent_encode(redirect_uri);
        let auth_uri = format!(
            "/api/oauth/authorize?client_id=spur-cli&redirect_uri={encoded_redirect}&code_challenge={challenge}&code_challenge_method=S256&state=spur123",
        );

        let (consent_st, html_bytes) = send_test_req(
            &app,
            Method::GET,
            &auth_uri,
            root,
            Some("Bearer admin-token"),
            None,
        )
        .await;
        assert_eq!(consent_st, StatusCode::OK);
        let html = String::from_utf8(html_bytes).expect("utf8");
        assert!(html.contains("<h1>Authorize spur-cli</h1>"));
        assert_eq!(extract_hidden_input(&html, "client_id"), "spur-cli");
        let csrf_token = extract_hidden_input(&html, "csrf_token");

        let form_body = format!(
            "client_id=spur-cli&redirect_uri={encoded_redirect}&code_challenge={challenge}&code_challenge_method=S256&state=spur123&csrf_token={}",
            percent_encode(&csrf_token),
        );
        let post_req = Request::builder()
            .method(Method::POST)
            .uri("/api/oauth/authorize")
            .header(header::HOST, root)
            .header(header::AUTHORIZATION, "Bearer admin-token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form_body))
            .expect("req");
        let post_resp = app.clone().oneshot(post_req).await.expect("resp");
        assert_eq!(post_resp.status(), StatusCode::FOUND);
        let code = post_resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|loc| loc.split_once("code="))
            .and_then(|(_, rest)| rest.split_once('&'))
            .map(|(c, _)| c)
            .expect("code");

        let exchange_body = json!({
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
            "client_id": "spur-cli",
        })
        .to_string();
        let (tok_st, tok_body) = send_test_req(
            &app,
            Method::POST,
            "/api/oauth/token",
            root,
            None,
            Some(&exchange_body),
        )
        .await;
        assert_eq!(tok_st, StatusCode::OK);
        let tok_json: JsonValue = serde_json::from_slice(&tok_body).expect("tok json");
        assert!(tok_json
            .get("access_token")
            .and_then(JsonValue::as_str)
            .is_some_and(|t| t.starts_with("tw_")));

        let (tokens_st, tokens_body) = send_test_req(
            &app,
            Method::GET,
            "/api/admin/tokens",
            root,
            Some("Bearer admin-token"),
            None,
        )
        .await;
        assert_eq!(tokens_st, StatusCode::OK);
        let tokens_json: JsonValue = serde_json::from_slice(&tokens_body).expect("tokens json");
        assert!(tokens_json
            .get("tokens")
            .and_then(JsonValue::as_array)
            .is_some_and(|arr| arr
                .iter()
                .any(|t| t.get("name") == Some(&json!("spur-cli")))));
    }

    #[tokio::test]
    async fn admin_db_write_and_delete_round_trip() {
        use http::Method;
        use serde_json::Value as JsonValue;

        let (app, _) = build_v030_test_app().await;
        let root = "portal.example.com";
        let admin = Some("Bearer admin-token");
        let client = Some("Bearer client-token");

        // Non-admin rejected
        let (forbid_st, _) = send_test_req(
            &app,
            Method::POST,
            "/api/admin/db/acme/notes",
            root,
            client,
            Some(r#"{"key":"n-1","value":{"text":"hi"}}"#),
        )
        .await;
        assert_eq!(forbid_st, StatusCode::FORBIDDEN);

        // Admin writes item
        let (put_st, _) = send_test_req(
            &app,
            Method::POST,
            "/api/admin/db/acme/notes",
            root,
            admin,
            Some(r#"{"key":"n-1","value":{"text":"shipped"}}"#),
        )
        .await;
        assert_eq!(put_st, StatusCode::OK);

        // Admin reads item back
        let (get_st, get_body) = send_test_req(
            &app,
            Method::GET,
            "/api/admin/db/acme/notes",
            root,
            admin,
            None,
        )
        .await;
        assert_eq!(get_st, StatusCode::OK);
        let get_json: JsonValue = serde_json::from_slice(&get_body).expect("get json");
        assert_eq!(
            get_json,
            json!({
                "slug": "acme",
                "collection": "notes",
                "items": [{ "key": "n-1", "value": { "text": "shipped" } }]
            })
        );

        // Admin deletes item
        let (del_st, del_body) = send_test_req(
            &app,
            Method::DELETE,
            "/api/admin/db/acme/notes/n-1",
            root,
            admin,
            None,
        )
        .await;
        assert_eq!(del_st, StatusCode::OK);
        let del_json: JsonValue = serde_json::from_slice(&del_body).expect("del json");
        assert_eq!(del_json.get("deleted"), Some(&json!(true)));
    }

    #[tokio::test]
    async fn oauth_consent_csp_allows_only_validated_loopback_origin() {
        use axum::body::Body;
        use http::{Method, Request};
        use tower::ServiceExt;

        let (app, _) = build_v030_test_app().await;
        let root = "portal.example.com";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        let ipv4_uri = format!(
            "/api/oauth/authorize?client_id=twenty-cli&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=st-1",
            percent_encode("http://127.0.0.1:43210/cb")
        );
        let req = Request::builder()
            .method(Method::GET)
            .uri(&ipv4_uri)
            .header(header::HOST, root)
            .header(header::AUTHORIZATION, "Bearer admin-token")
            .body(Body::empty())
            .expect("req");
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .expect("csp header");
        assert!(
            csp.contains("form-action 'self' http://127.0.0.1:43210;"),
            "unexpected csp: {csp}"
        );

        let ipv6_uri = format!(
            "/api/oauth/authorize?client_id=twenty-cli&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=st-2",
            percent_encode("http://[::1]:54321/cb")
        );
        let req6 = Request::builder()
            .method(Method::GET)
            .uri(&ipv6_uri)
            .header(header::HOST, root)
            .header(header::AUTHORIZATION, "Bearer admin-token")
            .body(Body::empty())
            .expect("req6");
        let resp6 = app.clone().oneshot(req6).await.expect("resp6");
        assert_eq!(resp6.status(), StatusCode::OK);
        let csp6 = resp6
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .expect("csp6 header");
        assert!(
            csp6.contains("form-action 'self' http://[::1]:54321;"),
            "unexpected csp6: {csp6}"
        );

        let evil_uri = format!(
            "/api/oauth/authorize?client_id=twenty-cli&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=st-3",
            percent_encode("https://evil.example/cb")
        );
        let req_evil = Request::builder()
            .method(Method::GET)
            .uri(&evil_uri)
            .header(header::HOST, root)
            .header(header::AUTHORIZATION, "Bearer admin-token")
            .body(Body::empty())
            .expect("req_evil");
        let resp_evil = app.oneshot(req_evil).await.expect("resp_evil");
        assert_eq!(resp_evil.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn admin_asset_path_normalizes_and_rejects_bypass_attempts() {
        for admin_path in [
            "/data",
            "/data/x",
            "/DATA/secret.json",
            "/%64ata/x",
            "/data%2fx",
            "/./data/x",
            "/%2e/data/x",
            "//data/x",
        ] {
            assert!(
                is_admin_asset_path(admin_path).expect("valid path"),
                "expected admin gate for {admin_path}"
            );
        }

        for invalid_path in [
            "/x/../data/x",
            "/%2e%2e/data/x",
            "/data%5cx",
            "/%00data/x",
            "/%ZZ/x",
            "/%FF/x",
        ] {
            let err = is_admin_asset_path(invalid_path).expect_err("must reject invalid path");
            assert_eq!(
                err.status_code(),
                400,
                "expected 400 for {invalid_path}, got {err}"
            );
        }

        for public_path in ["/", "/index.html", "/assets/app.js", "/database/x"] {
            assert!(
                !is_admin_asset_path(public_path).expect("valid public path"),
                "expected non-admin path for {public_path}"
            );
        }
    }

    #[test]
    fn oauth_redirect_uri_rejects_trailing_dot_non_ascii_query_and_path_traversal() {
        for (valid, expected_origin) in [
            ("http://127.0.0.1:43210/cb", "http://127.0.0.1:43210"),
            ("http://[::1]:54321/callback", "http://[::1]:54321"),
            ("http://localhost:8080/cb", "http://localhost:8080"),
            ("http://LOCALHOST:8080", "http://localhost:8080"),
        ] {
            assert_eq!(
                validate_oauth_redirect_uri(valid).expect("valid loopback redirect_uri"),
                expected_origin,
                "unexpected origin for {valid}"
            );
        }

        for invalid in [
            "http://localhost.:80",
            "http://127.0.0.1:80/\u{00e9}",
            "http://127.0.0.1:80/../evil",
            "http://127.0.0.1:80/%2e%2e/evil",
            "http://127.0.0.1:80/%0d%0aSet-Cookie:a=b",
            "http://127.0.0.1:80/cb?code=injected",
            "http://127.0.0.1:80/cb#frag",
            "http://127.0.0.1@evil.com:80/cb",
            "http://127.0.0.1:0/cb",
            "https://127.0.0.1:8080/cb",
        ] {
            let err =
                validate_oauth_redirect_uri(invalid).expect_err("must reject invalid redirect_uri");
            assert_eq!(
                err.status_code(),
                400,
                "expected 400 for {invalid}, got {err}"
            );
        }
    }

    async fn setup_member_token_revocation_app() -> (Router, String) {
        use crate::{
            generate_api_token, hash_api_token, BearerAuth, ChainedAuth, DynAuth, DynClock,
            DynMemberStore, DynTokenStore, FixedClock, InMemoryBlobStore, InMemoryMemberStore,
            InMemoryMetaStore, InMemoryTokenStore, MemberStore, PublishAsset, ServiceConfig,
            TokenRecord, TokenStore, TokenStoreAuth, Visibility,
        };

        let secret = SecretString::new("member-revoke-signing-secret-32b").expect("secret");
        let members = Arc::new(InMemoryMemberStore::new());
        let tokens = Arc::new(InMemoryTokenStore::new());
        let clock = Arc::new(FixedClock::new(1_700_000_000));
        let admin_email = Email::try_from("owner@example.com").expect("admin");
        let member_email = Email::try_from("client@example.test").expect("member");
        members
            .add_member(
                &member_email,
                "member",
                &["alpha".to_string()],
                1_700_000_000,
            )
            .await
            .expect("add member");

        let raw_token = generate_api_token().expect("gen token");
        let token_hash = hash_api_token(&secret, &raw_token).expect("hash");
        tokens
            .create_token(
                &token_hash,
                &TokenRecord {
                    id: "tok_member_1".to_string(),
                    name: "cli".to_string(),
                    principal: member_email.as_str().to_string(),
                    scopes: vec!["alpha".to_string()],
                    created_at: 1_700_000_000,
                    expires_at: Some(1_707_776_000),
                    revoked_at: None,
                },
            )
            .await
            .expect("store token");

        let auth: DynAuth = Arc::new(
            ChainedAuth::new()
                .with_provider(BearerAuth::new().with_token(
                    SecretString::new("admin-token").expect("tok"),
                    admin_email.as_str(),
                ))
                .with_provider(TokenStoreAuth::new_with_clock(
                    secret.clone(),
                    Arc::clone(&tokens) as DynTokenStore,
                    Arc::clone(&clock) as DynClock,
                )),
        );
        let service = Arc::new(
            Twenty::new(
                ServiceConfig::new("example.com", secret).with_root_host("portal.example.com"),
                Arc::new(InMemoryBlobStore::new()),
                Arc::new(InMemoryMetaStore::new()),
                auth,
                clock,
            )
            .expect("service")
            .with_members(members as DynMemberStore, vec![admin_email])
            .with_tokens(tokens as DynTokenStore),
        );
        let admin_hdr = vec![(
            "authorization".to_string(),
            "Bearer admin-token".to_string(),
        )];
        service
            .publish(
                &admin_hdr,
                PublishRequest {
                    slug: Slug::try_from("alpha").expect("slug"),
                    visibility: Visibility::Private,
                    grants: std::collections::BTreeMap::new(),
                    assets: vec![PublishAsset {
                        path: AssetPath::try_from("index.html").expect("path"),
                        content_type: "text/html".to_string(),
                        bytes: b"<h1>alpha</h1>".to_vec(),
                    }],
                },
            )
            .await
            .expect("publish");
        (build_router(service, HttpOptions::new()), raw_token)
    }

    #[tokio::test]
    async fn removing_member_immediately_revokes_member_tokens() {
        use http::Method;

        let (app, raw_token) = setup_member_token_revocation_app().await;
        let root = "portal.example.com";
        let member_auth = format!("Bearer {raw_token}");

        let (s1, _) =
            send_test_req(&app, Method::GET, "/api/me", root, Some(&member_auth), None).await;
        let (s2, _) = send_test_req(
            &app,
            Method::GET,
            "/",
            "alpha.example.com",
            Some(&member_auth),
            None,
        )
        .await;
        assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK));

        let (del, _) = send_test_req(
            &app,
            Method::DELETE,
            "/api/admin/members/client@example.test",
            root,
            Some("Bearer admin-token"),
            None,
        )
        .await;
        assert_eq!(del, StatusCode::OK);

        let (s3, _) =
            send_test_req(&app, Method::GET, "/api/me", root, Some(&member_auth), None).await;
        let (s4, _) = send_test_req(
            &app,
            Method::GET,
            "/",
            "alpha.example.com",
            Some(&member_auth),
            None,
        )
        .await;
        assert_eq!(
            (s3, s4),
            (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
        );
    }
}
