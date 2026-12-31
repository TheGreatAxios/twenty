//! Shared WASM and native `axum::Router` for `twenty`.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, JsonRejection};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::handler::Handler;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as JsonValue};

use crate::auth::{
    format_clear_host_session_cookie, format_session_cookie, MagicLinkConfig, MailSender,
    DEFAULT_SESSION_TTL_SECS,
};
use crate::crypto::{sign_oauth_csrf, verify_oauth_csrf, OAuthCsrfContext};
use crate::service::{PasskeyLoginVerifyInput, PasskeyRegisterVerifyInput, Twenty};
use crate::types::{
    Error, PasskeyDeletionPolicy, PublishRequest, ServeResponse, SignedQuery,
    DEFAULT_MAX_UPLOAD_BYTES,
};
use crate::validate::{AssetPath, Email, Slug};

const FS_MAX_BODY_BYTES: usize = 26 * 1024 * 1024;
const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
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

/// Header source trusted to identify the client IP for unauthenticated rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientIpSource {
    /// Trust only Cloudflare's `CF-Connecting-IP` edge header.
    #[default]
    Cloudflare,
    /// Trust only the rightmost hop of `X-Forwarded-For` appended by the local reverse proxy.
    XForwardedFor,
}

#[derive(Clone)]
pub struct HttpOptions {
    pub max_body_bytes: usize,
    pub magic_link: Option<MagicLinkConfig>,
    pub client_ip_source: ClientIpSource,
    #[cfg(not(target_arch = "wasm32"))]
    pub mailer: Option<MailSender>,
    #[cfg(target_arch = "wasm32")]
    pub mailer: Option<Arc<send_wrapper::SendWrapper<MailSender>>>,
}

impl fmt::Debug for HttpOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpOptions")
            .field("max_body_bytes", &self.max_body_bytes)
            .field("has_magic_link", &self.magic_link.is_some())
            .field("client_ip_source", &self.client_ip_source)
            .field("has_mailer", &self.mailer.is_some())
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
            magic_link: None,
            client_ip_source: ClientIpSource::default(),
            mailer: None,
        }
    }

    #[must_use]
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    #[must_use]
    pub fn with_client_ip_source(mut self, client_ip_source: ClientIpSource) -> Self {
        self.client_ip_source = client_ip_source;
        self
    }

    #[must_use]
    pub fn with_magic_link(mut self, config: MagicLinkConfig) -> Self {
        self.magic_link = Some(config);
        self
    }

    fn has_magic_link_fallback(&self) -> bool {
        self.magic_link.is_some() && self.mailer_ref().is_some()
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn with_mailer(mut self, mailer: MailSender) -> Self {
        self.mailer = Some(mailer);
        self
    }

    #[cfg(target_arch = "wasm32")]
    #[must_use]
    pub fn with_mailer(mut self, mailer: MailSender) -> Self {
        self.mailer = Some(Arc::new(send_wrapper::SendWrapper::new(mailer)));
        self
    }

    fn mailer_ref(&self) -> Option<&MailSender> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.mailer.as_ref()
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.mailer.as_deref().map(std::ops::Deref::deref)
        }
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

#[derive(Debug, Default, Deserialize)]
struct DbListQuery {
    prefix: Option<String>,
    exp: Option<i64>,
    sig: Option<String>,
}

impl DbListQuery {
    fn signed_query(&self) -> Option<SignedQuery> {
        match (self.exp, &self.sig) {
            (Some(exp), Some(sig)) => Some(SignedQuery {
                exp,
                sig: sig.clone(),
            }),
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
struct AdminAddMemberBody {
    email: Email,
    #[serde(default = "default_member_role")]
    role: String,
    #[serde(default)]
    scopes: Vec<String>,
}

fn default_member_role() -> String {
    "member".to_string()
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
struct DbPutBody {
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

#[derive(Debug, Deserialize)]
struct PasskeyRegisterResponsePayload {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject", default)]
    attestation_object: Option<String>,
    #[serde(rename = "authenticatorData", default)]
    authenticator_data: Option<String>,
    #[serde(rename = "publicKey", default)]
    public_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PasskeyRegisterVerifyBody {
    id: String,
    #[serde(rename = "rawId", default)]
    raw_id: Option<String>,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    response: PasskeyRegisterResponsePayload,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PasskeyLoginResponsePayload {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
struct PasskeyLoginVerifyBody {
    id: String,
    #[serde(rename = "rawId", default)]
    raw_id: Option<String>,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    response: PasskeyLoginResponsePayload,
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
        match rejection {
            JsonRejection::BytesRejection(bytes_err)
                if bytes_err.status() == StatusCode::PAYLOAD_TOO_LARGE =>
            {
                let max = u64::try_from(max_body_bytes).unwrap_or(u64::MAX);
                Self(Error::PayloadTooLarge {
                    size: max.saturating_add(1),
                    max,
                })
            }
            _ => Self(Error::InvalidInput(format!(
                "invalid JSON request: {rejection}"
            ))),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let retry_after_secs = match &self.0 {
            Error::TooManyRequests {
                retry_after_secs, ..
            } => Some(*retry_after_secs),
            _ => None,
        };
        let no_store = matches!(&self.0, Error::Conflict(_) | Error::TooManyRequests { .. });
        let message = match self.0 {
            Error::InvalidConfig(_) | Error::Storage(_) => "internal server error".to_string(),
            Error::TooManyRequests { message, .. } => message,
            other => other.to_string(),
        };
        let mut resp = (status, Json(ErrorBody { error: message })).into_response();
        if let Some(secs) = retry_after_secs {
            if let Ok(value) = HeaderValue::from_str(&secs.max(1).to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        if no_store {
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        resp
    }
}

/// Builds the shared `axum::Router` for root-host APIs and wildcard subdomain serving
/// (`Host: <slug>.<base_domain>`).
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
        .route("/api/auth/magic-link", post(handle_magic_link))
        .route("/api/auth/verify", get(handle_magic_verify))
        .route("/api/auth/logout", post(handle_logout))
        .route("/api/auth/passkeys", get(handle_list_passkeys))
        .route(
            "/api/auth/passkeys/{credential_id}",
            delete(handle_delete_passkey),
        )
        .route(
            "/api/auth/passkey/register/options",
            post(handle_passkey_register_options),
        )
        .route(
            "/api/auth/passkey/register/verify",
            post(handle_passkey_register_verify),
        )
        .route(
            "/api/auth/passkey/login/options",
            post(handle_passkey_login_options),
        )
        .route(
            "/api/auth/passkey/login/verify",
            post(handle_passkey_login_verify),
        )
        .route(
            "/api/oauth/authorize",
            get(handle_oauth_authorize_get).post(handle_oauth_authorize_post),
        )
        .route("/api/oauth/token", post(handle_oauth_token))
        .route(
            "/api/db/{slug}/{collection}",
            get(handle_db_api_list).post(handle_db_api_put),
        )
        .route(
            "/api/db/{slug}/{collection}/{key}",
            get(handle_db_api_get).delete(handle_db_api_delete),
        )
        .route("/api/fs/{slug}/{*path}", get(handle_fs_admin_get))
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
        .route(
            "/_db/{collection}",
            get(handle_db_sub_list).post(handle_db_sub_put),
        )
        .route(
            "/_db/{collection}/{key}",
            get(handle_db_sub_get).delete(handle_db_sub_delete),
        )
        .route(
            "/_fs/{*path}",
            get(handle_fs_sub_get)
                .put(handle_fs_sub_put.layer(DefaultBodyLimit::max(FS_MAX_BODY_BYTES)))
                .delete(handle_fs_sub_delete),
        )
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

async fn handle_healthz(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<Response, ApiError> {
    if !is_root_host(&headers, &uri, state.root_host()) {
        return serve_asset(&state, "healthz", &headers, &uri, query).await;
    }
    Ok((StatusCode::OK, Json(json!({ "status": "ok" }))).into_response())
}

async fn handle_me(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let mut resp = match run_compat(state.service().me(&header_pairs)).await {
        Ok(info) => (StatusCode::OK, Json(info)).into_response(),
        Err(err) => ApiError::from(err).into_response(),
    };
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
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
    let parsed: SignDocBody = if body.is_empty() {
        SignDocBody::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|err| Error::InvalidInput(format!("invalid JSON request: {err}")))?
    };
    let header_pairs = collect_headers(&headers);
    let resp = run_compat(state.service().admin_sign_artifact(
        &header_pairs,
        &slug,
        parsed.ttl_seconds,
    ))
    .await?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn handle_magic_link(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    payload: Result<Json<MagicLinkRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let Some(ref config) = state.opts.magic_link else {
        return Err(Error::NotFound("magic-link authentication is not enabled".to_string()).into());
    };
    let Json(req) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    run_compat(
        state
            .service()
            .request_magic_link(&req.email, config, state.opts.mailer_ref()),
    )
    .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "ok": true }))))
}

fn append_session_cookies(
    headers: &mut HeaderMap,
    base_domain: &str,
    session_val: &str,
    session_ttl_secs: i64,
) -> Result<(), Error> {
    let is_local = is_localhost(base_domain);
    let secure = !is_local;
    let cookie_domain = if is_local {
        None
    } else {
        Some(normalize_host(base_domain))
    };
    let cookie = format_session_cookie(
        session_val,
        session_ttl_secs,
        secure,
        cookie_domain.as_deref(),
    );
    let cookie_val = HeaderValue::from_str(&cookie)
        .map_err(|_| Error::InvalidConfig("invalid session cookie header".to_string()))?;
    headers.append(header::SET_COOKIE, cookie_val);

    if cookie_domain.is_some() {
        let clear_host = format_clear_host_session_cookie(secure);
        let clear_val = HeaderValue::from_str(&clear_host)
            .map_err(|_| Error::InvalidConfig("invalid clear cookie header".to_string()))?;
        headers.append(header::SET_COOKIE, clear_val);
    }
    Ok(())
}

async fn handle_magic_verify(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<VerifyQuery>,
) -> Result<Response, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let Some(ref config) = state.opts.magic_link else {
        return Err(Error::NotFound("magic-link authentication is not enabled".to_string()).into());
    };
    let (_principal, session_val) =
        run_compat(state.service().verify_magic_link(&query.token, config)).await?;

    let redirect = query
        .next
        .as_deref()
        .filter(|next| is_safe_relative_redirect(next))
        .unwrap_or("/");
    let location_val =
        HeaderValue::from_str(redirect).unwrap_or_else(|_| HeaderValue::from_static("/"));

    let mut resp = (
        StatusCode::FOUND,
        [
            (header::LOCATION, location_val),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
        ],
    )
        .into_response();

    append_session_cookies(
        resp.headers_mut(),
        state.base_domain(),
        &session_val,
        config.session_ttl_secs,
    )?;

    Ok(resp)
}

#[allow(clippy::unused_async)]
async fn handle_logout(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;

    let mut resp = (
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(json!({ "ok": true })),
    )
        .into_response();

    append_session_cookies(resp.headers_mut(), state.base_domain(), "", 0)?;
    Ok(resp)
}

async fn handle_list_passkeys(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let passkeys = run_compat(state.service().list_passkeys(&header_pairs)).await?;
    let mfa_enrolled = !passkeys.is_empty();
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(json!({
            "passkeys": passkeys,
            "mfa_enrolled": mfa_enrolled,
        })),
    ))
}

async fn handle_delete_passkey(
    State(state): State<AppState>,
    uri: Uri,
    Path(credential_id): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let policy = if state.opts.has_magic_link_fallback() {
        PasskeyDeletionPolicy::AllowLast
    } else {
        PasskeyDeletionPolicy::KeepAtLeastOne
    };
    let deleted = run_compat(state.service().delete_passkey_with_policy(
        &header_pairs,
        &credential_id,
        policy,
    ))
    .await?;
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(json!({
            "deleted": deleted,
            "credential_id": credential_id,
        })),
    ))
}

async fn handle_passkey_register_options(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let options = run_compat(state.service().passkey_register_options(&header_pairs)).await?;
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(options),
    ))
}

async fn handle_passkey_register_verify(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    payload: Result<Json<PasskeyRegisterVerifyBody>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let Json(body) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let header_pairs = collect_headers(&headers);
    let summary = run_compat(state.service().passkey_register_verify(
        &header_pairs,
        PasskeyRegisterVerifyInput {
            id: &body.id,
            raw_id: body.raw_id.as_deref(),
            kind: body.kind.as_deref(),
            client_data_json: &body.response.client_data_json,
            attestation_object: body.response.attestation_object.as_deref(),
            authenticator_data: body.response.authenticator_data.as_deref(),
            public_key: body.response.public_key.as_deref(),
            label: body.label.as_deref(),
        },
    ))
    .await?;
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(json!({
            "ok": true,
            "credential_id": summary.credential_id,
            "label": summary.label,
            "created_at": summary.created_at,
        })),
    ))
}

async fn handle_passkey_login_options(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let Some(client_ip) = forwarded_for_client_ip(&headers, state.opts.client_ip_source) else {
        return Err(Error::InvalidInput("missing or invalid client IP header".to_string()).into());
    };
    let options = run_compat(state.service().passkey_login_options_for_client(client_ip)).await?;
    Ok((
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(options),
    ))
}

async fn handle_passkey_login_verify(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    payload: Result<Json<PasskeyLoginVerifyBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let Json(body) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let session_ttl_secs = state
        .opts
        .magic_link
        .as_ref()
        .map_or(DEFAULT_SESSION_TTL_SECS, |cfg| cfg.session_ttl_secs);
    let (email, is_admin, session_val) = run_compat(state.service().passkey_login_verify(
        PasskeyLoginVerifyInput {
            id: &body.id,
            raw_id: body.raw_id.as_deref(),
            kind: body.kind.as_deref(),
            client_data_json: &body.response.client_data_json,
            authenticator_data: &body.response.authenticator_data,
            signature: &body.response.signature,
        },
        session_ttl_secs,
    ))
    .await?;

    let mut resp = (
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(json!({
            "ok": true,
            "email": email,
            "is_admin": is_admin,
        })),
    )
        .into_response();

    append_session_cookies(
        resp.headers_mut(),
        state.base_domain(),
        &session_val,
        session_ttl_secs,
    )?;

    Ok(resp)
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
        Json(json!({ "removed": removed, "email": email })),
    ))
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
        Json(json!({ "revoked": revoked, "id": id })),
    ))
}

async fn handle_db_api_list(
    State(state): State<AppState>,
    uri: Uri,
    Path((raw_slug, collection)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<DbListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let header_pairs = collect_headers(&headers);
    let items = run_compat(state.service().db_api_list(
        &header_pairs,
        &slug,
        &collection,
        query.prefix.as_deref(),
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "slug": slug, "collection": collection, "items": items })),
    ))
}

async fn handle_db_api_get(
    State(state): State<AppState>,
    uri: Uri,
    Path((raw_slug, collection, key)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let header_pairs = collect_headers(&headers);
    let Some(value) = run_compat(state.service().db_api_get(
        &header_pairs,
        &slug,
        &collection,
        &key,
    ))
    .await?
    else {
        return Err(Error::NotFound(format!("key '{key}' not found in '{collection}'")).into());
    };
    Ok((
        StatusCode::OK,
        Json(json!({ "slug": slug, "collection": collection, "key": key, "value": value })),
    ))
}

async fn handle_db_api_put(
    State(state): State<AppState>,
    uri: Uri,
    Path((raw_slug, collection)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<DbPutBody>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let Json(body) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let header_pairs = collect_headers(&headers);
    run_compat(state.service().db_api_put(
        &header_pairs,
        &slug,
        &collection,
        &body.key,
        &body.value,
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "ok": true, "slug": slug, "collection": collection, "key": body.key })),
    ))
}

async fn handle_db_api_delete(
    State(state): State<AppState>,
    uri: Uri,
    Path((raw_slug, collection, key)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    validate_api_csrf(&headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let header_pairs = collect_headers(&headers);
    let deleted = run_compat(state.service().db_api_delete(
        &header_pairs,
        &slug,
        &collection,
        &key,
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "deleted": deleted, "slug": slug, "collection": collection, "key": key })),
    ))
}

async fn handle_db_sub_list(
    State(state): State<AppState>,
    uri: Uri,
    Path(collection): Path<String>,
    headers: HeaderMap,
    Query(query): Query<DbListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let slug = resolve_subdomain_slug(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let signed = query.signed_query();
    let items = run_compat(state.service().db_sub_list(
        &slug,
        &collection,
        query.prefix.as_deref(),
        &header_pairs,
        signed.as_ref(),
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "collection": collection, "items": items })),
    ))
}

async fn handle_db_sub_get(
    State(state): State<AppState>,
    uri: Uri,
    Path((collection, key)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let slug = resolve_subdomain_slug(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let signed = query.into_signed_query();
    let Some(value) = run_compat(state.service().db_sub_get(
        &slug,
        &collection,
        &key,
        &header_pairs,
        signed.as_ref(),
    ))
    .await?
    else {
        return Err(Error::NotFound(format!("key '{key}' not found in '{collection}'")).into());
    };
    Ok((
        StatusCode::OK,
        Json(json!({ "collection": collection, "key": key, "value": value })),
    ))
}

async fn handle_db_sub_put(
    State(state): State<AppState>,
    uri: Uri,
    Path(collection): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
    payload: Result<Json<DbPutBody>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    validate_api_csrf(&headers, &uri)?;
    let slug = resolve_subdomain_slug(&state, &headers, &uri)?;
    let Json(body) =
        payload.map_err(|rej| ApiError::from_json_rejection(&rej, state.opts.max_body_bytes))?;
    let header_pairs = collect_headers(&headers);
    let signed = query.into_signed_query();
    run_compat(state.service().db_sub_put(
        &slug,
        (&collection, &body.key),
        &body.value,
        &header_pairs,
        signed.as_ref(),
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "ok": true, "collection": collection, "key": body.key })),
    ))
}

async fn handle_db_sub_delete(
    State(state): State<AppState>,
    uri: Uri,
    Path((collection, key)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<impl IntoResponse, ApiError> {
    validate_api_csrf(&headers, &uri)?;
    let slug = resolve_subdomain_slug(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let signed = query.into_signed_query();
    let deleted = run_compat(state.service().db_sub_delete(
        &slug,
        &collection,
        &key,
        &header_pairs,
        signed.as_ref(),
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "deleted": deleted, "collection": collection, "key": key })),
    ))
}

fn build_fs_response(bytes: Vec<u8>, content_type: &str) -> Response {
    let ct = HeaderValue::from_str(content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, ct)
        .header(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        )
        .header(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment"),
        )
        .header(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        )
        .body(axum::body::Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_fs_sub_put(
    State(state): State<AppState>,
    uri: Uri,
    Path(path): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
    payload: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    validate_api_csrf(&headers, &uri)?;
    let slug = resolve_subdomain_slug(&state, &headers, &uri)?;
    let bytes = payload.map_err(|rej| {
        if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
            let max = u64::try_from(FS_MAX_BODY_BYTES).unwrap_or(u64::MAX);
            ApiError::from(Error::PayloadTooLarge {
                size: max.saturating_add(1),
                max,
            })
        } else {
            ApiError::from(Error::InvalidInput(format!("invalid request body: {rej}")))
        }
    })?;
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("application/octet-stream")
        .to_string();
    let header_pairs = collect_headers(&headers);
    let signed = query.into_signed_query();
    run_compat(state.service().fs_sub_put(
        &slug,
        &path,
        (&bytes, &content_type),
        &header_pairs,
        signed.as_ref(),
    ))
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "path": path,
            "content_type": content_type,
            "size_bytes": bytes.len(),
        })),
    ))
}

async fn handle_fs_sub_get(
    State(state): State<AppState>,
    uri: Uri,
    Path(path): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<Response, ApiError> {
    let slug = resolve_subdomain_slug(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let signed = query.into_signed_query();
    let Some((bytes, content_type)) = run_compat(state.service().fs_sub_get(
        &slug,
        &path,
        &header_pairs,
        signed.as_ref(),
    ))
    .await?
    else {
        return Err(Error::NotFound(format!("file '{path}' not found")).into());
    };
    Ok(build_fs_response(bytes, &content_type))
}

async fn handle_fs_sub_delete(
    State(state): State<AppState>,
    uri: Uri,
    Path(path): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<impl IntoResponse, ApiError> {
    validate_api_csrf(&headers, &uri)?;
    let slug = resolve_subdomain_slug(&state, &headers, &uri)?;
    let header_pairs = collect_headers(&headers);
    let signed = query.into_signed_query();
    run_compat(
        state
            .service()
            .fs_sub_delete(&slug, &path, &header_pairs, signed.as_ref()),
    )
    .await?;
    Ok((
        StatusCode::OK,
        Json(json!({ "deleted": true, "path": path })),
    ))
}

async fn handle_fs_admin_get(
    State(state): State<AppState>,
    uri: Uri,
    Path((raw_slug, path)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    reject_artifact_host(&state, &headers, &uri)?;
    let slug = Slug::try_from(raw_slug)?;
    let header_pairs = collect_headers(&headers);
    let Some((bytes, content_type)) =
        run_compat(state.service().fs_admin_get(&header_pairs, &slug, &path)).await?
    else {
        return Err(Error::NotFound(format!("file '{path}' not found")).into());
    };
    Ok(build_fs_response(bytes, &content_type))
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

    let exp = state
        .service()
        .now_unix()
        .saturating_add(OAUTH_CSRF_TTL_SECS);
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
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {loopback_origin}; frame-ancestors 'none'"
    );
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

    let now_unix = state.service().now_unix();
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

async fn handle_subdomain_index(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<Response, ApiError> {
    serve_asset(&state, "index.html", &headers, &uri, query).await
}

async fn handle_subdomain_asset(
    State(state): State<AppState>,
    uri: Uri,
    Path(raw_path): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OptionalSignedQuery>,
) -> Result<Response, ApiError> {
    serve_asset(&state, &raw_path, &headers, &uri, query).await
}

async fn serve_asset(
    state: &AppState,
    raw_path: &str,
    headers: &HeaderMap,
    uri: &Uri,
    query: OptionalSignedQuery,
) -> Result<Response, ApiError> {
    let slug = resolve_subdomain_slug(state, headers, uri)?;
    let trimmed = raw_path.trim_start_matches('/').trim_end_matches('/');
    let asset_path = if trimmed.is_empty() {
        AssetPath::try_from("index.html")?
    } else {
        AssetPath::try_from(trimmed)?
    };
    let header_pairs = collect_headers(headers);
    let signed = query.into_signed_query();
    let served = run_compat(state.service().serve(
        &slug,
        &asset_path,
        &header_pairs,
        signed.as_ref(),
    ))
    .await?;
    Ok(build_serve_response(served))
}

fn build_serve_response(served: ServeResponse) -> Response {
    let mut builder = Response::builder().status(StatusCode::OK);
    if let Ok(ct) = HeaderValue::from_str(&served.content_type) {
        builder = builder.header(header::CONTENT_TYPE, ct);
    }
    for (name, value) in served.headers {
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            builder = builder.header(hname, hval);
        }
    }
    builder
        .body(axum::body::Body::from(served.bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn resolve_subdomain_slug(
    state: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<Slug, ApiError> {
    let host = extract_normalized_host(headers, uri)
        .ok_or_else(|| Error::NotFound("missing host header".to_string()))?;
    let base = state.base_domain();
    let suffix = format!(".{base}");
    let Some(sub) = host.strip_suffix(&suffix) else {
        return Err(Error::NotFound("artifact not found on root host".to_string()).into());
    };
    if sub.is_empty() || sub.contains('.') {
        return Err(Error::NotFound("invalid artifact subdomain".to_string()).into());
    }
    Slug::try_from(sub).map_err(ApiError::from)
}

pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let host_only = if trimmed.starts_with('[') {
        trimmed.split_once(']').map_or(trimmed, |(addr, _)| addr)
    } else {
        trimmed.split_once(':').map_or(trimmed, |(h, _)| h)
    };
    host_only.trim_end_matches('.').to_ascii_lowercase()
}

pub fn extract_normalized_host(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    if let Some(raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let host = normalize_host(raw);
        if !host.is_empty() {
            return Some(host);
        }
    }
    uri.host().map(normalize_host).filter(|h| !h.is_empty())
}

fn is_localhost(domain: &str) -> bool {
    domain == "localhost" || domain == "127.0.0.1"
}

fn is_root_host(headers: &HeaderMap, uri: &Uri, root_host: &str) -> bool {
    let Some(host) = extract_normalized_host(headers, uri) else {
        return true;
    };
    let normalized_root = normalize_host(root_host);
    if host == normalized_root || host == format!("www.{normalized_root}") {
        return true;
    }
    if is_localhost(&normalized_root) && (host == "127.0.0.1" || host == "[::1]") {
        return true;
    }
    host.ends_with(".workers.dev")
}

fn parse_canonical_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

fn forwarded_for_client_ip(headers: &HeaderMap, source: ClientIpSource) -> Option<IpAddr> {
    match source {
        ClientIpSource::Cloudflare => cloudflare_client_ip(headers),
        ClientIpSource::XForwardedFor => x_forwarded_for_client_ip(headers),
    }
}

/// Extracts the Cloudflare edge client IP without falling back to any other header.
fn cloudflare_client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let mut cf_headers = headers.get_all("cf-connecting-ip").iter();
    let first_ip = parse_canonical_ip(cf_headers.next()?.to_str().ok()?)?;
    for extra in cf_headers {
        let extra_ip = parse_canonical_ip(extra.to_str().ok()?)?;
        if extra_ip != first_ip {
            return None;
        }
    }
    Some(first_ip)
}

/// Extracts the rightmost trusted proxy hop without trusting left-side spoofed entries.
fn x_forwarded_for_client_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let last_xff = headers.get_all("x-forwarded-for").iter().next_back()?;
    let rightmost_hop = last_xff.to_str().ok()?.rsplit(',').next()?;
    parse_canonical_ip(rightmost_hop)
}

fn collect_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        if let Ok(v) = value.to_str() {
            out.push((name.as_str().to_string(), v.to_string()));
        }
    }
    out
}

fn validate_api_csrf(headers: &HeaderMap, uri: &Uri) -> Result<(), ApiError> {
    if let Some(origin_val) = headers.get(header::ORIGIN) {
        let origin_str = origin_val
            .to_str()
            .map_err(|_| Error::Forbidden("invalid Origin header".to_string()))?;
        let origin_uri: Uri = origin_str
            .parse()
            .map_err(|_| Error::Forbidden("invalid Origin URI".to_string()))?;
        let origin_host = origin_uri
            .host()
            .map(normalize_host)
            .ok_or_else(|| Error::Forbidden("Origin missing host".to_string()))?;
        let req_host = extract_normalized_host(headers, uri).unwrap_or_default();
        if origin_host != req_host {
            return Err(Error::Forbidden("cross-origin API request rejected".to_string()).into());
        }
    }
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

fn is_safe_relative_redirect(next: &str) -> bool {
    next.starts_with('/') && !next.starts_with("//") && !next.contains('\\')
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

/// Parses a comma-separated list of protected URL path prefixes (for example `"/data/,/internal/"`).
///
/// Each non-empty trimmed entry is normalized with a leading `/` and without trailing slashes,
/// except `"/"` itself which protects all paths.
pub fn parse_protected_prefixes(raw: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let stripped = trimmed.trim_matches('/');
        let normalized = if stripped.is_empty() {
            "/".to_string()
        } else {
            format!("/{stripped}")
        };
        if !prefixes.contains(&normalized) {
            prefixes.push(normalized);
        }
    }
    prefixes
}

/// Returns `true` when `raw_path` matches a normalized protected prefix, or when `prefixes`
/// is non-empty and the path contains traversal (`..`), backslashes, control characters, or
/// malformed/double-encoded percent escapes (failing closed).
pub fn path_matches_protected_prefixes(raw_path: &str, prefixes: &[String]) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    if raw_path.contains('\\') || raw_path.bytes().any(|b| b.is_ascii_control()) {
        return true;
    }
    let Ok(decoded) = percent_decode_bytes(raw_path, false) else {
        return true;
    };
    if decoded.contains('\\') || decoded.bytes().any(|b| b.is_ascii_control()) {
        return true;
    }
    if decoded.contains('%') {
        let Ok(twice) = percent_decode_bytes(&decoded, false) else {
            return true;
        };
        if twice != decoded {
            return true;
        }
    }
    if raw_path.split('/').any(|seg| seg == "..") || decoded.split('/').any(|seg| seg == "..") {
        return true;
    }
    let segments: Vec<&str> = decoded
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    let canonical = if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    };
    let canonical_lower = canonical.to_ascii_lowercase();
    for prefix in prefixes {
        if prefix == "/" {
            return true;
        }
        let prefix_lower = prefix.to_ascii_lowercase();
        if canonical_lower
            .strip_prefix(&prefix_lower)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        {
            return true;
        }
    }
    false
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

#[cfg(test)]
mod tests {
    use super::{parse_protected_prefixes, path_matches_protected_prefixes};

    #[test]
    fn protected_prefixes_normalize_match_and_fail_closed_on_tricks() {
        let prefixes =
            parse_protected_prefixes(" /data/ , internal , /private/reports/ , , /data ");
        assert_eq!(prefixes, vec!["/data", "/internal", "/private/reports"]);

        // Exact segment match (with and without trailing slash)
        assert!(path_matches_protected_prefixes("/data", &prefixes));
        assert!(path_matches_protected_prefixes("/data/", &prefixes));
        assert!(path_matches_protected_prefixes("/internal", &prefixes));

        // Subpath match
        assert!(path_matches_protected_prefixes("/data/items.js", &prefixes));
        assert!(path_matches_protected_prefixes(
            "/private/reports/q1.json",
            &prefixes
        ));

        // Non-matching public paths (including sibling prefix boundary)
        assert!(!path_matches_protected_prefixes("/", &prefixes));
        assert!(!path_matches_protected_prefixes("/index.html", &prefixes));
        assert!(!path_matches_protected_prefixes(
            "/assets/my%20app.js",
            &prefixes
        ));
        assert!(!path_matches_protected_prefixes(
            "/database/public.js",
            &prefixes
        ));

        // Traversal, percent-encoding, double-encoding, and case tricks fail closed
        assert!(path_matches_protected_prefixes(
            "/public/../data/items.js",
            &prefixes
        ));
        assert!(path_matches_protected_prefixes(
            "/%64ata/items.js",
            &prefixes
        ));
        assert!(path_matches_protected_prefixes(
            "/data%2fitems.js",
            &prefixes
        ));
        assert!(path_matches_protected_prefixes(
            "/%2564ata/items.js",
            &prefixes
        ));
        assert!(path_matches_protected_prefixes(
            "//data/./items.js",
            &prefixes
        ));
        assert!(path_matches_protected_prefixes("/DATA/items.js", &prefixes));
        assert!(path_matches_protected_prefixes("/data/%ZZ", &prefixes));

        // Empty prefix list protects nothing
        assert!(!path_matches_protected_prefixes("/data/items.js", &[]));
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn magic_verify_sets_domain_and_clears_host_cookie_off_localhost() {
        use std::sync::Arc;

        use axum::body::Body;
        use axum::http::{header, Request, StatusCode};
        use tower::ServiceExt;

        use crate::auth::{
            sign_magic_link_token, MagicLinkConfig, DEFAULT_SESSION_TTL_SECS,
            DEFAULT_TOKEN_TTL_SECS,
        };
        use crate::memory::{fixed_clock, InMemoryAssets, InMemoryState};
        use crate::service::Twenty;
        use crate::types::ServiceConfig;
        use crate::validate::{Email, SecretString};

        use super::{build_router, HttpOptions};

        async fn verify_set_cookies(base_domain: &str, root_host: &str) -> Vec<String> {
            let (_now, clock) = fixed_clock(1_700_000_000);
            let secret =
                SecretString::new("test-signing-secret-at-least-32-bytes").expect("secret");
            let email = Email::try_from("admin@example.com").expect("email");
            let config = ServiceConfig::new(base_domain, secret.clone()).with_root_host(root_host);
            let service = Twenty::new(
                config,
                Arc::new(InMemoryAssets::new()),
                Arc::new(InMemoryState::new()),
                clock,
            )
            .expect("service")
            .with_admins(vec![email.clone()]);
            let opts = HttpOptions::new().with_magic_link(MagicLinkConfig {
                signing_secret: secret.clone(),
                base_url: format!("https://{root_host}"),
                token_ttl_secs: DEFAULT_TOKEN_TTL_SECS,
                session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            });
            let app = build_router(Arc::new(service), opts);
            let token = sign_magic_link_token(&secret, &email, 1_700_000_900).expect("token");
            let req = Request::builder()
                .uri(format!("/api/auth/verify?token={token}"))
                .header(header::HOST, root_host)
                .body(Body::empty())
                .expect("req");
            let resp = app.oneshot(req).await.expect("oneshot");
            assert_eq!(resp.status(), StatusCode::FOUND);
            resp.headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .map(|v| v.to_str().expect("cookie header").to_string())
                .collect()
        }

        let prod_cookies = verify_set_cookies("example.com", "portal.example.com").await;
        assert_eq!(prod_cookies.len(), 2);
        assert!(prod_cookies.iter().any(|c| {
            c.starts_with("twenty_session=")
                && c.contains("; Domain=.example.com")
                && c.contains("; Secure")
                && !c.contains("Max-Age=0")
        }));
        assert!(prod_cookies.iter().any(|c| {
            c == "twenty_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure"
        }));

        let local_cookies = verify_set_cookies("localhost", "localhost").await;
        assert_eq!(local_cookies.len(), 1);
        assert!(local_cookies.iter().all(|c| {
            c.starts_with("twenty_session=") && !c.contains("Domain=") && !c.contains("; Secure")
        }));
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn logout_clears_domain_and_host_session_cookies() {
        use std::sync::Arc;

        use axum::body::Body;
        use axum::http::{header, Method, Request, StatusCode};
        use tower::ServiceExt;

        use crate::memory::{fixed_clock, InMemoryAssets, InMemoryState};
        use crate::service::Twenty;
        use crate::types::ServiceConfig;
        use crate::validate::SecretString;

        use super::{build_router, HttpOptions};

        async fn logout_response(base_domain: &str, root_host: &str) -> (String, Vec<String>) {
            let (_now, clock) = fixed_clock(1_700_000_000);
            let secret =
                SecretString::new("test-signing-secret-at-least-32-bytes").expect("secret");
            let config = ServiceConfig::new(base_domain, secret).with_root_host(root_host);
            let service = Twenty::new(
                config,
                Arc::new(InMemoryAssets::new()),
                Arc::new(InMemoryState::new()),
                clock,
            )
            .expect("service");
            let app = build_router(Arc::new(service), HttpOptions::new());
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/auth/logout")
                .header(header::HOST, root_host)
                .body(Body::empty())
                .expect("req");
            let resp = app.oneshot(req).await.expect("oneshot");
            assert_eq!(resp.status(), StatusCode::OK);
            let cache_control = resp
                .headers()
                .get(header::CACHE_CONTROL)
                .expect("cache-control")
                .to_str()
                .expect("cache-control str")
                .to_string();
            let cookies = resp
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .map(|v| v.to_str().expect("cookie header").to_string())
                .collect();
            (cache_control, cookies)
        }

        let (prod_cc, prod_cookies) = logout_response("example.com", "portal.example.com").await;
        assert_eq!(prod_cc, "no-store");
        assert_eq!(prod_cookies.len(), 2);
        assert!(prod_cookies.iter().any(|c| {
            c == "twenty_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure; Domain=.example.com"
        }));
        assert!(prod_cookies.iter().any(|c| {
            c == "twenty_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure"
        }));

        let (local_cc, local_cookies) = logout_response("localhost", "localhost").await;
        assert_eq!(local_cc, "no-store");
        assert_eq!(local_cookies.len(), 1);
        assert_eq!(
            local_cookies,
            vec!["twenty_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"]
        );
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn cloudflare_client_ip_trusts_only_cf_connecting_ip() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        use axum::http::{HeaderMap, HeaderValue};

        use super::{forwarded_for_client_ip, ClientIpSource};

        let ip = |s: &str| s.parse::<IpAddr>().expect("valid ip");

        // Missing headers return None (never a shared "unknown" bucket).
        assert_eq!(
            forwarded_for_client_ip(&HeaderMap::new(), ClientIpSource::Cloudflare),
            None
        );

        // CF-Connecting-IP is used and X-Forwarded-For is ignored.
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.1, 198.51.100.2"),
        );
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::Cloudflare),
            Some(ip("203.0.113.5"))
        );
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::Cloudflare),
            None
        );

        // IPv4-mapped IPv6 canonicalizes to IPv4.
        let mut h = HeaderMap::new();
        h.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("::ffff:203.0.113.5"),
        );
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::Cloudflare),
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );

        // Native IPv6 is preserved.
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("2001:db8::1"));
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::Cloudflare),
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)))
        );

        // Malformed CF-Connecting-IP fails closed instead of falling back to X-Forwarded-For.
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("not-an-ip"));
        h.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::Cloudflare),
            None
        );

        // Comma-separated CF-Connecting-IP fails closed.
        let mut h = HeaderMap::new();
        h.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("203.0.113.5, 198.51.100.1"),
        );
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::Cloudflare),
            None
        );

        // Conflicting duplicate CF-Connecting-IP headers fail closed.
        let mut h = HeaderMap::new();
        h.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        h.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.1"));
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::Cloudflare),
            None
        );

        // Matching duplicate CF-Connecting-IP headers succeed.
        let mut h = HeaderMap::new();
        h.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        h.append(
            "cf-connecting-ip",
            HeaderValue::from_static("::ffff:203.0.113.5"),
        );
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::Cloudflare),
            Some(ip("203.0.113.5"))
        );
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn reverse_proxy_client_ip_trusts_only_rightmost_xff() {
        use std::net::IpAddr;

        use axum::http::{HeaderMap, HeaderValue};

        use super::{forwarded_for_client_ip, ClientIpSource};

        let ip = |s: &str| s.parse::<IpAddr>().expect("valid ip");

        // Missing headers return None (never a shared "unknown" bucket).
        assert_eq!(
            forwarded_for_client_ip(&HeaderMap::new(), ClientIpSource::XForwardedFor),
            None
        );

        // CF-Connecting-IP is ignored; only the rightmost X-Forwarded-For hop is trusted.
        let mut h = HeaderMap::new();
        h.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("198.51.100.77"),
        );
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("spoofed, 10.0.0.1, 203.0.113.9"),
        );
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::XForwardedFor),
            Some(ip("203.0.113.9"))
        );
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::XForwardedFor),
            None
        );

        // Multiple X-Forwarded-For headers use the last header's rightmost hop.
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("198.51.100.1"));
        h.append(
            "x-forwarded-for",
            HeaderValue::from_static("192.0.2.1, 203.0.113.7"),
        );
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::XForwardedFor),
            Some(ip("203.0.113.7"))
        );

        // Invalid or empty rightmost X-Forwarded-For hop fails closed without walking left.
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.9, invalid"),
        );
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::XForwardedFor),
            None
        );

        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9, "));
        assert_eq!(
            forwarded_for_client_ip(&h, ClientIpSource::XForwardedFor),
            None
        );
    }
}
