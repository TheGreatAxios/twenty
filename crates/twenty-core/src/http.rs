//! Shared WASM and native `axum::Router` for `twenty`.

use std::fmt;
use std::sync::Arc;

use crate::{
    constant_time_secret_eq, AssetPath, CallerKind, Domain, DomainBinding, Email, Error,
    PluginCall, Principal, PublishRequest, SecretString, ServeResponse, SignedQuery, Slug, Twenty,
    DEFAULT_MAX_UPLOAD_BYTES, SESSION_COOKIE_NAME,
};
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

const DOMAIN_ALLOW_HEADER: &str = "x-twenty-domain-allow";
const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";
const JSON_CONTENT_TYPE: &str = "application/json";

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
        .route("/api/publish", post(handle_publish))
        .route("/api/docs", get(handle_list))
        .route("/api/docs/{slug}", delete(handle_delete))
        .route(
            "/api/docs/{slug}/domains",
            post(handle_request_domain).get(handle_list_domains),
        )
        .route("/api/domains/allow", get(handle_domain_allow))
        .route("/api/domains/{domain}/verify", post(handle_verify_domain))
        .route("/api/domains/{domain}", delete(handle_delete_domain))
        .route("/api/auth/magic-link", post(handle_magic_link))
        .route("/api/auth/verify", get(handle_magic_verify))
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
    if !is_root_host(headers, uri, state.base_domain()) {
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
    if !is_root_host(&headers, &uri, state.base_domain()) {
        return serve_asset(&state, None, "healthz", &headers, &uri, query).await;
    }
    Ok((StatusCode::OK, Json(json!({ "status": "ok" }))).into_response())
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
    build_session_cookie_response(&principal, &cookie_value, state.base_domain())
}

fn build_session_cookie_response(
    principal: &Principal,
    cookie_value: &str,
    base_domain: &str,
) -> Result<Response, ApiError> {
    let cookie = if is_localhost(base_domain) {
        format!("{SESSION_COOKIE_NAME}={cookie_value}; HttpOnly; SameSite=Lax; Path=/")
    } else {
        let domain = normalize_host(base_domain);
        format!(
            "{SESSION_COOKIE_NAME}={cookie_value}; HttpOnly; SameSite=Lax; Path=/; Domain=.{domain}; Secure"
        )
    };
    let val = HeaderValue::from_str(&cookie).map_err(|_| {
        Error::InvalidConfig("failed to encode session Set-Cookie header".to_string())
    })?;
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
    if let Some(sub) = extract_subdomain_from_host(&host, state.base_domain()) {
        return Ok(Some(Slug::try_from(sub)?));
    }
    if is_root_host_name(&host, state.base_domain()) {
        return Ok(None);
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

fn is_root_host_name(host: &str, base_domain: &str) -> bool {
    let base = normalize_host(base_domain);
    (!base.is_empty() && host == base) || (is_localhost(&base) && is_loopback_host(host))
}

fn is_root_host(headers: &HeaderMap, uri: &Uri, base_domain: &str) -> bool {
    let Some(host) = extract_normalized_host(headers, uri) else {
        return false;
    };
    is_root_host_name(&host, base_domain)
}

fn extract_subdomain_from_host(host: &str, base_domain: &str) -> Option<String> {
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
        extract_subdomain_from_host(&host, base_domain)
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
        let principal = Principal {
            id: "alice@example.com".to_string(),
        };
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
}
