//! MCP OAuth metadata and dynamic client registration endpoints.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{DefaultBodyLimit, Extension, Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Datelike, NaiveDate, NaiveTime, Timelike};
use rand_core::{OsRng, RngCore};
use ring::hmac;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{QueryBuilder, Sqlite, SqliteConnection, SqlitePool};
use url::Url;

use crate::auth::{AuthenticatedSession, csrf_token_valid};
use crate::mcp_oauth::resolve_access_token;
use crate::mcp_oauth::{
    McpConfig, McpOAuthError, client_name_for_redirect, exchange_authorization_code,
    is_allowed_redirect_uri, issue_authorization_code, redirect_host, refresh_token_pair,
    register_client,
};
use crate::shift_conflicts::ActiveConfirmedShift;
use crate::shift_interval::parse_shift_interval;
use crate::shift_table::{RequestCell, render_request_list};

pub(super) fn mcp_routes(pool: SqlitePool, config: McpConfig) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/oauth/register", post(register_client_endpoint))
        .route(
            "/oauth/authorize",
            get(authorize_page).post(authorize_decision),
        )
        .route("/oauth/token", post(token_endpoint))
        .route(
            "/mcp",
            post(mcp_post)
                .get(mcp_method_not_allowed)
                .delete(mcp_method_not_allowed),
        )
        .with_state(pool)
        .layer(Extension(config))
        .layer(DefaultBodyLimit::max(65_536))
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn json_error(status: StatusCode, error: &str) -> Response {
    no_store((status, Json(json!({ "error": error }))).into_response())
}

async fn protected_resource_metadata(Extension(config): Extension<McpConfig>) -> Response {
    no_store(
        Json(json!({
            "resource": config.resource(),
            "authorization_servers": [config.origin()],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["shifts"],
            "resource_name": "PalLog シフト",
        }))
        .into_response(),
    )
}

async fn authorization_server_metadata(Extension(config): Extension<McpConfig>) -> Response {
    let origin = config.origin();
    no_store(
        Json(json!({
            "issuer": origin,
            "authorization_endpoint": format!("{origin}/oauth/authorize"),
            "token_endpoint": format!("{origin}/oauth/token"),
            "registration_endpoint": format!("{origin}/oauth/register"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": ["shifts"],
        }))
        .into_response(),
    )
}

async fn register_client_endpoint(
    State(pool): State<SqlitePool>,
    Json(body): Json<Value>,
) -> Response {
    let name = match body.get("client_name") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.as_str()),
        Some(_) => return json_error(StatusCode::BAD_REQUEST, "invalid_client_metadata"),
    };
    let uris: Option<Vec<String>> = body
        .get("redirect_uris")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect()
        });
    let Some(uris) = uris else {
        return json_error(StatusCode::BAD_REQUEST, "invalid_client_metadata");
    };
    if let Some(method) = body.get("token_endpoint_auth_method")
        && method != "none"
    {
        return json_error(StatusCode::BAD_REQUEST, "invalid_client_metadata");
    }

    match register_client(&pool, name, &uris).await {
        Ok(client) => no_store(
            (
                StatusCode::CREATED,
                Json(json!({
                    "client_id": client.client_id,
                    "client_name": client.client_name,
                    "redirect_uris": client.redirect_uris,
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                })),
            )
                .into_response(),
        ),
        Err(McpOAuthError::InvalidClientMetadata) => {
            json_error(StatusCode::BAD_REQUEST, "invalid_client_metadata")
        }
        Err(McpOAuthError::TooManyClients) => {
            json_error(StatusCode::TOO_MANY_REQUESTS, "too_many_clients")
        }
        Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct AuthorizeDecision {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
    decision: String,
    csrf_token: String,
}

fn html_response(status: StatusCode, body: String) -> Response {
    let mut response = (status, axum::response::Html(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    response
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Why an authorization request was refused. `Page` never redirects.
enum AuthorizeFailure {
    Page(Box<Response>),
    Redirect(&'static str),
}

/// Checks the request. Returns (client_name, client_id, redirect_uri) when it is acceptable.
async fn validate_authorize(
    pool: &SqlitePool,
    config: &McpConfig,
    params: &AuthorizeParams,
) -> Result<(String, String, String), AuthorizeFailure> {
    let (Some(client_id), Some(redirect_uri)) = (&params.client_id, &params.redirect_uri) else {
        return Err(AuthorizeFailure::Page(Box::new(unknown_client_page())));
    };
    let client_name = match client_name_for_redirect(pool, client_id, redirect_uri).await {
        Ok(Some(name)) if is_allowed_redirect_uri(redirect_uri) => name,
        Ok(_) => return Err(AuthorizeFailure::Page(Box::new(unknown_client_page()))),
        Err(_) => {
            return Err(AuthorizeFailure::Page(Box::new(html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "<p>サーバーエラーが発生しました。</p>".to_owned(),
            ))));
        }
    };
    let _ = config;
    if params.response_type.as_deref() != Some("code") {
        return Err(AuthorizeFailure::Redirect("invalid_request"));
    }
    if params.code_challenge_method.as_deref() != Some("S256") {
        return Err(AuthorizeFailure::Redirect("invalid_request"));
    }
    if params.code_challenge.is_none() {
        return Err(AuthorizeFailure::Redirect("invalid_request"));
    }
    if params
        .state
        .as_deref()
        .is_some_and(|value| value.len() > 500)
    {
        return Err(AuthorizeFailure::Redirect("invalid_request"));
    }
    if params
        .scope
        .as_deref()
        .is_some_and(|value| value != "shifts")
    {
        return Err(AuthorizeFailure::Redirect("invalid_request"));
    }
    if params
        .resource
        .as_deref()
        .is_some_and(|value| value != config.resource())
    {
        return Err(AuthorizeFailure::Redirect("invalid_request"));
    }
    Ok((client_name, client_id.clone(), redirect_uri.clone()))
}

fn unknown_client_page() -> Response {
    html_response(
        StatusCode::BAD_REQUEST,
        "<p>連携元の登録情報が確認できません。外部AIの接続をやり直してください。</p>".to_owned(),
    )
}

/// Adds `code`/`error` and `state` to the redirect URI, keeping its existing query.
fn redirect_with(redirect_uri: &str, pairs: &[(&str, &str)]) -> Response {
    let Ok(mut url) = Url::parse(redirect_uri) else {
        return html_response(
            StatusCode::BAD_REQUEST,
            "<p>不正な戻り先です。</p>".to_owned(),
        );
    };
    {
        let mut query = url.query_pairs_mut();
        for (key, value) in pairs {
            query.append_pair(key, value);
        }
    }
    Redirect::to(url.as_str()).into_response()
}

fn redirect_error(redirect_uri: &str, state: Option<&str>, error: &str) -> Response {
    let mut pairs = vec![("error", error)];
    if let Some(state) = state {
        pairs.push(("state", state));
    }
    redirect_with(redirect_uri, &pairs)
}

async fn session_for(
    pool: &SqlitePool,
    headers: &HeaderMap,
) -> Result<Option<AuthenticatedSession>, StatusCode> {
    let Some(token) = super::cookie_value(headers, "pallog_session").map(str::to_owned) else {
        return Ok(None);
    };
    match super::authenticated_session(pool, &token).await {
        Ok(session) => Ok(Some(session)),
        Err(StatusCode::UNAUTHORIZED) => Ok(None),
        Err(status) => Err(status),
    }
}

fn query_string(params: &AuthorizeParams) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    let pairs = [
        ("response_type", &params.response_type),
        ("client_id", &params.client_id),
        ("redirect_uri", &params.redirect_uri),
        ("code_challenge", &params.code_challenge),
        ("code_challenge_method", &params.code_challenge_method),
        ("state", &params.state),
        ("scope", &params.scope),
        ("resource", &params.resource),
    ];
    for (key, value) in pairs {
        if let Some(value) = value {
            serializer.append_pair(key, value);
        }
    }
    serializer.finish()
}

async fn authorize_page(
    State(pool): State<SqlitePool>,
    Extension(config): Extension<McpConfig>,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    let (client_name, client_id, redirect_uri) =
        match validate_authorize(&pool, &config, &params).await {
            Ok(values) => values,
            Err(AuthorizeFailure::Page(response)) => return *response,
            Err(AuthorizeFailure::Redirect(error)) => {
                return match params.redirect_uri.as_deref() {
                    Some(uri) => redirect_error(uri, params.state.as_deref(), error),
                    None => unknown_client_page(),
                };
            }
        };
    let actor = match session_for(&pool, &headers).await {
        Ok(Some(actor)) => actor,
        Ok(None) => {
            let return_to = uri
                .path_and_query()
                .map(|value| value.as_str().to_owned())
                .unwrap_or_else(|| "/oauth/authorize".to_owned());
            let encoded: String =
                url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect();
            return Redirect::to(&format!("/login?return_to={encoded}")).into_response();
        }
        Err(status) => {
            return html_response(status, "<p>サーバーエラーが発生しました。</p>".to_owned());
        }
    };
    let host = redirect_host(&redirect_uri).unwrap_or_default();
    let admin_note = if actor.is_admin() {
        "<p>管理者権限で全員のシフトを作成・編集・取消できます。</p>"
    } else {
        ""
    };
    let hidden = |name: &str, value: &Option<String>| -> String {
        value
            .as_deref()
            .map(|v| {
                format!(
                    r#"<input type="hidden" name="{name}" value="{}">"#,
                    html_escape(v)
                )
            })
            .unwrap_or_default()
    };
    let body = format!(
        r#"<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>連携の許可</title></head>
<body>
<main>
<h1>外部AIとの連携</h1>
<p>{client_name}が、あなた（StaffId: {staff_id}）としてPalLogのシフトを閲覧・変更します。</p>
<p><strong>接続先: {host}</strong></p>
<p>心当たりがない場合は「拒否する」を押してください。</p>
{admin_note}
<form method="post" action="/oauth/authorize">
{h_response}{h_client}{h_redirect}{h_challenge}{h_method}{h_state}{h_scope}{h_resource}
<input type="hidden" name="csrf_token" id="csrf_token" value="">
<button type="submit" name="decision" value="allow">許可する</button>
<button type="submit" name="decision" value="deny">拒否する</button>
</form>
</main>
<script>
(function () {{
  var match = document.cookie.match(/(?:^|;\s*)pallog_csrf=([^;]+)/);
  document.getElementById('csrf_token').value = match ? decodeURIComponent(match[1]) : '';
}})();
</script>
</body></html>"#,
        client_name = html_escape(&client_name),
        staff_id = html_escape(actor.staff_id()),
        host = html_escape(&host),
        admin_note = admin_note,
        h_response = hidden("response_type", &params.response_type),
        h_client = hidden("client_id", &Some(client_id.clone())),
        h_redirect = hidden("redirect_uri", &Some(redirect_uri.clone())),
        h_challenge = hidden("code_challenge", &params.code_challenge),
        h_method = hidden("code_challenge_method", &params.code_challenge_method),
        h_state = hidden("state", &params.state),
        h_scope = hidden("scope", &params.scope),
        h_resource = hidden("resource", &params.resource),
    );
    let _ = query_string(&params);
    html_response(StatusCode::OK, body)
}

async fn authorize_decision(
    State(pool): State<SqlitePool>,
    Extension(config): Extension<McpConfig>,
    headers: HeaderMap,
    Form(form): Form<AuthorizeDecision>,
) -> Response {
    let actor = match session_for(&pool, &headers).await {
        Ok(Some(actor)) => actor,
        Ok(None) => {
            return html_response(
                StatusCode::UNAUTHORIZED,
                "<p>ログインが必要です。</p>".to_owned(),
            );
        }
        Err(status) => {
            return html_response(status, "<p>サーバーエラーが発生しました。</p>".to_owned());
        }
    };
    if !super::same_origin_headers(&headers) || !csrf_token_valid(&actor, &form.csrf_token) {
        return html_response(
            StatusCode::FORBIDDEN,
            "<p>操作を確認できませんでした。</p>".to_owned(),
        );
    }
    let params = AuthorizeParams {
        response_type: form.response_type.clone(),
        client_id: form.client_id.clone(),
        redirect_uri: form.redirect_uri.clone(),
        code_challenge: form.code_challenge.clone(),
        code_challenge_method: form.code_challenge_method.clone(),
        state: form.state.clone(),
        scope: form.scope.clone(),
        resource: form.resource.clone(),
    };
    let (_, client_id, redirect_uri) = match validate_authorize(&pool, &config, &params).await {
        Ok(values) => values,
        Err(AuthorizeFailure::Page(response)) => return *response,
        Err(AuthorizeFailure::Redirect(error)) => {
            return match params.redirect_uri.as_deref() {
                Some(uri) => redirect_error(uri, params.state.as_deref(), error),
                None => unknown_client_page(),
            };
        }
    };
    let state = params.state.as_deref();
    match form.decision.as_str() {
        "deny" => redirect_error(&redirect_uri, state, "access_denied"),
        "allow" => {
            let challenge = params.code_challenge.clone().unwrap_or_default();
            match issue_authorization_code(
                &pool,
                &client_id,
                actor.staff_id(),
                &redirect_uri,
                &challenge,
            )
            .await
            {
                Ok(code) => {
                    let mut pairs = vec![("code", code.as_str())];
                    if let Some(state) = state {
                        pairs.push(("state", state));
                    }
                    redirect_with(&redirect_uri, &pairs)
                }
                Err(McpOAuthError::InvalidGrant) => {
                    redirect_error(&redirect_uri, state, "access_denied")
                }
                Err(_) => html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "<p>サーバーエラーが発生しました。</p>".to_owned(),
                ),
            }
        }
        _ => html_response(
            StatusCode::BAD_REQUEST,
            "<p>不正な操作です。</p>".to_owned(),
        ),
    }
}

fn token_error(status: StatusCode, error: &str) -> Response {
    let mut response = (status, Json(json!({ "error": error }))).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

async fn token_endpoint(
    State(pool): State<SqlitePool>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let get = |key: &str| form.get(key).map(String::as_str);
    let result = match get("grant_type") {
        Some("authorization_code") => {
            let (Some(code), Some(redirect_uri), Some(client_id), Some(verifier)) = (
                get("code"),
                get("redirect_uri"),
                get("client_id"),
                get("code_verifier"),
            ) else {
                return token_error(StatusCode::BAD_REQUEST, "invalid_request");
            };
            exchange_authorization_code(&pool, code, client_id, redirect_uri, verifier).await
        }
        Some("refresh_token") => {
            let (Some(refresh), Some(client_id)) = (get("refresh_token"), get("client_id")) else {
                return token_error(StatusCode::BAD_REQUEST, "invalid_request");
            };
            refresh_token_pair(&pool, refresh, client_id).await
        }
        _ => return token_error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
    };
    match result {
        Ok(pair) => {
            let mut response = Json(json!({
                "access_token": pair.access_token,
                "token_type": "Bearer",
                "expires_in": pair.expires_in,
                "refresh_token": pair.refresh_token,
                "scope": "shifts",
            }))
            .into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
                .headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            response
        }
        Err(McpOAuthError::InvalidRequest) => {
            token_error(StatusCode::BAD_REQUEST, "invalid_request")
        }
        Err(McpOAuthError::InvalidGrant) => token_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        Err(McpOAuthError::InvalidClient) => {
            token_error(StatusCode::UNAUTHORIZED, "invalid_client")
        }
        Err(_) => token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
}

const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const LATEST_PROTOCOL_VERSION: &str = "2025-06-18";
const BULK_SHIFT_CONFIRMATION_VERSION: u8 = 1;
const BULK_SHIFT_CONFIRMATION_TTL_SECONDS: i64 = 300;
const BULK_SHIFT_CONFIRMATION_PAYLOAD_LEN: usize = 160;
const BULK_SHIFT_CONFIRMATION_TAG_LEN: usize = 32;
const BULK_SHIFT_CONFIRMATION_ID_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BulkShiftConfirmationError {
    Invalid,
    Expired,
    RevisionChanged,
}

/// One MCP tool. `admin_only` tools are hidden from staff and refused with -32602.
pub(super) struct McpTool {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub admin_only: bool,
    pub input_schema: fn() -> Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveMyShiftRequestsInput {
    month: String,
    entries: Vec<MyShiftRequestEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeleteMyShiftRequestsInput {
    month: String,
    dates: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoreShiftFilter {
    store_id: String,
    month: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateShiftInput {
    store_id: String,
    staff_id: String,
    date: String,
    start_time: String,
    end_time: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateShiftInput {
    store_id: String,
    shift_id: String,
    staff_id: String,
    date: String,
    start_time: String,
    end_time: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CancelShiftInput {
    store_id: String,
    shift_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateShiftsBulkInput {
    store_id: String,
    month: String,
    dry_run: bool,
    confirmation_id: Option<String>,
    shifts: Vec<CreateShiftsBulkEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateShiftsBulkEntry {
    staff_id: String,
    date: String,
    start_time: String,
    end_time: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyInput {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MyShiftRequestEntry {
    date: String,
    preferred_start: Option<String>,
    preferred_end: Option<String>,
    note: Option<String>,
    preferred_store_id: Option<String>,
    #[serde(default)]
    additional_intervals: Vec<MyShiftRequestAdditionalInterval>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MyShiftRequestAdditionalInterval {
    preferred_start: String,
    preferred_end: String,
    preferred_store_id: Option<String>,
}

fn get_my_shifts_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "month": {
                "type": "string",
                "description": "取得する対象月をYYYY-MM形式で指定します。",
            },
        },
        "required": ["month"],
        "additionalProperties": false,
    })
}

fn get_store_shifts_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "storeId": {
                "type": "string",
                "description": "取得する所属店舗のIDを指定します。",
            },
            "month": {
                "type": "string",
                "description": "取得する対象月をYYYY-MM形式で指定します。",
            },
        },
        "required": ["storeId", "month"],
        "additionalProperties": false,
    })
}

fn list_stores_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": false,
    })
}

fn get_all_store_shifts_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "month": {
                "type": "string",
                "description": "取得する対象月をYYYY-MM形式で指定します。",
            },
        },
        "required": ["month"],
        "additionalProperties": false,
    })
}

fn get_shift_adjustment_candidates_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "storeId": {
                "type": "string",
                "description": "調整候補を確認する店舗IDを指定します。",
            },
            "month": {
                "type": "string",
                "description": "取得する対象月をYYYY-MM形式で指定します。",
            },
        },
        "required": ["storeId", "month"],
        "additionalProperties": false,
    })
}

fn create_shift_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "storeId": { "type": "string", "description": "シフトを作成する店舗IDです。" },
            "staffId": { "type": "string", "description": "シフト対象の所属スタッフIDです。" },
            "date": { "type": "string", "description": "勤務日をYYYY-MM-DD形式で指定します。" },
            "startTime": { "type": "string", "description": "開始時刻をHH:MM形式で指定します。" },
            "endTime": { "type": "string", "description": "終了時刻をHH:MM形式で指定します。" },
        },
        "required": ["storeId", "staffId", "date", "startTime", "endTime"],
        "additionalProperties": false,
    })
}

fn update_shift_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "storeId": { "type": "string", "description": "シフトが所属する店舗IDです。" },
            "shiftId": { "type": "string", "description": "更新する確定シフトIDです。" },
            "staffId": { "type": "string", "description": "シフト対象の所属スタッフIDです。" },
            "date": { "type": "string", "description": "勤務日をYYYY-MM-DD形式で指定します。" },
            "startTime": { "type": "string", "description": "開始時刻をHH:MM形式で指定します。" },
            "endTime": { "type": "string", "description": "終了時刻をHH:MM形式で指定します。" },
        },
        "required": ["storeId", "shiftId", "staffId", "date", "startTime", "endTime"],
        "additionalProperties": false,
    })
}

fn cancel_shift_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "storeId": { "type": "string", "description": "シフトが所属する店舗IDです。" },
            "shiftId": { "type": "string", "description": "取り消す確定シフトIDです。" },
        },
        "required": ["storeId", "shiftId"],
        "additionalProperties": false,
    })
}

fn create_shifts_bulk_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "storeId": { "type": "string", "description": "追加先の有効店舗IDです。" },
            "month": { "type": "string", "description": "追加対象月をYYYY-MM形式で指定します。" },
            "dryRun": { "type": "boolean", "description": "trueの場合は保存せず追加予定と確認IDを表示します。falseの場合は同じ入力に確認IDを付けてください。" },
            "confirmationId": { "type": "string", "minLength": 256, "maxLength": 256, "description": "dryRun=trueで返された、対象・月・内容・現在の確定シフトに結び付く短時間有効の確認IDです。" },
            "shifts": {
                "type": "array",
                "description": "1〜200件の追加予定シフトです。同一スタッフ・同一日の既存枠は追加できません。",
                "minItems": 1,
                "maxItems": 200,
                "items": {
                    "type": "object",
                    "properties": {
                        "staffId": { "type": "string", "description": "所属スタッフIDです。" },
                        "date": { "type": "string", "description": "勤務日をYYYY-MM-DD形式で指定します。" },
                        "startTime": { "type": "string", "description": "開始時刻をHH:MM形式で指定します。" },
                        "endTime": { "type": "string", "description": "終了時刻をHH:MM形式で指定します。" },
                    },
                    "required": ["staffId", "date", "startTime", "endTime"],
                    "additionalProperties": false,
                },
            },
        },
        "required": ["storeId", "month", "dryRun", "shifts"],
        "additionalProperties": false,
    })
}

fn get_my_shift_requests_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "month": {
                "type": "string",
                "description": "取得する対象月をYYYY-MM形式で指定します。",
            },
        },
        "required": ["month"],
        "additionalProperties": false,
    })
}

fn save_my_shift_requests_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "month": {
                "type": "string",
                "description": "保存する対象月をYYYY-MM形式で指定します。",
            },
            "entries": {
                "type": "array",
                "description": "日付ごとの希望。指定した日だけを追加・更新し、他の日は保持します。",
                "minItems": 1,
                "maxItems": 31,
                "items": {
                    "type": "object",
                    "properties": {
                        "date": {
                            "type": "string",
                            "description": "希望日をYYYY-MM-DD形式で指定します。",
                        },
                        "preferredStart": {
                            "type": ["string", "null"],
                            "description": "希望開始時刻をHH:MM形式で指定します。省略またはnullなら指定しません。",
                        },
                        "preferredEnd": {
                            "type": ["string", "null"],
                            "description": "希望終了時刻をHH:MM形式で指定します。省略またはnullなら指定しません。",
                        },
                        "note": {
                            "type": ["string", "null"],
                            "description": "希望に関するメモです。省略またはnullなら空欄です。",
                        },
                        "preferredStoreId": {
                            "type": ["string", "null"],
                            "description": "希望店舗IDです。所属店舗の指定、またはnullで所属店舗の指定なしにします。",
                        },
                        "additionalIntervals": {
                            "type": "array",
                            "description": "2区間目以降の希望時間帯を順番に指定します。省略時は従来どおり単一区間です。",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "preferredStart": {
                                        "type": "string",
                                        "description": "追加区間の開始時刻をHH:MM形式で指定します。",
                                    },
                                    "preferredEnd": {
                                        "type": "string",
                                        "description": "追加区間の終了時刻をHH:MM形式で指定します。",
                                    },
                                    "preferredStoreId": {
                                        "type": ["string", "null"],
                                        "description": "追加区間の希望店舗IDです。所属店舗、またはnullで指定なしにします。",
                                    },
                                },
                                "required": ["preferredStart", "preferredEnd"],
                                "additionalProperties": false,
                            },
                        },
                    },
                    "required": ["date"],
                    "additionalProperties": false,
                },
            },
        },
        "required": ["month", "entries"],
        "additionalProperties": false,
    })
}

fn delete_my_shift_requests_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "month": {
                "type": "string",
                "description": "削除対象の希望シフト月をYYYY-MM形式で指定します。",
            },
            "dates": {
                "type": "array",
                "description": "削除する希望日をYYYY-MM-DD形式で指定します。すべて登録済みの日付である必要があります。",
                "minItems": 1,
                "maxItems": 31,
                "items": {
                    "type": "string",
                    "description": "削除する希望日をYYYY-MM-DD形式で指定します。",
                },
            },
        },
        "required": ["month", "dates"],
        "additionalProperties": false,
    })
}

/// Registered tools. Later tasks add the remaining staff and admin tools.
pub(super) const TOOLS: &[McpTool] = &[
    McpTool {
        name: "get_my_shifts",
        title: "自分の確定シフトを確認",
        description: "指定した月の自分の確定シフトを店舗名と時刻付きで返します。",
        admin_only: false,
        input_schema: get_my_shifts_input_schema,
    },
    McpTool {
        name: "get_store_shifts",
        title: "所属店舗の確定シフトを確認",
        description: "指定した所属店舗の月間確定シフトを、既存の公開範囲ルールに従って返します。",
        admin_only: false,
        input_schema: get_store_shifts_input_schema,
    },
    McpTool {
        name: "list_stores",
        title: "店舗一覧を確認",
        description: "管理者が店舗ID・店舗名・状態を確認します。",
        admin_only: true,
        input_schema: list_stores_input_schema,
    },
    McpTool {
        name: "get_all_store_shifts",
        title: "全店舗の確定シフトを確認",
        description: "管理者が指定月の有効店舗にある全員の確定シフトを確認します。",
        admin_only: true,
        input_schema: get_all_store_shifts_input_schema,
    },
    McpTool {
        name: "get_all_shift_requests",
        title: "全員の希望シフトを確認",
        description: "管理者が指定月の全スタッフの希望シフトを確認します。",
        admin_only: true,
        input_schema: get_my_shifts_input_schema,
    },
    McpTool {
        name: "get_shift_adjustment_candidates",
        title: "シフト調整候補を確認",
        description: "管理者が店舗と月を指定してシフト調整候補を確認します。",
        admin_only: true,
        input_schema: get_shift_adjustment_candidates_input_schema,
    },
    McpTool {
        name: "create_shift",
        title: "確定シフトを作成",
        description: "管理者が既存の認可・監査付き処理で確定シフトを作成します。",
        admin_only: true,
        input_schema: create_shift_input_schema,
    },
    McpTool {
        name: "update_shift",
        title: "確定シフトを更新",
        description: "管理者が既存の認可・監査付き処理で確定シフトを更新します。",
        admin_only: true,
        input_schema: update_shift_input_schema,
    },
    McpTool {
        name: "cancel_shift",
        title: "確定シフトを取り消す",
        description: "管理者が既存の認可・監査付き処理で確定シフトを取り消します。",
        admin_only: true,
        input_schema: cancel_shift_input_schema,
    },
    McpTool {
        name: "create_shifts_bulk",
        title: "確定シフトを一括プレビュー",
        description: "管理者が1〜200件の追加予定を確認します。dryRun=trueでは保存しません。",
        admin_only: true,
        input_schema: create_shifts_bulk_input_schema,
    },
    McpTool {
        name: "get_my_shift_requests",
        title: "自分の希望シフトを確認",
        description: "指定した月に自分が提出した希望シフトを返します。",
        admin_only: false,
        input_schema: get_my_shift_requests_input_schema,
    },
    McpTool {
        name: "save_my_shift_requests",
        title: "自分の希望シフトを登録・修正",
        description: "指定した日付の希望シフトを登録・修正します。他の日付の希望は保持します。",
        admin_only: false,
        input_schema: save_my_shift_requests_input_schema,
    },
    McpTool {
        name: "delete_my_shift_requests",
        title: "自分の希望シフトを削除",
        description: "指定した日付の自分の希望シフトを削除します。",
        admin_only: false,
        input_schema: delete_my_shift_requests_input_schema,
    },
];

fn tools_for(actor: &AuthenticatedSession) -> Vec<&'static McpTool> {
    TOOLS
        .iter()
        .filter(|tool| actor.is_admin() || !tool.admin_only)
        .collect()
}

fn rpc_result(id: &Value, result: Value) -> Response {
    no_store(Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response())
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Response {
    no_store(
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message },
        }))
        .into_response(),
    )
}

async fn mcp_method_not_allowed() -> Response {
    let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST"));
    response
}

fn unauthorized(config: &McpConfig) -> Response {
    let challenge = format!(
        "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
        config.origin()
    );
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "invalid_token" })),
    )
        .into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_str(&challenge).unwrap_or_else(|_| HeaderValue::from_static("Bearer")),
    );
    no_store(response)
}

async fn mcp_post(
    State(pool): State<SqlitePool>,
    Extension(config): Extension<McpConfig>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(origin) = headers.get(header::ORIGIN)
        && origin.to_str().ok() != Some(config.origin())
    {
        return no_store(
            (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "forbidden_origin" })),
            )
                .into_response(),
        );
    }
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned)
    else {
        return unauthorized(&config);
    };
    let owner = match resolve_access_token(&pool, &token).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return unauthorized(&config),
        Err(_) => {
            return no_store(
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "server_error" })),
                )
                    .into_response(),
            );
        }
    };
    let actor = AuthenticatedSession::for_mcp_token(owner.staff_id, owner.role, owner.token_hash);

    let message: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return rpc_error(&Value::Null, -32700, "JSON を解析できません"),
    };
    if message.is_array() {
        return rpc_error(&Value::Null, -32600, "バッチ要求には対応していません");
    }
    if message.get("jsonrpc") != Some(&json!("2.0")) {
        return rpc_error(&Value::Null, -32600, "jsonrpc は 2.0 である必要があります");
    }
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return rpc_error(&Value::Null, -32600, "method が文字列ではありません");
    };
    let Some(id) = message.get("id").cloned() else {
        // Notifications carry no id and get no body.
        return no_store(StatusCode::ACCEPTED.into_response());
    };
    let params = message.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let version = match requested {
                Some(value) if SUPPORTED_PROTOCOL_VERSIONS.contains(&value) => value,
                _ => LATEST_PROTOCOL_VERSION,
            };
            rpc_result(
                &id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "pallog-shifts", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": "PalLogのシフト確認・希望シフト登録用ツールです。日付はYYYY-MM-DD、月はYYYY-MM、時刻はHH:MM（24時間）で指定してください。",
                }),
            )
        }
        "ping" => rpc_result(&id, json!({})),
        "tools/list" => {
            let tools: Vec<Value> = tools_for(&actor)
                .into_iter()
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "title": tool.title,
                        "description": tool.description,
                        "inputSchema": (tool.input_schema)(),
                    })
                })
                .collect();
            rpc_result(&id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match TOOLS.iter().find(|tool| tool.name == name) {
                Some(tool) if !tool.admin_only || actor.is_admin() => {
                    match dispatch_tool(&pool, &config, actor, tool.name, arguments).await {
                        Ok(result) => rpc_result(&id, result),
                        Err(message) => rpc_result(
                            &id,
                            json!({
                                "content": [{ "type": "text", "text": message }],
                                "isError": true,
                            }),
                        ),
                    }
                }
                _ => rpc_error(&id, -32602, "不明なツールです"),
            }
        }
        _ => rpc_error(&id, -32601, "対応していないメソッドです"),
    }
}

async fn dispatch_tool(
    pool: &SqlitePool,
    config: &McpConfig,
    actor: AuthenticatedSession,
    name: &str,
    arguments: Value,
) -> Result<Value, String> {
    match name {
        "get_my_shifts" => {
            let filter = serde_json::from_value::<super::MyConfirmedShiftFilter>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            if !super::is_valid_month(&filter.month) {
                return Err(
                    "入力が正しくありません: month はYYYY-MM形式で指定してください。".to_owned(),
                );
            }
            let path = ["api", "staff", "me", "shifts"];
            let segments = path.map(str::to_owned);
            match super::authorize_api_request(pool, &axum::http::Method::GET, &segments, &actor)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err("この操作の権限がありません".to_owned()),
                Err(()) => return Err("サーバーエラーが発生しました".to_owned()),
            }
            let month = filter.month.clone();
            let response = super::list_my_confirmed_shifts(
                State(pool.clone()),
                Extension(actor),
                Query(filter),
            )
            .await
            .into_response();
            let shifts = run_handler(response).await?;
            let shift_rows = shifts
                .as_array()
                .ok_or_else(|| "シフト応答の形式が正しくありません。".to_owned())?;
            let markdown =
                render_shift_grid(&format!("{month} の自分の確定シフト"), &month, shift_rows)?;
            Ok(json!({
                "content": [{ "type": "text", "text": markdown }],
                "structuredContent": { "month": month, "shifts": shifts },
                "isError": false,
            }))
        }
        "get_store_shifts" => {
            let filter = serde_json::from_value::<StoreShiftFilter>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            if !super::is_valid_month(&filter.month) {
                return Err(
                    "入力が正しくありません: month はYYYY-MM形式で指定してください。".to_owned(),
                );
            }
            if filter.store_id.trim().is_empty() {
                return Err("入力が正しくありません: storeId を指定してください。".to_owned());
            }

            let store_id = filter.store_id;
            let month = filter.month;
            let segments = vec![
                "api".to_owned(),
                "stores".to_owned(),
                store_id.clone(),
                "shifts".to_owned(),
            ];
            match super::authorize_api_request(pool, &axum::http::Method::GET, &segments, &actor)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err("この操作の権限がありません".to_owned()),
                Err(()) => return Err("サーバーエラーが発生しました".to_owned()),
            }

            let response = super::list_confirmed_shifts(
                State(pool.clone()),
                axum::extract::Path(store_id.clone()),
                Extension(actor),
                Query(super::ConfirmedShiftFilter {
                    date: None,
                    month: Some(month.clone()),
                    start_date: None,
                    end_date: None,
                }),
            )
            .await
            .into_response();
            let shifts = run_handler(response).await?;
            let shift_rows = shifts
                .as_array()
                .ok_or_else(|| "シフト応答の形式が正しくありません。".to_owned())?;
            let store_name = shift_rows
                .first()
                .map(|shift| shift_string(shift, "storeName").map(str::to_owned))
                .transpose()?
                .unwrap_or_else(|| store_id.clone());
            let markdown = render_shift_grid(
                &format!("{month} {store_name} のシフト"),
                &month,
                shift_rows,
            )?;
            Ok(json!({
                "content": [{ "type": "text", "text": markdown }],
                "structuredContent": { "storeId": store_id, "month": month, "shifts": shifts },
                "isError": false,
            }))
        }
        "list_stores" => {
            serde_json::from_value::<EmptyInput>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            let segments = ["api", "stores"].map(str::to_owned);
            match super::authorize_api_request(pool, &axum::http::Method::GET, &segments, &actor)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err("この操作の権限がありません".to_owned()),
                Err(()) => return Err("サーバーエラーが発生しました".to_owned()),
            }
            let response = super::list_stores(State(pool.clone()), Extension(actor))
                .await
                .into_response();
            let stores = run_handler(response).await?;
            let store_rows = stores
                .as_array()
                .ok_or_else(|| "店舗応答の形式が正しくありません。".to_owned())?;
            let markdown = render_store_list(store_rows)?;
            Ok(json!({
                "content": [{ "type": "text", "text": markdown }],
                "structuredContent": { "stores": stores },
                "isError": false,
            }))
        }
        "get_all_store_shifts" => {
            let filter = serde_json::from_value::<super::MyConfirmedShiftFilter>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            if !super::is_valid_month(&filter.month) {
                return Err(
                    "入力が正しくありません: month はYYYY-MM形式で指定してください。".to_owned(),
                );
            }

            let month = filter.month;
            let store_segments = ["api", "stores"].map(str::to_owned);
            match super::authorize_api_request(
                pool,
                &axum::http::Method::GET,
                &store_segments,
                &actor,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => return Err("この操作の権限がありません".to_owned()),
                Err(()) => return Err("サーバーエラーが発生しました".to_owned()),
            }
            let store_response = super::list_stores(State(pool.clone()), Extension(actor.clone()))
                .await
                .into_response();
            let stores = run_handler(store_response).await?;
            let store_rows = stores
                .as_array()
                .ok_or_else(|| "店舗応答の形式が正しくありません。".to_owned())?;
            let mut active_stores = Vec::new();
            for store in store_rows {
                let status = store_string(store, "status")?;
                if status == "active" {
                    active_stores.push((
                        store_string(store, "storeId")?.to_owned(),
                        store_string(store, "name")?.to_owned(),
                    ));
                }
            }
            active_stores.sort_by(|left, right| left.0.cmp(&right.0));

            let mut all_shifts = Vec::new();
            let mut store_results = Vec::with_capacity(active_stores.len());
            for (store_id, store_name) in active_stores {
                let segments = vec![
                    "api".to_owned(),
                    "stores".to_owned(),
                    store_id.clone(),
                    "shifts".to_owned(),
                ];
                match super::authorize_api_request(
                    pool,
                    &axum::http::Method::GET,
                    &segments,
                    &actor,
                )
                .await
                {
                    Ok(true) => {}
                    Ok(false) => return Err("この操作の権限がありません".to_owned()),
                    Err(()) => return Err("サーバーエラーが発生しました".to_owned()),
                }
                let response = super::list_confirmed_shifts(
                    State(pool.clone()),
                    axum::extract::Path(store_id.clone()),
                    Extension(actor.clone()),
                    Query(super::ConfirmedShiftFilter {
                        date: None,
                        month: Some(month.clone()),
                        start_date: None,
                        end_date: None,
                    }),
                )
                .await
                .into_response();
                let shifts = run_handler(response).await?;
                let shift_rows = shifts
                    .as_array()
                    .ok_or_else(|| "シフト応答の形式が正しくありません。".to_owned())?;
                all_shifts.extend(shift_rows.iter().cloned());
                store_results.push(json!({
                    "storeId": store_id,
                    "storeName": store_name,
                    "shifts": shifts,
                }));
            }

            let markdown = render_shift_grid(
                &format!("{month} 全店舗・全員のシフト"),
                &month,
                &all_shifts,
            )?;
            Ok(json!({
                "content": [{ "type": "text", "text": markdown }],
                "structuredContent": { "month": month, "stores": store_results },
                "isError": false,
            }))
        }
        "get_all_shift_requests" => {
            let filter = serde_json::from_value::<super::MyConfirmedShiftFilter>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            if !super::is_valid_month(&filter.month) {
                return Err(
                    "入力が正しくありません: month はYYYY-MM形式で指定してください。".to_owned(),
                );
            }
            let month = filter.month;
            let segments = ["api", "admin", "shift-requests", &month].map(str::to_owned);
            match super::authorize_api_request(pool, &axum::http::Method::GET, &segments, &actor)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err("この操作の権限がありません".to_owned()),
                Err(()) => return Err("サーバーエラーが発生しました".to_owned()),
            }
            let response = super::list_admin_shift_requests(
                State(pool.clone()),
                axum::extract::Path(month.clone()),
            )
            .await
            .into_response();
            let requests = run_handler(response).await?;
            let request_rows = requests
                .as_array()
                .ok_or_else(|| "希望シフト応答の形式が正しくありません。".to_owned())?;
            let request_cells = request_rows
                .iter()
                .map(|request| {
                    Ok(RequestCell {
                        staff_id: shift_string(request, "staffId")?.to_owned(),
                        staff_name: shift_string(request, "staffName")?.to_owned(),
                        date: shift_string(request, "date")?.to_owned(),
                        preferred_start: shift_string(request, "preferredStart")?.to_owned(),
                        preferred_end: shift_string(request, "preferredEnd")?.to_owned(),
                        note: shift_string(request, "note")?.to_owned(),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let markdown =
                render_request_list(&format!("{month} の全員の希望シフト"), &request_cells);
            Ok(json!({
                "content": [{ "type": "text", "text": markdown }],
                "structuredContent": { "month": month, "requests": requests },
                "isError": false,
            }))
        }
        "get_shift_adjustment_candidates" => {
            let filter = serde_json::from_value::<StoreShiftFilter>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            if filter.store_id.trim().is_empty() {
                return Err("入力が正しくありません: storeId を指定してください。".to_owned());
            }
            if !super::is_valid_month(&filter.month) {
                return Err(
                    "入力が正しくありません: month はYYYY-MM形式で指定してください。".to_owned(),
                );
            }
            let store_id = filter.store_id;
            let month = filter.month;
            let segments = [
                "api",
                "admin",
                "stores",
                &store_id,
                "shift-adjustment-candidates",
                &month,
            ]
            .map(str::to_owned);
            match super::authorize_api_request(pool, &axum::http::Method::GET, &segments, &actor)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err("この操作の権限がありません".to_owned()),
                Err(()) => return Err("サーバーエラーが発生しました".to_owned()),
            }
            let response = super::list_shift_adjustment_candidates(
                State(pool.clone()),
                axum::extract::Path((store_id, month)),
            )
            .await
            .into_response();
            let candidates = run_handler(response).await?;
            let candidate_rows = candidates
                .as_array()
                .ok_or_else(|| "調整候補応答の形式が正しくありません。".to_owned())?;
            let text = if candidate_rows.is_empty() {
                "調整が必要な日はありません。".to_owned()
            } else {
                candidate_rows
                    .iter()
                    .map(|candidate| {
                        serde_json::to_string(candidate)
                            .map(|json| format!("- {json}"))
                            .map_err(|error| format!("調整候補をJSON化できません: {error}"))
                    })
                    .collect::<Result<Vec<_>, String>>()?
                    .join("\n")
            };
            Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": candidates,
                "isError": false,
            }))
        }
        "create_shift" => {
            let input = serde_json::from_value::<CreateShiftInput>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            if input.store_id.trim().is_empty() || !super::is_valid_date(&input.date) {
                return Err("入力が正しくありません: storeId と有効な date が必要です。".to_owned());
            }
            let segments = vec![
                "api".to_owned(),
                "stores".to_owned(),
                input.store_id.clone(),
                "shifts".to_owned(),
            ];
            authorize_tool_request(pool, &axum::http::Method::POST, &segments, &actor).await?;
            let response = super::create_confirmed_shift(
                State(pool.clone()),
                Extension(actor.clone()),
                axum::extract::Path(input.store_id.clone()),
                Json(super::ConfirmedShiftRequest {
                    staff_id: input.staff_id,
                    date: input.date,
                    start_time: input.start_time,
                    end_time: input.end_time,
                }),
            )
            .await
            .into_response();
            let shift = run_handler(response)
                .await
                .map_err(shift_mutation_error_message)?;
            let shift_id = shift_string(&shift, "shiftId")?.to_owned();
            Ok(shift_mutation_success_result(
                pool,
                &actor,
                &input.store_id,
                shift,
                format!("シフトを作成しました（ID: {shift_id}）"),
            )
            .await)
        }
        "update_shift" => {
            let input = serde_json::from_value::<UpdateShiftInput>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            if input.store_id.trim().is_empty()
                || input.shift_id.trim().is_empty()
                || !super::is_valid_date(&input.date)
            {
                return Err(
                    "入力が正しくありません: storeId、shiftId と有効な date が必要です。"
                        .to_owned(),
                );
            }
            let segments = vec![
                "api".to_owned(),
                "stores".to_owned(),
                input.store_id.clone(),
                "shifts".to_owned(),
                input.shift_id.clone(),
            ];
            authorize_tool_request(pool, &axum::http::Method::PUT, &segments, &actor).await?;
            let response = super::update_confirmed_shift(
                State(pool.clone()),
                Extension(actor.clone()),
                axum::extract::Path((input.store_id.clone(), input.shift_id)),
                Json(super::ConfirmedShiftRequest {
                    staff_id: input.staff_id,
                    date: input.date,
                    start_time: input.start_time,
                    end_time: input.end_time,
                }),
            )
            .await
            .into_response();
            let shift = run_handler(response)
                .await
                .map_err(shift_mutation_error_message)?;
            Ok(shift_mutation_success_result(
                pool,
                &actor,
                &input.store_id,
                shift,
                "シフトを更新しました".to_owned(),
            )
            .await)
        }
        "cancel_shift" => {
            let input = serde_json::from_value::<CancelShiftInput>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            if input.store_id.trim().is_empty() || input.shift_id.trim().is_empty() {
                return Err("入力が正しくありません: storeId と shiftId が必要です。".to_owned());
            }
            let segments = vec![
                "api".to_owned(),
                "stores".to_owned(),
                input.store_id.clone(),
                "shifts".to_owned(),
                input.shift_id.clone(),
            ];
            authorize_tool_request(pool, &axum::http::Method::DELETE, &segments, &actor).await?;
            let response = super::cancel_confirmed_shift(
                State(pool.clone()),
                Extension(actor.clone()),
                axum::extract::Path((input.store_id.clone(), input.shift_id)),
            )
            .await
            .into_response();
            let shift = run_handler(response)
                .await
                .map_err(shift_mutation_error_message)?;
            Ok(shift_mutation_success_result(
                pool,
                &actor,
                &input.store_id,
                shift,
                "シフトを取り消しました".to_owned(),
            )
            .await)
        }
        "create_shifts_bulk" => create_shifts_bulk_tool(pool, config, actor, arguments).await,
        "get_my_shift_requests" => {
            let filter = serde_json::from_value::<super::MyConfirmedShiftFilter>(arguments)
                .map_err(|error| format!("入力が正しくありません: {error}"))?;
            if !super::is_valid_month(&filter.month) {
                return Err(
                    "入力が正しくありません: month はYYYY-MM形式で指定してください。".to_owned(),
                );
            }
            let month = filter.month;
            let staff_id = actor.staff_id().to_owned();
            let segments = vec![
                "api".to_owned(),
                "staff".to_owned(),
                staff_id.clone(),
                "shift-requests".to_owned(),
                month.clone(),
            ];
            match super::authorize_api_request(pool, &axum::http::Method::GET, &segments, &actor)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err("この操作の権限がありません".to_owned()),
                Err(()) => return Err("サーバーエラーが発生しました".to_owned()),
            }
            let response = super::list_shift_request_intervals(
                State(pool.clone()),
                axum::extract::Path((staff_id.clone(), month.clone())),
            )
            .await
            .into_response();
            let requests = run_handler(response).await?;
            let markdown = render_my_shift_requests(&month, &requests)?;
            Ok(json!({
                "content": [{ "type": "text", "text": markdown }],
                "structuredContent": { "month": month, "requests": requests },
                "isError": false,
            }))
        }
        "save_my_shift_requests" => save_my_shift_requests_tool(pool, actor, arguments).await,
        "delete_my_shift_requests" => delete_my_shift_requests_tool(pool, actor, arguments).await,
        _ => Err("不明なツールです".to_owned()),
    }
}

async fn create_shifts_bulk_tool(
    pool: &SqlitePool,
    config: &McpConfig,
    actor: AuthenticatedSession,
    arguments: Value,
) -> Result<Value, String> {
    let input = serde_json::from_value::<CreateShiftsBulkInput>(arguments)
        .map_err(|error| format!("入力が正しくありません: {error}"))?;
    if input.store_id.trim().is_empty() {
        return Err("入力が正しくありません: storeId を指定してください。".to_owned());
    }
    if !super::is_valid_month(&input.month) {
        return Err("入力が正しくありません: month はYYYY-MM形式で指定してください。".to_owned());
    }
    if input.shifts.is_empty() {
        return Err("入力が正しくありません: shifts は1〜200件で指定してください。".to_owned());
    }
    if input.shifts.len() > 200 {
        return Err("200件までです。分けて送ってください".to_owned());
    }
    if input.dry_run && input.confirmation_id.is_some() {
        return Err(
            "dryRun=true のプレビューには confirmationId を付けないでください。".to_owned(),
        );
    }

    let mut requested_slots = BTreeSet::new();
    for (index, shift) in input.shifts.iter().enumerate() {
        let request = super::ConfirmedShiftRequest {
            staff_id: shift.staff_id.clone(),
            date: shift.date.clone(),
            start_time: shift.start_time.clone(),
            end_time: shift.end_time.clone(),
        };
        if !request.is_valid() || !shift.date.starts_with(&format!("{}-", input.month)) {
            return Err(format!(
                "入力が正しくありません: {}件目の日付・スタッフID・時刻を確認してください。",
                index + 1
            ));
        }
        if !requested_slots.insert((shift.staff_id.as_str(), shift.date.as_str())) {
            return Err(format!(
                "同じスタッフ・同じ日が重複しています: {} {}",
                shift.staff_id, shift.date
            ));
        }
    }

    let plan_hash = bulk_shift_plan_hash(config, &input)?;
    let expected_revision_hash = if input.dry_run {
        None
    } else {
        let confirmation_id = input.confirmation_id.as_deref().ok_or_else(|| {
            "保存には確認IDが必要です。dryRun=true でプレビューしてください。".to_owned()
        })?;
        let now = current_unix_seconds()?;
        Some(
            verify_bulk_shift_confirmation_id(
                config,
                confirmation_id,
                now,
                actor.staff_id(),
                &input.store_id,
                &input.month,
                &plan_hash,
            )
            .map_err(bulk_shift_confirmation_error_message)?,
        )
    };

    let stores_path = ["api", "stores"].map(str::to_owned);
    authorize_tool_request(pool, &axum::http::Method::GET, &stores_path, &actor).await?;
    let stores_response = super::list_stores(State(pool.clone()), Extension(actor.clone()))
        .await
        .into_response();
    let stores = run_handler(stores_response).await?;
    let store_rows = stores
        .as_array()
        .ok_or_else(|| "店舗応答の形式が正しくありません。".to_owned())?;
    let store = store_rows
        .iter()
        .find(|store| store.get("storeId").and_then(Value::as_str) == Some(&input.store_id))
        .ok_or_else(|| "対象が見つかりません".to_owned())?;
    if store_string(store, "status")? != "active" {
        return Err("対象が見つかりません".to_owned());
    }
    let store_name = store_string(store, "name")?.to_owned();
    let store_timezone = store_string(store, "timezone")?.to_owned();

    let staff_path = ["api", "stores", &input.store_id, "staff"].map(str::to_owned);
    authorize_tool_request(pool, &axum::http::Method::GET, &staff_path, &actor).await?;
    let staff_response = super::list_store_staff(
        State(pool.clone()),
        axum::extract::Path(input.store_id.clone()),
    )
    .await
    .into_response();
    let staff_rows = run_handler(staff_response).await?;
    let staff_rows = staff_rows
        .as_array()
        .ok_or_else(|| "スタッフ応答の形式が正しくありません。".to_owned())?;
    let active_staff: BTreeMap<String, String> = staff_rows
        .iter()
        .filter(|staff| staff.get("status").and_then(Value::as_str) == Some("active"))
        .map(|staff| {
            Ok((
                shift_string(staff, "staffId")?.to_owned(),
                shift_string(staff, "name")?.to_owned(),
            ))
        })
        .collect::<Result<_, String>>()?;
    for shift in &input.shifts {
        if !active_staff.contains_key(&shift.staff_id) {
            return Err("対象が見つかりません".to_owned());
        }
    }
    let requested_staff_ids = input
        .shifts
        .iter()
        .map(|shift| shift.staff_id.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if !input.dry_run {
        let expected_revision_hash =
            expected_revision_hash.ok_or_else(|| "保存には有効な確認IDが必要です。".to_owned())?;
        return persist_confirmed_bulk_shifts(
            pool,
            config,
            &actor,
            &input,
            &plan_hash,
            &requested_staff_ids,
            expected_revision_hash,
        )
        .await;
    }

    let preferences = {
        let mut connection = pool
            .acquire()
            .await
            .map_err(|_| "勤務希望を検証できません。計画全体を拒否しました。".to_owned())?;
        load_bulk_shift_preferences(&mut connection, &input.month, &requested_staff_ids).await?
    };

    let shifts_path = ["api", "stores", &input.store_id, "shifts"].map(str::to_owned);
    authorize_tool_request(pool, &axum::http::Method::GET, &shifts_path, &actor).await?;
    let existing_response = super::list_confirmed_shifts(
        State(pool.clone()),
        axum::extract::Path(input.store_id.clone()),
        Extension(actor.clone()),
        Query(super::ConfirmedShiftFilter {
            date: None,
            month: Some(input.month.clone()),
            start_date: None,
            end_date: None,
        }),
    )
    .await
    .into_response();
    let existing = run_handler(existing_response).await?;
    let existing_rows = existing
        .as_array()
        .ok_or_else(|| "シフト応答の形式が正しくありません。".to_owned())?;
    let revision_hash = bulk_shift_revision_hash(
        config,
        &input.store_id,
        &input.month,
        &store_timezone,
        existing_rows,
        &preferences,
    )?;
    if expected_revision_hash.is_some_and(|expected| expected != revision_hash) {
        return Err(bulk_shift_confirmation_error_message(
            BulkShiftConfirmationError::RevisionChanged,
        ));
    }
    let (start_date, end_date) = super::ConfirmedShiftFilter {
        date: None,
        month: Some(input.month.clone()),
        start_date: None,
        end_date: None,
    }
    .date_bounds()
    .map_err(|_| "対象月のシフトを検証できません。計画全体を拒否しました。".to_owned())?;
    let existing_slots = sqlx::query_as::<_, (String, String)>(
        "SELECT staff_id, shift_date FROM confirmed_shifts WHERE store_id = ? AND shift_date >= ? AND shift_date <= ?",
    )
    .bind(&input.store_id)
    .bind(start_date)
    .bind(end_date)
    .fetch_all(pool)
    .await
    .map_err(|_| "対象月のシフトを検証できません。計画全体を拒否しました。".to_owned())?
    .into_iter()
    .collect::<BTreeSet<_>>();
    for shift in &input.shifts {
        if existing_slots.contains(&(shift.staff_id.clone(), shift.date.clone())) {
            return Err(format!(
                "既にシフトがあります: {} {}。変更は update_shift を使ってください",
                shift.staff_id, shift.date
            ));
        }
    }

    let active_shifts = {
        let mut connection = pool
            .acquire()
            .await
            .map_err(|_| "既存シフトを検証できません。計画全体を拒否しました。".to_owned())?;
        super::load_active_confirmed_shifts_for_staff_ids(&mut connection, &requested_staff_ids)
            .await
            .map_err(|_| "既存シフトを検証できません。計画全体を拒否しました。".to_owned())?
    };
    validate_bulk_shift_intervals(
        &input.shifts,
        &input.store_id,
        &store_timezone,
        &preferences,
        &active_shifts,
    )?;

    let now = current_unix_seconds()?;
    let expires_at = now
        .checked_add(BULK_SHIFT_CONFIRMATION_TTL_SECONDS)
        .ok_or_else(|| "確認IDの有効期限を計算できません。".to_owned())?;
    let confirmation_id = create_bulk_shift_confirmation_id(
        config,
        actor.staff_id(),
        &input.store_id,
        &input.month,
        &plan_hash,
        &revision_hash,
        expires_at,
    )?;

    let planned: Vec<Value> = input
        .shifts
        .iter()
        .map(|shift| {
            json!({
                "storeId": input.store_id,
                "storeName": store_name,
                "staffId": shift.staff_id,
                "staffName": active_staff.get(&shift.staff_id),
                "date": shift.date,
                "startTime": shift.start_time,
                "endTime": shift.end_time,
            })
        })
        .collect();
    let mut grid = existing_rows.clone();
    grid.extend(planned);
    let markdown = render_shift_grid(
        &format!("{} {} 追加予定（未保存）", input.month, store_name),
        &input.month,
        &grid,
    )?;
    let to_create: Vec<Value> = input
        .shifts
        .iter()
        .map(|shift| {
            json!({
                "staffId": shift.staff_id,
                "date": shift.date,
                "startTime": shift.start_time,
                "endTime": shift.end_time,
            })
        })
        .collect();
    let count = to_create.len();
    Ok(json!({
        "content": [{
            "type": "text",
            "text": format!(
                "{count}件を追加できます。確認IDは5分間有効です。保存時は同じ入力と確認IDが必要です。\n\n{markdown}"
            ),
        }],
        "structuredContent": {
            "dryRun": true,
            "toCreate": to_create,
            "confirmationId": confirmation_id,
        },
        "isError": false,
    }))
}

fn bulk_shift_plan_hash(
    config: &McpConfig,
    input: &CreateShiftsBulkInput,
) -> Result<[u8; 32], String> {
    let mut entries: Vec<(&str, &str, &str, &str)> = input
        .shifts
        .iter()
        .map(|shift| {
            (
                shift.staff_id.as_str(),
                shift.date.as_str(),
                shift.start_time.as_str(),
                shift.end_time.as_str(),
            )
        })
        .collect();
    entries.sort_unstable();
    let bytes = serde_json::to_vec(&(input.store_id.as_str(), input.month.as_str(), entries))
        .map_err(|error| format!("確認内容を正規化できません: {error}"))?;
    Ok(confirmation_digest(config, b"plan", &bytes))
}

fn bulk_shift_revision_hash(
    config: &McpConfig,
    store_id: &str,
    month: &str,
    store_timezone: &str,
    shifts: &[Value],
    preferences: &[(String, String, Option<String>)],
) -> Result<[u8; 32], String> {
    let mut entries: Vec<(String, String, String, String, String, String)> = shifts
        .iter()
        .map(|shift| {
            Ok((
                shift_string(shift, "shiftId")?.to_owned(),
                shift_string(shift, "staffId")?.to_owned(),
                shift_string(shift, "date")?.to_owned(),
                shift_string(shift, "startTime")?.to_owned(),
                shift_string(shift, "endTime")?.to_owned(),
                shift_string(shift, "status")?.to_owned(),
            ))
        })
        .collect::<Result<_, String>>()?;
    entries.sort_unstable();
    let mut preference_rows = preferences.to_vec();
    preference_rows.sort_unstable();
    let bytes = serde_json::to_vec(&(store_id, month, store_timezone, entries, preference_rows))
        .map_err(|error| format!("現在の確定シフトを正規化できません: {error}"))?;
    Ok(confirmation_digest(config, b"revision", &bytes))
}

async fn load_bulk_shift_preferences(
    connection: &mut SqliteConnection,
    month: &str,
    staff_ids: &[String],
) -> Result<Vec<(String, String, Option<String>)>, String> {
    let mut query_builder = QueryBuilder::<Sqlite>::new(
        "SELECT staff_id, request_date, preferred_store_id FROM shift_requests WHERE target_month = ",
    );
    query_builder.push_bind(month).push(" AND staff_id IN (");
    let mut separated = query_builder.separated(", ");
    for staff_id in staff_ids {
        separated.push_bind(staff_id);
    }
    separated.push_unseparated(") ORDER BY staff_id, request_date, request_id");
    query_builder
        .build_query_as::<(String, String, Option<String>)>()
        .fetch_all(&mut *connection)
        .await
        .map_err(|_| "勤務希望を検証できません。計画全体を拒否しました。".to_owned())
}

async fn load_active_bulk_shift_staff_memberships(
    connection: &mut SqliteConnection,
    store_id: &str,
    staff_ids: &[String],
) -> Result<BTreeSet<String>, String> {
    let mut query_builder = QueryBuilder::<Sqlite>::new(
        "SELECT membership.staff_id FROM staff_store_memberships AS membership INNER JOIN staff ON staff.staff_id = membership.staff_id INNER JOIN stores ON stores.store_id = membership.store_id WHERE membership.store_id = ",
    );
    query_builder.push_bind(store_id).push(
        " AND staff.status = 'active' AND stores.status = 'active' AND membership.staff_id IN (",
    );
    let mut separated = query_builder.separated(", ");
    for staff_id in staff_ids {
        separated.push_bind(staff_id);
    }
    separated.push_unseparated(") ORDER BY membership.staff_id");
    query_builder
        .build_query_as::<(String,)>()
        .fetch_all(&mut *connection)
        .await
        .map(|staff_ids| staff_ids.into_iter().map(|(staff_id,)| staff_id).collect())
        .map_err(|_| "対象スタッフの所属を検証できません。計画全体を拒否しました。".to_owned())
}

async fn load_bulk_shift_revision_rows(
    connection: &mut SqliteConnection,
    store_id: &str,
    month: &str,
) -> Result<Vec<Value>, String> {
    let (start_date, end_date) = super::ConfirmedShiftFilter {
        date: None,
        month: Some(month.to_owned()),
        start_date: None,
        end_date: None,
    }
    .date_bounds()
    .map_err(|_| "対象月のシフトを検証できません。計画全体を拒否しました。".to_owned())?;
    let rows = sqlx::query_as::<_, (String, String, String, String, String, String)>(
        "SELECT shift_id, staff_id, shift_date, start_time, end_time, status FROM confirmed_shifts WHERE store_id = ? AND status = 'confirmed' AND shift_date >= ? AND shift_date <= ? ORDER BY shift_date, start_time, staff_id, shift_id",
    )
    .bind(store_id)
    .bind(start_date)
    .bind(end_date)
    .fetch_all(&mut *connection)
    .await
    .map_err(|_| "対象月のシフトを検証できません。計画全体を拒否しました。".to_owned())?;
    Ok(rows
        .into_iter()
        .map(|(shift_id, staff_id, date, start_time, end_time, status)| {
            json!({
                "shiftId": shift_id,
                "staffId": staff_id,
                "date": date,
                "startTime": start_time,
                "endTime": end_time,
                "status": status,
            })
        })
        .collect())
}

async fn persist_confirmed_bulk_shifts(
    pool: &SqlitePool,
    config: &McpConfig,
    actor: &AuthenticatedSession,
    input: &CreateShiftsBulkInput,
    plan_hash: &[u8; 32],
    staff_ids: &[String],
    expected_revision_hash: [u8; 32],
) -> Result<Value, String> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| "一括保存を開始できません。計画全体を拒否しました。".to_owned())?;

    let now = current_unix_seconds()?;
    let confirmation_id = input
        .confirmation_id
        .as_deref()
        .ok_or_else(|| "保存には確認IDが必要です。再度プレビューしてください。".to_owned())?;
    let verified_revision = verify_bulk_shift_confirmation_id(
        config,
        confirmation_id,
        now,
        actor.staff_id(),
        &input.store_id,
        &input.month,
        plan_hash,
    )
    .map_err(bulk_shift_confirmation_error_message)?;
    if verified_revision != expected_revision_hash {
        return Err(bulk_shift_confirmation_error_message(
            BulkShiftConfirmationError::RevisionChanged,
        ));
    }

    let actor_still_admin: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM mcp_oauth_tokens AS token INNER JOIN staff ON staff.staff_id = token.staff_id WHERE token.access_hash = ? AND token.staff_id = ? AND token.access_expires_at > ? AND staff.status = 'active' AND staff.role = 'admin')",
    )
    .bind(actor.session_hash().as_slice())
    .bind(actor.staff_id())
    .bind(now)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| "管理者権限を確認できません。計画全体を拒否しました。".to_owned())?;
    if !actor_still_admin {
        return Err(
            "管理者権限またはMCP認可の有効期限を確認できません。再認証してください。".to_owned(),
        );
    }

    let store_timezone = super::load_store_timezone(&mut transaction, &input.store_id)
        .await
        .map_err(|_| "対象が見つかりません".to_owned())?;
    let active_memberships =
        load_active_bulk_shift_staff_memberships(&mut transaction, &input.store_id, staff_ids)
            .await?;
    if staff_ids
        .iter()
        .any(|staff_id| !active_memberships.contains(staff_id))
    {
        return Err("対象が見つかりません".to_owned());
    }

    let (start_date, end_date) = super::ConfirmedShiftFilter {
        date: None,
        month: Some(input.month.clone()),
        start_date: None,
        end_date: None,
    }
    .date_bounds()
    .map_err(|_| "対象月のシフトを検証できません。計画全体を拒否しました。".to_owned())?;
    let occupied_slots = sqlx::query_as::<_, (String, String)>(
        "SELECT staff_id, shift_date FROM confirmed_shifts WHERE store_id = ? AND shift_date >= ? AND shift_date <= ?",
    )
    .bind(&input.store_id)
    .bind(&start_date)
    .bind(&end_date)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| "対象月のシフトを検証できません。計画全体を拒否しました。".to_owned())?
    .into_iter()
    .collect::<BTreeSet<_>>();
    for shift in &input.shifts {
        if occupied_slots.contains(&(shift.staff_id.clone(), shift.date.clone())) {
            return Err(format!(
                "既にシフトがあります: {} {}。変更は update_shift を使ってください",
                shift.staff_id, shift.date
            ));
        }
    }

    let preferences =
        load_bulk_shift_preferences(&mut transaction, &input.month, staff_ids).await?;
    let revision_rows =
        load_bulk_shift_revision_rows(&mut transaction, &input.store_id, &input.month).await?;
    let revision_hash = bulk_shift_revision_hash(
        config,
        &input.store_id,
        &input.month,
        &store_timezone,
        &revision_rows,
        &preferences,
    )?;
    if revision_hash != expected_revision_hash {
        return Err(bulk_shift_confirmation_error_message(
            BulkShiftConfirmationError::RevisionChanged,
        ));
    }

    let active_shifts =
        super::load_active_confirmed_shifts_for_staff_ids(&mut transaction, staff_ids)
            .await
            .map_err(|_| "既存シフトを検証できません。計画全体を拒否しました。".to_owned())?;
    validate_bulk_shift_intervals(
        &input.shifts,
        &input.store_id,
        &store_timezone,
        &preferences,
        &active_shifts,
    )?;

    let mut saved = Vec::with_capacity(input.shifts.len());
    for shift in &input.shifts {
        let row = sqlx::query_as::<_, super::ConfirmedShiftResponse>(
            "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SH' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?, 'confirmed', ?) RETURNING shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at",
        )
        .bind(&input.store_id)
        .bind(&shift.staff_id)
        .bind(&shift.date)
        .bind(&shift.start_time)
        .bind(&shift.end_time)
        .bind(actor.staff_id())
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| "一括保存に失敗しました。計画全体を拒否しました。".to_owned())?;
        super::audit_confirmed_shift_change(
            &mut transaction,
            actor.staff_id(),
            "shift.create",
            None,
            &row,
        )
        .await
        .map_err(|_| "監査ログを記録できません。計画全体を拒否しました。".to_owned())?;
        saved.push(
            serde_json::to_value(row)
                .map_err(|_| "保存結果を作成できません。計画全体を拒否しました。".to_owned())?,
        );
    }

    transaction
        .commit()
        .await
        .map_err(|_| "一括保存を確定できません。計画全体を拒否しました。".to_owned())?;
    let count = saved.len();
    Ok(json!({
        "content": [{"type": "text", "text": format!("{count}件のシフトを保存し、監査ログに記録しました。")}],
        "structuredContent": {"dryRun": false, "saved": saved},
        "isError": false,
    }))
}

fn validate_bulk_shift_intervals(
    candidates: &[CreateShiftsBulkEntry],
    target_store_id: &str,
    store_timezone: &str,
    preferences: &[(String, String, Option<String>)],
    existing_shifts: &[ActiveConfirmedShift],
) -> Result<(), String> {
    let preferred_store_by_slot = preferences
        .iter()
        .filter_map(|(staff_id, date, preferred_store_id)| {
            preferred_store_id
                .as_ref()
                .map(|store_id| ((staff_id.clone(), date.clone()), store_id.clone()))
        })
        .collect::<HashMap<_, _>>();
    let mut existing_intervals_by_staff = HashMap::<String, Vec<_>>::new();
    for shift in existing_shifts {
        let timezone = shift.timezone.as_deref().ok_or_else(|| {
            "既存シフトの店舗時間帯を検証できません。計画全体を拒否しました。".to_owned()
        })?;
        let interval = parse_shift_interval(
            &shift.shift_date,
            &shift.start_time,
            &shift.end_time,
            timezone,
        )
        .map_err(|_| "既存シフトの日時を検証できません。計画全体を拒否しました。".to_owned())?;
        existing_intervals_by_staff
            .entry(shift.staff_id.clone())
            .or_default()
            .push(interval);
    }

    let mut candidate_intervals_by_staff = HashMap::<String, Vec<_>>::new();
    for candidate in candidates {
        if preferred_store_by_slot
            .get(&(candidate.staff_id.clone(), candidate.date.clone()))
            .is_some_and(|preferred_store_id| preferred_store_id != target_store_id)
        {
            return Err(
                "日別の希望店舗と配置先が一致しません。計画全体を拒否しました。".to_owned(),
            );
        }
        let interval = parse_shift_interval(
            &candidate.date,
            &candidate.start_time,
            &candidate.end_time,
            store_timezone,
        )
        .map_err(|_| {
            "予定シフトの日時を店舗時間帯で解釈できません。計画全体を拒否しました。".to_owned()
        })?;
        if existing_intervals_by_staff
            .get(&candidate.staff_id)
            .is_some_and(|existing| existing.iter().any(|shift| interval.overlaps(shift)))
        {
            return Err(
                "確定済みシフトと勤務時間が重複しています。計画全体を拒否しました。".to_owned(),
            );
        }
        let planned = candidate_intervals_by_staff
            .entry(candidate.staff_id.clone())
            .or_default();
        if planned.iter().any(|shift| interval.overlaps(shift)) {
            return Err(
                "追加予定シフト同士で勤務時間が重複しています。計画全体を拒否しました。".to_owned(),
            );
        }
        planned.push(interval);
    }
    Ok(())
}

fn create_bulk_shift_confirmation_id(
    config: &McpConfig,
    actor_staff_id: &str,
    store_id: &str,
    month: &str,
    plan_hash: &[u8; 32],
    revision_hash: &[u8; 32],
    expires_at: i64,
) -> Result<String, String> {
    if month.len() != 7 {
        return Err("確認IDの対象月を正規化できません。".to_owned());
    }
    let mut payload =
        Vec::with_capacity(BULK_SHIFT_CONFIRMATION_PAYLOAD_LEN + BULK_SHIFT_CONFIRMATION_TAG_LEN);
    payload.push(BULK_SHIFT_CONFIRMATION_VERSION);
    payload.extend_from_slice(&expires_at.to_be_bytes());
    payload.extend_from_slice(&confirmation_digest(
        config,
        b"actor",
        actor_staff_id.as_bytes(),
    ));
    payload.extend_from_slice(&confirmation_digest(config, b"store", store_id.as_bytes()));
    payload.extend_from_slice(month.as_bytes());
    payload.extend_from_slice(plan_hash);
    payload.extend_from_slice(revision_hash);
    let mut nonce = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "確認IDを安全に生成できません。".to_owned())?;
    payload.extend_from_slice(&nonce);
    if payload.len() != BULK_SHIFT_CONFIRMATION_PAYLOAD_LEN {
        return Err("確認IDの形式を作成できません。".to_owned());
    }
    payload.extend_from_slice(&confirmation_digest(config, b"token", &payload));
    Ok(URL_SAFE_NO_PAD.encode(payload))
}

fn verify_bulk_shift_confirmation_id(
    config: &McpConfig,
    confirmation_id: &str,
    now: i64,
    actor_staff_id: &str,
    store_id: &str,
    month: &str,
    plan_hash: &[u8; 32],
) -> Result<[u8; 32], BulkShiftConfirmationError> {
    if confirmation_id.len() != BULK_SHIFT_CONFIRMATION_ID_LEN {
        return Err(BulkShiftConfirmationError::Invalid);
    }
    let token = URL_SAFE_NO_PAD
        .decode(confirmation_id)
        .map_err(|_| BulkShiftConfirmationError::Invalid)?;
    if token.len() != BULK_SHIFT_CONFIRMATION_PAYLOAD_LEN + BULK_SHIFT_CONFIRMATION_TAG_LEN
        || URL_SAFE_NO_PAD.encode(&token) != confirmation_id
    {
        return Err(BulkShiftConfirmationError::Invalid);
    }
    let (payload, tag) = token.split_at(BULK_SHIFT_CONFIRMATION_PAYLOAD_LEN);
    if payload[0] != BULK_SHIFT_CONFIRMATION_VERSION {
        return Err(BulkShiftConfirmationError::Invalid);
    }
    let signature_input = confirmation_mac_input(b"token", payload);
    let key = hmac::Key::new(hmac::HMAC_SHA256, config.confirmation_signing_key());
    hmac::verify(&key, &signature_input, tag).map_err(|_| BulkShiftConfirmationError::Invalid)?;

    let expires_at = i64::from_be_bytes(
        payload[1..9]
            .try_into()
            .map_err(|_| BulkShiftConfirmationError::Invalid)?,
    );
    if now >= expires_at {
        return Err(BulkShiftConfirmationError::Expired);
    }
    if payload[9..41] != confirmation_digest(config, b"actor", actor_staff_id.as_bytes())[..]
        || payload[41..73] != confirmation_digest(config, b"store", store_id.as_bytes())[..]
        || payload[73..80] != month.as_bytes()[..]
        || payload[80..112] != plan_hash[..]
    {
        return Err(BulkShiftConfirmationError::Invalid);
    }
    payload[112..144]
        .try_into()
        .map_err(|_| BulkShiftConfirmationError::Invalid)
}

fn confirmation_digest(config: &McpConfig, purpose: &[u8], value: &[u8]) -> [u8; 32] {
    let message = confirmation_mac_input(purpose, value);
    let key = hmac::Key::new(hmac::HMAC_SHA256, config.confirmation_signing_key());
    let tag = hmac::sign(&key, &message);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(tag.as_ref());
    digest
}

fn confirmation_mac_input(purpose: &[u8], value: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(purpose.len() + 1 + value.len());
    input.extend_from_slice(purpose);
    input.push(0);
    input.extend_from_slice(value);
    input
}

fn current_unix_seconds() -> Result<i64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "現在時刻を取得できません。".to_owned())?
        .as_secs()
        .try_into()
        .map_err(|_| "現在時刻を確認IDに記録できません。".to_owned())
}

fn bulk_shift_confirmation_error_message(error: BulkShiftConfirmationError) -> String {
    match error {
        BulkShiftConfirmationError::Invalid => {
            "確認IDが無効か、対象・月・内容が一致しません。再度プレビューしてください。".to_owned()
        }
        BulkShiftConfirmationError::Expired => {
            "確認IDの有効期限が切れています。再度プレビューしてください。".to_owned()
        }
        BulkShiftConfirmationError::RevisionChanged => {
            "確認後に確定シフトが変更されたか、勤務希望または店舗の時間帯が変更されています。再度プレビューしてください。"
                .to_owned()
        }
    }
}

async fn authorize_tool_request(
    pool: &SqlitePool,
    method: &axum::http::Method,
    segments: &[String],
    actor: &AuthenticatedSession,
) -> Result<(), String> {
    match super::authorize_api_request(pool, method, segments, actor).await {
        Ok(true) => Ok(()),
        Ok(false) => Err("この操作の権限がありません".to_owned()),
        Err(()) => Err("サーバーエラーが発生しました".to_owned()),
    }
}

async fn shift_mutation_success_result(
    pool: &SqlitePool,
    actor: &AuthenticatedSession,
    store_id: &str,
    shift: Value,
    success_message: String,
) -> Value {
    let refreshed_table = async {
        let date = shift_string(&shift, "date")?;
        let month = date
            .get(..7)
            .filter(|month| super::is_valid_month(month))
            .ok_or_else(|| "シフト応答の日付から対象月を取得できません。".to_owned())?;
        let segments = ["api", "stores", store_id, "shifts"].map(str::to_owned);
        authorize_tool_request(pool, &axum::http::Method::GET, &segments, actor).await?;
        let response = super::list_confirmed_shifts(
            State(pool.clone()),
            axum::extract::Path(store_id.to_owned()),
            Extension(actor.clone()),
            Query(super::ConfirmedShiftFilter {
                date: None,
                month: Some(month.to_owned()),
                start_date: None,
                end_date: None,
            }),
        )
        .await
        .into_response();
        let shifts = run_handler(response).await?;
        let shift_rows = shifts
            .as_array()
            .ok_or_else(|| "シフト応答の形式が正しくありません。".to_owned())?;
        let store_name = shift_rows
            .first()
            .map(|shift| shift_string(shift, "storeName").map(str::to_owned))
            .transpose()?
            .unwrap_or_else(|| store_id.to_owned());
        render_shift_grid(&format!("{month} {store_name} のシフト"), month, shift_rows)
    }
    .await;

    let text = match refreshed_table {
        Ok(table) => format!("{success_message}\n\n{table}"),
        Err(_) => format!("{success_message}\n\n（一覧の再取得に失敗しました）"),
    };
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": shift,
        "isError": false,
    })
}

fn shift_mutation_error_message(message: String) -> String {
    match message.as_str() {
        "store, active staff membership, or shift not found" => "対象が見つかりません".to_owned(),
        "shift already exists for store, staff, and date" => {
            "他の変更と競合しました。最新を取得してやり直してください".to_owned()
        }
        _ => message,
    }
}

fn parse_save_my_shift_requests_input(
    arguments: Value,
) -> Result<SaveMyShiftRequestsInput, String> {
    let input = serde_json::from_value::<SaveMyShiftRequestsInput>(arguments)
        .map_err(|error| format!("入力が正しくありません: {error}"))?;
    if !super::is_valid_month(&input.month)
        || input.entries.is_empty()
        || input.entries.len() > 31
        || input.entries.iter().any(|entry| {
            !super::is_valid_date(&entry.date) || !entry.date.starts_with(&input.month)
        })
    {
        return Err(
            "入力が正しくありません: month と entries の日付を確認してください。".to_owned(),
        );
    }
    for entry in &input.entries {
        if entry.note.as_deref().unwrap_or("").chars().count() > 2000 {
            return Err(
                "入力が正しくありません: メモは2000文字以内で指定してください。".to_owned(),
            );
        }
        let primary_start = entry.preferred_start.as_deref().unwrap_or("");
        let primary_end = entry.preferred_end.as_deref().unwrap_or("");
        if !super::valid_optional_time(primary_start)
            || !super::valid_optional_time(primary_end)
            || primary_start.is_empty() != primary_end.is_empty()
        {
            return Err(
                "入力が正しくありません: 希望時間は開始・終了を対で指定してください。".to_owned(),
            );
        }
        let mut ranges = Vec::with_capacity(1 + entry.additional_intervals.len());
        if !primary_start.is_empty()
            && !super::is_day_off_request(
                primary_start,
                primary_end,
                !entry.additional_intervals.is_empty(),
            )
        {
            ranges.push(
                super::required_interval_minutes(primary_start, primary_end).ok_or_else(|| {
                    "入力が正しくありません: 希望時間の範囲を確認してください。".to_owned()
                })?,
            );
        }
        for interval in &entry.additional_intervals {
            ranges.push(
                super::required_interval_minutes(
                    &interval.preferred_start,
                    &interval.preferred_end,
                )
                .ok_or_else(|| {
                    "入力が正しくありません: 追加希望時間の範囲を確認してください。".to_owned()
                })?,
            );
        }
        if super::shift_request_intervals_overlap(&mut ranges) {
            return Err("入力が正しくありません: 同じ日の希望時間が重複しています。".to_owned());
        }
    }
    let mut submitted_dates = BTreeSet::new();
    if input
        .entries
        .iter()
        .any(|entry| !submitted_dates.insert(entry.date.as_str()))
    {
        return Err(
            "入力が正しくありません: entries に同じ日付を重複して指定できません。".to_owned(),
        );
    }
    Ok(input)
}

fn parse_delete_my_shift_requests_input(
    arguments: Value,
) -> Result<DeleteMyShiftRequestsInput, String> {
    let input = serde_json::from_value::<DeleteMyShiftRequestsInput>(arguments)
        .map_err(|error| format!("入力が正しくありません: {error}"))?;
    if !super::is_valid_month(&input.month)
        || input.dates.is_empty()
        || input.dates.len() > 31
        || input
            .dates
            .iter()
            .any(|date| !super::is_valid_date(date) || !date.starts_with(&input.month))
    {
        return Err("入力が正しくありません: month と dates の日付を確認してください。".to_owned());
    }
    let mut requested_dates = BTreeSet::new();
    if input
        .dates
        .iter()
        .any(|date| !requested_dates.insert(date.as_str()))
    {
        return Err(
            "入力が正しくありません: dates に同じ日付を重複して指定できません。".to_owned(),
        );
    }
    Ok(input)
}

async fn authorize_my_shift_request_access(
    pool: &SqlitePool,
    staff_id: &str,
    month: &str,
    actor: &AuthenticatedSession,
) -> Result<(), String> {
    let segments = vec![
        "api".to_owned(),
        "staff".to_owned(),
        staff_id.to_owned(),
        "shift-requests".to_owned(),
        month.to_owned(),
    ];
    for method in [axum::http::Method::GET, axum::http::Method::PUT] {
        match super::authorize_api_request(pool, &method, &segments, actor).await {
            Ok(true) => {}
            Ok(false) => return Err("この操作の権限がありません".to_owned()),
            Err(()) => return Err("サーバーエラーが発生しました".to_owned()),
        }
    }
    Ok(())
}

fn convert_my_shift_request_entries(
    submitted_entries: Vec<MyShiftRequestEntry>,
) -> Vec<super::ShiftRequestIntervalsEntry> {
    submitted_entries
        .into_iter()
        .map(|entry| super::ShiftRequestIntervalsEntry {
            date: entry.date,
            preferred_start: entry.preferred_start,
            preferred_end: entry.preferred_end,
            note: entry.note,
            priority: None,
            preferred_store_id: entry.preferred_store_id,
            additional_intervals: entry
                .additional_intervals
                .into_iter()
                .map(|interval| super::ShiftRequestAdditionalIntervalInput {
                    preferred_start: interval.preferred_start,
                    preferred_end: interval.preferred_end,
                    preferred_store_id: interval.preferred_store_id,
                })
                .collect(),
        })
        .collect()
}

fn render_my_shift_requests(month: &str, requests: &Value) -> Result<String, String> {
    let request_rows = requests
        .as_array()
        .ok_or_else(|| "希望シフト応答の形式が正しくありません。".to_owned())?;
    let rows = request_rows
        .iter()
        .map(|request| {
            let primary_start = shift_string(request, "preferredStart")?;
            let primary_end = shift_string(request, "preferredEnd")?;
            let mut ranges = Vec::new();
            if !primary_start.is_empty() || !primary_end.is_empty() {
                ranges.push(format!("{primary_start}-{primary_end}"));
            }
            let additional = request
                .get("additionalIntervals")
                .and_then(Value::as_array)
                .ok_or_else(|| "希望シフト応答の追加区間形式が正しくありません。".to_owned())?;
            for interval in additional {
                ranges.push(format!(
                    "{}-{}",
                    shift_string(interval, "preferredStart")?,
                    shift_string(interval, "preferredEnd")?
                ));
            }
            let preferred_time = if ranges.is_empty() {
                "終日可".to_owned()
            } else {
                ranges.join(" / ")
            };
            Ok((
                shift_string(request, "date")?.to_owned(),
                preferred_time,
                shift_string(request, "note")?
                    .replace(['\r', '\n'], " ")
                    .replace('|', "\\|"),
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    if rows.is_empty() {
        return Ok(format!(
            "## {month} の自分の希望シフト\n\n希望シフトの登録はありません。\n"
        ));
    }
    let mut markdown = format!(
        "## {month} の自分の希望シフト\n\n| 日付 | スタッフ | 希望時間 | メモ |\n|---|---|---|---|\n"
    );
    for (date, preferred_time, note) in rows {
        markdown.push_str(&format!("| {date} | 自分 | {preferred_time} | {note} |\n"));
    }
    Ok(markdown)
}

async fn save_my_shift_request_entries_atomically(
    pool: &SqlitePool,
    staff_id: &str,
    month: &str,
    mut entries: Vec<super::ShiftRequestIntervalsEntry>,
) -> Result<u64, String> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| "shift request operation failed".to_owned())?;
    let staff_exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM staff WHERE staff_id = ?")
        .bind(staff_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| "shift request operation failed".to_owned())?;
    if staff_exists.is_none() {
        return Err("not found".to_owned());
    }
    let active_store_ids: Vec<String> = sqlx::query_scalar(
        "SELECT membership.store_id FROM staff_store_memberships AS membership INNER JOIN stores ON stores.store_id = membership.store_id WHERE membership.staff_id = ? AND stores.status = 'active' ORDER BY membership.store_id",
    )
    .bind(staff_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| "shift request operation failed".to_owned())?;
    if let [store_id] = active_store_ids.as_slice() {
        for entry in &mut entries {
            if entry.preferred_store_id.is_none() {
                entry.preferred_store_id = Some(store_id.clone());
            }
        }
    }
    for entry in &entries {
        for preferred_store_id in std::iter::once(entry.preferred_store_id.as_ref())
            .chain(
                entry
                    .additional_intervals
                    .iter()
                    .map(|interval| interval.preferred_store_id.as_ref()),
            )
            .flatten()
        {
            if !active_store_ids
                .iter()
                .any(|store_id| store_id == preferred_store_id)
            {
                return Err("invalid input".to_owned());
            }
        }
    }

    for entry in &entries {
        sqlx::query(
            "DELETE FROM shift_requests WHERE staff_id = ? AND target_month = ? AND request_date = ?",
        )
        .bind(staff_id)
        .bind(month)
        .bind(&entry.date)
        .execute(&mut *transaction)
        .await
        .map_err(|_| "shift request operation failed".to_owned())?;

        let request_id: String = sqlx::query_scalar("SELECT 'R' || lower(hex(randomblob(16)))")
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| "shift request operation failed".to_owned())?;
        sqlx::query(
            "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&request_id)
        .bind(staff_id)
        .bind(month)
        .bind(&entry.date)
        .bind(entry.preferred_start.as_deref().unwrap_or(""))
        .bind(entry.preferred_end.as_deref().unwrap_or(""))
        .bind(entry.note.as_deref().unwrap_or(""))
        .bind(entry.preferred_store_id.as_deref())
        .execute(&mut *transaction)
        .await
        .map_err(|_| "shift request operation failed".to_owned())?;
        for (index, interval) in entry.additional_intervals.iter().enumerate() {
            let ordinal = i64::try_from(index + 1).map_err(|_| "invalid input".to_owned())?;
            sqlx::query(
                "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(&request_id)
            .bind(ordinal)
            .bind(&interval.preferred_start)
            .bind(&interval.preferred_end)
            .bind(interval.preferred_store_id.as_deref())
            .execute(&mut *transaction)
            .await
            .map_err(|_| "shift request operation failed".to_owned())?;
        }
    }

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM shift_requests WHERE staff_id = ? AND target_month = ?",
    )
    .bind(staff_id)
    .bind(month)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| "shift request operation failed".to_owned())?;
    transaction
        .commit()
        .await
        .map_err(|_| "shift request operation failed".to_owned())?;
    u64::try_from(count).map_err(|_| "shift request operation failed".to_owned())
}

async fn delete_my_shift_request_dates_atomically(
    pool: &SqlitePool,
    staff_id: &str,
    month: &str,
    dates: &[String],
) -> Result<u64, String> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| "shift request operation failed".to_owned())?;
    let placeholders = vec!["?"; dates.len()].join(", ");
    let statement = format!(
        "SELECT request_date FROM shift_requests WHERE staff_id = ? AND target_month = ? AND request_date IN ({placeholders}) ORDER BY request_date"
    );
    let mut query = sqlx::query_scalar::<_, String>(&statement)
        .bind(staff_id)
        .bind(month);
    for date in dates {
        query = query.bind(date);
    }
    let existing_dates = query
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| "shift request operation failed".to_owned())?
        .into_iter()
        .collect::<BTreeSet<_>>();
    let missing_dates = dates
        .iter()
        .filter(|date| !existing_dates.contains(date.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    if !missing_dates.is_empty() {
        return Err(format!(
            "指定日に希望がありません: {}",
            missing_dates.join(",")
        ));
    }

    for date in dates {
        sqlx::query(
            "DELETE FROM shift_requests WHERE staff_id = ? AND target_month = ? AND request_date = ?",
        )
        .bind(staff_id)
        .bind(month)
        .bind(date)
        .execute(&mut *transaction)
        .await
        .map_err(|_| "shift request operation failed".to_owned())?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| "shift request operation failed".to_owned())?;
    u64::try_from(dates.len()).map_err(|_| "shift request operation failed".to_owned())
}

async fn list_my_shift_request_values(
    pool: &SqlitePool,
    staff_id: &str,
    month: &str,
) -> Result<Value, String> {
    let response = super::list_shift_request_intervals(
        State(pool.clone()),
        axum::extract::Path((staff_id.to_owned(), month.to_owned())),
    )
    .await
    .into_response();
    run_handler(response).await
}

fn my_shift_request_refresh_failure_result(
    month: &str,
    count: u64,
    count_field: &str,
    action: &str,
) -> Value {
    let mut structured_content = json!({
        "month": month,
        "requests": null,
        "refreshError": "一覧を再取得できませんでした",
    });
    structured_content[count_field] = json!(count);
    json!({
        "content": [{
            "type": "text",
            "text": format!(
                "{count}件を{action}しました。\n\n（{action}は完了しましたが、一覧を再取得できませんでした）"
            ),
        }],
        "structuredContent": structured_content,
        "isError": false,
    })
}

async fn save_my_shift_requests_tool(
    pool: &SqlitePool,
    actor: AuthenticatedSession,
    arguments: Value,
) -> Result<Value, String> {
    let input = parse_save_my_shift_requests_input(arguments)?;
    let staff_id = actor.staff_id().to_owned();
    authorize_my_shift_request_access(pool, &staff_id, &input.month, &actor).await?;

    let entries = convert_my_shift_request_entries(input.entries);
    let saved_count =
        save_my_shift_request_entries_atomically(pool, &staff_id, &input.month, entries).await?;

    let refreshed = async {
        let requests = list_my_shift_request_values(pool, &staff_id, &input.month).await?;
        let markdown = render_my_shift_requests(&input.month, &requests)?;
        Ok::<_, String>((requests, markdown))
    }
    .await;
    match refreshed {
        Ok((requests, markdown)) => Ok(json!({
            "content": [{ "type": "text", "text": format!("{saved_count}件を保存しました。\n\n{markdown}") }],
            "structuredContent": {
                "month": input.month,
                "savedCount": saved_count,
                "requests": requests,
            },
            "isError": false,
        })),
        Err(_) => Ok(my_shift_request_refresh_failure_result(
            &input.month,
            saved_count,
            "savedCount",
            "保存",
        )),
    }
}

async fn delete_my_shift_requests_tool(
    pool: &SqlitePool,
    actor: AuthenticatedSession,
    arguments: Value,
) -> Result<Value, String> {
    let input = parse_delete_my_shift_requests_input(arguments)?;
    let staff_id = actor.staff_id().to_owned();
    authorize_my_shift_request_access(pool, &staff_id, &input.month, &actor).await?;

    let deleted_count =
        delete_my_shift_request_dates_atomically(pool, &staff_id, &input.month, &input.dates)
            .await?;

    let refreshed = async {
        let requests = list_my_shift_request_values(pool, &staff_id, &input.month).await?;
        let markdown = render_my_shift_requests(&input.month, &requests)?;
        Ok::<_, String>((requests, markdown))
    }
    .await;
    match refreshed {
        Ok((requests, markdown)) => Ok(json!({
            "content": [{ "type": "text", "text": format!("{deleted_count}件を削除しました。\n\n{markdown}") }],
            "structuredContent": {
                "month": input.month,
                "deletedCount": deleted_count,
                "requests": requests,
            },
            "isError": false,
        })),
        Err(_) => Ok(my_shift_request_refresh_failure_result(
            &input.month,
            deleted_count,
            "deletedCount",
            "削除",
        )),
    }
}

async fn run_handler(response: Response) -> Result<Value, String> {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 65_536)
        .await
        .map_err(|error| format!("シフト応答を読み取れません: {error}"))?;
    let body = String::from_utf8(bytes.to_vec())
        .map_err(|error| format!("シフト応答の文字コードが正しくありません: {error}"))?;
    if !status.is_success() {
        return Err(body);
    }
    serde_json::from_str(&body)
        .map_err(|error| format!("シフト応答JSONが正しくありません: {error}"))
}

fn render_shift_grid(title: &str, month: &str, shifts: &[Value]) -> Result<String, String> {
    if shifts.is_empty() {
        return Ok(format!(
            "# {}\n\n{month}の確定シフトはありません。",
            markdown_cell(title)
        ));
    }

    let mut dates = BTreeSet::new();
    let mut staff_rows = BTreeMap::<(String, String), BTreeMap<String, Vec<String>>>::new();
    let mut staff_totals = BTreeMap::<(String, String), Option<i64>>::new();
    for shift in shifts {
        let date = shift_string(shift, "date")?.to_owned();
        if !date.starts_with(&format!("{month}-")) {
            return Err("シフト日付が要求した月と一致しません。".to_owned());
        }
        let staff_name = markdown_cell(shift_string(shift, "staffName")?);
        let staff_id = shift_string(shift, "staffId")?.to_owned();
        let store_name = markdown_cell(shift_string(shift, "storeName")?);
        let start_time = shift_string(shift, "startTime")?;
        let end_time = shift_string(shift, "endTime")?;
        let start_minutes = shift_minutes(start_time)?;
        let end_minutes = shift_minutes(end_time)?;
        let duration = if end_minutes == start_minutes {
            None
        } else if end_minutes > start_minutes {
            Some(end_minutes - start_minutes)
        } else {
            Some(end_minutes + 24 * 60 - start_minutes)
        };
        let staff = (staff_name, staff_id);
        dates.insert(date.clone());
        staff_rows
            .entry(staff.clone())
            .or_default()
            .entry(date)
            .or_default()
            .push(format!("{store_name} {start_time}-{end_time}"));
        let total = staff_totals.entry(staff).or_insert(Some(0));
        *total = match (*total, duration) {
            (Some(total), Some(duration)) => Some(total + duration),
            _ => None,
        };
    }

    let date_labels = dates
        .iter()
        .map(|date| date_label(date))
        .collect::<Result<Vec<_>, _>>()?;
    let mut markdown = format!(
        "# {}\n\n| スタッフ | {} | 合計 |\n| --- | {} | ---: |\n",
        markdown_cell(title),
        date_labels.join(" | "),
        vec!["---"; date_labels.len()].join(" | ")
    );
    for (staff, cells) in staff_rows {
        let total = match staff_totals.get(&staff) {
            Some(Some(minutes)) => format_duration(*minutes),
            Some(None) => "算定不可（同一開始・終了時刻の意味未確定）".to_owned(),
            None => return Err("シフト合計を計算できません。".to_owned()),
        };
        let mut row = vec![staff.0];
        for date in &dates {
            row.push(
                cells
                    .get(date)
                    .map(|shifts| shifts.join("<br>"))
                    .unwrap_or_default(),
            );
        }
        row.push(total);
        markdown.push_str(&format!("| {} |\n", row.join(" | ")));
    }
    Ok(markdown)
}

fn render_store_list(stores: &[Value]) -> Result<String, String> {
    let mut markdown = "# 店舗一覧\n\n| 店舗ID | 店舗名 | 状態 |\n| --- | --- | --- |\n".to_owned();
    for store in stores {
        let store_id = markdown_cell(store_string(store, "storeId")?);
        let name = markdown_cell(store_string(store, "name")?);
        let status = markdown_cell(store_string(store, "status")?);
        markdown.push_str(&format!("| {store_id} | {name} | {status} |\n"));
    }
    Ok(markdown)
}

fn shift_string<'a>(shift: &'a Value, key: &str) -> Result<&'a str, String> {
    shift
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("シフト応答に{key}がありません。"))
}

fn store_string<'a>(store: &'a Value, key: &str) -> Result<&'a str, String> {
    store
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("店舗応答に{key}がありません。"))
}

fn shift_minutes(value: &str) -> Result<i64, String> {
    let time = NaiveTime::parse_from_str(value, "%H:%M")
        .map_err(|error| format!("シフト時刻が正しくありません: {error}"))?;
    Ok(i64::from(time.hour()) * 60 + i64::from(time.minute()))
}

fn date_label(value: &str) -> Result<String, String> {
    let date = NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map_err(|error| format!("シフト日付が正しくありません: {error}"))?;
    let weekday = match date.weekday() {
        chrono::Weekday::Mon => "月",
        chrono::Weekday::Tue => "火",
        chrono::Weekday::Wed => "水",
        chrono::Weekday::Thu => "木",
        chrono::Weekday::Fri => "金",
        chrono::Weekday::Sat => "土",
        chrono::Weekday::Sun => "日",
    };
    Ok(format!("{}/{}({weekday})", date.month(), date.day()))
}

fn markdown_cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn format_duration(minutes: i64) -> String {
    let hours = minutes / 60;
    let remaining_minutes = minutes % 60;
    if remaining_minutes == 0 {
        format!("{hours}時間")
    } else {
        format!("{hours}時間{remaining_minutes}分")
    }
}

#[cfg(test)]
mod bulk_shift_confirmation_tests {
    use super::*;

    #[test]
    fn confirmation_signing_key_is_redacted_from_debug_output() {
        let config = McpConfig::new("https://pallog.test").unwrap();
        let debug = format!("{config:?}");
        assert!(debug.contains("confirmation_signing_key: \"[REDACTED]\""));
    }

    #[test]
    fn confirmation_id_binds_scope_and_expires() {
        let config = McpConfig::new("https://pallog.test").unwrap();
        let plan_hash = [1u8; 32];
        let revision_hash = [2u8; 32];
        let confirmation_id = create_bulk_shift_confirmation_id(
            &config,
            "S-ADMIN",
            "STORE-A",
            "2026-04",
            &plan_hash,
            &revision_hash,
            200,
        )
        .unwrap();

        assert_eq!(
            verify_bulk_shift_confirmation_id(
                &config,
                &confirmation_id,
                199,
                "S-ADMIN",
                "STORE-A",
                "2026-04",
                &plan_hash,
            ),
            Ok(revision_hash)
        );
        assert_eq!(
            verify_bulk_shift_confirmation_id(
                &config,
                &confirmation_id,
                200,
                "S-ADMIN",
                "STORE-A",
                "2026-04",
                &plan_hash,
            ),
            Err(BulkShiftConfirmationError::Expired)
        );
        let restarted_config = McpConfig::new("https://pallog.test").unwrap();
        assert_eq!(
            verify_bulk_shift_confirmation_id(
                &restarted_config,
                &confirmation_id,
                199,
                "S-ADMIN",
                "STORE-A",
                "2026-04",
                &plan_hash,
            ),
            Err(BulkShiftConfirmationError::Invalid),
            "a process restart replaces the in-memory signing key"
        );
        assert_eq!(
            verify_bulk_shift_confirmation_id(
                &config,
                &confirmation_id,
                199,
                "S-OTHER",
                "STORE-A",
                "2026-04",
                &plan_hash,
            ),
            Err(BulkShiftConfirmationError::Invalid)
        );
        let mut tampered = confirmation_id.into_bytes();
        tampered[10] = if tampered[10] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert_eq!(
            verify_bulk_shift_confirmation_id(
                &config, &tampered, 199, "S-ADMIN", "STORE-A", "2026-04", &plan_hash,
            ),
            Err(BulkShiftConfirmationError::Invalid)
        );
    }

    #[test]
    fn bulk_shift_plan_hash_is_independent_of_input_order() {
        let config = McpConfig::new("https://pallog.test").unwrap();
        let shift_a = CreateShiftsBulkEntry {
            staff_id: "S-A".to_owned(),
            date: "2026-04-01".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "13:00".to_owned(),
        };
        let shift_b = CreateShiftsBulkEntry {
            staff_id: "S-B".to_owned(),
            date: "2026-04-02".to_owned(),
            start_time: "10:00".to_owned(),
            end_time: "14:00".to_owned(),
        };
        let first = CreateShiftsBulkInput {
            store_id: "STORE-A".to_owned(),
            month: "2026-04".to_owned(),
            dry_run: true,
            confirmation_id: None,
            shifts: vec![shift_a, shift_b],
        };
        let second = CreateShiftsBulkInput {
            store_id: "STORE-A".to_owned(),
            month: "2026-04".to_owned(),
            dry_run: false,
            confirmation_id: Some("ignored-by-plan-hash".to_owned()),
            shifts: first
                .shifts
                .iter()
                .rev()
                .map(|shift| CreateShiftsBulkEntry {
                    staff_id: shift.staff_id.clone(),
                    date: shift.date.clone(),
                    start_time: shift.start_time.clone(),
                    end_time: shift.end_time.clone(),
                })
                .collect(),
        };
        assert_eq!(
            bulk_shift_plan_hash(&config, &first),
            bulk_shift_plan_hash(&config, &second)
        );
    }
}
