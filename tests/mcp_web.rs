use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use pallog::auth::create_session;
use pallog::db::connect_and_migrate;
use pallog::mcp_oauth::McpConfig;
use pallog::web::{create_router, create_router_with_mcp_config};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Barrier;
use tower::ServiceExt;

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

async fn router_with_mcp() -> (Router, PathBuf) {
    let (router, _pool, path) = app_with_pool().await;
    (router, path)
}

async fn app_with_pool() -> (Router, sqlx::SqlitePool, PathBuf) {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-mcp-web-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let pool = connect_and_migrate(&path)
        .await
        .expect("disposable database should migrate");
    let config = McpConfig::new("https://pallog.test").unwrap();
    (
        create_router_with_mcp_config(pool.clone(), config),
        pool,
        path,
    )
}

async fn shift_request_snapshot(
    pool: &sqlx::SqlitePool,
) -> Vec<(
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
)> {
    sqlx::query_as(
        "SELECT request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id FROM shift_requests ORDER BY staff_id, target_month, request_date, request_id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn shift_request_interval_snapshot(
    pool: &sqlx::SqlitePool,
) -> Vec<(String, i64, String, String, Option<String>)> {
    sqlx::query_as(
        "SELECT request.request_id, interval.ordinal, interval.preferred_start, interval.preferred_end, interval.preferred_store_id FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id ORDER BY request.staff_id, request.target_month, request.request_date, interval.ordinal",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, Option<String>, Value) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cache = response
        .headers()
        .get("cache-control")
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, cache, body)
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

fn register(body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/oauth/register")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn protected_resource_metadata_is_served_on_both_paths() {
    let (router, path) = router_with_mcp().await;
    for uri in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let (status, cache, body) = send(&router, get(uri)).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(cache.as_deref(), Some("no-store"));
        assert_eq!(body["resource"], "https://pallog.test/mcp");
        assert_eq!(
            body["authorization_servers"],
            json!(["https://pallog.test"])
        );
    }
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn authorization_server_metadata_lists_endpoints() {
    let (router, path) = router_with_mcp().await;
    let (status, _, body) = send(&router, get("/.well-known/oauth-authorization-server")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["issuer"], "https://pallog.test");
    assert_eq!(
        body["authorization_endpoint"],
        "https://pallog.test/oauth/authorize"
    );
    assert_eq!(body["token_endpoint"], "https://pallog.test/oauth/token");
    assert_eq!(
        body["registration_endpoint"],
        "https://pallog.test/oauth/register"
    );
    assert_eq!(body["code_challenge_methods_supported"], json!(["S256"]));
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn register_returns_201_with_mc_client_id() {
    let (router, path) = router_with_mcp().await;
    let (status, cache, body) = send(
        &router,
        register(json!({
            "client_name": "MUSE",
            "redirect_uris": ["https://agent.example/cb"],
            "scope": "shifts",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(cache.as_deref(), Some("no-store"));
    let client_id = body["client_id"].as_str().unwrap();
    assert!(client_id.starts_with("MC"));
    assert_eq!(client_id.len(), 34);
    assert_eq!(body["client_name"], "MUSE");
    assert_eq!(body["token_endpoint_auth_method"], "none");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn register_rejects_http_external_redirect_with_400() {
    let (router, path) = router_with_mcp().await;
    let (status, _, body) = send(
        &router,
        register(json!({ "redirect_uris": ["http://evil.example/cb"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_client_metadata");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn register_rejects_secret_auth_method_with_400() {
    let (router, path) = router_with_mcp().await;
    let (status, _, body) = send(
        &router,
        register(json!({
            "redirect_uris": ["https://agent.example/cb"],
            "token_endpoint_auth_method": "client_secret_basic",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_client_metadata");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn register_rejects_non_string_name_with_400() {
    let (router, path) = router_with_mcp().await;
    let (status, _, _) = send(
        &router,
        register(json!({ "client_name": 5, "redirect_uris": ["https://agent.example/cb"] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn mcp_routes_are_absent_without_public_origin() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-mcp-absent-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let pool = connect_and_migrate(&path).await.unwrap();
    let router = create_router(pool);
    let (status, _, _) = send(&router, get("/.well-known/oauth-authorization-server")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_file(&path);
}

const REDIRECT: &str = "https://agent.example/cb";
const VERIFIER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-._~";

fn challenge() -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
}

async fn insert_active_staff(pool: &sqlx::SqlitePool, staff_id: &str, role: &str) {
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, 'Web Staff', ?, 'active', '2024-01-01')",
    )
    .bind(staff_id)
    .bind(role)
    .execute(pool)
    .await
    .unwrap();
}

async fn register_muse(router: &Router, name: &str) -> String {
    let (status, _, body) = send(
        router,
        register(json!({ "client_name": name, "redirect_uris": [REDIRECT] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    body["client_id"].as_str().unwrap().to_owned()
}

fn authorize_uri(client_id: &str, extra: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("response_type", "code");
    serializer.append_pair("client_id", client_id);
    serializer.append_pair("redirect_uri", REDIRECT);
    serializer.append_pair("code_challenge", &challenge());
    serializer.append_pair("code_challenge_method", "S256");
    serializer.append_pair("state", "s1");
    for (key, value) in extra {
        serializer.append_pair(key, value);
    }
    format!("/oauth/authorize?{}", serializer.finish())
}

fn location(response_headers: &axum::http::HeaderMap) -> Option<String> {
    response_headers
        .get("location")
        .map(|v| v.to_str().unwrap().to_owned())
}

async fn raw(
    router: &Router,
    request: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn cookie_header(session: &pallog::auth::NewSession) -> String {
    format!(
        "pallog_session={}; pallog_csrf={}",
        session.session_token, session.csrf_token
    )
}

fn decision_form(client_id: &str, decision: &str, csrf: &str) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("response_type", "code");
    serializer.append_pair("client_id", client_id);
    serializer.append_pair("redirect_uri", REDIRECT);
    serializer.append_pair("code_challenge", &challenge());
    serializer.append_pair("code_challenge_method", "S256");
    serializer.append_pair("state", "s1");
    serializer.append_pair("decision", decision);
    serializer.append_pair("csrf_token", csrf);
    serializer.finish()
}

fn post_decision(cookie: Option<&str>, origin: &str, body: String) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/oauth/authorize")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("host", "pallog.test")
        .header("origin", origin);
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    builder.body(Body::from(body)).unwrap()
}

#[tokio::test]
async fn authorize_unknown_client_is_400_without_redirect() {
    let (router, path) = router_with_mcp().await;
    let (status, headers, _) = raw(&router, get(&authorize_uri("MCunknown", &[]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(location(&headers).is_none());
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn authorize_plain_method_redirects_with_invalid_request() {
    let (router, path) = router_with_mcp().await;
    let client_id = register_muse(&router, "MUSE").await;
    let uri = authorize_uri(&client_id, &[]).replace("S256", "plain");
    let (status, headers, _) = raw(&router, get(&uri)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location(&headers).as_deref(),
        Some("https://agent.example/cb?error=invalid_request&state=s1")
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn authorize_wrong_resource_redirects_with_invalid_request() {
    let (router, path) = router_with_mcp().await;
    let client_id = register_muse(&router, "MUSE").await;
    let uri = authorize_uri(&client_id, &[("resource", "https://other.test/mcp")]);
    let (status, headers, _) = raw(&router, get(&uri)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location(&headers)
            .unwrap()
            .contains("error=invalid_request")
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn authorize_logged_out_redirects_to_login_with_return() {
    let (router, path) = router_with_mcp().await;
    let client_id = register_muse(&router, "MUSE").await;
    let (status, headers, _) = raw(&router, get(&authorize_uri(&client_id, &[]))).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        location(&headers)
            .unwrap()
            .starts_with("/login?return_to=%2Foauth%2Fauthorize%3F")
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn authorize_logged_in_shows_escaped_consent_with_frame_protection() {
    let (router, pool, path) = app_with_pool().await;
    let client_id = register_muse(&router, "<script>x</script>").await;
    insert_active_staff(&pool, "S-WEB", "staff").await;
    let session = create_session(&pool, "S-WEB").await.unwrap();
    let request = Request::builder()
        .method("GET")
        .uri(authorize_uri(&client_id, &[]))
        .header("cookie", cookie_header(&session))
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = raw(&router, request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(body.contains("&lt;script&gt;x&lt;/script&gt;"));
    assert!(!body.contains("<script>x</script>"));
    assert!(body.contains("接続先: agent.example"));
    assert!(body.contains("S-WEB"));
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn allow_issues_code_and_redirects_with_state() {
    let (router, pool, path) = app_with_pool().await;
    let client_id = register_muse(&router, "MUSE").await;
    insert_active_staff(&pool, "S-WEB", "staff").await;
    let session = create_session(&pool, "S-WEB").await.unwrap();
    let cookie = cookie_header(&session);
    let body = decision_form(&client_id, "allow", &session.csrf_token);
    let (status, headers, _) = raw(
        &router,
        post_decision(Some(&cookie), "https://pallog.test", body),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = location(&headers).unwrap();
    assert!(loc.starts_with("https://agent.example/cb?code="));
    assert!(loc.ends_with("&state=s1"));
    let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_oauth_codes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(codes, 1);
    let audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'mcp.authorize'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audits, 1);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn deny_redirects_with_access_denied_and_issues_no_code() {
    let (router, pool, path) = app_with_pool().await;
    let client_id = register_muse(&router, "MUSE").await;
    insert_active_staff(&pool, "S-WEB", "staff").await;
    let session = create_session(&pool, "S-WEB").await.unwrap();
    let cookie = cookie_header(&session);
    let body = decision_form(&client_id, "deny", &session.csrf_token);
    let (status, headers, _) = raw(
        &router,
        post_decision(Some(&cookie), "https://pallog.test", body),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location(&headers).as_deref(),
        Some("https://agent.example/cb?error=access_denied&state=s1")
    );
    let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_oauth_codes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(codes, 0);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn post_without_csrf_or_cross_origin_is_403() {
    let (router, pool, path) = app_with_pool().await;
    let client_id = register_muse(&router, "MUSE").await;
    insert_active_staff(&pool, "S-WEB", "staff").await;
    let session = create_session(&pool, "S-WEB").await.unwrap();
    let cookie = cookie_header(&session);
    let no_csrf = decision_form(&client_id, "allow", "");
    let (status, _, _) = raw(
        &router,
        post_decision(Some(&cookie), "https://pallog.test", no_csrf),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let cross = decision_form(&client_id, "allow", &session.csrf_token);
    let (status, _, _) = raw(
        &router,
        post_decision(Some(&cookie), "https://evil.example", cross),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_oauth_codes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(codes, 0);
    let _ = std::fs::remove_file(&path);
}

fn token_form(pairs: &[(&str, &str)]) -> Request<Body> {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        serializer.append_pair(key, value);
    }
    Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(serializer.finish()))
        .unwrap()
}

#[tokio::test]
async fn token_exchange_refresh_and_reuse() {
    let (router, pool, path) = app_with_pool().await;
    let client_id = register_muse(&router, "MUSE").await;
    insert_active_staff(&pool, "S-WEB", "staff").await;
    let session = create_session(&pool, "S-WEB").await.unwrap();
    let cookie = cookie_header(&session);
    let body = decision_form(&client_id, "allow", &session.csrf_token);
    let (_, headers, _) = raw(
        &router,
        post_decision(Some(&cookie), "https://pallog.test", body),
    )
    .await;
    let loc = url::Url::parse(&location(&headers).unwrap()).unwrap();
    let code = loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let exchange = token_form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", REDIRECT),
        ("client_id", &client_id),
        ("code_verifier", VERIFIER),
    ]);
    let (status, headers, body) = raw(&router, exchange).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["token_type"], "Bearer");
    assert_eq!(json["expires_in"], 3600);
    let refresh = json["refresh_token"].as_str().unwrap().to_owned();

    let reuse = token_form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", REDIRECT),
        ("client_id", &client_id),
        ("code_verifier", VERIFIER),
    ]);
    let (status, _, body) = raw(&router, reuse).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid_grant"));

    let refreshed = token_form(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &refresh),
        ("client_id", &client_id),
    ]);
    let (status, _, _) = raw(&router, refreshed).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = raw(
        &router,
        token_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", &client_id),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid_grant"));

    let (status, _, body) = raw(&router, token_form(&[("grant_type", "password")])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("unsupported_grant_type"));
    let _ = std::fs::remove_file(&path);
}

async fn bearer_token(
    router: &Router,
    pool: &sqlx::SqlitePool,
    staff_id: &str,
    role: &str,
) -> String {
    insert_active_staff(pool, staff_id, role).await;
    let client_id = register_muse(router, "MUSE").await;
    let session = create_session(pool, staff_id).await.unwrap();
    let cookie = cookie_header(&session);
    let body = decision_form(&client_id, "allow", &session.csrf_token);
    let (_, headers, _) = raw(
        router,
        post_decision(Some(&cookie), "https://pallog.test", body),
    )
    .await;
    let loc = url::Url::parse(&location(&headers).unwrap()).unwrap();
    let code = loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let (_, _, body) = raw(
        router,
        token_form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("client_id", &client_id),
            ("code_verifier", VERIFIER),
        ]),
    )
    .await;
    let json: Value = serde_json::from_str(&body).unwrap();
    json["access_token"].as_str().unwrap().to_owned()
}

fn mcp_request(token: Option<&str>, origin: Option<&str>, body: &str) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("host", "pallog.test");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(origin) = origin {
        builder = builder.header("origin", origin);
    }
    builder.body(Body::from(body.to_owned())).unwrap()
}

#[tokio::test]
async fn mcp_without_token_is_401_with_resource_metadata() {
    let (router, path) = router_with_mcp().await;
    let (status, headers, _) = raw(
        &router,
        mcp_request(None, None, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let challenge = headers.get("www-authenticate").unwrap().to_str().unwrap();
    assert_eq!(
        challenge,
        r#"Bearer resource_metadata="https://pallog.test/.well-known/oauth-protected-resource""#
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn mcp_expired_token_is_401() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query("UPDATE mcp_oauth_tokens SET access_expires_at = 0")
        .execute(&pool)
        .await
        .unwrap();
    let (status, _, _) = raw(
        &router,
        mcp_request(
            Some(&token),
            None,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn mcp_foreign_origin_is_403() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let (status, _, _) = raw(
        &router,
        mcp_request(
            Some(&token),
            Some("https://evil.example"),
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let _ = std::fs::remove_file(&path);
}

async fn rpc(router: &Router, token: &str, body: &str) -> (StatusCode, Value) {
    let (status, _, text) = raw(router, mcp_request(Some(token), None, body)).await;
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn tool_call_json(id: u64, name: &str, arguments: Value) -> String {
    json!({
        "jsonrpc":"2.0", "id":id, "method":"tools/call",
        "params":{"name":name,"arguments":arguments}
    })
    .to_string()
}

/// Setup requests write their access log from a detached task. Those tasks must
/// finish before a test takes the writer lock, or they occupy pool connections.
/// Quiet means the log stopped growing and every pooled connection is back.
async fn wait_for_background_writes(pool: &sqlx::SqlitePool) {
    let mut previous = -1;
    for _ in 0..100 {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM access_logs")
            .fetch_one(pool)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        if count == previous && pool.num_idle() == pool.size() as usize {
            return;
        }
        previous = count;
    }
    panic!(
        "background writes did not settle: size={} idle={}",
        pool.size(),
        pool.num_idle()
    );
}

async fn synchronize_mcp_request_start(
    State(barrier): State<Arc<Barrier>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if request.method() == axum::http::Method::POST && request.uri().path() == "/mcp" {
        barrier.wait().await;
    }
    next.run(request).await
}

async fn seed_large_shift_request_month(pool: &sqlx::SqlitePool, count: u32) {
    let note = "長".repeat(1_800);
    for day in 1..=count {
        let date = format!("2026-04-{day:02}");
        sqlx::query(
            "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES (?, 'S-MCP', '2026-04', ?, '09:00', '12:00', ?)",
        )
        .bind(format!("R-MCP-LARGE-{day}"))
        .bind(date)
        .bind(&note)
        .execute(pool)
        .await
        .unwrap();
    }
}

async fn confirmed_shift_audit_snapshot(
    pool: &sqlx::SqlitePool,
) -> (
    Vec<(String, String, String, String, String, String, String)>,
    Vec<(String, String, String)>,
) {
    let shifts = sqlx::query_as(
        "SELECT shift_id, store_id, staff_id, shift_date, start_time, end_time, status FROM confirmed_shifts ORDER BY shift_id",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let audits = sqlx::query_as(
        "SELECT entity_id, action, actor_staff_id FROM audit_log WHERE entity_type = 'confirmed_shift' ORDER BY rowid",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    (shifts, audits)
}

async fn bulk_shift_test_context(
    second_store_timezone: &str,
) -> (Router, sqlx::SqlitePool, PathBuf, String) {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active'), ('STORE-B', '支店', ?, 'active')",
    )
    .bind(second_store_timezone)
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-MEMBER", "staff").await;
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MEMBER', 'STORE-A'), ('S-MEMBER', 'STORE-B')",
    )
    .execute(&pool)
    .await
    .unwrap();
    (router, pool, path, admin_token)
}

#[tokio::test]
async fn initialize_echoes_known_version_and_defaults_otherwise() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let (_, body) = rpc(&router, &token, r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#).await;
    assert_eq!(body["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(body["result"]["serverInfo"]["name"], "pallog-shifts");
    let (_, body) = rpc(&router, &token, r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#).await;
    assert_eq!(body["result"]["protocolVersion"], "2025-06-18");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn staff_tools_list_exposes_get_my_shifts_without_create_shift() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    )
    .await;
    let tool_names = body["result"]["tools"]
        .as_array()
        .expect("authenticated tools/list should return a tools array")
        .iter()
        .map(|tool| {
            tool["name"]
                .as_str()
                .expect("every listed MCP tool should have a name")
        })
        .collect::<Vec<_>>();

    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert!(tool_names.contains(&"get_my_shifts"));
    assert!(!tool_names.contains(&"create_shift"));
    let get_my_shifts = body["result"]["tools"]
        .as_array()
        .and_then(|tools| tools.iter().find(|tool| tool["name"] == "get_my_shifts"))
        .expect("get_my_shifts should have a schema in tools/list");
    assert_eq!(get_my_shifts["inputSchema"]["type"], "object");
    assert_eq!(get_my_shifts["inputSchema"]["required"], json!(["month"]));
    assert_eq!(
        get_my_shifts["inputSchema"]["properties"]["month"]["type"],
        "string"
    );
    assert!(
        !get_my_shifts["inputSchema"]["additionalProperties"]
            .as_bool()
            .unwrap()
    );
}

#[tokio::test]
async fn get_store_shifts_lists_schema_and_returns_empty_store_month() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-EMPTY', '空店舗', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MCP', 'STORE-EMPTY')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (list_status, list_body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":30,"method":"tools/list"}"#,
    )
    .await;
    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"get_store_shifts","arguments":{"storeId":"STORE-EMPTY","month":"2026-04"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(list_status, StatusCode::OK);
    let tool = list_body["result"]["tools"]
        .as_array()
        .and_then(|tools| tools.iter().find(|tool| tool["name"] == "get_store_shifts"))
        .expect("staff tools/list should include get_store_shifts");
    assert_eq!(tool["inputSchema"]["required"], json!(["storeId", "month"]));
    assert_eq!(
        tool["inputSchema"]["properties"]["storeId"]["type"],
        "string"
    );
    assert_eq!(tool["inputSchema"]["properties"]["month"]["type"], "string");
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(
        body["result"]["structuredContent"]["storeId"],
        "STORE-EMPTY"
    );
    assert_eq!(body["result"]["structuredContent"]["month"], "2026-04");
    assert_eq!(body["result"]["structuredContent"]["shifts"], json!([]));
    let markdown = body["result"]["content"][0]["text"]
        .as_str()
        .expect("get_store_shifts should return Markdown text");
    assert!(
        markdown.starts_with("# 2026-04 STORE-EMPTY のシフト"),
        "{markdown}"
    );
    assert!(
        markdown.contains("2026-04の確定シフトはありません。"),
        "{markdown}"
    );
}

#[tokio::test]
async fn get_store_shifts_excludes_staff_hidden_by_existing_visibility_rules() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-VISIBLE', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('S-PUBLIC', '公開スタッフ', 'staff', 'active', '2024-01-01', ''), ('S-ADMIN-ONLY', '管理限定スタッフ', 'staff', 'active', '2024-01-01', 'admin_only'), ('S-NONE', '非公開スタッフ', 'staff', 'active', '2024-01-01', 'none'), ('S-INACTIVE', '退職スタッフ', 'staff', 'inactive', '2024-01-01', ''), ('S-NONMEMBER', '非所属スタッフ', 'staff', 'active', '2024-01-01', '')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MCP', 'STORE-VISIBLE'), ('S-PUBLIC', 'STORE-VISIBLE'), ('S-ADMIN-ONLY', 'STORE-VISIBLE'), ('S-NONE', 'STORE-VISIBLE'), ('S-INACTIVE', 'STORE-VISIBLE')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-ME', 'STORE-VISIBLE', 'S-MCP', '2026-04-01', '09:00', '12:00', 'confirmed'), ('SHIFT-PUBLIC', 'STORE-VISIBLE', 'S-PUBLIC', '2026-04-01', '10:00', '13:00', 'confirmed'), ('SHIFT-ADMIN-ONLY', 'STORE-VISIBLE', 'S-ADMIN-ONLY', '2026-04-01', '11:00', '14:00', 'confirmed'), ('SHIFT-NONE', 'STORE-VISIBLE', 'S-NONE', '2026-04-01', '12:00', '15:00', 'confirmed'), ('SHIFT-INACTIVE', 'STORE-VISIBLE', 'S-INACTIVE', '2026-04-01', '13:00', '16:00', 'confirmed'), ('SHIFT-NONMEMBER', 'STORE-VISIBLE', 'S-NONMEMBER', '2026-04-01', '14:00', '17:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"get_store_shifts","arguments":{"storeId":"STORE-VISIBLE","month":"2026-04"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(
        body["result"]["structuredContent"]["storeId"],
        "STORE-VISIBLE"
    );
    let shifts = body["result"]["structuredContent"]["shifts"]
        .as_array()
        .expect("structuredContent.shifts should be an array");
    let mut staff_ids = shifts
        .iter()
        .map(|shift| shift["staffId"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    staff_ids.sort();
    assert_eq!(staff_ids, ["S-MCP", "S-PUBLIC"]);
    assert_eq!(shifts.len(), 2);

    let markdown = body["result"]["content"][0]["text"]
        .as_str()
        .expect("get_store_shifts should return Markdown text");
    assert!(markdown.contains("本店 09:00-12:00"), "{markdown}");
    assert!(markdown.contains("本店 10:00-13:00"), "{markdown}");
    for hidden_name in [
        "管理限定スタッフ",
        "非公開スタッフ",
        "退職スタッフ",
        "非所属スタッフ",
    ] {
        assert!(!markdown.contains(hidden_name), "{hidden_name}: {markdown}");
    }
}

#[tokio::test]
async fn get_store_shifts_denies_unlinked_and_inactive_stores_and_rejects_role_override() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-OWNED', '所属店', 'Asia/Tokyo', 'active'), ('STORE-UNLINKED', '未所属店', 'Asia/Tokyo', 'active'), ('STORE-INACTIVE', '停止店舗', 'Asia/Tokyo', 'inactive')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('S-OUTSIDE', '非所属スタッフ', 'staff', 'active', '2024-01-01', ''), ('S-INACTIVE-STORE', '停止店舗スタッフ', 'staff', 'active', '2024-01-01', ''), ('S-PRIVATE', '管理限定スタッフ', 'staff', 'active', '2024-01-01', 'admin_only')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MCP', 'STORE-OWNED'), ('S-MCP', 'STORE-INACTIVE'), ('S-OUTSIDE', 'STORE-UNLINKED'), ('S-INACTIVE-STORE', 'STORE-INACTIVE'), ('S-PRIVATE', 'STORE-OWNED')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-OUTSIDE', 'STORE-UNLINKED', 'S-OUTSIDE', '2026-04-01', '09:00', '12:00', 'confirmed'), ('SHIFT-INACTIVE', 'STORE-INACTIVE', 'S-INACTIVE-STORE', '2026-04-01', '10:00', '13:00', 'confirmed'), ('SHIFT-ME', 'STORE-OWNED', 'S-MCP', '2026-04-01', '11:00', '14:00', 'confirmed'), ('SHIFT-PRIVATE', 'STORE-OWNED', 'S-PRIVATE', '2026-04-01', '12:00', '15:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .unwrap();

    for (request, hidden_name) in [
        (
            r#"{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"get_store_shifts","arguments":{"storeId":"STORE-UNLINKED","month":"2026-04"}}}"#,
            "非所属スタッフ",
        ),
        (
            r#"{"jsonrpc":"2.0","id":34,"method":"tools/call","params":{"name":"get_store_shifts","arguments":{"storeId":"STORE-INACTIVE","month":"2026-04"}}}"#,
            "停止店舗スタッフ",
        ),
    ] {
        let (status, body) = rpc(&router, &token, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], true);
        assert!(body["result"]["structuredContent"].is_null());
        let content = body["result"]["content"][0]["text"]
            .as_str()
            .expect("denied store lookup should explain the error");
        assert!(!content.contains(hidden_name), "{content}");
    }

    let invalid_role = sqlx::query("UPDATE staff SET role = 'operator' WHERE staff_id = 'S-MCP'")
        .execute(&pool)
        .await;
    assert!(
        invalid_role.is_err(),
        "database role constraint should reject unknown roles"
    );
    let role: String = sqlx::query_scalar("SELECT role FROM staff WHERE staff_id = 'S-MCP'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role, "staff");

    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":35,"method":"tools/call","params":{"name":"get_store_shifts","arguments":{"storeId":"STORE-OWNED","month":"2026-04","role":"admin"}}}"#,
    )
    .await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    let (admin_status, admin_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":36,"method":"tools/call","params":{"name":"get_store_shifts","arguments":{"storeId":"STORE-INACTIVE","month":"2026-04"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true);
    assert!(body["result"]["structuredContent"].is_null());
    let content = body["result"]["content"][0]["text"]
        .as_str()
        .expect("invalid role argument should be rejected");
    assert!(content.contains("role"), "{content}");
    assert!(!content.contains("管理限定スタッフ"), "{content}");

    assert_eq!(admin_status, StatusCode::OK);
    assert_eq!(admin_body["result"]["isError"], false);
    assert_eq!(
        admin_body["result"]["structuredContent"]["shifts"][0]["staffName"],
        "停止店舗スタッフ"
    );
}

#[tokio::test]
async fn admin_tools_list_exposes_and_calls_list_stores_only_for_admin() {
    let (router, pool, path) = app_with_pool().await;
    let staff_token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active'), ('STORE-B', '駅前店', 'Asia/Tokyo', 'inactive')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (staff_list_status, staff_list_body) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":37,"method":"tools/list"}"#,
    )
    .await;
    let (admin_list_status, admin_list_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":38,"method":"tools/list"}"#,
    )
    .await;
    let (staff_call_status, staff_call_body) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":39,"method":"tools/call","params":{"name":"list_stores","arguments":{}}}"#,
    )
    .await;
    let (admin_call_status, admin_call_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"list_stores","arguments":{}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(staff_list_status, StatusCode::OK);
    assert!(
        !staff_list_body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "list_stores")
    );
    assert_eq!(admin_list_status, StatusCode::OK);
    let tool = admin_list_body["result"]["tools"]
        .as_array()
        .and_then(|tools| tools.iter().find(|tool| tool["name"] == "list_stores"))
        .expect("admin tools/list should include list_stores");
    assert_eq!(tool["inputSchema"]["type"], "object");
    assert_eq!(tool["inputSchema"]["properties"], json!({}));
    assert_eq!(tool["inputSchema"]["required"], json!([]));
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);

    assert_eq!(staff_call_status, StatusCode::OK);
    assert_eq!(staff_call_body["error"]["code"], -32602);
    assert!(staff_call_body["result"].is_null());

    assert_eq!(admin_call_status, StatusCode::OK);
    assert_eq!(admin_call_body["result"]["isError"], false);
    let stores = admin_call_body["result"]["structuredContent"]["stores"]
        .as_array()
        .expect("admin list_stores should return structuredContent.stores");
    assert_eq!(stores.len(), 2);
    assert_eq!(stores[0]["storeId"], "STORE-A");
    assert_eq!(stores[0]["name"], "本店");
    assert_eq!(stores[0]["status"], "active");
    assert_eq!(stores[1]["storeId"], "STORE-B");
    assert_eq!(stores[1]["name"], "駅前店");
    assert_eq!(stores[1]["status"], "inactive");
    let markdown = admin_call_body["result"]["content"][0]["text"]
        .as_str()
        .expect("admin list_stores should return Markdown");
    assert!(
        markdown.contains("| 店舗ID | 店舗名 | 状態 |"),
        "{markdown}"
    );
    assert!(
        markdown.contains("| STORE-A | 本店 | active |"),
        "{markdown}"
    );
    assert!(
        markdown.contains("| STORE-B | 駅前店 | inactive |"),
        "{markdown}"
    );
}

#[tokio::test]
async fn admin_get_all_store_shifts_aggregates_active_stores_only() {
    let (router, pool, path) = app_with_pool().await;
    let staff_token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-B', '駅前店', 'Asia/Tokyo', 'active'), ('STORE-Z', '倉庫', 'Asia/Tokyo', 'inactive'), ('STORE-A', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-A', '佐藤', 'staff', 'active', '2024-01-01'), ('S-B', '鈴木', 'staff', 'active', '2024-01-01'), ('S-Z', '倉庫スタッフ', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-B', 'STORE-B', 'S-B', '2026-04-02', '10:00', '14:00', 'confirmed'), ('SHIFT-Z', 'STORE-Z', 'S-Z', '2026-04-03', '08:00', '12:00', 'confirmed'), ('SHIFT-A', 'STORE-A', 'S-A', '2026-04-01', '09:00', '12:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (staff_list_status, staff_list_body) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":41,"method":"tools/list"}"#,
    )
    .await;
    let (admin_list_status, admin_list_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":42,"method":"tools/list"}"#,
    )
    .await;
    let (staff_call_status, staff_call_body) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":43,"method":"tools/call","params":{"name":"get_all_store_shifts","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let (admin_call_status, admin_call_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":44,"method":"tools/call","params":{"name":"get_all_store_shifts","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let (invalid_month_status, invalid_month_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":45,"method":"tools/call","params":{"name":"get_all_store_shifts","arguments":{"month":"2026-13"}}}"#,
    )
    .await;
    let (unknown_field_status, unknown_field_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":46,"method":"tools/call","params":{"name":"get_all_store_shifts","arguments":{"month":"2026-04","storeId":"STORE-A"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(staff_list_status, StatusCode::OK);
    assert!(
        !staff_list_body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "get_all_store_shifts")
    );
    assert_eq!(admin_list_status, StatusCode::OK);
    let tool = admin_list_body["result"]["tools"]
        .as_array()
        .and_then(|tools| {
            tools
                .iter()
                .find(|tool| tool["name"] == "get_all_store_shifts")
        })
        .expect("admin tools/list should include get_all_store_shifts");
    assert_eq!(tool["inputSchema"]["properties"]["month"]["type"], "string");
    assert_eq!(tool["inputSchema"]["required"], json!(["month"]));
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);

    assert_eq!(staff_call_status, StatusCode::OK);
    assert_eq!(staff_call_body["error"]["code"], -32602);
    assert!(staff_call_body["result"].is_null());

    assert_eq!(admin_call_status, StatusCode::OK);
    assert_eq!(admin_call_body["result"]["isError"], false);
    let result = &admin_call_body["result"]["structuredContent"];
    assert_eq!(result["month"], "2026-04");
    let stores = result["stores"]
        .as_array()
        .expect("get_all_store_shifts should return structuredContent.stores");
    assert_eq!(stores.len(), 2);
    assert_eq!(stores[0]["storeId"], "STORE-A");
    assert_eq!(stores[0]["storeName"], "本店");
    assert_eq!(stores[0]["shifts"][0]["staffName"], "佐藤");
    assert_eq!(stores[0]["shifts"][0]["startTime"], "09:00");
    assert_eq!(stores[1]["storeId"], "STORE-B");
    assert_eq!(stores[1]["storeName"], "駅前店");
    assert_eq!(stores[1]["shifts"][0]["staffName"], "鈴木");
    assert_eq!(stores[1]["shifts"][0]["startTime"], "10:00");
    let markdown = admin_call_body["result"]["content"][0]["text"]
        .as_str()
        .expect("get_all_store_shifts should return Markdown");
    assert!(
        markdown.starts_with("# 2026-04 全店舗・全員のシフト"),
        "{markdown}"
    );
    assert!(markdown.contains("本店 09:00-12:00"), "{markdown}");
    assert!(markdown.contains("駅前店 10:00-14:00"), "{markdown}");
    assert!(
        !markdown.contains("倉庫"),
        "inactive store leaked: {markdown}"
    );
    assert!(!admin_call_body.to_string().contains("STORE-Z"));

    assert_eq!(invalid_month_status, StatusCode::OK);
    assert_eq!(invalid_month_body["result"]["isError"], true);
    assert!(invalid_month_body["result"]["structuredContent"].is_null());
    assert_eq!(unknown_field_status, StatusCode::OK);
    assert_eq!(unknown_field_body["result"]["isError"], true);
    assert!(unknown_field_body["result"]["structuredContent"].is_null());
}

#[tokio::test]
async fn admin_get_all_store_shifts_returns_no_partial_content_on_invalid_shift_data() {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active'), ('STORE-B', '駅前店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-A', '佐藤', 'staff', 'active', '2024-01-01'), ('S-B', '鈴木', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-A', 'STORE-A', 'S-A', '2026-04-01', '09:00', '12:00', 'confirmed'), ('SHIFT-B', 'STORE-B', 'S-B', '2026-04-0A', '10:00', '14:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":47,"method":"tools/call","params":{"name":"get_all_store_shifts","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true);
    assert!(body["result"]["structuredContent"].is_null());
    let text = body["result"]["content"][0]["text"]
        .as_str()
        .expect("failed aggregate should return an error message");
    assert!(text.contains("シフト日付が正しくありません"), "{text}");
    assert!(
        !text.contains("本店 09:00-12:00"),
        "partial result leaked: {text}"
    );
}

#[tokio::test]
async fn admin_get_all_shift_requests_is_admin_only_and_renders_handler_staff_name() {
    let (router, pool, path) = app_with_pool().await;
    let staff_token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('S-REQ', '希望スタッフ', 'staff', 'active', '2024-01-01', 'admin_only'), ('S-PRIVATE', '非公開スタッフ', 'staff', 'active', '2024-01-01', 'none'), ('S-INACTIVE', '退職スタッフ', 'staff', 'inactive', '2024-01-01', '')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-REQ', 'S-REQ', '2026-04', '2026-04-02', '09:00', '17:00', '希望|確認'), ('R-PRIVATE', 'S-PRIVATE', '2026-04', '2026-04-03', '', '', '終日可'), ('R-INACTIVE', 'S-INACTIVE', '2026-04', '2026-04-04', '10:00', '12:00', 'inactive')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let requests_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shift_requests")
        .fetch_one(&pool)
        .await
        .unwrap();

    let (staff_list_status, staff_list_body) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":48,"method":"tools/list"}"#,
    )
    .await;
    let (admin_list_status, admin_list_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":49,"method":"tools/list"}"#,
    )
    .await;
    let (staff_call_status, staff_call_body) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"get_all_shift_requests","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let (admin_call_status, admin_call_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":51,"method":"tools/call","params":{"name":"get_all_shift_requests","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let (empty_status, empty_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":52,"method":"tools/call","params":{"name":"get_all_shift_requests","arguments":{"month":"2026-05"}}}"#,
    )
    .await;
    let (invalid_status, invalid_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":53,"method":"tools/call","params":{"name":"get_all_shift_requests","arguments":{"month":"2026-13"}}}"#,
    )
    .await;
    let (unknown_status, unknown_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":54,"method":"tools/call","params":{"name":"get_all_shift_requests","arguments":{"month":"2026-04","staffId":"S-REQ"}}}"#,
    )
    .await;
    let requests_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shift_requests")
        .fetch_one(&pool)
        .await
        .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(staff_list_status, StatusCode::OK);
    assert!(
        !staff_list_body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "get_all_shift_requests")
    );
    assert_eq!(admin_list_status, StatusCode::OK);
    let tool = admin_list_body["result"]["tools"]
        .as_array()
        .and_then(|tools| {
            tools
                .iter()
                .find(|tool| tool["name"] == "get_all_shift_requests")
        })
        .expect("admin tools/list should include get_all_shift_requests");
    assert_eq!(tool["inputSchema"]["type"], "object");
    assert_eq!(tool["inputSchema"]["properties"]["month"]["type"], "string");
    assert_eq!(tool["inputSchema"]["required"], json!(["month"]));
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);

    assert_eq!(staff_call_status, StatusCode::OK);
    assert_eq!(staff_call_body["error"]["code"], -32602);
    assert!(staff_call_body["result"].is_null());

    assert_eq!(admin_call_status, StatusCode::OK);
    assert_eq!(admin_call_body["result"]["isError"], false);
    let result = &admin_call_body["result"]["structuredContent"];
    assert_eq!(result["month"], "2026-04");
    let requests = result["requests"]
        .as_array()
        .expect("get_all_shift_requests should return handler rows");
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["staffId"], "S-REQ");
    assert_eq!(requests[0]["staffName"], "希望スタッフ");
    assert_eq!(requests[0]["date"], "2026-04-02");
    assert_eq!(requests[1]["staffName"], "非公開スタッフ");
    assert!(!admin_call_body.to_string().contains("退職スタッフ"));
    let markdown = admin_call_body["result"]["content"][0]["text"]
        .as_str()
        .expect("get_all_shift_requests should return Markdown");
    assert!(
        markdown.contains("## 2026-04 の全員の希望シフト"),
        "{markdown}"
    );
    assert!(markdown.contains("希望スタッフ"), "{markdown}");
    assert!(markdown.contains("09:00-17:00"), "{markdown}");
    assert!(markdown.contains("希望\\|確認"), "{markdown}");

    assert_eq!(empty_status, StatusCode::OK);
    assert_eq!(empty_body["result"]["isError"], false);
    assert_eq!(
        empty_body["result"]["structuredContent"]["requests"],
        json!([])
    );
    assert!(
        empty_body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("希望シフトの登録はありません。")
    );
    assert_eq!(invalid_status, StatusCode::OK);
    assert_eq!(invalid_body["result"]["isError"], true);
    assert!(invalid_body["result"]["structuredContent"].is_null());
    assert_eq!(unknown_status, StatusCode::OK);
    assert_eq!(unknown_body["result"]["isError"], true);
    assert!(unknown_body["result"]["structuredContent"].is_null());
    assert_eq!(requests_after, requests_before);
}

#[tokio::test]
async fn admin_get_shift_adjustment_candidates_is_admin_only_and_store_scoped() {
    let (router, pool, path) = app_with_pool().await;
    let staff_token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active'), ('STORE-B', '駅前店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('S-CANDIDATE', '候補スタッフ', 'staff', 'active', '2024-01-01', '')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-CANDIDATE', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-CANDIDATE', 'S-CANDIDATE', '2026-04', '2026-04-02', '09:00', '13:00', '')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-A1', 'STORE-A', 'S-CANDIDATE', '2026-04-02', '09:00', '13:00', 'confirmed'), ('SHIFT-A2', 'STORE-A', 'S-CANDIDATE', '2026-04-03', '09:00', '13:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let requests_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shift_requests")
        .fetch_one(&pool)
        .await
        .unwrap();
    let shifts_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .unwrap();

    let (staff_list_status, staff_list_body) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":55,"method":"tools/list"}"#,
    )
    .await;
    let (admin_list_status, admin_list_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":56,"method":"tools/list"}"#,
    )
    .await;
    let (staff_call_status, staff_call_body) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":57,"method":"tools/call","params":{"name":"get_shift_adjustment_candidates","arguments":{"storeId":"STORE-A","month":"2026-04"}}}"#,
    )
    .await;
    let (admin_call_status, admin_call_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":58,"method":"tools/call","params":{"name":"get_shift_adjustment_candidates","arguments":{"storeId":"STORE-A","month":"2026-04"}}}"#,
    )
    .await;
    let (empty_status, empty_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":59,"method":"tools/call","params":{"name":"get_shift_adjustment_candidates","arguments":{"storeId":"STORE-B","month":"2026-04"}}}"#,
    )
    .await;
    let (invalid_month_status, invalid_month_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":60,"method":"tools/call","params":{"name":"get_shift_adjustment_candidates","arguments":{"storeId":"STORE-A","month":"2026-13"}}}"#,
    )
    .await;
    let (empty_store_status, empty_store_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":61,"method":"tools/call","params":{"name":"get_shift_adjustment_candidates","arguments":{"storeId":" ","month":"2026-04"}}}"#,
    )
    .await;
    let (unknown_field_status, unknown_field_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":62,"method":"tools/call","params":{"name":"get_shift_adjustment_candidates","arguments":{"storeId":"STORE-A","month":"2026-04","staffId":"S-CANDIDATE"}}}"#,
    )
    .await;
    let (missing_store_status, missing_store_body) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":63,"method":"tools/call","params":{"name":"get_shift_adjustment_candidates","arguments":{"storeId":"MISSING","month":"2026-04"}}}"#,
    )
    .await;
    let requests_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shift_requests")
        .fetch_one(&pool)
        .await
        .unwrap();
    let shifts_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(staff_list_status, StatusCode::OK);
    assert!(
        !staff_list_body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "get_shift_adjustment_candidates")
    );
    assert_eq!(admin_list_status, StatusCode::OK);
    let tool = admin_list_body["result"]["tools"]
        .as_array()
        .and_then(|tools| {
            tools
                .iter()
                .find(|tool| tool["name"] == "get_shift_adjustment_candidates")
        })
        .expect("admin tools/list should include get_shift_adjustment_candidates");
    assert_eq!(tool["inputSchema"]["type"], "object");
    assert_eq!(
        tool["inputSchema"]["properties"]["storeId"]["type"],
        "string"
    );
    assert_eq!(tool["inputSchema"]["properties"]["month"]["type"], "string");
    assert_eq!(tool["inputSchema"]["required"], json!(["storeId", "month"]));
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);

    assert_eq!(staff_call_status, StatusCode::OK);
    assert_eq!(staff_call_body["error"]["code"], -32602);
    assert!(staff_call_body["result"].is_null());
    assert_eq!(admin_call_status, StatusCode::OK);
    assert_eq!(admin_call_body["result"]["isError"], false);
    let candidates = admin_call_body["result"]["structuredContent"]
        .as_array()
        .expect("adjustment handler JSON should be structured content");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0]["storeId"], "STORE-A");
    assert_eq!(candidates[0]["staffId"], "S-CANDIDATE");
    assert_eq!(candidates[0]["staffName"], "候補スタッフ");
    assert_eq!(candidates[0]["differenceDays"], 1);
    let candidate_text = admin_call_body["result"]["content"][0]["text"]
        .as_str()
        .expect("candidate tool should return text");
    assert!(candidate_text.starts_with("- {"), "{candidate_text}");
    let serialized_candidate: Value =
        serde_json::from_str(candidate_text.trim_start_matches("- ")).unwrap();
    assert_eq!(serialized_candidate["storeId"], "STORE-A");
    assert_eq!(serialized_candidate["staffId"], "S-CANDIDATE");

    assert_eq!(empty_status, StatusCode::OK);
    assert_eq!(empty_body["result"]["isError"], false);
    assert_eq!(empty_body["result"]["structuredContent"], json!([]));
    assert_eq!(
        empty_body["result"]["content"][0]["text"],
        "調整が必要な日はありません。"
    );
    for (status, body) in [
        (invalid_month_status, invalid_month_body),
        (empty_store_status, empty_store_body),
        (unknown_field_status, unknown_field_body),
        (missing_store_status, missing_store_body),
    ] {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], true);
        assert!(body["result"]["structuredContent"].is_null());
    }
    assert_eq!(requests_after, requests_before);
    assert_eq!(shifts_after, shifts_before);
}

#[tokio::test]
async fn get_my_shifts_calls_the_existing_handler_for_the_authenticated_staff() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_my_shifts","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(body["result"]["structuredContent"]["month"], "2026-04");
    assert_eq!(body["result"]["structuredContent"]["shifts"], json!([]));
}

#[tokio::test]
async fn get_my_shifts_returns_store_and_time_in_markdown_and_structured_content() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-MCP', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-MCP', 'STORE-MCP', 'S-MCP', '2026-04-01', '09:00', '15:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_my_shifts","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    let markdown = body["result"]["content"][0]["text"]
        .as_str()
        .expect("get_my_shifts should return Markdown text");
    assert!(
        markdown.contains("| スタッフ | 4/1(水) | 合計 |"),
        "{markdown}"
    );
    assert!(markdown.contains("本店 09:00-15:00"), "{markdown}");
    assert!(markdown.contains("6時間"), "{markdown}");

    let shifts = body["result"]["structuredContent"]["shifts"]
        .as_array()
        .expect("structuredContent.shifts should be an array");
    assert_eq!(shifts.len(), 1);
    assert_eq!(body["result"]["structuredContent"]["month"], "2026-04");
    assert_eq!(shifts[0]["staffId"], "S-MCP");
    assert_eq!(shifts[0]["staffName"], "Web Staff");
    assert_eq!(shifts[0]["storeName"], "本店");
    assert_eq!(shifts[0]["date"], "2026-04-01");
    assert_eq!(shifts[0]["startTime"], "09:00");
    assert_eq!(shifts[0]["endTime"], "15:00");
}

#[tokio::test]
async fn get_my_shifts_is_scoped_to_the_bearer_token_staff() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-OTHER', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-MCP', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-ME', 'STORE-MCP', 'S-MCP', '2026-04-01', '09:00', '15:00', 'confirmed'), ('SHIFT-OTHER', 'STORE-MCP', 'S-OTHER', '2026-04-01', '10:00', '18:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_my_shifts","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    let shifts = body["result"]["structuredContent"]["shifts"]
        .as_array()
        .expect("structuredContent.shifts should be an array");
    assert_eq!(shifts.len(), 1);
    assert_eq!(shifts[0]["staffId"], "S-MCP");
    assert!(
        !body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Other Staff")
    );
}

#[tokio::test]
async fn get_my_shifts_rejects_caller_supplied_staff_id() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_my_shifts","arguments":{"month":"2026-04","staff_id":"S-OTHER"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true);
    let message = body["result"]["content"][0]["text"]
        .as_str()
        .expect("invalid-input result should include an explanation");
    assert!(message.contains("staff_id"), "{message}");
    assert!(body["result"]["structuredContent"].is_null());
}

#[tokio::test]
async fn expired_token_cannot_call_get_my_shifts() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query("UPDATE mcp_oauth_tokens SET access_expires_at = 0")
        .execute(&pool)
        .await
        .unwrap();

    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_my_shifts","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");
}

#[tokio::test]
async fn invalid_expired_and_malformed_tokens_do_not_disclose_admin_data() {
    // Arrange
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    insert_active_staff(&pool, "S-PRIVATE-T17", "staff").await;
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('REQ-PRIVATE-T17', 'S-PRIVATE-T17', '2026-04', '2026-04-06', '09:00', '17:00', 'T17-PRIVATE-NOTE', NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("UPDATE mcp_oauth_tokens SET access_expires_at = 0 WHERE staff_id = 'S-ADMIN'")
        .execute(&pool)
        .await
        .unwrap();
    let unknown_token = "a".repeat(64);
    let request = tool_call_json(225, "get_all_shift_requests", json!({"month":"2026-04"}));

    // Act
    let mut responses = Vec::new();
    for (case, token) in [
        ("malformed", "not-a-token"),
        ("unknown", unknown_token.as_str()),
        ("expired", admin_token.as_str()),
    ] {
        let (status, _, body) = raw(&router, mcp_request(Some(token), None, &request)).await;
        responses.push((case, status, body));
    }

    // Assert
    let _ = std::fs::remove_file(&path);
    for (case, status, body) in responses {
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}: {body}");
        let error: Value =
            serde_json::from_str(&body).expect("unauthorized response should be JSON");
        assert_eq!(error["error"], "invalid_token", "{case}: {body}");
        for private_marker in ["S-PRIVATE-T17", "REQ-PRIVATE-T17", "T17-PRIVATE-NOTE"] {
            assert!(
                !body.contains(private_marker),
                "{case} leaked {private_marker}: {body}"
            );
        }
        assert!(!body.contains("structuredContent"), "{case}: {body}");
    }
}

#[tokio::test]
async fn get_my_shift_requests_returns_only_the_authenticated_staff_requests() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-OTHER', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let own_note = "棚卸し | 補足\n週末希望";
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('REQ-ME', 'S-MCP', '2026-04', '2026-04-01', '10:00', '14:00', ?, NULL), ('REQ-ME-ALL-DAY', 'S-MCP', '2026-04', '2026-04-02', '', '', '', NULL), ('REQ-OTHER', 'S-OTHER', '2026-04', '2026-04-01', '09:00', '17:00', '他人の希望', NULL)",
    )
    .bind(own_note)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('REQ-ME', 1, '15:00', '17:00', NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (list_status, list_body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#,
    )
    .await;
    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_my_shift_requests","arguments":{"month":"2026-04"}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(list_status, StatusCode::OK);
    let tool = list_body["result"]["tools"]
        .as_array()
        .and_then(|tools| {
            tools
                .iter()
                .find(|tool| tool["name"] == "get_my_shift_requests")
        })
        .expect("staff tools/list should include get_my_shift_requests");
    assert_eq!(tool["inputSchema"]["required"], json!(["month"]));
    assert_eq!(tool["inputSchema"]["properties"]["month"]["type"], "string");
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    let markdown = body["result"]["content"][0]["text"]
        .as_str()
        .expect("request lookup should return Markdown text");
    assert!(
        markdown.contains("| 日付 | スタッフ | 希望時間 | メモ |"),
        "{markdown}"
    );
    assert!(markdown.contains("自分"), "{markdown}");
    assert!(markdown.contains("2026-04-01"), "{markdown}");
    assert!(markdown.contains("10:00-14:00"), "{markdown}");
    assert!(markdown.contains("15:00-17:00"), "{markdown}");
    assert!(markdown.contains("棚卸し \\| 補足 週末希望"), "{markdown}");
    assert!(markdown.contains("終日可"), "{markdown}");
    assert!(!markdown.contains("Other Staff"), "{markdown}");
    assert!(!markdown.contains("他人の希望"), "{markdown}");

    let requests = body["result"]["structuredContent"]["requests"]
        .as_array()
        .expect("structuredContent.requests should be an array");
    assert_eq!(body["result"]["structuredContent"]["month"], "2026-04");
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["staffId"], "S-MCP");
    assert_eq!(requests[0]["date"], "2026-04-01");
    assert_eq!(requests[0]["preferredStoreId"], Value::Null);
    assert_eq!(requests[0]["additionalIntervals"][0]["ordinal"], 1);
    assert_eq!(
        requests[0]["additionalIntervals"][0]["preferredStart"],
        "15:00"
    );
    assert_eq!(
        requests[0]["additionalIntervals"][0]["preferredEnd"],
        "17:00"
    );
    assert_eq!(
        requests[0]["additionalIntervals"][0]["preferredStoreId"],
        Value::Null
    );
    assert_eq!(requests[1]["date"], "2026-04-02");
    assert!(requests.iter().all(|request| request["staffId"] == "S-MCP"));
}

#[tokio::test]
async fn save_my_shift_requests_saves_one_request_for_the_authenticated_staff() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;

    let (list_status, list_body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/list"}"#,
    )
    .await;
    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"save_my_shift_requests","arguments":{"month":"2026-04","entries":[{"date":"2026-04-03","preferredStart":"09:30","preferredEnd":"14:00","note":"初回希望"}]}}}"#,
    )
    .await;
    let persisted = sqlx::query_as::<_, (String, String, String, String, String, String)>(
        "SELECT staff_id, target_month, request_date, preferred_start, preferred_end, note FROM shift_requests WHERE staff_id = 'S-MCP' AND target_month = '2026-04' ORDER BY request_date",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(list_status, StatusCode::OK);
    let tool = list_body["result"]["tools"]
        .as_array()
        .and_then(|tools| {
            tools
                .iter()
                .find(|tool| tool["name"] == "save_my_shift_requests")
        })
        .expect("staff tools/list should include save_my_shift_requests");
    assert_eq!(tool["inputSchema"]["required"], json!(["month", "entries"]));
    assert_eq!(tool["inputSchema"]["properties"]["entries"]["minItems"], 1);
    assert_eq!(tool["inputSchema"]["properties"]["entries"]["maxItems"], 31);
    assert_eq!(
        tool["inputSchema"]["properties"]["entries"]["items"]["additionalProperties"],
        false
    );

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(body["result"]["structuredContent"]["month"], "2026-04");
    assert_eq!(body["result"]["structuredContent"]["savedCount"], 1);
    assert_eq!(
        body["result"]["structuredContent"]["requests"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("1件を保存しました。")
    );
    assert_eq!(
        persisted,
        vec![(
            "S-MCP".to_owned(),
            "2026-04".to_owned(),
            "2026-04-03".to_owned(),
            "09:30".to_owned(),
            "14:00".to_owned(),
            "初回希望".to_owned(),
        )]
    );
}

#[tokio::test]
async fn save_my_shift_requests_round_trips_ordered_additional_intervals() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', 'A店', 'Asia/Tokyo', 'active'), ('STORE-B', 'B店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MCP', 'STORE-A'), ('S-MCP', 'STORE-B')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (list_status, list_body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":31,"method":"tools/list"}"#,
    )
    .await;
    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"save_my_shift_requests","arguments":{"month":"2026-04","entries":[{"date":"2026-04-03","preferredStart":"09:00","preferredEnd":"12:00","preferredStoreId":"STORE-A","additionalIntervals":[{"preferredStart":"13:00","preferredEnd":"15:00","preferredStoreId":"STORE-B"},{"preferredStart":"16:00","preferredEnd":"18:00"}]}]}}}"#,
    )
    .await;
    let persisted = sqlx::query_as::<_, (i64, String, String, Option<String>)>(
        "SELECT interval.ordinal, interval.preferred_start, interval.preferred_end, interval.preferred_store_id FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id WHERE request.staff_id = 'S-MCP' AND request.target_month = '2026-04' AND request.request_date = '2026-04-03' ORDER BY interval.ordinal",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(list_status, StatusCode::OK);
    let tool = list_body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "save_my_shift_requests")
        .unwrap();
    let additional_schema =
        &tool["inputSchema"]["properties"]["entries"]["items"]["properties"]["additionalIntervals"];
    assert_eq!(additional_schema["type"], "array");
    assert_eq!(additional_schema["items"]["additionalProperties"], false);
    assert_eq!(
        additional_schema["items"]["properties"]["preferredStoreId"]["type"],
        json!(["string", "null"])
    );
    assert_eq!(
        additional_schema["items"]["required"],
        json!(["preferredStart", "preferredEnd"])
    );

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    let requests = body["result"]["structuredContent"]["requests"]
        .as_array()
        .unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["preferredStart"], "09:00");
    assert_eq!(requests[0]["preferredEnd"], "12:00");
    assert_eq!(
        requests[0]["additionalIntervals"].as_array().unwrap().len(),
        2
    );
    assert_eq!(requests[0]["additionalIntervals"][0]["ordinal"], 1);
    assert_eq!(
        requests[0]["additionalIntervals"][0]["preferredStart"],
        "13:00"
    );
    assert_eq!(
        requests[0]["additionalIntervals"][0]["preferredStoreId"],
        "STORE-B"
    );
    assert_eq!(requests[0]["additionalIntervals"][1]["ordinal"], 2);
    assert_eq!(
        requests[0]["additionalIntervals"][1]["preferredStart"],
        "16:00"
    );
    assert_eq!(
        persisted,
        vec![
            (
                1,
                "13:00".to_owned(),
                "15:00".to_owned(),
                Some("STORE-B".to_owned())
            ),
            (2, "16:00".to_owned(), "18:00".to_owned(), None),
        ]
    );
}

#[tokio::test]
async fn mcp_save_merges_one_day_and_preserves_other_days() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', 'A店', 'Asia/Tokyo', 'active'), ('STORE-B', 'B店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MCP', 'STORE-A'), ('S-MCP', 'STORE-B')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('REQ-UPDATE', 'S-MCP', '2026-04', '2026-04-03', '09:30', '12:00', '更新前', 'STORE-A'), ('REQ-PRESERVE', 'S-MCP', '2026-04', '2026-04-20', '14:00', '18:00', '別日の希望', 'STORE-B')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('REQ-PRESERVE', 1, '19:00', '21:00', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"save_my_shift_requests","arguments":{"month":"2026-04","entries":[{"date":"2026-04-03","preferredStart":"10:00","preferredEnd":"14:00","note":"更新後","preferredStoreId":"STORE-A"}]}}}"#,
    )
    .await;
    let persisted = sqlx::query_as::<_, (String, String, String, String, Option<String>)>(
        "SELECT request_date, preferred_start, preferred_end, note, preferred_store_id FROM shift_requests WHERE staff_id = 'S-MCP' AND target_month = '2026-04' ORDER BY request_date",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let preserved_intervals = sqlx::query_as::<_, (i64, String, String, Option<String>)>(
        "SELECT interval.ordinal, interval.preferred_start, interval.preferred_end, interval.preferred_store_id FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id WHERE request.staff_id = 'S-MCP' AND request.request_date = '2026-04-20' ORDER BY interval.ordinal",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(body["result"]["structuredContent"]["savedCount"], 2);
    assert_eq!(
        body["result"]["structuredContent"]["requests"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("2件を保存しました。")
    );
    assert_eq!(
        persisted,
        vec![
            (
                "2026-04-03".to_owned(),
                "10:00".to_owned(),
                "14:00".to_owned(),
                "更新後".to_owned(),
                Some("STORE-A".to_owned()),
            ),
            (
                "2026-04-20".to_owned(),
                "14:00".to_owned(),
                "18:00".to_owned(),
                "別日の希望".to_owned(),
                Some("STORE-B".to_owned()),
            ),
        ]
    );
    assert_eq!(
        preserved_intervals,
        vec![(
            1,
            "19:00".to_owned(),
            "21:00".to_owned(),
            Some("STORE-A".to_owned())
        )]
    );
}

#[tokio::test]
async fn concurrent_mcp_partial_saves_do_not_lose_month_entries() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-MCP-EXISTING', 'S-MCP', '2026-04', '2026-04-01', '08:00', '11:00', 'existing')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end) VALUES ('R-MCP-EXISTING', 1, '18:00', '20:00')",
    )
    .execute(&pool)
    .await
    .unwrap();
    wait_for_background_writes(&pool).await;
    let blocker = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let request_barrier = Arc::new(Barrier::new(3));
    let gated_router = router.layer(from_fn_with_state(
        request_barrier.clone(),
        synchronize_mcp_request_start,
    ));
    let first_router = gated_router.clone();
    let first_token = token.clone();
    let first_body = tool_call_json(
        41,
        "save_my_shift_requests",
        json!({
            "month":"2026-04",
            "entries":[{"date":"2026-04-03","preferredStart":"09:00","preferredEnd":"12:00","note":"first"}]
        }),
    );
    let second_router = gated_router;
    let second_token = token.clone();
    let second_body = tool_call_json(
        42,
        "save_my_shift_requests",
        json!({
            "month":"2026-04",
            "entries":[{"date":"2026-04-04","preferredStart":"13:00","preferredEnd":"16:00","note":"second"}]
        }),
    );

    let first_task =
        tokio::spawn(async move { rpc(&first_router, &first_token, &first_body).await });
    let second_task =
        tokio::spawn(async move { rpc(&second_router, &second_token, &second_body).await });
    // The blocker and these two held connections leave exactly two pool slots for the requests.
    let first_held_connection = pool.acquire().await.unwrap();
    let second_held_connection = pool.acquire().await.unwrap();
    request_barrier.wait().await;
    let both_requests_hold_connections =
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while pool.size() < 5 || pool.num_idle() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
    assert!(
        both_requests_hold_connections,
        "both in-flight requests should hold database connections while the writer lock is held"
    );
    assert!(!first_task.is_finished());
    assert!(!second_task.is_finished());
    drop(first_held_connection);
    drop(second_held_connection);
    blocker.rollback().await.unwrap();
    let first = first_task.await.unwrap();
    let second = second_task.await.unwrap();
    let requests = sqlx::query_as::<_, (String, String, String)>(
        "SELECT request_date, preferred_start, note FROM shift_requests WHERE staff_id = 'S-MCP' AND target_month = '2026-04' ORDER BY request_date",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let existing_intervals = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT ordinal, preferred_start, preferred_end FROM shift_request_intervals WHERE request_id = 'R-MCP-EXISTING' ORDER BY ordinal",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(first.0, StatusCode::OK, "first save response: {}", first.1);
    assert_eq!(
        second.0,
        StatusCode::OK,
        "second save response: {}",
        second.1
    );
    assert_eq!(
        first.1["result"]["isError"], false,
        "first save: {}",
        first.1
    );
    assert_eq!(
        second.1["result"]["isError"], false,
        "second save: {}",
        second.1
    );
    assert_eq!(
        requests,
        vec![
            (
                "2026-04-01".to_owned(),
                "08:00".to_owned(),
                "existing".to_owned()
            ),
            (
                "2026-04-03".to_owned(),
                "09:00".to_owned(),
                "first".to_owned()
            ),
            (
                "2026-04-04".to_owned(),
                "13:00".to_owned(),
                "second".to_owned()
            ),
        ]
    );
    assert_eq!(
        existing_intervals,
        vec![(1, "18:00".to_owned(), "20:00".to_owned())]
    );
}

#[tokio::test]
async fn save_my_shift_requests_reports_success_when_month_refresh_is_too_large() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    seed_large_shift_request_month(&pool, 14).await;

    let (status, body) = rpc(
        &router,
        &token,
        &tool_call_json(
            51,
            "save_my_shift_requests",
            json!({
                "month":"2026-04",
                "entries":[{"date":"2026-04-15","preferredStart":"10:00","preferredEnd":"14:00","note":"追加"}]
            }),
        ),
    )
    .await;
    let month_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM shift_requests WHERE staff_id = 'S-MCP' AND target_month = '2026-04'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(body["result"]["structuredContent"]["savedCount"], 15);
    assert_eq!(body["result"]["structuredContent"]["requests"], Value::Null);
    assert_eq!(
        body["result"]["structuredContent"]["refreshError"],
        "一覧を再取得できませんでした"
    );
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("保存は完了しましたが、一覧を再取得できませんでした")
    );
    assert_eq!(month_count, 15);
}

#[tokio::test]
async fn concurrent_mcp_save_and_delete_preserve_different_dates() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-MCP-DELETE', 'S-MCP', '2026-04', '2026-04-01', '08:00', '11:00', 'delete'), ('R-MCP-PRESERVE', 'S-MCP', '2026-04', '2026-04-02', '12:00', '15:00', 'preserve')",
    )
    .execute(&pool)
    .await
    .unwrap();
    wait_for_background_writes(&pool).await;
    let blocker = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let request_barrier = Arc::new(Barrier::new(3));
    let gated_router = router.layer(from_fn_with_state(
        request_barrier.clone(),
        synchronize_mcp_request_start,
    ));
    let save_router = gated_router.clone();
    let save_token = token.clone();
    let save_body = tool_call_json(
        53,
        "save_my_shift_requests",
        json!({
            "month":"2026-04",
            "entries":[{"date":"2026-04-03","preferredStart":"16:00","preferredEnd":"19:00","note":"save"}]
        }),
    );
    let delete_router = gated_router;
    let delete_token = token;
    let delete_body = tool_call_json(
        54,
        "delete_my_shift_requests",
        json!({"month":"2026-04","dates":["2026-04-01"]}),
    );
    let save_task = tokio::spawn(async move { rpc(&save_router, &save_token, &save_body).await });
    let delete_task =
        tokio::spawn(async move { rpc(&delete_router, &delete_token, &delete_body).await });
    // The blocker and these two held connections leave exactly two pool slots for the requests.
    let first_held_connection = pool.acquire().await.unwrap();
    let second_held_connection = pool.acquire().await.unwrap();
    request_barrier.wait().await;
    let both_requests_hold_connections =
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while pool.size() < 5 || pool.num_idle() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
    assert!(
        both_requests_hold_connections,
        "both in-flight requests should hold database connections while the writer lock is held"
    );
    assert!(!save_task.is_finished());
    assert!(!delete_task.is_finished());
    drop(first_held_connection);
    drop(second_held_connection);
    blocker.rollback().await.unwrap();

    let save = save_task.await.unwrap();
    let delete = delete_task.await.unwrap();
    let dates = sqlx::query_scalar::<_, String>(
        "SELECT request_date FROM shift_requests WHERE staff_id = 'S-MCP' AND target_month = '2026-04' ORDER BY request_date",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(save.0, StatusCode::OK, "save response: {}", save.1);
    assert_eq!(delete.0, StatusCode::OK, "delete response: {}", delete.1);
    assert_eq!(save.1["result"]["isError"], false, "{}", save.1);
    assert_eq!(delete.1["result"]["isError"], false, "{}", delete.1);
    assert_eq!(delete.1["result"]["structuredContent"]["deletedCount"], 1);
    assert_eq!(
        dates,
        vec!["2026-04-02".to_owned(), "2026-04-03".to_owned()]
    );
}

#[tokio::test]
async fn delete_my_shift_requests_reports_success_when_month_refresh_is_too_large() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    seed_large_shift_request_month(&pool, 14).await;

    let (status, body) = rpc(
        &router,
        &token,
        &tool_call_json(
            52,
            "delete_my_shift_requests",
            json!({"month":"2026-04","dates":["2026-04-14"]}),
        ),
    )
    .await;
    let month_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM shift_requests WHERE staff_id = 'S-MCP' AND target_month = '2026-04'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(body["result"]["structuredContent"]["deletedCount"], 1);
    assert_eq!(body["result"]["structuredContent"]["requests"], Value::Null);
    assert_eq!(
        body["result"]["structuredContent"]["refreshError"],
        "一覧を再取得できませんでした"
    );
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("削除は完了しましたが、一覧を再取得できませんでした")
    );
    assert_eq!(month_count, 13);
}

#[tokio::test]
async fn save_my_shift_requests_keeps_legacy_single_store_default() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-ONLY', '所属店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MCP', 'STORE-ONLY')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"save_my_shift_requests","arguments":{"month":"2026-04","entries":[{"date":"2026-04-03","preferredStart":"09:00","preferredEnd":"12:00"}]}}}"#,
    )
    .await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(
        body["result"]["structuredContent"]["requests"][0]["preferredStoreId"],
        "STORE-ONLY"
    );
}

#[tokio::test]
async fn delete_my_shift_requests_removes_only_requested_dates_and_missing_date_is_noop() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-OTHER', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('REQ-DELETE-OWN-1', 'S-MCP', '2026-04', '2026-04-01', '09:00', '12:00', '削除対象', NULL), ('REQ-DELETE-OWN-2', 'S-MCP', '2026-04', '2026-04-02', '13:00', '17:00', '残す希望', NULL), ('REQ-DELETE-OTHER', 'S-OTHER', '2026-04', '2026-04-01', '10:00', '18:00', '他人の希望', NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('REQ-DELETE-OWN-2', 1, '18:00', '20:00', NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (list_status, list_body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/list"}"#,
    )
    .await;
    let (delete_status, delete_body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"delete_my_shift_requests","arguments":{"month":"2026-04","dates":["2026-04-01"]}}}"#,
    )
    .await;
    let rows_after_delete = sqlx::query_as::<_, (String, String, String, String, String)>(
        "SELECT staff_id, request_date, preferred_start, preferred_end, note FROM shift_requests WHERE target_month = '2026-04' ORDER BY staff_id, request_date",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let intervals_after_delete = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT interval.ordinal, interval.preferred_start, interval.preferred_end FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id WHERE request.staff_id = 'S-MCP' AND request.request_date = '2026-04-02' ORDER BY interval.ordinal",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let (missing_status, missing_body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"delete_my_shift_requests","arguments":{"month":"2026-04","dates":["2026-04-02","2026-04-15"]}}}"#,
    )
    .await;
    let rows_before_missing = sqlx::query_as::<_, (String, String, String, String, String)>(
        "SELECT staff_id, request_date, preferred_start, preferred_end, note FROM shift_requests WHERE target_month = '2026-04' ORDER BY staff_id, request_date",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(list_status, StatusCode::OK);
    let tool = list_body["result"]["tools"]
        .as_array()
        .and_then(|tools| {
            tools
                .iter()
                .find(|tool| tool["name"] == "delete_my_shift_requests")
        })
        .expect("staff tools/list should include delete_my_shift_requests");
    assert_eq!(tool["inputSchema"]["required"], json!(["month", "dates"]));
    assert_eq!(tool["inputSchema"]["properties"]["dates"]["minItems"], 1);
    assert_eq!(tool["inputSchema"]["properties"]["dates"]["maxItems"], 31);
    assert_eq!(
        tool["inputSchema"]["properties"]["dates"]["items"]["type"],
        "string"
    );
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);

    assert_eq!(delete_status, StatusCode::OK);
    assert_eq!(delete_body["result"]["isError"], false);
    assert_eq!(
        delete_body["result"]["structuredContent"]["deletedCount"],
        1
    );
    assert!(
        delete_body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("1件を削除しました。")
    );
    assert_eq!(
        rows_after_delete,
        vec![
            (
                "S-MCP".to_owned(),
                "2026-04-02".to_owned(),
                "13:00".to_owned(),
                "17:00".to_owned(),
                "残す希望".to_owned(),
            ),
            (
                "S-OTHER".to_owned(),
                "2026-04-01".to_owned(),
                "10:00".to_owned(),
                "18:00".to_owned(),
                "他人の希望".to_owned(),
            ),
        ]
    );
    assert_eq!(
        intervals_after_delete,
        vec![(1, "18:00".to_owned(), "20:00".to_owned())]
    );

    assert_eq!(missing_status, StatusCode::OK);
    assert_eq!(missing_body["result"]["isError"], true);
    assert!(missing_body["result"]["structuredContent"].is_null());
    assert!(
        missing_body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("指定日に希望がありません: 2026-04-15")
    );
    assert_eq!(rows_before_missing, rows_after_delete);
}

#[tokio::test]
async fn save_my_shift_requests_rejects_invalid_input_without_mutation() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-OWNED', '所属店', 'Asia/Tokyo', 'active'), ('STORE-FOREIGN', '他店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MCP', 'STORE-OWNED')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('REQ-VALIDATION-BASELINE', 'S-MCP', '2026-04', '2026-04-03', '09:00', '14:00', '既存希望', 'STORE-OWNED')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('REQ-VALIDATION-BASELINE', 1, '15:00', '17:00', 'STORE-OWNED')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let baseline = shift_request_snapshot(&pool).await;
    let interval_baseline = shift_request_interval_snapshot(&pool).await;
    let too_many_entries = vec![json!({"date":"2026-04-01"}); 32];
    let cases = vec![
        json!({
            "jsonrpc":"2.0", "id":21, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-13", "entries":[{"date":"2026-13-01"}]
            }}
        }),
        json!({
            "jsonrpc":"2.0", "id":22, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-04", "entries":[{"date":"2026-04-31"}]
            }}
        }),
        json!({
            "jsonrpc":"2.0", "id":23, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-04", "entries":too_many_entries
            }}
        }),
        json!({
            "jsonrpc":"2.0", "id":24, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-04", "staffId":"S-OTHER",
                "entries":[{"date":"2026-04-03","preferredStart":"10:00","preferredEnd":"14:00"}]
            }}
        }),
        json!({
            "jsonrpc":"2.0", "id":25, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-04",
                "entries":[{"date":"2026-04-03","preferredStart":"10:00","preferredEnd":"14:00","note":"改ざん","preferredStoreId":"STORE-FOREIGN"}]
            }}
        }),
        json!({
            "jsonrpc":"2.0", "id":26, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-04", "entries":[{"date":"2026-04-03","preferredStart":"09:00","preferredEnd":"12:00","additionalIntervals":[{"preferredStart":13,"preferredEnd":"15:00"}]}]
            }}
        }),
        json!({
            "jsonrpc":"2.0", "id":27, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-04", "entries":[{"date":"2026-04-03","preferredStart":"09:00","preferredEnd":"12:00","additionalIntervals":[{"preferredStart":"13:00","preferredEnd":"15:00","unexpected":true}]}]
            }}
        }),
        json!({
            "jsonrpc":"2.0", "id":28, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-04", "entries":[{"date":"2026-04-03","additionalIntervals":[{"preferredStart":"13:00","preferredEnd":"13:00"}]}]
            }}
        }),
        json!({
            "jsonrpc":"2.0", "id":29, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-04", "entries":[{"date":"2026-04-03","preferredStart":"09:00","preferredEnd":"14:00","additionalIntervals":[{"preferredStart":"13:00","preferredEnd":"15:00"}]}]
            }}
        }),
        json!({
            "jsonrpc":"2.0", "id":30, "method":"tools/call",
            "params":{"name":"save_my_shift_requests","arguments":{
                "month":"2026-04", "entries":[{"date":"2026-04-03","additionalIntervals":[{"preferredStart":"15:00","preferredEnd":"17:00","preferredStoreId":"STORE-FOREIGN"}]}]
            }}
        }),
    ];

    let mut outcomes = Vec::with_capacity(cases.len());
    for request in cases {
        let request_json = request.to_string();
        let (status, body) = rpc(&router, &token, &request_json).await;
        let current = shift_request_snapshot(&pool).await;
        let current_intervals = shift_request_interval_snapshot(&pool).await;
        outcomes.push((status, body));
        assert_eq!(
            current, baseline,
            "invalid MCP input must not mutate SQLite"
        );
        assert_eq!(
            current_intervals, interval_baseline,
            "invalid MCP interval input must not mutate interval rows"
        );
    }
    let _ = std::fs::remove_file(&path);

    for (status, body) in outcomes {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], true);
        assert!(body["result"]["structuredContent"].is_null());
        assert!(
            !body["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn notification_is_202_without_body() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let (status, _, body) = raw(
        &router,
        mcp_request(
            Some(&token),
            None,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(body.is_empty());
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn batch_parse_error_and_unknown_method_map_to_json_rpc_codes() {
    let (router, pool, path) = app_with_pool().await;
    let token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let (_, body) = rpc(
        &router,
        &token,
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
    )
    .await;
    assert_eq!(body["error"]["code"], -32600);
    let (_, body) = rpc(&router, &token, "{").await;
    assert_eq!(body["error"]["code"], -32700);
    assert!(body["id"].is_null());
    let (_, body) = rpc(
        &router,
        &token,
        r#"{"jsonrpc":"2.0","id":3,"method":"nope"}"#,
    )
    .await;
    assert_eq!(body["error"]["code"], -32601);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn get_mcp_is_405_with_allow_post() {
    let (router, path) = router_with_mcp().await;
    let request = Request::builder()
        .method("GET")
        .uri("/mcp")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = raw(&router, request).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(headers.get("allow").unwrap(), "POST");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn admin_shift_mutation_tools_are_admin_only_and_reject_unknown_fields() {
    let (router, pool, path) = app_with_pool().await;
    let staff_token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-TARGET", "staff").await;
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TARGET', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let (staff_list_status, staff_list) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":101,"method":"tools/list"}"#,
    )
    .await;
    let (admin_list_status, admin_list) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":102,"method":"tools/list"}"#,
    )
    .await;
    let names = ["create_shift", "update_shift", "cancel_shift"];
    assert_eq!(staff_list_status, StatusCode::OK);
    assert_eq!(admin_list_status, StatusCode::OK);
    for name in names {
        assert!(
            !staff_list["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tool| tool["name"] == name),
            "staff tools/list exposed {name}"
        );
        let tool = admin_list["result"]["tools"]
            .as_array()
            .and_then(|tools| tools.iter().find(|tool| tool["name"] == name))
            .unwrap_or_else(|| panic!("admin tools/list omitted {name}"));
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        let expected_required = match name {
            "create_shift" => json!(["storeId", "staffId", "date", "startTime", "endTime"]),
            "update_shift" => json!([
                "storeId",
                "shiftId",
                "staffId",
                "date",
                "startTime",
                "endTime"
            ]),
            "cancel_shift" => json!(["storeId", "shiftId"]),
            _ => unreachable!(),
        };
        assert_eq!(tool["inputSchema"]["required"], expected_required);
    }

    let staff_calls = [
        (
            "create_shift",
            json!({
                "storeId":"STORE-A", "staffId":"S-TARGET", "date":"2026-04-03",
                "startTime":"09:00", "endTime":"13:00"
            }),
        ),
        (
            "update_shift",
            json!({
                "storeId":"STORE-A", "shiftId":"SHIFT-1", "staffId":"S-TARGET",
                "date":"2026-04-03", "startTime":"10:00", "endTime":"14:00"
            }),
        ),
        (
            "cancel_shift",
            json!({"storeId":"STORE-A", "shiftId":"SHIFT-1"}),
        ),
    ];
    for (id, (name, arguments)) in staff_calls.into_iter().enumerate() {
        let request = json!({
            "jsonrpc":"2.0", "id":103 + id, "method":"tools/call",
            "params":{"name":name,"arguments":arguments}
        })
        .to_string();
        let (status, body) = rpc(&router, &staff_token, &request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["error"]["code"], -32602, "{name}: {body}");
        assert!(body["result"].is_null());
    }

    let unknown_field = json!({
        "jsonrpc":"2.0", "id":106, "method":"tools/call",
        "params":{"name":"create_shift","arguments":{
            "storeId":"STORE-A", "staffId":"S-TARGET", "date":"2026-04-03",
            "startTime":"09:00", "endTime":"13:00", "unexpected":true
        }}
    })
    .to_string();
    let (unknown_status, unknown_body) = rpc(&router, &admin_token, &unknown_field).await;
    let shift_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .unwrap();
    let audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(unknown_status, StatusCode::OK);
    assert_eq!(unknown_body["result"]["isError"], true);
    assert!(unknown_body["result"]["structuredContent"].is_null());
    assert_eq!(shift_count, 0);
    assert_eq!(audit_count, 0);
}

#[tokio::test]
async fn admin_shift_mutation_tools_create_update_and_cancel_with_audit() {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-TARGET", "staff").await;
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TARGET', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let create_request = json!({
        "jsonrpc":"2.0", "id":107, "method":"tools/call",
        "params":{"name":"create_shift","arguments":{
            "storeId":"STORE-A", "staffId":"S-TARGET", "date":"2026-04-03",
            "startTime":"09:00", "endTime":"13:00"
        }}
    })
    .to_string();
    let (create_status, create_body) = rpc(&router, &admin_token, &create_request).await;
    assert_eq!(create_status, StatusCode::OK);
    assert_eq!(create_body["result"]["isError"], false, "{create_body}");
    let created_shift_id = create_body["result"]["structuredContent"]["shiftId"]
        .as_str()
        .expect("create should return handler shift JSON")
        .to_owned();
    let create_text = create_body["result"]["content"][0]["text"]
        .as_str()
        .expect("create should render text");
    assert!(
        create_text.contains(&format!("シフトを作成しました（ID: {created_shift_id}）")),
        "{create_text}"
    );
    assert!(create_text.contains("本店 09:00-13:00"), "{create_text}");
    let created_by: String =
        sqlx::query_scalar("SELECT created_by FROM confirmed_shifts WHERE shift_id = ?")
            .bind(&created_shift_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(created_by, "S-ADMIN");

    let update_request = json!({
        "jsonrpc":"2.0", "id":108, "method":"tools/call",
        "params":{"name":"update_shift","arguments":{
            "storeId":"STORE-A", "shiftId":created_shift_id, "staffId":"S-TARGET",
            "date":"2026-04-03", "startTime":"10:00", "endTime":"14:00"
        }}
    })
    .to_string();
    let (update_status, update_body) = rpc(&router, &admin_token, &update_request).await;
    assert_eq!(update_status, StatusCode::OK);
    assert_eq!(update_body["result"]["isError"], false, "{update_body}");
    assert!(
        update_body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("本店 10:00-14:00"),
        "{}",
        update_body["result"]["content"][0]["text"]
    );

    let cancel_request = json!({
        "jsonrpc":"2.0", "id":109, "method":"tools/call",
        "params":{"name":"cancel_shift","arguments":{
            "storeId":"STORE-A", "shiftId":created_shift_id
        }}
    })
    .to_string();
    let (cancel_status, cancel_body) = rpc(&router, &admin_token, &cancel_request).await;
    assert_eq!(cancel_status, StatusCode::OK);
    assert_eq!(cancel_body["result"]["isError"], false, "{cancel_body}");
    let cancel_text = cancel_body["result"]["content"][0]["text"]
        .as_str()
        .expect("cancel should render text");
    assert!(
        cancel_text.starts_with("シフトを取り消しました"),
        "{cancel_text}"
    );
    assert!(
        cancel_text.contains("2026-04の確定シフトはありません。"),
        "{cancel_text}"
    );
    let status: String =
        sqlx::query_scalar("SELECT status FROM confirmed_shifts WHERE shift_id = ?")
            .bind(&created_shift_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let audit_actions: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, actor_staff_id FROM audit_log WHERE entity_type = 'confirmed_shift' AND entity_id = ? ORDER BY rowid",
    )
    .bind(&created_shift_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, "cancelled");
    assert_eq!(
        audit_actions,
        vec![
            ("shift.create".to_owned(), "S-ADMIN".to_owned()),
            ("shift.update".to_owned(), "S-ADMIN".to_owned()),
            ("shift.cancel".to_owned(), "S-ADMIN".to_owned()),
        ]
    );
}

#[tokio::test]
async fn admin_shift_mutation_errors_do_not_change_rows_or_audit() {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-MEMBER", "staff").await;
    insert_active_staff(&pool, "S-NONMEMBER", "staff").await;
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MEMBER', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let first_create = json!({
        "jsonrpc":"2.0", "id":110, "method":"tools/call",
        "params":{"name":"create_shift","arguments":{
            "storeId":"STORE-A", "staffId":"S-MEMBER", "date":"2026-04-03",
            "startTime":"09:00", "endTime":"13:00"
        }}
    })
    .to_string();
    let (create_status, create_body) = rpc(&router, &admin_token, &first_create).await;
    assert_eq!(create_status, StatusCode::OK);
    assert_eq!(create_body["result"]["isError"], false, "{create_body}");

    let cases = [
        (
            json!({
                "jsonrpc":"2.0", "id":111, "method":"tools/call",
                "params":{"name":"create_shift","arguments":{
                    "storeId":"STORE-A", "staffId":"S-MEMBER", "date":"2026-04-03",
                    "startTime":"10:00", "endTime":"14:00"
                }}
            }),
            "他の変更と競合しました。最新を取得してやり直してください",
        ),
        (
            json!({
                "jsonrpc":"2.0", "id":112, "method":"tools/call",
                "params":{"name":"create_shift","arguments":{
                    "storeId":"STORE-A", "staffId":"S-NONMEMBER", "date":"2026-04-04",
                    "startTime":"10:00", "endTime":"14:00"
                }}
            }),
            "対象が見つかりません",
        ),
        (
            json!({
                "jsonrpc":"2.0", "id":113, "method":"tools/call",
                "params":{"name":"create_shift","arguments":{
                    "storeId":"STORE-A", "staffId":"S-MEMBER", "date":"2026-04-31",
                    "startTime":"10:00", "endTime":"14:00"
                }}
            }),
            "入力が正しくありません",
        ),
    ];
    for (index, (request, expected_message)) in cases.into_iter().enumerate() {
        let before_rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT shift_id, staff_id, shift_date, status FROM confirmed_shifts ORDER BY shift_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let before_audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log WHERE entity_type = 'confirmed_shift'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let request_json = request.to_string();
        let (status, body) = rpc(&router, &admin_token, &request_json).await;
        let after_rows: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT shift_id, staff_id, shift_date, status FROM confirmed_shifts ORDER BY shift_id",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let after_audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log WHERE entity_type = 'confirmed_shift'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], true, "case {index}: {body}");
        assert_eq!(body["result"]["structuredContent"], Value::Null);
        assert!(
            body["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(expected_message),
            "case {index}: {body}"
        );
        assert_eq!(
            after_rows, before_rows,
            "case {index} partially changed rows"
        );
        assert_eq!(
            after_audits, before_audits,
            "case {index} wrote an audit row"
        );
    }
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn admin_shift_create_keeps_success_when_refresh_render_fails() {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-GOOD", "staff").await;
    insert_active_staff(&pool, "S-BAD-DATE", "staff").await;
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-GOOD', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-BAD-DATE', 'STORE-A', 'S-BAD-DATE', '2026-04-0A', '08:00', '12:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let request = json!({
        "jsonrpc":"2.0", "id":114, "method":"tools/call",
        "params":{"name":"create_shift","arguments":{
            "storeId":"STORE-A", "staffId":"S-GOOD", "date":"2026-04-03",
            "startTime":"09:00", "endTime":"13:00"
        }}
    })
    .to_string();
    let (status, body) = rpc(&router, &admin_token, &request).await;
    let created: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confirmed_shifts WHERE store_id = 'STORE-A' AND staff_id = 'S-GOOD' AND shift_date = '2026-04-03' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let audits: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE entity_type = 'confirmed_shift' AND action = 'shift.create'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(created, 1, "mutation should remain committed");
    assert_eq!(audits, 1, "mutation audit should remain committed");
    let text = body["result"]["content"][0]["text"]
        .as_str()
        .expect("successful mutation should return text");
    assert!(text.contains("シフトを作成しました（ID:"), "{text}");
    assert!(text.contains("（一覧の再取得に失敗しました）"), "{text}");
}

#[tokio::test]
async fn admin_bulk_shift_dry_run_tool_is_strict_and_admin_only() {
    let (router, pool, path) = app_with_pool().await;
    let staff_token = bearer_token(&router, &pool, "S-MCP", "staff").await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;

    let (staff_list_status, staff_list) = rpc(
        &router,
        &staff_token,
        r#"{"jsonrpc":"2.0","id":115,"method":"tools/list"}"#,
    )
    .await;
    let (admin_list_status, admin_list) = rpc(
        &router,
        &admin_token,
        r#"{"jsonrpc":"2.0","id":116,"method":"tools/list"}"#,
    )
    .await;
    let name = "create_shifts_bulk";
    assert_eq!(staff_list_status, StatusCode::OK);
    assert_eq!(admin_list_status, StatusCode::OK);
    assert!(
        !staff_list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == name),
        "staff tools/list exposed {name}"
    );
    let tool = admin_list["result"]["tools"]
        .as_array()
        .and_then(|tools| tools.iter().find(|tool| tool["name"] == name))
        .expect("admin tools/list should include create_shifts_bulk");
    assert_eq!(tool["inputSchema"]["type"], "object");
    assert_eq!(
        tool["inputSchema"]["required"],
        json!(["storeId", "month", "dryRun", "shifts"])
    );
    assert_eq!(
        tool["inputSchema"]["properties"]["dryRun"]["type"],
        "boolean"
    );
    assert_eq!(tool["inputSchema"]["properties"]["shifts"]["minItems"], 1);
    assert_eq!(tool["inputSchema"]["properties"]["shifts"]["maxItems"], 200);
    assert_eq!(
        tool["inputSchema"]["properties"]["shifts"]["items"]["additionalProperties"],
        false
    );
    assert_eq!(
        tool["inputSchema"]["properties"]["shifts"]["items"]["required"],
        json!(["staffId", "date", "startTime", "endTime"])
    );
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);

    let staff_call = tool_call_json(
        117,
        name,
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
            "shifts":[{"staffId":"S-TARGET","date":"2026-04-03","startTime":"09:00","endTime":"13:00"}]
        }),
    );
    let (staff_call_status, staff_call) = rpc(&router, &staff_token, &staff_call).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(staff_call_status, StatusCode::OK);
    assert_eq!(staff_call["error"]["code"], -32602);
    assert!(staff_call["result"].is_null());
}

#[tokio::test]
async fn admin_bulk_shift_dry_run_renders_diff_without_mutation() {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-A", "staff").await;
    insert_active_staff(&pool, "S-B", "staff").await;
    sqlx::query("UPDATE staff SET name = CASE staff_id WHEN 'S-A' THEN '佐藤' WHEN 'S-B' THEN '鈴木' END, email = CASE staff_id WHEN 'S-A' THEN 's-a@example.test' WHEN 'S-B' THEN 's-b@example.test' END, phone = CASE staff_id WHEN 'S-A' THEN '09000000001' WHEN 'S-B' THEN '09000000002' END WHERE staff_id IN ('S-A', 'S-B')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-A', 'STORE-A'), ('S-B', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SHIFT-EXISTING', 'STORE-A', 'S-A', '2026-04-05', '09:00', '13:00', 'confirmed', 'S-ADMIN')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = confirmed_shift_audit_snapshot(&pool).await;

    let request = tool_call_json(
        118,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
            "shifts":[
                {"staffId":"S-A","date":"2026-04-06","startTime":"10:00","endTime":"14:00"},
                {"staffId":"S-B","date":"2026-04-07","startTime":"11:00","endTime":"15:00"}
            ]
        }),
    );
    let (status, body) = rpc(&router, &admin_token, &request).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    let response_json = body.to_string();
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(body["result"]["structuredContent"]["dryRun"], true);
    assert!(
        body["result"]["structuredContent"]["confirmationId"]
            .as_str()
            .is_some_and(|confirmation_id| !confirmation_id.is_empty()),
        "dry-run should return a confirmation identifier: {body}"
    );
    assert_eq!(
        body["result"]["structuredContent"]["toCreate"],
        json!([
            {"staffId":"S-A","date":"2026-04-06","startTime":"10:00","endTime":"14:00"},
            {"staffId":"S-B","date":"2026-04-07","startTime":"11:00","endTime":"15:00"}
        ])
    );
    let text = body["result"]["content"][0]["text"]
        .as_str()
        .expect("dry-run should render a preview");
    assert!(text.contains("2件を追加できます。"), "{text}");
    assert!(text.contains("確認IDは5分間有効"), "{text}");
    assert!(!text.contains("dry_run=false"), "{text}");
    assert!(text.contains("追加予定（未保存）"), "{text}");
    assert!(text.contains("佐藤"), "{text}");
    assert!(text.contains("本店 09:00-13:00"), "{text}");
    assert!(text.contains("本店 10:00-14:00"), "{text}");
    assert!(text.contains("本店 11:00-15:00"), "{text}");
    assert!(
        !response_json.contains("s-a@example.test"),
        "{response_json}"
    );
    assert!(
        !response_json.contains("s-b@example.test"),
        "{response_json}"
    );
    assert!(!response_json.contains("09000000001"), "{response_json}");
    assert!(!response_json.contains("09000000002"), "{response_json}");
    assert_eq!(after, before, "dry-run must not write shifts or audit rows");
}

#[tokio::test]
async fn admin_bulk_shift_dry_run_rejects_invalid_input_and_write_without_mutation() {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-MEMBER", "staff").await;
    insert_active_staff(&pool, "S-NONMEMBER", "staff").await;
    sqlx::query("UPDATE staff SET name = 'T17-PRIVATE-STAFF' WHERE staff_id = 'S-MEMBER'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE stores SET name = 'T17-PRIVATE-STORE' WHERE store_id = 'STORE-A'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MEMBER', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SHIFT-EXISTING', 'STORE-A', 'S-MEMBER', '2026-04-05', '09:00', '13:00', 'confirmed', 'S-ADMIN')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('REQ-PRIVATE-T17', 'S-MEMBER', '2026-04', '2026-04-06', '09:00', '17:00', 'T17-PRIVATE-NOTE', NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let valid_shift = json!({
        "staffId":"S-MEMBER", "date":"2026-04-06", "startTime":"10:00", "endTime":"14:00"
    });
    let missing_dry_run = json!({
        "storeId":"STORE-A", "month":"2026-04", "shifts":[valid_shift.clone()]
    });
    let unknown_property = json!({
        "storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":[valid_shift.clone()], "unexpected":true
    });
    let two_hundred_one = vec![valid_shift.clone(); 201];
    let cases = vec![
        (
            "false",
            tool_call_json(
                119,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":false, "shifts":[valid_shift.clone()]
                }),
            ),
            "確認ID",
        ),
        (
            "missing dryRun",
            tool_call_json(120, "create_shifts_bulk", missing_dry_run),
            "dryRun",
        ),
        (
            "unknown property",
            tool_call_json(121, "create_shifts_bulk", unknown_property),
            "unexpected",
        ),
        (
            "nested unknown property",
            tool_call_json(
                130,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
                    "shifts":[{
                        "staffId":"S-MEMBER", "date":"2026-04-06", "startTime":"10:00", "endTime":"14:00", "unexpected":true
                    }]
                }),
            ),
            "unexpected",
        ),
        (
            "empty shifts",
            tool_call_json(
                131,
                "create_shifts_bulk",
                json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":[]}),
            ),
            "1〜200件",
        ),
        (
            "invalid month",
            tool_call_json(
                122,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-13", "dryRun":true,
                    "shifts":[{"staffId":"S-MEMBER","date":"2026-13-01","startTime":"10:00","endTime":"14:00"}]
                }),
            ),
            "month",
        ),
        (
            "date outside month",
            tool_call_json(
                123,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
                    "shifts":[{"staffId":"S-MEMBER","date":"2026-05-01","startTime":"10:00","endTime":"14:00"}]
                }),
            ),
            "1件目",
        ),
        (
            "invalid date",
            tool_call_json(
                124,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
                    "shifts":[{"staffId":"S-MEMBER","date":"2026-04-31","startTime":"10:00","endTime":"14:00"}]
                }),
            ),
            "1件目",
        ),
        (
            "invalid time",
            tool_call_json(
                125,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
                    "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"99:00","endTime":"14:00"}]
                }),
            ),
            "1件目",
        ),
        (
            "zero-length interval",
            tool_call_json(
                135,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
                    "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"10:00"}]
                }),
            ),
            "1件目",
        ),
        (
            "duplicate input slot",
            tool_call_json(
                126,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
                    "shifts":[valid_shift.clone(),valid_shift.clone()]
                }),
            ),
            "同じスタッフ・同じ日が重複しています",
        ),
        (
            "existing slot",
            tool_call_json(
                127,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
                    "shifts":[{"staffId":"S-MEMBER","date":"2026-04-05","startTime":"10:00","endTime":"14:00"}]
                }),
            ),
            "既にシフトがあります",
        ),
        (
            "nonmember",
            tool_call_json(
                128,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
                    "shifts":[{"staffId":"S-NONMEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}]
                }),
            ),
            "対象が見つかりません",
        ),
        (
            "too many shifts",
            tool_call_json(
                129,
                "create_shifts_bulk",
                json!({
                    "storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":two_hundred_one
                }),
            ),
            "200件までです。分けて送ってください",
        ),
    ];
    let before = confirmed_shift_audit_snapshot(&pool).await;
    for (case, request, expected_message) in cases {
        let (status, body) = rpc(&router, &admin_token, &request).await;
        let after = confirmed_shift_audit_snapshot(&pool).await;
        assert_eq!(status, StatusCode::OK, "{case}: {body}");
        assert_eq!(body["result"]["isError"], true, "{case}: {body}");
        assert!(
            body["result"]["structuredContent"].is_null(),
            "{case}: {body}"
        );
        assert!(
            body["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(expected_message),
            "{case}: {body}"
        );
        for private_marker in ["T17-PRIVATE-STAFF", "T17-PRIVATE-STORE", "T17-PRIVATE-NOTE"] {
            assert!(
                !body.to_string().contains(private_marker),
                "{case} leaked {private_marker}: {body}"
            );
        }
        assert_eq!(
            after, before,
            "{case} changed confirmed shifts or audit rows"
        );
    }
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn admin_bulk_shift_confirmation_ids_bind_actor_scope_content_and_revision() {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    let other_admin_token = bearer_token(&router, &pool, "S-OTHER-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active'), ('STORE-B', '支店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-MEMBER", "staff").await;
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-MEMBER', 'STORE-A'), ('S-MEMBER', 'STORE-B')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let shifts = json!([{
        "staffId":"S-MEMBER", "date":"2026-04-06", "startTime":"10:00", "endTime":"14:00"
    }]);
    let before_preview = confirmed_shift_audit_snapshot(&pool).await;
    let preview_request = tool_call_json(
        132,
        "create_shifts_bulk",
        json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":shifts}),
    );
    let (preview_status, preview) = rpc(&router, &admin_token, &preview_request).await;
    let after_preview = confirmed_shift_audit_snapshot(&pool).await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview["result"]["isError"], false, "{preview}");
    assert_eq!(
        after_preview, before_preview,
        "preview must not write confirmation state"
    );
    let confirmation_id = preview["result"]["structuredContent"]["confirmationId"]
        .as_str()
        .expect("preview should return a confirmation ID")
        .to_owned();

    let cases = vec![
        (
            "different actor",
            &other_admin_token,
            json!({
                "storeId":"STORE-A", "month":"2026-04", "dryRun":false,
                "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}],
                "confirmationId":confirmation_id
            }),
            "確認ID",
        ),
        (
            "different store",
            &admin_token,
            json!({
                "storeId":"STORE-B", "month":"2026-04", "dryRun":false,
                "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}],
                "confirmationId":confirmation_id
            }),
            "確認ID",
        ),
        (
            "different month",
            &admin_token,
            json!({
                "storeId":"STORE-A", "month":"2026-05", "dryRun":false,
                "shifts":[{"staffId":"S-MEMBER","date":"2026-05-06","startTime":"10:00","endTime":"14:00"}],
                "confirmationId":confirmation_id
            }),
            "確認ID",
        ),
        (
            "changed content",
            &admin_token,
            json!({
                "storeId":"STORE-A", "month":"2026-04", "dryRun":false,
                "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"11:00","endTime":"15:00"}],
                "confirmationId":confirmation_id
            }),
            "確認ID",
        ),
        (
            "tampered token",
            &admin_token,
            json!({
                "storeId":"STORE-A", "month":"2026-04", "dryRun":false,
                "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}],
                "confirmationId":confirmation_id.chars().take(confirmation_id.len() - 1).collect::<String>()
            }),
            "確認ID",
        ),
    ];
    for (case, token, arguments, expected_text) in cases {
        let request = tool_call_json(133, "create_shifts_bulk", arguments);
        let (status, body) = rpc(&router, token, &request).await;
        let after = confirmed_shift_audit_snapshot(&pool).await;
        assert_eq!(status, StatusCode::OK, "{case}: {body}");
        assert_eq!(body["result"]["isError"], true, "{case}: {body}");
        assert!(
            body["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(expected_text),
            "{case}: {body}"
        );
        assert_eq!(after, after_preview, "{case} changed shift or audit rows");
    }

    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SHIFT-NEWER', 'STORE-A', 'S-MEMBER', '2026-04-05', '09:00', '13:00', 'confirmed', 'S-ADMIN')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before_stale_request = confirmed_shift_audit_snapshot(&pool).await;
    let stale_request = tool_call_json(
        134,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":false,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}],
            "confirmationId":confirmation_id
        }),
    );
    let (stale_status, stale_body) = rpc(&router, &admin_token, &stale_request).await;
    let after_stale_request = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);
    assert_eq!(stale_status, StatusCode::OK);
    assert_eq!(stale_body["result"]["isError"], true, "{stale_body}");
    assert!(
        stale_body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("確定シフトが変更"),
        "{stale_body}"
    );
    assert_eq!(after_stale_request, before_stale_request);
}

#[tokio::test]
async fn admin_bulk_shift_confirmation_rejects_role_downgrade_after_preview() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    let shifts = json!([{
        "staffId":"S-MEMBER", "date":"2026-04-06", "startTime":"10:00", "endTime":"14:00"
    }]);

    // Arrange
    let preview_request = tool_call_json(
        221,
        "create_shifts_bulk",
        json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":shifts}),
    );
    let (preview_status, preview) = rpc(&router, &admin_token, &preview_request).await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview["result"]["isError"], false, "{preview}");
    let confirmation_id = preview["result"]["structuredContent"]["confirmationId"]
        .as_str()
        .expect("valid preview should return a confirmation ID")
        .to_owned();
    sqlx::query("UPDATE staff SET role = 'staff' WHERE staff_id = 'S-ADMIN'")
        .execute(&pool)
        .await
        .unwrap();
    let before_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let confirmation_request = tool_call_json(
        222,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":false, "shifts":shifts,
            "confirmationId":confirmation_id
        }),
    );

    // Act
    let (status, body) = rpc(&router, &admin_token, &confirmation_request).await;

    // Assert
    let after_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], -32602, "{body}");
    assert_eq!(body["result"], Value::Null, "{body}");
    assert_eq!(
        after_confirmation, before_confirmation,
        "role downgrade must reject confirmation without writing shifts or audits"
    );
}

#[tokio::test]
async fn admin_bulk_shift_confirmation_rejects_expired_token_after_preview() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    let shifts = json!([{
        "staffId":"S-MEMBER", "date":"2026-04-06", "startTime":"10:00", "endTime":"14:00"
    }]);

    // Arrange
    let preview_request = tool_call_json(
        223,
        "create_shifts_bulk",
        json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":shifts}),
    );
    let (preview_status, preview) = rpc(&router, &admin_token, &preview_request).await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview["result"]["isError"], false, "{preview}");
    let confirmation_id = preview["result"]["structuredContent"]["confirmationId"]
        .as_str()
        .expect("valid preview should return a confirmation ID")
        .to_owned();
    sqlx::query("UPDATE mcp_oauth_tokens SET access_expires_at = 0 WHERE staff_id = 'S-ADMIN'")
        .execute(&pool)
        .await
        .unwrap();
    let before_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let confirmation_request = tool_call_json(
        224,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":false, "shifts":shifts,
            "confirmationId":confirmation_id
        }),
    );

    // Act
    let (status, _, _) = raw(
        &router,
        mcp_request(Some(&admin_token), None, &confirmation_request),
    )
    .await;

    // Assert
    let after_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        after_confirmation, before_confirmation,
        "expired authorization must reject confirmation without writing shifts or audits"
    );
}

#[tokio::test]
async fn admin_bulk_shift_confirmation_commits_all_rows_and_audits_each() {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-A", "staff").await;
    insert_active_staff(&pool, "S-B", "staff").await;
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-A', 'STORE-A'), ('S-B', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = confirmed_shift_audit_snapshot(&pool).await;
    let shifts = json!([
        {"staffId":"S-A","date":"2026-04-06","startTime":"10:00","endTime":"14:00"},
        {"staffId":"S-B","date":"2026-04-07","startTime":"11:00","endTime":"15:00"}
    ]);
    let preview = tool_call_json(
        217,
        "create_shifts_bulk",
        json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":shifts}),
    );
    let (preview_status, preview_body) = rpc(&router, &admin_token, &preview).await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview_body["result"]["isError"], false, "{preview_body}");
    let confirmation_id = preview_body["result"]["structuredContent"]["confirmationId"]
        .as_str()
        .expect("preview should return a confirmation ID")
        .to_owned();
    assert_eq!(confirmed_shift_audit_snapshot(&pool).await, before);

    let confirmation = tool_call_json(
        218,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":false, "shifts":shifts,
            "confirmationId":confirmation_id
        }),
    );
    let (status, body) = rpc(&router, &admin_token, &confirmation).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    let audit_details: Vec<(String, String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT entity_id, actor_staff_id, action, target_staff_id, target_store_id, target_month, after_json FROM audit_log WHERE entity_type = 'confirmed_shift' ORDER BY rowid",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let saved_rows: Vec<(String, String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT shift_id, store_id, staff_id, shift_date, start_time, end_time, status FROM confirmed_shifts ORDER BY staff_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(body["result"]["structuredContent"]["dryRun"], false);
    assert_eq!(
        body["result"]["structuredContent"]["saved"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(saved_rows.len(), 2);
    assert_eq!(after.0.len(), 2);
    assert_eq!(after.1.len(), 2);
    assert_eq!(audit_details.len(), 2);
    for (index, (entity_id, actor_id, action, staff_id, store_id, month, after_json)) in
        audit_details.iter().enumerate()
    {
        let saved = &saved_rows[index];
        assert_eq!(entity_id, &saved.0);
        assert_eq!(actor_id, "S-ADMIN");
        assert_eq!(action, "shift.create");
        assert_eq!(staff_id, &saved.2);
        assert_eq!(store_id, "STORE-A");
        assert_eq!(month, "2026-04");
        let audit_snapshot: Value = serde_json::from_str(after_json).unwrap();
        assert_eq!(audit_snapshot["shiftId"], saved.0);
        assert_eq!(audit_snapshot["staffId"], saved.2);
        assert_eq!(audit_snapshot["storeId"], "STORE-A");
        assert_eq!(audit_snapshot["date"], saved.3);
    }
}

#[tokio::test]
async fn admin_bulk_shift_confirmation_rolls_back_if_late_audit_insert_fails() {
    let (router, pool, path) = app_with_pool().await;
    let admin_token = bearer_token(&router, &pool, "S-ADMIN", "admin").await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('STORE-A', '本店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    insert_active_staff(&pool, "S-A", "staff").await;
    insert_active_staff(&pool, "S-B", "staff").await;
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-A', 'STORE-A'), ('S-B', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = confirmed_shift_audit_snapshot(&pool).await;
    let shifts = json!([
        {"staffId":"S-A","date":"2026-04-06","startTime":"10:00","endTime":"14:00"},
        {"staffId":"S-B","date":"2026-04-07","startTime":"11:00","endTime":"15:00"}
    ]);
    let preview = tool_call_json(
        219,
        "create_shifts_bulk",
        json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":shifts}),
    );
    let (preview_status, preview_body) = rpc(&router, &admin_token, &preview).await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview_body["result"]["isError"], false, "{preview_body}");
    let confirmation_id = preview_body["result"]["structuredContent"]["confirmationId"]
        .as_str()
        .expect("preview should return a confirmation ID")
        .to_owned();
    sqlx::query(
        "CREATE TRIGGER fail_second_confirmed_shift_audit BEFORE INSERT ON audit_log WHEN NEW.entity_type = 'confirmed_shift' AND NEW.action = 'shift.create' AND NEW.target_staff_id = 'S-B' BEGIN SELECT RAISE(ABORT, 'injected test audit failure'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let confirmation = tool_call_json(
        220,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":false, "shifts":shifts,
            "confirmationId":confirmation_id
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &confirmation).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    sqlx::query("DROP TRIGGER fail_second_confirmed_shift_audit")
        .execute(&pool)
        .await
        .unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(body["result"]["structuredContent"].is_null(), "{body}");
    assert_eq!(
        after, before,
        "late audit failure must roll back the full batch"
    );
}

#[tokio::test]
async fn admin_bulk_shift_preview_rejects_cross_store_overlap_across_timezones() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("America/Los_Angeles").await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SHIFT-EXISTING', 'STORE-B', 'S-MEMBER', '2026-04-05', '18:00', '22:00', 'confirmed', 'S-ADMIN')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = confirmed_shift_audit_snapshot(&pool).await;
    let request = tool_call_json(
        201,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}]
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &request).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("重複"),
        "{body}"
    );
    assert_eq!(
        after, before,
        "overlap preview changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_confirmation_rechecks_cross_store_overlap_added_after_preview() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("America/Los_Angeles").await;
    let shifts = json!([{
        "staffId":"S-MEMBER", "date":"2026-04-06", "startTime":"10:00", "endTime":"14:00"
    }]);
    let preview_request = tool_call_json(
        202,
        "create_shifts_bulk",
        json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":shifts}),
    );
    let (preview_status, preview) = rpc(&router, &admin_token, &preview_request).await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview["result"]["isError"], false, "{preview}");
    let confirmation_id = preview["result"]["structuredContent"]["confirmationId"]
        .as_str()
        .expect("a valid preview should return a confirmation ID")
        .to_owned();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SHIFT-ADDED-AFTER-PREVIEW', 'STORE-B', 'S-MEMBER', '2026-04-05', '18:00', '22:00', 'confirmed', 'S-ADMIN')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let confirmation_request = tool_call_json(
        203,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":false,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}],
            "confirmationId":confirmation_id
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &confirmation_request).await;
    let after_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("重複"),
        "{body}"
    );
    assert_eq!(
        after_confirmation, before_confirmation,
        "rejected confirmation changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_confirmation_rejects_store_timezone_change_after_preview() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    let shifts = json!([{
        "staffId":"S-MEMBER", "date":"2026-04-06", "startTime":"10:00", "endTime":"14:00"
    }]);
    let preview_request = tool_call_json(
        208,
        "create_shifts_bulk",
        json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":shifts}),
    );
    let (preview_status, preview) = rpc(&router, &admin_token, &preview_request).await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview["result"]["isError"], false, "{preview}");
    let confirmation_id = preview["result"]["structuredContent"]["confirmationId"]
        .as_str()
        .expect("a valid preview should return a confirmation ID")
        .to_owned();
    sqlx::query("UPDATE stores SET timezone = 'America/Los_Angeles' WHERE store_id = 'STORE-A'")
        .execute(&pool)
        .await
        .unwrap();
    let before_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let confirmation_request = tool_call_json(
        209,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":false,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}],
            "confirmationId":confirmation_id
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &confirmation_request).await;
    let after_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("時間帯が変更"),
        "{body}"
    );
    assert_eq!(
        after_confirmation, before_confirmation,
        "rejected confirmation changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_confirmation_rechecks_active_store_membership() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    let shifts = json!([{
        "staffId":"S-MEMBER", "date":"2026-04-06", "startTime":"10:00", "endTime":"14:00"
    }]);
    let preview_request = tool_call_json(
        211,
        "create_shifts_bulk",
        json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":shifts}),
    );
    let (preview_status, preview) = rpc(&router, &admin_token, &preview_request).await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview["result"]["isError"], false, "{preview}");
    let confirmation_id = preview["result"]["structuredContent"]["confirmationId"]
        .as_str()
        .expect("a valid preview should return a confirmation ID")
        .to_owned();
    sqlx::query(
        "DELETE FROM staff_store_memberships WHERE staff_id = 'S-MEMBER' AND store_id = 'STORE-A'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let confirmation_request = tool_call_json(
        212,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":false,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}],
            "confirmationId":confirmation_id
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &confirmation_request).await;
    let after_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("対象が見つかりません"),
        "{body}"
    );
    assert_eq!(
        after_confirmation, before_confirmation,
        "rejected confirmation changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_preview_rejects_preferred_store_mismatch() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_store_id) VALUES ('REQ-PREFERRED-STORE', 'S-MEMBER', '2026-04', '2026-04-06', 'STORE-B')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = confirmed_shift_audit_snapshot(&pool).await;
    let request = tool_call_json(
        213,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}]
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &request).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("希望店舗"),
        "{body}"
    );
    assert_eq!(
        after, before,
        "invalid preference preview changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_confirmation_rechecks_preferred_store_after_preview() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    let shifts = json!([{
        "staffId":"S-MEMBER", "date":"2026-04-06", "startTime":"10:00", "endTime":"14:00"
    }]);
    let preview_request = tool_call_json(
        214,
        "create_shifts_bulk",
        json!({"storeId":"STORE-A", "month":"2026-04", "dryRun":true, "shifts":shifts}),
    );
    let (preview_status, preview) = rpc(&router, &admin_token, &preview_request).await;
    assert_eq!(preview_status, StatusCode::OK);
    assert_eq!(preview["result"]["isError"], false, "{preview}");
    let confirmation_id = preview["result"]["structuredContent"]["confirmationId"]
        .as_str()
        .expect("a valid preview should return a confirmation ID")
        .to_owned();
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_store_id) VALUES ('REQ-PREFERRED-STORE-AFTER-PREVIEW', 'S-MEMBER', '2026-04', '2026-04-06', 'STORE-B')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let confirmation_request = tool_call_json(
        215,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":false,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}],
            "confirmationId":confirmation_id
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &confirmation_request).await;
    let after_confirmation = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("勤務希望"),
        "{body}"
    );
    assert_eq!(
        after_confirmation, before_confirmation,
        "rejected preference confirmation changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_preview_allows_matching_preferred_store() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_store_id) VALUES ('REQ-PREFERRED-STORE-MATCH', 'S-MEMBER', '2026-04', '2026-04-06', 'STORE-A')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = confirmed_shift_audit_snapshot(&pool).await;
    let request = tool_call_json(
        216,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}]
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &request).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(body["result"]["structuredContent"]["dryRun"], true);
    assert_eq!(
        after, before,
        "valid preference preview changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_preview_rejects_overlapping_candidates_across_dates() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    let before = confirmed_shift_audit_snapshot(&pool).await;
    let request = tool_call_json(
        204,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
            "shifts":[
                {"staffId":"S-MEMBER","date":"2026-04-06","startTime":"23:00","endTime":"02:00"},
                {"staffId":"S-MEMBER","date":"2026-04-07","startTime":"01:00","endTime":"04:00"}
            ]
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &request).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("重複"),
        "{body}"
    );
    assert_eq!(
        after, before,
        "overlap preview changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_preview_rejects_cancelled_slot_that_still_occupies_unique_key() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SHIFT-CANCELLED', 'STORE-A', 'S-MEMBER', '2026-04-06', '09:00', '12:00', 'cancelled', 'S-ADMIN')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = confirmed_shift_audit_snapshot(&pool).await;
    let request = tool_call_json(
        210,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"13:00","endTime":"17:00"}]
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &request).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], true, "{body}");
    assert!(
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("既にシフトがあります"),
        "{body}"
    );
    assert_eq!(
        after, before,
        "occupied slot preview changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_preview_allows_adjacent_intervals_across_timezones() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("America/Los_Angeles").await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SHIFT-ADJACENT', 'STORE-B', 'S-MEMBER', '2026-04-05', '14:00', '18:00', 'confirmed', 'S-ADMIN')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = confirmed_shift_audit_snapshot(&pool).await;
    let request = tool_call_json(
        205,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-04", "dryRun":true,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-04-06","startTime":"10:00","endTime":"14:00"}]
        }),
    );

    let (status, body) = rpc(&router, &admin_token, &request).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], false, "{body}");
    assert_eq!(
        after, before,
        "adjacent preview changed shifts or audit rows"
    );
}

#[tokio::test]
async fn admin_bulk_shift_preview_rejects_dst_gap_and_fold_intervals() {
    let (router, pool, path, admin_token) = bulk_shift_test_context("Asia/Tokyo").await;
    sqlx::query("UPDATE stores SET timezone = 'America/Los_Angeles' WHERE store_id = 'STORE-A'")
        .execute(&pool)
        .await
        .unwrap();
    let before = confirmed_shift_audit_snapshot(&pool).await;
    let gap_request = tool_call_json(
        206,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-03", "dryRun":true,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-03-08","startTime":"02:30","endTime":"04:00"}]
        }),
    );
    let (gap_status, gap_body) = rpc(&router, &admin_token, &gap_request).await;
    let fold_request = tool_call_json(
        207,
        "create_shifts_bulk",
        json!({
            "storeId":"STORE-A", "month":"2026-11", "dryRun":true,
            "shifts":[{"staffId":"S-MEMBER","date":"2026-11-01","startTime":"01:30","endTime":"02:30"}]
        }),
    );
    let (fold_status, fold_body) = rpc(&router, &admin_token, &fold_request).await;
    let after = confirmed_shift_audit_snapshot(&pool).await;
    let _ = std::fs::remove_file(&path);

    assert_eq!(gap_status, StatusCode::OK);
    assert_eq!(gap_body["result"]["isError"], true, "{gap_body}");
    assert_eq!(fold_status, StatusCode::OK);
    assert_eq!(fold_body["result"]["isError"], true, "{fold_body}");
    assert_eq!(
        after, before,
        "invalid local times changed shifts or audit rows"
    );
}

fn session_request(method: &str, uri: &str, session: &pallog::auth::NewSession) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("host", "pallog.test")
        .header("origin", "https://pallog.test")
        .header("x-csrf-token", session.csrf_token.as_str())
        .header("cookie", cookie_header(session))
        .body(Body::from(r#"{"status":"inactive"}"#))
        .unwrap()
}

#[tokio::test]
async fn mcp_tokens_are_revoked_by_disconnect_passcode_reissue_and_deactivation() {
    let (router, pool, path) = app_with_pool().await;
    insert_active_staff(&pool, "A-REVOKE", "admin").await;
    let admin = create_session(&pool, "A-REVOKE").await.unwrap();
    let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

    for (index, (method, suffix)) in [
        ("DELETE", "mcp-connections"),
        ("POST", "passcode"),
        ("PATCH", "status"),
        ("SELF", "mcp-connections"),
    ]
    .into_iter()
    .enumerate()
    {
        let staff_id = format!("S-REVOKE-{index}");
        let token = bearer_token(&router, &pool, &staff_id, "staff").await;
        assert_eq!(rpc(&router, &token, list).await.0, StatusCode::OK);
        let request = if method == "SELF" {
            let own = create_session(&pool, &staff_id).await.unwrap();
            session_request("DELETE", "/api/staff/me/mcp-connections", &own)
        } else {
            let prefix = if suffix == "status" {
                "/api/staff"
            } else {
                "/api/admin/staff"
            };
            session_request(method, &format!("{prefix}/{staff_id}/{suffix}"), &admin)
        };
        let (status, _, body) = raw(&router, request).await;
        assert!(status.is_success(), "{method} {suffix}: {status} {body}");
        assert_eq!(
            rpc(&router, &token, list).await.0,
            StatusCode::UNAUTHORIZED,
            "{method} {suffix}"
        );
        let remaining: i64 =
            sqlx::query_scalar("SELECT count(*) FROM mcp_oauth_tokens WHERE staff_id = ?")
                .bind(&staff_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0, "{method} {suffix}");
    }
    pool.close().await;
    let _ = std::fs::remove_file(path);
}
