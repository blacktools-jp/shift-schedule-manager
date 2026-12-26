use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use pallog::attendance::{StoreQrTokenError, StoreQrTokenService};
use pallog::auth::{NewSession, create_session, issue_initial_passcode, resolve_session};
use pallog::db::connect_and_migrate;
use pallog::google_oidc::{
    GoogleOidcConfig, GoogleOidcService, LoginMethods, OidcHttpClient, OidcHttpError,
    OidcHttpFuture, OidcHttpRequest, OidcHttpResponse,
};
use pallog::notifications::SmtpAuth;
use pallog::web::{
    create_router, create_router_with_clock_qr_service, create_router_with_login_methods,
    create_router_with_login_methods_and_qr_service, create_router_with_smtp_auth,
};
use rand_core::OsRng;
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct TestApp {
    router: axum::Router,
    session: NewSession,
}

#[derive(sqlx::FromRow)]
struct StoreStatusAudit {
    actor_staff_id: String,
    action: String,
    entity_type: String,
    target_store_id: Option<String>,
    entity_id: String,
    before_json: String,
    after_json: String,
}

impl TestApp {
    async fn oneshot(
        self,
        request: Request<Body>,
    ) -> Result<axum::response::Response, std::convert::Infallible> {
        self.oneshot_with_options(request, None, true, None).await
    }

    async fn oneshot_with_peer(
        self,
        request: Request<Body>,
        peer: &str,
    ) -> Result<axum::response::Response, std::convert::Infallible> {
        self.oneshot_with_options(request, Some(peer), true, None)
            .await
    }

    async fn oneshot_with_peer_and_kiosk_cookie(
        self,
        request: Request<Body>,
        peer: &str,
        kiosk_token: Option<&str>,
    ) -> Result<axum::response::Response, std::convert::Infallible> {
        self.oneshot_with_options(request, Some(peer), false, kiosk_token)
            .await
    }

    async fn oneshot_with_peer_admin_and_kiosk_cookie(
        self,
        request: Request<Body>,
        peer: &str,
        kiosk_token: &str,
    ) -> Result<axum::response::Response, std::convert::Infallible> {
        self.oneshot_with_options(request, Some(peer), true, Some(kiosk_token))
            .await
    }

    async fn oneshot_with_options(
        self,
        mut request: Request<Body>,
        peer: Option<&str>,
        include_session: bool,
        kiosk_token: Option<&str>,
    ) -> Result<axum::response::Response, std::convert::Infallible> {
        let mut cookies = Vec::new();
        if include_session {
            cookies.push(format!(
                "pallog_session={}; pallog_csrf={}",
                self.session.session_token, self.session.csrf_token
            ));
        }
        if let Some(token) = kiosk_token {
            cookies.push(format!("pallog_clock_kiosk={token}"));
        }
        if !cookies.is_empty() {
            request.headers_mut().insert(
                "cookie",
                HeaderValue::from_str(&cookies.join("; "))
                    .expect("generated test cookies are valid"),
            );
        }
        request
            .headers_mut()
            .insert("host", HeaderValue::from_static("localhost"));
        request
            .headers_mut()
            .insert("origin", HeaderValue::from_static("http://localhost"));
        if include_session
            && matches!(
                *request.method(),
                axum::http::Method::POST
                    | axum::http::Method::PUT
                    | axum::http::Method::PATCH
                    | axum::http::Method::DELETE
            )
        {
            request.headers_mut().insert(
                "x-csrf-token",
                HeaderValue::from_str(&self.session.csrf_token)
                    .expect("generated test token is a valid header"),
            );
        }
        if let Some(peer) = peer {
            request.extensions_mut().insert(ConnectInfo(
                peer.parse::<SocketAddr>().expect("peer address is valid"),
            ));
        }
        self.router.oneshot(request).await
    }
}

async fn payroll_api_status(app: &TestApp, uri: &str) -> StatusCode {
    app.clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .body(Body::empty())
                .expect("payroll request should be valid"),
        )
        .await
        .expect("payroll API should respond")
        .status()
}

async fn assert_imported_payroll_fails_closed(admin_app: &TestApp, staff_app: &TestApp) {
    assert_eq!(
        payroll_api_status(
            admin_app,
            "/api/admin/stores/UI-STORE/payroll-summary?month=2026-09"
        )
        .await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        payroll_api_status(staff_app, "/api/staff/me/payroll?month=2026-09").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

async fn raw_test_app() -> (axum::Router, SqlitePool, PathBuf) {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-web-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should connect and migrate");
    (create_router(pool.clone()), pool, path)
}

async fn test_app() -> (TestApp, SqlitePool, PathBuf) {
    let (router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-TEST-ADMIN', 'Test Administrator', 'admin', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test administrator should be inserted");
    let session = create_session(&pool, "S-TEST-ADMIN")
        .await
        .expect("test administrator should receive a session");
    (TestApp { router, session }, pool, path)
}

async fn test_app_with_smtp_auth(password: Option<&str>) -> (TestApp, SqlitePool, PathBuf) {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-web-smtp-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should connect and migrate");
    let auth = SmtpAuth::from_password(password.map(str::to_owned));
    let router = create_router_with_smtp_auth(pool.clone(), auth);
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-TEST-ADMIN', 'Test Administrator', 'admin', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test administrator should be inserted");
    let session = create_session(&pool, "S-TEST-ADMIN")
        .await
        .expect("test administrator should receive a session");
    (TestApp { router, session }, pool, path)
}

async fn test_app_with_login_methods(
    login_methods: LoginMethods,
) -> (TestApp, SqlitePool, PathBuf) {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-web-auth-method-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should connect and migrate");
    let router = create_router_with_login_methods(pool.clone(), "", login_methods)
        .expect("test router should accept the configured login methods");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-TEST-ADMIN', 'Test Administrator', 'admin', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test administrator should be inserted");
    let session = create_session(&pool, "S-TEST-ADMIN")
        .await
        .expect("test administrator should receive a session");
    (TestApp { router, session }, pool, path)
}

async fn remove_test_database(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

async fn seed_shift_memberships(pool: &SqlitePool) {
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active'), ('ST-02', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Staff 1', 'staff', 'active', '2024-01-01'), ('S-002', 'Staff 2', 'staff', 'active', '2024-01-01')",
    )
    .execute(pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-001', 'ST-01'), ('S-002', 'ST-01'), ('S-001', 'ST-02')",
    )
    .execute(pool)
    .await
    .expect("store memberships should be inserted");
}

fn monthly_confirmed_shift_save_request(body: Value) -> Request<Body> {
    Request::builder()
        .method("PUT")
        .uri("/api/admin/stores/ST-01/shifts/2025-03")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("request is valid")
}

async fn monthly_confirmed_shift_state(pool: &SqlitePool) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT shift_id, staff_id, status FROM confirmed_shifts WHERE store_id = 'ST-01' AND shift_date LIKE '2025-03-%' ORDER BY shift_id",
    )
    .fetch_all(pool)
    .await
    .expect("month shift state should be readable")
}

#[tokio::test]
async fn health_endpoint_returns_ok_json() {
    // Arrange
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .uri("/healthz")
        .body(Body::empty())
        .expect("request is valid");

    // Act
    let response = app.oneshot(request).await.expect("router responds");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();

    // Assert
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"status":"ok"})
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn readiness_requires_current_migrations_bootstrapped_admin_and_enabled_authentication() {
    let (router, pool, path) = raw_test_app().await;
    let qr_tokens = || {
        let encoded_key = STANDARD.encode([0x33; 32]);
        StoreQrTokenService::from_base64(Some(&encoded_key))
    };
    let passcode_router = create_router_with_login_methods_and_qr_service(
        pool.clone(),
        "",
        LoginMethods::new(true, None),
        qr_tokens(),
    )
    .unwrap();
    let request = || {
        Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .expect("readiness request is valid")
    };

    let unbootstrapped = passcode_router.clone().oneshot(request()).await.unwrap();
    assert_eq!(unbootstrapped.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unbootstrapped.headers()["cache-control"], "no-store");
    let body: Value = serde_json::from_slice(
        &unbootstrapped
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(body, json!({"status":"not_ready"}));

    let liveness = router
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(liveness.status(), StatusCode::OK);

    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('READY-ADMIN', 'Ready Admin', 'admin', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    issue_initial_passcode(&pool, "READY-ADMIN").await.unwrap();

    let ready = passcode_router.clone().oneshot(request()).await.unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    assert_eq!(ready.headers()["cache-control"], "no-store");
    let body: Value =
        serde_json::from_slice(&ready.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body, json!({"status":"ready"}));

    let no_login_method_router = create_router_with_login_methods_and_qr_service(
        pool.clone(),
        "",
        LoginMethods::new(false, None),
        qr_tokens(),
    )
    .unwrap();
    let no_login_method = no_login_method_router.oneshot(request()).await.unwrap();
    assert_eq!(no_login_method.status(), StatusCode::SERVICE_UNAVAILABLE);

    sqlx::query("INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('passcodeLoginEnabled', '{\"enabled\":false}', 'READY-ADMIN')")
        .execute(&pool)
        .await
        .unwrap();
    let disabled_method = passcode_router.clone().oneshot(request()).await.unwrap();
    assert_eq!(disabled_method.status(), StatusCode::SERVICE_UNAVAILABLE);

    sqlx::query("UPDATE global_settings SET setting_value = 'invalid-json' WHERE setting_key = 'passcodeLoginEnabled'")
        .execute(&pool)
        .await
        .unwrap();
    let corrupt_auth_configuration = passcode_router.oneshot(request()).await.unwrap();
    assert_eq!(
        corrupt_auth_configuration.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn readiness_fails_closed_when_migration_metadata_is_unavailable() {
    let (app, pool, path) = test_app().await;
    issue_initial_passcode(&pool, "S-TEST-ADMIN")
        .await
        .expect("admin should be able to authenticate with passcode");
    sqlx::query("DROP TABLE _sqlx_migrations")
        .execute(&pool)
        .await
        .unwrap();

    let response = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert_eq!(body, "{\"status\":\"not_ready\"}");
    assert!(!body.contains("no such table"));
    assert!(!body.contains(path.to_string_lossy().as_ref()));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn readiness_requires_a_valid_persistent_qr_master_key() {
    let (_, pool, path) = raw_test_app().await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('QR-READY-ADMIN', 'QR Ready Admin', 'admin', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    issue_initial_passcode(&pool, "QR-READY-ADMIN")
        .await
        .unwrap();
    let login_methods = LoginMethods::new(true, None);
    let missing_key = create_router_with_login_methods_and_qr_service(
        pool.clone(),
        "",
        login_methods.clone(),
        Err(StoreQrTokenError::MasterKeyMissing),
    )
    .unwrap();
    let invalid_key = create_router_with_login_methods_and_qr_service(
        pool.clone(),
        "",
        login_methods.clone(),
        Err(StoreQrTokenError::InvalidMasterKey),
    )
    .unwrap();
    let encoded_key = STANDARD.encode([0x44; 32]);
    let qr_service = StoreQrTokenService::from_base64(Some(&encoded_key)).unwrap();
    let valid_key = create_router_with_login_methods_and_qr_service(
        pool.clone(),
        "",
        login_methods,
        Ok(qr_service),
    )
    .unwrap();
    let request = || {
        Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .expect("readiness request is valid")
    };

    for router in [missing_key, invalid_key] {
        let response = router.oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(body, json!({"status":"not_ready"}));
    }

    let response = valid_key.oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body, json!({"status":"ready"}));

    remove_test_database(pool, path).await;
}

const DEVELOPMENT_DUMMY_SEED_URI: &str = "/api/admin/development/seed-dummy-data";

fn explicit_development_environment() -> bool {
    std::env::var_os("PALLOG_ENV").is_some_and(|value| value.to_str() == Some("development"))
}

fn development_dummy_seed_request() -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(DEVELOPMENT_DUMMY_SEED_URI)
        .body(Body::empty())
        .expect("seed request should be valid")
}

async fn development_seed_row_counts(pool: &SqlitePool) -> (i64, i64, i64) {
    let stores: i64 =
        sqlx::query_scalar("SELECT count(*) FROM stores WHERE store_id = 'DEV-DEMO-STORE-01'")
            .fetch_one(pool)
            .await
            .expect("demo store count should be queryable");
    let staff: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM staff WHERE staff_id IN ('DEV-DEMO-STAFF-01', 'DEV-DEMO-STAFF-02')",
    )
    .fetch_one(pool)
    .await
    .expect("demo staff count should be queryable");
    let memberships: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM staff_store_memberships WHERE store_id = 'DEV-DEMO-STORE-01' OR staff_id IN ('DEV-DEMO-STAFF-01', 'DEV-DEMO-STAFF-02')",
    )
    .fetch_one(pool)
    .await
    .expect("demo membership count should be queryable");
    (stores, staff, memberships)
}

async fn business_table_row_counts(pool: &SqlitePool) -> (i64, i64, i64) {
    let stores: i64 = sqlx::query_scalar("SELECT count(*) FROM stores")
        .fetch_one(pool)
        .await
        .expect("store row count should be queryable");
    let staff: i64 = sqlx::query_scalar("SELECT count(*) FROM staff")
        .fetch_one(pool)
        .await
        .expect("staff row count should be queryable");
    let memberships: i64 = sqlx::query_scalar("SELECT count(*) FROM staff_store_memberships")
        .fetch_one(pool)
        .await
        .expect("membership row count should be queryable");
    (stores, staff, memberships)
}

async fn development_seed_outcome(response: axum::response::Response) -> serde_json::Value {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("seed response should be readable")
        .to_bytes();
    serde_json::from_slice(&body).expect("seed response should be JSON")
}

#[tokio::test]
async fn development_dummy_seed_route_requires_exact_explicit_environment_and_is_idempotent() {
    let (app, pool, path) = test_app().await;
    let before = business_table_row_counts(&pool).await;
    let anonymous = app
        .router
        .clone()
        .oneshot(development_dummy_seed_request())
        .await
        .expect("anonymous seed request should return an HTTP response");
    let admin = app
        .clone()
        .oneshot(development_dummy_seed_request())
        .await
        .expect("admin seed request should return an HTTP response");

    if !explicit_development_environment() {
        assert_eq!(anonymous.status(), StatusCode::NOT_FOUND);
        assert_eq!(admin.status(), StatusCode::NOT_FOUND);
        assert_eq!(business_table_row_counts(&pool).await, before);
        remove_test_database(pool, path).await;
        return;
    }

    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(development_seed_outcome(admin).await["outcome"], "created");
    assert_eq!(development_seed_row_counts(&pool).await, (1, 2, 2));
    let repeated = app
        .oneshot(development_dummy_seed_request())
        .await
        .expect("repeat seed should return an HTTP response");
    assert_eq!(
        development_seed_outcome(repeated).await["outcome"],
        "already_present"
    );
    assert_eq!(development_seed_row_counts(&pool).await, (1, 2, 2));
    let credentials: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM passcode_credentials WHERE staff_id IN ('DEV-DEMO-STAFF-01', 'DEV-DEMO-STAFF-02')",
    )
    .fetch_one(&pool)
    .await
    .expect("demo credentials count should be queryable");
    assert_eq!(credentials, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn development_dummy_seed_route_requires_admin_and_csrf() {
    if !explicit_development_environment() {
        return;
    }

    let (admin_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('DEV-SEED-STAFF-AUTH', 'Demo Seed Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff actor should be inserted");
    let staff_session = create_session(&pool, "DEV-SEED-STAFF-AUTH")
        .await
        .expect("staff actor should receive a session");
    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: staff_session,
    };
    let staff = staff_app
        .oneshot(development_dummy_seed_request())
        .await
        .expect("staff seed request should return an HTTP response");
    assert_eq!(staff.status(), StatusCode::FORBIDDEN);

    let csrfless = Request::builder()
        .method("POST")
        .uri(DEVELOPMENT_DUMMY_SEED_URI)
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                admin_app.session.session_token, admin_app.session.csrf_token
            ),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::empty())
        .expect("CSRF-less request should be valid HTTP");
    let response = admin_app
        .router
        .clone()
        .oneshot(csrfless)
        .await
        .expect("missing CSRF should return an HTTP response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(development_seed_row_counts(&pool).await, (0, 0, 0));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn development_dummy_seed_refuses_partial_or_conflicting_data_and_rolls_back_failures() {
    if !explicit_development_environment() {
        return;
    }

    let (collision_app, collision_pool, collision_path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('DEV-DEMO-STORE-01', 'Existing Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&collision_pool)
    .await
    .expect("reserved-ID collision should be inserted");
    let collision = collision_app
        .oneshot(development_dummy_seed_request())
        .await
        .expect("reserved-ID conflict should return an HTTP response");
    assert_eq!(collision.status(), StatusCode::CONFLICT);
    assert_eq!(
        development_seed_row_counts(&collision_pool).await,
        (1, 0, 0)
    );
    remove_test_database(collision_pool, collision_path).await;

    let (partial_app, partial_pool, partial_path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('DEV-DEMO-STORE-01', 'Demo Development Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&partial_pool)
    .await
    .expect("partial seed should be inserted");
    let partial = partial_app
        .oneshot(development_dummy_seed_request())
        .await
        .expect("partial state should return an HTTP response");
    assert_eq!(partial.status(), StatusCode::CONFLICT);
    assert_eq!(development_seed_row_counts(&partial_pool).await, (1, 0, 0));
    remove_test_database(partial_pool, partial_path).await;

    let (rollback_app, rollback_pool, rollback_path) = test_app().await;
    sqlx::query(
        "CREATE TRIGGER reject_development_demo_staff BEFORE INSERT ON staff WHEN NEW.staff_id = 'DEV-DEMO-STAFF-02' BEGIN SELECT RAISE(ABORT, 'injected development seed failure'); END",
    )
    .execute(&rollback_pool)
    .await
    .expect("seed failure trigger should be installed");
    let rollback = rollback_app
        .oneshot(development_dummy_seed_request())
        .await
        .expect("database failure should return an HTTP response");
    assert_eq!(rollback.status(), StatusCode::SERVICE_UNAVAILABLE);
    let response_text = String::from_utf8(
        rollback
            .into_body()
            .collect()
            .await
            .expect("failure response body should be readable")
            .to_bytes()
            .to_vec(),
    )
    .expect("failure response should be UTF-8");
    assert!(!response_text.contains("injected"));
    assert_eq!(development_seed_row_counts(&rollback_pool).await, (0, 0, 0));
    remove_test_database(rollback_pool, rollback_path).await;
}

#[tokio::test]
async fn sqlite_diagnostic_is_admin_only_and_never_reports_failed_checks_as_healthy() {
    let (admin_app, pool, path) = test_app().await;
    let request = || {
        Request::builder()
            .uri("/api/admin/diagnostics/sqlite")
            .body(Body::empty())
            .expect("SQLite diagnostic request should be valid")
    };

    let healthy = admin_app
        .clone()
        .oneshot(request())
        .await
        .expect("admin diagnostic should respond");
    assert_eq!(healthy.status(), StatusCode::OK);
    assert_eq!(healthy.headers()["cache-control"], "no-store");
    let healthy: Value = serde_json::from_slice(
        &healthy
            .into_body()
            .collect()
            .await
            .expect("healthy diagnostic body should be readable")
            .to_bytes(),
    )
    .expect("healthy diagnostic should be JSON");
    assert_eq!(healthy["status"], "healthy");
    assert_eq!(healthy["integrityCheck"], "ok");
    assert_eq!(healthy["integrityIssueCount"], 0);
    assert_eq!(healthy["foreignKeyCheck"], "ok");
    assert_eq!(healthy["foreignKeyViolationCount"], 0);
    assert_eq!(healthy["migrations"]["status"], "current");
    assert_eq!(healthy["migrations"]["expectedCount"], 45);
    assert_eq!(healthy["migrations"]["appliedCount"], 45);

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U-DIAGNOSTIC', 'Diagnostic Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("diagnostic staff should be inserted");
    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: create_session(&pool, "U-DIAGNOSTIC")
            .await
            .expect("staff should receive a session"),
    };
    let staff_response = staff_app
        .clone()
        .oneshot(request())
        .await
        .expect("staff diagnostic request should respond");
    assert_eq!(staff_response.status(), StatusCode::FORBIDDEN);
    let anonymous_response = admin_app
        .router
        .clone()
        .oneshot(request())
        .await
        .expect("anonymous diagnostic request should respond");
    assert_eq!(anonymous_response.status(), StatusCode::UNAUTHORIZED);

    let mut connection = pool
        .acquire()
        .await
        .expect("diagnostic test connection should be available");
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut *connection)
        .await
        .expect("test connection should allow a controlled invalid foreign key");
    sqlx::query("CREATE TABLE diagnostic_parent (parent_id INTEGER PRIMARY KEY)")
        .execute(&mut *connection)
        .await
        .expect("diagnostic foreign key parent should be created");
    sqlx::query(
        "CREATE TABLE diagnostic_child (parent_id INTEGER REFERENCES diagnostic_parent(parent_id))",
    )
    .execute(&mut *connection)
    .await
    .expect("diagnostic foreign key child should be created");
    sqlx::query("INSERT INTO diagnostic_child (parent_id) VALUES (999)")
        .execute(&mut *connection)
        .await
        .expect("controlled foreign key violation should be inserted");
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut *connection)
        .await
        .expect("test connection should restore foreign key enforcement");
    drop(connection);

    let foreign_key_failure = admin_app
        .clone()
        .oneshot(request())
        .await
        .expect("foreign key diagnostic should respond");
    assert_eq!(foreign_key_failure.status(), StatusCode::OK);
    let foreign_key_failure: Value = serde_json::from_slice(
        &foreign_key_failure
            .into_body()
            .collect()
            .await
            .expect("foreign key diagnostic body should be readable")
            .to_bytes(),
    )
    .expect("foreign key diagnostic should be JSON");
    assert_eq!(foreign_key_failure["status"], "failed");
    assert_eq!(foreign_key_failure["integrityCheck"], "ok");
    assert_eq!(foreign_key_failure["foreignKeyCheck"], "failed");
    assert_eq!(foreign_key_failure["foreignKeyViolationCount"], 1);

    let latest_migration: i64 =
        sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&pool)
            .await
            .expect("latest successful migration should be available");
    sqlx::query("UPDATE _sqlx_migrations SET checksum = X'00' WHERE version = ?")
        .bind(latest_migration)
        .execute(&pool)
        .await
        .expect("migration checksum should be changed for the drift check");
    let checksum_failure = admin_app
        .clone()
        .oneshot(request())
        .await
        .expect("migration checksum diagnostic should respond");
    assert_eq!(checksum_failure.status(), StatusCode::OK);
    let checksum_failure: Value = serde_json::from_slice(
        &checksum_failure
            .into_body()
            .collect()
            .await
            .expect("migration checksum diagnostic body should be readable")
            .to_bytes(),
    )
    .expect("migration checksum diagnostic should be JSON");
    assert_eq!(checksum_failure["status"], "failed");
    assert_eq!(checksum_failure["migrations"]["status"], "drift");
    assert_eq!(checksum_failure["migrations"]["appliedCount"], 45);
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = ?")
        .bind(latest_migration)
        .execute(&pool)
        .await
        .expect("migration history row should be removed for the drift check");
    let migration_failure = admin_app
        .clone()
        .oneshot(request())
        .await
        .expect("migration diagnostic should respond");
    assert_eq!(migration_failure.status(), StatusCode::OK);
    let migration_failure: Value = serde_json::from_slice(
        &migration_failure
            .into_body()
            .collect()
            .await
            .expect("migration diagnostic body should be readable")
            .to_bytes(),
    )
    .expect("migration diagnostic should be JSON");
    assert_eq!(migration_failure["status"], "failed");
    assert_eq!(migration_failure["migrations"]["status"], "drift");
    assert_eq!(migration_failure["migrations"]["expectedCount"], 45);
    assert_eq!(migration_failure["migrations"]["appliedCount"], 44);

    sqlx::query("DROP TABLE _sqlx_migrations")
        .execute(&pool)
        .await
        .expect("migration history table should be dropped for the database error check");
    let unavailable = admin_app
        .oneshot(request())
        .await
        .expect("unavailable diagnostic should respond");
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unavailable.headers()["cache-control"], "no-store");
    let unavailable_body = String::from_utf8(
        unavailable
            .into_body()
            .collect()
            .await
            .expect("unavailable diagnostic body should be readable")
            .to_bytes()
            .to_vec(),
    )
    .expect("unavailable diagnostic body should be UTF-8");
    assert!(unavailable_body.contains("diagnostic_unavailable"));
    assert!(!unavailable_body.contains("no such table"));
    assert!(!unavailable_body.contains(path.to_string_lossy().as_ref()));
    assert!(!unavailable_body.contains("SELECT version"));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn migration_dry_run_route_is_admin_only_csrf_protected_and_no_store() {
    const ATTENDANCE_HEADERS: &str = "SourceLogId,StoreId,StaffId,LocalDate,TargetMonth,ClockInAt,ClockOutAt,BreakMinutesAuto,BreakMinutesOverride,Status,LastEditedBy,LastEditedAt,EditableBySelfUntil,Note,WorkedMinutes,NightMinutes,OvertimeMinutes,BasePay,NightPay,OvertimePay,TotalPay,ClockInViaQr,ClockOutViaQr,OvertimeMinutesOverride,TransportCost,OtherCost,ExpenseMemo";
    let (admin, pool, path) = test_app().await;
    let package = json!({
        "staff": "StaffId,Name,Email,Role,Phone,Status,JoinDate,Note",
        "wageHistory": "WageId,StaffId,HourlyWage,EffectiveFrom,EffectiveTo,CreatedBy,CreatedAt",
        "stores": "店舗ID,店舗名,タイムゾーン,状態",
        "memberships": "StoreId,StaffId",
        "storeSettings": "StoreId,Key,Value",
        "globalSettings": "Key,Value",
        "shiftRequests": "RequestId,StaffId,TargetMonth,Date,PreferredStart,PreferredEnd,Note,SubmittedAt",
        "confirmedShifts": "SourceShiftId,StoreId,StaffId,Date,StartTime,EndTime,Status,CreatedByEmail,UpdatedAt",
        "attendance": ATTENDANCE_HEADERS,
        "payrollSummary": "StoreId,StaffId,TargetMonth,TotalWorkedMinutes,TotalNightMinutes,TotalOvertimeMinutes,TotalBasePay,TotalNightPay,TotalOvertimePay,TotalPay,Locked",
        "storeExpenses": "SourceExpenseId,StoreId,TargetMonth,Label,Amount,Note,CreatedByEmail,CreatedAt",
        "auditLog": "LogId,Timestamp,ActorEmail,ActorRole,Action,TargetTable,TargetId,BeforeValue,AfterValue"
    });
    let body = serde_json::to_vec(&package).unwrap();
    let request = || {
        Request::builder()
            .method("POST")
            .uri("/api/admin/migration/dry-run")
            .header("content-type", "application/json")
            .body(Body::from(body.clone()))
            .unwrap()
    };

    let response = admin.clone().oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let report: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(report["status"], "ready");
    assert_eq!(report["entities"].as_array().unwrap().len(), 12);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM migration_import_runs")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );

    let apply_request = || {
        Request::builder()
            .method("POST")
            .uri("/api/admin/migration/apply")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&package).unwrap()))
            .unwrap()
    };
    let apply_response = admin.clone().oneshot(apply_request()).await.unwrap();
    assert_eq!(apply_response.status(), StatusCode::CREATED);
    assert_eq!(apply_response.headers()["cache-control"], "no-store");
    let applied: Value = serde_json::from_slice(
        &apply_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(applied["outcome"], "imported");

    let replay = admin.clone().oneshot(apply_request()).await.unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    let replayed: Value =
        serde_json::from_slice(&replay.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(replayed["outcome"], "already_imported");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM migration_import_runs")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );

    let anonymous = admin.router.clone().oneshot(request()).await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U-MIGRATION-STAFF', 'Staff', 'staff', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U-MIGRATION-STAFF").await.unwrap(),
    };
    let forbidden = staff.oneshot(request()).await.unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let csrf_missing = Request::builder()
        .method("POST")
        .uri("/api/admin/migration/dry-run")
        .header("content-type", "application/json")
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                admin.session.session_token, admin.session.csrf_token
            ),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::from(body))
        .unwrap();
    let csrf_response = admin.router.clone().oneshot(csrf_missing).await.unwrap();
    assert_eq!(csrf_response.status(), StatusCode::FORBIDDEN);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn google_sheets_migration_routes_are_admin_only_csrf_protected_and_no_store() {
    let (admin, pool, path) = test_app().await;
    let state_request = || {
        Request::builder()
            .method("GET")
            .uri("/api/admin/migration/google/state")
            .body(Body::empty())
            .unwrap()
    };
    let state = admin.clone().oneshot(state_request()).await.unwrap();
    assert_eq!(state.status(), StatusCode::OK);
    assert_eq!(state.headers()["cache-control"], "no-store");
    let state_body: Value =
        serde_json::from_slice(&state.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(state_body["phase"], "idle");

    let anonymous = admin.router.clone().oneshot(state_request()).await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U-SHEETS-STAFF', 'Staff', 'staff', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U-SHEETS-STAFF").await.unwrap(),
    };
    let staff_forbidden = staff.clone().oneshot(state_request()).await.unwrap();
    assert_eq!(staff_forbidden.status(), StatusCode::FORBIDDEN);

    let start_body = serde_json::to_vec(&json!({
        "action":"inspect",
        "sourceUrl":"https://docs.google.com/spreadsheets/d/1Abcdefghijklmnopqrstuvwxyz_0123456789-ABCD/edit",
        "storeId":"ST-01",
        "allStaffOneStore":true
    }))
    .unwrap();
    let admin_missing_csrf = Request::builder()
        .method("POST")
        .uri("/api/admin/migration/google/start")
        .header("content-type", "application/json")
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                admin.session.session_token, admin.session.csrf_token
            ),
        )
        .body(Body::from(start_body.clone()))
        .unwrap();
    let csrf_denied = admin
        .router
        .clone()
        .oneshot(admin_missing_csrf)
        .await
        .unwrap();
    assert_eq!(csrf_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(csrf_denied.headers()["cache-control"], "no-store");

    let configured_but_unavailable = Request::builder()
        .method("POST")
        .uri("/api/admin/migration/google/start")
        .header("content-type", "application/json")
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .header("x-csrf-token", admin.session.csrf_token.as_str())
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                admin.session.session_token, admin.session.csrf_token
            ),
        )
        .body(Body::from(start_body))
        .unwrap();
    let unavailable = admin
        .router
        .clone()
        .oneshot(configured_but_unavailable)
        .await
        .unwrap();
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unavailable.headers()["cache-control"], "no-store");
    let unavailable_body = unavailable.into_body().collect().await.unwrap().to_bytes();
    let unavailable_text = String::from_utf8(unavailable_body.to_vec()).unwrap();
    assert!(unavailable_text.contains("google_sheets_unavailable"));
    assert!(!unavailable_text.contains("client_secret"));

    for (uri, body) in [
        (
            "/api/admin/migration/google/dry-run",
            json!({"sourceId":"sample-source","unsupportedAcknowledged":true}),
        ),
        (
            "/api/admin/migration/google/apply",
            json!({"sourceId":"sample-source"}),
        ),
    ] {
        let anonymous = admin
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "{uri}");

        let missing_csrf = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("host", "localhost")
            .header("origin", "http://localhost")
            .header(
                "cookie",
                format!(
                    "pallog_session={}; pallog_csrf={}",
                    admin.session.session_token, admin.session.csrf_token
                ),
            )
            .body(Body::from(body.to_string()))
            .unwrap();
        let csrf_denied = admin.router.clone().oneshot(missing_csrf).await.unwrap();
        assert_eq!(csrf_denied.status(), StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(csrf_denied.headers()["cache-control"], "no-store");

        let staff_forbidden = staff
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("host", "localhost")
                    .header("origin", "http://localhost")
                    .header("x-csrf-token", staff.session.csrf_token.as_str())
                    .header(
                        "cookie",
                        format!(
                            "pallog_session={}; pallog_csrf={}",
                            staff.session.session_token, staff.session.csrf_token
                        ),
                    )
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(staff_forbidden.status(), StatusCode::FORBIDDEN, "{uri}");

        // 管理者は認可を通過してハンドラーに到達する。検査済みソースがないため期限切れになる。
        let admin_allowed = admin
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("host", "localhost")
                    .header("origin", "http://localhost")
                    .header("x-csrf-token", admin.session.csrf_token.as_str())
                    .header(
                        "cookie",
                        format!(
                            "pallog_session={}; pallog_csrf={}",
                            admin.session.session_token, admin.session.csrf_token
                        ),
                    )
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_allowed.status(), StatusCode::CONFLICT, "{uri}");
        assert_eq!(admin_allowed.headers()["cache-control"], "no-store");
        let admin_body = admin_allowed
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let admin_body: Value = serde_json::from_slice(&admin_body).unwrap();
        assert_eq!(
            admin_body["error"], "google_sheets_session_expired",
            "{uri}"
        );
    }

    let public_guide = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/help/google-sheets")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(public_guide.status(), StatusCode::OK);
    assert_eq!(public_guide.headers()["cache-control"], "no-store");
    let guide = public_guide.into_body().collect().await.unwrap().to_bytes();
    let guide = String::from_utf8(guide.to_vec()).unwrap();
    assert!(guide.contains("スマートフォンだけで確認できます"));
    assert!(guide.contains("この画面例を画像で保存・共有"));
    assert!(guide.contains("合成例だけ"));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn unauthenticated_requests_cannot_reach_api_routes() {
    let (app, pool, path) = raw_test_app().await;
    for (method, uri) in [
        ("GET", "/api/stores"),
        ("PATCH", "/api/stores/ST-01/name"),
        ("PATCH", "/api/stores/ST-01/timezone"),
        ("GET", "/api/staff/me/attendance/today"),
        ("GET", "/api/staff/me/attendance?month=2026-11"),
        ("GET", "/api/staff/me/payroll?month=2026-11"),
        ("GET", "/api/admin/stores/S1/attendance?month=2026-11"),
        ("GET", "/api/admin/settings/smtp"),
        ("PUT", "/api/admin/settings/smtp"),
        ("POST", "/api/admin/stores/S1/payroll/recompute/2026-11"),
        ("PUT", "/api/admin/stores/S1/attendance/1/other-expense"),
        ("DELETE", "/api/admin/stores/S1/attendance/1/other-expense"),
        (
            "PUT",
            "/api/admin/stores/S1/attendance/1/other-expense/memo",
        ),
        ("GET", "/api/admin/stores/S1/expenses?month=2026-11"),
        ("POST", "/api/admin/stores/S1/expenses"),
        ("DELETE", "/api/admin/stores/S1/expenses/SE-test"),
        ("POST", "/api/staff/me/attendance/missed-clock-in"),
        ("PUT", "/api/staff/me/attendance/1/times"),
        ("PUT", "/api/staff/me/attendance/1/break"),
        ("PUT", "/api/staff/me/attendance/1/break-intervals"),
        ("PUT", "/api/admin/stores/S1/attendance/1/break-intervals"),
        ("PUT", "/api/staff/me/attendance/1/memo"),
        ("PUT", "/api/staff/me/attendance/1/memo"),
        ("POST", "/api/payroll/calculate"),
        ("POST", "/api/attendance/clock-in"),
        ("POST", "/api/attendance/clock-out"),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .expect("request is valid");
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {uri}"
        );
    }
    for uri in ["/", "/admin", "/admin/attendance", "/admin/payroll"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "GET {uri}");
        assert_eq!(response.headers().get("location").unwrap(), "/login");
    }
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn clock_page_is_common_and_clock_in_records_the_authenticated_member_store() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("administrator membership should be inserted");
    let clock_page = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/clock")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let clock_page_status = clock_page.status();
    let clock_page_body = clock_page
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let request = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-in")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"storeId":"S1"}"#))
        .expect("request is valid");

    // Act
    let response = app.clone().oneshot(request).await.expect("router responds");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let repeat_request = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-in")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"storeId":"S1"}"#))
        .expect("request is valid");
    let repeated_response = app.oneshot(repeat_request).await.expect("router responds");
    let repeated_status = repeated_response.status();
    let repeated_body = repeated_response
        .into_body()
        .collect()
        .await
        .expect("repeated response body is readable")
        .to_bytes();

    // Assert
    assert_eq!(clock_page_status, StatusCode::OK);
    let clock_html = String::from_utf8_lossy(&clock_page_body);
    assert!(clock_html.contains("/api/attendance/clock-in"));
    assert!(clock_html.contains("href=\"/help\""));
    assert_eq!(status, StatusCode::CREATED);
    let response: Value = serde_json::from_slice(&body).expect("clock-in response is JSON");
    let repeated: Value =
        serde_json::from_slice(&repeated_body).expect("repeated clock-in response is JSON");
    assert_eq!(response["staffId"], "S-TEST-ADMIN");
    assert_eq!(response["storeId"], "S1");
    assert_eq!(response["qrUsed"], false);
    assert_eq!(response["alreadyRecorded"], false);
    assert_eq!(response["clockOutAt"], Value::Null);
    assert_eq!(repeated_status, StatusCode::OK);
    assert_eq!(repeated["attendanceId"], response["attendanceId"]);
    assert_eq!(repeated["clockInAt"], response["clockInAt"]);
    assert_eq!(repeated["alreadyRecorded"], true);
    assert_eq!(repeated["clockOutAt"], Value::Null);
    let (staff_id, store_id, local_date, clock_in_at, qr_used): (String, String, String, i64, i64) =
        sqlx::query_as(
            "SELECT staff_id, store_id, local_date, clock_in_at, clock_in_qr_used FROM attendance",
        )
        .fetch_one(&pool)
        .await
        .expect("attendance row should be stored");
    assert_eq!(staff_id, "S-TEST-ADMIN");
    assert_eq!(store_id, "S1");
    assert_eq!(response["localDate"], local_date);
    assert!(clock_in_at > 0);
    assert_eq!(qr_used, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn clock_in_rejects_inactive_or_unlinked_stores_and_csrf_failures() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ACTIVE', 'Active', 'Asia/Tokyo', 'active'), ('INACTIVE', 'Inactive', 'Asia/Tokyo', 'inactive')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'ACTIVE'), ('S-TEST-ADMIN', 'INACTIVE')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    let body = r#"{"storeId":"ACTIVE"}"#;
    let invalid_csrf = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-in")
        .header("content-type", "application/json")
        .header(
            "cookie",
            format!("pallog_session={}", app.session.session_token),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::from(body))
        .expect("request is valid");
    let inactive_request = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-in")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"storeId":"INACTIVE"}"#))
        .expect("request is valid");
    let client_timestamp_request = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-in")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"storeId":"ACTIVE","clockInAt":1793491200}"#))
        .expect("request is valid");

    // Act
    let csrf_response = app
        .router
        .clone()
        .oneshot(invalid_csrf)
        .await
        .expect("router responds");
    let inactive_response = app
        .clone()
        .oneshot(inactive_request)
        .await
        .expect("router responds");
    let client_timestamp_response = app
        .clone()
        .oneshot(client_timestamp_request)
        .await
        .expect("router responds");
    let unlinked_app = app.clone();
    sqlx::query("DELETE FROM staff_store_memberships WHERE store_id = 'ACTIVE'")
        .execute(&pool)
        .await
        .expect("membership should be removed");
    let unlinked_request = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-in")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .expect("request is valid");
    let unlinked_response = unlinked_app
        .oneshot(unlinked_request)
        .await
        .expect("router responds");

    // Assert
    assert_eq!(csrf_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(inactive_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(client_timestamp_response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(unlinked_response.status(), StatusCode::FORBIDDEN);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attendance")
        .fetch_one(&pool)
        .await
        .expect("attendance count should be readable");
    assert_eq!(count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn clock_in_qr_is_store_and_local_day_bound_and_store_picker_is_membership_scoped() {
    // Arrange
    let (base_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("membership should be inserted");
    let encoded_key = STANDARD.encode([0x17; 32]);
    let qr_service = StoreQrTokenService::from_base64(Some(&encoded_key))
        .expect("test QR service should be created");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time should be after the Unix epoch")
        .as_secs();
    let now = i64::try_from(now).expect("current time should fit Unix seconds");
    let local_date = chrono::DateTime::from_timestamp(now, 0)
        .expect("current time should be representable")
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .format("%Y-%m-%d")
        .to_string();
    let wrong_store_token = qr_service
        .create_token("S2", &local_date)
        .expect("S2 QR token should be created");
    let correct_store_token = qr_service
        .create_token("S1", &local_date)
        .expect("S1 QR token should be created");
    let app = TestApp {
        router: create_router_with_clock_qr_service(pool.clone(), qr_service),
        session: base_app.session,
    };
    let stores_request = Request::builder()
        .uri("/api/attendance/clock-in/stores")
        .body(Body::empty())
        .expect("request is valid");
    let mismatch_request = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-in")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "storeId": "S1",
                "qrDate": local_date,
                "qrToken": wrong_store_token
            })
            .to_string(),
        ))
        .expect("request is valid");
    let valid_request = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-in")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "storeId": "S1",
                "qrDate": local_date,
                "qrToken": correct_store_token
            })
            .to_string(),
        ))
        .expect("request is valid");

    // Act
    let stores_response = app
        .clone()
        .oneshot(stores_request)
        .await
        .expect("router responds");
    let stores_body = stores_response
        .into_body()
        .collect()
        .await
        .expect("store list body is readable")
        .to_bytes();
    let mismatch_response = app
        .clone()
        .oneshot(mismatch_request)
        .await
        .expect("router responds");
    let valid_response = app.oneshot(valid_request).await.expect("router responds");
    let valid_status = valid_response.status();
    let valid_body = valid_response
        .into_body()
        .collect()
        .await
        .expect("clock-in body is readable")
        .to_bytes();

    // Assert
    assert_eq!(
        serde_json::from_slice::<Value>(&stores_body).expect("store list is JSON"),
        json!([{"storeId":"S1","name":"Store 1","timezone":"Asia/Tokyo","status":"active"}])
    );
    assert_eq!(mismatch_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(valid_status, StatusCode::CREATED);
    let response: Value = serde_json::from_slice(&valid_body).expect("clock-in response is JSON");
    assert_eq!(response["storeId"], "S1");
    assert_eq!(response["localDate"], local_date);
    assert_eq!(response["qrUsed"], true);
    let (store_id, qr_used): (String, i64) =
        sqlx::query_as("SELECT store_id, clock_in_qr_used FROM attendance")
            .fetch_one(&pool)
            .await
            .expect("valid QR should create one attendance row");
    assert_eq!(store_id, "S1");
    assert_eq!(qr_used, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn registered_kiosk_issues_active_store_local_date_and_signed_relative_url() {
    let (base_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', '中央店', 'Asia/Tokyo', 'active'), ('S2', '停止店舗', 'America/Los_Angeles', 'inactive')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("administrator should belong to the QR store");
    let encoded_key = STANDARD.encode([0x7a; 32]);
    let qr_service = StoreQrTokenService::from_base64(Some(&encoded_key))
        .expect("test QR service should be created");
    let app = TestApp {
        router: create_router_with_clock_qr_service(pool.clone(), qr_service),
        session: base_app.session,
    };

    let admin_session_without_device = app
        .clone()
        .oneshot_with_peer(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("admin-only kiosk QR request is valid"),
            "127.0.0.1:3001",
        )
        .await
        .expect("router responds");
    assert_eq!(
        admin_session_without_device.status(),
        StatusCode::UNAUTHORIZED,
        "an admin login alone must not grant kiosk QR access"
    );

    let registered = app
        .clone()
        .oneshot_with_peer(
            Request::builder()
                .method("POST")
                .uri("/api/clock-kiosk/stores/S1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"deviceName":"中央店タブレット"}).to_string(),
                ))
                .expect("device registration request is valid"),
            "127.0.0.1:3001",
        )
        .await
        .expect("router responds");
    assert_eq!(registered.status(), StatusCode::CREATED);
    let set_cookie = registered.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .expect("registered device cookie is text")
        .to_owned();
    let kiosk_token = set_cookie
        .split(';')
        .next()
        .and_then(|cookie| cookie.split_once('='))
        .filter(|(name, _)| *name == "pallog_clock_kiosk")
        .map(|(_, value)| value.to_owned())
        .expect("registration should set the kiosk cookie");

    let response = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("QR request is valid"),
            "127.0.0.1:3001",
            Some(&kiosk_token),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value = serde_json::from_slice(
        &response
            .into_body()
            .collect()
            .await
            .expect("response body is readable")
            .to_bytes(),
    )
    .expect("QR response is JSON");
    assert_eq!(body["storeId"], "S1");
    assert_eq!(body["storeName"], "中央店");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time should be after the Unix epoch")
        .as_secs();
    let now = i64::try_from(now).expect("current time should fit Unix seconds");
    let expected_date = chrono::DateTime::from_timestamp(now, 0)
        .expect("current time should be representable")
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .format("%Y-%m-%d")
        .to_string();
    assert_eq!(body["localDate"], expected_date);
    let clock_url = body["clockUrl"].as_str().expect("clock URL should be text");
    assert!(clock_url.starts_with("/clock?"));
    let parsed = url::Url::parse(&format!("http://localhost{clock_url}"))
        .expect("clock URL should be relative to the current application origin");
    assert_eq!(parsed.path(), "/clock");
    assert_eq!(
        parsed
            .query_pairs()
            .find(|(key, _)| key == "store_id")
            .expect("store ID should exist")
            .1,
        "S1"
    );
    let date = parsed
        .query_pairs()
        .find(|(key, _)| key == "date")
        .expect("QR date should exist")
        .1
        .to_string();
    let token = parsed
        .query_pairs()
        .find(|(key, _)| key == "token")
        .expect("QR signature should exist")
        .1
        .to_string();
    assert_eq!(date, expected_date);
    StoreQrTokenService::from_base64(Some(&encoded_key))
        .unwrap()
        .verify_token("S1", &date, &token)
        .expect("issued store/date signature should validate");

    let wrong_store_response = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S2/qr")
                .body(Body::empty())
                .expect("wrong-store QR request is valid"),
            "127.0.0.1:3001",
            Some(&kiosk_token),
        )
        .await
        .expect("router responds");
    assert_eq!(wrong_store_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(wrong_store_response.headers()["cache-control"], "no-store");

    sqlx::query("UPDATE stores SET status = 'inactive' WHERE store_id = 'S1'")
        .execute(&pool)
        .await
        .expect("the registered kiosk store should be deactivated for this check");
    let inactive_store_response = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("inactive-store QR request is valid"),
            "203.0.113.77:3001",
            Some(&kiosk_token),
        )
        .await
        .expect("router responds");
    assert_eq!(inactive_store_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        inactive_store_response.headers()["cache-control"],
        "no-store"
    );
    sqlx::query("UPDATE stores SET status = 'active' WHERE store_id = 'S1'")
        .execute(&pool)
        .await
        .expect("the registered kiosk store should be restored for later checks");

    let old_admin_endpoint = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/clock-qr")
                .body(Body::empty())
                .expect("old admin QR request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(old_admin_endpoint.status(), StatusCode::NOT_FOUND);

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('QR-STAFF', 'QR Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff account should be inserted");
    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "QR-STAFF")
            .await
            .expect("staff member should receive a session"),
    };
    let staff_response = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/clock-qr")
                .body(Body::empty())
                .expect("staff QR request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(staff_response.status(), StatusCode::NOT_FOUND);

    let anonymous_response = app
        .router
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/clock-qr")
                .body(Body::empty())
                .expect("anonymous QR request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous_response.status(), StatusCode::NOT_FOUND);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn clock_qr_kiosk_requires_registered_store_browser_and_admin_can_revoke_it() {
    let (base_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', '中央店', 'Asia/Tokyo', 'active'), ('S2', '西店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-TEST-STAFF', 'Test Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let encoded_key = STANDARD.encode([0x7b; 32]);
    let qr_service = StoreQrTokenService::from_base64(Some(&encoded_key))
        .expect("test QR service should be created");
    let app = TestApp {
        router: create_router_with_login_methods_and_qr_service(
            pool.clone(),
            "",
            LoginMethods::default(),
            Ok(qr_service),
        )
        .expect("router should be configured"),
        session: base_app.session,
    };

    let unregistered_device = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/device")
                .body(Body::empty())
                .expect("device status request is valid"),
            "198.51.100.10:3001",
            None,
        )
        .await
        .expect("router responds");
    assert_eq!(unregistered_device.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unregistered_device.headers()["cache-control"], "no-store");

    let missing_csrf = Request::builder()
        .method("POST")
        .uri("/api/clock-kiosk/stores/S1/enroll")
        .header("content-type", "application/json")
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                app.session.session_token, app.session.csrf_token
            ),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::from(json!({"deviceName":"Front Tablet"}).to_string()))
        .expect("CSRF regression request is valid HTTP");
    let mut missing_csrf = missing_csrf;
    missing_csrf.extensions_mut().insert(ConnectInfo(
        "198.51.100.10:3001"
            .parse::<SocketAddr>()
            .expect("peer is valid"),
    ));
    let csrf_denied = app
        .router
        .clone()
        .oneshot(missing_csrf)
        .await
        .expect("router responds");
    assert_eq!(csrf_denied.status(), StatusCode::FORBIDDEN);

    let registration = app
        .clone()
        .oneshot_with_peer(
            Request::builder()
                .method("POST")
                .uri("/api/clock-kiosk/stores/S1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(json!({"deviceName":"Front Tablet"}).to_string()))
                .expect("registration request is valid"),
            "198.51.100.10:3001",
        )
        .await
        .expect("router responds");
    assert_eq!(registration.status(), StatusCode::CREATED);
    assert_eq!(registration.headers()["cache-control"], "no-store");
    let set_cookie = registration.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .expect("device cookie is text")
        .to_owned();
    assert!(set_cookie.starts_with("pallog_clock_kiosk="));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(set_cookie.contains("Path=/api/clock-kiosk"));
    assert!(set_cookie.contains("Max-Age=31536000"));
    assert!(!set_cookie.contains("Domain="));
    let token = set_cookie
        .split(';')
        .next()
        .and_then(|cookie| cookie.split_once('='))
        .map(|(_, value)| value.to_owned())
        .expect("device token should be set");
    let registration_body: Value = serde_json::from_slice(
        &registration
            .into_body()
            .collect()
            .await
            .expect("registration response body is readable")
            .to_bytes(),
    )
    .expect("registration response is JSON");
    assert_eq!(registration_body["storeId"], "S1");
    assert_eq!(registration_body["deviceName"], "Front Tablet");
    assert!(!registration_body.to_string().contains(&token));

    let stored_token_hash: String =
        sqlx::query_scalar("SELECT token_hash FROM store_clock_qr_devices WHERE device_id = ?")
            .bind(
                registration_body["deviceId"]
                    .as_str()
                    .expect("device ID is text"),
            )
            .fetch_one(&pool)
            .await
            .expect("device digest should be persisted");
    let expected_hash = format!("{:x}", Sha256::digest(token.as_bytes()));
    assert_eq!(stored_token_hash, expected_hash);
    assert_ne!(stored_token_hash, token);

    let repeat_registration = app
        .clone()
        .oneshot_with_peer_admin_and_kiosk_cookie(
            Request::builder()
                .method("POST")
                .uri("/api/clock-kiosk/stores/S1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(json!({"deviceName":"Front Tablet"}).to_string()))
                .expect("repeat registration request is valid"),
            "203.0.113.20:3001",
            &token,
        )
        .await
        .expect("router responds");
    assert_eq!(repeat_registration.status(), StatusCode::OK);
    assert!(
        repeat_registration
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .is_none()
    );
    let device_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store_clock_qr_devices WHERE store_id = 'S1' AND revoked_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("device count should be queryable");
    assert_eq!(device_count, 1);

    let other_store_registration = app
        .clone()
        .oneshot_with_peer_admin_and_kiosk_cookie(
            Request::builder()
                .method("POST")
                .uri("/api/clock-kiosk/stores/S2/enroll")
                .header("content-type", "application/json")
                .body(Body::from(json!({"deviceName":"Front Tablet"}).to_string()))
                .expect("other-store registration request is valid"),
            "203.0.113.20:3001",
            &token,
        )
        .await
        .expect("router responds");
    assert_eq!(other_store_registration.status(), StatusCode::CONFLICT);

    let device_status = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/device")
                .body(Body::empty())
                .expect("paired-device status request is valid"),
            "192.0.2.5:3001",
            Some(&token),
        )
        .await
        .expect("router responds");
    assert_eq!(device_status.status(), StatusCode::OK);
    let device_status_body: Value = serde_json::from_slice(
        &device_status
            .into_body()
            .collect()
            .await
            .expect("device status body is readable")
            .to_bytes(),
    )
    .expect("device status is JSON");
    assert_eq!(device_status_body["storeId"], "S1");
    assert!(!device_status_body.to_string().contains(&token));

    for peer in ["192.0.2.5:3001", "203.0.113.77:3001"] {
        let kiosk_qr = app
            .clone()
            .oneshot_with_peer_and_kiosk_cookie(
                Request::builder()
                    .uri("/api/clock-kiosk/stores/S1/qr")
                    .body(Body::empty())
                    .expect("kiosk QR request is valid"),
                peer,
                Some(&token),
            )
            .await
            .expect("router responds");
        assert_eq!(kiosk_qr.status(), StatusCode::OK);
        assert_eq!(kiosk_qr.headers()["cache-control"], "no-store");
    }

    let wrong_store_qr = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S2/qr")
                .body(Body::empty())
                .expect("wrong-store QR request is valid"),
            "203.0.113.77:3001",
            Some(&token),
        )
        .await
        .expect("router responds");
    assert_eq!(wrong_store_qr.status(), StatusCode::FORBIDDEN);

    let old_admin_qr_route = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/clock-qr")
                .body(Body::empty())
                .expect("legacy admin QR request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(old_admin_qr_route.status(), StatusCode::NOT_FOUND);

    let invalid_cookie = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("invalid-cookie QR request is valid"),
            "203.0.113.77:3001",
            Some("not-a-valid-device-token"),
        )
        .await
        .expect("router responds");
    assert_eq!(invalid_cookie.status(), StatusCode::UNAUTHORIZED);

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-TEST-STAFF")
            .await
            .expect("staff account should receive a session"),
    };
    let staff_kiosk_qr = staff_app
        .clone()
        .oneshot_with_peer(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("staff-only kiosk QR request is valid"),
            "192.0.2.55:3001",
        )
        .await
        .expect("router responds");
    assert_eq!(
        staff_kiosk_qr.status(),
        StatusCode::UNAUTHORIZED,
        "a staff login alone must not grant kiosk QR access"
    );
    let staff_device_list = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/clock-qr-devices")
                .body(Body::empty())
                .expect("staff device-list request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(staff_device_list.status(), StatusCode::FORBIDDEN);

    let device_list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/clock-qr-devices")
                .body(Body::empty())
                .expect("admin device-list request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(device_list.status(), StatusCode::OK);
    let device_list_body: Value = serde_json::from_slice(
        &device_list
            .into_body()
            .collect()
            .await
            .expect("device list body is readable")
            .to_bytes(),
    )
    .expect("device list is JSON");
    assert_eq!(
        device_list_body
            .as_array()
            .expect("device list is an array")
            .len(),
        1
    );
    assert!(!device_list_body.to_string().contains(&token));

    let revoke = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "/api/admin/stores/S1/clock-qr-devices/{}",
                    registration_body["deviceId"]
                        .as_str()
                        .expect("device ID is text")
                ))
                .body(Body::empty())
                .expect("device revocation request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(revoke.status(), StatusCode::NO_CONTENT);

    let revoked_device = app
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("revoked kiosk QR request is valid"),
            "203.0.113.77:3001",
            Some(&token),
        )
        .await
        .expect("router responds");
    assert_eq!(revoked_device.status(), StatusCode::UNAUTHORIZED);

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('store.clock_qr_device.register', 'store.clock_qr_device.revoke') AND actor_staff_id = 'S-TEST-ADMIN' AND target_store_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("register and revoke audit should be queryable");
    assert_eq!(audit_count, 2);
    let audit_json: String = sqlx::query_scalar(
        "SELECT group_concat(COALESCE(before_json, '') || COALESCE(after_json, '')) FROM audit_log WHERE action LIKE 'store.clock_qr_device.%'",
    )
    .fetch_one(&pool)
    .await
    .expect("device audit content should be queryable");
    assert!(!audit_json.contains(&token));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn registered_kiosk_rejects_server_expired_cookie_and_allows_admin_reenrollment() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', '中央店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    let old_token = URL_SAFE_NO_PAD.encode([0x41; 32]);
    let old_token_hash = format!("{:x}", Sha256::digest(old_token.as_bytes()));
    sqlx::query(
        "INSERT INTO store_clock_qr_devices (device_id, store_id, token_hash, device_name, created_by_staff_id) VALUES ('EXPIRED-DEVICE', 'S1', ?, 'Expired Tablet', 'S-TEST-ADMIN')",
    )
    .bind(old_token_hash)
    .execute(&pool)
    .await
    .expect("synthetic device should be inserted");
    sqlx::query(
        "UPDATE store_clock_qr_devices SET created_at = datetime('now', '-366 days') WHERE device_id = 'EXPIRED-DEVICE'",
    )
    .execute(&pool)
    .await
    .expect("device should be expired for the regression test");

    let expired_device = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/device")
                .body(Body::empty())
                .expect("expired device request is valid"),
            "192.0.2.45:3001",
            Some(&old_token),
        )
        .await
        .expect("router responds");
    assert_eq!(expired_device.status(), StatusCode::UNAUTHORIZED);

    let expired_qr = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("expired QR request is valid"),
            "192.0.2.45:3001",
            Some(&old_token),
        )
        .await
        .expect("router responds");
    assert_eq!(expired_qr.status(), StatusCode::UNAUTHORIZED);

    let device_list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/clock-qr-devices")
                .body(Body::empty())
                .expect("admin device list request is valid"),
        )
        .await
        .expect("router responds");
    let device_list_body: Value = serde_json::from_slice(
        &device_list
            .into_body()
            .collect()
            .await
            .expect("device list body is readable")
            .to_bytes(),
    )
    .expect("device list is JSON");
    assert_eq!(device_list_body[0]["status"], "expired");

    let reenrollment = app
        .clone()
        .oneshot_with_peer_admin_and_kiosk_cookie(
            Request::builder()
                .method("POST")
                .uri("/api/clock-kiosk/stores/S1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(json!({"deviceName":"Front Tablet"}).to_string()))
                .expect("reenrollment request is valid"),
            "192.0.2.45:3001",
            &old_token,
        )
        .await
        .expect("router responds");
    assert_eq!(reenrollment.status(), StatusCode::CREATED);
    let new_cookie = reenrollment.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .expect("renewed device cookie is text");
    let new_token = new_cookie
        .split(';')
        .next()
        .and_then(|cookie| cookie.split_once('='))
        .map(|(_, value)| value.to_owned())
        .expect("new device token should be set");
    assert_ne!(new_token, old_token);

    let renewed_device = app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/device")
                .body(Body::empty())
                .expect("renewed device request is valid"),
            "192.0.2.45:3001",
            Some(&new_token),
        )
        .await
        .expect("router responds");
    assert_eq!(renewed_device.status(), StatusCode::OK);

    let old_device_after_reenrollment = app
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/device")
                .body(Body::empty())
                .expect("old device request is valid"),
            "192.0.2.45:3001",
            Some(&old_token),
        )
        .await
        .expect("router responds");
    assert_eq!(
        old_device_after_reenrollment.status(),
        StatusCode::UNAUTHORIZED
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn registered_kiosk_fails_closed_when_signing_key_or_device_database_is_unavailable() {
    let (base_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', '中央店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    let device_token = URL_SAFE_NO_PAD.encode([0x42; 32]);
    let token_hash = format!("{:x}", Sha256::digest(device_token.as_bytes()));
    sqlx::query(
        "INSERT INTO store_clock_qr_devices (device_id, store_id, token_hash, device_name, created_by_staff_id) VALUES ('DEVICE-1', 'S1', ?, '合成端末', 'S-TEST-ADMIN')",
    )
    .bind(token_hash)
    .execute(&pool)
    .await
    .expect("synthetic registered device should be inserted");

    let missing_key_app = TestApp {
        router: create_router_with_login_methods_and_qr_service(
            pool.clone(),
            "",
            LoginMethods::default(),
            Err(StoreQrTokenError::MasterKeyMissing),
        )
        .expect("router should be configured without a QR signing key"),
        session: base_app.session.clone(),
    };
    let missing_key = missing_key_app
        .clone()
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("missing-key kiosk request is valid"),
            "127.0.0.1:3001",
            Some(&device_token),
        )
        .await
        .expect("router responds");
    assert_eq!(missing_key.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(missing_key.headers()["cache-control"], "no-store");

    sqlx::query("DROP TABLE store_clock_qr_devices")
        .execute(&pool)
        .await
        .expect("controlled schema failure should be created");
    let configured_service = StoreQrTokenService::from_base64(Some(&STANDARD.encode([0x43; 32])))
        .expect("test signing key should be valid");
    let database_failure_app = TestApp {
        router: create_router_with_clock_qr_service(pool.clone(), configured_service),
        session: base_app.session,
    };
    let database_failure = database_failure_app
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("database-failure kiosk request is valid"),
            "127.0.0.1:3001",
            Some(&device_token),
        )
        .await
        .expect("router responds");
    assert_eq!(database_failure.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(database_failure.headers()["cache-control"], "no-store");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn kiosk_device_enrollment_and_revocation_roll_back_when_audit_writes_fail() {
    let (base_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', '中央店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    let qr_service = StoreQrTokenService::from_base64(Some(&STANDARD.encode([0x44; 32])))
        .expect("test QR service should be configured");
    let app = TestApp {
        router: create_router_with_clock_qr_service(pool.clone(), qr_service),
        session: base_app.session,
    };

    sqlx::query("CREATE TRIGGER reject_kiosk_register_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'store.clock_qr_device.register' BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END")
        .execute(&pool)
        .await
        .expect("registration audit failure trigger should be installed");
    let rejected_registration = app
        .clone()
        .oneshot_with_peer(
            Request::builder()
                .method("POST")
                .uri("/api/clock-kiosk/stores/S1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(json!({"deviceName":"合成端末"}).to_string()))
                .expect("registration request is valid"),
            "127.0.0.1:3001",
        )
        .await
        .expect("router responds");
    assert_eq!(
        rejected_registration.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let registered_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM store_clock_qr_devices WHERE store_id = 'S1'")
            .fetch_one(&pool)
            .await
            .expect("device count should be queryable after rejected registration");
    assert_eq!(
        registered_count, 0,
        "failed registration and audit must roll back together"
    );
    sqlx::query("DROP TRIGGER reject_kiosk_register_audit")
        .execute(&pool)
        .await
        .expect("registration audit failure trigger should be removed");

    let registration = app
        .clone()
        .oneshot_with_peer(
            Request::builder()
                .method("POST")
                .uri("/api/clock-kiosk/stores/S1/enroll")
                .header("content-type", "application/json")
                .body(Body::from(json!({"deviceName":"合成端末"}).to_string()))
                .expect("registration request is valid"),
            "127.0.0.1:3001",
        )
        .await
        .expect("router responds");
    assert_eq!(registration.status(), StatusCode::CREATED);
    let cookie = registration.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .expect("device cookie should be text")
        .to_owned();
    let token = cookie
        .split(';')
        .next()
        .and_then(|cookie| cookie.split_once('='))
        .map(|(_, value)| value.to_owned())
        .expect("device token should be present in the cookie");
    let body: Value = serde_json::from_slice(
        &registration
            .into_body()
            .collect()
            .await
            .expect("registration response body is readable")
            .to_bytes(),
    )
    .expect("registration response should be JSON");
    let device_id = body["deviceId"]
        .as_str()
        .expect("device ID should be text")
        .to_owned();

    sqlx::query("CREATE TRIGGER reject_kiosk_revoke_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'store.clock_qr_device.revoke' BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END")
        .execute(&pool)
        .await
        .expect("revocation audit failure trigger should be installed");
    let rejected_revocation = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/admin/stores/S1/clock-qr-devices/{device_id}"))
                .body(Body::empty())
                .expect("revocation request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(
        rejected_revocation.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let revoked_at: Option<String> =
        sqlx::query_scalar("SELECT revoked_at FROM store_clock_qr_devices WHERE device_id = ?")
            .bind(&device_id)
            .fetch_one(&pool)
            .await
            .expect("device should remain present after rejected revocation");
    assert_eq!(
        revoked_at, None,
        "failed revocation audit must roll back revocation"
    );
    sqlx::query("DROP TRIGGER reject_kiosk_revoke_audit")
        .execute(&pool)
        .await
        .expect("revocation audit failure trigger should be removed");

    let still_registered = app
        .oneshot_with_peer_and_kiosk_cookie(
            Request::builder()
                .uri("/api/clock-kiosk/stores/S1/qr")
                .body(Body::empty())
                .expect("registered QR request is valid"),
            "127.0.0.1:3001",
            Some(&token),
        )
        .await
        .expect("router responds");
    assert_eq!(still_registered.status(), StatusCode::OK);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_clock_qr_script_is_served_locally_without_caching() {
    let (router, pool, path) = raw_test_app().await;
    let response = router
        .oneshot(
            Request::builder()
                .uri("/qr-code.js")
                .body(Body::empty())
                .expect("local QR script request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
    let script = response
        .into_body()
        .collect()
        .await
        .expect("QR script body is readable")
        .to_bytes();
    assert!(String::from_utf8_lossy(&script).contains("function encode(text)"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_requires_membership_csrf_and_an_existing_open_attendance() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("membership should be inserted");
    let body = r#"{"storeId":"S1"}"#;
    let invalid_csrf = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-out")
        .header("content-type", "application/json")
        .header(
            "cookie",
            format!("pallog_session={}", app.session.session_token),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::from(body))
        .expect("request is valid");
    let no_open_request = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-out")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .expect("request is valid");
    let invalid_request = Request::builder()
        .method("POST")
        .uri("/api/attendance/clock-out")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"storeId":"S1","clockOutAt":1793491200}"#))
        .expect("request is valid");

    // Act
    let csrf_response = app
        .router
        .clone()
        .oneshot(invalid_csrf)
        .await
        .expect("router responds");
    let no_open_response = app
        .clone()
        .oneshot(no_open_request)
        .await
        .expect("router responds");
    let invalid_response = app
        .clone()
        .oneshot(invalid_request)
        .await
        .expect("router responds");
    let invalid_status = invalid_response.status();
    let invalid_body = invalid_response
        .into_body()
        .collect()
        .await
        .expect("invalid request body is readable")
        .to_bytes();
    sqlx::query("DELETE FROM staff_store_memberships WHERE staff_id = 'S-TEST-ADMIN'")
        .execute(&pool)
        .await
        .expect("membership should be removed");
    let unlinked_response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/attendance/clock-out")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");

    // Assert
    assert_eq!(csrf_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(no_open_response.status(), StatusCode::CONFLICT);
    assert_eq!(invalid_status, StatusCode::BAD_REQUEST);
    let invalid_response: Value =
        serde_json::from_slice(&invalid_body).expect("invalid request error is JSON");
    assert_eq!(invalid_response["error"], "clock-out request is invalid");
    assert_eq!(unlinked_response.status(), StatusCode::FORBIDDEN);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attendance")
        .fetch_one(&pool)
        .await
        .expect("attendance count should be readable");
    assert_eq!(count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_updates_the_open_attendance_once() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("membership should be inserted");
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-TEST-ADMIN', 'S-TEST-ADMIN', 1200, '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("admin should have an effective hourly wage");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time should be after the Unix epoch")
        .as_secs();
    let clock_in_at = i64::try_from(now).expect("current time should fit Unix seconds") - 3600;
    let local_date = chrono::DateTime::from_timestamp(clock_in_at, 0)
        .expect("clock-in timestamp should be valid")
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .date_naive()
        .to_string();
    let open_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('S-TEST-ADMIN', 'S1', ?, ?, 0) RETURNING attendance_id",
    )
    .bind(&local_date)
    .bind(clock_in_at)
    .fetch_one(&pool)
    .await
    .expect("open attendance should be inserted");
    let request = || {
        Request::builder()
            .method("POST")
            .uri("/api/attendance/clock-out")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"storeId":"S1"}"#))
            .expect("request is valid")
    };

    // Act: an unset standard amount must leave the row open.
    let missing_cost_response = app
        .clone()
        .oneshot(request())
        .await
        .expect("router responds");
    let missing_cost_status = missing_cost_response.status();
    let missing_cost_body = missing_cost_response
        .into_body()
        .collect()
        .await
        .expect("missing-cost response body is readable")
        .to_bytes();
    let missing_cost_body: Value =
        serde_json::from_slice(&missing_cost_body).expect("missing-cost response is JSON");
    let still_open: Option<i64> =
        sqlx::query_scalar("SELECT clock_out_at FROM attendance WHERE attendance_id = ?")
            .bind(open_id)
            .fetch_one(&pool)
            .await
            .expect("attendance should still be open");
    sqlx::query(
        "UPDATE staff SET transport_cost = 1000, transport_cost_configured = 1 WHERE staff_id = 'S-TEST-ADMIN'",
    )
    .execute(&pool)
    .await
    .expect("admin standard transportation cost should be configured");
    let response = app
        .clone()
        .oneshot(request())
        .await
        .expect("router responds");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body is readable")
        .to_bytes();
    let response: Value = serde_json::from_slice(&body).expect("clock-out response is JSON");
    assert_eq!(response["payrollBreakMinutes"], 0.0);
    assert_eq!(response["clockOutQrUsed"], false);
    assert_eq!(response["basePay"], 1200);
    let repeated_response = app
        .clone()
        .oneshot(request())
        .await
        .expect("router responds");
    let repeated_status = repeated_response.status();
    let history = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/staff/me/attendance?month={}",
                    &local_date[..7]
                ))
                .body(Body::empty())
                .expect("history request is valid"),
        )
        .await
        .expect("history route responds");
    assert_eq!(history.status(), StatusCode::OK);
    let history: Value =
        serde_json::from_slice(&history.into_body().collect().await.unwrap().to_bytes())
            .expect("history response is JSON");

    // Assert
    assert_eq!(status, StatusCode::OK);
    assert_eq!(missing_cost_status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        missing_cost_body["error"],
        "staff transportation cost is not configured"
    );
    assert_eq!(still_open, None);
    assert_eq!(response["attendanceId"], open_id);
    assert_eq!(response["storeId"], "S1");
    assert_eq!(response["localDate"], local_date);
    assert!(
        response["clockOutAt"]
            .as_i64()
            .is_some_and(|value| value > 0)
    );
    assert!(response["clockOutLocalTime"].as_str().is_some());
    assert_eq!(response["transportCost"], 1000.0);
    assert_eq!(repeated_status, StatusCode::CONFLICT);
    let rows: Vec<(i64, Option<i64>, Option<f64>)> = sqlx::query_as(
        "SELECT attendance_id, clock_out_at, CAST(transport_cost AS REAL) FROM attendance WHERE staff_id = 'S-TEST-ADMIN' AND store_id = 'S1'",
    )
    .fetch_all(&pool)
    .await
    .expect("attendance state should be readable");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, open_id);
    assert!(rows[0].1.is_some());
    assert_eq!(rows[0].2, Some(1000.0));
    assert_eq!(history[0]["transportCost"], 1000.0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_route_validates_and_returns_the_separate_qr_flag() {
    let (mut app, pool, path) = test_app().await;
    let encoded_key = STANDARD.encode([0x6d; 32]);
    let qr_service = StoreQrTokenService::from_base64(Some(&encoded_key)).unwrap();
    app.router = create_router_with_clock_qr_service(pool.clone(), qr_service);
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE staff SET transport_cost = 1000, transport_cost_configured = 1 WHERE staff_id = 'S-TEST-ADMIN'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-QR-ADMIN', 'S-TEST-ADMIN', 1200, '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let clock_in_at = now - 3600;
    let local_date = chrono::DateTime::from_timestamp(now, 0)
        .unwrap()
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .format("%Y-%m-%d")
        .to_string();
    let attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('S-TEST-ADMIN', 'S1', ?, ?, 0) RETURNING attendance_id",
    )
    .bind(&local_date)
    .bind(clock_in_at)
    .fetch_one(&pool)
    .await
    .unwrap();
    let qr_service = StoreQrTokenService::from_base64(Some(&encoded_key)).unwrap();
    let token = qr_service.create_token("S1", &local_date).unwrap();
    let request = |date: &str, token: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/attendance/clock-out")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"storeId":"S1","qrDate":date,"qrToken":token}).to_string(),
            ))
            .unwrap()
    };
    let invalid = app
        .clone()
        .oneshot(request(&local_date, "tampered-token"))
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::FORBIDDEN);
    let incomplete = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/attendance/clock-out")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"storeId":"S1","qrDate":local_date.clone()}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(incomplete.status(), StatusCode::BAD_REQUEST);
    let still_open: Option<i64> =
        sqlx::query_scalar("SELECT clock_out_at FROM attendance WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(still_open, None);
    let response = app
        .clone()
        .oneshot(request(&local_date, &token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["clockOutQrUsed"], true);
    let flags: (i64, i64) = sqlx::query_as(
        "SELECT clock_in_qr_used, clock_out_qr_used FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(flags, (0, 1));
    let today = app
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/attendance/today")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(today.status(), StatusCode::OK);
    let today: Value =
        serde_json::from_slice(&today.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(today[0]["clockOutQrUsed"], true);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_today_attendance_is_self_scoped_store_scoped_and_reports_all_states() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Tokyo', 'active'), ('S3', 'Store 3', 'Asia/Tokyo', 'active'), ('S4', 'Unlinked Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1'), ('S-TEST-ADMIN', 'S2'), ('S-TEST-ADMIN', 'S3')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U2', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("other staff should be inserted");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time should be after the Unix epoch")
        .as_secs();
    let now = i64::try_from(now).expect("current time should fit Unix seconds");
    let local_date = chrono::DateTime::from_timestamp(now, 0)
        .expect("current time should be representable")
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .format("%Y-%m-%d")
        .to_string();
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at) VALUES ('S-TEST-ADMIN', 'S2', ?, ?, 1, NULL), ('S-TEST-ADMIN', 'S3', ?, ?, 0, ?), ('S-TEST-ADMIN', 'S4', ?, ?, 0, NULL), ('U2', 'S1', ?, ?, 1, NULL)",
    )
    .bind(&local_date)
    .bind(now - 120)
    .bind(&local_date)
    .bind(now - 3600)
    .bind(now - 60)
    .bind(&local_date)
    .bind(now - 240)
    .bind(&local_date)
    .bind(now - 300)
    .execute(&pool)
    .await
    .expect("attendance rows should be inserted");
    let request = Request::builder()
        .uri("/api/staff/me/attendance/today?staffId=U2")
        .body(Body::empty())
        .expect("request is valid");

    // Act
    let response = app.oneshot(request).await.expect("router responds");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body is readable")
        .to_bytes();

    // Assert
    assert_eq!(status, StatusCode::OK);
    let rows: Value = serde_json::from_slice(&body).expect("today attendance is JSON");
    assert_eq!(rows.as_array().map(Vec::len), Some(3));
    assert_eq!(rows[0]["storeId"], "S1");
    assert_eq!(rows[0]["storeName"], "Store 1");
    assert_eq!(rows[0]["localDate"], local_date);
    assert_eq!(rows[0]["status"], "not_clocked_in");
    assert_eq!(rows[0]["attendanceId"], Value::Null);
    assert_eq!(rows[1]["storeId"], "S2");
    assert_eq!(rows[1]["status"], "clocked_in");
    assert_eq!(rows[1]["qrUsed"], true);
    assert!(rows[1]["clockInLocalTime"].as_str().is_some());
    assert_eq!(rows[2]["storeId"], "S3");
    assert_eq!(rows[2]["storeName"], "Store 3");
    assert_eq!(rows[2]["status"], "completed");
    assert_eq!(rows[2]["qrUsed"], false);
    assert_eq!(rows[2]["clockOutQrUsed"], false);
    assert!(rows[2]["clockInLocalTime"].as_str().is_some());
    assert!(rows[2]["clockOutLocalTime"].as_str().is_some());
    assert!(
        !body
            .windows(b"Unlinked Store".len())
            .any(|part| part == b"Unlinked Store")
    );
    assert!(
        !body
            .windows(b"Other Staff".len())
            .any(|part| part == b"Other Staff")
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_today_attendance_reports_api_failure_instead_of_an_empty_day() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("membership should be inserted");
    sqlx::query("DROP TABLE attendance")
        .execute(&pool)
        .await
        .expect("attendance table should be dropped for the error case");
    let request = Request::builder()
        .uri("/api/staff/me/attendance/today")
        .body(Body::empty())
        .expect("request is valid");

    // Act
    let response = app.oneshot(request).await.expect("router responds");

    // Assert
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_monthly_attendance_is_self_scoped_and_uses_store_local_month_dates() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Tokyo', 'active'), ('S3', 'Unlinked Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1'), ('S-TEST-ADMIN', 'S2')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U2', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("other staff should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U2', 'S1')")
        .execute(&pool)
        .await
        .expect("other staff should share S1 for the membership join regression");
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let attendance_rows = [
        (
            "S-TEST-ADMIN",
            "S1",
            "2026-11-01",
            timestamp("2026-11-01T00:00:00Z"),
            1,
            Some(timestamp("2026-11-01T08:00:00Z")),
        ),
        (
            "S-TEST-ADMIN",
            "S2",
            "2026-11-15",
            timestamp("2026-11-15T00:00:00Z"),
            0,
            None,
        ),
        (
            "S-TEST-ADMIN",
            "S1",
            "2026-10-31",
            timestamp("2026-10-30T15:00:00Z"),
            0,
            None,
        ),
        (
            "S-TEST-ADMIN",
            "S2",
            "2026-12-01",
            timestamp("2026-12-01T00:00:00Z"),
            0,
            None,
        ),
        (
            "S-TEST-ADMIN",
            "S3",
            "2026-11-15",
            timestamp("2026-11-15T00:00:00Z"),
            0,
            None,
        ),
        (
            "U2",
            "S1",
            "2026-11-01",
            timestamp("2026-11-01T00:00:00Z"),
            0,
            None,
        ),
    ];
    for (staff_id, store_id, local_date, clock_in_at, qr_used, clock_out_at) in attendance_rows {
        sqlx::query(
            "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(staff_id)
        .bind(store_id)
        .bind(local_date)
        .bind(clock_in_at)
        .bind(qr_used)
        .bind(clock_out_at)
        .execute(&pool)
        .await
        .expect("attendance row should be inserted");
    }
    sqlx::query(
        "UPDATE attendance SET break_minutes = 30, memo = 'late train' WHERE staff_id = 'S-TEST-ADMIN' AND store_id = 'S1' AND local_date = '2026-11-01'",
    )
    .execute(&pool)
    .await
    .expect("S1 break minutes should be saved");
    let request = Request::builder()
        .uri("/api/staff/me/attendance?month=2026-11")
        .body(Body::empty())
        .expect("request is valid");

    // Act
    let response = app.oneshot(request).await.expect("router responds");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body is readable")
        .to_bytes();

    // Assert
    assert_eq!(status, StatusCode::OK);
    let rows: Value = serde_json::from_slice(&body).expect("monthly attendance is JSON");
    assert_eq!(rows.as_array().map(Vec::len), Some(2));
    assert_eq!(rows[0]["storeId"], "S2");
    assert_eq!(rows[0]["storeName"], "Store 2");
    assert_eq!(rows[0]["localDate"], "2026-11-15");
    assert_eq!(rows[0]["clockInLocalTime"], "09:00:00");
    assert_eq!(rows[0]["clockOutAt"], Value::Null);
    assert_eq!(rows[0]["breakMinutes"], Value::Null);
    assert_eq!(rows[0]["memo"], Value::Null);
    assert_eq!(rows[0]["transportCost"], Value::Null);
    assert_eq!(rows[0]["qrUsed"], false);
    assert_eq!(rows[1]["storeId"], "S1");
    assert_eq!(rows[1]["storeName"], "Store 1");
    assert_eq!(rows[1]["localDate"], "2026-11-01");
    assert_eq!(rows[1]["clockInLocalTime"], "09:00:00");
    assert_eq!(rows[1]["clockOutLocalTime"], "17:00:00");
    assert_eq!(rows[1]["breakMinutes"], 30);
    assert_eq!(rows[1]["memo"], "late train");
    assert_eq!(rows[1]["transportCost"], Value::Null);
    assert_eq!(rows[1]["qrUsed"], true);
    assert!(
        !body
            .windows(b"Unlinked Store".len())
            .any(|part| part == b"Unlinked Store")
    );
    assert!(
        !body
            .windows(b"Other Staff".len())
            .any(|part| part == b"Other Staff")
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_monthly_attendance_rejects_invalid_months() {
    // Arrange
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .uri("/api/staff/me/attendance?month=2026-13")
        .body(Body::empty())
        .expect("request is valid");

    // Act
    let response = app.oneshot(request).await.expect("router responds");

    // Assert
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_monthly_payroll_is_self_scoped_store_labeled_and_does_not_fake_missing_pay() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active'), ('S2', 'Store Two', 'Asia/Tokyo', 'active'), ('S3', 'Unlinked Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1'), ('S-TEST-ADMIN', 'S2')",
    )
    .execute(&pool)
    .await
    .expect("the signed-in staff member should belong to both stores");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U2', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("another staff member should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U2', 'S1')")
        .execute(&pool)
        .await
        .expect("other staff membership should be inserted");
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-SELF-PAYROLL', 'S-TEST-ADMIN', 1300, '2026-11-01')",
    )
    .execute(&pool)
    .await
    .expect("payroll wage source should be inserted");
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let payroll_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost, payroll_wage_id, payroll_hourly_wage, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES ('S-TEST-ADMIN', 'S1', '2026-11-01', ?, ?, 1, 500, 'W-SELF-PAYROLL', 1300, 30, 9750, 2275, 325, 12350, '{}') RETURNING attendance_id",
    )
    .bind(timestamp("2026-11-01T00:00:00Z"))
    .bind(timestamp("2026-11-01T08:00:00Z"))
    .fetch_one(&pool)
    .await
    .expect("calculated payroll should be inserted");
    sqlx::query("INSERT INTO daily_other_expenses (attendance_id, amount_yen) VALUES (?, 300)")
        .bind(payroll_attendance_id)
        .execute(&pool)
        .await
        .expect("daily other expense should be attached to the payroll day");
    assert!(
        sqlx::query("INSERT INTO daily_other_expenses (attendance_id, amount_yen) VALUES (?, -1)")
            .bind(payroll_attendance_id)
            .execute(&pool)
            .await
            .is_err(),
        "negative daily expense should violate the database constraint"
    );
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost) VALUES ('S-TEST-ADMIN', 'S2', '2026-11-15', ?, ?, 0, 0)",
    )
    .bind(timestamp("2026-11-15T00:00:00Z"))
    .bind(timestamp("2026-11-15T08:00:00Z"))
    .execute(&pool)
    .await
    .expect("payroll awaiting recomputation should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, payroll_wage_id, payroll_hourly_wage, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES ('S-TEST-ADMIN', 'S3', '2026-11-20', ?, ?, 0, 'W-SELF-PAYROLL', 1300, 0, 1300, 0, 0, 1300, '{}'), ('S-TEST-ADMIN', 'S1', '2026-12-01', ?, ?, 0, 'W-SELF-PAYROLL', 1300, 0, 1300, 0, 0, 1300, '{}'), ('U2', 'S1', '2026-11-01', ?, ?, 0, 'W-SELF-PAYROLL', 1300, 0, 1300, 0, 0, 1300, '{}')",
    )
    .bind(timestamp("2026-11-20T00:00:00Z"))
    .bind(timestamp("2026-11-20T01:00:00Z"))
    .bind(timestamp("2026-12-01T00:00:00Z"))
    .bind(timestamp("2026-12-01T01:00:00Z"))
    .bind(timestamp("2026-11-01T00:00:00Z"))
    .bind(timestamp("2026-11-01T01:00:00Z"))
    .execute(&pool)
    .await
    .expect("out-of-scope payroll rows should be inserted for isolation checks");
    sqlx::query(
        "INSERT INTO payroll_month_locks (store_id, target_month, locked_by) VALUES ('S1', '2026-11', 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("only S1 should be closed for the selected month");

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/payroll?month=2026-11")
                .body(Body::empty())
                .expect("request should be valid"),
        )
        .await
        .expect("router should respond");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body should be readable")
        .to_bytes();

    assert_eq!(status, StatusCode::OK);
    let payroll: Value = serde_json::from_slice(&body).expect("payroll response should be JSON");
    assert_eq!(payroll["staffId"], "S-TEST-ADMIN");
    assert_eq!(payroll["targetMonth"], "2026-11");
    assert_eq!(payroll["storeLocks"].as_array().map(Vec::len), Some(2));
    assert_eq!(payroll["storeLocks"][0]["storeId"], "S1");
    assert_eq!(payroll["storeLocks"][0]["isLocked"], true);
    assert_eq!(payroll["storeLocks"][1]["storeId"], "S2");
    assert_eq!(payroll["storeLocks"][1]["isLocked"], false);
    assert_eq!(payroll["entries"].as_array().map(Vec::len), Some(2));
    assert_eq!(payroll["entries"][0]["storeId"], "S2");
    assert_eq!(payroll["entries"][0]["storeName"], "Store Two");
    assert_eq!(payroll["entries"][0]["localDate"], "2026-11-15");
    assert_eq!(payroll["entries"][0]["status"], "pending");
    assert_eq!(payroll["entries"][0]["isLocked"], false);
    assert_eq!(payroll["entries"][0]["totalPay"], Value::Null);
    assert_eq!(payroll["entries"][0]["transportCost"], 0.0);
    assert_eq!(payroll["entries"][0]["otherExpenseAmount"], Value::Null);
    assert_eq!(payroll["entries"][1]["storeId"], "S1");
    assert_eq!(payroll["entries"][1]["storeName"], "Store One");
    assert_eq!(payroll["entries"][1]["clockInLocalTime"], "09:00:00");
    assert_eq!(payroll["entries"][1]["clockOutLocalTime"], "17:00:00");
    assert_eq!(payroll["entries"][1]["status"], "calculated");
    assert_eq!(payroll["entries"][1]["isLocked"], true);
    assert_eq!(payroll["entries"][1]["hourlyWage"], 1300.0);
    assert_eq!(payroll["entries"][1]["basePay"], 9750);
    assert_eq!(payroll["entries"][1]["nightPay"], 2275);
    assert_eq!(payroll["entries"][1]["overtimePay"], 325);
    assert_eq!(payroll["entries"][1]["totalPay"], 12350);
    assert_eq!(payroll["entries"][1]["transportCost"], 500.0);
    assert_eq!(payroll["entries"][1]["otherExpenseAmount"], 300);
    for excluded in ["Unlinked Store", "Other Staff"] {
        assert!(
            !body
                .windows(excluded.len())
                .any(|part| part == excluded.as_bytes())
        );
    }
    sqlx::query(
        "UPDATE attendance SET payroll_base_pay = 1 WHERE staff_id = 'S-TEST-ADMIN' AND store_id = 'S2' AND local_date = '2026-11-15'",
    )
    .execute(&pool)
    .await
    .expect("test should create a partial payroll snapshot");
    let invalid_snapshot_response = app
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/payroll?month=2026-11")
                .body(Body::empty())
                .expect("request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(
        invalid_snapshot_response.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_monthly_payroll_rejects_invalid_months() {
    let (app, pool, path) = test_app().await;
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/payroll?month=2026-13")
                .body(Body::empty())
                .expect("request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_monthly_payroll_recompute_is_scoped_repeatable_atomic_and_respects_locks() {
    let (admin_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active'), ('S2', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U2', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("other staff member should be inserted");
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-ADMIN', 'S-TEST-ADMIN', 1200, '2026-11-01')",
    )
    .execute(&pool)
    .await
    .expect("effective wages should be inserted");
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let saved_settings = json!({
        "autoBreakEnabled": {"type": "boolean", "value": true},
        "breakRule1ThresholdHours": 0.5,
        "breakRule1Minutes": 15.0,
        "breakRule2ThresholdHours": 8.0,
        "breakRule2Minutes": 60.0,
        "nightShiftStartMinute": 1320,
        "nightShiftEndMinute": 300,
        "nightShiftRate": 1.25,
        "overtimeRate": 1.25
    })
    .to_string();
    let admin_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, payroll_hourly_wage, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES ('S-TEST-ADMIN', 'S1', '2026-11-01', ?, ?, 0, 1, 1, 1, 1, 13, ?) RETURNING attendance_id",
    )
    .bind(timestamp("2026-11-01T00:00:00Z"))
    .bind(timestamp("2026-11-01T01:00:00Z"))
    .bind(saved_settings)
    .fetch_one(&pool)
    .await
    .expect("selected completed attendance should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used) VALUES ('U2', 'S1', '2026-11-02', ?, ?, 0)",
    )
    .bind(timestamp("2026-11-02T00:00:00Z"))
    .bind(timestamp("2026-11-02T01:00:00Z"))
    .execute(&pool)
    .await
    .expect("second selected attendance without a wage should be inserted");
    let other_store_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, payroll_hourly_wage, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay) VALUES ('S-TEST-ADMIN', 'S2', '2026-11-01', ?, ?, 0, 900, 777, 0, 0, 777) RETURNING attendance_id",
    )
    .bind(timestamp("2026-11-01T00:00:00Z"))
    .bind(timestamp("2026-11-01T01:00:00Z"))
    .fetch_one(&pool)
    .await
    .expect("other-store attendance should be inserted");

    let request = || {
        Request::builder()
            .method("POST")
            .uri("/api/admin/stores/S1/payroll/recompute/2026-11")
            .body(Body::empty())
            .expect("recompute request should be valid")
    };

    // A staff member cannot invoke an administrator recompute.
    let staff_session = create_session(&pool, "U2")
        .await
        .expect("staff member should receive a session");
    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: staff_session,
    };
    let forbidden = staff_app
        .oneshot(request())
        .await
        .expect("router should respond to staff request");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // A missing wage on the second selected row must roll back the first row's update.
    let missing_wage = admin_app
        .clone()
        .oneshot(request())
        .await
        .expect("router should respond to recompute request");
    assert_eq!(missing_wage.status(), StatusCode::CONFLICT);
    let first_total: Option<i64> =
        sqlx::query_scalar("SELECT payroll_total_pay FROM attendance WHERE attendance_id = ?")
            .bind(admin_attendance_id)
            .fetch_one(&pool)
            .await
            .expect("sentinel payroll should be readable");
    let second_payroll: (Option<String>, Option<i64>) = sqlx::query_as(
        "SELECT payroll_wage_id, payroll_total_pay FROM attendance WHERE staff_id = 'U2' AND store_id = 'S1' AND local_date = '2026-11-02'",
    )
    .fetch_one(&pool)
    .await
    .expect("second payroll state should be readable");
    assert_eq!(first_total, Some(13));
    assert_eq!(second_payroll, (None, None));
    let failed_recompute_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'payroll.month_recompute' AND target_store_id = 'S1' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("failed recompute should not produce an audit record");
    assert_eq!(failed_recompute_audit_count, 0);

    let successful_recompute: (StatusCode, Value) = {
        sqlx::query(
            "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-OTHER', 'U2', 1800, '2026-11-01')",
        )
        .execute(&pool)
        .await
        .expect("the second staff member's wage should be added");
        let response = admin_app
            .clone()
            .oneshot(request())
            .await
            .expect("router should respond to recompute request");
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("recompute response body should be readable")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&body).expect("recompute response should be JSON"),
        )
    };
    assert_eq!(successful_recompute.0, StatusCode::OK);
    assert_eq!(
        successful_recompute.1,
        json!({"storeId":"S1", "targetMonth":"2026-11", "recomputedCount":2})
    );
    let selected_state: Vec<(String, Option<i64>, i64)> = sqlx::query_as(
        "SELECT payroll_wage_id, payroll_total_pay, CAST(payroll_break_minutes AS INTEGER) FROM attendance WHERE store_id = 'S1' ORDER BY local_date",
    )
    .fetch_all(&pool)
    .await
    .expect("recomputed store state should be readable");
    assert_eq!(
        selected_state,
        vec![
            ("W-ADMIN".to_owned(), Some(900), 15),
            ("W-OTHER".to_owned(), Some(1800), 0)
        ]
    );
    let recompute_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'payroll.month_recompute' AND target_store_id = 'S1' AND target_month = '2026-11' AND actor_staff_id = 'S-TEST-ADMIN'",
    )
    .fetch_one(&pool)
    .await
    .expect("monthly recompute audit should be readable");
    assert_eq!(recompute_audit_count, 1);
    let other_store_total: Option<i64> =
        sqlx::query_scalar("SELECT payroll_total_pay FROM attendance WHERE attendance_id = ?")
            .bind(other_store_attendance_id)
            .fetch_one(&pool)
            .await
            .expect("other store payroll should remain readable");
    assert_eq!(other_store_total, Some(777));

    let repeat = admin_app
        .clone()
        .oneshot(request())
        .await
        .expect("repeat recompute should respond");
    assert_eq!(repeat.status(), StatusCode::OK);
    let repeated_total: Option<i64> =
        sqlx::query_scalar("SELECT payroll_total_pay FROM attendance WHERE attendance_id = ?")
            .bind(admin_attendance_id)
            .fetch_one(&pool)
            .await
            .expect("repeated payroll should remain readable");
    assert_eq!(repeated_total, Some(900));
    let repeated_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'payroll.month_recompute' AND target_store_id = 'S1' AND target_month = '2026-11' AND actor_staff_id = 'S-TEST-ADMIN'",
    )
    .fetch_one(&pool)
    .await
    .expect("repeat recompute audit should be readable");
    assert_eq!(repeated_audit_count, 2);

    sqlx::query("UPDATE attendance SET payroll_total_pay = 71 WHERE attendance_id = ?")
        .bind(admin_attendance_id)
        .execute(&pool)
        .await
        .expect("sentinel should be set before the month is locked");
    sqlx::query(
        "INSERT INTO payroll_month_locks (store_id, target_month, locked_by) VALUES ('S1', '2026-11', 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("payroll month should be locked for the rejection check");
    let locked = admin_app
        .oneshot(request())
        .await
        .expect("locked recompute should respond");
    assert_eq!(locked.status(), StatusCode::CONFLICT);
    let locked_total: Option<i64> =
        sqlx::query_scalar("SELECT payroll_total_pay FROM attendance WHERE attendance_id = ?")
            .bind(admin_attendance_id)
            .fetch_one(&pool)
            .await
            .expect("locked payroll should remain readable");
    assert_eq!(locked_total, Some(71));
    let final_recompute_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'payroll.month_recompute' AND target_store_id = 'S1' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("locked recompute should not produce another audit record");
    assert_eq!(final_recompute_audit_count, 2);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_daily_other_expense_is_scoped_locked_audited_and_visible_once_to_staff() {
    let (admin_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active'), ('S2', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff member should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1'), ('U1', 'S2')",
    )
    .execute(&pool)
    .await
    .expect("staff member should belong to both stores");
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-U1', 'U1', 1300, '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff wage should be inserted");
    let s1_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost, payroll_wage_id, payroll_hourly_wage, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES ('U1', 'S1', '2026-11-01', 1793491200, 1793520000, 0, 0, 'W-U1', 1300, 0, 10400, 0, 0, 10400, '{}') RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("S1 attendance should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost, payroll_wage_id, payroll_hourly_wage, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES ('U1', 'S2', '2026-11-01', 1793491200, 1793520000, 0, 0, 'W-U1', 1300, 0, 10400, 0, 0, 10400, '{}')",
    )
    .execute(&pool)
    .await
    .expect("S2 attendance should be inserted");
    let open_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('U1', 'S1', '2026-11-02', 1793577600, 0) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("an open S1 attendance should be inserted");

    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff member should receive a session"),
    };
    let request = |method: &str, store_id: &str, attendance_id: i64, body: Option<Value>| {
        let mut builder = Request::builder().method(method).uri(format!(
            "/api/admin/stores/{store_id}/attendance/{attendance_id}/other-expense"
        ));
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        builder
            .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
            .expect("expense request should be valid")
    };

    let staff_denied = staff_app
        .clone()
        .oneshot(request(
            "PUT",
            "S1",
            s1_attendance_id,
            Some(json!({"amountYen":300})),
        ))
        .await
        .expect("router should respond to staff write");
    assert_eq!(staff_denied.status(), StatusCode::FORBIDDEN);

    let negative_amount = admin_app
        .clone()
        .oneshot(request(
            "PUT",
            "S1",
            s1_attendance_id,
            Some(json!({"amountYen":-1})),
        ))
        .await
        .expect("router should respond to negative amount");
    assert_eq!(negative_amount.status(), StatusCode::BAD_REQUEST);

    let open_attendance = admin_app
        .clone()
        .oneshot(request(
            "PUT",
            "S1",
            open_attendance_id,
            Some(json!({"amountYen":300})),
        ))
        .await
        .expect("router should respond to open attendance expense");
    assert_eq!(open_attendance.status(), StatusCode::CONFLICT);

    let wrong_store = admin_app
        .clone()
        .oneshot(request(
            "PUT",
            "S2",
            s1_attendance_id,
            Some(json!({"amountYen":300})),
        ))
        .await
        .expect("router should respond to wrong-store attendance");
    assert_eq!(wrong_store.status(), StatusCode::NOT_FOUND);

    let saved = admin_app
        .clone()
        .oneshot(request(
            "PUT",
            "S1",
            s1_attendance_id,
            Some(json!({"amountYen":300})),
        ))
        .await
        .expect("router should respond to expense save");
    assert_eq!(saved.status(), StatusCode::NO_CONTENT);
    let saved_amount: i64 =
        sqlx::query_scalar("SELECT amount_yen FROM daily_other_expenses WHERE attendance_id = ?")
            .bind(s1_attendance_id)
            .fetch_one(&pool)
            .await
            .expect("daily expense should be stored");
    assert_eq!(saved_amount, 300);

    let admin_report = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/attendance?month=2026-11")
                .body(Body::empty())
                .expect("admin attendance request should be valid"),
        )
        .await
        .expect("router should respond with the admin attendance report");
    let admin_report_body = admin_report
        .into_body()
        .collect()
        .await
        .expect("admin attendance body should be readable")
        .to_bytes();
    let admin_report: Value =
        serde_json::from_slice(&admin_report_body).expect("admin attendance should be JSON");
    assert_eq!(
        admin_report["staff"][0]["days"][0]["otherExpenseAmount"],
        300
    );

    let staff_payroll = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/payroll?month=2026-11")
                .body(Body::empty())
                .expect("staff payroll request should be valid"),
        )
        .await
        .expect("staff payroll should respond");
    let staff_payroll_body = staff_payroll
        .into_body()
        .collect()
        .await
        .expect("staff payroll body should be readable")
        .to_bytes();
    let staff_payroll: Value =
        serde_json::from_slice(&staff_payroll_body).expect("staff payroll should be JSON");
    let entries = staff_payroll["entries"]
        .as_array()
        .expect("entries are an array");
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry["otherExpenseAmount"] == 300)
            .count(),
        1
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry["storeId"] == "S2" && entry["otherExpenseAmount"].is_null())
    );

    let updated = admin_app
        .clone()
        .oneshot(request(
            "PUT",
            "S1",
            s1_attendance_id,
            Some(json!({"amountYen":450})),
        ))
        .await
        .expect("router should respond to expense update");
    assert_eq!(updated.status(), StatusCode::NO_CONTENT);
    let latest_audit: (String, String) = sqlx::query_as(
        "SELECT before_json, after_json FROM audit_log WHERE action = 'attendance.daily_other_expense.set' AND entity_id = ? ORDER BY rowid DESC LIMIT 1",
    )
    .bind(s1_attendance_id.to_string())
    .fetch_one(&pool)
    .await
    .expect("daily expense update should be audited");
    assert_eq!(
        serde_json::from_str::<Value>(&latest_audit.0).unwrap()["amountYen"],
        300
    );
    assert_eq!(
        serde_json::from_str::<Value>(&latest_audit.1).unwrap()["amountYen"],
        450
    );
    let audit_history = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/admin/stores/S1/attendance/{s1_attendance_id}/audit"
                ))
                .body(Body::empty())
                .expect("attendance audit request should be valid"),
        )
        .await
        .expect("attendance audit endpoint should respond");
    let audit_history_body = audit_history
        .into_body()
        .collect()
        .await
        .expect("attendance audit body should be readable")
        .to_bytes();
    let audit_history: Value =
        serde_json::from_slice(&audit_history_body).expect("attendance audit should be JSON");
    assert_eq!(audit_history.as_array().unwrap().len(), 2);
    assert_eq!(audit_history[0]["after"]["amountYen"], 300);
    assert_eq!(audit_history[1]["after"]["amountYen"], 450);

    sqlx::query(
        "CREATE TRIGGER reject_daily_expense_audit BEFORE INSERT ON audit_log WHEN NEW.action LIKE 'attendance.daily_other_expense.%' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit failure trigger should be installed");
    let audit_failure = admin_app
        .clone()
        .oneshot(request(
            "PUT",
            "S1",
            s1_attendance_id,
            Some(json!({"amountYen":600})),
        ))
        .await
        .expect("router should respond to audit failure");
    assert_eq!(audit_failure.status(), StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("DROP TRIGGER reject_daily_expense_audit")
        .execute(&pool)
        .await
        .expect("audit failure trigger should be removed");
    let amount_after_audit_failure: i64 =
        sqlx::query_scalar("SELECT amount_yen FROM daily_other_expenses WHERE attendance_id = ?")
            .bind(s1_attendance_id)
            .fetch_one(&pool)
            .await
            .expect("expense should remain after failed audit");
    assert_eq!(amount_after_audit_failure, 450);

    sqlx::query(
        "INSERT INTO payroll_month_locks (store_id, target_month, locked_by) VALUES ('S1', '2026-11', 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("target month should be locked");
    let locked_update = admin_app
        .clone()
        .oneshot(request(
            "PUT",
            "S1",
            s1_attendance_id,
            Some(json!({"amountYen":500})),
        ))
        .await
        .expect("router should respond to locked update");
    assert_eq!(locked_update.status(), StatusCode::CONFLICT);
    let locked_delete = admin_app
        .clone()
        .oneshot(request("DELETE", "S1", s1_attendance_id, None))
        .await
        .expect("router should respond to locked delete");
    assert_eq!(locked_delete.status(), StatusCode::CONFLICT);
    let amount_while_locked: i64 =
        sqlx::query_scalar("SELECT amount_yen FROM daily_other_expenses WHERE attendance_id = ?")
            .bind(s1_attendance_id)
            .fetch_one(&pool)
            .await
            .expect("locked expense should remain stored");
    assert_eq!(amount_while_locked, 450);
    sqlx::query(
        "DELETE FROM payroll_month_locks WHERE store_id = 'S1' AND target_month = '2026-11'",
    )
    .execute(&pool)
    .await
    .expect("month should be reopened for delete check");

    let removed = admin_app
        .clone()
        .oneshot(request("DELETE", "S1", s1_attendance_id, None))
        .await
        .expect("router should respond to expense delete");
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
    let missing_expense = admin_app
        .clone()
        .oneshot(request("DELETE", "S1", s1_attendance_id, None))
        .await
        .expect("router should respond when expense is already deleted");
    assert_eq!(missing_expense.status(), StatusCode::NOT_FOUND);
    let final_payroll = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/payroll?month=2026-11")
                .body(Body::empty())
                .expect("final payroll request should be valid"),
        )
        .await
        .expect("final payroll should respond");
    let final_payroll_body = final_payroll
        .into_body()
        .collect()
        .await
        .expect("final payroll body should be readable")
        .to_bytes();
    let final_payroll: Value =
        serde_json::from_slice(&final_payroll_body).expect("final payroll should be JSON");
    assert!(
        final_payroll["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["otherExpenseAmount"].is_null())
    );
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action LIKE 'attendance.daily_other_expense.%' AND entity_id = ?",
    )
    .bind(s1_attendance_id.to_string())
    .fetch_one(&pool)
    .await
    .expect("expense audit count should be readable");
    assert_eq!(audit_count, 3);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_daily_other_expense_memo_is_scoped_locked_audited_and_read_by_staff() {
    let (admin_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active'), ('S2', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff member should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1'), ('U1', 'S2')",
    )
    .execute(&pool)
    .await
    .expect("staff member should belong to both stores");
    let attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost) VALUES ('U1', 'S1', '2026-11-01', 1793491200, 1793520000, 0, 0) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("S1 attendance should be inserted");
    let s2_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost) VALUES ('U1', 'S2', '2026-11-01', 1793491200, 1793520000, 0, 0) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("S2 attendance should be inserted");
    sqlx::query("INSERT INTO daily_other_expenses (attendance_id, amount_yen) VALUES (?, 300)")
        .bind(attendance_id)
        .execute(&pool)
        .await
        .expect("S1 daily expense should be inserted");

    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff member should receive a session"),
    };
    let request_memo = |store_id: &str, id: i64, value: &str| {
        Request::builder()
            .method("PUT")
            .uri(format!(
                "/api/admin/stores/{store_id}/attendance/{id}/other-expense/memo"
            ))
            .header("content-type", "application/json")
            .body(Body::from(value.to_owned()))
            .expect("expense memo request should be valid")
    };
    let save_memo =
        |value: &str| request_memo("S1", attendance_id, &json!({"memo":value}).to_string());

    let denied = staff_app
        .clone()
        .oneshot(save_memo("制服補充"))
        .await
        .expect("staff write should return a response");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let wrong_store = admin_app
        .clone()
        .oneshot(request_memo(
            "S2",
            attendance_id,
            &json!({"memo":"別店舗"}).to_string(),
        ))
        .await
        .expect("wrong-store request should return a response");
    assert_eq!(wrong_store.status(), StatusCode::NOT_FOUND);
    let missing_expense = admin_app
        .clone()
        .oneshot(request_memo(
            "S2",
            s2_attendance_id,
            &json!({"memo":"費用なし"}).to_string(),
        ))
        .await
        .expect("memo-only write without an expense should return a response");
    assert_eq!(missing_expense.status(), StatusCode::NOT_FOUND);
    for invalid_memo in ["あ".repeat(501), "不正\n改行".to_owned(), "\n".to_owned()] {
        let invalid = admin_app
            .clone()
            .oneshot(save_memo(&invalid_memo))
            .await
            .expect("invalid memo should return a response");
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }

    let saved = admin_app
        .clone()
        .oneshot(save_memo("制服補充"))
        .await
        .expect("memo should save");
    assert_eq!(saved.status(), StatusCode::NO_CONTENT);
    let amount_after_memo: i64 =
        sqlx::query_scalar("SELECT amount_yen FROM daily_other_expenses WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("expense amount should remain stored");
    assert_eq!(amount_after_memo, 300);

    sqlx::query(
        "CREATE TRIGGER reject_daily_expense_memo_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'attendance.daily_other_expense.memo_set' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("memo audit failure trigger should be installed");
    let audit_failure = admin_app
        .clone()
        .oneshot(save_memo("監査失敗"))
        .await
        .expect("audit failure should return a response");
    assert_eq!(audit_failure.status(), StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("DROP TRIGGER reject_daily_expense_memo_audit")
        .execute(&pool)
        .await
        .expect("memo audit failure trigger should be removed");
    let after_audit_failure: (i64, Option<String>) =
        sqlx::query_as("SELECT amount_yen, memo FROM daily_other_expenses WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("memo and amount should remain unchanged after audit failure");
    assert_eq!(after_audit_failure, (300, Some("制服補充".to_owned())));

    let admin_report = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/attendance?month=2026-11")
                .body(Body::empty())
                .expect("admin attendance request should be valid"),
        )
        .await
        .expect("admin attendance report should respond");
    let admin_report: Value = serde_json::from_slice(
        &admin_report
            .into_body()
            .collect()
            .await
            .expect("admin report body should be readable")
            .to_bytes(),
    )
    .expect("admin report should be JSON");
    assert_eq!(
        admin_report["staff"][0]["days"][0]["otherExpenseAmount"],
        300
    );
    assert_eq!(
        admin_report["staff"][0]["days"][0]["otherExpenseMemo"],
        "制服補充"
    );

    let staff_report = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/payroll?month=2026-11")
                .body(Body::empty())
                .expect("staff payroll request should be valid"),
        )
        .await
        .expect("staff payroll report should respond");
    let staff_report: Value = serde_json::from_slice(
        &staff_report
            .into_body()
            .collect()
            .await
            .expect("staff report body should be readable")
            .to_bytes(),
    )
    .expect("staff report should be JSON");
    let entries = staff_report["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().any(|entry| {
        entry["storeId"] == "S1"
            && entry["otherExpenseAmount"] == 300
            && entry["otherExpenseMemo"] == "制服補充"
    }));
    assert!(entries.iter().any(|entry| {
        entry["storeId"] == "S2"
            && entry["otherExpenseAmount"].is_null()
            && entry["otherExpenseMemo"].is_null()
    }));

    sqlx::query(
        "INSERT INTO payroll_month_locks (store_id, target_month, locked_by) VALUES ('S1', '2026-11', 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("target month should be locked");
    let lock_response = admin_app
        .clone()
        .oneshot(save_memo("ロック中の変更"))
        .await
        .expect("locked memo write should return a response");
    assert_eq!(lock_response.status(), StatusCode::CONFLICT);
    let unchanged: (i64, Option<String>) =
        sqlx::query_as("SELECT amount_yen, memo FROM daily_other_expenses WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("locked expense should remain unchanged");
    assert_eq!(unchanged, (300, Some("制服補充".to_owned())));
    sqlx::query(
        "DELETE FROM payroll_month_locks WHERE store_id = 'S1' AND target_month = '2026-11'",
    )
    .execute(&pool)
    .await
    .expect("target month should be reopened");

    let cleared = admin_app
        .clone()
        .oneshot(save_memo(""))
        .await
        .expect("empty memo should clear the memo");
    assert_eq!(cleared.status(), StatusCode::NO_CONTENT);
    let after_clear: (i64, Option<String>) =
        sqlx::query_as("SELECT amount_yen, memo FROM daily_other_expenses WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("expense should remain after clearing its memo");
    assert_eq!(after_clear, (300, None));

    let history = admin_app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/admin/stores/S1/attendance/{attendance_id}/audit"
                ))
                .body(Body::empty())
                .expect("audit request should be valid"),
        )
        .await
        .expect("audit endpoint should respond");
    let history: Value = serde_json::from_slice(
        &history
            .into_body()
            .collect()
            .await
            .expect("audit response should be readable")
            .to_bytes(),
    )
    .expect("audit response should be JSON");
    assert_eq!(history.as_array().unwrap().len(), 2);
    assert_eq!(history[0]["before"]["memo"], Value::Null);
    assert_eq!(history[0]["after"]["memo"], "制服補充");
    assert_eq!(history[1]["before"]["memo"], "制服補充");
    assert_eq!(history[1]["after"]["memo"], Value::Null);
    let audit_metadata: (String, String, String, String, String) = sqlx::query_as(
        "SELECT action, actor_staff_id, target_staff_id, target_store_id, target_month FROM audit_log WHERE action = 'attendance.daily_other_expense.memo_set' AND entity_id = ? ORDER BY rowid LIMIT 1",
    )
    .bind(attendance_id.to_string())
    .fetch_one(&pool)
    .await
    .expect("memo audit metadata should be stored");
    assert_eq!(
        audit_metadata,
        (
            "attendance.daily_other_expense.memo_set".to_owned(),
            "S-TEST-ADMIN".to_owned(),
            "U1".to_owned(),
            "S1".to_owned(),
            "2026-11".to_owned(),
        )
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_store_month_expense_ledger_is_scoped_validated_locked_and_audited() {
    let (admin_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active'), ('S2', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff member should be inserted");
    let attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at) VALUES ('U1', 'S1', '2026-11-15', 1794700800, 0, 1794729600) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("staff-attached attendance should be inserted");
    sqlx::query(
        "INSERT INTO daily_other_expenses (attendance_id, amount_yen, memo) VALUES (?, 88000, 'staff-attached; never export')",
    )
    .bind(attendance_id)
    .execute(&pool)
    .await
    .expect("staff-attached expense should be inserted");
    sqlx::query(
        "INSERT INTO store_expenses (expense_id, store_id, target_month, label, amount_yen, note, created_by) VALUES ('SE-FORMULA', 'S1', '2026-11', '+SUM(1,1)', 0, '  =HYPERLINK(\"https://example.test\")', 'S-TEST-ADMIN'), ('SE-OCT', 'S1', '2026-10', 'October Only', 7000, 'another month', 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("formula and other-month store expenses should be inserted");
    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff member should receive a session"),
    };
    let create_request = |store_id: &str, body: Value| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/admin/stores/{store_id}/expenses"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("store expense request should be valid")
    };
    let expense_body = |month: &str, label: &str, amount: i64, note: &str| json!({"targetMonth":month,"label":label,"amountYen":amount,"note":note});
    let list_request = |store_id: &str, month: &str| {
        Request::builder()
            .uri(format!(
                "/api/admin/stores/{store_id}/expenses?month={month}"
            ))
            .body(Body::empty())
            .expect("store expense list request should be valid")
    };
    let export_request = |store_id: &str, query: &str| {
        Request::builder()
            .uri(format!(
                "/api/admin/stores/{store_id}/exports/store-expenses.csv{query}"
            ))
            .body(Body::empty())
            .expect("store expense export request should be valid")
    };

    let staff_read = staff_app
        .clone()
        .oneshot(list_request("S1", "2026-11"))
        .await
        .expect("staff ledger read should return a response");
    assert_eq!(staff_read.status(), StatusCode::FORBIDDEN);
    let staff_export = staff_app
        .clone()
        .oneshot(export_request("S1", "?month=2026-11"))
        .await
        .expect("staff export should return a response");
    assert_eq!(staff_export.status(), StatusCode::FORBIDDEN);
    for (store_id, query, expected) in [
        ("S1", "", StatusCode::BAD_REQUEST),
        ("S1", "?month=2026-13", StatusCode::BAD_REQUEST),
        ("S1", "?month=2026-11&staffId=U1", StatusCode::BAD_REQUEST),
        ("MISSING", "?month=2026-11", StatusCode::NOT_FOUND),
    ] {
        let response = admin_app
            .clone()
            .oneshot(export_request(store_id, query))
            .await
            .expect("invalid export request should return a response");
        assert_eq!(response.status(), expected);
    }
    let anonymous_export = admin_app
        .router
        .clone()
        .oneshot(export_request("S1", "?month=2026-11"))
        .await
        .expect("anonymous export should return a response");
    assert_eq!(anonymous_export.status(), StatusCode::UNAUTHORIZED);
    let staff_write = staff_app
        .clone()
        .oneshot(create_request(
            "S1",
            expense_body("2026-11", "Rent", 2000, "November"),
        ))
        .await
        .expect("staff ledger write should return a response");
    assert_eq!(staff_write.status(), StatusCode::FORBIDDEN);

    for invalid in [
        expense_body("2026-13", "Rent", 2000, ""),
        expense_body("2026-11", "   ", 2000, ""),
        expense_body("2026-11", "Rent", -1, ""),
        expense_body("2026-11", "Rent", 9_007_199_254_740_992, ""),
        json!({"targetMonth":"2026-11","label":"Rent","amountYen":2.5}),
        expense_body("2026-11", "Rent\ninvalid", 2000, ""),
    ] {
        let rejected = admin_app
            .clone()
            .oneshot(create_request("S1", invalid))
            .await
            .expect("invalid ledger input should return a response");
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    }
    let missing_store = admin_app
        .clone()
        .oneshot(list_request("S9", "2026-11"))
        .await
        .expect("missing store should return a response");
    assert_eq!(missing_store.status(), StatusCode::NOT_FOUND);

    sqlx::query(
        "CREATE TRIGGER reject_store_expense_create_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'store_expense.create' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("create audit failure trigger should be installed");
    let create_audit_failure = admin_app
        .clone()
        .oneshot(create_request(
            "S1",
            expense_body("2026-11", "Rent", 2000, ""),
        ))
        .await
        .expect("audit failure should return a response");
    assert_eq!(
        create_audit_failure.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    sqlx::query("DROP TRIGGER reject_store_expense_create_audit")
        .execute(&pool)
        .await
        .expect("create audit failure trigger should be removed");

    let created = admin_app
        .clone()
        .oneshot(create_request(
            "S1",
            expense_body("2026-11", "Rent", 2000, "November lease"),
        ))
        .await
        .expect("S1 expense should be created");
    assert_eq!(created.status(), StatusCode::CREATED);
    let first: Value = serde_json::from_slice(
        &created
            .into_body()
            .collect()
            .await
            .expect("created expense body should be readable")
            .to_bytes(),
    )
    .expect("created expense should be JSON");
    assert_eq!(first["storeId"], "S1");
    assert_eq!(first["targetMonth"], "2026-11");
    assert_eq!(first["label"], "Rent");
    assert_eq!(first["amountYen"], 2000);
    assert_eq!(first["note"], "November lease");
    assert_eq!(first["createdBy"], "S-TEST-ADMIN");
    let first_id = first["expenseId"].as_str().unwrap().to_owned();

    let second = admin_app
        .clone()
        .oneshot(create_request(
            "S1",
            expense_body("2026-11", "Supplies", 500, "Receipt #2"),
        ))
        .await
        .expect("second S1 expense should be created");
    assert_eq!(second.status(), StatusCode::CREATED);
    let second: Value = serde_json::from_slice(
        &second
            .into_body()
            .collect()
            .await
            .expect("second expense body should be readable")
            .to_bytes(),
    )
    .expect("second expense should be JSON");
    let second_id = second["expenseId"].as_str().unwrap().to_owned();
    let s2_expense = admin_app
        .clone()
        .oneshot(create_request(
            "S2",
            expense_body("2026-11", "Utilities", 800, ""),
        ))
        .await
        .expect("S2 expense should be created");
    assert_eq!(s2_expense.status(), StatusCode::CREATED);

    let s1_report = admin_app
        .clone()
        .oneshot(list_request("S1", "2026-11"))
        .await
        .expect("S1 ledger should respond");
    assert_eq!(s1_report.status(), StatusCode::OK);
    let s1_report: Value = serde_json::from_slice(
        &s1_report
            .into_body()
            .collect()
            .await
            .expect("S1 report body should be readable")
            .to_bytes(),
    )
    .expect("S1 ledger should be JSON");
    assert_eq!(s1_report["totalAmountYen"], 2500);
    assert_eq!(s1_report["expenses"].as_array().unwrap().len(), 3);
    assert!(!s1_report["isLocked"].as_bool().unwrap());

    let exported = admin_app
        .clone()
        .oneshot(export_request("S1", "?month=2026-11"))
        .await
        .expect("S1 store expense export should respond");
    assert_eq!(exported.status(), StatusCode::OK);
    assert_eq!(
        exported.headers()["content-disposition"],
        "attachment; filename=\"pallog-store-expenses-2026-11.csv\""
    );
    assert_eq!(exported.headers()["cache-control"], "no-store");
    let exported_csv = String::from_utf8(
        exported
            .into_body()
            .collect()
            .await
            .expect("store expense CSV body should be readable")
            .to_bytes()
            .to_vec(),
    )
    .expect("store expense CSV should be UTF-8");
    assert!(exported_csv.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]));
    assert!(exported_csv.starts_with("\u{feff}\"経費ID\",\"店舗ID\",\"対象月\",\"項目名\",\"金額（円）\",\"メモ\",\"登録者ID\",\"登録日時\"\r\n"));
    let export_rows = exported_csv[3..].lines().skip(1).collect::<Vec<_>>();
    assert_eq!(
        export_rows.len(),
        s1_report["expenses"].as_array().unwrap().len()
    );
    let exported_ids = export_rows
        .iter()
        .map(|row| row.split(',').next().unwrap().trim_matches('"'))
        .collect::<Vec<_>>();
    let ledger_ids = s1_report["expenses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|expense| expense["expenseId"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(exported_ids, ledger_ids);
    for value in ["Rent", "Supplies", "2000", "500", "S-TEST-ADMIN"] {
        assert!(
            exported_csv.contains(value),
            "missing ledger value {value:?}"
        );
    }
    assert!(exported_csv.contains("\"'+SUM(1,1)\""));
    assert!(exported_csv.contains("\"'  =HYPERLINK(\"\"https://example.test\"\")\""));
    for forbidden_value in [
        "Store Two",
        "Utilities",
        "October Only",
        "SE-OCT",
        "staff-attached; never export",
        "88000",
        "勤務日",
        "給与合計",
    ] {
        assert!(
            !exported_csv.contains(forbidden_value),
            "unexpected export value {forbidden_value:?}"
        );
    }

    let s2_report = admin_app
        .clone()
        .oneshot(list_request("S2", "2026-11"))
        .await
        .expect("S2 ledger should respond");
    let s2_report: Value = serde_json::from_slice(
        &s2_report
            .into_body()
            .collect()
            .await
            .expect("S2 report body should be readable")
            .to_bytes(),
    )
    .expect("S2 ledger should be JSON");
    assert_eq!(s2_report["totalAmountYen"], 800);
    assert_eq!(s2_report["expenses"].as_array().unwrap().len(), 1);
    let other_month = admin_app
        .clone()
        .oneshot(list_request("S1", "2026-10"))
        .await
        .expect("another month ledger should respond");
    let other_month: Value = serde_json::from_slice(
        &other_month
            .into_body()
            .collect()
            .await
            .expect("other month report body should be readable")
            .to_bytes(),
    )
    .expect("other month ledger should be JSON");
    assert_eq!(other_month["totalAmountYen"], 7000);
    assert_eq!(other_month["expenses"].as_array().unwrap().len(), 1);

    sqlx::query(
        "CREATE TRIGGER reject_store_expense_delete_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'store_expense.delete' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("delete audit failure trigger should be installed");
    let delete_audit_failure = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/admin/stores/S1/expenses/{first_id}"))
                .body(Body::empty())
                .expect("delete request should be valid"),
        )
        .await
        .expect("delete audit failure should return a response");
    assert_eq!(
        delete_audit_failure.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    sqlx::query("DROP TRIGGER reject_store_expense_delete_audit")
        .execute(&pool)
        .await
        .expect("delete audit failure trigger should be removed");
    let first_still_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM store_expenses WHERE expense_id = ? AND store_id = 'S1')",
    )
    .bind(&first_id)
    .fetch_one(&pool)
    .await
    .expect("first expense should remain after audit failure");
    assert!(first_still_exists);

    let wrong_store_delete = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/admin/stores/S2/expenses/{first_id}"))
                .body(Body::empty())
                .expect("wrong-store delete request should be valid"),
        )
        .await
        .expect("wrong-store delete should return a response");
    assert_eq!(wrong_store_delete.status(), StatusCode::NOT_FOUND);

    let deleted = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/admin/stores/S1/expenses/{first_id}"))
                .body(Body::empty())
                .expect("delete request should be valid"),
        )
        .await
        .expect("S1 expense should be deleted");
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let s1_after_delete = admin_app
        .clone()
        .oneshot(list_request("S1", "2026-11"))
        .await
        .expect("updated S1 report should respond");
    let s1_after_delete: Value = serde_json::from_slice(
        &s1_after_delete
            .into_body()
            .collect()
            .await
            .expect("updated S1 body should be readable")
            .to_bytes(),
    )
    .expect("updated S1 report should be JSON");
    assert_eq!(s1_after_delete["totalAmountYen"], 500);
    assert_eq!(s1_after_delete["expenses"].as_array().unwrap().len(), 2);
    assert!(
        s1_after_delete["expenses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|expense| expense["expenseId"] == second_id)
    );

    sqlx::query(
        "INSERT INTO payroll_month_locks (store_id, target_month, locked_by) VALUES ('S1', '2026-11', 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("S1 November should be locked");
    let locked_add = admin_app
        .clone()
        .oneshot(create_request(
            "S1",
            expense_body("2026-11", "Locked item", 50, ""),
        ))
        .await
        .expect("locked expense create should return a response");
    assert_eq!(locked_add.status(), StatusCode::CONFLICT);
    let locked_delete = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/admin/stores/S1/expenses/{second_id}"))
                .body(Body::empty())
                .expect("locked delete request should be valid"),
        )
        .await
        .expect("locked delete should return a response");
    assert_eq!(locked_delete.status(), StatusCode::CONFLICT);
    let locked_report = admin_app
        .clone()
        .oneshot(list_request("S1", "2026-11"))
        .await
        .expect("locked ledger should respond");
    let locked_report: Value = serde_json::from_slice(
        &locked_report
            .into_body()
            .collect()
            .await
            .expect("locked report body should be readable")
            .to_bytes(),
    )
    .expect("locked report should be JSON");
    assert_eq!(locked_report["isLocked"], true);
    assert_eq!(locked_report["totalAmountYen"], 500);

    let audit_actions: Vec<(String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT action, actor_staff_id, target_store_id, target_month, before_json, after_json FROM audit_log WHERE entity_type = 'store_expense' AND entity_id = ? ORDER BY rowid",
    )
    .bind(first_id)
    .fetch_all(&pool)
    .await
    .expect("store expense audit rows should be queryable");
    assert_eq!(audit_actions.len(), 2);
    assert_eq!(audit_actions[0].0, "store_expense.create");
    assert_eq!(audit_actions[1].0, "store_expense.delete");
    assert_eq!(
        serde_json::from_str::<Value>(&audit_actions[0].4).unwrap(),
        json!({})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&audit_actions[0].5).unwrap()["amountYen"],
        2000
    );
    assert_eq!(
        serde_json::from_str::<Value>(&audit_actions[1].4).unwrap()["label"],
        "Rent"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&audit_actions[1].5).unwrap(),
        json!({})
    );
    for (_, actor, store, month, _, _) in audit_actions {
        assert_eq!(actor, "S-TEST-ADMIN");
        assert_eq!(store, "S1");
        assert_eq!(month, "2026-11");
    }
    sqlx::query("DROP TABLE store_expenses")
        .execute(&pool)
        .await
        .expect("store expense source should be removed for database failure check");
    let database_error = admin_app
        .oneshot(export_request("S1", "?month=2026-11"))
        .await
        .expect("database failure should return a response");
    assert_eq!(database_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_payroll_page_is_admin_only_and_not_cached() {
    let (admin_app, pool, path) = test_app().await;
    let response = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/payroll")
                .body(Body::empty())
                .expect("payroll page request should be valid"),
        )
        .await
        .expect("router should respond to admin page request");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("payroll page body should be readable")
        .to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("日別給与・費用"));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U2', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff member should be inserted");
    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: create_session(&pool, "U2")
            .await
            .expect("staff should receive a session"),
    };
    let staff_response = staff_app
        .oneshot(
            Request::builder()
                .uri("/admin/payroll")
                .body(Body::empty())
                .expect("staff page request should be valid"),
        )
        .await
        .expect("router should respond to staff page request");
    assert_eq!(staff_response.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_monthly_attendance_rejects_a_requested_staff_filter() {
    // Arrange
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .uri("/api/staff/me/attendance?month=2026-11&staffId=U2")
        .body(Body::empty())
        .expect("request is valid");

    // Act
    let response = app.oneshot(request).await.expect("router responds");

    // Assert
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_attendance_time_correction_cannot_target_another_staff_member() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U2', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("other staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1'), ('U2', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used) VALUES ('U2', 'S1', '2026-10-23', 1792742400, 1792742400, 0) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("other staff attendance should be inserted");
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/api/staff/me/attendance/{attendance_id}/times"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"clockInLocalTime":"10:00"}"#))
        .expect("request is valid");

    let response = app.oneshot(request).await.expect("router responds");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_attendance_break_correction_cannot_target_another_staff_member() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U2', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("other staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1'), ('U2', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U2', 'S1', '2026-10-23', 1792742400, 1792742400, 0, 1792746000, 1792746000, 30) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("other staff attendance should be inserted");
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/api/staff/me/attendance/{attendance_id}/break"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"breakMinutes":45}"#))
        .expect("request is valid");

    let response = app.oneshot(request).await.expect("router responds");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_can_correct_their_own_attendance_break_and_reload_the_value() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("membership should be inserted");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test system time should be after the Unix epoch")
        .as_secs() as i64;
    let clock_in_at = now - 2 * 60 * 60;
    let clock_out_at = now - 60;
    let local_date = chrono::DateTime::<chrono::Utc>::from_timestamp(clock_in_at, 0)
        .expect("clock-in timestamp should be valid")
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .format("%Y-%m-%d")
        .to_string();
    let target_month = local_date[..7].to_owned();
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('S-TEST-ADMIN', 'S1', ?, ?, ?, 0, ?, ?, 30) RETURNING attendance_id",
    )
    .bind(&local_date)
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/api/staff/me/attendance/{attendance_id}/break"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"breakMinutes":45}"#))
        .expect("request is valid");

    let response = app.clone().oneshot(request).await.expect("router responds");

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let request = Request::builder()
        .uri(format!("/api/staff/me/attendance?month={target_month}"))
        .body(Body::empty())
        .expect("request is valid");
    let response = app.oneshot(request).await.expect("router responds");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("history response body is readable")
        .to_bytes();
    let rows: Value = serde_json::from_slice(&body).expect("history response is JSON");

    assert_eq!(rows[0]["attendanceId"], attendance_id);
    assert_eq!(rows[0]["breakMinutes"], 45);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_break_correction_rejects_client_supplied_identity_or_deadline() {
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .method("PUT")
        .uri("/api/staff/me/attendance/1/break")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"breakMinutes":45,"staffId":"U2","nowUnixSeconds":0}"#,
        ))
        .expect("request is valid");

    let response = app.oneshot(request).await.expect("router responds");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn break_interval_api_saves_details_checks_revision_and_audits_admin_changes() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("membership should be inserted");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test system time should be after the Unix epoch")
        .as_secs() as i64;
    let clock_in_at = now - 2 * 60 * 60;
    let clock_out_at = now - 60;
    let timezone = chrono_tz::Asia::Tokyo;
    let local_date = chrono::DateTime::<chrono::Utc>::from_timestamp(clock_in_at, 0)
        .expect("clock-in timestamp should be valid")
        .with_timezone(&timezone)
        .format("%Y-%m-%d")
        .to_string();
    let local_value = |offset: i64| {
        chrono::DateTime::<chrono::Utc>::from_timestamp(clock_in_at + offset, 0)
            .expect("break timestamp should be valid")
            .with_timezone(&timezone)
            .format("%Y-%m-%dT%H:%M")
            .to_string()
    };
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('S-TEST-ADMIN', 'S1', ?, ?, ?, 0, ?, ?, 30) RETURNING attendance_id",
    )
    .bind(&local_date)
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");
    let start = local_value(30 * 60);
    let end = local_value(60 * 60);
    let save_staff = || {
        Request::builder()
            .method("PUT")
            .uri(format!(
                "/api/staff/me/attendance/{attendance_id}/break-intervals"
            ))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "expectedBreakRevision": 0,
                    "breakMinutes": 30,
                    "breakIntervals": [{"startLocalTime": start, "endLocalTime": end}]
                })
                .to_string(),
            ))
            .expect("staff interval request should be valid")
    };
    let response = app
        .clone()
        .oneshot(save_staff())
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let history = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/staff/me/attendance?month={}",
                    &local_date[..7]
                ))
                .body(Body::empty())
                .expect("history request should be valid"),
        )
        .await
        .expect("router responds");
    let history: Value = serde_json::from_slice(
        &history
            .into_body()
            .collect()
            .await
            .expect("history body should be readable")
            .to_bytes(),
    )
    .expect("history should be JSON");
    assert_eq!(history[0]["breakMinutes"], 30);
    assert_eq!(history[0]["breakRevision"], 1);
    assert_eq!(history[0]["breakIntervals"][0]["startLocalTime"], start);
    assert_eq!(history[0]["breakIntervals"][0]["endLocalTime"], end);

    let mismatch = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!(
                    "/api/staff/me/attendance/{attendance_id}/break-intervals"
                ))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "expectedBreakRevision": 1,
                        "breakMinutes": 45,
                        "breakIntervals": [{"startLocalTime": start, "endLocalTime": end}]
                    })
                    .to_string(),
                ))
                .expect("mismatch request should be valid JSON"),
        )
        .await
        .expect("router responds");
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    let stale = app
        .clone()
        .oneshot(save_staff())
        .await
        .expect("router responds");
    assert_eq!(stale.status(), StatusCode::CONFLICT);

    let admin_intervals = vec![
        json!({"startLocalTime": start, "endLocalTime": end}),
        json!({"startLocalTime": local_value(70 * 60), "endLocalTime": local_value(85 * 60)}),
    ];
    let admin_save = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!(
                    "/api/admin/stores/S1/attendance/{attendance_id}/break-intervals"
                ))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "expectedBreakRevision": 1,
                        "breakMinutes": 45,
                        "breakIntervals": admin_intervals,
                        "reason": "時刻を確認して修正"
                    })
                    .to_string(),
                ))
                .expect("admin interval request should be valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(admin_save.status(), StatusCode::NO_CONTENT);
    let audit = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/admin/stores/S1/attendance/{attendance_id}/audit"
                ))
                .body(Body::empty())
                .expect("audit request should be valid"),
        )
        .await
        .expect("router responds");
    let audit: Value = serde_json::from_slice(
        &audit
            .into_body()
            .collect()
            .await
            .expect("audit body should be readable")
            .to_bytes(),
    )
    .expect("audit should be JSON");
    let break_interval_audit = audit
        .as_array()
        .expect("audit history should be an array")
        .iter()
        .find(|entry| entry["action"] == "attendance.admin_correct_break_intervals")
        .expect("admin interval correction should be audited");
    assert_eq!(break_interval_audit["reason"], "時刻を確認して修正");
    assert_eq!(
        break_interval_audit["after"]["breakIntervals"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_can_correct_their_own_attendance_memo_and_reload_the_value() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("membership should be inserted");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test system time should be after the Unix epoch")
        .as_secs() as i64;
    let clock_in_at = now - 2 * 60 * 60;
    let clock_out_at = now - 60;
    let local_date = chrono::DateTime::<chrono::Utc>::from_timestamp(clock_in_at, 0)
        .expect("clock-in timestamp should be valid")
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .format("%Y-%m-%d")
        .to_string();
    let target_month = local_date[..7].to_owned();
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes, memo) VALUES ('S-TEST-ADMIN', 'S1', ?, ?, ?, 1, ?, ?, 45, 'old memo') RETURNING attendance_id",
    )
    .bind(&local_date)
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/api/staff/me/attendance/{attendance_id}/memo"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"memo":"late train"}"#))
        .expect("request is valid");

    let response = app.clone().oneshot(request).await.expect("router responds");

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let request = Request::builder()
        .uri(format!("/api/staff/me/attendance?month={target_month}"))
        .body(Body::empty())
        .expect("request is valid");
    let response = app.oneshot(request).await.expect("router responds");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("history response body is readable")
        .to_bytes();
    let rows: Value = serde_json::from_slice(&body).expect("history response is JSON");

    assert_eq!(rows[0]["attendanceId"], attendance_id);
    assert_eq!(rows[0]["memo"], "late train");
    assert_eq!(rows[0]["breakMinutes"], 45);
    assert_eq!(rows[0]["qrUsed"], true);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_memo_correction_rejects_client_supplied_identity_or_deadline() {
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .method("PUT")
        .uri("/api/staff/me/attendance/1/memo")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"memo":"late train","staffId":"U2","nowUnixSeconds":0}"#,
        ))
        .expect("request is valid");

    let response = app.oneshot(request).await.expect("router responds");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_attendance_memo_correction_cannot_target_another_staff_member() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U2', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("other staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1'), ('U2', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, memo) VALUES ('U2', 'S1', '2026-10-23', 1792742400, 1792742400, 0, 'private memo') RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("other staff attendance should be inserted");
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/api/staff/me/attendance/{attendance_id}/memo"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"memo":"late train"}"#))
        .expect("request is valid");

    let response = app.oneshot(request).await.expect("router responds");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_can_correct_daily_transport_cost_and_reload_the_monthly_value() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "UPDATE staff SET transport_cost = 1000, transport_cost_configured = 1 WHERE staff_id = 'S-TEST-ADMIN'",
    )
    .execute(&pool)
    .await
    .expect("staff standard transport cost should be configured");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("staff membership should be inserted");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test system time should be after the Unix epoch")
        .as_secs() as i64;
    let clock_in_at = now - 2 * 60 * 60;
    let clock_out_at = now - 60;
    let local_date = chrono::DateTime::<chrono::Utc>::from_timestamp(clock_in_at, 0)
        .expect("clock-in timestamp should be valid")
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .format("%Y-%m-%d")
        .to_string();
    let target_month = local_date[..7].to_owned();
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, transport_cost) VALUES ('S-TEST-ADMIN', 'S1', ?, ?, ?, 0, ?, ?, 1000) RETURNING attendance_id",
    )
    .bind(&local_date)
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");
    let request = Request::builder()
        .method("PUT")
        .uri(format!(
            "/api/staff/me/attendance/{attendance_id}/transport-cost"
        ))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"transportCost":500}"#))
        .expect("request is valid");

    let response = app.clone().oneshot(request).await.expect("router responds");
    let request = Request::builder()
        .uri(format!("/api/staff/me/attendance?month={target_month}"))
        .body(Body::empty())
        .expect("request is valid");
    let history_response = app.clone().oneshot(request).await.expect("router responds");
    let body = history_response
        .into_body()
        .collect()
        .await
        .expect("history response body is readable")
        .to_bytes();
    let rows: Value = serde_json::from_slice(&body).expect("history response is JSON");
    let standard_cost: f64 = sqlx::query_scalar(
        "SELECT CAST(transport_cost AS REAL) FROM staff WHERE staff_id = 'S-TEST-ADMIN'",
    )
    .fetch_one(&pool)
    .await
    .expect("staff standard cost should remain readable");

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(rows[0]["attendanceId"], attendance_id);
    assert_eq!(rows[0]["transportCost"], 500.0);
    assert_eq!(standard_cost, 1000.0);

    let invalid_request = Request::builder()
        .method("PUT")
        .uri(format!(
            "/api/staff/me/attendance/{attendance_id}/transport-cost"
        ))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"transportCost":-1}"#))
        .expect("request is valid");
    let invalid_response = app
        .clone()
        .oneshot(invalid_request)
        .await
        .expect("router responds");
    let unknown_field_request = Request::builder()
        .method("PUT")
        .uri(format!(
            "/api/staff/me/attendance/{attendance_id}/transport-cost"
        ))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"transportCost":600,"staffId":"U2"}"#))
        .expect("request is valid");
    let unknown_field_response = app
        .oneshot(unknown_field_request)
        .await
        .expect("router responds");
    let stored_cost: f64 = sqlx::query_scalar(
        "SELECT CAST(transport_cost AS REAL) FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("attendance transport cost should remain readable");

    assert_eq!(invalid_response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(unknown_field_response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(stored_cost, 500.0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_daily_transport_cost_correction_for_another_staff_returns_forbidden() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01'), ('U2', 'Staff 2', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1'), ('U2', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("staff memberships should be inserted");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test system time should be after the Unix epoch")
        .as_secs() as i64;
    let clock_in_at = now - 2 * 60 * 60;
    let clock_out_at = now - 60;
    let local_date = chrono::DateTime::<chrono::Utc>::from_timestamp(clock_in_at, 0)
        .expect("clock-in timestamp should be valid")
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .format("%Y-%m-%d")
        .to_string();
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, transport_cost) VALUES ('U1', 'S1', ?, ?, ?, 0, ?, ?, 1000) RETURNING attendance_id",
    )
    .bind(&local_date)
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("U1 completed attendance should be inserted");
    let u2_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "U2")
            .await
            .expect("U2 should receive a session"),
    };
    let request = Request::builder()
        .method("PUT")
        .uri(format!(
            "/api/staff/me/attendance/{attendance_id}/transport-cost"
        ))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"transportCost":500}"#))
        .expect("request is valid");

    let response = u2_app.oneshot(request).await.expect("router responds");
    let stored_cost: f64 = sqlx::query_scalar(
        "SELECT CAST(transport_cost AS REAL) FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("U1 transport cost should remain readable");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(stored_cost, 1000.0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn missed_clock_in_api_rejects_client_supplied_identity_or_date() {
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .method("POST")
        .uri("/api/staff/me/attendance/missed-clock-in")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"storeId":"S1","clockInLocalTime":"10:00","staffId":"U2","localDate":"2026-10-23","nowUnixSeconds":0}"#,
        ))
        .expect("request is valid");

    let response = app.oneshot(request).await.expect("router responds");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_time_correction_api_rejects_a_client_supplied_deadline() {
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .method("PUT")
        .uri("/api/staff/me/attendance/1/times")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"clockOutLocalTime":"10:15","nowUnixSeconds":0}"#,
        ))
        .expect("request is valid");

    let response = app.oneshot(request).await.expect("router responds");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn login_page_is_public_and_displays_the_passcode_option() {
    let (app, pool, path) = raw_test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("page should be UTF-8");
    assert!(html.contains("name=\"staffId\""));
    assert!(html.contains("type=\"password\""));
    assert!(html.contains("id=\"help-link\""));
    assert!(html.contains("href=\"/help\">使い方・困ったとき"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_help_page_is_public_no_store_and_contains_only_generic_guidance() {
    let (app, pool, path) = raw_test_app().await;
    let response = app
        .oneshot(
            Request::builder()
                .uri("/help")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("help body is readable")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("help page should be UTF-8");
    for section in ["login", "requests", "attendance", "payroll", "trouble"] {
        assert!(html.contains(&format!("id=\"{section}\"")));
    }
    assert!(html.contains("スタッフごと・月ごとに1つ"));
    assert!(html.contains("href=\"/clock\""));
    assert!(html.contains("パスコードを共有しないでください"));
    let lowercase = html.to_ascii_lowercase();
    for forbidden in [
        "/api/",
        "debug",
        "database_path",
        "sqlite",
        "pallog_smtp_password",
    ] {
        assert!(
            !lowercase.contains(forbidden),
            "help page includes {forbidden}"
        );
    }
    assert!(!html.contains("<script"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_help_is_private_linked_and_contains_no_operational_secrets() {
    let (admin, pool, path) = test_app().await;
    let home = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(home.status(), StatusCode::OK);
    let home_html = home
        .into_body()
        .collect()
        .await
        .expect("admin home body is readable")
        .to_bytes();
    assert!(String::from_utf8_lossy(&home_html).contains("href=\"/admin/help\">ヘルプ・運用手順"));

    let page = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/help")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()["cache-control"], "no-store");
    let page_html = page
        .into_body()
        .collect()
        .await
        .expect("admin help body is readable")
        .to_bytes();
    let page_html = String::from_utf8_lossy(&page_html);
    assert!(page_html.contains("管理者向け運用ガイド"));
    assert!(page_html.contains("同じスタッフが複数店舗で働く"));
    assert!(page_html.contains("修正理由を残します"));
    assert_safe_help_content(&page_html);

    let public_help = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/help")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let public_html = public_help
        .into_body()
        .collect()
        .await
        .expect("public help body is readable")
        .to_bytes();
    let public_html = String::from_utf8_lossy(&public_html);
    assert!(!public_html.contains("管理者向け運用ガイド"));
    assert!(!public_html.contains("全社設定"));

    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/help")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    assert_eq!(anonymous.headers()["location"], "/login");

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U-HELP-STAFF', 'Help Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff user should be inserted");
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U-HELP-STAFF")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri("/admin/help")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    let forbidden_body = forbidden
        .into_body()
        .collect()
        .await
        .expect("forbidden body is readable")
        .to_bytes();
    assert!(!String::from_utf8_lossy(&forbidden_body).contains("管理者向け運用ガイド"));

    let operations = include_str!("../docs/operations.md");
    assert!(operations.contains("## 移行前"));
    assert!(operations.contains("## 月次シフト"));
    assert!(operations.contains("## 日々の勤怠と月次給与"));
    assert_safe_help_content(operations);
    remove_test_database(pool, path).await;
}

fn assert_safe_help_content(content: &str) {
    let lowercase = content.to_ascii_lowercase();
    for forbidden in [
        "/api/",
        "debug",
        "database_path",
        "database_url",
        "sqlite",
        "/var/",
        "/etc/",
        "pallog_smtp_password",
        "pallog_google_client_secret",
    ] {
        assert!(
            !lowercase.contains(forbidden),
            "help content includes forbidden marker {forbidden}"
        );
    }
}

#[tokio::test]
async fn login_options_hide_google_until_a_complete_provider_configuration_exists() {
    let (app, pool, path) = raw_test_app().await;
    let options = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(options.status(), StatusCode::OK);
    let body = options
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"passcodeEnabled":true,"googleEnabled":false})
    );

    let google_start = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/google")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(google_start.status(), StatusCode::NOT_FOUND);
    remove_test_database(pool, path).await;
}

#[derive(Default)]
struct DisabledProviderClient {
    responses: Mutex<VecDeque<OidcHttpResponse>>,
    calls: AtomicUsize,
}

impl DisabledProviderClient {
    fn push_response(&self, response: OidcHttpResponse) {
        self.responses.lock().unwrap().push_back(response);
    }
}

impl OidcHttpClient for DisabledProviderClient {
    fn send<'a>(&'a self, _request: OidcHttpRequest) -> OidcHttpFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or(OidcHttpError)
        })
    }
}

#[tokio::test]
async fn configured_google_login_shows_option_and_starts_pkce_redirect() {
    let (_router, pool, path) = raw_test_app().await;
    let google = GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .unwrap(),
        Arc::new(DisabledProviderClient::default()),
    );
    let app = create_router_with_login_methods(
        pool.clone(),
        "",
        LoginMethods::new(true, Some(Arc::new(google))),
    )
    .unwrap();

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"passcodeEnabled":true,"googleEnabled":true})
    );

    let return_to = "/clock?store_id=S1&date=2026-11-01&token=opaque-token";
    let return_to_query =
        url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/google?return_to={return_to_query}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let url = url::Url::parse(location).unwrap();
    assert_eq!(url.host_str(), Some("accounts.google.com"));
    let query = url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(query.get("response_type").unwrap(), "code");
    assert_eq!(query.get("code_challenge_method").unwrap(), "S256");
    let cookies = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>();
    assert_eq!(cookies.len(), 3);
    assert!(cookies.iter().all(|cookie| {
        cookie.contains("HttpOnly")
            && cookie.contains("Secure")
            && cookie.contains("SameSite=Lax")
            && cookie.contains("Max-Age=300")
    }));
    let state_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_oidc_state="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let verifier_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_oidc_verifier="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let clock_return_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_clock_return="))
        .copied();
    assert!(
        clock_return_cookie.is_some(),
        "safe clock destination should be stored for the OAuth callback"
    );
    let clock_return_cookie = clock_return_cookie
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let encoded_return_to = clock_return_cookie
        .split_once('=')
        .expect("return cookie has a value")
        .1;
    assert_eq!(
        String::from_utf8(URL_SAFE_NO_PAD.decode(encoded_return_to).unwrap()).unwrap(),
        return_to
    );
    let state = query.get("state").unwrap();
    let pending_count: i64 = sqlx::query_scalar("SELECT count(*) FROM oidc_login_transactions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pending_count, 1);

    let callback = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={state}&error=access_denied"
                ))
                .header(
                    "cookie",
                    format!("{state_cookie}; {verifier_cookie}; {clock_return_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        callback
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        format!("/login?error=google&return_to={return_to_query}")
    );
    assert_eq!(
        callback
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter(|value| value.to_str().unwrap().contains("Max-Age=0"))
            .count(),
        3
    );
    let unsafe_start = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/google?return_to=https%3A%2F%2Fevil.example%2F")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unsafe_start.status(), StatusCode::SEE_OTHER);
    assert!(
        !unsafe_start
            .headers()
            .get_all("set-cookie")
            .iter()
            .any(|value| value.to_str().unwrap().starts_with("pallog_clock_return="))
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn successful_google_callback_sets_session_cookies_for_linked_staff() {
    let (_router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-GOOGLE', 'Google Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    pallog::auth::link_google_identity(&pool, "S-GOOGLE", "google-sub-http")
        .await
        .unwrap();

    let provider = Arc::new(DisabledProviderClient::default());
    let google = GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .unwrap(),
        provider.clone(),
    );
    let app = create_router_with_login_methods(
        pool.clone(),
        "",
        LoginMethods::new(true, Some(Arc::new(google))),
    )
    .unwrap();
    let return_to = "/clock?store_id=S1&date=2026-11-01&token=opaque-token";
    let return_to_query =
        url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>();
    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/google?return_to={return_to_query}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let start_url =
        url::Url::parse(start.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let query = start_url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    let state = query.get("state").unwrap();
    let nonce = query.get("nonce").unwrap();
    let cookies = start
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>();
    let state_cookie = cookies
        .iter()
        .find(|value| value.starts_with("pallog_oidc_state="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let verifier_cookie = cookies
        .iter()
        .find(|value| value.starts_with("pallog_oidc_verifier="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let clock_return_cookie = cookies
        .iter()
        .find(|value| value.starts_with("pallog_clock_return="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"http-test-key"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss":"https://accounts.google.com",
            "aud":"test-client.apps.googleusercontent.com",
            "sub":"google-sub-http",
            "exp":now + 300,
            "iat":now,
            "nonce":nonce,
            "email_verified":true
        }))
        .unwrap(),
    );
    let signing_input = format!("{header}.{claims}");
    let signature = private_key
        .sign(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(signing_input.as_bytes()),
        )
        .unwrap();
    let id_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));
    let public_key = private_key.to_public_key();
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"id_token":id_token})).unwrap(),
    });
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"keys":[{
            "kty":"RSA",
            "kid":"http-test-key",
            "n":URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
            "e":URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
            "use":"sig",
            "alg":"RS256"
        }]}))
        .unwrap(),
    });

    let callback = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={state}&code=fixture-code"
                ))
                .header(
                    "cookie",
                    format!("{state_cookie}; {verifier_cookie}; {clock_return_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(callback.headers().get("location").unwrap(), return_to);
    let cookies = callback
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>();
    assert_eq!(cookies.len(), 5);
    let session_cookie = cookies
        .iter()
        .find(|value| value.starts_with("pallog_session="))
        .unwrap();
    let csrf_cookie = cookies
        .iter()
        .find(|value| value.starts_with("pallog_csrf="))
        .unwrap();
    assert!(session_cookie.contains("HttpOnly"));
    assert!(session_cookie.contains("Secure"));
    assert!(csrf_cookie.contains("Secure"));
    assert_eq!(
        cookies
            .iter()
            .filter(|value| value.contains("Max-Age=0"))
            .count(),
        3
    );
    let session_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id='S-GOOGLE'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(session_count, 1);
    assert_eq!(
        wait_for_google_callback_log(&pool).await,
        (303, Some("S-GOOGLE".to_owned()), None)
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_can_link_google_login_only_to_the_current_session_identity() {
    let provider = Arc::new(DisabledProviderClient::default());
    let google = Arc::new(GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .unwrap(),
        provider.clone(),
    ));
    let (app, pool, path) =
        test_app_with_login_methods(LoginMethods::new(true, Some(google.clone()))).await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('S-EMAIL-OWNER', 'Other Staff', 'other-staff@example.test', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let status = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status.status(), StatusCode::OK);
    let status_body = status.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&status_body).unwrap(),
        json!({"configured":true,"enabled":true,"linked":false})
    );

    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/staff/me/google-identity/connect")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::OK);
    let cookies = start
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let start_body = start.into_body().collect().await.unwrap().to_bytes();
    let start_json: Value = serde_json::from_slice(&start_body).unwrap();
    let authorization_url =
        url::Url::parse(start_json["authorizationUrl"].as_str().unwrap()).unwrap();
    let query = authorization_url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(
        query.get("prompt").map(|value| value.as_ref()),
        Some("select_account")
    );
    assert_eq!(
        query.get("redirect_uri").map(|value| value.as_ref()),
        Some("https://pallog.example.test/api/auth/google/callback")
    );
    let state = query.get("state").unwrap();
    let nonce = query.get("nonce").unwrap();
    assert_eq!(cookies.len(), 2);
    assert!(cookies.iter().all(|cookie| {
        cookie.contains("HttpOnly")
            && cookie.contains("Secure")
            && cookie.contains("SameSite=Lax")
            && cookie.contains("Max-Age=300")
            && cookie.contains("Path=/api/auth/google/callback")
    }));
    let state_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_google_link_state="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let verifier_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_google_link_verifier="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let verifier = verifier_cookie.split_once('=').unwrap().1;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    assert_eq!(
        query.get("code_challenge").map(|value| value.as_ref()),
        Some(challenge.as_str())
    );
    assert_eq!(
        query
            .get("code_challenge_method")
            .map(|value| value.as_ref()),
        Some("S256")
    );

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"identity-link-key"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss":"https://accounts.google.com",
            "aud":"test-client.apps.googleusercontent.com",
            "sub":"google-sub-only-identity",
            "email":"other-staff@example.test",
            "exp":now + 300,
            "iat":now,
            "nonce":nonce,
            "email_verified":true
        }))
        .unwrap(),
    );
    let signing_input = format!("{header}.{claims}");
    let signature = private_key
        .sign(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(signing_input.as_bytes()),
        )
        .unwrap();
    let id_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));
    let public_key = private_key.to_public_key();
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"id_token":id_token})).unwrap(),
    });
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"keys":[{
            "kty":"RSA",
            "kid":"identity-link-key",
            "n":URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
            "e":URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
            "use":"sig",
            "alg":"RS256"
        }]}))
        .unwrap(),
    });

    let callback_cookie = format!(
        "pallog_session={}; pallog_csrf={}; {state_cookie}; {verifier_cookie}",
        app.session.session_token, app.session.csrf_token
    );
    let callback = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={state}&code=identity-link-code"
                ))
                .header("cookie", &callback_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(callback.headers()["location"], "/?googleLink=success");
    assert!(
        callback
            .headers()
            .get_all("set-cookie")
            .iter()
            .any(|cookie| cookie
                .to_str()
                .unwrap()
                .contains("pallog_google_link_state=; Path=/api/auth/google/callback"))
    );
    let identity: (String, String) = sqlx::query_as(
        "SELECT provider_subject, staff_id FROM auth_identities WHERE provider = 'google'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        identity,
        (
            "google-sub-only-identity".to_owned(),
            "S-TEST-ADMIN".to_owned()
        )
    );
    let audit: (String, String, String) = sqlx::query_as(
        "SELECT action, before_json, after_json FROM audit_log WHERE action = 'auth.google_identity.link'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit.0, "auth.google_identity.link");
    assert!(!audit.1.contains("other-staff@example.test"));
    assert!(!audit.2.contains("other-staff@example.test"));
    assert!(!audit.1.contains("google-sub-only-identity"));
    assert!(!audit.2.contains("google-sub-only-identity"));
    let linked_status = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let linked_status_body = linked_status
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&linked_status_body).unwrap(),
        json!({"configured":true,"enabled":true,"linked":true})
    );
    let other_staff_session = create_session(&pool, "S-EMAIL-OWNER").await.unwrap();
    let other_staff_app = TestApp {
        router: app.router.clone(),
        session: other_staff_session,
    };
    let other_status = other_staff_app
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let other_status_body = other_status.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&other_status_body).unwrap(),
        json!({"configured":true,"enabled":true,"linked":false})
    );

    let replay = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={state}&code=identity-link-code"
                ))
                .header("cookie", callback_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.headers()["location"], "/?googleLink=error");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);

    let login_start = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_start.status(), StatusCode::SEE_OTHER);
    let login_url = url::Url::parse(login_start.headers()["location"].to_str().unwrap()).unwrap();
    let login_query = login_url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    let login_state = login_query.get("state").unwrap().to_string();
    let login_nonce = login_query.get("nonce").unwrap().to_string();
    let login_cookies = login_start
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>();
    let login_state_cookie = login_cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_oidc_state="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let login_verifier_cookie = login_cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_oidc_verifier="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let login_claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss":"https://accounts.google.com",
            "aud":"test-client.apps.googleusercontent.com",
            "sub":"google-sub-only-identity",
            "email":"other-staff@example.test",
            "exp":now + 300,
            "iat":now,
            "nonce":login_nonce,
            "email_verified":true
        }))
        .unwrap(),
    );
    let login_signing_input = format!("{header}.{login_claims}");
    let login_signature = private_key
        .sign(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(login_signing_input.as_bytes()),
        )
        .unwrap();
    let login_id_token = format!(
        "{login_signing_input}.{}",
        URL_SAFE_NO_PAD.encode(login_signature)
    );
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"id_token":login_id_token})).unwrap(),
    });
    let login_callback = app
        .router
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={login_state}&code=google-login-code"
                ))
                .header(
                    "cookie",
                    format!("{login_state_cookie}; {login_verifier_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_callback.headers()["location"], "/admin");
    let session_cookie = login_callback
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("pallog_session="))
        .unwrap();
    let session_token = session_cookie
        .strip_prefix("pallog_session=")
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let linked_login = resolve_session(&pool, session_token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(linked_login.staff_id(), "S-TEST-ADMIN");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 3);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn google_identity_link_rejects_a_different_session_without_provider_exchange() {
    let provider = Arc::new(DisabledProviderClient::default());
    let google = GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .unwrap(),
        provider.clone(),
    );
    let (app, pool, path) =
        test_app_with_login_methods(LoginMethods::new(true, Some(Arc::new(google)))).await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-OTHER-SESSION', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let other_session = create_session(&pool, "S-OTHER-SESSION").await.unwrap();
    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/staff/me/google-identity/connect")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::OK);
    let cookies = start
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let body = start.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap();
    let authorization = url::Url::parse(body["authorizationUrl"].as_str().unwrap()).unwrap();
    let state = authorization
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned();
    let state_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_google_link_state="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let verifier_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_google_link_verifier="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let response = app
        .router
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={state}&code=must-not-exchange"
                ))
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}; {state_cookie}; {verifier_cookie}",
                        other_session.session_token, other_session.csrf_token
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()["location"], "/?googleLink=error");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    let identity_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(identity_count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn google_identity_link_requires_csrf_and_rejects_tampered_or_expired_state() {
    let provider = Arc::new(DisabledProviderClient::default());
    let google = GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .unwrap(),
        provider.clone(),
    );
    let (app, pool, path) =
        test_app_with_login_methods(LoginMethods::new(true, Some(Arc::new(google)))).await;
    let missing_csrf = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/staff/me/google-identity/connect")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        app.session.session_token, app.session.csrf_token
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM google_identity_link_transactions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pending, 0);

    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/staff/me/google-identity/connect")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::OK);
    let cookies = start
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let body = start.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap();
    let authorization = url::Url::parse(body["authorizationUrl"].as_str().unwrap()).unwrap();
    let state = authorization
        .query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned();
    let state_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_google_link_state="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let verifier_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_google_link_verifier="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let cookie_header = format!(
        "pallog_session={}; pallog_csrf={}; {state_cookie}; {verifier_cookie}",
        app.session.session_token, app.session.csrf_token
    );
    let mut tampered_state = state.clone().into_bytes();
    tampered_state[0] = if tampered_state[0] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered_state = String::from_utf8(tampered_state).unwrap();
    let tampered = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={tampered_state}&code=unused"
                ))
                .header("cookie", &cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tampered.headers()["location"], "/?googleLink=error");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    sqlx::query("UPDATE google_identity_link_transactions SET expires_at = 1")
        .execute(&pool)
        .await
        .unwrap();
    let expired = app
        .router
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={state}&code=unused"
                ))
                .header("cookie", cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired.headers()["location"], "/?googleLink=error");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    let identities: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(identities, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn google_identity_link_status_and_start_fail_closed_without_provider_configuration() {
    let (app, pool, path) = test_app().await;
    let status = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status_body = status.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&status_body).unwrap(),
        json!({"configured":false,"enabled":false,"linked":false})
    );
    let start = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/staff/me/google-identity/connect")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::SERVICE_UNAVAILABLE);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_smtp_settings_are_audited_and_never_disclose_the_password() {
    let secret = "smtp-secret-never-returned-or-stored";
    let (app, pool, path) = test_app_with_smtp_auth(Some(secret)).await;
    let settings_uri = "/api/admin/settings/smtp";
    let settings = json!({
        "host":"mail.example.test",
        "port":587,
        "sender":"noreply@example.test"
    });

    let initial = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("SMTP read request should be valid"),
        )
        .await
        .expect("SMTP settings should respond");
    assert_eq!(initial.status(), StatusCode::OK);
    assert_eq!(initial.headers()["cache-control"], "no-store");
    let initial_body = initial
        .into_body()
        .collect()
        .await
        .expect("initial SMTP body should be readable")
        .to_bytes();
    let initial_json: Value = serde_json::from_slice(&initial_body).expect("initial JSON");
    assert_eq!(initial_json["passwordConfigured"], true);
    assert!(initial_json["host"].is_null());
    assert!(!String::from_utf8_lossy(&initial_body).contains(secret));

    let save = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(settings.to_string()))
                .expect("SMTP save request should be valid"),
        )
        .await
        .expect("SMTP settings should save");
    assert_eq!(save.status(), StatusCode::OK);
    let save_body = save
        .into_body()
        .collect()
        .await
        .expect("SMTP save body should be readable")
        .to_bytes();
    let saved: Value = serde_json::from_slice(&save_body).expect("saved SMTP JSON");
    assert_eq!(saved["host"], "mail.example.test");
    assert_eq!(saved["port"], 587);
    assert_eq!(saved["sender"], "noreply@example.test");
    assert_eq!(saved["passwordConfigured"], true);
    assert!(!String::from_utf8_lossy(&save_body).contains(secret));

    let stored: String = sqlx::query_scalar(
        "SELECT setting_value FROM global_settings WHERE setting_key = 'smtpSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("non-secret SMTP settings should be stored");
    assert_eq!(serde_json::from_str::<Value>(&stored).unwrap(), settings);
    assert!(!stored.contains(secret));
    let (actor, action, before, after): (String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, before_json, after_json FROM audit_log WHERE entity_id = 'smtpSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("SMTP change should be audited");
    assert_eq!(actor, "S-TEST-ADMIN");
    assert_eq!(action, "global_setting.update");
    assert_eq!(serde_json::from_str::<Value>(&before).unwrap(), json!({}));
    assert_eq!(serde_json::from_str::<Value>(&after).unwrap(), settings);
    assert!(!before.contains(secret));
    assert!(!after.contains(secret));

    let unchanged = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(settings.to_string()))
                .expect("same-value SMTP request should be valid"),
        )
        .await
        .expect("same-value SMTP setting should respond");
    assert_eq!(unchanged.status(), StatusCode::OK);

    for invalid in [
        json!({"host":" mail.example.test","port":587,"sender":"noreply@example.test"}),
        json!({"host":"mail.example.test\r\nX-Evil: yes","port":587,"sender":"noreply@example.test"}),
        json!({"host":"mail.example.test","port":0,"sender":"noreply@example.test"}),
        json!({"host":"mail.example.test","port":65536,"sender":"noreply@example.test"}),
        json!({"host":"mail.example.test","port":587,"sender":"PalLog <noreply@example.test>"}),
        json!({"host":"mail.example.test","port":587,"sender":"noreply@example.test\r\nBcc:evil@example.test"}),
        json!({"host":"mail.example.test","port":587,"sender":"noreply@example.test","password":secret}),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(settings_uri)
                    .header("content-type", "application/json")
                    .body(Body::from(invalid.to_string()))
                    .expect("invalid SMTP request should be valid HTTP"),
            )
            .await
            .expect("invalid SMTP request should respond");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response
            .into_body()
            .collect()
            .await
            .expect("invalid SMTP response body should be readable")
            .to_bytes();
        assert!(!String::from_utf8_lossy(&body).contains(secret));
    }

    let audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_id = 'smtpSettings'")
            .fetch_one(&pool)
            .await
            .expect("SMTP audit count should be readable");
    assert_eq!(audit_count, 1);

    sqlx::query(
        "CREATE TRIGGER reject_smtp_setting_update BEFORE UPDATE ON global_settings WHEN NEW.setting_key = 'smtpSettings' BEGIN SELECT RAISE(ABORT, 'settings unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("SMTP settings failure trigger should be created");
    let failed_setting_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"host":"backup.example.test","port":587,"sender":"noreply@example.test"}).to_string(),
                ))
                .expect("SMTP update request should be valid"),
        )
        .await
        .expect("database failure should return an HTTP response");
    assert_eq!(
        failed_setting_update.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    sqlx::query("DROP TRIGGER reject_smtp_setting_update")
        .execute(&pool)
        .await
        .expect("SMTP settings failure trigger should be removed");

    sqlx::query(
        "CREATE TRIGGER reject_smtp_audit BEFORE INSERT ON audit_log WHEN NEW.entity_id = 'smtpSettings' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("SMTP audit rejection trigger should be created");
    let failed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"host":"backup.example.test","port":587,"sender":"noreply@example.test"}).to_string(),
                ))
                .expect("SMTP update request should be valid"),
        )
        .await
        .expect("audit failure should return an HTTP response");
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let after_failure: String = sqlx::query_scalar(
        "SELECT setting_value FROM global_settings WHERE setting_key = 'smtpSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("previous SMTP settings should remain");
    assert_eq!(after_failure, stored);

    let no_csrf = Request::builder()
        .method("PUT")
        .uri(settings_uri)
        .header("content-type", "application/json")
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                app.session.session_token, app.session.csrf_token
            ),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::from(settings.to_string()))
        .expect("no-CSRF request should be valid HTTP");
    let csrf_rejected = app
        .router
        .clone()
        .oneshot(no_csrf)
        .await
        .expect("missing CSRF should be rejected");
    assert_eq!(csrf_rejected.status(), StatusCode::FORBIDDEN);

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U-SMTP', 'Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let staff = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "U-SMTP")
            .await
            .expect("staff should receive a session"),
    };
    let staff_read = staff
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("staff read should be valid HTTP"),
        )
        .await
        .expect("staff should be rejected");
    assert_eq!(staff_read.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn smtp_settings_require_the_environment_password_before_saving() {
    let (app, pool, path) = test_app_with_smtp_auth(None).await;
    let settings_uri = "/api/admin/settings/smtp";
    let read = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("SMTP read request should be valid"),
        )
        .await
        .expect("SMTP settings should report missing credential");
    assert_eq!(read.status(), StatusCode::OK);
    let read_json: Value =
        serde_json::from_slice(&read.into_body().collect().await.unwrap().to_bytes())
            .expect("SMTP status should be JSON");
    assert_eq!(read_json["passwordConfigured"], false);

    let save = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"host":"mail.example.test","port":587,"sender":"noreply@example.test"})
                        .to_string(),
                ))
                .expect("SMTP save request should be valid"),
        )
        .await
        .expect("missing SMTP password should return an error");
    assert_eq!(save.status(), StatusCode::SERVICE_UNAVAILABLE);
    let settings_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM global_settings WHERE setting_key = 'smtpSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("SMTP setting count should be readable");
    let audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_id = 'smtpSettings'")
            .fetch_one(&pool)
            .await
            .expect("SMTP audit count should be readable");
    assert_eq!(settings_count, 0);
    assert_eq!(audit_count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn authenticated_staff_can_read_only_their_current_login_identity() {
    let (app, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let session = create_session(&pool, "U1")
        .await
        .expect("staff should receive a session");
    let response = app
        .oneshot(authenticated_request(
            &session,
            axum::http::Method::GET,
            "/api/auth/me",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"staffId":"U1","name":"Staff 1","isAdmin":false})
    );
    remove_test_database(pool, path).await;
}

fn passcode_login_request(staff_id: &str, passcode: &str, peer: &str) -> Request<Body> {
    let peer = peer.parse::<SocketAddr>().expect("peer address is valid");
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/auth/passcode")
        .header("content-type", "application/json")
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::from(
            json!({"staffId": staff_id, "passcode": passcode}).to_string(),
        ))
        .expect("passcode login request is valid");
    request.extensions_mut().insert(ConnectInfo(peer));
    request
}

#[tokio::test]
async fn passcode_login_creates_session_and_sets_secure_session_and_csrf_cookies() {
    let (app, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let passcode = pallog::auth::issue_initial_passcode(&pool, "U1")
        .await
        .expect("staff should receive a passcode");

    let response = app
        .oneshot(passcode_login_request("U1", &passcode, "192.0.2.10:1234"))
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let cookies = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>();
    assert_eq!(cookies.len(), 2);
    assert!(cookies.iter().any(|cookie| {
        cookie.starts_with("pallog_session=")
            && cookie.contains("HttpOnly")
            && cookie.contains("Secure")
            && cookie.contains("SameSite=Lax")
    }));
    assert!(cookies.iter().any(|cookie| {
        cookie.starts_with("pallog_csrf=")
            && cookie.contains("Secure")
            && cookie.contains("SameSite=Lax")
    }));
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"staffId":"U1","role":"staff"})
    );
    let session_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .expect("session should be created");
    assert_eq!(session_count, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_passcode_issue_and_reset_returns_one_time_code_and_revokes_target_sessions() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let issue = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/staff/U1/passcode")
                .body(Body::empty())
                .expect("issue request should be valid"),
        )
        .await
        .expect("admin issue should respond");
    assert_eq!(issue.status(), StatusCode::OK);
    assert_eq!(issue.headers()["cache-control"], "no-store");
    let issue_body = issue.into_body().collect().await.unwrap().to_bytes();
    let issued: Value = serde_json::from_slice(&issue_body).unwrap();
    let initial_code = issued["passcode"].as_str().unwrap().to_owned();
    assert_eq!(initial_code.len(), 8);
    assert!(initial_code.bytes().all(|byte| byte.is_ascii_digit()));
    assert_eq!(issued["reset"], false);
    assert_eq!(
        pallog::auth::verify_staff_passcode(&pool, "U1", &initial_code)
            .await
            .unwrap(),
        pallog::auth::PasscodeAttempt::Authenticated
    );
    let stored_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM passcode_credentials WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(stored_hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert!(!stored_hash.contains(&initial_code));
    let audit: (String, String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, entity_type, entity_id, after_json FROM audit_log WHERE entity_type = 'passcode_credential'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit.0, "S-TEST-ADMIN");
    assert_eq!(audit.1, "passcode.issue");
    assert_eq!(audit.2, "passcode_credential");
    assert_eq!(audit.3, "U1");
    assert_eq!(audit.4, "{}");
    assert!(!audit.4.contains(&initial_code));

    let first_session = create_session(&pool, "U1").await.unwrap();
    let second_session = create_session(&pool, "U1").await.unwrap();
    let reset = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/staff/U1/passcode")
                .body(Body::empty())
                .expect("reset request should be valid"),
        )
        .await
        .expect("admin reset should respond");
    assert_eq!(reset.status(), StatusCode::OK);
    assert_eq!(reset.headers()["cache-control"], "no-store");
    let reset_body = reset.into_body().collect().await.unwrap().to_bytes();
    let reset_value: Value = serde_json::from_slice(&reset_body).unwrap();
    let reset_code = reset_value["passcode"].as_str().unwrap().to_owned();
    assert_eq!(reset_value["reset"], true);
    assert_ne!(reset_code, initial_code);
    assert!(
        resolve_session(&pool, &first_session.session_token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        resolve_session(&pool, &second_session.session_token)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        pallog::auth::verify_staff_passcode(&pool, "U1", &initial_code)
            .await
            .unwrap(),
        pallog::auth::PasscodeAttempt::InvalidCredentials
    );
    assert_eq!(
        pallog::auth::verify_staff_passcode(&pool, "U1", &reset_code)
            .await
            .unwrap(),
        pallog::auth::PasscodeAttempt::Authenticated
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_passcode_issue_requires_admin_session_and_csrf() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("target staff should be inserted");
    let staff_session = create_session(&pool, "U1").await.unwrap();
    let staff_app = TestApp {
        router: admin.router.clone(),
        session: staff_session.clone(),
    };
    let staff_denied = staff_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/staff/U1/passcode")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(staff_denied.status(), StatusCode::FORBIDDEN);

    let mut missing_csrf = Request::builder()
        .method("POST")
        .uri("/api/admin/staff/U1/passcode")
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                admin.session.session_token, admin.session.csrf_token
            ),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::empty())
        .unwrap();
    missing_csrf.headers_mut().remove("x-csrf-token");
    let csrf_denied = admin.router.clone().oneshot(missing_csrf).await.unwrap();
    assert_eq!(csrf_denied.status(), StatusCode::FORBIDDEN);

    let bad_origin = Request::builder()
        .method("POST")
        .uri("/api/admin/staff/U1/passcode")
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                admin.session.session_token, admin.session.csrf_token
            ),
        )
        .header("x-csrf-token", admin.session.csrf_token.as_str())
        .header("host", "localhost")
        .header("origin", "https://attacker.example")
        .body(Body::empty())
        .unwrap();
    let origin_denied = admin.router.clone().oneshot(bad_origin).await.unwrap();
    assert_eq!(origin_denied.status(), StatusCode::FORBIDDEN);

    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/staff/U1/passcode")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let issued: i64 =
        sqlx::query_scalar("SELECT count(*) FROM passcode_credentials WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(issued, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_can_only_change_their_own_passcode_after_current_code_verifies() {
    let (router, pool, path) = raw_test_app().await;
    for staff_id in ["U1", "U2"] {
        sqlx::query(
            "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, ?, 'staff', 'active', '2024-01-01')",
        )
        .bind(staff_id)
        .bind(format!("Staff {staff_id}"))
        .execute(&pool)
        .await
        .unwrap();
    }
    let first_code = pallog::auth::issue_initial_passcode(&pool, "U1")
        .await
        .unwrap();
    let other_code = pallog::auth::issue_initial_passcode(&pool, "U2")
        .await
        .unwrap();
    let session = create_session(&pool, "U1").await.unwrap();
    let app = TestApp {
        router,
        session: session.clone(),
    };

    let anonymous = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/me/passcode")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"currentPasscode":first_code, "newPasscode":"87654321"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let wrong_current_code = if first_code == "00000000" {
        "11111111"
    } else {
        "00000000"
    };
    let wrong_current = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/me/passcode")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"currentPasscode":wrong_current_code, "newPasscode":"87654321"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_current.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(wrong_current.headers()["cache-control"], "no-store");

    let invalid_new = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/me/passcode")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"currentPasscode":first_code, "newPasscode":"bad"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_new.status(), StatusCode::BAD_REQUEST);

    let attempted_target_override = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/me/passcode")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffId":"U2", "currentPasscode":other_code, "newPasscode":"87654321"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(attempted_target_override.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        pallog::auth::verify_staff_passcode(&pool, "U2", &other_code)
            .await
            .unwrap(),
        pallog::auth::PasscodeAttempt::Authenticated
    );

    let mut missing_csrf = Request::builder()
        .method("PUT")
        .uri("/api/staff/me/passcode")
        .header("content-type", "application/json")
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                session.session_token, session.csrf_token
            ),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::from(
            json!({"currentPasscode":first_code, "newPasscode":"87654321"}).to_string(),
        ))
        .unwrap();
    missing_csrf.headers_mut().remove("x-csrf-token");
    let csrf_denied = app.router.clone().oneshot(missing_csrf).await.unwrap();
    assert_eq!(csrf_denied.status(), StatusCode::FORBIDDEN);

    let changed = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/me/passcode")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"currentPasscode":first_code, "newPasscode":"87654321"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(changed.status(), StatusCode::OK);
    assert_eq!(changed.headers()["cache-control"], "no-store");
    assert_eq!(
        pallog::auth::verify_staff_passcode(&pool, "U1", &first_code)
            .await
            .unwrap(),
        pallog::auth::PasscodeAttempt::InvalidCredentials
    );
    assert_eq!(
        pallog::auth::verify_staff_passcode(&pool, "U1", "87654321")
            .await
            .unwrap(),
        pallog::auth::PasscodeAttempt::Authenticated
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_passcode_reset_rolls_back_hash_and_session_on_audit_failure() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let old_code = pallog::auth::issue_initial_passcode(&pool, "U1")
        .await
        .unwrap();
    let target_session = create_session(&pool, "U1").await.unwrap();
    sqlx::query(
        "CREATE TRIGGER reject_passcode_route_audit BEFORE INSERT ON audit_log WHEN NEW.entity_type = 'passcode_credential' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/staff/U1/passcode")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        resolve_session(&pool, &target_session.session_token)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        pallog::auth::verify_staff_passcode(&pool, "U1", &old_code)
            .await
            .unwrap(),
        pallog::auth::PasscodeAttempt::Authenticated
    );
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'passcode_credential'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 0);
    sqlx::query("DROP TRIGGER reject_passcode_route_audit")
        .execute(&pool)
        .await
        .unwrap();
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn passcode_login_rejects_bad_origin_before_creating_a_session() {
    let (app, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let passcode = pallog::auth::issue_initial_passcode(&pool, "U1")
        .await
        .expect("staff should receive a passcode");
    let mut request = passcode_login_request("U1", &passcode, "192.0.2.10:1234");
    request.headers_mut().insert(
        "origin",
        HeaderValue::from_static("https://attacker.example"),
    );

    let response = app.oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let session_count: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("session count should be available");
    assert_eq!(session_count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn unknown_and_wrong_passcodes_have_the_same_public_failure() {
    let (app, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let passcode = pallog::auth::issue_initial_passcode(&pool, "U1")
        .await
        .expect("staff should receive a passcode");
    let wrong = if passcode == "00000000" {
        "11111111"
    } else {
        "00000000"
    };

    let unknown = app
        .clone()
        .oneshot(passcode_login_request("UNKNOWN", wrong, "192.0.2.10:1234"))
        .await
        .expect("router responds");
    let wrong_code = app
        .oneshot(passcode_login_request("U1", wrong, "192.0.2.11:1234"))
        .await
        .expect("router responds");
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_code.status(), StatusCode::UNAUTHORIZED);
    let unknown_body = unknown.into_body().collect().await.unwrap().to_bytes();
    let wrong_body = wrong_code.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(unknown_body, wrong_body);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn passcode_login_limits_failures_by_ip_and_keeps_other_ip_buckets_independent() {
    let (app, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let passcode = pallog::auth::issue_initial_passcode(&pool, "U1")
        .await
        .expect("staff should receive a passcode");

    for _ in 0..30 {
        let response = app
            .clone()
            .oneshot(passcode_login_request(
                "UNKNOWN",
                "00000000",
                "192.0.2.10:1234",
            ))
            .await
            .expect("router responds");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let blocked = app
        .clone()
        .oneshot(passcode_login_request("U1", &passcode, "192.0.2.10:1234"))
        .await
        .expect("router responds");
    assert_eq!(blocked.status(), StatusCode::UNAUTHORIZED);
    let other_ip = app
        .clone()
        .oneshot(passcode_login_request("U1", &passcode, "192.0.2.11:1234"))
        .await
        .expect("router responds");
    assert_eq!(other_ip.status(), StatusCode::OK);

    let row: Vec<u8> = sqlx::query_scalar(
        "SELECT ip_hash FROM passcode_ip_attempts WHERE failed_attempts = 30 LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("IP attempt bucket should be stored");
    let expired = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock should be after the Unix epoch")
        .as_secs() as i64
        - 1;
    sqlx::query("UPDATE passcode_ip_attempts SET locked_until = ? WHERE ip_hash = ?")
        .bind(expired)
        .bind(row)
        .execute(&pool)
        .await
        .expect("test should age the IP lock");
    let after_expiry = app
        .clone()
        .oneshot(passcode_login_request("U1", &passcode, "192.0.2.10:1234"))
        .await
        .expect("router responds");
    assert_eq!(after_expiry.status(), StatusCode::OK);
    remove_test_database(pool, path).await;
}

fn authenticated_request(
    session: &NewSession,
    method: axum::http::Method,
    uri: &str,
    body: Body,
) -> Request<Body> {
    let write = matches!(
        method,
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE
    );
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                session.session_token, session.csrf_token
            ),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .header("content-type", "application/json");
    if write {
        builder = builder.header("x-csrf-token", &session.csrf_token);
    }
    builder.body(body).expect("authenticated request is valid")
}

#[tokio::test]
async fn sessions_enforce_identity_store_membership_roles_csrf_and_logout() {
    let (app, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active'), ('ST-02', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01'), ('U2', 'Staff 2', 'staff', 'active', '2024-01-01'), ('ADMIN', 'Admin', 'admin', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'ST-01'), ('U2', 'ST-02')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    let user_session = create_session(&pool, "U1")
        .await
        .expect("staff should receive a session");
    let second_user_session = create_session(&pool, "U2")
        .await
        .expect("second staff member should receive a session");
    let admin_session = create_session(&pool, "ADMIN")
        .await
        .expect("admin should receive a session");

    let duplicate_session_cookie = app
        .clone()
        .oneshot({
            let mut request = authenticated_request(
                &user_session,
                axum::http::Method::GET,
                "/api/stores",
                Body::empty(),
            );
            request.headers_mut().insert(
                "cookie",
                HeaderValue::from_str(&format!(
                    "pallog_session={}; pallog_session={}; pallog_csrf={}",
                    user_session.session_token, user_session.session_token, user_session.csrf_token
                ))
                .unwrap(),
            );
            request
        })
        .await
        .expect("router responds");
    assert_eq!(duplicate_session_cookie.status(), StatusCode::UNAUTHORIZED);

    let own_requests = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::GET,
            "/api/staff/U1/shift-requests/2026-11",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(own_requests.status(), StatusCode::OK);
    let other_requests = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::GET,
            "/api/staff/U2/shift-requests/2026-11",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(other_requests.status(), StatusCode::FORBIDDEN);

    let stores = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::GET,
            "/api/stores",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(stores.status(), StatusCode::OK);
    let store_body = stores.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&store_body).unwrap(),
        json!([{"storeId":"ST-01","name":"Store 1","timezone":"Asia/Tokyo","status":"active"}])
    );
    let own_store = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::GET,
            "/api/stores/ST-01/shift-staff",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(own_store.status(), StatusCode::OK);
    let other_store = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::GET,
            "/api/stores/ST-02/shift-staff",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(other_store.status(), StatusCode::FORBIDDEN);
    let private_staff_list = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::GET,
            "/api/staff",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(private_staff_list.status(), StatusCode::FORBIDDEN);

    let missing_csrf = app
        .clone()
        .oneshot({
            let mut request = authenticated_request(
                &user_session,
                axum::http::Method::PUT,
                "/api/staff/U1/shift-requests/2026-11",
                Body::from("{\"entries\":[]}"),
            );
            request.headers_mut().remove("x-csrf-token");
            request
        })
        .await
        .expect("router responds");
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
    let duplicate_csrf_cookie = app
        .clone()
        .oneshot({
            let mut request = authenticated_request(
                &user_session,
                axum::http::Method::PUT,
                "/api/staff/U1/shift-requests/2026-11",
                Body::from("{\"entries\":[]}"),
            );
            request.headers_mut().insert(
                "cookie",
                HeaderValue::from_str(&format!(
                    "pallog_session={}; pallog_csrf={}; pallog_csrf={}",
                    user_session.session_token, user_session.csrf_token, user_session.csrf_token
                ))
                .unwrap(),
            );
            request
        })
        .await
        .expect("router responds");
    assert_eq!(duplicate_csrf_cookie.status(), StatusCode::FORBIDDEN);
    let wrong_origin = app
        .clone()
        .oneshot({
            let mut request = authenticated_request(
                &user_session,
                axum::http::Method::PUT,
                "/api/staff/U1/shift-requests/2026-11",
                Body::from("{\"entries\":[]}"),
            );
            request
                .headers_mut()
                .insert("origin", HeaderValue::from_static("https://other.example"));
            request
        })
        .await
        .expect("router responds");
    assert_eq!(wrong_origin.status(), StatusCode::FORBIDDEN);
    let own_write = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::PUT,
            "/api/staff/U1/shift-requests/2026-11",
            Body::from("{\"entries\":[]}"),
        ))
        .await
        .expect("router responds");
    assert_eq!(own_write.status(), StatusCode::OK);
    let staff_cannot_create_store = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::POST,
            "/api/stores",
            Body::from("{\"storeId\":\"ST-03\",\"name\":\"Store 3\",\"timezone\":\"Asia/Tokyo\"}"),
        ))
        .await
        .expect("router responds");
    assert_eq!(staff_cannot_create_store.status(), StatusCode::FORBIDDEN);
    let staff_cannot_rename_store = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::PATCH,
            "/api/stores/ST-01/name",
            Body::from("{\"name\":\"Renamed by staff\"}"),
        ))
        .await
        .expect("router responds");
    assert_eq!(staff_cannot_rename_store.status(), StatusCode::FORBIDDEN);
    let rename_without_csrf = app
        .clone()
        .oneshot({
            let mut request = authenticated_request(
                &admin_session,
                axum::http::Method::PATCH,
                "/api/stores/ST-01/name",
                Body::from("{\"name\":\"Missing CSRF\"}"),
            );
            request.headers_mut().remove("x-csrf-token");
            request
        })
        .await
        .expect("router responds");
    assert_eq!(rename_without_csrf.status(), StatusCode::FORBIDDEN);
    let staff_cannot_change_store_timezone = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::PATCH,
            "/api/stores/ST-01/timezone",
            Body::from("{\"timezone\":\"America/Los_Angeles\"}"),
        ))
        .await
        .expect("router responds");
    assert_eq!(
        staff_cannot_change_store_timezone.status(),
        StatusCode::FORBIDDEN
    );
    let timezone_without_csrf = app
        .clone()
        .oneshot({
            let mut request = authenticated_request(
                &admin_session,
                axum::http::Method::PATCH,
                "/api/stores/ST-01/timezone",
                Body::from("{\"timezone\":\"America/Los_Angeles\"}"),
            );
            request.headers_mut().remove("x-csrf-token");
            request
        })
        .await
        .expect("router responds");
    assert_eq!(timezone_without_csrf.status(), StatusCode::FORBIDDEN);

    let admin_other_store = app
        .clone()
        .oneshot(authenticated_request(
            &admin_session,
            axum::http::Method::GET,
            "/api/stores/ST-02/shifts?month=2026-11",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(admin_other_store.status(), StatusCode::OK);
    for status in ["inactive", "active"] {
        let changed = app
            .clone()
            .oneshot(authenticated_request(
                &admin_session,
                axum::http::Method::PATCH,
                "/api/staff/U2/status",
                Body::from(format!("{{\"status\":\"{status}\"}}")),
            ))
            .await
            .expect("router responds");
        assert_eq!(changed.status(), StatusCode::OK);
    }
    let revoked_after_deactivation = app
        .clone()
        .oneshot(authenticated_request(
            &second_user_session,
            axum::http::Method::GET,
            "/api/stores",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(
        revoked_after_deactivation.status(),
        StatusCode::UNAUTHORIZED
    );
    let logout = app
        .clone()
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::POST,
            "/api/auth/logout",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    let cleared_cookies = logout
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>();
    assert_eq!(cleared_cookies.len(), 2);
    assert!(
        cleared_cookies
            .iter()
            .any(|cookie| cookie.contains("HttpOnly; Secure; SameSite=Lax"))
    );
    assert!(
        cleared_cookies
            .iter()
            .all(|cookie| cookie.contains("Max-Age=0"))
    );
    let reused_session = app
        .oneshot(authenticated_request(
            &user_session,
            axum::http::Method::GET,
            "/api/stores",
            Body::empty(),
        ))
        .await
        .expect("router responds");
    assert_eq!(reused_session.status(), StatusCode::UNAUTHORIZED);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn home_page_serves_responsive_staff_shift_interface() {
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .uri("/")
        .body(Body::empty())
        .expect("request is valid");
    let response = app.oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("page should be UTF-8");
    assert!(html.contains("<html lang=\"ja\">"));
    assert!(html.contains("name=\"viewport\""));
    assert!(html.contains("href=\"/help\">使い方・ヘルプ"));
    assert!(html.contains("希望を出す"));
    assert!(html.contains("みんなの予定"));
    assert!(html.contains("id=\"attendance-history-view-calendar\""));
    assert!(html.contains("aria-label=\"本人の勤怠カレンダー\""));
    assert!(html.contains("打刻なし"));
    assert!(html.contains("/api/staff/"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_shift_request_page_exposes_global_blank_only_bulk_time_controls() {
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .uri("/")
        .body(Body::empty())
        .expect("request is valid");
    let response = app.oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("page should be UTF-8");
    assert!(html.contains("id=\"bulk-request-start\""));
    assert!(html.contains("id=\"bulk-request-end\""));
    assert!(html.contains("id=\"apply-bulk-request-times\""));
    assert!(html.contains("入力済みの時間やメモは上書きしません"));
    assert!(html.contains("希望時間・メモは日付ごとに入力します。複数店舗に所属する場合は、日ごとに希望店舗も選べます。"));
    assert!(html.contains(
        "希望店舗は所属状況に応じて日付ごとに固定または選択します。確定シフトは店舗別に表示します。"
    ));
    assert!(html.contains("function applyBulkRequestTimes"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn team_page_exposes_global_shift_request_calendar_and_keeps_the_list() {
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .uri("/")
        .body(Body::empty())
        .expect("request is valid");
    let response = app.oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("page should be UTF-8");
    assert!(html.contains("閲覧できるシフト希望カレンダー"));
    assert!(html.contains("id=\"team-request-calendar-body\""));
    assert!(html.contains("id=\"team-request-calendar-status\""));
    assert!(html.contains("id=\"team-requests\""));
    assert!(html.contains("function teamRequestCalendarWeeks"));
    assert!(html.contains("管理者限定"));
    assert!(html.contains("request.visibility"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_home_uses_the_gas_shift_tab_and_migration_has_its_own_route() {
    let (app, pool, path) = test_app().await;
    let request = Request::builder()
        .uri("/admin")
        .body(Body::empty())
        .expect("request is valid");
    let response = app.clone().oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("page should be UTF-8");
    assert!(html.contains("管理者"));
    assert!(html.contains("class=\"tab-bar top-bar admin-tabs\""));
    assert!(html.contains("aria-current=\"page\""));
    assert!(html.contains("href=\"/admin/attendance\""));
    assert!(html.contains("href=\"/admin/settings/staff\""));
    assert!(html.contains("href=\"/admin/payroll\""));
    assert!(html.contains("月間シフトの下書き"));
    assert!(html.contains("/admin/settings/staff"));
    assert!(html.contains("/admin/settings"));
    assert!(html.contains("/api/stores/"));
    assert!(html.contains("/shift-staff"));

    let migration_request = Request::builder()
        .uri("/admin/migration")
        .body(Body::empty())
        .expect("migration request is valid");
    let migration_response = app
        .oneshot(migration_request)
        .await
        .expect("router responds");
    assert_eq!(migration_response.status(), StatusCode::OK);
    let migration_body = migration_response
        .into_body()
        .collect()
        .await
        .expect("migration page body is readable")
        .to_bytes();
    let migration_html = String::from_utf8(migration_body.to_vec()).expect("page should be UTF-8");
    assert!(migration_html.contains("GASデータ移行"));
    assert!(migration_html.contains("id=\"gas-migration\""));
    assert!(migration_html.contains("id=\"migration-files\""));
    assert!(migration_html.contains("id=\"migration-dry-run\""));
    assert!(migration_html.contains("id=\"migration-apply\""));
    assert!(migration_html.contains("function runMigrationDryRun"));
    assert!(migration_html.contains("migrationFilesInput.disabled = true;"));
    assert!(migration_html.contains("wage_history.csv"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_shift_submission_report_counts_active_global_staff_once() {
    let (router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('A-1', 'Administrator', 'admin', 'active', '2024-01-01'), ('S-1', 'Submitted Staff', 'staff', 'active', '2024-01-01'), ('S-2', 'Unsubmitted Staff', 'staff', 'active', '2024-01-01'), ('S-3', 'Inactive Staff', 'staff', 'inactive', '2024-01-01'), ('S-4', 'Another Unsubmitted Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff fixture should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-CURRENT', 'S-1', '2026-11', '2026-11-10', '', '', 'unavailable'), ('R-OLD', 'S-2', '2026-10', '2026-10-10', '09:00', '17:00', ''), ('R-INACTIVE', 'S-3', '2026-11', '2026-11-11', '09:00', '17:00', '')",
    )
    .execute(&pool)
    .await
    .expect("request fixture should be inserted");

    let unauthenticated = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/shift-requests/2026-11/submissions")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let admin_session = create_session(&pool, "A-1")
        .await
        .expect("admin should receive a session");
    let admin_app = TestApp {
        router: router.clone(),
        session: admin_session,
    };
    let response = admin_app
        .oneshot(
            Request::builder()
                .uri("/api/admin/shift-requests/2026-11/submissions")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let report: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(report.as_array().unwrap().len(), 3);
    assert_eq!(
        report
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["submitted"] == true)
            .count(),
        1
    );
    assert_eq!(
        report
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["submitted"] == false)
            .count(),
        2
    );
    let submitted = report
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["staffId"] == "S-1")
        .unwrap();
    assert_eq!(submitted["submitted"], true);
    let other_month = report
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["staffId"] == "S-2")
        .unwrap();
    assert_eq!(other_month["submitted"], false);
    assert!(
        report
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["staffId"] != "S-3" && entry["staffId"] != "A-1")
    );

    let staff_session = create_session(&pool, "S-1")
        .await
        .expect("staff should receive a session");
    let staff_app = TestApp {
        router,
        session: staff_session,
    };
    let forbidden = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/shift-requests/2026-11/submissions")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_shift_submission_report_fails_instead_of_returning_zeroes_on_query_error() {
    let (app, pool, path) = test_app().await;
    sqlx::query("DROP TABLE shift_requests")
        .execute(&pool)
        .await
        .expect("test should remove the report source");
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/shift-requests/2026-11/submissions")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_shift_request_list_includes_every_active_global_request_once() {
    let (router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store One', 'Asia/Tokyo', 'active'), ('ST-02', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('A-1', 'Administrator', 'admin', 'active', '2024-01-01', ''), ('S-PUBLIC', 'Public Staff', 'staff', 'active', '2024-01-01', ''), ('S-ADMIN', 'Admin Only Staff', 'staff', 'active', '2024-01-01', 'admin_only'), ('S-NONE', 'Private Staff', 'staff', 'active', '2024-01-01', 'none'), ('S-ORPHAN', 'No Store Staff', 'staff', 'active', '2024-01-01', ''), ('S-INACTIVE', 'Inactive Staff', 'staff', 'inactive', '2024-01-01', ''), ('S-OLD', 'Other Month Staff', 'staff', 'active', '2024-01-01', '')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-PUBLIC', 'ST-01'), ('S-PUBLIC', 'ST-02'), ('S-ADMIN', 'ST-01'), ('S-NONE', 'ST-02')",
    )
    .execute(&pool)
    .await
    .expect("some staff should have store memberships");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('R-PUBLIC', 'S-PUBLIC', '2026-11', '2026-11-02', '09:00', '12:00', 'public note', 'ST-02'), ('R-ADMIN', 'S-ADMIN', '2026-11', '2026-11-03', '10:00', '16:00', 'restricted note', NULL), ('R-NONE', 'S-NONE', '2026-11', '2026-11-04', '', '', 'unavailable', NULL), ('R-ORPHAN', 'S-ORPHAN', '2026-11', '2026-11-05', '12:00', '18:00', '', NULL), ('R-INACTIVE', 'S-INACTIVE', '2026-11', '2026-11-06', '09:00', '17:00', 'inactive', NULL), ('R-OLD', 'S-OLD', '2026-10', '2026-10-31', '09:00', '17:00', '', NULL)",
    )
    .execute(&pool)
    .await
    .expect("request fixtures should be inserted");
    sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('R-PUBLIC', 1, '13:00', '15:00', 'ST-01'), ('R-PUBLIC', 2, '15:00', '17:00', 'ST-02')",
    )
    .execute(&pool)
    .await
    .expect("additional request intervals should be inserted in order");

    let admin_session = create_session(&pool, "A-1")
        .await
        .expect("admin should receive a session");
    let response = TestApp {
        router: router.clone(),
        session: admin_session,
    }
    .oneshot(
        Request::builder()
            .uri("/api/admin/shift-requests/2026-11")
            .body(Body::empty())
            .expect("request is valid"),
    )
    .await
    .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let report: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(report.as_array().unwrap().len(), 4);
    let ids = report
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["staffId"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids, ["S-PUBLIC", "S-ADMIN", "S-NONE", "S-ORPHAN"]);
    assert_eq!(report[0]["requestId"], "R-PUBLIC");
    assert_eq!(report[0]["targetMonth"], "2026-11");
    assert_eq!(report[0]["date"], "2026-11-02");
    assert!(report[0]["submittedAt"].is_string());
    assert_eq!(report[0]["visibility"], "public");
    assert_eq!(report[0]["note"], "public note");
    assert_eq!(report[0]["preferredStoreId"], "ST-02");
    assert_eq!(
        report[0]["additionalIntervals"],
        json!([
            {"ordinal":1,"preferredStart":"13:00","preferredEnd":"15:00","preferredStoreId":"ST-01"},
            {"ordinal":2,"preferredStart":"15:00","preferredEnd":"17:00","preferredStoreId":"ST-02"}
        ])
    );
    assert_eq!(report[1]["visibility"], "admin_only");
    assert_eq!(report[1]["note"], "restricted note");
    assert!(report[1].get("preferredStoreId").is_some());
    assert!(report[1]["preferredStoreId"].is_null());
    assert_eq!(report[2]["visibility"], "none");
    assert_eq!(report[2]["preferredStart"], "");
    assert_eq!(report[2]["preferredEnd"], "");
    assert_eq!(report[2]["note"], "unavailable");
    assert!(
        report
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["staffId"] != "S-INACTIVE" && entry["staffId"] != "S-OLD")
    );
    assert!(
        report
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry.get("storeId").is_none())
    );

    let unauthenticated = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/shift-requests/2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let staff_session = create_session(&pool, "S-PUBLIC")
        .await
        .expect("staff should receive a session");
    let forbidden = TestApp {
        router,
        session: staff_session,
    }
    .oneshot(
        Request::builder()
            .uri("/api/admin/shift-requests/2026-11")
            .body(Body::empty())
            .expect("request is valid"),
    )
    .await
    .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_shift_request_list_fails_instead_of_rendering_empty_on_query_error() {
    let (app, pool, path) = test_app().await;
    sqlx::query("DROP TABLE shift_requests")
        .execute(&pool)
        .await
        .expect("test should remove the report source");
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/shift-requests/2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_can_proxy_replace_monthly_shift_requests_and_audit_the_change() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-TARGET', 'Target Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("target staff should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-OLD', 'S-TARGET', '2026-11', '2026-11-02', '09:00', '17:00', 'old request')",
    )
    .execute(&pool)
    .await
    .expect("existing request should be inserted");

    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/staff/S-TARGET/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[
                        {"date":"2026-11-05","preferredStart":"10:00","preferredEnd":"18:00","note":"電話で確認"},
                        {"date":"2026-11-12","preferredStart":"","preferredEnd":"","note":"休み希望"}
                    ]})
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"ok":true,"count":2})
    );

    let requests = sqlx::query_as::<_, (String, String, String)>(
        "SELECT request_date, preferred_start, note FROM shift_requests WHERE staff_id = 'S-TARGET' AND target_month = '2026-11' ORDER BY request_date",
    )
    .fetch_all(&pool)
    .await
    .expect("replacement should be stored");
    assert_eq!(
        requests,
        vec![
            ("2026-11-05".into(), "10:00".into(), "電話で確認".into()),
            ("2026-11-12".into(), "".into(), "休み希望".into())
        ]
    );

    let audit = sqlx::query_as::<_, (String, String, String, String, String, String, String)>(
        "SELECT action, actor_staff_id, entity_type, target_staff_id, target_month, before_json, after_json FROM audit_log WHERE entity_type = 'shift_request_month'",
    )
    .fetch_one(&pool)
    .await
    .expect("proxy replacement should have an audit row");
    assert_eq!(audit.0, "shift_request.proxy_replace");
    assert_eq!(audit.1, "S-TEST-ADMIN");
    assert_eq!(audit.2, "shift_request_month");
    assert_eq!(audit.3, "S-TARGET");
    assert_eq!(audit.4, "2026-11");
    let before: Value = serde_json::from_str(&audit.5).unwrap();
    let after: Value = serde_json::from_str(&audit.6).unwrap();
    assert_eq!(before.as_array().unwrap().len(), 1);
    assert_eq!(before[0]["note"], "old request");
    assert_eq!(after.as_array().unwrap().len(), 2);
    assert_eq!(after[0]["date"], "2026-11-05");
    assert_eq!(after[0]["note"], "電話で確認");
    assert_eq!(after[1]["date"], "2026-11-12");

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn proxy_shift_request_is_admin_only_and_rejects_invalid_targets() {
    let (router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('A-1', 'Administrator', 'admin', 'active', '2024-01-01'), ('S-1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");

    let unauthenticated = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/staff/S-1/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(json!({"entries":[]}).to_string()))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let staff_session = create_session(&pool, "S-1")
        .await
        .expect("staff should receive a session");
    let forbidden = TestApp {
        router: router.clone(),
        session: staff_session,
    }
    .oneshot(
        Request::builder()
            .method("PUT")
            .uri("/api/admin/staff/S-1/shift-requests/2026-11")
            .header("content-type", "application/json")
            .body(Body::from(json!({"entries":[]}).to_string()))
            .expect("request is valid"),
    )
    .await
    .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let admin_session = create_session(&pool, "A-1")
        .await
        .expect("admin should receive a session");
    let missing_target = TestApp {
        router: router.clone(),
        session: admin_session.clone(),
    }
    .oneshot(
        Request::builder()
            .method("PUT")
            .uri("/api/admin/staff/MISSING/shift-requests/2026-11")
            .header("content-type", "application/json")
            .body(Body::from(json!({"entries":[]}).to_string()))
            .expect("request is valid"),
    )
    .await
    .expect("router responds");
    assert_eq!(missing_target.status(), StatusCode::NOT_FOUND);

    let invalid_month = TestApp {
        router,
        session: admin_session,
    }
    .oneshot(
        Request::builder()
            .method("PUT")
            .uri("/api/admin/staff/S-1/shift-requests/2026-13")
            .header("content-type", "application/json")
            .body(Body::from(json!({"entries":[]}).to_string()))
            .expect("request is valid"),
    )
    .await
    .expect("router responds");
    assert_eq!(invalid_month.status(), StatusCode::BAD_REQUEST);

    let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .expect("invalid proxy operations should not be audited as successful");
    assert_eq!(audit_count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn failed_proxy_audit_rolls_back_the_shift_request_replacement() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-TARGET', 'Target Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("target staff should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-OLD', 'S-TARGET', '2026-11', '2026-11-02', '09:00', '17:00', 'old request')",
    )
    .execute(&pool)
    .await
    .expect("existing request should be inserted");
    sqlx::query(
        "CREATE TRIGGER fail_proxy_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit failure trigger should be installed");

    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/staff/S-TARGET/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[{"date":"2026-11-05","preferredStart":"10:00","preferredEnd":"18:00","note":"new request"}]})
                        .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let stored: (String, String, String) = sqlx::query_as(
        "SELECT request_date, preferred_start, note FROM shift_requests WHERE staff_id = 'S-TARGET' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("failed audit should preserve the old request");
    assert_eq!(
        stored,
        ("2026-11-02".into(), "09:00".into(), "old request".into())
    );
    let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .expect("failed audit should not leave a partial row");
    assert_eq!(audit_count, 0);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_is_admin_only_and_renders_global_staff_list() {
    let (unauthenticated, pool, path) = raw_test_app().await;
    let response = unauthenticated
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers().get("location").unwrap(), "/login");
    remove_test_database(pool, path).await;

    let (router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-STAFF', 'Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let staff_session = create_session(&pool, "S-STAFF").await.unwrap();
    let response = router
        .oneshot(authenticated_request(
            &staff_session,
            axum::http::Method::GET,
            "/admin/settings/staff",
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;

    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-REAL', 'Visible Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("スタッフ設定"));
    assert!(html.contains("/api/staff"));
    assert!(html.contains("textContent"));
    assert!(!html.contains("S-REAL"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_creates_new_staff_as_active_staff_by_default() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"create-form\""));
    assert!(html.contains("name=\"staffId\""));
    assert!(html.contains("method: 'POST'"));
    assert!(html.contains("role: 'staff'"));
    assert!(html.contains("/api/staff"));
    assert!(html.contains("transportCost: null"));

    let create = || {
        Request::builder()
            .method("POST")
            .uri("/api/staff")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"U3",
                    "name":"Mori",
                    "role":"staff",
                    "joinDate":"2026-05-01",
                    "transportCost":0,
                    "shiftVisibility":""
                })
                .to_string(),
            ))
            .unwrap()
    };
    let created = app.clone().oneshot(create()).await.unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: Value =
        serde_json::from_slice(&created.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(created["role"], "staff");
    assert_eq!(created["status"], "active");
    assert_eq!(created["transportCostConfigured"], true);

    let duplicate = app.oneshot(create()).await.unwrap();
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    let staff_count: i64 = sqlx::query_scalar("SELECT count(*) FROM staff WHERE staff_id = 'U3'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(staff_count, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_edits_one_staff_display_name() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"name-form\""));
    assert!(html.contains("method: 'PUT'"));
    assert!(html.contains("/api/staff/"));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES ('U1', 'Old Name', 'u1@example.test', 'staff', '08000000000', 'active', '2026-01-01', 'note', 500, '')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let update = Request::builder()
        .method("PUT")
        .uri("/api/staff/U1")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "name":"Aki",
                "email":"u1@example.test",
                "role":"staff",
                "phone":"08000000000",
                "joinDate":"2026-01-01",
                "note":"note",
                "transportCost":500,
                "shiftVisibility":""
            })
            .to_string(),
        ))
        .unwrap();
    let updated = app.clone().oneshot(update).await.unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    let updated: Value =
        serde_json::from_slice(&updated.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(updated["staffId"], "U1");
    assert_eq!(updated["name"], "Aki");
    assert_eq!(updated["email"], "u1@example.test");
    assert_eq!(updated["phone"], "08000000000");
    assert_eq!(updated["transportCostConfigured"], true);

    let list = app
        .oneshot(
            Request::builder()
                .uri("/api/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let list: Vec<Value> =
        serde_json::from_slice(&list.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let stored = list
        .iter()
        .find(|person| person["staffId"] == "U1")
        .unwrap();
    assert_eq!(stored["name"], "Aki");
    assert_eq!(stored["email"], "u1@example.test");
    assert_eq!(stored["phone"], "08000000000");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_updates_one_staff_email_without_changing_other_fields() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"email-form\""));
    assert!(html.contains("type=\"email\""));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES ('U1', 'Aki', 'u1@example.test', 'staff', '08000000000', 'active', '2026-01-01', 'note', 500, ''), ('U2', 'Mori', 'u2@example.test', 'staff', '09000000000', 'active', '2026-01-01', 'other', 250, 'admin_only')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let update = |email: &str| {
        Request::builder()
            .method("PUT")
            .uri("/api/staff/U1")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "name":"Aki",
                    "email":email,
                    "role":"staff",
                    "phone":"08000000000",
                    "joinDate":"2026-01-01",
                    "note":"note",
                    "transportCost":500,
                    "shiftVisibility":""
                })
                .to_string(),
            ))
            .unwrap()
    };
    let updated = app
        .clone()
        .oneshot(update("aki@example.test"))
        .await
        .unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    let updated: Value =
        serde_json::from_slice(&updated.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(updated["name"], "Aki");
    assert_eq!(updated["email"], "aki@example.test");
    assert_eq!(updated["phone"], "08000000000");
    assert_eq!(updated["note"], "note");

    let duplicate = app.oneshot(update("u2@example.test")).await.unwrap();
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    let stored_email: Option<String> =
        sqlx::query_scalar("SELECT email FROM staff WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_email.as_deref(), Some("aki@example.test"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_updates_one_staff_phone_number() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"phone-form\""));
    assert!(html.contains("type=\"tel\""));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES ('U1', 'Aki', 'u1@example.test', 'staff', '08000000000', 'active', '2026-01-01', 'note', 500, '')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let update = Request::builder()
        .method("PUT")
        .uri("/api/staff/U1")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "name":"Aki",
                "email":"u1@example.test",
                "role":"staff",
                "phone":"09012345678",
                "joinDate":"2026-01-01",
                "note":"note",
                "transportCost":500,
                "shiftVisibility":""
            })
            .to_string(),
        ))
        .unwrap();
    let updated = app.oneshot(update).await.unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    let updated: Value =
        serde_json::from_slice(&updated.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(updated["staffId"], "U1");
    assert_eq!(updated["phone"], "09012345678");
    assert_eq!(updated["email"], "u1@example.test");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_updates_join_date_and_rejects_invalid_dates() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"join-date-form\""));
    assert!(html.contains("name=\"joinDate\" type=\"date\""));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES ('U1', 'Aki', 'u1@example.test', 'staff', '08000000000', 'active', '2026-01-01', 'note', 500, '')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let update = |join_date: &str| {
        Request::builder()
            .method("PUT")
            .uri("/api/staff/U1")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "name":"Aki",
                    "email":"u1@example.test",
                    "role":"staff",
                    "phone":"08000000000",
                    "joinDate":join_date,
                    "note":"note",
                    "transportCost":500,
                    "shiftVisibility":""
                })
                .to_string(),
            ))
            .unwrap()
    };
    let invalid = app.clone().oneshot(update("2026-02-30")).await.unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let before: String = sqlx::query_scalar("SELECT join_date FROM staff WHERE staff_id = 'U1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before, "2026-01-01");

    let updated = app.oneshot(update("2026-04-01")).await.unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    let updated: Value =
        serde_json::from_slice(&updated.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(updated["joinDate"], "2026-04-01");
    assert_eq!(updated["name"], "Aki");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_updates_staff_admin_note() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"note-form\""));
    assert!(html.contains("name=\"note\""));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES ('U1', 'Aki', 'u1@example.test', 'staff', '08000000000', 'active', '2026-01-01', 'old note', 500, '')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let update = Request::builder()
        .method("PUT")
        .uri("/api/staff/U1")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "name":"Aki",
                "email":"u1@example.test",
                "role":"staff",
                "phone":"08000000000",
                "joinDate":"2026-01-01",
                "note":"training note",
                "transportCost":500,
                "shiftVisibility":""
            })
            .to_string(),
        ))
        .unwrap();
    let updated = app.clone().oneshot(update).await.unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    let updated: Value =
        serde_json::from_slice(&updated.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(updated["note"], "training note");

    let listed = app
        .oneshot(
            Request::builder()
                .uri("/api/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let listed: Value =
        serde_json::from_slice(&listed.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let staff = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|staff| staff["staffId"] == "U1")
        .unwrap();
    assert_eq!(staff["note"], "training note");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_updates_transport_cost_and_shift_visibility_safely() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"transport-form\""));
    assert!(html.contains("name=\"transportCost\" type=\"number\""));
    assert!(html.contains("transportCostConfigured ? String(person.transportCost) : ''"));
    assert!(html.contains("標準交通費を未設定にしました。"));
    assert!(html.contains("id=\"shift-visibility-form\""));
    assert!(html.contains("name=\"shiftVisibility\""));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES ('U1', 'Aki', 'u1@example.test', 'staff', '08000000000', 'active', '2026-01-01', 'note', 500, 'admin_only')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let update = |transport_cost: Option<f64>, shift_visibility: &str| {
        Request::builder()
            .method("PUT")
            .uri("/api/staff/U1")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "name":"Aki",
                    "email":"u1@example.test",
                    "role":"staff",
                    "phone":"08000000000",
                    "joinDate":"2026-01-01",
                    "note":"note",
                    "transportCost":transport_cost,
                    "shiftVisibility":shift_visibility
                })
                .to_string(),
            ))
            .unwrap()
    };
    let updated = app.clone().oneshot(update(Some(1000.0), "")).await.unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    let updated: Value =
        serde_json::from_slice(&updated.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(updated["transportCost"], 1000.0);
    assert_eq!(updated["transportCostConfigured"], true);
    assert_eq!(updated["shiftVisibility"], "");

    for (cost, visibility) in [(Some(-1.0), ""), (Some(2000.0), "everyone")] {
        let invalid = app.clone().oneshot(update(cost, visibility)).await.unwrap();
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }
    let unset = app.clone().oneshot(update(None, "")).await.unwrap();
    assert_eq!(unset.status(), StatusCode::OK);
    let unset: Value =
        serde_json::from_slice(&unset.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(unset["transportCostConfigured"], false);
    let stored: (f64, i64, String) = sqlx::query_as(
        "SELECT CAST(transport_cost AS REAL), transport_cost_configured, shift_visibility FROM staff WHERE staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, (0.0, 0, String::new()));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_promotes_staff_without_losing_profile_or_membership() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"role-form\""));
    assert!(html.contains("name=\"role\""));

    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES ('U1', 'Aki', 'u1@example.test', 'staff', '08000000000', 'active', '2026-01-01', 'note', 500, '')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'ST-01')")
        .execute(&pool)
        .await
        .unwrap();

    let update = Request::builder()
        .method("PUT")
        .uri("/api/staff/U1")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "name":"Aki",
                "email":"u1@example.test",
                "role":"admin",
                "phone":"08000000000",
                "joinDate":"2026-01-01",
                "note":"note",
                "transportCost":500,
                "shiftVisibility":""
            })
            .to_string(),
        ))
        .unwrap();
    let updated = app.clone().oneshot(update).await.unwrap();
    assert_eq!(updated.status(), StatusCode::OK);

    let listed = app
        .oneshot(
            Request::builder()
                .uri("/api/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let listed: Value =
        serde_json::from_slice(&listed.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let staff = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|staff| staff["staffId"] == "U1")
        .unwrap();
    assert_eq!(staff["role"], "admin");
    assert_eq!(staff["email"], "u1@example.test");
    assert_eq!(staff["phone"], "08000000000");
    assert_eq!(staff["note"], "note");
    let membership_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM staff_store_memberships WHERE staff_id = 'U1' AND store_id = 'ST-01'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(membership_count, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_demotes_one_admin_when_another_remains_active() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"role-form\""));
    assert!(html.contains("<option value=\"staff\">スタッフ</option>"));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Second Admin', 'admin', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let update = Request::builder()
        .method("PUT")
        .uri("/api/staff/U1")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "name":"Second Admin",
                "email":null,
                "role":"staff",
                "phone":"",
                "joinDate":"2026-01-01",
                "note":"",
                "transportCost":0,
                "shiftVisibility":""
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.oneshot(update).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let active_admins: i64 =
        sqlx::query_scalar("SELECT count(*) FROM staff WHERE role = 'admin' AND status = 'active'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(active_admins, 1);
    let role: String = sqlx::query_scalar("SELECT role FROM staff WHERE staff_id = 'U1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role, "staff");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_reactivates_inactive_staff() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"status-form\""));
    assert!(html.contains("name=\"status\""));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Aki', 'staff', 'inactive', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/staff/U1/status")
                .header("content-type", "application/json")
                .body(Body::from(json!({"status":"active"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let updated: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(updated["status"], "active");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_deactivates_staff_and_revokes_sessions_without_deleting_history() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"status-form\""));
    assert!(html.contains("<option value=\"inactive\">無効</option>"));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Aki', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-U1', 'U1', 1200, '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let staff_session = create_session(&pool, "U1").await.unwrap();
    assert!(
        resolve_session(&pool, &staff_session.session_token)
            .await
            .unwrap()
            .is_some()
    );

    let response = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/staff/U1/status")
                .header("content-type", "application/json")
                .body(Body::from(json!({"status":"inactive"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let updated: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(updated["status"], "inactive");
    assert!(
        resolve_session(&pool, &staff_session.session_token)
            .await
            .unwrap()
            .is_none()
    );
    let stored_staff: (String, i64) = sqlx::query_as(
        "SELECT status, (SELECT count(*) FROM wage_history WHERE staff_id = 'U1') FROM staff WHERE staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_staff, ("inactive".to_owned(), 1));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_removes_one_store_membership_without_deleting_global_staff() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"membership-list\""));
    assert!(html.contains("id=\"membership-status\""));

    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active'), ('ST-02', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Aki', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'ST-01'), ('U1', 'ST-02')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let stores = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/stores")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stores.status(), StatusCode::OK);
    let stores: Value =
        serde_json::from_slice(&stores.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(stores.as_array().unwrap().len(), 2);
    let store_staff = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/stores/ST-02/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let store_staff: Value =
        serde_json::from_slice(&store_staff.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(store_staff[0]["staffId"], "U1");

    let removed = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/stores/ST-01/staff/U1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
    let global_staff_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM staff WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let remaining_membership_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM staff_store_memberships WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(global_staff_count, 1);
    assert_eq!(remaining_membership_count, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_displays_global_wage_history_for_inactive_staff() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"wage-list\""));
    assert!(html.contains("id=\"wage-status\""));
    assert!(html.contains("全店舗共通の時給履歴"));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Aki', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from, effective_to) VALUES ('W-U1-1', 'U1', 1100, '2024-01-01', '2024-03-31'), ('W-U1-2', 'U1', 1200, '2024-04-01', NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let history = |app: TestApp| async move {
        app.oneshot(
            Request::builder()
                .uri("/api/staff/U1/wages")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
    };
    let before = history(app.clone()).await;
    assert_eq!(before.status(), StatusCode::OK);
    let before: Value =
        serde_json::from_slice(&before.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(before[0]["hourlyWage"], 1200.0);
    assert_eq!(before[0]["effectiveFrom"], "2024-04-01");
    assert_eq!(before[1]["hourlyWage"], 1100.0);
    assert_eq!(before[1]["effectiveTo"], "2024-03-31");

    let deactivated = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/staff/U1/status")
                .header("content-type", "application/json")
                .body(Body::from(json!({"status":"inactive"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deactivated.status(), StatusCode::OK);
    let after = history(app).await;
    assert_eq!(after.status(), StatusCode::OK);
    let after: Value =
        serde_json::from_slice(&after.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(after, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_settings_page_adds_global_wage_revision_and_keeps_history_on_errors() {
    let (app, pool, path) = test_app().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/staff")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("id=\"wage-form\""));
    assert!(html.contains("name=\"hourlyWage\""));
    assert!(html.contains("name=\"effectiveFrom\""));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Aki', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-U1-1', 'U1', 1200, '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let create = |hourly_wage: f64, effective_from: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/staff/U1/wages")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"hourlyWage":hourly_wage,"effectiveFrom":effective_from}).to_string(),
            ))
            .unwrap()
    };
    let created = app
        .clone()
        .oneshot(create(1300.0, "2026-05-01"))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let duplicate = app
        .clone()
        .oneshot(create(1400.0, "2026-05-01"))
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    let negative = app
        .clone()
        .oneshot(create(-1.0, "2026-06-01"))
        .await
        .unwrap();
    assert_eq!(negative.status(), StatusCode::BAD_REQUEST);

    let history = app
        .oneshot(
            Request::builder()
                .uri("/api/staff/U1/wages")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let history: Value =
        serde_json::from_slice(&history.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(history.as_array().unwrap().len(), 2);
    assert_eq!(history[0]["hourlyWage"], 1300.0);
    assert_eq!(history[0]["effectiveFrom"], "2026-05-01");
    assert_eq!(history[1]["effectiveTo"], "2026-04-30");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn payroll_endpoint_calculates_night_premium_from_json_request() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-U1', 'U1', 1200, '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut payload = json!({
        "settings": {
            "autoBreakEnabled": {"type":"boolean", "value":false},
            "breakRule1ThresholdHours": 6,
            "breakRule1Minutes": 45,
            "breakRule2ThresholdHours": 8,
            "breakRule2Minutes": 60,
            "nightShiftStartMinute": 1320,
            "nightShiftEndMinute": 300,
            "nightShiftRate": 1.25,
            "overtimeRate": 1.25
        },
        "shift": {
            "staffId": "U1",
            "workDate": "2026-10-22",
            "startMinute": 1080,
            "endMinute": 1380,
            "breakMinutes": 0,
            "overtimeMinutesOverride": null
        }
    });
    let request = Request::builder()
        .method("POST")
        .uri("/api/payroll/calculate")
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .expect("request is valid");

    // Act
    let response = app.clone().oneshot(request).await.expect("router responds");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();

    // Assert
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({
            "workedMinutes": 300.0,
            "nightMinutes": 60.0,
            "overtimeMinutes": 0.0,
            "basePay": 6000,
            "nightPay": 300,
            "overtimePay": 0,
            "totalPay": 6300
        })
    );

    payload["shift"]["endMinute"] = json!(1080);
    let invalid_request = Request::builder()
        .method("POST")
        .uri("/api/payroll/calculate")
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .expect("request is valid");
    let invalid_response = app
        .clone()
        .oneshot(invalid_request)
        .await
        .expect("router responds");
    assert_eq!(invalid_response.status(), StatusCode::BAD_REQUEST);

    payload["shift"]["endMinute"] = json!(1380);
    payload["shift"]["overtimeMinutesOverride"] = json!(-1);
    let invalid_overtime_request = Request::builder()
        .method("POST")
        .uri("/api/payroll/calculate")
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .expect("request is valid");
    let invalid_overtime_response = app
        .clone()
        .oneshot(invalid_overtime_request)
        .await
        .expect("router responds");
    assert_eq!(invalid_overtime_response.status(), StatusCode::BAD_REQUEST);

    payload["shift"]["overtimeMinutesOverride"] = Value::Null;
    payload["settings"]["nightShiftRate"] = json!(-0.1);
    let invalid_rate_request = Request::builder()
        .method("POST")
        .uri("/api/payroll/calculate")
        .header("content-type", "application/json")
        .body(Body::from(payload.to_string()))
        .expect("request is valid");
    let invalid_rate_response = app
        .oneshot(invalid_rate_request)
        .await
        .expect("router responds");
    assert_eq!(invalid_rate_response.status(), StatusCode::BAD_REQUEST);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn stores_can_be_created_and_listed_from_sqlite() {
    let (app, pool, path) = test_app().await;
    let create_request = Request::builder()
        .method("POST")
        .uri("/api/stores")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"storeId":"ST-02","name":"Second Store","timezone":"Asia/Tokyo"}).to_string(),
        ))
        .expect("request is valid");
    let create_response = app
        .clone()
        .oneshot(create_request)
        .await
        .expect("router responds");
    assert_eq!(create_response.status(), StatusCode::CREATED);
    let created = create_response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&created).unwrap(),
        json!({"storeId":"ST-02","name":"Second Store","timezone":"Asia/Tokyo","status":"active"})
    );

    let create_first_request = Request::builder()
        .method("POST")
        .uri("/api/stores")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"storeId":"ST-01","name":"First Store","timezone":"Asia/Tokyo"}).to_string(),
        ))
        .expect("request is valid");
    let first_response = app
        .clone()
        .oneshot(create_first_request)
        .await
        .expect("router responds");
    assert_eq!(first_response.status(), StatusCode::CREATED);

    let list_request = Request::builder()
        .uri("/api/stores")
        .body(Body::empty())
        .expect("request is valid");
    let list_response = app.oneshot(list_request).await.expect("router responds");
    assert_eq!(list_response.status(), StatusCode::OK);
    let listed = list_response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&listed).unwrap(),
        json!([
            {"storeId":"ST-01","name":"First Store","timezone":"Asia/Tokyo","status":"active"},
            {"storeId":"ST-02","name":"Second Store","timezone":"Asia/Tokyo","status":"active"}
        ])
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_creation_keeps_existing_store_settings_and_reports_database_failures() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-02', 'S2', 'America/Los_Angeles', 'active')",
    )
    .execute(&pool)
    .await
    .expect("existing store should be inserted");
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('ST-02', 'calendarId', 's2@example.test')",
    )
    .execute(&pool)
    .await
    .expect("existing store settings should be inserted");

    let create_request = Request::builder()
        .method("POST")
        .uri("/api/stores")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"storeId":"ST-03","name":"S1","timezone":"Asia/Tokyo"}).to_string(),
        ))
        .expect("request is valid");
    let create_response = app
        .clone()
        .oneshot(create_request)
        .await
        .expect("router responds");
    assert_eq!(create_response.status(), StatusCode::CREATED);

    let (store_name, timezone): (String, String) =
        sqlx::query_as("SELECT name, timezone FROM stores WHERE store_id = 'ST-02'")
            .fetch_one(&pool)
            .await
            .expect("existing store should remain");
    let calendar_id: String = sqlx::query_scalar(
        "SELECT setting_value FROM store_settings WHERE store_id = 'ST-02' AND setting_key = 'calendarId'",
    )
    .fetch_one(&pool)
    .await
    .expect("existing store setting should remain");
    assert_eq!(
        (store_name.as_str(), timezone.as_str()),
        ("S2", "America/Los_Angeles")
    );
    assert_eq!(calendar_id, "s2@example.test");

    sqlx::query(
        "CREATE TRIGGER fail_store_create BEFORE INSERT ON stores BEGIN SELECT RAISE(FAIL, 'forced store failure'); END",
    )
    .execute(&pool)
    .await
    .expect("failure trigger should be created");
    let failed_request = Request::builder()
        .method("POST")
        .uri("/api/stores")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"storeId":"ST-04","name":"S3","timezone":"Asia/Tokyo"}).to_string(),
        ))
        .expect("request is valid");
    let failed_response = app.oneshot(failed_request).await.expect("router responds");
    assert_eq!(failed_response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let error_body = failed_response
        .into_body()
        .collect()
        .await
        .expect("error body is readable")
        .to_bytes();
    assert!(!String::from_utf8_lossy(&error_body).contains("forced store failure"));
    let store_count: i64 = sqlx::query_scalar("SELECT count(*) FROM stores")
        .fetch_one(&pool)
        .await
        .expect("store count should be readable");
    assert_eq!(store_count, 2);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_creation_rejects_invalid_timezone_and_duplicate_names() {
    let (app, pool, path) = test_app().await;
    let create = |store_id: &str, name: &str, timezone: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/stores")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"storeId":store_id,"name":name,"timezone":timezone}).to_string(),
            ))
            .expect("request is valid")
    };

    let initial = app
        .clone()
        .oneshot(create("ST-01", "Store One", "Asia/Tokyo"))
        .await
        .expect("router responds");
    assert_eq!(initial.status(), StatusCode::CREATED);

    let invalid_timezone = app
        .clone()
        .oneshot(create("ST-02", "Store Two", "Mars/Olympus_Mons"))
        .await
        .expect("router responds");
    assert_eq!(invalid_timezone.status(), StatusCode::BAD_REQUEST);

    let blank_timezone = app
        .clone()
        .oneshot(create("ST-02", "Store Two", "  "))
        .await
        .expect("router responds");
    assert_eq!(blank_timezone.status(), StatusCode::BAD_REQUEST);

    let duplicate_id = app
        .clone()
        .oneshot(create("ST-01", "Another Name", "Asia/Tokyo"))
        .await
        .expect("router responds");
    assert_eq!(duplicate_id.status(), StatusCode::CONFLICT);

    let duplicate_name = app
        .clone()
        .oneshot(create("ST-03", "store one", "Asia/Tokyo"))
        .await
        .expect("router responds");
    assert_eq!(duplicate_name.status(), StatusCode::CONFLICT);

    let blank_name = app
        .oneshot(create("ST-04", "   ", "Asia/Tokyo"))
        .await
        .expect("router responds");
    assert_eq!(blank_name.status(), StatusCode::BAD_REQUEST);
    let store_count: i64 = sqlx::query_scalar("SELECT count(*) FROM stores")
        .fetch_one(&pool)
        .await
        .expect("store count should be readable");
    assert_eq!(store_count, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_create_update_name_and_timezone_changes_write_transactional_audit_events() {
    let (app, pool, path) = test_app().await;
    let create = Request::builder()
        .method("POST")
        .uri("/api/stores")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"storeId":"ST-AUDIT","name":"Audit Store","timezone":"Asia/Tokyo"}).to_string(),
        ))
        .expect("request is valid");
    let response = app.clone().oneshot(create).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::CREATED);

    let rename = Request::builder()
        .method("PATCH")
        .uri("/api/stores/ST-AUDIT/name")
        .header("content-type", "application/json")
        .body(Body::from(json!({"name":"Renamed Store"}).to_string()))
        .expect("request is valid");
    let response = app.clone().oneshot(rename).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);

    let timezone = Request::builder()
        .method("PATCH")
        .uri("/api/stores/ST-AUDIT/timezone")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"timezone":"America/Los_Angeles"}).to_string(),
        ))
        .expect("request is valid");
    let response = app
        .clone()
        .oneshot(timezone)
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);

    let update = Request::builder()
        .method("PUT")
        .uri("/api/stores/ST-AUDIT")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"name":"Updated Store","timezone":"Asia/Seoul"}).to_string(),
        ))
        .expect("request is valid");
    let response = app.clone().oneshot(update).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);

    let records: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT action, entity_type, entity_id, before_json, after_json FROM audit_log WHERE entity_type = 'store' AND entity_id = 'ST-AUDIT' ORDER BY rowid",
    )
    .fetch_all(&pool)
    .await
    .expect("store audit events should be queryable");
    assert_eq!(records.len(), 4);
    assert_eq!(records[0].0, "store.create");
    assert_eq!(records[1].0, "store.rename");
    assert_eq!(records[2].0, "store.timezone.update");
    assert_eq!(records[3].0, "store.update");
    assert_eq!(
        serde_json::from_str::<Value>(&records[1].3).unwrap(),
        json!({"name":"Audit Store"})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&records[1].4).unwrap(),
        json!({"name":"Renamed Store"})
    );
    let unchanged_update = Request::builder()
        .method("PUT")
        .uri("/api/stores/ST-AUDIT")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"name":"Updated Store","timezone":"Asia/Seoul"}).to_string(),
        ))
        .expect("request is valid");
    let response = app
        .clone()
        .oneshot(unchanged_update)
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'store' AND entity_id = 'ST-AUDIT'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit count should be queryable");
    assert_eq!(count, 4, "no-op updates should not create audit rows");

    sqlx::query(
        "CREATE TRIGGER fail_store_audit BEFORE INSERT ON audit_log WHEN NEW.entity_type = 'store' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit failure trigger should be created");
    let failed_rename = Request::builder()
        .method("PATCH")
        .uri("/api/stores/ST-AUDIT/name")
        .header("content-type", "application/json")
        .body(Body::from(json!({"name":"Must Roll Back"}).to_string()))
        .expect("request is valid");
    let response = app.oneshot(failed_rename).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let name: String = sqlx::query_scalar("SELECT name FROM stores WHERE store_id = 'ST-AUDIT'")
        .fetch_one(&pool)
        .await
        .expect("store name should remain queryable");
    assert_eq!(
        name, "Updated Store",
        "store mutation should roll back with its audit event"
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'store' AND entity_id = 'ST-AUDIT'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit count should be queryable");
    assert_eq!(
        count, 4,
        "failed audit inserts should not leave partial records"
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_name_can_be_changed_without_changing_store_data_or_other_stores() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Old Name', 'Asia/Tokyo', 'active'), ('ST-02', 'Second Store', 'America/Los_Angeles', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('ST-01', 'calendarId', 's1@example.test'), ('ST-02', 'calendarId', 's2@example.test')",
    )
    .execute(&pool)
    .await
    .expect("store settings should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-S1', 'ST-01', 'S-001', '2026-11-03', '09:00', '13:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("store-scoped business row should be inserted");

    let rename_request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/ST-01/name")
        .header("content-type", "application/json")
        .body(Body::from(json!({"name":"North"}).to_string()))
        .expect("request is valid");
    let renamed = app
        .clone()
        .oneshot(rename_request)
        .await
        .expect("router responds");
    assert_eq!(renamed.status(), StatusCode::OK);
    let renamed_body = renamed
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&renamed_body).unwrap(),
        json!({"storeId":"ST-01","name":"North","timezone":"Asia/Tokyo","status":"active"})
    );

    let (s1_name, s1_timezone): (String, String) =
        sqlx::query_as("SELECT name, timezone FROM stores WHERE store_id = 'ST-01'")
            .fetch_one(&pool)
            .await
            .expect("S1 should remain");
    let (s2_name, s2_timezone): (String, String) =
        sqlx::query_as("SELECT name, timezone FROM stores WHERE store_id = 'ST-02'")
            .fetch_one(&pool)
            .await
            .expect("S2 should remain");
    let s1_calendar: String = sqlx::query_scalar(
        "SELECT setting_value FROM store_settings WHERE store_id = 'ST-01' AND setting_key = 'calendarId'",
    )
    .fetch_one(&pool)
    .await
    .expect("S1 setting should remain");
    let s2_calendar: String = sqlx::query_scalar(
        "SELECT setting_value FROM store_settings WHERE store_id = 'ST-02' AND setting_key = 'calendarId'",
    )
    .fetch_one(&pool)
    .await
    .expect("S2 setting should remain");
    let (shift_store, shift_date): (String, String) = sqlx::query_as(
        "SELECT store_id, shift_date FROM confirmed_shifts WHERE shift_id = 'SHIFT-S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("S1 confirmed shift should remain");
    assert_eq!(
        (s1_name.as_str(), s1_timezone.as_str()),
        ("North", "Asia/Tokyo")
    );
    assert_eq!(s1_calendar, "s1@example.test");
    assert_eq!(
        (s2_name.as_str(), s2_timezone.as_str()),
        ("Second Store", "America/Los_Angeles")
    );
    assert_eq!(s2_calendar, "s2@example.test");
    assert_eq!(
        (shift_store.as_str(), shift_date.as_str()),
        ("ST-01", "2026-11-03")
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_name_change_rejects_blank_duplicate_and_unknown_store() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Old Name', 'Asia/Tokyo', 'active'), ('ST-02', 'Second Store', 'America/Los_Angeles', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    let rename = |store_id: &str, name: &str| {
        Request::builder()
            .method("PATCH")
            .uri(format!("/api/stores/{store_id}/name"))
            .header("content-type", "application/json")
            .body(Body::from(json!({"name":name}).to_string()))
            .expect("request is valid")
    };

    let blank = app
        .clone()
        .oneshot(rename("ST-01", "  "))
        .await
        .expect("router responds");
    assert_eq!(blank.status(), StatusCode::BAD_REQUEST);

    let duplicate = app
        .clone()
        .oneshot(rename("ST-01", "second store"))
        .await
        .expect("router responds");
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);

    let unknown = app
        .clone()
        .oneshot(rename("MISSING", "North"))
        .await
        .expect("router responds");
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    let duplicate_via_legacy_put = app
        .clone()
        .oneshot({
            Request::builder()
                .method("PUT")
                .uri("/api/stores/ST-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"name":"Second Store","timezone":"America/New_York"}).to_string(),
                ))
                .expect("request is valid")
        })
        .await
        .expect("router responds");
    assert_eq!(duplicate_via_legacy_put.status(), StatusCode::CONFLICT);
    let (s1_name, s1_timezone): (String, String) =
        sqlx::query_as("SELECT name, timezone FROM stores WHERE store_id = 'ST-01'")
            .fetch_one(&pool)
            .await
            .expect("S1 should remain");
    assert_eq!(
        (s1_name.as_str(), s1_timezone.as_str()),
        ("Old Name", "Asia/Tokyo")
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_name_change_database_failure_preserves_the_existing_name() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Old Name', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "CREATE TRIGGER fail_store_name_update BEFORE UPDATE OF name ON stores BEGIN SELECT RAISE(FAIL, 'forced store name failure'); END",
    )
    .execute(&pool)
    .await
    .expect("failure trigger should be created");

    let request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/ST-01/name")
        .header("content-type", "application/json")
        .body(Body::from(json!({"name":"North"}).to_string()))
        .expect("request is valid");
    let response = app.oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let error_body = response
        .into_body()
        .collect()
        .await
        .expect("error body is readable")
        .to_bytes();
    assert!(!String::from_utf8_lossy(&error_body).contains("forced store name failure"));
    let store_name: String = sqlx::query_scalar("SELECT name FROM stores WHERE store_id = 'ST-01'")
        .fetch_one(&pool)
        .await
        .expect("store name should remain");
    assert_eq!(store_name, "Old Name");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn concurrent_store_renames_only_allow_one_normalized_name() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store One', 'Asia/Tokyo', 'active'), ('ST-02', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");

    async fn rename(app: TestApp, store_id: &'static str) -> StatusCode {
        let request = Request::builder()
            .method("PATCH")
            .uri(format!("/api/stores/{store_id}/name"))
            .header("content-type", "application/json")
            .body(Body::from(json!({"name":"North"}).to_string()))
            .expect("request is valid");
        app.oneshot(request)
            .await
            .expect("router responds")
            .status()
    }
    let (first, second) = tokio::join!(rename(app.clone(), "ST-01"), rename(app, "ST-02"));
    let statuses = [first, second];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::CONFLICT)
            .count(),
        1
    );
    let north_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM stores WHERE lower(trim(name)) = 'north'")
            .fetch_one(&pool)
            .await
            .expect("renamed store count should be readable");
    assert_eq!(north_count, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_timezone_can_be_changed_without_rewriting_store_dates_or_other_store_settings() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store One', 'Asia/Tokyo', 'active'), ('ST-02', 'Store Two', 'Asia/Seoul', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('ST-01', 'calendarId', 's1@example.test'), ('ST-02', 'calendarId', 's2@example.test')",
    )
    .execute(&pool)
    .await
    .expect("store settings should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let clock_in_at = chrono::DateTime::parse_from_rfc3339("2026-10-31T16:00:00Z")
        .expect("UTC timestamp should parse")
        .timestamp();
    let attendance_id = sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('S-001', 'ST-01', '2026-11-01', ?, 0)",
    )
    .bind(clock_in_at)
    .execute(&pool)
    .await
    .expect("attendance row should be inserted")
    .last_insert_rowid();
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-S1', 'ST-01', 'S-001', '2026-11-01', '09:00', '13:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shift should be inserted");

    let request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/ST-01/timezone")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"timezone":"America/Los_Angeles"}).to_string(),
        ))
        .expect("request is valid");
    let response = app.clone().oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&response_body).unwrap(),
        json!({"storeId":"ST-01","name":"Store One","timezone":"America/Los_Angeles","status":"active"})
    );

    let s1_timezone: String =
        sqlx::query_scalar("SELECT timezone FROM stores WHERE store_id = 'ST-01'")
            .fetch_one(&pool)
            .await
            .expect("S1 timezone should be saved");
    let s2_timezone: String =
        sqlx::query_scalar("SELECT timezone FROM stores WHERE store_id = 'ST-02'")
            .fetch_one(&pool)
            .await
            .expect("S2 timezone should remain");
    let s1_calendar: String = sqlx::query_scalar(
        "SELECT setting_value FROM store_settings WHERE store_id = 'ST-01' AND setting_key = 'calendarId'",
    )
    .fetch_one(&pool)
    .await
    .expect("S1 settings should remain");
    let s2_calendar: String = sqlx::query_scalar(
        "SELECT setting_value FROM store_settings WHERE store_id = 'ST-02' AND setting_key = 'calendarId'",
    )
    .fetch_one(&pool)
    .await
    .expect("S2 settings should remain");
    let (saved_local_date, saved_clock_in_at): (String, i64) =
        sqlx::query_as("SELECT local_date, clock_in_at FROM attendance WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("attendance row should remain");
    let shift_date: String =
        sqlx::query_scalar("SELECT shift_date FROM confirmed_shifts WHERE shift_id = 'SHIFT-S1'")
            .fetch_one(&pool)
            .await
            .expect("confirmed shift should remain");
    assert_eq!(s1_timezone, "America/Los_Angeles");
    assert_eq!(s2_timezone, "Asia/Seoul");
    assert_eq!(s1_calendar, "s1@example.test");
    assert_eq!(s2_calendar, "s2@example.test");
    assert_eq!(
        (saved_local_date.as_str(), saved_clock_in_at),
        ("2026-11-01", clock_in_at)
    );
    assert_eq!(shift_date, "2026-11-01");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_timezone_change_rejects_invalid_and_unknown_values_without_partial_updates() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store One', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");

    let patch_timezone = |store_id: &str, timezone: &str| {
        Request::builder()
            .method("PATCH")
            .uri(format!("/api/stores/{store_id}/timezone"))
            .header("content-type", "application/json")
            .body(Body::from(json!({"timezone":timezone}).to_string()))
            .expect("request is valid")
    };
    let invalid = app
        .clone()
        .oneshot(patch_timezone("ST-01", "Not/AZone"))
        .await
        .expect("router responds");
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let blank = app
        .clone()
        .oneshot(patch_timezone("ST-01", "  "))
        .await
        .expect("router responds");
    assert_eq!(blank.status(), StatusCode::BAD_REQUEST);
    let unknown = app
        .clone()
        .oneshot(patch_timezone("MISSING", "Asia/Tokyo"))
        .await
        .expect("router responds");
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    let invalid_legacy_timezone = app
        .clone()
        .oneshot({
            Request::builder()
                .method("PUT")
                .uri("/api/stores/ST-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"name":"Renamed","timezone":"Not/AZone"}).to_string(),
                ))
                .expect("request is valid")
        })
        .await
        .expect("router responds");
    assert_eq!(invalid_legacy_timezone.status(), StatusCode::BAD_REQUEST);

    let (name, timezone): (String, String) =
        sqlx::query_as("SELECT name, timezone FROM stores WHERE store_id = 'ST-01'")
            .fetch_one(&pool)
            .await
            .expect("store row should remain");
    assert_eq!(
        (name.as_str(), timezone.as_str()),
        ("Store One", "Asia/Tokyo")
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_timezone_change_database_failure_preserves_the_old_timezone() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store One', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "CREATE TRIGGER fail_store_timezone_update BEFORE UPDATE OF timezone ON stores BEGIN SELECT RAISE(FAIL, 'forced store timezone failure'); END",
    )
    .execute(&pool)
    .await
    .expect("failure trigger should be created");

    let request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/ST-01/timezone")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"timezone":"America/Los_Angeles"}).to_string(),
        ))
        .expect("request is valid");
    let response = app.oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let error_body = response
        .into_body()
        .collect()
        .await
        .expect("error body is readable")
        .to_bytes();
    assert!(!String::from_utf8_lossy(&error_body).contains("forced store timezone failure"));
    let timezone: String =
        sqlx::query_scalar("SELECT timezone FROM stores WHERE store_id = 'ST-01'")
            .fetch_one(&pool)
            .await
            .expect("old timezone should remain");
    assert_eq!(timezone, "Asia/Tokyo");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn concurrent_store_creation_only_accepts_one_normalized_name() {
    let (app, pool, path) = test_app().await;
    async fn create_same_name(app: TestApp, index: usize) -> StatusCode {
        let request = Request::builder()
            .method("POST")
            .uri("/api/stores")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"storeId":format!("ST-{index}"),"name":"Same Store","timezone":"Asia/Tokyo"}).to_string(),
            ))
            .expect("request is valid");
        app.oneshot(request)
            .await
            .expect("router responds")
            .status()
    }
    let (status_1, status_2, status_3, status_4) = tokio::join!(
        create_same_name(app.clone(), 1),
        create_same_name(app.clone(), 2),
        create_same_name(app.clone(), 3),
        create_same_name(app, 4),
    );
    let statuses = [status_1, status_2, status_3, status_4];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::CREATED)
            .count(),
        1
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::CONFLICT)
            .count(),
        3
    );
    let store_count: i64 = sqlx::query_scalar("SELECT count(*) FROM stores")
        .fetch_one(&pool)
        .await
        .expect("store count should be readable");
    assert_eq!(store_count, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn duplicate_and_blank_stores_return_client_errors() {
    let (app, pool, path) = test_app().await;
    let create = || {
        Request::builder()
            .method("POST")
            .uri("/api/stores")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"storeId":"ST-01","name":"Store","timezone":"Asia/Tokyo"}).to_string(),
            ))
            .expect("request is valid")
    };

    let first = app
        .clone()
        .oneshot(create())
        .await
        .expect("router responds");
    assert_eq!(first.status(), StatusCode::CREATED);
    let duplicate = app
        .clone()
        .oneshot(create())
        .await
        .expect("router responds");
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);

    let blank_request = Request::builder()
        .method("POST")
        .uri("/api/stores")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"storeId":"  ","name":"Store","timezone":"Asia/Tokyo"}).to_string(),
        ))
        .expect("request is valid");
    let blank = app.oneshot(blank_request).await.expect("router responds");
    assert_eq!(blank.status(), StatusCode::BAD_REQUEST);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_details_and_status_can_be_updated_without_deleting_history() {
    let (app, pool, path) = test_app().await;
    let create_request = Request::builder()
        .method("POST")
        .uri("/api/stores")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"storeId":"ST-01","name":"Old Name","timezone":"Asia/Tokyo"}).to_string(),
        ))
        .expect("request is valid");
    let created = app
        .clone()
        .oneshot(create_request)
        .await
        .expect("router responds");
    assert_eq!(created.status(), StatusCode::CREATED);
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-02', 'Other Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("second active store should allow the first store to be disabled");

    let update_request = Request::builder()
        .method("PUT")
        .uri("/api/stores/ST-01")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"name":"New Name","timezone":"America/Los_Angeles"}).to_string(),
        ))
        .expect("request is valid");
    let updated = app
        .clone()
        .oneshot(update_request)
        .await
        .expect("router responds");
    assert_eq!(updated.status(), StatusCode::OK);

    let status_request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/ST-01/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"inactive"}).to_string()))
        .expect("request is valid");
    let status_changed = app
        .clone()
        .oneshot(status_request)
        .await
        .expect("router responds");
    assert_eq!(status_changed.status(), StatusCode::OK);

    let list_request = Request::builder()
        .uri("/api/stores")
        .body(Body::empty())
        .expect("request is valid");
    let listed = app.oneshot(list_request).await.expect("router responds");
    let body = listed
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!([
            {"storeId":"ST-01","name":"New Name","timezone":"America/Los_Angeles","status":"inactive"},
            {"storeId":"ST-02","name":"Other Store","timezone":"Asia/Tokyo","status":"active"}
        ])
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_status_transition_is_audited_and_inactive_store_cannot_be_used() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Seoul', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1'), ('S-TEST-ADMIN', 'S2')",
    )
    .execute(&pool)
    .await
    .expect("administrator should be linked to both stores");
    let status_request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/S1/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"inactive"}).to_string()))
        .expect("request is valid");

    // Act
    let changed = app
        .clone()
        .oneshot(status_request)
        .await
        .expect("status change should respond");
    let changed_status = changed.status();
    let changed_json: Value = serde_json::from_slice(
        &changed
            .into_body()
            .collect()
            .await
            .expect("status response should be readable")
            .to_bytes(),
    )
    .expect("status response should be JSON");
    let repeated = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/stores/S1/status")
                .header("content-type", "application/json")
                .body(Body::from(json!({"status":"inactive"}).to_string()))
                .expect("idempotent request is valid"),
        )
        .await
        .expect("idempotent status change should respond");
    let audit: Option<StoreStatusAudit> = sqlx::query_as(
        "SELECT actor_staff_id, action, entity_type, target_store_id, entity_id, before_json, after_json FROM audit_log WHERE action = 'store.status.update' AND entity_id = 'S1'",
    )
    .fetch_optional(&pool)
    .await
    .expect("status audit should be readable");
    let s1_clock_in = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/attendance/clock-in")
                .header("content-type", "application/json")
                .body(Body::from(json!({"storeId":"S1"}).to_string()))
                .expect("S1 clock-in request is valid"),
        )
        .await
        .expect("S1 clock-in should respond");
    let s2_clock_in = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/attendance/clock-in")
                .header("content-type", "application/json")
                .body(Body::from(json!({"storeId":"S2"}).to_string()))
                .expect("S2 clock-in request is valid"),
        )
        .await
        .expect("S2 clock-in should respond");
    let attendance_stores: Vec<String> =
        sqlx::query_scalar("SELECT store_id FROM attendance ORDER BY store_id")
            .fetch_all(&pool)
            .await
            .expect("attendance stores should be readable");
    let reactivated = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/stores/S1/status")
                .header("content-type", "application/json")
                .body(Body::from(json!({"status":"active"}).to_string()))
                .expect("reactivation request is valid"),
        )
        .await
        .expect("reactivation should respond");
    let status_history: Vec<(String, String)> = sqlx::query_as(
        "SELECT before_json, after_json FROM audit_log WHERE action = 'store.status.update' AND entity_id = 'S1' ORDER BY rowid",
    )
    .fetch_all(&pool)
    .await
    .expect("status audit history should be readable");

    // Assert
    assert_eq!(changed_status, StatusCode::OK);
    assert_eq!(changed_json["status"], "inactive");
    assert_eq!(repeated.status(), StatusCode::OK);
    let audit = audit.expect("status transition should have an audit row");
    assert_eq!(audit.actor_staff_id, "S-TEST-ADMIN");
    assert_eq!(audit.action, "store.status.update");
    assert_eq!(audit.entity_type, "store");
    assert_eq!(audit.target_store_id.as_deref(), Some("S1"));
    assert_eq!(audit.entity_id, "S1");
    assert_eq!(audit.before_json, json!({"status":"active"}).to_string());
    assert_eq!(audit.after_json, json!({"status":"inactive"}).to_string());
    assert_eq!(s1_clock_in.status(), StatusCode::FORBIDDEN);
    assert_eq!(s2_clock_in.status(), StatusCode::CREATED);
    assert_eq!(attendance_stores, vec!["S2"]);
    assert_eq!(reactivated.status(), StatusCode::OK);
    assert_eq!(
        status_history,
        vec![
            (
                json!({"status":"active"}).to_string(),
                json!({"status":"inactive"}).to_string()
            ),
            (
                json!({"status":"inactive"}).to_string(),
                json!({"status":"active"}).to_string()
            )
        ]
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn last_active_store_cannot_be_disabled_and_business_rows_are_preserved() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('S-TEST-ADMIN', 'S1', '2026-11-01', 1793491200, 0)",
    )
    .execute(&pool)
    .await
    .expect("business row should be inserted");
    let request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/S1/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"inactive"}).to_string()))
        .expect("request is valid");

    // Act
    let response = app.oneshot(request).await.expect("router responds");
    let store_status: String =
        sqlx::query_scalar("SELECT status FROM stores WHERE store_id = 'S1'")
            .fetch_one(&pool)
            .await
            .expect("store status should be readable");
    let attendance_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM attendance WHERE store_id = 'S1'")
            .fetch_one(&pool)
            .await
            .expect("business row count should be readable");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'store.status.update' AND entity_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("status audit count should be readable");

    // Assert
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(store_status, "active");
    assert_eq!(attendance_count, 1);
    assert_eq!(audit_count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_status_audit_failure_rolls_back_status() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Seoul', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "CREATE TRIGGER reject_store_status_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'store.status.update' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit failure trigger should be created");
    let request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/S1/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"inactive"}).to_string()))
        .expect("request is valid");

    // Act
    let response = app.oneshot(request).await.expect("router responds");
    let store_status: String =
        sqlx::query_scalar("SELECT status FROM stores WHERE store_id = 'S1'")
            .fetch_one(&pool)
            .await
            .expect("store status should be readable");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'store.status.update' AND entity_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("status audit count should be readable");

    // Assert
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(store_status, "active");
    assert_eq!(audit_count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_status_update_that_is_ignored_is_not_audited() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Seoul', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "CREATE TRIGGER ignore_store_status_update BEFORE UPDATE OF status ON stores WHEN OLD.store_id = 'S1' AND NEW.status = 'inactive' BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&pool)
    .await
    .expect("silent status update trigger should be created");
    let request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/S1/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"inactive"}).to_string()))
        .expect("request is valid");

    // Act
    let response = app.oneshot(request).await.expect("router responds");
    let store_status: String =
        sqlx::query_scalar("SELECT status FROM stores WHERE store_id = 'S1'")
            .fetch_one(&pool)
            .await
            .expect("store status should be readable");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'store.status.update' AND entity_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("status audit count should be readable");

    // Assert
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(store_status, "active");
    assert_eq!(audit_count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn concurrent_store_deactivation_cannot_disable_the_last_active_store() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Seoul', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    let first_request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/S1/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"inactive"}).to_string()))
        .expect("first request is valid");
    let second_request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/S2/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"inactive"}).to_string()))
        .expect("second request is valid");

    // Act
    let (first_response, second_response) = tokio::join!(
        app.clone().oneshot(first_request),
        app.oneshot(second_request)
    );
    let first_status = first_response.expect("first request responds").status();
    let second_status = second_response.expect("second request responds").status();
    let active_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM stores WHERE status = 'active'")
            .fetch_one(&pool)
            .await
            .expect("active store count should be readable");
    let audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'store.status.update'")
            .fetch_one(&pool)
            .await
            .expect("status audit count should be readable");

    // Assert
    assert!(
        (first_status == StatusCode::OK && second_status == StatusCode::CONFLICT)
            || (first_status == StatusCode::CONFLICT && second_status == StatusCode::OK),
        "expected one successful transition and one conflict; got {first_status} and {second_status}"
    );
    assert_eq!(active_count, 1);
    assert_eq!(audit_count, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_status_change_requires_admin_and_csrf() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U-STAFF', 'Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let staff_session = create_session(&pool, "U-STAFF")
        .await
        .expect("staff should receive a session");
    let staff_app = TestApp {
        router: app.router.clone(),
        session: staff_session,
    };
    let request = || {
        Request::builder()
            .method("PATCH")
            .uri("/api/stores/S1/status")
            .header("content-type", "application/json")
            .body(Body::from(json!({"status":"inactive"}).to_string()))
            .expect("request is valid")
    };
    let missing_csrf = Request::builder()
        .method("PATCH")
        .uri("/api/stores/S1/status")
        .header("content-type", "application/json")
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                app.session.session_token, app.session.csrf_token
            ),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::from(json!({"status":"inactive"}).to_string()))
        .expect("missing-CSRF request is valid");

    // Act
    let unauthenticated = app
        .router
        .clone()
        .oneshot(request())
        .await
        .expect("unauthenticated request responds");
    let staff = staff_app
        .oneshot(request())
        .await
        .expect("staff request responds");
    let csrf_missing = app
        .router
        .clone()
        .oneshot(missing_csrf)
        .await
        .expect("missing-CSRF request responds");

    // Assert
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(staff.status(), StatusCode::FORBIDDEN);
    assert_eq!(csrf_missing.status(), StatusCode::FORBIDDEN);
    let store_status: String =
        sqlx::query_scalar("SELECT status FROM stores WHERE store_id = 'S1'")
            .fetch_one(&pool)
            .await
            .expect("store status should be readable");
    assert_eq!(store_status, "active");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_updates_reject_missing_ids_and_invalid_values() {
    let (app, pool, path) = test_app().await;
    let missing_request = Request::builder()
        .method("PUT")
        .uri("/api/stores/MISSING")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"name":"Name","timezone":"Asia/Tokyo"}).to_string(),
        ))
        .expect("request is valid");
    let missing = app
        .clone()
        .oneshot(missing_request)
        .await
        .expect("router responds");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let invalid_status_request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/MISSING/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"deleted"}).to_string()))
        .expect("request is valid");
    let invalid_status = app
        .clone()
        .oneshot(invalid_status_request)
        .await
        .expect("router responds");
    assert_eq!(invalid_status.status(), StatusCode::BAD_REQUEST);

    let missing_status_request = Request::builder()
        .method("PATCH")
        .uri("/api/stores/MISSING/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"active"}).to_string()))
        .expect("valid missing-store request is valid HTTP");
    let missing_status = app
        .clone()
        .oneshot(missing_status_request)
        .await
        .expect("missing-store status request responds");
    assert_eq!(missing_status.status(), StatusCode::NOT_FOUND);

    let blank_name_request = Request::builder()
        .method("PUT")
        .uri("/api/stores/MISSING")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"name":"  ","timezone":"Asia/Tokyo"}).to_string(),
        ))
        .expect("request is valid");
    let blank_name = app
        .oneshot(blank_name_request)
        .await
        .expect("router responds");
    assert_eq!(blank_name.status(), StatusCode::BAD_REQUEST);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shared_staff_can_be_created_and_listed_with_profile_defaults() {
    let (app, pool, path) = test_app().await;
    let create_request = Request::builder()
        .method("POST")
        .uri("/api/staff")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "name":"Shared Staff",
                "email":"staff@example.com",
                "role":"staff",
                "joinDate":"2024-02-29"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let created = app
        .clone()
        .oneshot(create_request)
        .await
        .expect("router responds");
    assert_eq!(created.status(), StatusCode::CREATED);
    let body = created
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({
            "staffId":"S-001",
            "name":"Shared Staff",
            "email":"staff@example.com",
            "role":"staff",
            "phone":"",
            "status":"active",
            "joinDate":"2024-02-29",
            "note":"",
            "transportCost":0.0,
            "transportCostConfigured":false,
            "shiftVisibility":""
        })
    );

    let list_request = Request::builder()
        .uri("/api/staff")
        .body(Body::empty())
        .expect("request is valid");
    let listed = app.oneshot(list_request).await.expect("router responds");
    assert_eq!(listed.status(), StatusCode::OK);
    let body = listed
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!([{
            "staffId":"S-001",
            "name":"Shared Staff",
            "email":"staff@example.com",
            "role":"staff",
            "phone":"",
            "status":"active",
            "joinDate":"2024-02-29",
            "note":"",
            "transportCost":0.0,
            "transportCostConfigured":false,
            "shiftVisibility":""
        }, {
            "staffId":"S-TEST-ADMIN",
            "name":"Test Administrator",
            "email":null,
            "role":"admin",
            "phone":"",
            "status":"active",
            "joinDate":"2024-01-01",
            "note":"",
            "transportCost":0.0,
            "transportCostConfigured":false,
            "shiftVisibility":""
        }])
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_csv_export_contains_global_database_rows_and_no_store_data() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "UPDATE staff SET name = '青木 花子', email = 'aoki@example.test', phone = '090-1111-1111', note = '管理者メモ', transport_cost = 500, transport_cost_configured = 1, shift_visibility = 'none' WHERE staff_id = 'S-TEST-ADMIN'",
    )
    .execute(&pool)
    .await
    .expect("administrator profile should be updated");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U2', '田中, \"太郎\"', 'staff', 'active', '2024-02-01')",
    )
    .execute(&pool)
    .await
    .expect("second global staff row should be inserted");
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'NON_EXPORT_STORE_SECRET', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("membership should be inserted");

    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/staff.csv")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "text/csv; charset=utf-8"
    );
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=\"pallog-staff.csv\""
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    assert!(csv.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]));
    assert_eq!(
        &csv[3..],
        concat!(
            "\"スタッフID\",\"氏名\",\"メールアドレス\",\"権限\",\"電話番号\",\"状態\",\"入社日\",\"管理メモ\",\"交通費\",\"交通費設定済み\",\"シフト表示\"\r\n",
            "\"S-TEST-ADMIN\",\"青木 花子\",\"aoki@example.test\",\"admin\",\"090-1111-1111\",\"active\",\"2024-01-01\",\"管理者メモ\",\"500\",\"true\",\"none\"\r\n",
            "\"U2\",\"田中, \"\"太郎\"\"\",\"\",\"staff\",\"\",\"active\",\"2024-02-01\",\"\",\"0\",\"false\",\"\"\r\n"
        )
    );
    assert!(!csv.contains("NON_EXPORT_STORE_SECRET"));
    assert!(!csv.contains("S1"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_csv_export_escapes_formula_cells_including_whitespace_prefixes() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note) VALUES ('=STAFF', '+SUM(1,1)', '-staff@example.test', 'staff', '@CMD()', 'active', '2024-01-01', '  =1+1')",
    )
    .execute(&pool)
    .await
    .expect("formula-like profile values should be stored as text");
    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/staff.csv")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    for escaped_cell in [
        "\"'=STAFF\"",
        "\"'+SUM(1,1)\"",
        "\"'-staff@example.test\"",
        "\"'@CMD()\"",
        "\"'  =1+1\"",
    ] {
        assert!(
            csv.contains(escaped_cell),
            "missing escaped cell {escaped_cell:?}"
        );
    }
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_csv_export_is_admin_only() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/staff.csv")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/staff.csv")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_csv_export_contains_only_two_store_fields_from_the_database() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', '中央店', 'Asia/Tokyo', 'active'), ('S2', '西口店', 'America/Los_Angeles', 'inactive')",
    )
    .execute(&pool)
    .await
    .expect("store rows should be inserted");
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'private-calendar@example.test')",
    )
    .execute(&pool)
    .await
    .expect("private store setting should be inserted");
    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/stores.csv")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "text/csv; charset=utf-8"
    );
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=\"pallog-stores.csv\""
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    assert!(csv.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]));
    assert_eq!(
        &csv[3..],
        concat!(
            "\"店舗ID\",\"店舗名\",\"タイムゾーン\",\"状態\"\r\n",
            "\"S1\",\"中央店\",\"Asia/Tokyo\",\"active\"\r\n",
            "\"S2\",\"西口店\",\"America/Los_Angeles\",\"inactive\"\r\n"
        )
    );
    assert!(!csv.contains("private-calendar@example.test"));
    assert!(!csv.contains("store_settings"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_csv_export_escapes_formula_like_store_cells() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('=STORE', ' +SUM(1,1)', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("formula-like store fields should be inserted");
    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/stores.csv")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    assert!(csv.contains("\"'=STORE\",\"' +SUM(1,1)\",\"Asia/Tokyo\",\"active\""));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_csv_export_is_admin_only() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/stores.csv")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/stores.csv")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_csv_export_matches_all_global_rows_for_the_requested_month() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', '青木 花子', 'staff', 'active', '2024-01-01'), ('U2', '休止中スタッフ', 'staff', 'inactive', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at) VALUES ('R1', 'U1', '2026-11', '2026-11-03', '09:00', '17:00', '月初希望', '2026-10-01 09:00:00'), ('R2', 'U2', '2026-11', '2026-11-12', '', '', '終日不可', '2026-10-02 10:00:00'), ('R3', 'U1', '2026-10', '2026-10-03', '10:00', '18:00', '別月', '2026-09-01 09:00:00')",
    )
    .execute(&pool)
    .await
    .expect("shift request rows should be inserted");

    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/shift-requests.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=\"pallog-shift-requests-2026-11.csv\""
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    assert!(csv.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]));
    assert_eq!(
        &csv[3..],
        concat!(
            "\"申請ID\",\"スタッフID\",\"氏名\",\"対象月\",\"希望日\",\"希望開始\",\"希望終了\",\"メモ\",\"提出日時\"\r\n",
            "\"R1\",\"U1\",\"青木 花子\",\"2026-11\",\"2026-11-03\",\"09:00\",\"17:00\",\"月初希望\",\"2026-10-01 09:00:00\"\r\n",
            "\"R2\",\"U2\",\"休止中スタッフ\",\"2026-11\",\"2026-11-12\",\"\",\"\",\"終日不可\",\"2026-10-02 10:00:00\"\r\n"
        )
    );
    assert!(!csv.contains("R3"));
    assert!(!csv.contains("store_id"));
    assert!(!csv.contains("店舗ID"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_csv_export_escapes_formula_cells() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('=U1', '+SUM(1,1)', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("formula-like staff fields should be stored as text");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('@R1', '=U1', '2026-11', '2026-11-03', '09:00', '17:00', '  =HYPERLINK(\"https://example.test\")')",
    )
    .execute(&pool)
    .await
    .expect("formula-like request fields should be inserted");
    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/shift-requests.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    for escaped_cell in [
        "\"'@R1\"",
        "\"'=U1\"",
        "\"'+SUM(1,1)\"",
        "\"'  =HYPERLINK(\"\"https://example.test\"\")\"",
    ] {
        assert!(
            csv.contains(escaped_cell),
            "missing escaped cell {escaped_cell:?}"
        );
    }
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_csv_export_rejects_invalid_months_and_non_admins() {
    let (admin, pool, path) = test_app().await;
    for uri in [
        "/api/admin/exports/shift-requests.csv",
        "/api/admin/exports/shift-requests.csv?month=2026-13",
        "/api/admin/exports/shift-requests.csv?month=2026-11&store_id=S1",
    ] {
        let response = admin
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
    }
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/shift-requests.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri("/api/admin/exports/shift-requests.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_export_matches_only_the_selected_store_and_month() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', '中央店', 'Asia/Tokyo', 'active'), ('S2', '西口店', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', '青木 花子', 'staff', 'active', '2024-01-01'), ('U2', '田中 次郎', 'staff', 'inactive', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-1', 'S1', 'U1', '2026-11-03', '09:00', '17:00', 'confirmed'), ('SH-2', 'S1', 'U2', '2026-11-03', '10:00', '18:00', 'confirmed'), ('SH-OTHER-STORE', 'S2', 'U1', '2026-11-03', '09:00', '17:00', 'confirmed'), ('SH-OTHER-MONTH', 'S1', 'U1', '2026-10-03', '09:00', '17:00', 'confirmed'), ('SH-CANCELLED', 'S1', 'U1', '2026-11-04', '09:00', '17:00', 'cancelled')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shift rows should be inserted");

    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/confirmed-shifts.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=\"pallog-confirmed-shifts-2026-11.csv\""
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    assert!(csv.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]));
    assert_eq!(
        &csv[3..],
        concat!(
            "\"シフトID\",\"店舗ID\",\"店舗名\",\"スタッフID\",\"氏名\",\"日付\",\"開始\",\"終了\",\"状態\"\r\n",
            "\"SH-1\",\"S1\",\"中央店\",\"U1\",\"青木 花子\",\"2026-11-03\",\"09:00\",\"17:00\",\"confirmed\"\r\n",
            "\"SH-2\",\"S1\",\"中央店\",\"U2\",\"田中 次郎\",\"2026-11-03\",\"10:00\",\"18:00\",\"confirmed\"\r\n"
        )
    );
    assert!(!csv.contains("SH-OTHER-STORE"));
    assert!(!csv.contains("SH-OTHER-MONTH"));
    assert!(!csv.contains("SH-CANCELLED"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_export_escapes_formula_cells() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('=S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("formula-like store ID should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('=U1', '+SUM(1,1)', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("formula-like staff values should be inserted");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('@SH', '=S1', '=U1', '2026-11-03', '09:00', '17:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("formula-like shift values should be inserted");
    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/=S1/exports/confirmed-shifts.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    for escaped_cell in ["\"'@SH\"", "\"'=S1\"", "\"'=U1\"", "\"'+SUM(1,1)\""] {
        assert!(
            csv.contains(escaped_cell),
            "missing escaped cell {escaped_cell:?}"
        );
    }
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_export_validates_store_month_and_admin_role() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    for (uri, expected) in [
        (
            "/api/admin/stores/S1/exports/confirmed-shifts.csv",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/S1/exports/confirmed-shifts.csv?month=2026-13",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/S1/exports/confirmed-shifts.csv?month=2026-11&staffId=U1",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/MISSING/exports/confirmed-shifts.csv?month=2026-11",
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = admin
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), expected, "{uri}");
    }
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/confirmed-shifts.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1')")
        .execute(&pool)
        .await
        .expect("staff should belong to the store");
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/confirmed-shifts.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    sqlx::query("DROP TABLE confirmed_shifts")
        .execute(&pool)
        .await
        .expect("test should remove the confirmed shift source");
    let failed = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/confirmed-shifts.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_csv_export_matches_store_local_rows_and_preserves_open_clock_out() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', '中央店', 'Asia/Tokyo', 'active'), ('S2', '西口店', 'America/Los_Angeles', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', '青木 花子', 'staff', 'active', '2024-01-01'), ('U2', '休止中スタッフ', 'staff', 'inactive', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, break_minutes, memo) VALUES ('U1', 'S1', '2026-11-01', 1793491200, 1, 1793520000, 45, '朝番,確認'), ('U2', 'S1', '2026-11-02', 1793577600, 0, NULL, NULL, NULL), ('U1', 'S2', '2026-11-02', 1793577600, 0, 1793606400, 30, '他店舗'), ('U1', 'S1', '2026-10-31', 1793491200, 1, 1793520000, 45, '別月')",
    )
    .execute(&pool)
    .await
    .expect("attendance rows should be inserted");

    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/attendance.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=\"pallog-attendance-2026-11.csv\""
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    assert!(csv.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]));
    assert_eq!(
        &csv[3..],
        concat!(
            "\"勤怠ID\",\"店舗ID\",\"店舗名\",\"スタッフID\",\"氏名\",\"勤務日\",\"出勤\",\"退勤\",\"休憩分\",\"QR打刻\",\"勤怠メモ\"\r\n",
            "\"1\",\"S1\",\"中央店\",\"U1\",\"青木 花子\",\"2026-11-01\",\"09:00:00\",\"17:00:00\",\"45\",\"true\",\"朝番,確認\"\r\n",
            "\"2\",\"S1\",\"中央店\",\"U2\",\"休止中スタッフ\",\"2026-11-02\",\"09:00:00\",\"\",\"\",\"false\",\"\"\r\n"
        )
    );
    assert!(!csv.contains("他店舗"));
    assert!(!csv.contains("別月"));
    assert!(!csv.contains("transport_cost"));
    assert!(!csv.contains("daily_other_expenses"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_csv_export_escapes_formula_cells() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('=S1', '=STORE', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("formula-like store values should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('=U1', '+SUM(1,1)', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("formula-like staff values should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, memo) VALUES ('=U1', '=S1', '2026-11-01', 1793491200, 0, '  =HYPERLINK(\"https://example.test\")')",
    )
    .execute(&pool)
    .await
    .expect("formula-like attendance values should be inserted");
    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/=S1/exports/attendance.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("CSV body should be readable")
        .to_bytes();
    let csv = String::from_utf8(body.to_vec()).expect("CSV should be UTF-8");
    for escaped_cell in [
        "\"'=S1\"",
        "\"'=STORE\"",
        "\"'=U1\"",
        "\"'+SUM(1,1)\"",
        "\"'  =HYPERLINK(\"\"https://example.test\"\")\"",
    ] {
        assert!(
            csv.contains(escaped_cell),
            "missing escaped cell {escaped_cell:?}"
        );
    }
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_csv_export_rejects_invalid_scope_and_non_admins() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    for (uri, expected) in [
        (
            "/api/admin/stores/S1/exports/attendance.csv",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/S1/exports/attendance.csv?month=2026-13",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/S1/exports/attendance.csv?month=2026-11&staffId=U1",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/MISSING/exports/attendance.csv?month=2026-11",
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = admin
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), expected, "{uri}");
    }
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/attendance.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1')")
        .execute(&pool)
        .await
        .expect("staff should belong to the store");
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/attendance.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_csv_export_fails_closed_for_invalid_stored_dates_and_database_errors() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('U1', 'S1', '2026-11-99', 1793491200, 1)",
    )
    .execute(&pool)
    .await
    .expect("invalid calendar date should pass the format-only legacy constraint");
    let invalid_date = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/attendance.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(invalid_date.status(), StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("DELETE FROM attendance")
        .execute(&pool)
        .await
        .expect("invalid fixture should be removed");
    sqlx::query("DROP TABLE attendance")
        .execute(&pool)
        .await
        .expect("attendance table should be dropped for the database error case");
    let database_error = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/attendance.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(database_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_creation_enforces_global_identity_and_profile_constraints() {
    let (app, pool, path) = test_app().await;
    let create = |staff_id: &str, email: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/staff")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":staff_id,
                    "name":"Shared Staff",
                    "email":email,
                    "role":"admin",
                    "joinDate":"2024-01-31",
                    "transportCost":500,
                    "shiftVisibility":"admin_only"
                })
                .to_string(),
            ))
            .expect("request is valid")
    };

    let first = app
        .clone()
        .oneshot(create("S-001", "staff@example.com"))
        .await
        .expect("router responds");
    assert_eq!(first.status(), StatusCode::CREATED);
    let duplicate_staff_id = app
        .clone()
        .oneshot(create("S-001", "other@example.com"))
        .await
        .expect("router responds");
    assert_eq!(duplicate_staff_id.status(), StatusCode::CONFLICT);
    let duplicate_email = app
        .clone()
        .oneshot(create("S-002", "STAFF@example.com"))
        .await
        .expect("router responds");
    assert_eq!(duplicate_email.status(), StatusCode::CONFLICT);

    let invalid_request = Request::builder()
        .method("POST")
        .uri("/api/staff")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-003",
                "name":"Invalid Staff",
                "role":"owner",
                "joinDate":"2025-02-29",
                "transportCost":-1,
                "shiftVisibility":"public"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let invalid = app.oneshot(invalid_request).await.expect("router responds");
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn global_staff_profile_and_status_can_be_updated() {
    let (app, pool, path) = test_app().await;
    let create_request = Request::builder()
        .method("POST")
        .uri("/api/staff")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "name":"Before",
                "role":"staff",
                "joinDate":"2024-01-01"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let created = app
        .clone()
        .oneshot(create_request)
        .await
        .expect("router responds");
    assert_eq!(created.status(), StatusCode::CREATED);

    let update_request = Request::builder()
        .method("PUT")
        .uri("/api/staff/S-001")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "name":"After",
                "email":"after@example.com",
                "role":"admin",
                "joinDate":"2024-02-29",
                "phone":"090-1234-5678",
                "note":"Updated profile",
                "transportCost":350,
                "shiftVisibility":"none"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let updated = app
        .clone()
        .oneshot(update_request)
        .await
        .expect("router responds");
    assert_eq!(updated.status(), StatusCode::OK);

    let status_request = Request::builder()
        .method("PATCH")
        .uri("/api/staff/S-001/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"inactive"}).to_string()))
        .expect("request is valid");
    let status = app
        .clone()
        .oneshot(status_request)
        .await
        .expect("router responds");
    assert_eq!(status.status(), StatusCode::OK);

    let list_request = Request::builder()
        .uri("/api/staff")
        .body(Body::empty())
        .expect("request is valid");
    let listed = app.oneshot(list_request).await.expect("router responds");
    let body = listed
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!([{
            "staffId":"S-001",
            "name":"After",
            "email":"after@example.com",
            "role":"admin",
            "phone":"090-1234-5678",
            "status":"inactive",
            "joinDate":"2024-02-29",
            "note":"Updated profile",
            "transportCost":350.0,
            "transportCostConfigured":true,
            "shiftVisibility":"none"
        }, {
            "staffId":"S-TEST-ADMIN",
            "name":"Test Administrator",
            "email":null,
            "role":"admin",
            "phone":"",
            "status":"active",
            "joinDate":"2024-01-01",
            "note":"",
            "transportCost":0.0,
            "transportCostConfigured":false,
            "shiftVisibility":""
        }])
    );

    let staff_audits: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT action, entity_type, target_staff_id FROM audit_log WHERE entity_type = 'staff' AND target_staff_id = 'S-001' ORDER BY created_at, rowid",
    ).fetch_all(&pool).await.expect("staff changes should be audited");
    assert_eq!(
        staff_audits,
        vec![
            (
                "staff.create".to_owned(),
                "staff".to_owned(),
                "S-001".to_owned()
            ),
            (
                "staff.update".to_owned(),
                "staff".to_owned(),
                "S-001".to_owned()
            ),
            (
                "staff.status.update".to_owned(),
                "staff".to_owned(),
                "S-001".to_owned()
            ),
        ]
    );
    let profile_audit: (String, String) = sqlx::query_as(
        "SELECT before_json, after_json FROM audit_log WHERE action = 'staff.update' AND target_staff_id = 'S-001'",
    ).fetch_one(&pool).await.expect("profile audit");
    assert_eq!(
        serde_json::from_str::<Value>(&profile_audit.0).unwrap()["name"],
        "Before"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&profile_audit.1).unwrap()["name"],
        "After"
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_profile_is_rolled_back_when_its_audit_event_fails() {
    let (app, pool, path) = test_app().await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Before', 'staff', 'active', '2024-01-01')")
        .execute(&pool).await.expect("staff");
    sqlx::query("CREATE TRIGGER reject_staff_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'staff.update' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")
        .execute(&pool).await.expect("audit trigger");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-001")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"name":"After","role":"staff","joinDate":"2024-01-01"}).to_string(),
                ))
                .expect("update request"),
        )
        .await
        .expect("update response");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let name: String = sqlx::query_scalar("SELECT name FROM staff WHERE staff_id = 'S-001'")
        .fetch_one(&pool)
        .await
        .expect("staff remains");
    assert_eq!(name, "Before");
    sqlx::query("DROP TRIGGER reject_staff_audit")
        .execute(&pool)
        .await
        .expect("drop trigger");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn the_last_active_admin_cannot_be_demoted_or_deactivated() {
    let (app, pool, path) = test_app().await;
    assert!(
        resolve_session(&pool, &app.session.session_token)
            .await
            .unwrap()
            .is_some()
    );
    let demote = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-TEST-ADMIN")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "name":"Test Administrator",
                        "email":null,
                        "role":"staff",
                        "joinDate":"2024-01-01",
                        "phone":"",
                        "note":"",
                        "transportCost":0,
                        "shiftVisibility":""
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(demote.status(), StatusCode::CONFLICT);
    let role: String = sqlx::query_scalar("SELECT role FROM staff WHERE staff_id='S-TEST-ADMIN'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role, "admin");
    assert!(
        resolve_session(&pool, &app.session.session_token)
            .await
            .unwrap()
            .is_some()
    );
    remove_test_database(pool, path).await;

    let (app, pool, path) = test_app().await;
    assert!(
        resolve_session(&pool, &app.session.session_token)
            .await
            .unwrap()
            .is_some()
    );
    let deactivate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/staff/S-TEST-ADMIN/status")
                .header("content-type", "application/json")
                .body(Body::from(json!({"status":"inactive"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deactivate.status(), StatusCode::CONFLICT);
    let status: String =
        sqlx::query_scalar("SELECT status FROM staff WHERE staff_id='S-TEST-ADMIN'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "active");
    assert!(
        resolve_session(&pool, &app.session.session_token)
            .await
            .unwrap()
            .is_some()
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_status_deactivation_updates_only_selected_staff_and_revokes_their_sessions() {
    let (admin, pool, path) = test_app().await;
    for staff_id in ["U1", "U2", "U3"] {
        sqlx::query(
            "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, ?, 'staff', 'active', '2024-01-01')",
        )
        .bind(staff_id)
        .bind(format!("Staff {staff_id}"))
        .execute(&pool)
        .await
        .expect("staff should be inserted");
        create_session(&pool, staff_id)
            .await
            .expect("active staff should receive a session");
    }
    sqlx::query("UPDATE staff SET status = 'inactive' WHERE staff_id = 'U3'")
        .execute(&pool)
        .await
        .expect("U3 should start inactive");

    let response = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-status")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1", "U2"], "status":"inactive"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("bulk status response is readable")
        .to_bytes();
    let results: Vec<Value> = serde_json::from_slice(&body).expect("result should be a list");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["staffId"], "U1");
    assert_eq!(results[1]["staffId"], "U2");
    assert!(results.iter().all(|result| result["status"] == "inactive"));

    let statuses: Vec<(String, String)> = sqlx::query_as(
        "SELECT staff_id, status FROM staff WHERE staff_id IN ('U1', 'U2', 'U3') ORDER BY staff_id",
    )
    .fetch_all(&pool)
    .await
    .expect("staff statuses should be readable");
    assert_eq!(
        statuses,
        vec![
            ("U1".to_owned(), "inactive".to_owned()),
            ("U2".to_owned(), "inactive".to_owned()),
            ("U3".to_owned(), "inactive".to_owned()),
        ]
    );
    for (staff_id, expected_sessions) in [("U1", 0_i64), ("U2", 0), ("U3", 1)] {
        let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id = ?")
            .bind(staff_id)
            .fetch_one(&pool)
            .await
            .expect("session count should be readable");
        assert_eq!(sessions, expected_sessions, "sessions for {staff_id}");
    }
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_status_rolls_back_every_update_if_the_last_admin_would_be_deactivated() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    create_session(&pool, "U1")
        .await
        .expect("staff should receive a session");

    let response = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-status")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1", "S-TEST-ADMIN"], "status":"inactive"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let statuses: Vec<(String, String)> = sqlx::query_as(
        "SELECT staff_id, status FROM staff WHERE staff_id IN ('U1', 'S-TEST-ADMIN') ORDER BY staff_id",
    )
    .fetch_all(&pool)
    .await
    .expect("staff statuses should be readable");
    assert_eq!(
        statuses,
        vec![
            ("S-TEST-ADMIN".to_owned(), "active".to_owned()),
            ("U1".to_owned(), "active".to_owned()),
        ]
    );
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id = 'U1'")
        .fetch_one(&pool)
        .await
        .expect("session count should be readable");
    assert_eq!(sessions, 1);
    assert!(
        resolve_session(&pool, &admin.session.session_token)
            .await
            .expect("administrator session should resolve")
            .is_some()
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_status_rolls_back_statuses_and_sessions_when_revocation_fails() {
    let (admin, pool, path) = test_app().await;
    for staff_id in ["U1", "U2"] {
        sqlx::query(
            "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, ?, 'staff', 'active', '2024-01-01')",
        )
        .bind(staff_id)
        .bind(format!("Staff {staff_id}"))
        .execute(&pool)
        .await
        .expect("staff should be inserted");
        create_session(&pool, staff_id)
            .await
            .expect("active staff should receive a session");
    }
    sqlx::query(
        "CREATE TRIGGER reject_u2_session_revocation BEFORE DELETE ON sessions WHEN OLD.staff_id = 'U2' BEGIN SELECT RAISE(ABORT, 'simulated failure'); END",
    )
    .execute(&pool)
    .await
    .expect("test trigger should be created");

    let response = admin
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-status")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1", "U2"], "status":"inactive"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let statuses: Vec<(String, String)> = sqlx::query_as(
        "SELECT staff_id, status FROM staff WHERE staff_id IN ('U1', 'U2') ORDER BY staff_id",
    )
    .fetch_all(&pool)
    .await
    .expect("staff statuses should be readable");
    assert_eq!(
        statuses,
        vec![
            ("U1".to_owned(), "active".to_owned()),
            ("U2".to_owned(), "active".to_owned()),
        ]
    );
    let sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id IN ('U1', 'U2')")
            .fetch_one(&pool)
            .await
            .expect("sessions should be readable");
    assert_eq!(sessions, 2);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_status_rejects_invalid_and_unknown_batches_without_partial_changes() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");

    for (payload, expected_status) in [
        (
            json!({"staffIds":[], "status":"inactive"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"staffIds":["U1", "MISSING"], "status":"inactive"}),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({"staffIds":["U1", "U1"], "status":"inactive"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"staffIds":["U1"], "status":"deleted"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = admin
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/admin/staff/bulk-status")
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), expected_status);
        let status: String = sqlx::query_scalar("SELECT status FROM staff WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .expect("staff status should be readable");
        assert_eq!(status, "active");
    }
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_status_requires_admin_and_csrf() {
    let (admin, pool, path) = test_app().await;
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-status")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1"], "status":"inactive"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-status")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1"], "status":"inactive"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let missing_csrf = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-status")
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        admin.session.session_token, admin.session.csrf_token
                    ),
                )
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .body(Body::from(
                    json!({"staffIds":["U1"], "status":"inactive"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_updates_reject_unknown_ids_duplicate_emails_and_invalid_values() {
    let (app, pool, path) = test_app().await;
    for (staff_id, email) in [("S-001", "one@example.com"), ("S-002", "two@example.com")] {
        let request = Request::builder()
            .method("POST")
            .uri("/api/staff")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":staff_id,
                    "name":"Staff",
                    "email":email,
                    "role":"staff",
                    "joinDate":"2024-01-01"
                })
                .to_string(),
            ))
            .expect("request is valid");
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let duplicate_email_request = Request::builder()
        .method("PUT")
        .uri("/api/staff/S-002")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "name":"Staff",
                "email":"ONE@example.com",
                "role":"staff",
                "joinDate":"2024-01-01"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let duplicate_email = app
        .clone()
        .oneshot(duplicate_email_request)
        .await
        .expect("router responds");
    assert_eq!(duplicate_email.status(), StatusCode::CONFLICT);

    let missing_request = Request::builder()
        .method("PUT")
        .uri("/api/staff/MISSING")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"name":"Staff","role":"staff","joinDate":"2024-01-01"}).to_string(),
        ))
        .expect("request is valid");
    let missing = app
        .clone()
        .oneshot(missing_request)
        .await
        .expect("router responds");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let invalid_status_request = Request::builder()
        .method("PATCH")
        .uri("/api/staff/S-001/status")
        .header("content-type", "application/json")
        .body(Body::from(json!({"status":"deleted"}).to_string()))
        .expect("request is valid");
    let invalid_status = app
        .clone()
        .oneshot(invalid_status_request)
        .await
        .expect("router responds");
    assert_eq!(invalid_status.status(), StatusCode::BAD_REQUEST);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_role_promotes_selected_active_staff_and_preserves_every_other_field() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    for staff_id in ["U1", "U2", "U3"] {
        sqlx::query(
            "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, ?, 'staff', 'active', '2024-01-01')",
        )
        .bind(staff_id)
        .bind(format!("Staff {staff_id}"))
        .execute(&pool)
        .await
        .expect("staff should be inserted");
        create_session(&pool, staff_id)
            .await
            .expect("active staff should receive a session");
        sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES (?, 'S1')")
            .bind(staff_id)
            .execute(&pool)
            .await
            .expect("store membership should be inserted");
    }

    let response = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-role")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1", "U2"], "role":"admin"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("bulk role response is readable")
        .to_bytes();
    let results: Vec<Value> = serde_json::from_slice(&body).expect("result should be a list");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["staffId"], "U1");
    assert_eq!(results[0]["role"], "admin");
    assert_eq!(results[1]["staffId"], "U2");
    assert_eq!(results[1]["role"], "admin");

    let staff_state: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT staff_id, role, status FROM staff WHERE staff_id IN ('U1', 'U2', 'U3') ORDER BY staff_id",
    )
    .fetch_all(&pool)
    .await
    .expect("staff state should be readable");
    assert_eq!(
        staff_state,
        vec![
            ("U1".to_owned(), "admin".to_owned(), "active".to_owned()),
            ("U2".to_owned(), "admin".to_owned(), "active".to_owned()),
            ("U3".to_owned(), "staff".to_owned(), "active".to_owned()),
        ]
    );
    let membership_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM staff_store_memberships WHERE staff_id IN ('U1', 'U2', 'U3') AND store_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("membership count should be readable");
    assert_eq!(membership_count, 3);
    let session_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id IN ('U1', 'U2', 'U3')")
            .fetch_one(&pool)
            .await
            .expect("session count should be readable");
    assert_eq!(session_count, 3);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_role_rolls_back_every_change_when_last_active_admin_would_be_demoted() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");

    let response = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-role")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1", "S-TEST-ADMIN"], "role":"staff"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let roles: Vec<(String, String)> = sqlx::query_as(
        "SELECT staff_id, role FROM staff WHERE staff_id IN ('U1', 'S-TEST-ADMIN') ORDER BY staff_id",
    )
    .fetch_all(&pool)
    .await
    .expect("staff roles should be readable");
    assert_eq!(
        roles,
        vec![
            ("S-TEST-ADMIN".to_owned(), "admin".to_owned()),
            ("U1".to_owned(), "staff".to_owned()),
        ]
    );
    assert!(
        resolve_session(&pool, &admin.session.session_token)
            .await
            .expect("administrator session should resolve")
            .is_some()
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_role_rolls_back_prior_updates_when_a_later_role_write_fails() {
    let (admin, pool, path) = test_app().await;
    for staff_id in ["U1", "U2"] {
        sqlx::query(
            "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, ?, 'staff', 'active', '2024-01-01')",
        )
        .bind(staff_id)
        .bind(format!("Staff {staff_id}"))
        .execute(&pool)
        .await
        .expect("staff should be inserted");
    }
    sqlx::query(
        "CREATE TRIGGER reject_u2_role_update BEFORE UPDATE OF role ON staff WHEN OLD.staff_id = 'U2' BEGIN SELECT RAISE(ABORT, 'simulated failure'); END",
    )
    .execute(&pool)
    .await
    .expect("test trigger should be created");

    let response = admin
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-role")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1", "U2"], "role":"admin"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let roles: Vec<(String, String)> = sqlx::query_as(
        "SELECT staff_id, role FROM staff WHERE staff_id IN ('U1', 'U2') ORDER BY staff_id",
    )
    .fetch_all(&pool)
    .await
    .expect("staff roles should be readable");
    assert_eq!(
        roles,
        vec![
            ("U1".to_owned(), "staff".to_owned()),
            ("U2".to_owned(), "staff".to_owned()),
        ]
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_role_rejects_unknown_inactive_duplicate_and_invalid_batches() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01'), ('U3', 'Staff U3', 'staff', 'inactive', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");

    for (payload, expected_status) in [
        (
            json!({"staffIds":[], "role":"admin"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"staffIds":["U1", "MISSING"], "role":"admin"}),
            StatusCode::NOT_FOUND,
        ),
        (
            json!({"staffIds":["U1", "U3"], "role":"admin"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"staffIds":["U1", "U1"], "role":"admin"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"staffIds":["U1"], "role":"owner"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = admin
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/admin/staff/bulk-role")
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), expected_status);
        let role: String = sqlx::query_scalar("SELECT role FROM staff WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .expect("staff role should be readable");
        assert_eq!(role, "staff");
    }
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_staff_role_requires_admin_and_csrf() {
    let (admin, pool, path) = test_app().await;
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-role")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1"], "role":"admin"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-role")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"staffIds":["U1"], "role":"admin"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let missing_csrf = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/admin/staff/bulk-role")
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        admin.session.session_token, admin.session.csrf_token
                    ),
                )
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .body(Body::from(
                    json!({"staffIds":["U1"], "role":"admin"}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_store_membership_adds_staff_to_one_store_and_preserves_other_stores() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active'), ('S2', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01'), ('U2', 'Staff U2', 'staff', 'active', '2024-01-01'), ('U3', 'Staff U3', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1'), ('U1', 'S2'), ('U2', 'S2'), ('U3', 'S2')",
    )
    .execute(&pool)
    .await
    .expect("existing memberships should be inserted");

    let response = admin
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/stores/S1/staff-memberships")
                .header("content-type", "application/json")
                .body(Body::from(json!({"staffIds":["U1", "U2"]}).to_string()))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let results: Value = serde_json::from_slice(&body).expect("membership result should be JSON");
    assert_eq!(
        results,
        json!([
            {"staffId":"U1", "name":"Staff U1", "storeId":"S1", "alreadyMember":true},
            {"staffId":"U2", "name":"Staff U2", "storeId":"S1", "alreadyMember":false}
        ])
    );

    let memberships: Vec<(String, String)> = sqlx::query_as(
        "SELECT staff_id, store_id FROM staff_store_memberships ORDER BY staff_id, store_id",
    )
    .fetch_all(&pool)
    .await
    .expect("memberships should be readable");
    assert_eq!(
        memberships,
        vec![
            ("U1".to_owned(), "S1".to_owned()),
            ("U1".to_owned(), "S2".to_owned()),
            ("U2".to_owned(), "S1".to_owned()),
            ("U2".to_owned(), "S2".to_owned()),
            ("U3".to_owned(), "S2".to_owned()),
        ]
    );
    let audited_members: Vec<String> = sqlx::query_scalar(
        "SELECT entity_id FROM audit_log WHERE action = 'staff.membership.add' AND target_store_id = 'S1' ORDER BY entity_id",
    ).fetch_all(&pool).await.expect("new memberships should be audited");
    assert_eq!(audited_members, vec!["U2"]);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_store_membership_rejects_invalid_rows_without_partial_writes() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");

    for (store_id, payload, expected_status) in [
        ("S1", json!({"staffIds":[]}), StatusCode::BAD_REQUEST),
        (
            "S1",
            json!({"staffIds":["U1", "MISSING"]}),
            StatusCode::NOT_FOUND,
        ),
        ("MISSING", json!({"staffIds":["U1"]}), StatusCode::NOT_FOUND),
        (
            "S1",
            json!({"staffIds":["U1", "U1"]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "S1",
            json!({"staffIds":["U1", " "]}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = admin
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/admin/stores/{store_id}/staff-memberships"))
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), expected_status);
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM staff_store_memberships WHERE store_id = 'S1'",
        )
        .fetch_one(&pool)
        .await
        .expect("membership count should be readable");
        assert_eq!(count, 0, "invalid batch must not create a membership");
    }
    let too_many_ids: Vec<String> = (0..101).map(|index| format!("U{index}")).collect();
    let too_many = admin
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/stores/S1/staff-memberships")
                .header("content-type", "application/json")
                .body(Body::from(json!({"staffIds":too_many_ids}).to_string()))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(too_many.status(), StatusCode::BAD_REQUEST);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM staff_store_memberships WHERE store_id = 'S1'")
            .fetch_one(&pool)
            .await
            .expect("membership count should be readable");
    assert_eq!(count, 0, "oversized batch must not create a membership");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_store_membership_rolls_back_all_inserts_when_a_later_insert_fails() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01'), ('U2', 'Staff U2', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "CREATE TRIGGER fail_bulk_store_membership BEFORE INSERT ON staff_store_memberships WHEN NEW.staff_id = 'U2' BEGIN SELECT RAISE(ABORT, 'injected membership insert failure'); END",
    )
    .execute(&pool)
    .await
    .expect("failure trigger should be installed");

    let response = admin
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/stores/S1/staff-memberships")
                .header("content-type", "application/json")
                .body(Body::from(json!({"staffIds":["U1", "U2"]}).to_string()))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM staff_store_memberships")
        .fetch_one(&pool)
        .await
        .expect("membership count should be readable");
    assert_eq!(count, 0, "a failed batch must roll back prior inserts");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn bulk_store_membership_requires_admin_and_csrf() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let request_body = || Body::from(json!({"staffIds":["U1"]}).to_string());
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/stores/S1/staff-memberships")
                .header("content-type", "application/json")
                .body(request_body())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/stores/S1/staff-memberships")
                .header("content-type", "application/json")
                .body(request_body())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let missing_csrf = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/stores/S1/staff-memberships")
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        admin.session.session_token, admin.session.csrf_token
                    ),
                )
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .body(request_body())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM staff_store_memberships")
        .fetch_one(&pool)
        .await
        .expect("membership count should be readable");
    assert_eq!(count, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_staff_membership_add_requires_admin_csrf_and_audits_self_enrollment() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff U1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");

    let uri = "/api/stores/S1/staff/S-TEST-ADMIN";
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(uri)
                .body(Body::empty())
                .expect("request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let non_admin = staff
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(uri)
                .body(Body::empty())
                .expect("request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(non_admin.status(), StatusCode::FORBIDDEN);

    let missing_csrf = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(uri)
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        admin.session.session_token, admin.session.csrf_token
                    ),
                )
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .body(Body::empty())
                .expect("request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

    let missing_store = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/stores/MISSING/staff/S-TEST-ADMIN")
                .body(Body::empty())
                .expect("request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(missing_store.status(), StatusCode::NOT_FOUND);

    let request = || {
        Request::builder()
            .method("PUT")
            .uri(uri)
            .body(Body::empty())
            .expect("request should be valid")
    };
    let inserted = admin
        .clone()
        .oneshot(request())
        .await
        .expect("router should respond");
    assert_eq!(inserted.status(), StatusCode::NO_CONTENT);

    let membership_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM staff_store_memberships WHERE staff_id = 'S-TEST-ADMIN' AND store_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("membership should be readable");
    assert_eq!(membership_count, 1);
    let audit: (String, String, String, String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, entity_type, target_staff_id, target_store_id, before_json, after_json FROM audit_log WHERE action = 'staff.membership.add' AND target_staff_id = 'S-TEST-ADMIN' AND target_store_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("self-enrollment audit should be present");
    assert_eq!(
        audit,
        (
            "S-TEST-ADMIN".to_owned(),
            "staff.membership.add".to_owned(),
            "staff_membership".to_owned(),
            "S-TEST-ADMIN".to_owned(),
            "S1".to_owned(),
            r#"{"member":false}"#.to_owned(),
            r#"{"member":true}"#.to_owned(),
        )
    );

    let repeated = admin
        .oneshot(request())
        .await
        .expect("router should respond");
    assert_eq!(repeated.status(), StatusCode::NO_CONTENT);
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'staff.membership.add' AND target_staff_id = 'S-TEST-ADMIN' AND target_store_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit count should be readable");
    assert_eq!(
        audit_count, 1,
        "repeating self-enrollment must not duplicate audit"
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn one_global_staff_member_can_work_at_multiple_stores() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store One', 'Asia/Tokyo', 'active'), ('ST-02', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Shared Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("global staff row should be inserted once");

    for store_id in ["ST-01", "ST-02", "ST-01"] {
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/api/stores/{store_id}/staff/S-001"))
            .body(Body::empty())
            .expect("request is valid");
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    for store_id in ["ST-01", "ST-02"] {
        let request = Request::builder()
            .uri(format!("/api/stores/{store_id}/staff"))
            .body(Body::empty())
            .expect("request is valid");
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body is readable")
            .to_bytes();
        let staff: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(staff.as_array().unwrap().len(), 1);
        assert_eq!(staff[0]["staffId"], "S-001");
    }

    let remove_request = Request::builder()
        .method("DELETE")
        .uri("/api/stores/ST-01/staff/S-001")
        .body(Body::empty())
        .expect("request is valid");
    let removed = app
        .clone()
        .oneshot(remove_request)
        .await
        .expect("router responds");
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);

    let remaining_membership_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM staff_store_memberships WHERE staff_id = 'S-001'")
            .fetch_one(&pool)
            .await
            .expect("membership count query should succeed");
    let global_staff_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM staff WHERE staff_id = 'S-001'")
            .fetch_one(&pool)
            .await
            .expect("staff count query should succeed");
    assert_eq!(remaining_membership_count, 1);
    assert_eq!(global_staff_count, 1);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn membership_endpoints_return_not_found_for_missing_records() {
    let (app, pool, path) = test_app().await;
    let add_missing_request = Request::builder()
        .method("PUT")
        .uri("/api/stores/MISSING/staff/MISSING")
        .body(Body::empty())
        .expect("request is valid");
    let add_missing = app
        .clone()
        .oneshot(add_missing_request)
        .await
        .expect("router responds");
    assert_eq!(add_missing.status(), StatusCode::NOT_FOUND);

    let list_missing_request = Request::builder()
        .uri("/api/stores/MISSING/staff")
        .body(Body::empty())
        .expect("request is valid");
    let list_missing = app
        .clone()
        .oneshot(list_missing_request)
        .await
        .expect("router responds");
    assert_eq!(list_missing.status(), StatusCode::NOT_FOUND);

    let remove_missing_request = Request::builder()
        .method("DELETE")
        .uri("/api/stores/MISSING/staff/MISSING")
        .body(Body::empty())
        .expect("request is valid");
    let remove_missing = app
        .oneshot(remove_missing_request)
        .await
        .expect("router responds");
    assert_eq!(remove_missing.status(), StatusCode::NOT_FOUND);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn wage_revisions_keep_non_overlapping_global_effective_dates() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Shared Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("global staff row should be inserted");

    for (hourly_wage, effective_from) in [
        (1000.0, "2024-01-01"),
        (1300.0, "2026-05-01"),
        (1200.0, "2026-04-01"),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri("/api/staff/S-001/wages")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"hourlyWage":hourly_wage,"effectiveFrom":effective_from}).to_string(),
            ))
            .expect("request is valid");
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let history_request = Request::builder()
        .uri("/api/staff/S-001/wages")
        .body(Body::empty())
        .expect("request is valid");
    let history = app
        .clone()
        .oneshot(history_request)
        .await
        .expect("router responds");
    let body = history
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let wages: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        wages
            .as_array()
            .unwrap()
            .iter()
            .map(|wage| (
                wage["hourlyWage"].as_f64().unwrap(),
                wage["effectiveFrom"].as_str().unwrap(),
                wage["effectiveTo"].as_str(),
                wage["staffId"].as_str().unwrap(),
            ))
            .collect::<Vec<_>>(),
        vec![
            (1300.0, "2026-05-01", None, "S-001"),
            (1200.0, "2026-04-01", Some("2026-04-30"), "S-001"),
            (1000.0, "2024-01-01", Some("2026-03-31"), "S-001"),
        ]
    );
    let wage_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'staff.wage.create' AND entity_type = 'wage_history' AND target_staff_id = 'S-001'",
    ).fetch_one(&pool).await.expect("wage changes should be audited");
    assert_eq!(wage_audit_count, 3);

    let duplicate_request = Request::builder()
        .method("POST")
        .uri("/api/staff/S-001/wages")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"hourlyWage":1500,"effectiveFrom":"2026-04-01"}).to_string(),
        ))
        .expect("request is valid");
    let duplicate = app
        .clone()
        .oneshot(duplicate_request)
        .await
        .expect("router responds");
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);

    let deactivate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/staff/S-001/status")
                .header("content-type", "application/json")
                .body(Body::from(json!({"status":"inactive"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deactivate.status(), StatusCode::OK);
    let history_after_deactivation = app
        .oneshot(
            Request::builder()
                .uri("/api/staff/S-001/wages")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(history_after_deactivation.status(), StatusCode::OK);
    let history_body = history_after_deactivation
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&history_body)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        3
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn wage_history_rejects_missing_staff_and_invalid_revisions() {
    let (app, pool, path) = test_app().await;
    let history_request = Request::builder()
        .uri("/api/staff/MISSING/wages")
        .body(Body::empty())
        .expect("request is valid");
    let missing_history = app
        .clone()
        .oneshot(history_request)
        .await
        .expect("router responds");
    assert_eq!(missing_history.status(), StatusCode::NOT_FOUND);

    let missing_staff_request = Request::builder()
        .method("POST")
        .uri("/api/staff/MISSING/wages")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"hourlyWage":1200,"effectiveFrom":"2024-01-01"}).to_string(),
        ))
        .expect("request is valid");
    let missing_staff = app
        .clone()
        .oneshot(missing_staff_request)
        .await
        .expect("router responds");
    assert_eq!(missing_staff.status(), StatusCode::NOT_FOUND);

    for payload in [
        json!({"hourlyWage":-1,"effectiveFrom":"2024-01-01"}),
        json!({"hourlyWage":1200,"effectiveFrom":"2024-02-30"}),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri("/api/staff/MISSING/wages")
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .expect("request is valid");
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn wage_lookup_uses_inclusive_effective_date_ranges() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Shared Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("global staff row should be inserted");
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from, effective_to) VALUES ('W-1', 'S-001', 1000, '2024-01-01', '2024-02-29'), ('W-2', 'S-001', 1200, '2024-03-01', '2024-12-31'), ('W-3', 'S-001', 1300, '2025-01-01', '2026-03-31'), ('W-4', 'S-001', 1200, '2026-04-01', '2026-04-30'), ('W-5', 'S-001', 1300, '2026-05-01', NULL)",
    )
    .execute(&pool)
    .await
    .expect("wage rows should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-OTHER', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("other staff should be inserted");
    let other_staff_session = create_session(&pool, "S-OTHER")
        .await
        .expect("other staff should receive a session");
    let other_staff_app = TestApp {
        router: app.router.clone(),
        session: other_staff_session,
    };

    for (date, expected_wage) in [
        ("2024-01-01", 1000.0),
        ("2024-02-29", 1000.0),
        ("2024-03-01", 1200.0),
        ("2024-12-31", 1200.0),
        ("2025-08-10", 1300.0),
        ("2026-04-30", 1200.0),
        ("2026-05-01", 1300.0),
    ] {
        let request = Request::builder()
            .uri(format!("/api/staff/S-001/wages/for-date/{date}"))
            .body(Body::empty())
            .expect("request is valid");
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body is readable")
            .to_bytes();
        let wage: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(wage["hourlyWage"].as_f64(), Some(expected_wage));
    }

    let calculate_for_date = |date: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/payroll/calculate")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "settings": {
                        "autoBreakEnabled": {"type":"boolean", "value":false},
                        "breakRule1ThresholdHours": 6,
                        "breakRule1Minutes": 45,
                        "breakRule2ThresholdHours": 8,
                        "breakRule2Minutes": 60,
                        "nightShiftStartMinute": 1320,
                        "nightShiftEndMinute": 300,
                        "nightShiftRate": 1.25,
                        "overtimeRate": 1.25
                    },
                    "shift": {
                        "staffId": "S-001",
                        "workDate": date,
                        "startMinute": 540,
                        "endMinute": 600,
                        "breakMinutes": 0,
                        "overtimeMinutesOverride": null
                    }
                })
                .to_string(),
            ))
            .expect("payroll request is valid")
    };
    for (date, expected_base_pay) in [("2026-04-30", 1200), ("2026-05-01", 1300)] {
        let response = app
            .clone()
            .oneshot(calculate_for_date(date))
            .await
            .expect("router responds");
        assert_eq!(response.status(), StatusCode::OK);
        let body = response
            .into_body()
            .collect()
            .await
            .expect("payroll response is readable")
            .to_bytes();
        let payroll: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payroll["basePay"], expected_base_pay);
    }
    let other_staff_calculation = other_staff_app
        .clone()
        .oneshot(calculate_for_date("2026-04-30"))
        .await
        .expect("router responds");
    assert_eq!(other_staff_calculation.status(), StatusCode::FORBIDDEN);

    let before_first_request = Request::builder()
        .uri("/api/staff/S-001/wages/for-date/2023-12-31")
        .body(Body::empty())
        .expect("request is valid");
    let before_first = app
        .clone()
        .oneshot(before_first_request)
        .await
        .expect("router responds");
    assert_eq!(before_first.status(), StatusCode::NOT_FOUND);
    let missing_wage_calculation = app
        .clone()
        .oneshot(calculate_for_date("2023-12-31"))
        .await
        .expect("router responds");
    assert_eq!(missing_wage_calculation.status(), StatusCode::NOT_FOUND);

    sqlx::query("UPDATE wage_history SET effective_from = '2026-04-15' WHERE wage_id = 'W-5'")
        .execute(&pool)
        .await
        .expect("test should create overlapping effective rates");
    let ambiguous_calculation = app
        .clone()
        .oneshot(calculate_for_date("2026-04-20"))
        .await
        .expect("router responds");
    assert_eq!(ambiguous_calculation.status(), StatusCode::CONFLICT);

    let invalid_date_request = Request::builder()
        .uri("/api/staff/S-001/wages/for-date/2024-02-30")
        .body(Body::empty())
        .expect("request is valid");
    let invalid_date = app
        .clone()
        .oneshot(invalid_date_request)
        .await
        .expect("router responds");
    assert_eq!(invalid_date.status(), StatusCode::BAD_REQUEST);

    let missing_staff_request = Request::builder()
        .uri("/api/staff/MISSING/wages/for-date/2024-01-01")
        .body(Body::empty())
        .expect("request is valid");
    let missing_staff = app
        .oneshot(missing_staff_request)
        .await
        .expect("router responds");
    assert_eq!(missing_staff.status(), StatusCode::NOT_FOUND);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_shift_wages_use_today_rate_and_require_admin_access() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-S-001', 'S-001', 1300, '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("the shared staff member should have a current wage");

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-wages/for-date/2026-12-01")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let wages: Vec<Value> = serde_json::from_slice(&body).expect("wage list is JSON");
    assert_eq!(wages.len(), 2);
    assert_eq!(wages[0]["storeId"], "ST-01");
    assert_eq!(wages[0]["staffId"], "S-001");
    assert_eq!(wages[0]["hourlyWage"].as_f64(), Some(1300.0));
    assert_eq!(wages[1]["staffId"], "S-002");
    assert!(
        wages[1]["hourlyWage"].is_null(),
        "a missing wage must stay missing"
    );

    let invalid_date = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-wages/for-date/2026-02-30")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(invalid_date.status(), StatusCode::BAD_REQUEST);

    let staff_session = create_session(&pool, "S-001")
        .await
        .expect("the shared member should receive a session");
    let forbidden = TestApp {
        router: app.router.clone(),
        session: staff_session,
    }
    .oneshot(
        Request::builder()
            .uri("/api/admin/stores/ST-01/shift-wages/for-date/2026-12-01")
            .body(Body::empty())
            .expect("request is valid"),
    )
    .await
    .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn legacy_shift_request_json_normalizes_only_single_active_membership() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-ONE', 'One Store Staff', 'staff', 'active', '2024-01-01'), ('S-MULTI', 'Multi Store Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test staff should be inserted");
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-ONE', 'One Store', 'Asia/Tokyo', 'active'), ('ST-A', 'Store A', 'Asia/Tokyo', 'active'), ('ST-B', 'Store B', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("active stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-ONE', 'ST-ONE'), ('S-MULTI', 'ST-A'), ('S-MULTI', 'ST-B')",
    )
    .execute(&pool)
    .await
    .expect("test memberships should be inserted");

    let one_store_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-ONE")
            .await
            .expect("single-store staff should receive a session"),
    };
    let one_store_response = one_store_app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-ONE/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[{
                        "date":"2026-11-05",
                        "preferredStart":"09:00",
                        "preferredEnd":"17:00",
                        "note":"legacy client"
                    }]})
                    .to_string(),
                ))
                .expect("legacy request is valid"),
        )
        .await
        .expect("router responds");
    let one_store_status = one_store_response.status();
    let one_store_preference: Option<String> = sqlx::query_scalar(
        "SELECT preferred_store_id FROM shift_requests WHERE staff_id = 'S-ONE' AND target_month = '2026-11' AND request_date = '2026-11-05'",
    )
    .fetch_one(&pool)
    .await
    .expect("single-store request should be persisted");

    let multi_store_response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/staff/S-MULTI/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[{
                        "date":"2026-11-06",
                        "preferredStart":"10:00",
                        "preferredEnd":"18:00",
                        "note":"legacy client"
                    }]})
                    .to_string(),
                ))
                .expect("legacy request is valid"),
        )
        .await
        .expect("router responds");
    let multi_store_status = multi_store_response.status();
    let multi_store_preference: Option<String> = sqlx::query_scalar(
        "SELECT preferred_store_id FROM shift_requests WHERE staff_id = 'S-MULTI' AND target_month = '2026-11' AND request_date = '2026-11-06'",
    )
    .fetch_one(&pool)
    .await
    .expect("multi-store request should be persisted");
    let multi_store_audit_after: String = sqlx::query_scalar(
        "SELECT after_json FROM audit_log WHERE action = 'shift_request.proxy_replace' AND target_staff_id = 'S-MULTI' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("legacy proxy request should be audited");
    let multi_store_audit_after: Value = serde_json::from_str(&multi_store_audit_after)
        .expect("audit snapshot should be valid JSON");

    remove_test_database(pool, path).await;

    assert_eq!(one_store_status, StatusCode::OK);
    assert_eq!(one_store_preference.as_deref(), Some("ST-ONE"));
    assert_eq!(multi_store_status, StatusCode::OK);
    assert_eq!(multi_store_preference, None);
    assert!(multi_store_audit_after[0]["preferredStoreId"].is_null());
}

#[tokio::test]
async fn shift_request_intervals_reject_invalid_ranges_and_nonmember_stores_atomically() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-INTERVAL', 'Interval Staff', 'staff', 'active', '2024-01-01'), ('S-INTERVAL-OTHER', 'Other Interval Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test staff should be inserted");
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-INTERVAL-A', 'Interval Store A', 'Asia/Tokyo', 'active'), ('ST-INTERVAL-B', 'Interval Store B', 'Asia/Tokyo', 'active'), ('ST-INTERVAL-OUTSIDE', 'Outside Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("test stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-INTERVAL', 'ST-INTERVAL-A'), ('S-INTERVAL', 'ST-INTERVAL-B')",
    )
    .execute(&pool)
    .await
    .expect("active memberships should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('REQ-INTERVAL-BASE', 'S-INTERVAL', '2026-11', '2026-11-05', '09:00', '12:00', 'keep this request', 'ST-INTERVAL-A')",
    )
    .execute(&pool)
    .await
    .expect("primary interval should be seeded");
    sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('REQ-INTERVAL-BASE', 1, '14:00', '17:00', 'ST-INTERVAL-B')",
    )
    .execute(&pool)
    .await
    .expect("existing additional interval should be seeded");

    let before = sqlx::query_as::<_, (String, i64, String, String, Option<String>, Option<String>, Option<String>)>(
        "SELECT request_id, 0, preferred_start, preferred_end, preferred_store_id, note, submitted_at FROM shift_requests WHERE request_id = 'REQ-INTERVAL-BASE' UNION ALL SELECT request_id, ordinal, preferred_start, preferred_end, preferred_store_id, NULL, NULL FROM shift_request_intervals WHERE request_id = 'REQ-INTERVAL-BASE' ORDER BY 2",
    )
    .fetch_all(&pool)
    .await
    .expect("existing intervals should be readable");

    let self_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-INTERVAL")
            .await
            .expect("staff should receive a session"),
    };
    let invalid_entries = [
        json!({
            "date":"2026-11-05",
            "preferredStart":"09:00",
            "preferredEnd":"12:00",
            "preferredStoreId":"ST-INTERVAL-A",
            "note":"overlaps the primary interval",
            "additionalIntervals":[{"preferredStart":"11:00","preferredEnd":"14:00","preferredStoreId":"ST-INTERVAL-B"}]
        }),
        json!({
            "date":"2026-11-05",
            "preferredStart":"09:00",
            "preferredEnd":"12:00",
            "preferredStoreId":"ST-INTERVAL-A",
            "note":"zero-hour interval",
            "additionalIntervals":[{"preferredStart":"12:00","preferredEnd":"12:00","preferredStoreId":"ST-INTERVAL-B"}]
        }),
        json!({
            "date":"2026-11-05",
            "preferredStart":"09:00",
            "preferredEnd":"12:00",
            "preferredStoreId":"ST-INTERVAL-A",
            "note":"reversed interval",
            "additionalIntervals":[{"preferredStart":"15:00","preferredEnd":"13:00","preferredStoreId":"ST-INTERVAL-B"}]
        }),
        json!({
            "date":"2026-11-05",
            "preferredStart":"09:00",
            "preferredEnd":"12:00",
            "preferredStoreId":"ST-INTERVAL-A",
            "note":"outside membership",
            "additionalIntervals":[{"preferredStart":"13:00","preferredEnd":"17:00","preferredStoreId":"ST-INTERVAL-OUTSIDE"}]
        }),
    ];

    let mut statuses = Vec::new();
    for entry in invalid_entries {
        let response = self_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/staff/S-INTERVAL/shift-requests/2026-11/intervals")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"entries":[entry]}).to_string()))
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        statuses.push(response.status());
    }
    let legacy_zero_hour = self_app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-INTERVAL/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[{
                        "date":"2026-11-05",
                        "preferredStart":"09:00",
                        "preferredEnd":"09:00",
                        "note":"zero-hour legacy interval"
                    }]})
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    statuses.push(legacy_zero_hour.status());

    let unrelated_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-INTERVAL-OTHER")
            .await
            .expect("unrelated staff should receive a session"),
    };
    let unauthorized_read = unrelated_app
        .oneshot(
            Request::builder()
                .uri("/api/staff/S-INTERVAL/shift-requests/2026-11/intervals")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");

    let after = sqlx::query_as::<_, (String, i64, String, String, Option<String>, Option<String>, Option<String>)>(
        "SELECT request_id, 0, preferred_start, preferred_end, preferred_store_id, note, submitted_at FROM shift_requests WHERE request_id = 'REQ-INTERVAL-BASE' UNION ALL SELECT request_id, ordinal, preferred_start, preferred_end, preferred_store_id, NULL, NULL FROM shift_request_intervals WHERE request_id = 'REQ-INTERVAL-BASE' ORDER BY 2",
    )
    .fetch_all(&pool)
    .await
    .expect("existing intervals should remain readable");

    remove_test_database(pool, path).await;

    assert_eq!(statuses, vec![StatusCode::BAD_REQUEST; 5]);
    assert_eq!(unauthorized_read.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        after, before,
        "rejected writes must preserve every interval"
    );
}

#[tokio::test]
async fn legacy_monthly_shift_request_put_preserves_child_intervals_and_cascades_omitted_days() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-LEGACY-INTERVAL', 'Legacy Interval Staff', 'staff', 'active', '2024-01-01'), ('S-LEGACY-OTHER', 'Other Legacy Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test staff should be inserted");
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-LEGACY-A', 'Legacy Store A', 'Asia/Tokyo', 'active'), ('ST-LEGACY-B', 'Legacy Store B', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("test stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-LEGACY-INTERVAL', 'ST-LEGACY-A'), ('S-LEGACY-INTERVAL', 'ST-LEGACY-B')",
    )
    .execute(&pool)
    .await
    .expect("test memberships should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('REQ-LEGACY-KEPT', 'S-LEGACY-INTERVAL', '2026-11', '2026-11-05', '09:00', '12:00', 'before update', 'ST-LEGACY-A'), ('REQ-LEGACY-OMITTED', 'S-LEGACY-INTERVAL', '2026-11', '2026-11-06', '09:00', '10:00', 'omitted', 'ST-LEGACY-A'), ('REQ-LEGACY-OTHER-MONTH', 'S-LEGACY-INTERVAL', '2026-12', '2026-12-01', '10:00', '11:00', 'other month', 'ST-LEGACY-A'), ('REQ-LEGACY-OTHER-STAFF', 'S-LEGACY-OTHER', '2026-11', '2026-11-07', '10:00', '11:00', 'other staff', NULL)",
    )
    .execute(&pool)
    .await
    .expect("legacy requests should be seeded");
    sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('REQ-LEGACY-KEPT', 1, '13:00', '17:00', 'ST-LEGACY-B'), ('REQ-LEGACY-OMITTED', 1, '11:00', '12:00', 'ST-LEGACY-B')",
    )
    .execute(&pool)
    .await
    .expect("additional intervals should be seeded");

    let overlapping_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/staff/S-LEGACY-INTERVAL/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[{
                        "date":"2026-11-05",
                        "preferredStart":"14:00",
                        "preferredEnd":"15:00",
                        "preferredStoreId":"ST-LEGACY-A",
                        "note":"must overlap preserved interval"
                    }]})
                    .to_string(),
                ))
                .expect("overlapping request body is valid JSON"),
        )
        .await
        .expect("router responds");
    let overlapping_status = overlapping_update.status();

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/staff/S-LEGACY-INTERVAL/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[{
                        "date":"2026-11-05",
                        "preferredStart":"09:30",
                        "preferredEnd":"11:30",
                        "preferredStoreId":"ST-LEGACY-A",
                        "note":"updated by legacy client"
                    }]})
                    .to_string(),
                ))
                .expect("legacy request is valid"),
        )
        .await
        .expect("router responds");
    let update_status = response.status();

    let kept_parent = sqlx::query_as::<_, (String, String, String, String, Option<String>)>(
        "SELECT request_id, preferred_start, preferred_end, note, preferred_store_id FROM shift_requests WHERE request_id = 'REQ-LEGACY-KEPT'",
    )
    .fetch_optional(&pool)
    .await
    .expect("kept parent query should succeed");
    let kept_intervals = sqlx::query_as::<_, (i64, String, String, Option<String>)>(
        "SELECT ordinal, preferred_start, preferred_end, preferred_store_id FROM shift_request_intervals WHERE request_id = 'REQ-LEGACY-KEPT' ORDER BY ordinal",
    )
    .fetch_all(&pool)
    .await
    .expect("kept interval query should succeed");
    let omitted_parent_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shift_requests WHERE request_id = 'REQ-LEGACY-OMITTED'",
    )
    .fetch_one(&pool)
    .await
    .expect("omitted parent count query should succeed");
    let omitted_interval_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shift_request_intervals WHERE request_id = 'REQ-LEGACY-OMITTED'",
    )
    .fetch_one(&pool)
    .await
    .expect("omitted interval count query should succeed");
    let audit_snapshots = sqlx::query_as::<_, (String, String)>(
        "SELECT before_json, after_json FROM audit_log WHERE action = 'shift_request.proxy_replace' AND target_staff_id = 'S-LEGACY-INTERVAL' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("proxy replacement should be audited");
    let before_audit: Value =
        serde_json::from_str(&audit_snapshots.0).expect("before audit should be JSON");
    let after_audit: Value =
        serde_json::from_str(&audit_snapshots.1).expect("after audit should be JSON");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'shift_request.proxy_replace' AND target_staff_id = 'S-LEGACY-INTERVAL' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("proxy audit count query should succeed");

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-LEGACY-INTERVAL")
            .await
            .expect("staff should receive a session"),
    };
    let legacy_read = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/staff/S-LEGACY-INTERVAL/shift-requests/2026-11")
                .body(Body::empty())
                .expect("legacy read is valid"),
        )
        .await
        .expect("router responds");
    let legacy_read_status = legacy_read.status();
    let legacy_requests: Value = serde_json::from_slice(
        &legacy_read
            .into_body()
            .collect()
            .await
            .expect("legacy response should be readable")
            .to_bytes(),
    )
    .expect("legacy response should be JSON");

    remove_test_database(pool, path).await;

    assert_eq!(update_status, StatusCode::OK);
    assert_eq!(overlapping_status, StatusCode::BAD_REQUEST);
    assert_eq!(audit_count, 1, "rejected legacy writes must not be audited");
    assert_eq!(
        kept_parent,
        Some((
            "REQ-LEGACY-KEPT".to_owned(),
            "09:30".to_owned(),
            "11:30".to_owned(),
            "updated by legacy client".to_owned(),
            Some("ST-LEGACY-A".to_owned())
        ))
    );
    assert_eq!(
        kept_intervals,
        vec![(
            1,
            "13:00".to_owned(),
            "17:00".to_owned(),
            Some("ST-LEGACY-B".to_owned())
        )]
    );
    assert_eq!(omitted_parent_count, 0);
    assert_eq!(omitted_interval_count, 0);
    assert_eq!(before_audit[0]["requestId"], "REQ-LEGACY-KEPT");
    assert_eq!(before_audit[0]["additionalIntervals"][0]["ordinal"], 1);
    assert_eq!(after_audit[0]["requestId"], "REQ-LEGACY-KEPT");
    assert_eq!(
        after_audit[0]["additionalIntervals"][0]["preferredStoreId"],
        "ST-LEGACY-B"
    );
    assert_eq!(legacy_read_status, StatusCode::OK);
    assert_eq!(legacy_requests.as_array().unwrap().len(), 1);
    assert_eq!(legacy_requests[0]["preferredStart"], "09:30");
    assert_eq!(legacy_requests[0]["preferredEnd"], "11:30");
    assert!(legacy_requests[0].get("additionalIntervals").is_none());
}

#[tokio::test]
async fn shift_request_intervals_api_saves_and_reads_ordered_store_names() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-INTERVAL-ROUNDTRIP', 'Roundtrip Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test staff should be inserted");
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-ROUND-A', 'Roundtrip Store A', 'Asia/Tokyo', 'active'), ('ST-ROUND-B', 'Roundtrip Store B', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("test stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-INTERVAL-ROUNDTRIP', 'ST-ROUND-A'), ('S-INTERVAL-ROUNDTRIP', 'ST-ROUND-B')",
    )
    .execute(&pool)
    .await
    .expect("active memberships should be inserted");

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-INTERVAL-ROUNDTRIP")
            .await
            .expect("staff should receive a session"),
    };
    let save = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-INTERVAL-ROUNDTRIP/shift-requests/2026-11/intervals")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[{
                        "date":"2026-11-12",
                        "preferredStart":"09:00",
                        "preferredEnd":"12:00",
                        "preferredStoreId":"ST-ROUND-A",
                        "note":"three ordered intervals",
                        "additionalIntervals":[
                            {"preferredStart":"13:00","preferredEnd":"15:00","preferredStoreId":"ST-ROUND-B"},
                            {"preferredStart":"15:00","preferredEnd":"17:00","preferredStoreId":"ST-ROUND-A"}
                        ]
                    }]})
                    .to_string(),
                ))
                .expect("save request is valid JSON"),
        )
        .await
        .expect("router responds");
    let save_status = save.status();
    let save_body: Value = serde_json::from_slice(
        &save
            .into_body()
            .collect()
            .await
            .expect("save response should be readable")
            .to_bytes(),
    )
    .expect("save response should be JSON");

    let read = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/staff/S-INTERVAL-ROUNDTRIP/shift-requests/2026-11/intervals")
                .body(Body::empty())
                .expect("read request is valid"),
        )
        .await
        .expect("router responds");
    let read_status = read.status();
    let read_body: Value = serde_json::from_slice(
        &read
            .into_body()
            .collect()
            .await
            .expect("read response should be readable")
            .to_bytes(),
    )
    .expect("read response should be JSON");
    let parent = sqlx::query_as::<_, (String, String, String, String, Option<String>)>(
        "SELECT request_id, request_date, preferred_start, preferred_end, preferred_store_id FROM shift_requests WHERE staff_id = 'S-INTERVAL-ROUNDTRIP' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("primary interval should be persisted");
    let children = sqlx::query_as::<_, (i64, String, String, Option<String>)>(
        "SELECT ordinal, preferred_start, preferred_end, preferred_store_id FROM shift_request_intervals WHERE request_id = ? ORDER BY ordinal",
    )
    .bind(&parent.0)
    .fetch_all(&pool)
    .await
    .expect("additional intervals should be persisted");

    remove_test_database(pool, path).await;

    assert_eq!(save_status, StatusCode::OK);
    assert_eq!(save_body, json!({"ok":true,"count":1}));
    assert_eq!(read_status, StatusCode::OK);
    assert_eq!(parent.1, "2026-11-12");
    assert_eq!(parent.2, "09:00");
    assert_eq!(parent.3, "12:00");
    assert_eq!(parent.4.as_deref(), Some("ST-ROUND-A"));
    assert_eq!(
        children,
        vec![
            (
                1,
                "13:00".to_owned(),
                "15:00".to_owned(),
                Some("ST-ROUND-B".to_owned())
            ),
            (
                2,
                "15:00".to_owned(),
                "17:00".to_owned(),
                Some("ST-ROUND-A".to_owned())
            )
        ]
    );
    let requests = read_body
        .as_array()
        .expect("read response should be an array");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["requestId"], parent.0);
    assert_eq!(requests[0]["date"], "2026-11-12");
    assert_eq!(requests[0]["preferredStoreId"], "ST-ROUND-A");
    assert_eq!(requests[0]["preferredStoreName"], "Roundtrip Store A");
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
        "ST-ROUND-B"
    );
    assert_eq!(
        requests[0]["additionalIntervals"][0]["preferredStoreName"],
        "Roundtrip Store B"
    );
    assert_eq!(requests[0]["additionalIntervals"][1]["ordinal"], 2);
    assert_eq!(
        requests[0]["additionalIntervals"][1]["preferredStart"],
        "15:00"
    );
    assert_eq!(
        requests[0]["additionalIntervals"][1]["preferredStoreId"],
        "ST-ROUND-A"
    );
    assert_eq!(
        requests[0]["additionalIntervals"][1]["preferredStoreName"],
        "Roundtrip Store A"
    );
}

#[tokio::test]
async fn staff_shift_request_get_returns_preferred_store_for_null_and_specific_requests() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-READ', 'Read Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test staff should be inserted");
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-READ-A', 'Read Store A', 'Asia/Tokyo', 'active'), ('ST-READ-B', 'Read Store B', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("active stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-READ', 'ST-READ-A'), ('S-READ', 'ST-READ-B')",
    )
    .execute(&pool)
    .await
    .expect("staff memberships should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('R-NULL', 'S-READ', '2026-11', '2026-11-05', '09:00', '17:00', 'any store', NULL), ('R-SPECIFIC', 'S-READ', '2026-11', '2026-11-06', '10:00', '18:00', 'store B', 'ST-READ-B')",
    )
    .execute(&pool)
    .await
    .expect("shift requests should be inserted");

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-READ")
            .await
            .expect("staff should receive a session"),
    };
    let response = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/staff/S-READ/shift-requests/2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body should be readable")
        .to_bytes();
    let requests: Value = serde_json::from_slice(&body).expect("response should be JSON");

    remove_test_database(pool, path).await;

    assert_eq!(status, StatusCode::OK);
    let requests = requests.as_array().expect("response should be an array");
    assert_eq!(requests.len(), 2);
    let null_request = requests
        .iter()
        .find(|request| request["requestId"] == "R-NULL")
        .expect("NULL preference request should be returned");
    assert!(null_request.get("preferredStoreId").is_some());
    assert!(null_request["preferredStoreId"].is_null());
    let specific_request = requests
        .iter()
        .find(|request| request["requestId"] == "R-SPECIFIC")
        .expect("specific preference request should be returned");
    assert_eq!(specific_request["preferredStoreId"], "ST-READ-B");
}

#[tokio::test]
async fn monthly_shift_requests_reject_invalid_preferred_stores_without_mutation() {
    type ShiftRequestSnapshot = (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
    );

    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-TARGET', 'Target Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("target staff should be inserted");
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-OWNED', 'Owned Store', 'Asia/Tokyo', 'active'), ('ST-FOREIGN', 'Foreign Store', 'Asia/Tokyo', 'active'), ('ST-INACTIVE', 'Inactive Store', 'Asia/Tokyo', 'inactive')",
    )
    .execute(&pool)
    .await
    .expect("test stores should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TARGET', 'ST-OWNED'), ('S-TARGET', 'ST-INACTIVE')",
    )
    .execute(&pool)
    .await
    .expect("target memberships should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-OLD', 'S-TARGET', '2026-11', '2026-11-02', '09:00', '17:00', 'old request')",
    )
    .execute(&pool)
    .await
    .expect("prior request should be inserted");

    let original_rows: Vec<ShiftRequestSnapshot> = sqlx::query_as(
        "SELECT request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at, preferred_store_id FROM shift_requests WHERE staff_id = 'S-TARGET' AND target_month = '2026-11' ORDER BY request_date",
    )
    .fetch_all(&pool)
    .await
    .expect("original request should be readable");
    let mut observations = Vec::new();
    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-TARGET")
            .await
            .expect("target staff should receive a session"),
    };

    for store_id in ["ST-FOREIGN", "ST-INACTIVE"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/admin/staff/S-TARGET/shift-requests/2026-11")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"entries":[{
                            "date":"2026-11-05",
                            "preferredStart":"10:00",
                            "preferredEnd":"18:00",
                            "preferredStoreId":store_id,
                            "note":"new request"
                        }]})
                        .to_string(),
                    ))
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        let status = response.status();
        let rows: Vec<ShiftRequestSnapshot> = sqlx::query_as(
            "SELECT request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at, preferred_store_id FROM shift_requests WHERE staff_id = 'S-TARGET' AND target_month = '2026-11' ORDER BY request_date",
        )
        .fetch_all(&pool)
        .await
        .expect("request rows should remain queryable");
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE action = 'shift_request.proxy_replace' AND target_staff_id = 'S-TARGET' AND target_month = '2026-11'",
        )
        .fetch_one(&pool)
        .await
        .expect("proxy audit count should be readable");
        observations.push((store_id, status, rows, audit_count));
    }

    let staff_response = staff_app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-TARGET/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[{
                        "date":"2026-11-06",
                        "preferredStoreId":"ST-FOREIGN"
                    }]})
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let staff_status = staff_response.status();
    let staff_rows: Vec<ShiftRequestSnapshot> = sqlx::query_as(
        "SELECT request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at, preferred_store_id FROM shift_requests WHERE staff_id = 'S-TARGET' AND target_month = '2026-11' ORDER BY request_date",
    )
    .fetch_all(&pool)
    .await
    .expect("request rows should remain queryable after staff rejection");
    let staff_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'shift_request.proxy_replace' AND target_staff_id = 'S-TARGET' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("proxy audit count should remain readable after staff rejection");

    let valid_response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/staff/S-TARGET/shift-requests/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[{
                        "date":"2026-11-05",
                        "preferredStart":"10:00",
                        "preferredEnd":"18:00",
                        "preferredStoreId":"ST-OWNED",
                        "note":"valid request"
                    }]})
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let valid_status = valid_response.status();
    let valid_rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT request_date, preferred_store_id FROM shift_requests WHERE staff_id = 'S-TARGET' AND target_month = '2026-11' ORDER BY request_date",
    )
    .fetch_all(&pool)
    .await
    .expect("valid preferred store should be readable");
    let valid_audit_after: String = sqlx::query_scalar(
        "SELECT after_json FROM audit_log WHERE action = 'shift_request.proxy_replace' AND target_staff_id = 'S-TARGET' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("valid proxy replacement should include an audit snapshot");
    let valid_audit_after: Value =
        serde_json::from_str(&valid_audit_after).expect("audit snapshot should be JSON");

    remove_test_database(pool, path).await;

    for (store_id, status, rows, audit_count) in observations {
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "preferred store {store_id} must be rejected"
        );
        assert_eq!(
            rows, original_rows,
            "rejecting preferred store {store_id} must preserve all prior requests"
        );
        assert_eq!(
            audit_count, 0,
            "rejecting preferred store {store_id} must not add an audit row"
        );
    }
    assert_eq!(staff_status, StatusCode::BAD_REQUEST);
    assert_eq!(staff_rows, original_rows);
    assert_eq!(staff_audit_count, 0);
    assert_eq!(valid_status, StatusCode::OK);
    assert_eq!(
        valid_rows,
        vec![("2026-11-05".to_owned(), Some("ST-OWNED".to_owned()))]
    );
    assert_eq!(valid_audit_after[0]["preferredStoreId"], "ST-OWNED");
}

#[tokio::test]
async fn monthly_shift_requests_replace_only_one_shared_staff_month() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Shared Staff', 'staff', 'active', '2024-01-01'), ('S-002', 'Other Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff rows should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-1', 'S-001', '2025-03', '2025-03-01', '09:00', '17:00', 'old'), ('R-2', 'S-001', '2025-04', '2025-04-01', '10:00', '18:00', 'other month'), ('R-3', 'S-002', '2025-03', '2025-03-02', '11:00', '19:00', 'other staff')",
    )
    .execute(&pool)
    .await
    .expect("existing requests should be inserted");

    let replace_request = Request::builder()
        .method("PUT")
        .uri("/api/staff/S-001/shift-requests/2025-03")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "entries":[
                    {"date":"2025-03-05","preferredStart":"09:30","preferredEnd":"17:30","note":"updated"},
                    {"date":"2025-03-10","preferredStart":"","preferredEnd":"","note":"unavailable"}
                ]
            })
            .to_string(),
        ))
        .expect("request is valid");
    let replaced = app
        .clone()
        .oneshot(replace_request)
        .await
        .expect("router responds");
    assert_eq!(replaced.status(), StatusCode::OK);
    let body = replaced
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({"ok":true,"count":2})
    );

    let list_request = Request::builder()
        .uri("/api/staff/S-001/shift-requests/2025-03")
        .body(Body::empty())
        .expect("request is valid");
    let listed = app
        .clone()
        .oneshot(list_request)
        .await
        .expect("router responds");
    let body = listed
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let requests: Value = serde_json::from_slice(&body).unwrap();
    let requests = requests.as_array().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["staffId"], "S-001");
    assert_eq!(requests[0]["targetMonth"], "2025-03");
    assert_eq!(requests[0]["date"], "2025-03-05");
    assert_eq!(requests[0]["preferredStart"], "09:30");
    assert_eq!(requests[0]["preferredEnd"], "17:30");
    assert_eq!(requests[0]["note"], "updated");
    assert!(requests[0]["requestId"].as_str().unwrap().starts_with('R'));
    assert_eq!(requests[1]["date"], "2025-03-10");
    assert_eq!(requests[1]["preferredStart"], "");
    assert_eq!(requests[1]["preferredEnd"], "");
    assert_eq!(requests[1]["note"], "unavailable");

    let other_month_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shift_requests WHERE staff_id = 'S-001' AND target_month = '2025-04'",
    )
    .fetch_one(&pool)
    .await
    .expect("other month count query should succeed");
    let other_staff_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shift_requests WHERE staff_id = 'S-002' AND target_month = '2025-03'",
    )
    .fetch_one(&pool)
    .await
    .expect("other staff count query should succeed");
    assert_eq!(other_month_count, 1);
    assert_eq!(other_staff_count, 1);

    let clear_request = Request::builder()
        .method("PUT")
        .uri("/api/staff/S-001/shift-requests/2025-03")
        .header("content-type", "application/json")
        .body(Body::from(json!({"entries":[]}).to_string()))
        .expect("request is valid");
    let cleared = app.oneshot(clear_request).await.expect("router responds");
    assert_eq!(cleared.status(), StatusCode::OK);
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shift_requests WHERE staff_id = 'S-001' AND target_month = '2025-03'",
    )
    .fetch_one(&pool)
    .await
    .expect("remaining count query should succeed");
    assert_eq!(remaining, 0);
    let proxy_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE actor_staff_id = 'S-TEST-ADMIN' AND target_staff_id = 'S-001' AND target_month = '2025-03' AND action = 'shift_request.proxy_replace'",
    )
    .fetch_one(&pool)
    .await
    .expect("legacy admin proxy writes should also be audited");
    assert_eq!(proxy_audit_count, 2);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn monthly_shift_requests_reject_invalid_months_entries_and_missing_staff() {
    let (app, pool, path) = test_app().await;
    let missing_staff_request = Request::builder()
        .uri("/api/staff/MISSING/shift-requests/2025-03")
        .body(Body::empty())
        .expect("request is valid");
    let missing_staff = app
        .clone()
        .oneshot(missing_staff_request)
        .await
        .expect("router responds");
    assert_eq!(missing_staff.status(), StatusCode::NOT_FOUND);

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff row should be inserted");

    let invalid_requests = [
        ("not-a-month", json!({"entries":[]})),
        (
            "2025-03",
            json!({"entries":[{"date":"2025-04-01","preferredStart":"09:00","preferredEnd":"17:00"}]}),
        ),
        (
            "2025-03",
            json!({"entries":[{"date":"2025-03-01","preferredStart":"25:00","preferredEnd":"17:00"}]}),
        ),
        (
            "2025-03",
            json!({"entries":[{"date":"2025-03-01"},{"date":"2025-03-01"}]}),
        ),
    ];
    for (month, payload) in invalid_requests {
        let request = Request::builder()
            .method("PUT")
            .uri(format!("/api/staff/S-001/shift-requests/{month}"))
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .expect("request is valid");
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn team_shift_request_view_respects_visibility_and_omits_private_fields() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('S-1', 'Visible Staff', 'staff', 'active', '2024-01-01', ''), ('S-2', 'Admin Only Admin', 'admin', 'active', '2024-01-01', 'admin_only'), ('S-3', 'Hidden', 'staff', 'active', '2024-01-01', 'none'), ('S-4', 'Inactive', 'staff', 'inactive', '2024-01-01', ''), ('S-5', 'Partial Request', 'staff', 'active', '2024-01-01', ''), ('S-6', 'Admin Only Staff', 'staff', 'active', '2024-01-01', 'admin_only')",
    )
    .execute(&pool)
    .await
    .expect("staff rows should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-1', 'S-1', '2025-03', '2025-03-01', '09:00', '17:00', 'private note'), ('R-2', 'S-2', '2025-03', '2025-03-02', '10:00', '18:00', 'hidden'), ('R-3', 'S-3', '2025-03', '2025-03-03', '11:00', '19:00', 'hidden'), ('R-4', 'S-4', '2025-03', '2025-03-04', '12:00', '20:00', 'inactive'), ('R-5', 'S-5', '2025-03', '2025-03-05', '13:00', '', 'partial'), ('R-6', 'S-6', '2025-03', '2025-03-06', '14:00', '18:00', 'admin only')",
    )
    .execute(&pool)
    .await
    .expect("shift requests should be inserted");

    let request = Request::builder()
        .uri("/api/shift-requests/2025-03")
        .body(Body::empty())
        .expect("request is valid");
    let response = app.clone().oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let requests: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(requests.as_array().unwrap().len(), 3);
    assert_eq!(requests[0]["requestId"], "R-1");
    assert_eq!(requests[0]["staffId"], "S-1");
    assert_eq!(requests[0]["staffName"], "Visible Staff");
    assert_eq!(requests[0]["targetMonth"], "2025-03");
    assert_eq!(requests[0]["date"], "2025-03-01");
    assert_eq!(requests[0]["preferredStart"], "09:00");
    assert_eq!(requests[0]["preferredEnd"], "17:00");
    assert_eq!(requests[0]["visibility"], "public");
    assert!(requests[0]["submittedAt"].as_str().is_some());
    assert!(requests[0].get("note").is_none());
    assert!(requests[0].get("email").is_none());
    assert!(requests[0].get("transportCost").is_none());
    assert_eq!(requests[1]["requestId"], "R-2");
    assert_eq!(requests[1]["visibility"], "admin_only");
    assert!(requests[1].get("note").is_none());
    assert_eq!(requests[2]["requestId"], "R-6");
    assert_eq!(requests[2]["staffId"], "S-6");
    assert_eq!(requests[2]["visibility"], "admin_only");
    assert!(requests[2].get("note").is_none());

    let staff_session = create_session(&pool, "S-1")
        .await
        .expect("visible staff should receive a session");
    let staff_app = TestApp {
        router: app.router.clone(),
        session: staff_session,
    };
    let staff_response = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/shift-requests/2025-03")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(staff_response.status(), StatusCode::OK);
    let staff_body = staff_response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let staff_requests: Value = serde_json::from_slice(&staff_body).unwrap();
    assert_eq!(staff_requests.as_array().unwrap().len(), 1);
    assert_eq!(staff_requests[0]["requestId"], "R-1");
    assert_eq!(staff_requests[0]["visibility"], "public");

    let unauthenticated_response = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/shift-requests/2025-03")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(unauthenticated_response.status(), StatusCode::UNAUTHORIZED);

    let invalid_month_request = Request::builder()
        .uri("/api/shift-requests/2025-13")
        .body(Body::empty())
        .expect("request is valid");
    let invalid_month = app
        .oneshot(invalid_month_request)
        .await
        .expect("router responds");
    assert_eq!(invalid_month.status(), StatusCode::BAD_REQUEST);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn monthly_confirmed_shift_save_creates_cells_and_cancels_omitted_cells() {
    // Arrange
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-ACTIVE', 'ST-01', 'S-001', '2025-03-03', '09:00', '17:00', 'confirmed'), ('SH-CANCELLED', 'ST-01', 'S-002', '2025-03-04', '10:00', '18:00', 'cancelled')",
    )
    .execute(&pool)
    .await
    .expect("existing confirmed and cancelled shifts should be inserted");

    // Act
    let saved = app
        .clone()
        .oneshot(monthly_confirmed_shift_save_request(json!({
            "staffIds": ["S-001", "S-002"],
            "shifts": [
                {"staffId":"S-001", "date":"2025-03-01", "startTime":"09:00", "endTime":"17:00"},
                {"staffId":"S-002", "date":"2025-03-02", "startTime":"10:00", "endTime":"18:00"}
            ]
        })))
        .await
        .expect("router responds");

    // Assert
    assert_eq!(saved.status(), StatusCode::OK);
    let body = saved
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let saved_shifts: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(saved_shifts.as_array().unwrap().len(), 2);
    assert!(
        saved_shifts
            .as_array()
            .unwrap()
            .iter()
            .all(|shift| shift["status"] == "confirmed")
    );
    let statuses: Vec<(String, String)> = sqlx::query_as(
        "SELECT shift_id, status FROM confirmed_shifts WHERE store_id = 'ST-01' AND shift_date LIKE '2025-03-%' ORDER BY shift_id",
    )
    .fetch_all(&pool)
    .await
    .expect("all month rows should remain available");
    assert_eq!(statuses.len(), 4);
    assert!(statuses.contains(&("SH-ACTIVE".to_owned(), "cancelled".to_owned())));
    assert!(statuses.contains(&("SH-CANCELLED".to_owned(), "cancelled".to_owned())));
    let cancel_history: String =
        sqlx::query_scalar("SELECT action FROM audit_log WHERE entity_id = 'SH-ACTIVE'")
            .fetch_one(&pool)
            .await
            .expect("cancellation should be recorded in audit history");
    assert_eq!(cancel_history, "shift.cancel");

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn monthly_confirmed_shift_save_rolls_back_rows_and_audit_on_late_conflict() {
    // Arrange
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-ACTIVE', 'ST-01', 'S-001', '2025-03-03', '09:00', '17:00', 'confirmed'), ('SH-OMITTED', 'ST-01', 'S-001', '2025-03-07', '09:00', '17:00', 'confirmed'), ('SH-CANCELLED', 'ST-01', 'S-002', '2025-03-04', '10:00', '18:00', 'cancelled')",
    )
    .execute(&pool)
    .await
    .expect("conflicting active and cancelled shifts should be inserted");
    let before_rows = monthly_confirmed_shift_state(&pool).await;
    let before_audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .expect("audit count should be readable before failed save");

    // Act
    let rejected = app
        .clone()
        .oneshot(monthly_confirmed_shift_save_request(json!({
            "staffIds": ["S-001", "S-002"],
            "shifts": [
                {"staffId":"S-001", "date":"2025-03-05", "startTime":"09:00", "endTime":"17:00"},
                {"shiftId":"SH-ACTIVE", "staffId":"S-002", "date":"2025-03-04", "startTime":"09:00", "endTime":"17:00"}
            ]
        })))
        .await
        .expect("router responds");

    // Assert
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    let after_rows = monthly_confirmed_shift_state(&pool).await;
    assert_eq!(
        after_rows, before_rows,
        "failed month save must roll back every write"
    );
    let after_audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .expect("audit count should be readable after failed save");
    assert_eq!(after_audit_count, before_audit_count);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn monthly_confirmed_shift_save_rejects_cross_store_overlap_atomically() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let existing = Request::builder()
        .method("POST")
        .uri("/api/stores/ST-01/shifts")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "date":"2025-03-01",
                "startTime":"09:00",
                "endTime":"12:00"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let existing = app
        .clone()
        .oneshot(existing)
        .await
        .expect("router responds");
    assert_eq!(existing.status(), StatusCode::CREATED);

    let before_rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT store_id, shift_date, start_time, end_time, status FROM confirmed_shifts WHERE staff_id = 'S-001' ORDER BY store_id, shift_date",
    )
    .fetch_all(&pool)
    .await
    .expect("shift rows should be queryable before monthly save");
    let before_audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be queryable before monthly save");

    let monthly_save = Request::builder()
        .method("PUT")
        .uri("/api/admin/stores/ST-02/shifts/2025-03")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffIds":["S-001"],
                "shifts":[
                    {"staffId":"S-001", "date":"2025-03-02", "startTime":"09:00", "endTime":"12:00"},
                    {"staffId":"S-001", "date":"2025-03-01", "startTime":"11:00", "endTime":"14:00"}
                ]
            })
            .to_string(),
        ))
        .expect("request is valid");
    let response = app
        .clone()
        .oneshot(monthly_save)
        .await
        .expect("router responds");
    let save_status = response.status();

    let after_rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT store_id, shift_date, start_time, end_time, status FROM confirmed_shifts WHERE staff_id = 'S-001' ORDER BY store_id, shift_date",
    )
    .fetch_all(&pool)
    .await
    .expect("shift rows should be queryable after monthly save");
    let after_audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be queryable after monthly save");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (save_status, after_rows, after_audit_count),
        (StatusCode::CONFLICT, before_rows, before_audit_count),
        "a conflicting monthly save must fail and roll back every shift and audit write"
    );
}

#[tokio::test]
async fn monthly_confirmed_shift_save_conflict_reports_conflicting_staff_date_and_store() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let st1_save = Request::builder()
        .method("PUT")
        .uri("/api/admin/stores/ST-01/shifts/2025-03")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffIds": ["S-001"],
                "shifts": [
                    {"staffId":"S-001", "date":"2025-03-01", "startTime":"08:00", "endTime":"14:00"}
                ]
            })
            .to_string(),
        ))
        .expect("request is valid");
    let st1_res = app
        .clone()
        .oneshot(st1_save)
        .await
        .expect("router responds");
    assert_eq!(st1_res.status(), StatusCode::OK);

    let st2_save = Request::builder()
        .method("PUT")
        .uri("/api/admin/stores/ST-02/shifts/2025-03")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffIds": ["S-001"],
                "shifts": [
                    {"staffId":"S-001", "date":"2025-03-01", "startTime":"10:00", "endTime":"15:00"}
                ]
            })
            .to_string(),
        ))
        .expect("request is valid");
    let st2_res = app
        .clone()
        .oneshot(st2_save)
        .await
        .expect("router responds");
    let status = st2_res.status();
    let body_bytes = st2_res
        .into_body()
        .collect()
        .await
        .expect("body readable")
        .to_bytes();
    let body = String::from_utf8_lossy(&body_bytes).to_string();

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body.contains("2025-03-01") && body.contains("ST-01") && body.contains("08:00"),
        "conflict response should identify conflicting date, store, and time, got: {body}"
    );
}

#[tokio::test]
async fn monthly_confirmed_shift_save_rejects_overlapping_batch_entries_atomically() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let response = app
        .clone()
        .oneshot(monthly_confirmed_shift_save_request(json!({
            "staffIds": ["S-001"],
            "shifts": [
                {"staffId":"S-001", "date":"2025-03-01", "startTime":"23:00", "endTime":"02:00"},
                {"staffId":"S-001", "date":"2025-03-02", "startTime":"01:00", "endTime":"04:00"}
            ]
        })))
        .await
        .expect("router responds");
    let response_status = response.status();
    let shift_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .expect("shift count should be queryable");
    let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .expect("audit count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (response_status, shift_count, audit_count),
        (StatusCode::CONFLICT, 0, 0),
        "overlapping overnight entries in one monthly request must roll back all rows and audits"
    );
}

#[tokio::test]
async fn monthly_confirmed_shift_save_excludes_replaced_row_from_overlap_check() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-REPLACE', 'ST-01', 'S-001', '2025-03-03', '09:00', '12:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("existing shift should be inserted");

    let response = app
        .clone()
        .oneshot(monthly_confirmed_shift_save_request(json!({
            "staffIds": ["S-001"],
            "shifts": [
                {"staffId":"S-001", "date":"2025-03-03", "startTime":"10:00", "endTime":"13:00"}
            ]
        })))
        .await
        .expect("router responds");
    let response_status = response.status();
    let shifts: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT shift_id, start_time, end_time, status FROM confirmed_shifts WHERE store_id = 'ST-01' AND staff_id = 'S-001' AND shift_date = '2025-03-03'",
    )
    .fetch_all(&pool)
    .await
    .expect("updated shift should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (response_status, shifts),
        (
            StatusCode::OK,
            vec![(
                "SH-REPLACE".to_owned(),
                "10:00".to_owned(),
                "13:00".to_owned(),
                "confirmed".to_owned(),
            )]
        ),
        "a row replaced by the monthly request must not conflict with its new interval"
    );
}

#[tokio::test]
async fn monthly_confirmed_shift_save_restores_cancelled_slot_and_keeps_history() {
    // Arrange
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-ACTIVE', 'ST-01', 'S-001', '2025-03-03', '09:00', '17:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("existing shift should be inserted");

    // Act: empty the cell and retain its cancellation event.
    let cancelled = app
        .clone()
        .oneshot(monthly_confirmed_shift_save_request(json!({
            "staffIds": ["S-001"],
            "shifts": []
        })))
        .await
        .expect("router responds");
    assert_eq!(cancelled.status(), StatusCode::OK);
    let cancelled_state: String =
        sqlx::query_scalar("SELECT status FROM confirmed_shifts WHERE shift_id = 'SH-ACTIVE'")
            .fetch_one(&pool)
            .await
            .expect("cancelled row should remain stored");
    assert_eq!(cancelled_state, "cancelled");

    // Act: schedule the same staff/date again without sending the old shift ID.
    let restored = app
        .oneshot(monthly_confirmed_shift_save_request(json!({
            "staffIds": ["S-001"],
            "shifts": [
                {"staffId":"S-001", "date":"2025-03-03", "startTime":"10:00", "endTime":"18:00"}
            ]
        })))
        .await
        .expect("router responds");

    // Assert
    assert_eq!(restored.status(), StatusCode::OK);
    let restored_row: (String, String) = sqlx::query_as(
        "SELECT shift_id, status FROM confirmed_shifts WHERE shift_id = 'SH-ACTIVE'",
    )
    .fetch_one(&pool)
    .await
    .expect("the prior slot should be reusable after cancellation");
    assert_eq!(
        restored_row,
        ("SH-ACTIVE".to_owned(), "confirmed".to_owned())
    );
    let history: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE entity_id = 'SH-ACTIVE' ORDER BY created_at, action",
    )
    .fetch_all(&pool)
    .await
    .expect("cancel and restore history should be retained");
    assert!(history.contains(&"shift.cancel".to_owned()));
    assert!(history.contains(&"shift.restore".to_owned()));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn monthly_confirmed_shift_save_is_admin_only() {
    // Arrange
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    let staff_session = create_session(&pool, "S-001")
        .await
        .expect("staff should receive a session");
    let staff_app = TestApp {
        router: app.router.clone(),
        session: staff_session,
    };
    // Act
    let forbidden = staff_app
        .oneshot(monthly_confirmed_shift_save_request(json!({
            "staffIds": [],
            "shifts": []
        })))
        .await
        .expect("router responds");

    // Assert
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_headcount_rule_api_saves_and_lists_store_specific_weekday_bands() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let save = Request::builder()
        .method("PUT")
        .uri("/api/admin/stores/ST-01/headcount-rules/2/09%3A00")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"endTime":"12:00","requiredCount":2}).to_string(),
        ))
        .expect("request is valid");
    let saved = app.clone().oneshot(save).await.expect("router responds");
    assert_eq!(saved.status(), StatusCode::OK);
    let body = saved
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let rule: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(rule["storeId"], "ST-01");
    assert_eq!(rule["weekday"], 2);
    assert_eq!(rule["startTime"], "09:00");
    assert_eq!(rule["endTime"], "12:00");
    assert_eq!(rule["requiredCount"], 2);

    let listed = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/headcount-rules")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(listed.status(), StatusCode::OK);
    let body = listed
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let rules: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(rules.as_array().unwrap().len(), 1);
    assert_eq!(rules[0], rule);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_headcount_rule_api_validates_overlap_and_admin_access() {
    let (admin_app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: create_session(&pool, "S-001")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/headcount-rules")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    for (uri, body) in [
        (
            "/api/admin/stores/ST-01/headcount-rules/7/09:00",
            json!({"endTime":"12:00","requiredCount":2}),
        ),
        (
            "/api/admin/stores/ST-01/headcount-rules/2/24:00",
            json!({"endTime":"25:00","requiredCount":2}),
        ),
        (
            "/api/admin/stores/ST-01/headcount-rules/2/09%3A00",
            json!({"endTime":"08:00","requiredCount":2}),
        ),
        (
            "/api/admin/stores/ST-01/headcount-rules/2/09%3A00",
            json!({"endTime":"12:00","requiredCount":0}),
        ),
    ] {
        let response = admin_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
    }

    let first = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/stores/ST-01/headcount-rules/2/09%3A00")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"endTime":"12:00","requiredCount":2}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(first.status(), StatusCode::OK);

    let overlapping = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/stores/ST-01/headcount-rules/2/11:30")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"endTime":"13:00","requiredCount":1}).to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(overlapping.status(), StatusCode::CONFLICT);

    let delete = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/admin/stores/ST-01/headcount-rules/2/09%3A00")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(delete.status(), StatusCode::NO_CONTENT);

    let missing_delete = admin_app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/admin/stores/ST-01/headcount-rules/2/09%3A00")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(missing_delete.status(), StatusCode::NOT_FOUND);

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE entity_type = 'headcount' ORDER BY rowid",
    )
    .fetch_all(&pool)
    .await
    .expect("headcount rule audit events should be queryable");
    assert_eq!(actions, ["headcount.rule.create", "headcount.rule.delete"]);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn headcount_template_api_can_save_list_and_apply_a_store_template() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO headcount_rules (store_id, weekday, start_time, end_time, required_count) VALUES ('ST-01', 1, '09:00', '12:00', 2), ('ST-01', 2, '09:00', '12:00', 2), ('ST-01', 3, '09:00', '12:00', 2), ('ST-01', 4, '09:00', '12:00', 2), ('ST-01', 5, '09:00', '12:00', 2), ('ST-02', 1, '09:00', '12:00', 4)",
    )
    .execute(&pool)
    .await
    .expect("weekly headcount rules should be seeded");

    let saved = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/ST-01/headcount-templates")
                .header("content-type", "application/json")
                .body(Body::from(json!({"name":"平日午前"}).to_string()))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(saved.status(), StatusCode::CREATED);
    let body = saved
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let template: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(template["storeId"], "ST-01");
    assert_eq!(template["name"], "平日午前");
    assert_eq!(template["ruleCount"], 5);
    let template_id = template["templateId"].as_str().unwrap();

    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/headcount-templates")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(listed.status(), StatusCode::OK);
    let body = listed
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let templates: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(templates.as_array().unwrap().len(), 1);

    let applied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!(
                    "/api/admin/stores/ST-01/headcount-templates/{template_id}/apply/2026-12"
                ))
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(applied.status(), StatusCode::OK);
    let body = applied
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let result: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(result["storeId"], "ST-01");
    assert_eq!(result["targetMonth"], "2026-12");
    assert_eq!(result["count"], 23);

    let month_rules = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/headcount-months/2026-12")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(month_rules.status(), StatusCode::OK);
    let body = month_rules
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let month_rules: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(month_rules.as_array().unwrap().len(), 23);
    assert!(
        month_rules
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["storeId"] == "ST-01" && rule["requiredCount"] == 2)
    );

    let duplicate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/ST-01/headcount-templates")
                .header("content-type", "application/json")
                .body(Body::from(json!({"name":"平日午前"}).to_string()))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);

    let invalid_name = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/ST-01/headcount-templates")
                .header("content-type", "application/json")
                .body(Body::from(json!({"name":"   "}).to_string()))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(invalid_name.status(), StatusCode::BAD_REQUEST);

    let missing_template = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/stores/ST-01/headcount-templates/MISSING/apply/2026-12")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(missing_template.status(), StatusCode::NOT_FOUND);

    let invalid_month = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/headcount-months/2026-13")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(invalid_month.status(), StatusCode::BAD_REQUEST);

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-001")
            .await
            .expect("staff should receive a session"),
    };
    let staff_denied = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/headcount-templates")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(staff_denied.status(), StatusCode::FORBIDDEN);

    let deleted = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "/api/admin/stores/ST-01/headcount-templates/{template_id}"
                ))
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let retained_monthly_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM monthly_headcount_rules WHERE store_id = 'ST-01' AND shift_date BETWEEN '2026-12-01' AND '2026-12-31' AND source_template_id IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("applied monthly rules should remain after the source template is deleted");
    assert_eq!(retained_monthly_count, 23);

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE entity_type = 'headcount' ORDER BY rowid",
    )
    .fetch_all(&pool)
    .await
    .expect("headcount template audit events should be queryable");
    assert_eq!(
        actions,
        [
            "headcount.template.create",
            "headcount.template.apply",
            "headcount.template.delete"
        ]
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shifts_can_be_created_edited_cancelled_and_restored_per_store() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let create = Request::builder()
        .method("POST")
        .uri("/api/stores/ST-01/shifts")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "date":"2025-03-01",
                "startTime":"09:00",
                "endTime":"17:00"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let created = app.clone().oneshot(create).await.expect("router responds");
    assert_eq!(created.status(), StatusCode::CREATED);
    let body = created
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let shift: Value = serde_json::from_slice(&body).unwrap();
    let shift_id = shift["shiftId"].as_str().unwrap().to_owned();
    assert!(shift_id.starts_with("SH"));
    assert_eq!(shift["storeId"], "ST-01");
    assert_eq!(shift["staffId"], "S-001");
    assert_eq!(shift["date"], "2025-03-01");
    assert_eq!(shift["status"], "confirmed");

    let update = Request::builder()
        .method("PUT")
        .uri(format!("/api/stores/ST-01/shifts/{shift_id}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-002",
                "date":"2025-03-02",
                "startTime":"10:00",
                "endTime":"18:00"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let updated = app.clone().oneshot(update).await.expect("router responds");
    assert_eq!(updated.status(), StatusCode::OK);
    let body = updated
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let shift: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(shift["staffId"], "S-002");
    assert_eq!(shift["date"], "2025-03-02");
    assert_eq!(shift["status"], "confirmed");

    let cancel = Request::builder()
        .method("DELETE")
        .uri(format!("/api/stores/ST-01/shifts/{shift_id}"))
        .body(Body::empty())
        .expect("request is valid");
    let cancelled = app.clone().oneshot(cancel).await.expect("router responds");
    assert_eq!(cancelled.status(), StatusCode::OK);
    let body = cancelled
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let shift: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(shift["status"], "cancelled");

    let restore = Request::builder()
        .method("PUT")
        .uri(format!("/api/stores/ST-01/shifts/{shift_id}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-002",
                "date":"2025-03-02",
                "startTime":"10:00",
                "endTime":"18:00"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let restored = app.clone().oneshot(restore).await.expect("router responds");
    assert_eq!(restored.status(), StatusCode::OK);
    let body = restored
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["status"],
        "confirmed"
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_api_enforces_store_membership_validation_and_unique_slots() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let create_shift = |store: &str, staff: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/stores/{store}/shifts"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":staff,
                    "date":"2025-03-01",
                    "startTime":"09:00",
                    "endTime":"17:00"
                })
                .to_string(),
            ))
            .expect("request is valid")
    };

    let first = app
        .clone()
        .oneshot(create_shift("ST-01", "S-001"))
        .await
        .expect("router responds");
    assert_eq!(first.status(), StatusCode::CREATED);
    let body = first
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let first_shift: Value = serde_json::from_slice(&body).unwrap();
    let shift_id = first_shift["shiftId"].as_str().unwrap();

    let same_staff_different_store = app
        .clone()
        .oneshot(create_shift("ST-02", "S-001"))
        .await
        .expect("router responds");
    assert_eq!(
        same_staff_different_store.status(),
        StatusCode::CONFLICT,
        "the same staff member cannot hold overlapping shifts across stores"
    );

    let duplicate = app
        .clone()
        .oneshot(create_shift("ST-01", "S-001"))
        .await
        .expect("router responds");
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);

    let not_member = app
        .clone()
        .oneshot(create_shift("ST-02", "S-002"))
        .await
        .expect("router responds");
    assert_eq!(not_member.status(), StatusCode::NOT_FOUND);

    let missing_store = app
        .clone()
        .oneshot(create_shift("MISSING", "S-001"))
        .await
        .expect("router responds");
    assert_eq!(missing_store.status(), StatusCode::NOT_FOUND);

    let invalid_date = Request::builder()
        .method("POST")
        .uri("/api/stores/ST-01/shifts")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "date":"2025-02-30",
                "startTime":"09:00",
                "endTime":"17:00"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let invalid_date = app
        .clone()
        .oneshot(invalid_date)
        .await
        .expect("router responds");
    assert_eq!(invalid_date.status(), StatusCode::BAD_REQUEST);

    let cross_store_update = Request::builder()
        .method("DELETE")
        .uri(format!("/api/stores/ST-02/shifts/{shift_id}"))
        .body(Body::empty())
        .expect("request is valid");
    let cross_store = app
        .oneshot(cross_store_update)
        .await
        .expect("router responds");
    assert_eq!(cross_store.status(), StatusCode::NOT_FOUND);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_create_allows_preferred_store_mismatch_for_affiliated_store() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('R-CREATE-MISMATCH', 'S-001', '2025-03', '2025-03-08', '09:00', '17:00', '', 'ST-02')",
    )
    .execute(&pool)
    .await
    .expect("specific-store request should be inserted");
    let before_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .expect("shift count should be readable before create");
    let before_audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be readable before create");

    // Creating a shift at ST-01 where staff S-001 has membership, even though preferred store is ST-02
    let accepted = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/stores/ST-01/shifts")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "staffId":"S-001",
                        "date":"2025-03-08",
                        "startTime":"09:00",
                        "endTime":"17:00"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let status = accepted.status();
    let after_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .expect("shift count should be readable after create");
    let after_audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be readable after create");

    // Verify non-affiliated store (ST-NON-EXISTENT) is still rejected
    let rejected_non_member = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/stores/ST-NON-MEMBER/shifts")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "staffId":"S-001",
                        "date":"2025-03-08",
                        "startTime":"09:00",
                        "endTime":"17:00"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");

    remove_test_database(pool, path).await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(after_rows, before_rows + 1);
    assert_eq!(after_audit_count, before_audit_count + 1);
    assert_eq!(rejected_non_member.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn confirmed_shift_update_allows_preferred_store_mismatch_for_affiliated_store() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-UPDATE-MISMATCH', 'ST-01', 'S-001', '2025-03-09', '09:00', '17:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("existing shift should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('R-UPDATE-MISMATCH', 'S-001', '2025-03', '2025-03-09', '09:00', '17:00', '', 'ST-02')",
    )
    .execute(&pool)
    .await
    .expect("specific-store request should be inserted");
    let before_audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be readable before update");

    let accepted = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/stores/ST-01/shifts/SH-UPDATE-MISMATCH")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "staffId":"S-001",
                        "date":"2025-03-09",
                        "startTime":"10:00",
                        "endTime":"18:00"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let status = accepted.status();
    let after_shift: (String, String, String, String) = sqlx::query_as(
        "SELECT store_id, shift_date, start_time, end_time FROM confirmed_shifts WHERE shift_id = 'SH-UPDATE-MISMATCH'",
    )
    .fetch_one(&pool)
    .await
    .expect("existing shift should be readable after update");
    let after_audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be readable after update");

    remove_test_database(pool, path).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        after_shift,
        (
            "ST-01".to_owned(),
            "2025-03-09".to_owned(),
            "10:00".to_owned(),
            "18:00".to_owned()
        )
    );
    assert_eq!(after_audit_count, before_audit_count + 1);
}

#[tokio::test]
async fn monthly_confirmed_shift_save_allows_preferred_store_mismatch_atomically() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-MONTHLY-MISMATCH', 'ST-01', 'S-001', '2025-03-10', '09:00', '17:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("existing shift should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('R-MONTHLY-MISMATCH', 'S-001', '2025-03', '2025-03-12', '09:00', '17:00', '', 'ST-02')",
    )
    .execute(&pool)
    .await
    .expect("specific-store request should be inserted");
    let before_audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be readable before monthly save");

    let accepted = app
        .oneshot(monthly_confirmed_shift_save_request(json!({
            "staffIds": ["S-001", "S-002"],
            "shifts": [
                {"staffId":"S-002", "date":"2025-03-11", "startTime":"09:00", "endTime":"17:00"},
                {"staffId":"S-001", "date":"2025-03-12", "startTime":"09:00", "endTime":"17:00"}
            ]
        })))
        .await
        .expect("router responds");
    let status = accepted.status();
    let after_audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be readable after monthly save");

    let saved_shifts: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT staff_id, shift_date, start_time, end_time FROM confirmed_shifts WHERE store_id = 'ST-01' AND status = 'confirmed' ORDER BY shift_date",
    )
    .fetch_all(&pool)
    .await
    .expect("saved shifts should be queryable");

    remove_test_database(pool, path).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        saved_shifts,
        vec![
            (
                "S-002".to_owned(),
                "2025-03-11".to_owned(),
                "09:00".to_owned(),
                "17:00".to_owned()
            ),
            (
                "S-001".to_owned(),
                "2025-03-12".to_owned(),
                "09:00".to_owned(),
                "17:00".to_owned()
            )
        ]
    );
    assert!(after_audit_count > before_audit_count);
}

#[tokio::test]
async fn confirmed_shift_rejects_when_destination_affiliation_is_removed() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('R-STALE-STORE', 'S-001', '2025-03', '2025-03-13', '09:00', '17:00', '', 'ST-02')",
    )
    .execute(&pool)
    .await
    .expect("specific-store request should be inserted");
    // Remove affiliation from destination store ST-01
    sqlx::query(
        "DELETE FROM staff_store_memberships WHERE staff_id = 'S-001' AND store_id = 'ST-01'",
    )
    .execute(&pool)
    .await
    .expect("test should simulate removal from the destination store");

    let rejected = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/stores/ST-01/shifts")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "staffId":"S-001",
                        "date":"2025-03-13",
                        "startTime":"09:00",
                        "endTime":"17:00"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let status = rejected.status();
    let shift_count: i64 = sqlx::query_scalar("SELECT count(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .expect("shift count should be readable");
    let audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be readable");

    remove_test_database(pool, path).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!((shift_count, audit_count), (0, 0));
}

#[tokio::test]
async fn confirmed_shift_rejects_inactive_destination_affiliation_without_writes() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query("UPDATE stores SET status = 'inactive' WHERE store_id = 'ST-02'")
        .execute(&pool)
        .await
        .expect("test should deactivate the destination store");

    let rejected = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/stores/ST-02/shifts")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "staffId":"S-001",
                        "date":"2025-03-14",
                        "startTime":"09:00",
                        "endTime":"17:00"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let status = rejected.status();
    let body = rejected
        .into_body()
        .collect()
        .await
        .expect("error body is readable")
        .to_bytes();
    let shift_count: i64 = sqlx::query_scalar("SELECT count(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .expect("shift count should be readable");
    let audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be readable");

    remove_test_database(pool, path).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        body.as_ref(),
        b"store, active staff membership, or shift not found"
    );
    assert_eq!((shift_count, audit_count), (0, 0));
}

#[tokio::test]
async fn null_preferred_store_allows_shift_at_any_affiliated_store() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('R-ANY-STORE', 'S-001', '2025-03', '2025-03-07', '09:00', '17:00', 'any affiliated store', NULL)",
    )
    .execute(&pool)
    .await
    .expect("NULL store preference should be seeded");

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/stores/ST-02/shifts")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "staffId":"S-001",
                        "date":"2025-03-07",
                        "startTime":"09:00",
                        "endTime":"17:00"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::CREATED);

    let saved: (String, String) = sqlx::query_as(
        "SELECT store_id, status FROM confirmed_shifts WHERE staff_id = 'S-001' AND shift_date = '2025-03-07'",
    )
    .fetch_one(&pool)
    .await
    .expect("shift should be saved at the affiliated store");
    assert_eq!(saved, ("ST-02".to_owned(), "confirmed".to_owned()));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_api_rejects_overlapping_shifts_across_stores() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let create_shift = |store_id: &str, start_time: &str, end_time: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/stores/{store_id}/shifts"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"S-001",
                    "date":"2025-03-01",
                    "startTime":start_time,
                    "endTime":end_time
                })
                .to_string(),
            ))
            .expect("request is valid")
    };

    let first = app
        .clone()
        .oneshot(create_shift("ST-01", "09:00", "12:00"))
        .await
        .expect("router responds");
    let first_status = first.status();

    let overlapping = app
        .clone()
        .oneshot(create_shift("ST-02", "11:00", "14:00"))
        .await
        .expect("router responds");
    let overlapping_status = overlapping.status();
    let confirmed_shift_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confirmed_shifts WHERE staff_id = 'S-001' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .expect("confirmed shift count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (first_status, overlapping_status, confirmed_shift_count),
        (StatusCode::CREATED, StatusCode::CONFLICT, 1),
        "same-staff shifts with overlapping time ranges across stores must be rejected without persistence"
    );
}

#[tokio::test]
async fn confirmed_shift_api_rejects_overnight_overlap_across_store_date_boundary() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let create_shift = |store_id: &str, date: &str, start_time: &str, end_time: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/stores/{store_id}/shifts"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"S-001",
                    "date":date,
                    "startTime":start_time,
                    "endTime":end_time
                })
                .to_string(),
            ))
            .expect("request is valid")
    };

    let overnight = app
        .clone()
        .oneshot(create_shift("ST-01", "2025-03-01", "23:00", "02:00"))
        .await
        .expect("router responds");
    let overnight_status = overnight.status();

    let next_day = app
        .clone()
        .oneshot(create_shift("ST-02", "2025-03-02", "01:00", "04:00"))
        .await
        .expect("router responds");
    let next_day_status = next_day.status();
    let confirmed_shift_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confirmed_shifts WHERE staff_id = 'S-001' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .expect("confirmed shift count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (overnight_status, next_day_status, confirmed_shift_count),
        (StatusCode::CREATED, StatusCode::CONFLICT, 1),
        "an overnight shift must conflict with a same-staff shift on the following store-local date"
    );
}

#[tokio::test]
async fn confirmed_shift_api_rejects_overlaps_across_store_timezones() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query("UPDATE stores SET timezone = 'America/Los_Angeles' WHERE store_id = 'ST-02'")
        .execute(&pool)
        .await
        .expect("second store timezone should be updated");

    let create_shift = |store_id: &str, date: &str, start_time: &str, end_time: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/stores/{store_id}/shifts"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"S-001",
                    "date":date,
                    "startTime":start_time,
                    "endTime":end_time
                })
                .to_string(),
            ))
            .expect("request is valid")
    };
    let tokyo_shift = app
        .clone()
        .oneshot(create_shift("ST-01", "2025-03-02", "09:00", "12:00"))
        .await
        .expect("router responds");
    let tokyo_status = tokyo_shift.status();
    let los_angeles_shift = app
        .clone()
        .oneshot(create_shift("ST-02", "2025-03-01", "16:00", "19:00"))
        .await
        .expect("router responds");
    let los_angeles_status = los_angeles_shift.status();
    let active_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confirmed_shifts WHERE staff_id = 'S-001' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .expect("active shift count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (tokyo_status, los_angeles_status, active_count),
        (StatusCode::CREATED, StatusCode::CONFLICT, 1),
        "store-local times representing the same UTC interval must conflict"
    );
}

#[tokio::test]
async fn confirmed_shift_api_rejects_store_local_dst_gaps_and_ambiguities() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query("UPDATE stores SET timezone = 'America/Los_Angeles' WHERE store_id = 'ST-01'")
        .execute(&pool)
        .await
        .expect("store timezone should be updated");

    let create_shift = |date: &str, start_time: &str, end_time: &str| {
        Request::builder()
            .method("POST")
            .uri("/api/stores/ST-01/shifts")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"S-001",
                    "date":date,
                    "startTime":start_time,
                    "endTime":end_time
                })
                .to_string(),
            ))
            .expect("request is valid")
    };
    let gap = app
        .clone()
        .oneshot(create_shift("2025-03-09", "02:30", "04:00"))
        .await
        .expect("router responds");
    let gap_status = gap.status();
    let fold = app
        .clone()
        .oneshot(create_shift("2025-11-02", "01:30", "02:30"))
        .await
        .expect("router responds");
    let fold_status = fold.status();
    let shift_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .expect("shift count should be queryable");
    let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .expect("audit count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (gap_status, fold_status, shift_count, audit_count),
        (StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST, 0, 0),
        "nonexistent and ambiguous store-local times must fail closed before writing"
    );
}

#[tokio::test]
async fn confirmed_shift_api_rejects_edit_into_cross_store_overlap_atomically() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let create_shift = |store_id: &str, start_time: &str, end_time: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/stores/{store_id}/shifts"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"S-001",
                    "date":"2025-03-01",
                    "startTime":start_time,
                    "endTime":end_time
                })
                .to_string(),
            ))
            .expect("request is valid")
    };

    let first = app
        .clone()
        .oneshot(create_shift("ST-01", "09:00", "12:00"))
        .await
        .expect("router responds");
    assert_eq!(first.status(), StatusCode::CREATED);

    let second = app
        .clone()
        .oneshot(create_shift("ST-02", "13:00", "17:00"))
        .await
        .expect("router responds");
    assert_eq!(second.status(), StatusCode::CREATED);
    let second_body = second
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let second_shift: Value = serde_json::from_slice(&second_body).unwrap();
    let second_shift_id = second_shift["shiftId"].as_str().unwrap().to_owned();

    let expected_rows = vec![
        (
            "ST-01".to_owned(),
            "2025-03-01".to_owned(),
            "09:00".to_owned(),
            "12:00".to_owned(),
            "confirmed".to_owned(),
        ),
        (
            "ST-02".to_owned(),
            "2025-03-01".to_owned(),
            "13:00".to_owned(),
            "17:00".to_owned(),
            "confirmed".to_owned(),
        ),
    ];
    let before_rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT store_id, shift_date, start_time, end_time, status FROM confirmed_shifts WHERE staff_id = 'S-001' ORDER BY store_id",
    )
    .fetch_all(&pool)
    .await
    .expect("shift rows should be queryable");
    assert_eq!(before_rows, expected_rows);

    let update = Request::builder()
        .method("PUT")
        .uri(format!("/api/stores/ST-02/shifts/{second_shift_id}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "date":"2025-03-01",
                "startTime":"11:00",
                "endTime":"14:00"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let updated = app.clone().oneshot(update).await.expect("router responds");
    let update_status = updated.status();

    let after_rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT store_id, shift_date, start_time, end_time, status FROM confirmed_shifts WHERE staff_id = 'S-001' ORDER BY store_id",
    )
    .fetch_all(&pool)
    .await
    .expect("shift rows should be queryable");
    let audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("confirmed shift audit count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (update_status, after_rows, audit_count),
        (StatusCode::CONFLICT, expected_rows, 2),
        "a conflicting edit must fail without changing any shift or audit row"
    );
}

#[tokio::test]
async fn confirmed_shift_api_allows_edit_when_only_existing_row_overlaps() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let create = Request::builder()
        .method("POST")
        .uri("/api/stores/ST-01/shifts")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "date":"2025-03-01",
                "startTime":"09:00",
                "endTime":"12:00"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let created = app.clone().oneshot(create).await.expect("router responds");
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = created
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let created_shift: Value = serde_json::from_slice(&created_body).unwrap();
    let shift_id = created_shift["shiftId"].as_str().unwrap();

    let update = Request::builder()
        .method("PUT")
        .uri(format!("/api/stores/ST-01/shifts/{shift_id}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "date":"2025-03-01",
                "startTime":"10:00",
                "endTime":"13:00"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let updated = app.clone().oneshot(update).await.expect("router responds");
    let update_status = updated.status();

    let shifts: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT start_time, end_time, status FROM confirmed_shifts WHERE staff_id = 'S-001'",
    )
    .fetch_all(&pool)
    .await
    .expect("shift rows should be queryable");
    let audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("confirmed shift audit count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (update_status, shifts, audit_count),
        (
            StatusCode::OK,
            vec![(
                "10:00".to_owned(),
                "13:00".to_owned(),
                "confirmed".to_owned()
            )],
            2,
        ),
        "editing a shift must exclude its previous interval from overlap checks"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_confirmed_shift_edits_cannot_create_cross_store_overlap() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let create_shift = |store_id: &str, start_time: &str, end_time: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/stores/{store_id}/shifts"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"S-001",
                    "date":"2025-03-01",
                    "startTime":start_time,
                    "endTime":end_time
                })
                .to_string(),
            ))
            .expect("request is valid")
    };
    let first = app
        .clone()
        .oneshot(create_shift("ST-01", "09:00", "10:00"))
        .await
        .expect("router responds");
    assert_eq!(first.status(), StatusCode::CREATED);
    let second = app
        .clone()
        .oneshot(create_shift("ST-02", "13:00", "14:00"))
        .await
        .expect("router responds");
    assert_eq!(second.status(), StatusCode::CREATED);
    let second_body = second
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let second_shift: Value = serde_json::from_slice(&second_body).unwrap();
    let second_shift_id = second_shift["shiftId"].as_str().unwrap().to_owned();

    let update_shift = |store_id: &str, shift_id: &str, start_time: &str, end_time: &str| {
        Request::builder()
            .method("PUT")
            .uri(format!("/api/stores/{store_id}/shifts/{shift_id}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"S-001",
                    "date":"2025-03-01",
                    "startTime":start_time,
                    "endTime":end_time
                })
                .to_string(),
            ))
            .expect("request is valid")
    };
    let first_shift_id: String = sqlx::query_scalar(
        "SELECT shift_id FROM confirmed_shifts WHERE store_id = 'ST-01' AND staff_id = 'S-001' AND shift_date = '2025-03-01'",
    )
    .fetch_one(&pool)
    .await
    .expect("first shift id should be queryable");
    let first_update = update_shift("ST-01", &first_shift_id, "11:00", "13:00");
    let second_update = update_shift("ST-02", &second_shift_id, "12:00", "14:00");

    let (first_result, second_result) = tokio::join!(
        app.clone().oneshot(first_update),
        app.clone().oneshot(second_update)
    );
    let first_update_status = first_result.expect("first update responds").status();
    let second_update_status = second_result.expect("second update responds").status();

    let after_rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT store_id, shift_date, start_time, end_time, status FROM confirmed_shifts WHERE staff_id = 'S-001' ORDER BY store_id",
    )
    .fetch_all(&pool)
    .await
    .expect("shift rows should be queryable after concurrent updates");
    let audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE entity_type = 'confirmed_shift'")
            .fetch_one(&pool)
            .await
            .expect("shift audit count should be queryable after concurrent updates");

    drop(app);
    remove_test_database(pool, path).await;

    let one_update_was_rejected = (first_update_status == StatusCode::OK
        && second_update_status == StatusCode::CONFLICT)
        || (first_update_status == StatusCode::CONFLICT && second_update_status == StatusCode::OK);
    let final_schedule_is_one_non_overlapping_update = after_rows
        == vec![
            (
                "ST-01".to_owned(),
                "2025-03-01".to_owned(),
                "11:00".to_owned(),
                "13:00".to_owned(),
                "confirmed".to_owned(),
            ),
            (
                "ST-02".to_owned(),
                "2025-03-01".to_owned(),
                "13:00".to_owned(),
                "14:00".to_owned(),
                "confirmed".to_owned(),
            ),
        ]
        || after_rows
            == vec![
                (
                    "ST-01".to_owned(),
                    "2025-03-01".to_owned(),
                    "09:00".to_owned(),
                    "10:00".to_owned(),
                    "confirmed".to_owned(),
                ),
                (
                    "ST-02".to_owned(),
                    "2025-03-01".to_owned(),
                    "12:00".to_owned(),
                    "14:00".to_owned(),
                    "confirmed".to_owned(),
                ),
            ];

    assert!(
        one_update_was_rejected && final_schedule_is_one_non_overlapping_update && audit_count == 3,
        "concurrent edits that overlap only with each other must serialize: one 200, one 409, one update audit; got statuses ({first_update_status}, {second_update_status}), rows {after_rows:?}, audits {audit_count}"
    );
}

#[tokio::test]
async fn confirmed_shift_api_allows_non_overlapping_shifts_across_stores() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let create_shift = |store_id: &str, start_time: &str, end_time: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/stores/{store_id}/shifts"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"S-001",
                    "date":"2025-03-01",
                    "startTime":start_time,
                    "endTime":end_time
                })
                .to_string(),
            ))
            .expect("request is valid")
    };

    let first = app
        .clone()
        .oneshot(create_shift("ST-01", "09:00", "12:00"))
        .await
        .expect("router responds");
    let first_status = first.status();

    let next_store = app
        .clone()
        .oneshot(create_shift("ST-02", "13:00", "17:00"))
        .await
        .expect("router responds");
    let next_store_status = next_store.status();
    let confirmed_shift_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confirmed_shifts WHERE staff_id = 'S-001' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .expect("confirmed shift count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (first_status, next_store_status, confirmed_shift_count),
        (StatusCode::CREATED, StatusCode::CREATED, 2),
        "same-staff shifts without overlapping times across stores should remain allowed"
    );
}

#[tokio::test]
async fn confirmed_shift_api_allows_adjacent_cross_store_intervals() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let create_shift = |store_id: &str, start_time: &str, end_time: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/stores/{store_id}/shifts"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "staffId":"S-001",
                    "date":"2025-03-01",
                    "startTime":start_time,
                    "endTime":end_time
                })
                .to_string(),
            ))
            .expect("request is valid")
    };

    let first = app
        .clone()
        .oneshot(create_shift("ST-01", "09:00", "12:00"))
        .await
        .expect("router responds");
    let first_status = first.status();

    let adjacent = app
        .clone()
        .oneshot(create_shift("ST-02", "12:00", "15:00"))
        .await
        .expect("router responds");
    let adjacent_status = adjacent.status();
    let confirmed_shift_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confirmed_shifts WHERE staff_id = 'S-001' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .expect("confirmed shift count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (first_status, adjacent_status, confirmed_shift_count),
        (StatusCode::CREATED, StatusCode::CREATED, 2),
        "cross-store intervals that meet only at the endpoint must be allowed"
    );
}

#[tokio::test]
async fn confirmed_shift_api_rejects_zero_length_intervals_without_writing() {
    // Arrange
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    let invalid = Request::builder()
        .method("POST")
        .uri("/api/stores/ST-01/shifts")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "date":"2025-03-01",
                "startTime":"09:00",
                "endTime":"09:00"
            })
            .to_string(),
        ))
        .expect("request is valid");

    // Act
    let response = app.clone().oneshot(invalid).await.expect("router responds");
    let status = response.status();
    let confirmed_shift_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confirmed_shifts WHERE staff_id = 'S-001' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .expect("confirmed shift count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    // Assert
    assert_eq!(
        (status, confirmed_shift_count),
        (StatusCode::BAD_REQUEST, 0),
        "zero-length shifts must be rejected without creating a confirmed shift"
    );
}

#[tokio::test]
async fn confirmed_shift_api_rejects_malformed_times_without_writing() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    let invalid = Request::builder()
        .method("POST")
        .uri("/api/stores/ST-01/shifts")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "staffId":"S-001",
                "date":"2025-03-01",
                "startTime":"25:00",
                "endTime":"26:00"
            })
            .to_string(),
        ))
        .expect("request is valid");
    let response = app.clone().oneshot(invalid).await.expect("router responds");
    let status = response.status();
    let confirmed_shift_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM confirmed_shifts WHERE staff_id = 'S-001' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .expect("confirmed shift count should be queryable");

    drop(app);
    remove_test_database(pool, path).await;

    assert_eq!(
        (status, confirmed_shift_count),
        (StatusCode::BAD_REQUEST, 0),
        "malformed times must be rejected without creating a confirmed shift"
    );
}

#[tokio::test]
async fn confirmed_shift_listing_filters_by_store_date_month_and_inclusive_range() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-1', 'ST-01', 'S-001', '2025-03-01', '09:00', '17:00', 'confirmed'), ('SH-2', 'ST-01', 'S-002', '2025-03-15', '10:00', '18:00', 'confirmed'), ('SH-3', 'ST-01', 'S-001', '2025-03-20', '11:00', '19:00', 'cancelled'), ('SH-4', 'ST-02', 'S-001', '2025-03-15', '12:00', '20:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shifts should be inserted");

    let date_request = Request::builder()
        .uri("/api/stores/ST-01/shifts?date=2025-03-01")
        .body(Body::empty())
        .expect("request is valid");
    let date_response = app
        .clone()
        .oneshot(date_request)
        .await
        .expect("router responds");
    assert_eq!(date_response.status(), StatusCode::OK);
    let body = date_response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let shifts: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(shifts.as_array().unwrap().len(), 1);
    assert_eq!(shifts[0]["shiftId"], "SH-1");
    assert_eq!(shifts[0]["storeId"], "ST-01");
    assert_eq!(shifts[0]["staffName"], "Staff 1");
    assert_eq!(shifts[0]["storeName"], "Store 1");
    assert_eq!(shifts[0]["date"], "2025-03-01");
    assert!(shifts[0].get("email").is_none());
    assert!(shifts[0].get("transportCost").is_none());

    let month_request = Request::builder()
        .uri("/api/stores/ST-01/shifts?month=2025-03")
        .body(Body::empty())
        .expect("request is valid");
    let month_response = app
        .clone()
        .oneshot(month_request)
        .await
        .expect("router responds");
    let body = month_response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let month_shifts: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(month_shifts.as_array().unwrap().len(), 2);
    assert_eq!(month_shifts[0]["shiftId"], "SH-1");
    assert_eq!(month_shifts[1]["shiftId"], "SH-2");

    let range_request = Request::builder()
        .uri("/api/stores/ST-01/shifts?startDate=2025-03-10&endDate=2025-03-20")
        .body(Body::empty())
        .expect("request is valid");
    let range_response = app
        .clone()
        .oneshot(range_request)
        .await
        .expect("router responds");
    let body = range_response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let range_shifts: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(range_shifts.as_array().unwrap().len(), 1);
    assert_eq!(range_shifts[0]["shiftId"], "SH-2");

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_self_and_team_lists_are_month_and_store_scoped() {
    let (admin_app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('S-003', 'Admin Only', 'staff', 'active', '2024-01-01', 'admin_only'), ('S-004', 'Hidden', 'staff', 'active', '2024-01-01', 'none'), ('S-005', 'Inactive', 'staff', 'inactive', '2024-01-01', ''), ('S-006', 'No Membership', 'staff', 'active', '2024-01-01', '')",
    )
    .execute(&pool)
    .await
    .expect("visibility fixtures should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-003', 'ST-01'), ('S-004', 'ST-01'), ('S-005', 'ST-01')",
    )
    .execute(&pool)
    .await
    .expect("visibility fixtures should be assigned to the store");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-ME-1', 'ST-01', 'S-001', '2025-03-01', '09:00', '17:00', 'confirmed'), ('SH-TEAM', 'ST-01', 'S-002', '2025-03-02', '10:00', '18:00', 'confirmed'), ('SH-ME-2', 'ST-02', 'S-001', '2025-03-03', '11:00', '19:00', 'confirmed'), ('SH-OLD', 'ST-02', 'S-001', '2025-04-01', '12:00', '20:00', 'confirmed'), ('SH-CANCELLED', 'ST-01', 'S-001', '2025-03-04', '13:00', '21:00', 'cancelled'), ('SH-ADMIN-ONLY', 'ST-01', 'S-003', '2025-03-05', '09:00', '17:00', 'confirmed'), ('SH-HIDDEN', 'ST-01', 'S-004', '2025-03-06', '09:00', '17:00', 'confirmed'), ('SH-INACTIVE', 'ST-01', 'S-005', '2025-03-07', '09:00', '17:00', 'confirmed'), ('SH-NO-MEMBERSHIP', 'ST-01', 'S-006', '2025-03-08', '09:00', '17:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shifts should be inserted");
    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: create_session(&pool, "S-001")
            .await
            .expect("staff should receive a session"),
    };

    let mine = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/shifts?month=2025-03")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(mine.status(), StatusCode::OK);
    let body = mine
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let mine: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(mine.as_array().unwrap().len(), 2);
    assert_eq!(mine[0]["shiftId"], "SH-ME-1");
    assert_eq!(mine[0]["storeName"], "Store 1");
    assert_eq!(mine[1]["shiftId"], "SH-ME-2");
    assert_eq!(mine[1]["storeName"], "Store 2");
    assert!(
        mine.as_array()
            .unwrap()
            .iter()
            .all(|shift| shift["staffId"] == "S-001")
    );

    let team = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/stores/ST-01/shifts?month=2025-03")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(team.status(), StatusCode::OK);
    let body = team
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let team: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(team.as_array().unwrap().len(), 2);
    assert!(
        team.as_array()
            .unwrap()
            .iter()
            .all(|shift| shift["storeId"] == "ST-01" && shift["storeName"] == "Store 1")
    );
    assert_eq!(team[0]["staffName"], "Staff 1");
    assert_eq!(team[1]["staffName"], "Staff 2");

    let outside_store_app = TestApp {
        router: admin_app.router.clone(),
        session: create_session(&pool, "S-002")
            .await
            .expect("staff should receive a session"),
    };
    let outside_store = outside_store_app
        .oneshot(
            Request::builder()
                .uri("/api/stores/ST-02/shifts?month=2025-03")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(outside_store.status(), StatusCode::FORBIDDEN);

    let admin_team = admin_app
        .oneshot(
            Request::builder()
                .uri("/api/stores/ST-01/shifts?month=2025-03")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let body = admin_team
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let admin_team: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(admin_team.as_array().unwrap().len(), 6);
    assert!(
        admin_team
            .as_array()
            .unwrap()
            .iter()
            .any(|shift| shift["shiftId"] == "SH-ADMIN-ONLY")
    );
    assert!(
        admin_team
            .as_array()
            .unwrap()
            .iter()
            .any(|shift| shift["shiftId"] == "SH-HIDDEN")
    );
    assert!(
        admin_team
            .as_array()
            .unwrap()
            .iter()
            .any(|shift| shift["shiftId"] == "SH-INACTIVE")
    );
    assert!(
        admin_team
            .as_array()
            .unwrap()
            .iter()
            .any(|shift| shift["shiftId"] == "SH-NO-MEMBERSHIP")
    );

    let arbitrary_staff = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/shifts?month=2025-03&staffId=S-002")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(arbitrary_staff.status(), StatusCode::BAD_REQUEST);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_listing_rejects_invalid_filters_and_unknown_stores() {
    let (app, pool, path) = test_app().await;
    seed_shift_memberships(&pool).await;

    for query in [
        "",
        "date=2025-02-30",
        "month=2025-13",
        "date=2025-03-01&month=2025-03",
        "startDate=2025-03-02&endDate=2025-03-01",
        "startDate=2025-03-01",
    ] {
        let request = Request::builder()
            .uri(format!("/api/stores/ST-01/shifts?{query}"))
            .body(Body::empty())
            .expect("request is valid");
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "query: {query}");
    }

    let missing_store = Request::builder()
        .uri("/api/stores/MISSING/shifts?date=2025-03-01")
        .body(Body::empty())
        .expect("request is valid");
    let response = app.oneshot(missing_store).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_staff_picker_only_returns_active_visible_names_without_private_fields() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES ('S-1', 'Visible', 'visible@example.test', 'staff', '111', 'active', '2024-01-01', 'private', 500, ''), ('S-2', 'Hidden', 'hidden@example.test', 'staff', '222', 'active', '2024-01-01', 'private', 600, 'none'), ('S-3', 'Inactive', 'inactive@example.test', 'staff', '333', 'inactive', '2024-01-01', 'private', 700, ''), ('S-4', 'Admin Only', 'admin-only@example.test', 'staff', '444', 'active', '2024-01-01', 'private', 800, 'admin_only')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-1', 'ST-01'), ('S-2', 'ST-01'), ('S-3', 'ST-01'), ('S-4', 'ST-01')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");

    let request = Request::builder()
        .uri("/api/stores/ST-01/shift-staff")
        .body(Body::empty())
        .expect("request is valid");
    let response = app.clone().oneshot(request).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let staff: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(staff.as_array().unwrap().len(), 2);
    assert_eq!(staff[0], json!({"staffId":"S-4","name":"Admin Only"}));
    assert_eq!(staff[1], json!({"staffId":"S-1","name":"Visible"}));
    assert!(staff[0].get("email").is_none());
    assert!(staff[0].get("phone").is_none());
    assert!(staff[0].get("transportCost").is_none());
    assert!(staff[0].get("note").is_none());

    let missing_store = Request::builder()
        .uri("/api/stores/MISSING/shift-staff")
        .body(Body::empty())
        .expect("request is valid");
    let response = app.oneshot(missing_store).await.expect("router responds");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_monthly_attendance_is_store_month_and_staff_scoped_and_shows_missing_days() {
    let (router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('A-1', 'Administrator', 'admin', 'active', '2024-01-01'), ('U1', 'Staff 1', 'staff', 'active', '2024-01-01'), ('U2', 'Staff 2', 'staff', 'active', '2024-01-01'), ('U3', 'Staff 3', 'staff', 'active', '2024-01-01'), ('U4', 'Staff 4', 'staff', 'inactive', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1'), ('U1', 'S2'), ('U2', 'S1'), ('U3', 'S2'), ('U4', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("staff memberships should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, break_minutes, memo, transport_cost) VALUES ('U1', 'S1', '2026-11-01', 1793491200, 1, 1793520000, 45, 'S1 note', 1000), ('U1', 'S2', '2026-11-01', 1793491200, 0, 1793520000, 30, 'S2 note', 2000), ('U3', 'S2', '2026-11-02', 1793581200, 0, NULL, NULL, NULL, NULL), ('U4', 'S1', '2026-11-03', 1793664000, 0, 1793692800, 30, NULL, 0)",
    )
    .execute(&pool)
    .await
    .expect("store-scoped attendance rows should be inserted");
    sqlx::query("DELETE FROM staff_store_memberships WHERE staff_id = 'U4' AND store_id = 'S1'")
        .execute(&pool)
        .await
        .expect("historical staff membership should be removable");
    let admin = TestApp {
        router: router.clone(),
        session: create_session(&pool, "A-1")
            .await
            .expect("admin should receive a session"),
    };
    let response = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/attendance?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("admin attendance response body is readable")
        .to_bytes();
    let report: Value = serde_json::from_slice(&body).expect("admin attendance response is JSON");
    assert_eq!(report["storeId"], "S1");
    assert_eq!(report["storeName"], "Store 1");
    assert_eq!(report["targetMonth"], "2026-11");
    let staff = report["staff"].as_array().expect("staff list is an array");
    assert_eq!(staff.len(), 3);
    assert!(staff.iter().all(|person| person["staffId"] != "U3"));
    let u1 = staff
        .iter()
        .find(|person| person["staffId"] == "U1")
        .expect("U1 is a member of S1");
    let u1_days = u1["days"].as_array().expect("U1 days are an array");
    assert_eq!(u1_days.len(), 30);
    assert_eq!(u1_days[0]["date"], "2026-11-01");
    assert_eq!(u1_days[0]["status"], "recorded");
    assert!(u1_days[0]["attendanceId"].as_i64().is_some());
    assert_eq!(u1_days[0]["clockInLocalTime"], "09:00:00");
    assert_eq!(u1_days[0]["clockOutLocalTime"], "17:00:00");
    assert_eq!(u1_days[0]["transportCost"], 1000.0);
    assert_eq!(u1_days[1]["date"], "2026-11-02");
    assert_eq!(u1_days[1]["status"], "unrecorded");
    assert!(u1_days[1]["attendanceId"].is_null());
    let u2 = staff
        .iter()
        .find(|person| person["staffId"] == "U2")
        .expect("U2 is a member of S1");
    assert_eq!(u2["days"].as_array().unwrap().len(), 30);
    assert_eq!(u2["days"][0]["status"], "unrecorded");
    let u4 = staff
        .iter()
        .find(|person| person["staffId"] == "U4")
        .expect("historical attendance stays visible after membership removal");
    assert_eq!(u4["staffStatus"], "inactive");
    assert_eq!(u4["days"].as_array().unwrap().len(), 1);
    assert_eq!(u4["days"][0]["status"], "recorded");

    let filtered = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/attendance?month=2026-11&staffId=U1")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let filtered_body = filtered
        .into_body()
        .collect()
        .await
        .expect("filtered attendance response body is readable")
        .to_bytes();
    let filtered_report: Value =
        serde_json::from_slice(&filtered_body).expect("filtered report is JSON");
    assert_eq!(filtered_report["staff"].as_array().unwrap().len(), 1);
    assert_eq!(filtered_report["staff"][0]["staffId"], "U1");

    for (uri, expected) in [
        (
            "/api/admin/stores/S1/attendance?month=2026-13",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/MISSING/attendance?month=2026-11",
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/admin/stores/S1/attendance?month=2026-11&staffId=U3",
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/admin/stores/S1/attendance?month=2026-11&staffId=UNKNOWN",
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/admin/stores/S1/attendance?month=2026-11&staffId=",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = admin
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), expected, "{uri}");
    }
    let staff_session = TestApp {
        router: router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff_session
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/attendance?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    sqlx::query("DROP TABLE attendance")
        .execute(&pool)
        .await
        .expect("test should remove the attendance source");
    let failed = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/attendance?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_shift_request_summary_compares_global_requests_with_one_store_month() {
    let (router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active'), ('ST-02', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('A-1', 'Administrator', 'admin', 'active', '2024-01-01', ''), ('S-1', 'Staff 1', 'staff', 'active', '2024-01-01', ''), ('S-2', 'Admin Only Staff', 'staff', 'active', '2024-01-01', 'admin_only'), ('S-3', 'Hidden Staff', 'staff', 'active', '2024-01-01', 'none'), ('S-4', 'Inactive Staff', 'staff', 'inactive', '2024-01-01', ''), ('S-5', 'No Store Staff', 'staff', 'active', '2024-01-01', ''), ('S-6', 'No Shifts Staff', 'staff', 'active', '2024-01-01', '')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-1', 'ST-01'), ('S-1', 'ST-02'), ('S-2', 'ST-01'), ('S-3', 'ST-01'), ('S-4', 'ST-01'), ('S-6', 'ST-01')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-1', 'S-1', '2026-11', '2026-11-02', '09:00', '13:00', ''), ('R-2', 'S-1', '2026-11', '2026-11-03', '10:00', '14:00', ''), ('R-NOTE', 'S-1', '2026-11', '2026-11-04', '', '', 'unavailable'), ('R-PARTIAL', 'S-1', '2026-11', '2026-11-05', '09:00', '', ''), ('R-OTHER-MONTH', 'S-1', '2026-10', '2026-10-01', '09:00', '17:00', ''), ('R-S2', 'S-2', '2026-11', '2026-11-02', '10:00', '16:00', ''), ('R-HIDDEN', 'S-3', '2026-11', '2026-11-02', '09:00', '17:00', ''), ('R-INACTIVE', 'S-4', '2026-11', '2026-11-02', '09:00', '17:00', '')",
    )
    .execute(&pool)
    .await
    .expect("request fixtures should be inserted");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-1', 'ST-01', 'S-1', '2026-11-02', '09:00', '14:00', 'confirmed'), ('SH-CANCELLED', 'ST-01', 'S-1', '2026-11-03', '09:00', '17:00', 'cancelled'), ('SH-OTHER-STORE', 'ST-02', 'S-1', '2026-11-03', '09:00', '17:00', 'confirmed'), ('SH-OTHER-MONTH', 'ST-01', 'S-1', '2026-10-01', '09:00', '17:00', 'confirmed'), ('SH-2', 'ST-01', 'S-2', '2026-11-02', '10:00', '16:00', 'confirmed'), ('SH-HIDDEN', 'ST-01', 'S-3', '2026-11-02', '09:00', '17:00', 'confirmed'), ('SH-INACTIVE', 'ST-01', 'S-4', '2026-11-02', '09:00', '17:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shift fixtures should be inserted");

    let admin_session = create_session(&pool, "A-1")
        .await
        .expect("admin should receive a session");
    let admin = TestApp {
        router: router.clone(),
        session: admin_session,
    };
    let response = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-request-summary/2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let report: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(report.as_array().unwrap().len(), 3);
    assert_eq!(
        report
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["staffId"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["S-2", "S-6", "S-1"]
    );
    let staff_one = report
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["staffId"] == "S-1")
        .unwrap();
    assert_eq!(staff_one["requestedDays"], 2);
    assert_eq!(staff_one["requestedHours"], 8.0);
    assert_eq!(staff_one["confirmedDays"], 1);
    assert_eq!(staff_one["confirmedHours"], 5.0);
    assert_eq!(staff_one["dayDifference"], -1);
    assert_eq!(staff_one["hourDifference"], -3.0);
    assert_eq!(staff_one["dayDifferenceRate"], -50.0);
    assert_eq!(staff_one["hourDifferenceRate"], -37.5);
    let no_shifts = report
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["staffId"] == "S-6")
        .unwrap();
    assert_eq!(no_shifts["requestedDays"], 0);
    assert_eq!(no_shifts["confirmedDays"], 0);
    assert!(no_shifts["dayDifferenceRate"].is_null());

    let staff_session = create_session(&pool, "S-1")
        .await
        .expect("staff should receive a session");
    let forbidden = TestApp {
        router: router.clone(),
        session: staff_session,
    }
    .oneshot(
        Request::builder()
            .uri("/api/admin/stores/ST-01/shift-request-summary/2026-11")
            .body(Body::empty())
            .expect("request is valid"),
    )
    .await
    .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_shift_request_summary_fails_on_invalid_scope_or_database_error() {
    let (app, pool, path) = test_app().await;
    for (uri, expected) in [
        (
            "/api/admin/stores/ST-01/shift-request-summary/2026-13",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/MISSING/shift-request-summary/2026-11",
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), expected, "{uri}");
    }

    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted for the database failure case");
    sqlx::query("DROP TABLE confirmed_shifts")
        .execute(&pool)
        .await
        .expect("test should remove the report source");
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-request-summary/2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_shift_adjustment_candidates_are_scoped_read_only_and_fail_closed() {
    let (router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active'), ('ST-02', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('A-1', 'Administrator', 'admin', 'active', '2024-01-01', ''), ('S-1', 'Staff One', 'staff', 'active', '2024-01-01', ''), ('S-2', 'Staff Two', 'staff', 'active', '2024-01-01', '')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-1', 'ST-01'), ('S-1', 'ST-02'), ('S-2', 'ST-01')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('R-1', 'S-1', '2026-11', '2026-11-02', '09:00', '13:00', ''), ('R-2', 'S-1', '2026-11', '2026-11-03', '10:00', '14:00', ''), ('R-S2', 'S-2', '2026-11', '2026-11-02', '10:00', '16:00', '')",
    )
    .execute(&pool)
    .await
    .expect("requests should be inserted");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-1', 'ST-01', 'S-1', '2026-11-02', '09:00', '14:00', 'confirmed'), ('SH-2', 'ST-01', 'S-1', '2026-11-03', '09:00', '17:00', 'confirmed'), ('SH-3', 'ST-01', 'S-1', '2026-11-04', '09:00', '17:00', 'confirmed'), ('SH-OTHER', 'ST-02', 'S-1', '2026-11-03', '09:00', '17:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shifts should be inserted");
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .unwrap();

    let admin = TestApp {
        router: router.clone(),
        session: create_session(&pool, "A-1").await.expect("admin session"),
    };
    let response = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-adjustment-candidates/2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let candidates: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(candidates.as_array().unwrap().len(), 2);
    assert_eq!(candidates[0]["staffId"], "S-1");
    assert_eq!(candidates[0]["storeId"], "ST-01");
    assert_eq!(candidates[0]["targetMonth"], "2026-11");
    assert_eq!(candidates[0]["requestedDays"], 2);
    assert_eq!(candidates[0]["confirmedDays"], 3);
    assert_eq!(candidates[0]["differenceDays"], 1);
    assert_eq!(candidates[0]["recommendedForAdjustment"], true);
    assert_eq!(
        candidates[0]["reason"],
        "confirmed_days_exceed_requested_days"
    );

    let response = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-02/shift-adjustment-candidates/2026-11")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let store_two: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(store_two.as_array().unwrap().len(), 1);
    assert_eq!(store_two[0]["staffId"], "S-1");
    assert_eq!(store_two[0]["confirmedDays"], 1);

    let staff = TestApp {
        router: router.clone(),
        session: create_session(&pool, "S-1").await.expect("staff session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-adjustment-candidates/2026-11")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let invalid = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-adjustment-candidates/2026-13")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM confirmed_shifts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        after, before,
        "candidate reads must not mutate confirmed shifts"
    );

    sqlx::query("DROP TABLE confirmed_shifts")
        .execute(&pool)
        .await
        .expect("test should remove the candidate source");
    let failed = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-adjustment-candidates/2026-11")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_plan_drafts_api_requires_admin_and_supports_crud() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-REGULAR-STAFF', 'Regular Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let staff_session = create_session(&pool, "S-REGULAR-STAFF")
        .await
        .expect("staff actor should receive a session");
    let staff = TestApp {
        router: admin.router.clone(),
        session: staff_session,
    };

    // Staff cannot access drafts
    let staff_resp = staff
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-plan-drafts/2026-11")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(staff_resp.status(), StatusCode::FORBIDDEN);

    // Empty list initially
    let list_resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-plan-drafts/2026-11")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);

    // Save draft via API
    let body = serde_json::json!({
        "presetKey": "standard_balanced",
        "planName": "バランス標準",
        "coverageRatePercent": 95,
        "unfilledSlotCount": 1,
        "satisfactionScore": 89,
        "shortIntervalCount": 0,
        "reasonTags": ["✨消化率均等"],
        "summaryBadge": "🏢 店舗充足: 95% | 😊 スタッフ納得度: 89点",
        "shifts": [
            {
                "storeId": "ST-01",
                "staffId": "SF-01",
                "shiftDate": "2026-11-01",
                "startTime": "09:00",
                "endTime": "15:00"
            }
        ]
    });
    let post_resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/ST-01/shift-plan-drafts/2026-11")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);

    // Get specific draft
    let get_resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/ST-01/shift-plan-drafts/2026-11/standard_balanced")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn multi_store_generate_endpoint_populates_both_stores_and_covers_operating_hours() {
    let (admin, pool, path) = test_app().await;

    // Seed 2 stores (S1, S2) and 6 staff (some shared)
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Tokyo', 'active') ON CONFLICT DO NOTHING")
        .execute(&pool).await.unwrap();
    for i in 1..=6 {
        let sid = format!("SF-{i:02}");
        sqlx::query("INSERT INTO staff (staff_id, name, role, status, shift_visibility, join_date) VALUES (?, ?, 'staff', 'active', '', '2026-01-01') ON CONFLICT DO NOTHING")
            .bind(&sid).bind(format!("Staff {i}")).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES (?, 'S1') ON CONFLICT DO NOTHING")
            .bind(&sid).execute(&pool).await.unwrap();
        if i <= 4 {
            sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES (?, 'S2') ON CONFLICT DO NOTHING")
                .bind(&sid).execute(&pool).await.unwrap();
        }
    }
    for day in 1..=5 {
        let date = format!("2026-12-{day:02}");
        for i in 1..=6 {
            let sid = format!("SF-{i:02}");
            sqlx::query("INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end) VALUES (?, ?, '2026-12', ?, '08:00', '20:00')")
                .bind(format!("R-{sid}-{day}")).bind(&sid).bind(&date).execute(&pool).await.unwrap();
        }
    }

    let gen_resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/shift-plan-drafts/2026-12/generate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        gen_resp.status(),
        StatusCode::OK,
        "generate API must return 200 OK"
    );

    let s2_draft_resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S2/shift-plan-drafts/2026-12/balancedStandard")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        s2_draft_resp.status(),
        StatusCode::OK,
        "S2 draft must be saved by generate API"
    );
    let s2_body = axum::body::to_bytes(s2_draft_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let s2_json: serde_json::Value = serde_json::from_slice(&s2_body).unwrap();
    let s2_shifts = s2_json["shifts"].as_array().unwrap();
    assert!(
        !s2_shifts.is_empty(),
        "S2 must have generated shifts, got 0"
    );

    // Verify day 1..5 coverage for both S1 and S2: must have shifts covering 08:00-14:00 AND 14:00-20:00
    let gen_body = axum::body::to_bytes(gen_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let gen_json: serde_json::Value = serde_json::from_slice(&gen_body).unwrap();
    let s1_shifts = gen_json
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["presetKey"] == "balancedStandard")
        .unwrap()["shifts"]
        .as_array()
        .unwrap();

    for day in 1..=5 {
        let date = format!("2026-12-{day:02}");
        for (store_name, shifts) in [("S1", s1_shifts), ("S2", s2_shifts)] {
            let day_shifts: Vec<&serde_json::Value> =
                shifts.iter().filter(|s| s["shiftDate"] == date).collect();
            assert!(
                !day_shifts.is_empty(),
                "{store_name} missing shifts on {date}"
            );
            let covers_morning = day_shifts.iter().any(|s| {
                s["startTime"].as_str().unwrap() <= "08:00"
                    && s["endTime"].as_str().unwrap() >= "14:00"
            });
            let covers_evening = day_shifts.iter().any(|s| {
                s["startTime"].as_str().unwrap() <= "14:00"
                    && s["endTime"].as_str().unwrap() >= "20:00"
            });
            assert!(
                covers_morning,
                "{store_name} on {date} does not cover morning (08:00-14:00): {day_shifts:?}"
            );
            assert!(
                covers_evening,
                "{store_name} on {date} does not cover evening (14:00-20:00): {day_shifts:?}"
            );
        }
    }

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_attendance_page_is_protected_and_linked_from_the_admin_home() {
    let (admin, pool, path) = test_app().await;
    let admin_home = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let home_html = admin_home
        .into_body()
        .collect()
        .await
        .expect("admin home body is readable")
        .to_bytes();
    assert!(String::from_utf8_lossy(&home_html).contains("href=\"/admin/attendance\""));

    let page = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/attendance")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(page.status(), StatusCode::OK);
    let page_html = page
        .into_body()
        .collect()
        .await
        .expect("admin attendance page body is readable")
        .to_bytes();
    let page_html = String::from_utf8_lossy(&page_html);
    assert!(page_html.contains("id=\"store-select\""));
    assert!(page_html.contains("id=\"target-month\""));
    assert!(page_html.contains("id=\"staff-select\""));
    assert!(page_html.contains("勤怠記録なし"));
    assert!(page_html.contains("欠勤の判定ではありません"));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri("/admin/attendance")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn monthly_shift_builder_is_the_admin_home_and_keeps_its_old_route() {
    let (admin, pool, path) = test_app().await;
    let admin_page = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(admin_page.status(), StatusCode::OK);
    let home_html = admin_page
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    assert!(String::from_utf8_lossy(&home_html).contains("aria-current=\"page\""));

    let builder_page = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/shift-builder")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(builder_page.status(), StatusCode::OK);
    let html = builder_page
        .into_body()
        .collect()
        .await
        .expect("body is readable")
        .to_bytes();
    let html = String::from_utf8_lossy(&html);
    assert!(html.contains("id=\"store-select\""));
    assert!(html.contains("id=\"target-month\""));
    assert!(html.contains("id=\"shift-grid\""));
    assert!(html.contains("id=\"staffing-coverage\""));
    assert!(html.contains("id=\"staffing-coverage-status\""));
    assert!(html.contains("id=\"shift-time-dialog\""));
    assert!(html.contains("id=\"shift-edit-start\" type=\"time\" step=\"900\""));
    assert!(html.contains("id=\"shift-edit-end\" type=\"time\" step=\"900\""));
    assert!(html.contains("id=\"draft-labor-cost\""));
    assert!(html.contains("id=\"draft-labor-cost-total\""));
    assert!(html.contains("id=\"draft-shift-deviation\""));
    assert!(html.contains("id=\"draft-shift-deviation-list\""));

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-TEST-STAFF', 'Test Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let staff_session = create_session(&pool, "S-TEST-STAFF")
        .await
        .expect("staff should receive a session");
    let forbidden = TestApp {
        router: admin.router.clone(),
        session: staff_session,
    }
    .oneshot(
        Request::builder()
            .uri("/admin/shift-builder")
            .body(Body::empty())
            .expect("request is valid"),
    )
    .await
    .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let unauthenticated = admin
        .router
        .oneshot(
            Request::builder()
                .uri("/admin/shift-builder")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(unauthenticated.status(), StatusCode::SEE_OTHER);
    assert_eq!(unauthenticated.headers().get("location").unwrap(), "/login");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_attendance_correction_requires_admin_and_returns_store_scoped_audit() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1'), ('U1', 'S2')",
    )
    .execute(&pool)
    .await
    .expect("staff should belong to both stores");
    let s1_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S1', '2026-11-01', 1793491200, 1793491200, 0, 1793520000, 1793520000, 15) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("S1 attendance should be inserted");
    let s2_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S2', '2026-11-01', 1793491200, 1793491200, 0, 1793520000, 1793520000, 30) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("S2 attendance should be inserted");

    let updated = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/admin/stores/S1/attendance/{s1_id}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "breakMinutes": 45,
                        "overtimeMinutesOverride": 90.5,
                        "reason": "店長承認"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(updated.status(), StatusCode::NO_CONTENT);

    let record_updated = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/admin/stores/S1/attendance/{s1_id}/record"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "clockInLocalTime": "09:15",
                        "clockOutLocalTime": "18:30",
                        "memo": "修正後メモ",
                        "transportCost": 1250,
                        "reason": "シフト表で確認"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(record_updated.status(), StatusCode::NO_CONTENT);

    let month_response = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/attendance?month=2026-11&staffId=U1")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(month_response.status(), StatusCode::OK);
    let month_body = month_response
        .into_body()
        .collect()
        .await
        .expect("updated month body is readable")
        .to_bytes();
    let month: Value = serde_json::from_slice(&month_body).expect("updated month is JSON");
    assert_eq!(month["staff"][0]["days"][0]["breakMinutes"], 45);
    assert_eq!(
        month["staff"][0]["days"][0]["overtimeMinutesOverride"],
        90.5
    );
    assert_eq!(month["staff"][0]["days"][0]["clockInLocalTime"], "09:15:00");
    assert_eq!(
        month["staff"][0]["days"][0]["clockOutLocalTime"],
        "18:30:00"
    );
    assert_eq!(month["staff"][0]["days"][0]["memo"], "修正後メモ");
    assert_eq!(month["staff"][0]["days"][0]["transportCost"], 1250.0);

    let audit_response = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/admin/stores/S1/attendance/{s1_id}/audit"))
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(audit_response.status(), StatusCode::OK);
    let audit_body = audit_response
        .into_body()
        .collect()
        .await
        .expect("audit body is readable")
        .to_bytes();
    let audit: Value = serde_json::from_slice(&audit_body).expect("audit is JSON");
    assert_eq!(audit.as_array().unwrap().len(), 2);
    assert_eq!(audit[0]["action"], "attendance.admin_override");
    assert_eq!(audit[0]["actorStaffId"], "S-TEST-ADMIN");
    assert_eq!(audit[0]["actorName"], "Test Administrator");
    assert_eq!(audit[0]["reason"], "店長承認");
    assert_eq!(audit[0]["before"]["breakMinutes"], 15);
    assert_eq!(audit[0]["after"]["breakMinutes"], 45);
    assert_eq!(audit[0]["after"]["overtimeMinutesOverride"], 90.5);

    let cross_store = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/admin/stores/S1/attendance/{s2_id}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "breakMinutes": 60,
                        "overtimeMinutesOverride": null,
                        "reason": "should be rejected"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(cross_store.status(), StatusCode::NOT_FOUND);
    let stored: (String, Option<i64>, Option<f64>) = sqlx::query_as(
        "SELECT store_id, break_minutes, CAST(overtime_minutes_override AS REAL) FROM attendance WHERE attendance_id = ?",
    )
    .bind(s2_id)
    .fetch_one(&pool)
    .await
    .expect("S2 attendance remains readable");
    assert_eq!(stored, ("S2".to_owned(), Some(30), None));

    let staff_session = create_session(&pool, "U1")
        .await
        .expect("staff should receive a session");
    let staff = TestApp {
        router: admin.router.clone(),
        session: staff_session,
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri(format!("/api/admin/stores/S1/attendance/{s1_id}/audit"))
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_proxy_attendance_requires_a_reason_and_retries_return_the_existing_row() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1')")
        .execute(&pool)
        .await
        .expect("staff should be assigned to the store");
    let request_body = json!({
        "staffId": "U1",
        "localDate": "2026-10-22",
        "clockInLocalTime": "09:00",
        "clockOutLocalTime": "17:00",
        "breakMinutes": 30,
        "overtimeMinutesOverride": 45.5,
        "reason": "本人確認済み",
    })
    .to_string();
    let created = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/attendance")
                .header("content-type", "application/json")
                .body(Body::from(request_body.clone()))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = created
        .into_body()
        .collect()
        .await
        .expect("created response body is readable")
        .to_bytes();
    let created_result: Value =
        serde_json::from_slice(&created_body).expect("created result is JSON");
    assert_eq!(created_result["created"], true);
    let attendance_id = created_result["attendanceId"].as_i64().unwrap();

    let retried = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/attendance")
                .header("content-type", "application/json")
                .body(Body::from(request_body))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(retried.status(), StatusCode::OK);
    let retried_body = retried
        .into_body()
        .collect()
        .await
        .expect("retry response body is readable")
        .to_bytes();
    let retried_result: Value = serde_json::from_slice(&retried_body).expect("retry is JSON");
    assert_eq!(retried_result["attendanceId"], attendance_id);
    assert_eq!(retried_result["created"], false);

    let audit_response = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/admin/stores/S1/attendance/{attendance_id}/audit"
                ))
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    let audit_body = audit_response
        .into_body()
        .collect()
        .await
        .expect("audit body is readable")
        .to_bytes();
    let audit: Value = serde_json::from_slice(&audit_body).expect("audit is JSON");
    assert_eq!(audit.as_array().unwrap().len(), 1);
    assert_eq!(audit[0]["actorStaffId"], "S-TEST-ADMIN");
    assert_eq!(audit[0]["reason"], "本人確認済み");
    assert!(audit[0]["before"].is_null());
    assert_eq!(audit[0]["after"]["clockInLocalTime"], "09:00");

    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM attendance WHERE staff_id = 'U1' AND store_id = 'S1' AND local_date = '2026-10-22'",
    )
    .fetch_one(&pool)
    .await
    .expect("attendance should be counted");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'attendance.proxy_create'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit should be counted");
    assert_eq!(count, 1);
    assert_eq!(audit_count, 1);

    let staff_session = create_session(&pool, "U1")
        .await
        .expect("staff should receive a session");
    let staff = TestApp {
        router: admin.router.clone(),
        session: staff_session,
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/attendance")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "staffId": "U1", "localDate": "2026-10-21", "clockInLocalTime": "09:00",
                        "clockOutLocalTime": null, "breakMinutes": null, "overtimeMinutesOverride": null,
                        "reason": "staff cannot proxy create"
                    })
                    .to_string(),
                ))
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_store_payroll_summary_reconciles_selected_store_and_month() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active'), ('S2', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Aki', 'staff', 'active', '2024-01-01'), ('U2', 'Mori', 'staff', 'active', '2024-01-01'), ('U3', 'Nori', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1'), ('U2', 'S1'), ('U1', 'S2'), ('U3', 'S2')",
    )
    .execute(&pool)
    .await
    .expect("memberships should be inserted");
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-SUMMARY', 'U1', 1200, '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("wage should be inserted");
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let settings = json!({
        "autoBreakEnabled": {"type": "boolean", "value": false},
        "breakRule1ThresholdHours": 6.0,
        "breakRule1Minutes": 45.0,
        "breakRule2ThresholdHours": 8.0,
        "breakRule2Minutes": 60.0,
        "nightShiftStartMinute": 1320,
        "nightShiftEndMinute": 300,
        "nightShiftRate": 1.25,
        "overtimeRate": 1.25
    })
    .to_string();
    let first_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, transport_cost, payroll_wage_id, payroll_hourly_wage, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES ('U1', 'S1', '2026-11-01', ?, 0, ?, 500, 'W-SUMMARY', 1200, 60, 8400, 0, 0, 8400, ?) RETURNING attendance_id",
    )
    .bind(timestamp("2026-11-01T00:00:00Z"))
    .bind(timestamp("2026-11-01T08:00:00Z"))
    .bind(&settings)
    .fetch_one(&pool)
    .await
    .expect("first shift should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, transport_cost, payroll_wage_id, payroll_hourly_wage, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES ('U1', 'S1', '2026-11-02', ?, 0, ?, 300, 'W-SUMMARY', 1200, 0, 2400, 0, 0, 2400, ?)",
    )
    .bind(timestamp("2026-11-02T09:00:00Z"))
    .bind(timestamp("2026-11-02T11:00:00Z"))
    .bind(&settings)
    .execute(&pool)
    .await
    .expect("second shift should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, transport_cost, payroll_wage_id, payroll_hourly_wage, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES ('U1', 'S2', '2026-11-01', ?, 0, ?, 10000, 'W-SUMMARY', 1200, 0, 12000, 0, 0, 12000, ?)",
    )
    .bind(timestamp("2026-11-01T00:00:00Z"))
    .bind(timestamp("2026-11-01T10:00:00Z"))
    .bind(&settings)
    .execute(&pool)
    .await
    .expect("other-store shift should be inserted");
    sqlx::query(
        "INSERT INTO daily_other_expenses (attendance_id, amount_yen, memo) VALUES (?, 200, 'meal'), ((SELECT attendance_id FROM attendance WHERE staff_id = 'U1' AND store_id = 'S1' ORDER BY attendance_id DESC LIMIT 1), 100, 'supplies'), ((SELECT attendance_id FROM attendance WHERE staff_id = 'U1' AND store_id = 'S2'), 990, 'other store')",
    )
    .bind(first_id)
    .execute(&pool)
    .await
    .expect("daily expenses should be inserted");
    sqlx::query(
        "INSERT INTO store_expenses (expense_id, store_id, target_month, label, amount_yen, created_by) VALUES ('SE-S1', 'S1', '2026-11', 'rent', 900, 'S-TEST-ADMIN'), ('SE-S2', 'S2', '2026-11', 'rent', 10000, 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("store expenses should be inserted");

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/payroll-summary?month=2026-11")
                .body(Body::empty())
                .expect("summary request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(response.status(), StatusCode::OK);
    let summary: Value = serde_json::from_slice(
        &response
            .into_body()
            .collect()
            .await
            .expect("summary body should be readable")
            .to_bytes(),
    )
    .expect("summary should be JSON");
    assert_eq!(summary["storeId"], "S1");
    assert_eq!(summary["storeName"], "Store One");
    assert_eq!(summary["targetMonth"], "2026-11");
    assert_eq!(summary["isLocked"], false);
    assert_eq!(summary["staff"].as_array().map(Vec::len), Some(2));
    let aki = summary["staff"]
        .as_array()
        .expect("staff should be a list")
        .iter()
        .find(|person| person["staffId"] == "U1")
        .expect("Aki should be listed");
    assert_eq!(aki["payrollStatus"], "calculated");
    assert_eq!(aki["attendanceCount"], 2);
    assert_eq!(aki["workedMinutes"], 540.0);
    assert_eq!(aki["nightMinutes"], 0.0);
    assert_eq!(aki["overtimeMinutes"], 0.0);
    assert_eq!(aki["payrollTotalYen"], 10800);
    assert_eq!(aki["transportCostYen"], 800.0);
    assert_eq!(aki["dailyOtherExpenseYen"], 300);
    assert_eq!(aki["grandTotalYen"], 11900.0);
    let no_attendance = summary["staff"]
        .as_array()
        .expect("staff should be a list")
        .iter()
        .find(|person| person["staffId"] == "U2")
        .expect("member without attendance should be listed");
    assert_eq!(no_attendance["payrollTotalYen"], 0);
    assert_eq!(summary["totals"]["workedMinutes"], 540.0);
    assert_eq!(summary["totals"]["payrollTotalYen"], 10800);
    assert_eq!(summary["totals"]["transportCostYen"], 800.0);
    assert_eq!(summary["totals"]["dailyOtherExpenseYen"], 300);
    assert_eq!(summary["totals"]["storeExpenseYen"], 900);
    assert_eq!(summary["totals"]["grandTotalYen"], 12800.0);
    let response_text = summary.to_string();
    assert!(!response_text.contains("Store Two"));
    assert!(!response_text.contains("Nori"));

    sqlx::query(
        "INSERT INTO payroll_month_locks (store_id, target_month, locked_by) VALUES ('S1', '2026-11', 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("payroll month should be locked for the export");
    let payroll_export = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/payroll.csv?month=2026-11")
                .body(Body::empty())
                .expect("payroll export request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(payroll_export.status(), StatusCode::OK);
    assert_eq!(
        payroll_export.headers()["content-disposition"],
        "attachment; filename=\"pallog-payroll-2026-11.csv\""
    );
    let payroll_csv = String::from_utf8(
        payroll_export
            .into_body()
            .collect()
            .await
            .expect("payroll CSV body should be readable")
            .to_bytes()
            .to_vec(),
    )
    .expect("payroll CSV should be UTF-8");
    assert!(payroll_csv.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]));
    assert_eq!(
        &payroll_csv[3..],
        concat!(
            "\"店舗ID\",\"店舗名\",\"対象月\",\"締め状態\",\"スタッフID\",\"氏名\",\"勤務日\",\"給与状態\",\"実働分\",\"深夜分\",\"残業分\",\"時給\",\"休憩分\",\"基本給\",\"深夜手当\",\"残業手当\",\"給与合計\"\r\n",
            "\"S1\",\"Store One\",\"2026-11\",\"締め済\",\"U1\",\"Aki\",\"2026-11-01\",\"計算済\",\"420\",\"0\",\"0\",\"1200\",\"60\",\"8400\",\"0\",\"0\",\"8400\"\r\n",
            "\"S1\",\"Store One\",\"2026-11\",\"締め済\",\"U1\",\"Aki\",\"2026-11-02\",\"計算済\",\"120\",\"0\",\"0\",\"1200\",\"0\",\"2400\",\"0\",\"0\",\"2400\"\r\n"
        )
    );
    assert!(!payroll_csv.contains("Store Two"));
    assert!(!payroll_csv.contains("2026-10-31"));
    assert!(!payroll_csv.contains("交通費"));
    assert!(!payroll_csv.contains("費用"));

    let staff_session = create_session(&pool, "U1")
        .await
        .expect("staff should receive a session");
    let staff_app = TestApp {
        router: app.router.clone(),
        session: staff_session,
    };
    let forbidden = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/payroll-summary?month=2026-11")
                .body(Body::empty())
                .expect("summary request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    let payroll_forbidden = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/payroll.csv?month=2026-11")
                .body(Body::empty())
                .expect("payroll export request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(payroll_forbidden.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_store_payroll_summary_keeps_uncomputed_values_null() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S-TEST-ADMIN', 'S1')",
    )
    .execute(&pool)
    .await
    .expect("admin membership should be inserted");
    let pending_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, transport_cost) VALUES ('S-TEST-ADMIN', 'S1', '2026-11-01', 1793491200, 0, 1793520000, 500) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("pending attendance should be inserted");
    sqlx::query("INSERT INTO daily_other_expenses (attendance_id, amount_yen) VALUES (?, 75)")
        .bind(pending_id)
        .execute(&pool)
        .await
        .expect("daily expense should be inserted");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/payroll-summary?month=2026-11")
                .body(Body::empty())
                .expect("summary request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(response.status(), StatusCode::OK);
    let summary: Value = serde_json::from_slice(
        &response
            .into_body()
            .collect()
            .await
            .expect("summary body should be readable")
            .to_bytes(),
    )
    .expect("summary should be JSON");
    assert_eq!(summary["staff"][0]["payrollStatus"], "pending");
    assert_eq!(summary["staff"][0]["payrollTotalYen"], Value::Null);
    assert_eq!(summary["staff"][0]["workedMinutes"], Value::Null);
    assert_eq!(summary["staff"][0]["grandTotalYen"], Value::Null);
    assert_eq!(summary["totals"]["payrollTotalYen"], Value::Null);
    assert_eq!(summary["totals"]["grandTotalYen"], Value::Null);
    assert_eq!(summary["totals"]["transportCostYen"], 500.0);
    assert_eq!(summary["totals"]["dailyOtherExpenseYen"], 75);

    let payroll_export = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/payroll.csv?month=2026-11")
                .body(Body::empty())
                .expect("payroll export request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(payroll_export.status(), StatusCode::OK);
    let payroll_csv = String::from_utf8(
        payroll_export
            .into_body()
            .collect()
            .await
            .expect("payroll CSV body should be readable")
            .to_bytes()
            .to_vec(),
    )
    .expect("payroll CSV should be UTF-8");
    let pending_line = payroll_csv
        .lines()
        .find(|line| line.contains("\"未計算\""))
        .expect("pending row should be exported");
    let pending_cells = pending_line.split(',').collect::<Vec<_>>();
    assert_eq!(pending_cells.len(), 17);
    assert_eq!(pending_cells[3], "\"未締め\"");
    assert_eq!(pending_cells[7], "\"未計算\"");
    assert!(pending_cells[8..].iter().all(|cell| *cell == "\"\""));
    assert!(!payroll_csv.contains("\"75\""));

    sqlx::query("UPDATE attendance SET payroll_base_pay = 1 WHERE attendance_id = ?")
        .bind(pending_id)
        .execute(&pool)
        .await
        .expect("test should create a partial payroll snapshot");
    let invalid_snapshot = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/payroll-summary?month=2026-11")
                .body(Body::empty())
                .expect("summary request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(invalid_snapshot.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let invalid_export_snapshot = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/S1/exports/payroll.csv?month=2026-11")
                .body(Body::empty())
                .expect("payroll export request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(
        invalid_export_snapshot.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn imported_payroll_archive_is_visible_in_admin_summary_and_self_scoped_staff_payroll() {
    let (admin_app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('UI-STORE', 'Synthetic Payroll Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("synthetic store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('UI-STAFF-A', 'Synthetic A', 'staff', 'active', '2024-01-01'), ('UI-STAFF-B', 'Synthetic B', 'staff', 'active', '2024-01-01'), ('UI-STAFF-C', 'Synthetic C', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("synthetic staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('UI-STAFF-A', 'UI-STORE'), ('UI-STAFF-C', 'UI-STORE')",
    )
    .execute(&pool)
    .await
    .expect("synthetic memberships should be inserted");
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let first_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay) VALUES ('UI-STAFF-A', 'UI-STORE', '2026-09-01', ?, ?, 0, 500, 60, 8400, 0, 0, 8400) RETURNING attendance_id",
    )
    .bind(timestamp("2026-09-01T00:00:00Z"))
    .bind(timestamp("2026-09-01T08:00:00Z"))
    .fetch_one(&pool)
    .await
    .expect("first imported-shape attendance should be inserted");
    let second_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay) VALUES ('UI-STAFF-A', 'UI-STORE', '2026-09-02', ?, ?, 0, 300, 0, 2400, 0, 0, 2400) RETURNING attendance_id",
    )
    .bind(timestamp("2026-09-02T09:00:00Z"))
    .bind(timestamp("2026-09-02T11:00:00Z"))
    .fetch_one(&pool)
    .await
    .expect("second imported-shape attendance should be inserted");
    sqlx::query(
        "INSERT INTO daily_other_expenses (attendance_id, amount_yen) VALUES (?, 200), (?, 100)",
    )
    .bind(first_attendance_id)
    .bind(second_attendance_id)
    .execute(&pool)
    .await
    .expect("daily expenses should be inserted");
    sqlx::query(
        "INSERT INTO store_expenses (expense_id, store_id, target_month, label, amount_yen, created_by) VALUES ('UI-EXPENSE', 'UI-STORE', '2026-09', 'Synthetic rent', 900, 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("store expense should be inserted");
    sqlx::query(
        "INSERT INTO migration_import_runs (source_sha256, operator_staff_id, outcome) VALUES (?, 'S-TEST-ADMIN', 'succeeded')",
    )
    .bind("a".repeat(64))
    .execute(&pool)
    .await
    .expect("successful synthetic import run should be inserted");
    let import_run_id: i64 = sqlx::query_scalar(
        "SELECT import_run_id FROM migration_import_runs WHERE source_sha256 = ?",
    )
    .bind("a".repeat(64))
    .fetch_one(&pool)
    .await
    .expect("synthetic import run should be available");
    sqlx::query(
        "INSERT INTO migration_payroll_summaries (import_run_id, store_id, staff_id, target_month, total_worked_minutes, total_night_minutes, total_overtime_minutes, total_base_pay, total_night_pay, total_overtime_pay, total_pay, source_locked) VALUES (?, 'UI-STORE', 'UI-STAFF-A', '2026-09', 540, 0, 0, 10800, 0, 0, 10800, 1), (?, 'UI-STORE', 'UI-STAFF-B', '2026-09', 0, 0, 0, 0, 0, 0, 0, 0)",
    )
    .bind(import_run_id)
    .bind(import_run_id)
    .execute(&pool)
    .await
    .expect("synthetic payroll archive should be inserted");

    let current_settings = json!({
        "autoBreakEnabled": {"type": "boolean", "value": false},
        "breakRule1ThresholdHours": 6.0,
        "breakRule1Minutes": 45.0,
        "breakRule2ThresholdHours": 8.0,
        "breakRule2Minutes": 60.0,
        "nightShiftStartMinute": 1320,
        "nightShiftEndMinute": 300,
        "nightShiftRate": 1.25,
        "overtimeRate": 1.25
    })
    .to_string();
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('UI-WAGE-CURRENT', 'UI-STAFF-A', 1200, '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("current calculated attendance should reference a wage");
    let current_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_out_at, clock_in_qr_used, transport_cost, payroll_wage_id, payroll_hourly_wage, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot) VALUES ('UI-STAFF-A', 'UI-STORE', '2026-09-04', ?, ?, 0, 250, 'UI-WAGE-CURRENT', 1200, 0, 1200, 0, 0, 1200, ?) RETURNING attendance_id",
    )
    .bind(timestamp("2026-09-04T00:00:00Z"))
    .bind(timestamp("2026-09-04T01:00:00Z"))
    .bind(&current_settings)
    .fetch_one(&pool)
    .await
    .expect("current Rust attendance should have a complete saved snapshot");
    let open_attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('UI-STAFF-A', 'UI-STORE', '2026-09-03', ?, 0) RETURNING attendance_id",
    )
    .bind(timestamp("2026-09-03T00:00:00Z"))
    .fetch_one(&pool)
    .await
    .expect("an open shift should start with an empty payroll snapshot");
    sqlx::query("INSERT INTO daily_other_expenses (attendance_id, amount_yen) VALUES (?, 50)")
        .bind(current_attendance_id)
        .execute(&pool)
        .await
        .expect("the current calculated row should retain its daily expense");

    let staff_session = create_session(&pool, "UI-STAFF-A")
        .await
        .expect("synthetic staff should receive a session");
    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: staff_session,
    };
    let admin_probe = payroll_api_status(
        &admin_app,
        "/api/admin/stores/UI-STORE/payroll-summary?month=2026-09",
    )
    .await;
    let staff_probe = payroll_api_status(&staff_app, "/api/staff/me/payroll?month=2026-09").await;
    assert_eq!(
        (admin_probe, staff_probe),
        (StatusCode::OK, StatusCode::OK),
        "an open empty shift and a complete current snapshot must not invalidate a verified payroll archive"
    );

    let admin_response = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/UI-STORE/payroll-summary?month=2026-09")
                .body(Body::empty())
                .expect("admin payroll request should be valid"),
        )
        .await
        .expect("admin payroll API should respond");
    assert_eq!(admin_response.status(), StatusCode::OK);
    let admin_summary: Value = serde_json::from_slice(
        &admin_response
            .into_body()
            .collect()
            .await
            .expect("admin payroll body should be readable")
            .to_bytes(),
    )
    .expect("admin payroll response should be JSON");
    assert_eq!(admin_summary["provenance"], "migration_archive");
    assert_eq!(admin_summary["isLocked"], false);
    assert_eq!(admin_summary["staff"].as_array().map(Vec::len), Some(2));
    let archived_staff = admin_summary["staff"]
        .as_array()
        .expect("admin staff rows should be an array")
        .iter()
        .find(|staff| staff["staffId"] == "UI-STAFF-A")
        .expect("archived staff should be included");
    assert_eq!(archived_staff["sourceLocked"], true);
    assert_eq!(archived_staff["payrollTotalYen"], 12000);
    assert_eq!(archived_staff["attendanceCount"], 3);
    assert_eq!(admin_summary["totals"]["workedMinutes"], 600.0);
    assert_eq!(admin_summary["totals"]["payrollTotalYen"], 12000);
    assert_eq!(admin_summary["totals"]["transportCostYen"], 1050.0);
    assert_eq!(admin_summary["totals"]["dailyOtherExpenseYen"], 350);
    assert_eq!(admin_summary["totals"]["storeExpenseYen"], 900);
    assert_eq!(admin_summary["totals"]["grandTotalYen"], 14300.0);
    let zero_archive_staff = admin_summary["staff"]
        .as_array()
        .expect("admin staff rows should be an array")
        .iter()
        .find(|staff| staff["staffId"] == "UI-STAFF-B")
        .expect("zero attendance archive row should be included");
    assert_eq!(zero_archive_staff["sourceLocked"], false);

    let staff_response = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/payroll?month=2026-09")
                .body(Body::empty())
                .expect("staff payroll request should be valid"),
        )
        .await
        .expect("staff payroll API should respond");
    assert_eq!(staff_response.status(), StatusCode::OK);
    let staff_body = staff_response
        .into_body()
        .collect()
        .await
        .expect("staff payroll body should be readable")
        .to_bytes();
    let staff_payroll: Value =
        serde_json::from_slice(&staff_body).expect("staff payroll should be JSON");
    assert_eq!(staff_payroll["staffId"], "UI-STAFF-A");
    assert_eq!(staff_payroll["targetMonth"], "2026-09");
    assert_eq!(staff_payroll["entries"].as_array().map(Vec::len), Some(3));
    let first_entry = staff_payroll["entries"]
        .as_array()
        .expect("staff entries should be an array")
        .iter()
        .find(|entry| entry["localDate"] == "2026-09-01")
        .expect("first date should be displayed");
    assert_eq!(first_entry["status"], "archived");
    assert_eq!(first_entry["sourceLocked"], true);
    assert_eq!(first_entry["hourlyWage"], Value::Null);
    assert_eq!(first_entry["breakMinutes"], 60.0);
    assert_eq!(first_entry["basePay"], 8400);
    assert_eq!(first_entry["totalPay"], 8400);
    let second_entry = staff_payroll["entries"]
        .as_array()
        .expect("staff entries should be an array")
        .iter()
        .find(|entry| entry["localDate"] == "2026-09-02")
        .expect("second date should be displayed");
    assert_eq!(second_entry["breakMinutes"], 0.0);
    assert_eq!(second_entry["totalPay"], 2400);
    let current_entry = staff_payroll["entries"]
        .as_array()
        .expect("staff entries should be an array")
        .iter()
        .find(|entry| entry["localDate"] == "2026-09-04")
        .expect("current calculated date should remain visible with an archive");
    assert_eq!(current_entry["status"], "calculated");
    assert_eq!(current_entry["sourceLocked"], Value::Null);
    assert_eq!(current_entry["hourlyWage"], 1200.0);
    assert_eq!(current_entry["basePay"], 1200);
    assert_eq!(current_entry["totalPay"], 1200);
    assert!(
        staff_payroll["entries"]
            .as_array()
            .expect("staff entries should be an array")
            .iter()
            .all(|entry| entry["localDate"] != "2026-09-03"),
        "open attendance must not be presented as a payroll entry"
    );
    sqlx::query("UPDATE attendance SET payroll_hourly_wage = 1200 WHERE attendance_id = ?")
        .bind(open_attendance_id)
        .execute(&pool)
        .await
        .expect("open attendance should be made partially populated for rejection checks");
    assert_imported_payroll_fails_closed(&admin_app, &staff_app).await;
    sqlx::query("UPDATE attendance SET payroll_hourly_wage = NULL WHERE attendance_id = ?")
        .bind(open_attendance_id)
        .execute(&pool)
        .await
        .expect("open attendance should return to its empty payroll snapshot");
    let staff_response_text =
        String::from_utf8(staff_body.to_vec()).expect("staff payroll response should be UTF-8");
    for excluded in ["UI-STAFF-B", "UI-STAFF-C", "Synthetic B", "Synthetic C"] {
        assert!(
            !staff_response_text.contains(excluded),
            "staff payroll response must exclude {excluded}"
        );
    }

    sqlx::query("UPDATE attendance SET payroll_break_minutes = NULL WHERE attendance_id = ?")
        .bind(first_attendance_id)
        .execute(&pool)
        .await
        .expect("archived break may be absent in the source importer");
    let null_break_response = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/payroll?month=2026-09")
                .body(Body::empty())
                .expect("staff payroll request should be valid"),
        )
        .await
        .expect("staff payroll API should respond to an absent legacy break");
    assert_eq!(null_break_response.status(), StatusCode::OK);
    let null_break_payroll: Value = serde_json::from_slice(
        &null_break_response
            .into_body()
            .collect()
            .await
            .expect("staff payroll body should be readable")
            .to_bytes(),
    )
    .expect("staff payroll response should be JSON");
    let archived_entry_without_break = null_break_payroll["entries"]
        .as_array()
        .expect("staff entries should be an array")
        .iter()
        .find(|entry| entry["localDate"] == "2026-09-01")
        .expect("first date should remain visible");
    assert_eq!(archived_entry_without_break["breakMinutes"], Value::Null);
    assert_eq!(archived_entry_without_break["totalPay"], 8400);
    sqlx::query("UPDATE attendance SET payroll_break_minutes = 60 WHERE attendance_id = ?")
        .bind(first_attendance_id)
        .execute(&pool)
        .await
        .expect("synthetic break should be restored for rejection checks");

    sqlx::query("UPDATE migration_import_runs SET outcome = 'rejected' WHERE import_run_id = ?")
        .bind(import_run_id)
        .execute(&pool)
        .await
        .expect("synthetic source archive should be marked unsuccessful");
    assert_imported_payroll_fails_closed(&admin_app, &staff_app).await;
    sqlx::query("UPDATE migration_import_runs SET outcome = 'succeeded' WHERE import_run_id = ?")
        .bind(import_run_id)
        .execute(&pool)
        .await
        .expect("synthetic source archive should be restored");

    sqlx::query("UPDATE attendance SET clock_out_at = NULL WHERE attendance_id = ?")
        .bind(first_attendance_id)
        .execute(&pool)
        .await
        .expect("synthetic attendance should be made open for validation");
    assert_imported_payroll_fails_closed(&admin_app, &staff_app).await;
    sqlx::query("UPDATE attendance SET clock_out_at = ? WHERE attendance_id = ?")
        .bind(timestamp("2026-09-01T08:00:00Z"))
        .bind(first_attendance_id)
        .execute(&pool)
        .await
        .expect("synthetic attendance should be closed again");

    sqlx::query("UPDATE attendance SET payroll_hourly_wage = 1200 WHERE attendance_id = ?")
        .bind(first_attendance_id)
        .execute(&pool)
        .await
        .expect("synthetic attendance should be made mixed for validation");
    assert_imported_payroll_fails_closed(&admin_app, &staff_app).await;
    sqlx::query("UPDATE attendance SET payroll_hourly_wage = NULL WHERE attendance_id = ?")
        .bind(first_attendance_id)
        .execute(&pool)
        .await
        .expect("synthetic attendance should return to importer shape");

    for (column, value, restore_value) in [
        ("payroll_base_pay", 8401, 8400),
        ("payroll_night_pay", 1, 0),
        ("payroll_overtime_pay", 1, 0),
        ("payroll_total_pay", 8401, 8400),
    ] {
        let update = format!("UPDATE attendance SET {column} = ? WHERE attendance_id = ?");
        sqlx::query(&update)
            .bind(value)
            .bind(first_attendance_id)
            .execute(&pool)
            .await
            .expect("synthetic pay component should be changed");
        assert_imported_payroll_fails_closed(&admin_app, &staff_app).await;
        sqlx::query(&update)
            .bind(restore_value)
            .bind(first_attendance_id)
            .execute(&pool)
            .await
            .expect("synthetic pay component should be restored");
    }

    sqlx::query(
        "DELETE FROM migration_payroll_summaries WHERE import_run_id = ? AND staff_id = 'UI-STAFF-A'",
    )
    .bind(import_run_id)
    .execute(&pool)
    .await
    .expect("synthetic source coverage should be removed");
    assert_imported_payroll_fails_closed(&admin_app, &staff_app).await;
    sqlx::query(
        "INSERT INTO migration_payroll_summaries (import_run_id, store_id, staff_id, target_month, total_worked_minutes, total_night_minutes, total_overtime_minutes, total_base_pay, total_night_pay, total_overtime_pay, total_pay, source_locked) VALUES (?, 'UI-STORE', 'UI-STAFF-A', '2026-09', 540, 0, 0, 10800, 0, 0, 10800, 1)",
    )
    .bind(import_run_id)
    .execute(&pool)
    .await
    .expect("synthetic source coverage should be restored");

    sqlx::query(
        "INSERT INTO migration_import_runs (source_sha256, operator_staff_id, outcome) VALUES (?, 'S-TEST-ADMIN', 'succeeded')",
    )
    .bind("b".repeat(64))
    .execute(&pool)
    .await
    .expect("second successful synthetic run should be inserted");
    let second_import_run_id: i64 = sqlx::query_scalar(
        "SELECT import_run_id FROM migration_import_runs WHERE source_sha256 = ?",
    )
    .bind("b".repeat(64))
    .fetch_one(&pool)
    .await
    .expect("second synthetic import run should be available");
    sqlx::query(
        "INSERT INTO migration_payroll_summaries (import_run_id, store_id, staff_id, target_month, total_worked_minutes, total_night_minutes, total_overtime_minutes, total_base_pay, total_night_pay, total_overtime_pay, total_pay, source_locked) VALUES (?, 'UI-STORE', 'UI-STAFF-A', '2026-09', 540, 0, 0, 10800, 0, 0, 10800, 1)",
    )
    .bind(second_import_run_id)
    .execute(&pool)
    .await
    .expect("second successful source summary should be inserted");
    assert_imported_payroll_fails_closed(&admin_app, &staff_app).await;
    sqlx::query("UPDATE migration_import_runs SET outcome = 'rejected' WHERE import_run_id = ?")
        .bind(second_import_run_id)
        .execute(&pool)
        .await
        .expect("second run should no longer be successful");

    sqlx::query(
        "UPDATE migration_payroll_summaries SET total_worked_minutes = 1 WHERE import_run_id = ? AND staff_id = 'UI-STAFF-B'",
    )
    .bind(import_run_id)
    .execute(&pool)
    .await
    .expect("archive-only row should be made nonzero for validation");
    assert_imported_payroll_fails_closed(&admin_app, &staff_app).await;
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn payroll_csv_export_is_formula_safe_admin_only_and_rejects_bad_snapshots() {
    let (admin, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('=S1', '=STORE', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("formula-like store values should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('=U1', '+SUM(1,1)', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("formula-like staff values should be inserted");
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('=U1', '=S1', '2026-11-01', 1793491200, 0)",
    )
    .execute(&pool)
    .await
    .expect("pending payroll row should be inserted");

    let response = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/=S1/exports/payroll.csv?month=2026-11")
                .body(Body::empty())
                .expect("payroll export request should be valid"),
        )
        .await
        .expect("router should respond");
    assert_eq!(response.status(), StatusCode::OK);
    let csv = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .expect("payroll CSV body should be readable")
            .to_bytes()
            .to_vec(),
    )
    .expect("payroll CSV should be UTF-8");
    for escaped_cell in ["\"'=S1\"", "\"'=STORE\"", "\"'=U1\"", "\"'+SUM(1,1)\""] {
        assert!(
            csv.contains(escaped_cell),
            "missing escaped cell {escaped_cell:?}"
        );
    }

    for (uri, expected) in [
        (
            "/api/admin/stores/=S1/exports/payroll.csv",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/=S1/exports/payroll.csv?month=2026-13",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/=S1/exports/payroll.csv?month=2026-11&storeId=S2",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/admin/stores/MISSING/exports/payroll.csv?month=2026-11",
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = admin
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("request is valid"),
            )
            .await
            .expect("router responds");
        assert_eq!(response.status(), expected, "{uri}");
    }
    let anonymous = admin
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/=S1/exports/payroll.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let staff = TestApp {
        router: admin.router.clone(),
        session: create_session(&pool, "=U1")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/=S1/exports/payroll.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    sqlx::query("UPDATE attendance SET payroll_base_pay = 1")
        .execute(&pool)
        .await
        .expect("test should create a partial payroll snapshot");
    let invalid_snapshot = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/=S1/exports/payroll.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(invalid_snapshot.status(), StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("DELETE FROM attendance")
        .execute(&pool)
        .await
        .expect("test row should be removed before database failure check");
    sqlx::query("DROP TABLE attendance")
        .execute(&pool)
        .await
        .expect("attendance source should be removed for database failure check");
    let database_error = admin
        .oneshot(
            Request::builder()
                .uri("/api/admin/stores/=S1/exports/payroll.csv?month=2026-11")
                .body(Body::empty())
                .expect("request is valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(database_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_payroll_month_lock_is_audited_atomic_and_blocks_attendance_edits() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-LOCK', 'S-TEST-ADMIN', 1200, '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("effective wage should be inserted");
    let clock_in = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("clock in should parse")
        .timestamp();
    let clock_out = chrono::DateTime::parse_from_rfc3339("2026-11-01T08:00:00Z")
        .expect("clock out should parse")
        .timestamp();
    let attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, break_minutes, transport_cost) VALUES ('S-TEST-ADMIN', 'S1', '2026-11-01', ?, 0, ?, 0, 0) RETURNING attendance_id",
    )
    .bind(clock_in)
    .bind(clock_out)
    .fetch_one(&pool)
    .await
    .expect("pending completed attendance should be inserted");
    let lock_uri = "/api/admin/stores/S1/payroll/2026-11/lock";
    let pending = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(lock_uri)
                .body(Body::empty())
                .expect("lock request should be valid"),
        )
        .await
        .expect("pending lock should respond");
    assert_eq!(pending.status(), StatusCode::CONFLICT);
    let lock_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM payroll_month_locks WHERE store_id = 'S1' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("lock count should be readable");
    assert_eq!(lock_count, 0);

    let settings = json!({
        "autoBreakEnabled": {"type": "boolean", "value": false},
        "breakRule1ThresholdHours": 6.0,
        "breakRule1Minutes": 45.0,
        "breakRule2ThresholdHours": 8.0,
        "breakRule2Minutes": 60.0,
        "nightShiftStartMinute": 1320,
        "nightShiftEndMinute": 300,
        "nightShiftRate": 1.25,
        "overtimeRate": 1.25
    })
    .to_string();
    sqlx::query(
        "UPDATE attendance SET payroll_wage_id = 'W-LOCK', payroll_hourly_wage = 1200, payroll_break_minutes = 0, payroll_base_pay = 0, payroll_night_pay = 0, payroll_overtime_pay = 0, payroll_total_pay = 0, payroll_settings_snapshot = ? WHERE attendance_id = ?",
    )
    .bind(settings)
    .bind(attendance_id)
    .execute(&pool)
    .await
    .expect("attendance payroll snapshot should be complete before locking");

    sqlx::query(
        "CREATE TRIGGER reject_payroll_lock_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'payroll.month_lock' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("lock audit failure should be simulated");
    let failed_lock = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(lock_uri)
                .body(Body::empty())
                .expect("lock request should be valid"),
        )
        .await
        .expect("failed lock should respond");
    assert_eq!(failed_lock.status(), StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("DROP TRIGGER reject_payroll_lock_audit")
        .execute(&pool)
        .await
        .expect("lock audit trigger should be removed");
    let lock_count_after_audit_failure: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM payroll_month_locks WHERE store_id = 'S1' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("lock count should be readable after rollback");
    assert_eq!(lock_count_after_audit_failure, 0);

    let locked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(lock_uri)
                .body(Body::empty())
                .expect("lock request should be valid"),
        )
        .await
        .expect("lock should respond");
    assert_eq!(locked.status(), StatusCode::OK);
    let locked_body = locked
        .into_body()
        .collect()
        .await
        .expect("lock response body should be readable")
        .to_bytes();
    let locked_result: Value = serde_json::from_slice(&locked_body).expect("lock result is JSON");
    assert_eq!(
        locked_result,
        json!({"storeId":"S1", "targetMonth":"2026-11", "isLocked":true})
    );
    let lock_audit: (String, String, String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, target_store_id, target_month, before_json, after_json FROM audit_log WHERE action = 'payroll.month_lock' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("lock audit should be stored");
    assert_eq!(lock_audit.0, "S-TEST-ADMIN");
    assert_eq!(lock_audit.1, "payroll.month_lock");
    assert_eq!(lock_audit.2, "S1");
    assert_eq!(lock_audit.3, "2026-11");
    assert_eq!(
        serde_json::from_str::<Value>(&lock_audit.4).unwrap()["isLocked"],
        false
    );
    assert_eq!(
        serde_json::from_str::<Value>(&lock_audit.5).unwrap()["isLocked"],
        true
    );

    let recompute_while_locked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/payroll/recompute/2026-11")
                .body(Body::empty())
                .expect("recompute request should be valid"),
        )
        .await
        .expect("locked recompute should respond");
    assert_eq!(recompute_while_locked.status(), StatusCode::CONFLICT);

    let blocked_edit = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/admin/stores/S1/attendance/{attendance_id}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"breakMinutes": 15, "overtimeMinutesOverride": null, "reason": "closed month"}).to_string(),
                ))
                .expect("attendance override request should be valid"),
        )
        .await
        .expect("locked attendance edit should respond");
    assert_eq!(blocked_edit.status(), StatusCode::CONFLICT);

    let blocked_wage_change = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/staff/S-TEST-ADMIN/wages")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"hourlyWage":1500.0, "effectiveFrom":"2026-11-15"}).to_string(),
                ))
                .expect("wage revision request should be valid"),
        )
        .await
        .expect("locked wage revision should respond");
    assert_eq!(blocked_wage_change.status(), StatusCode::CONFLICT);

    let staff_session = create_session(&pool, "U1")
        .await
        .expect("staff should receive a session");
    let staff_app = TestApp {
        router: app.router.clone(),
        session: staff_session,
    };
    let staff_unlock = staff_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/payroll/2026-11/unlock")
                .header("content-type", "application/json")
                .body(Body::from(json!({"reason":"unauthorized"}).to_string()))
                .expect("staff unlock request should be valid"),
        )
        .await
        .expect("staff unlock should respond");
    assert_eq!(staff_unlock.status(), StatusCode::FORBIDDEN);

    sqlx::query(
        "CREATE TRIGGER reject_payroll_unlock_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'payroll.month_unlock' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("unlock audit failure should be simulated");
    let failed_unlock = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/payroll/2026-11/unlock")
                .header("content-type", "application/json")
                .body(Body::from(json!({"reason":"再確認"}).to_string()))
                .expect("unlock request should be valid"),
        )
        .await
        .expect("failed unlock should respond");
    assert_eq!(failed_unlock.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let lock_remains_after_audit_failure: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM payroll_month_locks WHERE store_id = 'S1' AND target_month = '2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("lock should remain after failed unlock audit");
    assert_eq!(lock_remains_after_audit_failure, 1);
    sqlx::query("DROP TRIGGER reject_payroll_unlock_audit")
        .execute(&pool)
        .await
        .expect("unlock audit trigger should be removed");

    let invalid_reason = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/payroll/2026-11/unlock")
                .header("content-type", "application/json")
                .body(Body::from(json!({"reason":"  "}).to_string()))
                .expect("unlock request should be valid"),
        )
        .await
        .expect("invalid unlock reason should respond");
    assert_eq!(invalid_reason.status(), StatusCode::BAD_REQUEST);

    let unlocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/payroll/2026-11/unlock")
                .header("content-type", "application/json")
                .body(Body::from(json!({"reason":"  再確認のため  "}).to_string()))
                .expect("unlock request should be valid"),
        )
        .await
        .expect("unlock should respond");
    assert_eq!(unlocked.status(), StatusCode::OK);
    let audit: (String, String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, target_store_id, target_month, reason FROM audit_log WHERE action = 'payroll.month_unlock' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("unlock audit should be stored");
    assert_eq!(
        audit,
        (
            "S-TEST-ADMIN".to_owned(),
            "payroll.month_unlock".to_owned(),
            "S1".to_owned(),
            "2026-11".to_owned(),
            "再確認のため".to_owned()
        )
    );
    let (before_json, after_json): (String, String) = sqlx::query_as(
        "SELECT before_json, after_json FROM audit_log WHERE action = 'payroll.month_unlock' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("unlock audit state should be stored");
    assert_eq!(
        serde_json::from_str::<Value>(&before_json).unwrap()["isLocked"],
        true
    );
    assert_eq!(
        serde_json::from_str::<Value>(&after_json).unwrap()["isLocked"],
        false
    );

    let recompute_after_unlock = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/payroll/recompute/2026-11")
                .body(Body::empty())
                .expect("recompute request should be valid"),
        )
        .await
        .expect("unlocked recompute should respond");
    assert_eq!(recompute_after_unlock.status(), StatusCode::OK);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_global_shift_request_deadline_is_shared_validated_and_audited_atomically() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let setting_uri = "/api/admin/settings/shift-request-deadline";
    let admin_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings")
                .body(Body::empty())
                .expect("admin settings page request should be valid"),
        )
        .await
        .expect("admin settings page should respond");
    assert_eq!(admin_page.status(), StatusCode::OK);
    let admin_page_text = admin_page
        .into_body()
        .collect()
        .await
        .expect("admin settings page should be readable")
        .to_bytes();
    assert!(String::from_utf8_lossy(&admin_page_text).contains("全社設定"));
    let admin_settings_html = String::from_utf8_lossy(&admin_page_text);
    assert!(admin_settings_html.contains("id=\"payroll-break-form\""));
    assert!(admin_settings_html.contains("/api/admin/settings/payroll-breaks"));
    assert!(admin_settings_html.contains("function loadBreakSetting"));
    assert!(admin_settings_html.contains("id=\"payroll-night-form\""));
    assert!(admin_settings_html.contains("/api/admin/settings/payroll-night"));
    assert!(admin_settings_html.contains("function loadNightSetting"));
    let initial = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("deadline read should be valid"),
        )
        .await
        .expect("admin should read the global setting");
    assert_eq!(initial.status(), StatusCode::OK);
    let initial_json: Value = serde_json::from_slice(
        &initial
            .into_body()
            .collect()
            .await
            .expect("initial setting body should be readable")
            .to_bytes(),
    )
    .expect("initial setting should be JSON");
    assert_eq!(initial_json, json!({"day": null}));

    let staff_session = create_session(&pool, "U1")
        .await
        .expect("staff should receive a session");
    let staff_app = TestApp {
        router: app.router.clone(),
        session: staff_session,
    };
    let staff_page = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings")
                .body(Body::empty())
                .expect("staff settings page request should be valid"),
        )
        .await
        .expect("staff should be denied the admin settings page");
    assert_eq!(staff_page.status(), StatusCode::FORBIDDEN);
    let staff_read = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("staff read should be valid"),
        )
        .await
        .expect("staff read should be denied");
    assert_eq!(staff_read.status(), StatusCode::FORBIDDEN);
    let staff_write = staff_app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({"day":15}).to_string()))
                .expect("staff write should be valid"),
        )
        .await
        .expect("staff write should be denied");
    assert_eq!(staff_write.status(), StatusCode::FORBIDDEN);

    for invalid_day in [0, 32] {
        let invalid = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(setting_uri)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"day":invalid_day}).to_string()))
                    .expect("invalid deadline request should be valid HTTP"),
            )
            .await
            .expect("invalid day should respond");
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }
    let unset_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM global_settings WHERE setting_key = 'shiftRequestDeadlineDay'",
    )
    .fetch_one(&pool)
    .await
    .expect("unset global setting should be queryable");
    assert_eq!(unset_count, 0);

    let saved = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({"day":15}).to_string()))
                .expect("deadline save should be valid"),
        )
        .await
        .expect("admin should save the deadline");
    assert_eq!(saved.status(), StatusCode::OK);
    let saved_json: Value = serde_json::from_slice(
        &saved
            .into_body()
            .collect()
            .await
            .expect("saved setting body should be readable")
            .to_bytes(),
    )
    .expect("saved setting should be JSON");
    assert_eq!(saved_json, json!({"day":15}));

    sqlx::query(
        "CREATE TRIGGER reject_global_setting_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'global_setting.update' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("global setting audit failure should be simulated");
    let failed_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({"day":20}).to_string()))
                .expect("deadline save should be valid"),
        )
        .await
        .expect("audit failure should respond");
    assert_eq!(failed_update.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let value_after_audit_failure: String = sqlx::query_scalar(
        "SELECT setting_value FROM global_settings WHERE setting_key = 'shiftRequestDeadlineDay'",
    )
    .fetch_one(&pool)
    .await
    .expect("stored setting should remain readable after rollback");
    assert_eq!(value_after_audit_failure, "15");
    sqlx::query("DROP TRIGGER reject_global_setting_audit")
        .execute(&pool)
        .await
        .expect("audit failure trigger should be removed");

    let updated = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({"day":20}).to_string()))
                .expect("deadline update should be valid"),
        )
        .await
        .expect("admin should update the deadline");
    assert_eq!(updated.status(), StatusCode::OK);
    let latest_audit: (String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, before_json, after_json FROM audit_log WHERE action = 'global_setting.update' ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("global setting audit should be stored");
    assert_eq!(latest_audit.0, "S-TEST-ADMIN");
    assert_eq!(latest_audit.1, "global_setting.update");
    assert_eq!(
        serde_json::from_str::<Value>(&latest_audit.2).unwrap()["day"],
        15
    );
    assert_eq!(
        serde_json::from_str::<Value>(&latest_audit.3).unwrap()["day"],
        20
    );

    let reloaded = app
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("deadline read should be valid"),
        )
        .await
        .expect("admin should read the updated global setting");
    assert_eq!(reloaded.status(), StatusCode::OK);
    let reloaded_json: Value = serde_json::from_slice(
        &reloaded
            .into_body()
            .collect()
            .await
            .expect("reloaded setting body should be readable")
            .to_bytes(),
    )
    .expect("reloaded setting should be JSON");
    assert_eq!(reloaded_json, json!({"day":20}));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_global_payroll_break_settings_are_shared_validated_and_audited_atomically() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let setting_uri = "/api/admin/settings/payroll-breaks";
    let initial = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("global payroll break read should be valid"),
        )
        .await
        .expect("admin should read the global payroll break setting");
    assert_eq!(initial.status(), StatusCode::OK);
    let initial_json: Value = serde_json::from_slice(
        &initial
            .into_body()
            .collect()
            .await
            .expect("initial setting body should be readable")
            .to_bytes(),
    )
    .expect("initial setting should be JSON");
    assert_eq!(
        initial_json,
        json!({
            "autoBreakEnabled": false,
            "breakRule1ThresholdHours": 6.0,
            "breakRule1Minutes": 45.0,
            "breakRule2ThresholdHours": 8.0,
            "breakRule2Minutes": 60.0
        })
    );

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let staff_read = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("staff read should be valid"),
        )
        .await
        .expect("staff read should be denied");
    assert_eq!(staff_read.status(), StatusCode::FORBIDDEN);
    let staff_write = staff_app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "autoBreakEnabled": true,
                        "breakRule1ThresholdHours": 6.0,
                        "breakRule1Minutes": 45.0,
                        "breakRule2ThresholdHours": 8.0,
                        "breakRule2Minutes": 60.0
                    })
                    .to_string(),
                ))
                .expect("staff write should be valid"),
        )
        .await
        .expect("staff write should be denied");
    assert_eq!(staff_write.status(), StatusCode::FORBIDDEN);

    for invalid_setting in [
        json!({
            "autoBreakEnabled": true,
            "breakRule1ThresholdHours": -1.0,
            "breakRule1Minutes": 45.0,
            "breakRule2ThresholdHours": 8.0,
            "breakRule2Minutes": 60.0
        }),
        json!({
            "autoBreakEnabled": true,
            "breakRule1ThresholdHours": 8.0,
            "breakRule1Minutes": 45.0,
            "breakRule2ThresholdHours": 8.0,
            "breakRule2Minutes": 60.0
        }),
        json!({
            "autoBreakEnabled": true,
            "breakRule1ThresholdHours": 6.0,
            "breakRule1Minutes": -1.0,
            "breakRule2ThresholdHours": 8.0,
            "breakRule2Minutes": 60.0
        }),
        json!({
            "autoBreakEnabled": true,
            "breakRule1ThresholdHours": 6.0,
            "breakRule1Minutes": 45.0,
            "breakRule2ThresholdHours": 8.0,
            "breakRule2Minutes": 1441.0
        }),
    ] {
        let invalid = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(setting_uri)
                    .header("content-type", "application/json")
                    .body(Body::from(invalid_setting.to_string()))
                    .expect("invalid setting request should be valid HTTP"),
            )
            .await
            .expect("invalid global payroll setting should respond");
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }
    let no_invalid_write: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM global_settings WHERE setting_key = 'payrollBreakSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("global settings should be readable");
    assert_eq!(no_invalid_write, 0);

    let valid_setting = json!({
        "autoBreakEnabled": true,
        "breakRule1ThresholdHours": 6.0,
        "breakRule1Minutes": 45.0,
        "breakRule2ThresholdHours": 8.0,
        "breakRule2Minutes": 60.0
    });
    let saved = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(valid_setting.to_string()))
                .expect("payroll break save should be valid"),
        )
        .await
        .expect("admin should save global payroll break rules");
    assert_eq!(saved.status(), StatusCode::OK);
    let saved_json: Value = serde_json::from_slice(
        &saved
            .into_body()
            .collect()
            .await
            .expect("saved setting body should be readable")
            .to_bytes(),
    )
    .expect("saved setting should be JSON");
    assert_eq!(saved_json, valid_setting);

    let first_audit: (String, String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, entity_id, before_json, after_json FROM audit_log WHERE action = 'global_setting.update' AND entity_id = 'payrollBreakSettings' ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("setting audit should be stored");
    assert_eq!(first_audit.0, "S-TEST-ADMIN");
    assert_eq!(first_audit.1, "global_setting.update");
    assert_eq!(first_audit.2, "payrollBreakSettings");
    assert_eq!(
        serde_json::from_str::<Value>(&first_audit.3).unwrap(),
        Value::Null
    );
    assert_eq!(
        serde_json::from_str::<Value>(&first_audit.4).unwrap(),
        valid_setting
    );

    sqlx::query(
        "CREATE TRIGGER reject_payroll_break_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'global_setting.update' AND NEW.entity_id = 'payrollBreakSettings' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("setting audit failure should be simulated");
    let failed_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "autoBreakEnabled": false,
                        "breakRule1ThresholdHours": 5.0,
                        "breakRule1Minutes": 30.0,
                        "breakRule2ThresholdHours": 7.0,
                        "breakRule2Minutes": 45.0
                    })
                    .to_string(),
                ))
                .expect("payroll break update should be valid"),
        )
        .await
        .expect("audit failure should respond");
    assert_eq!(failed_update.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let retained: String = sqlx::query_scalar(
        "SELECT setting_value FROM global_settings WHERE setting_key = 'payrollBreakSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("saved setting should remain readable after rollback");
    assert_eq!(
        serde_json::from_str::<Value>(&retained).unwrap(),
        valid_setting
    );
    sqlx::query("DROP TRIGGER reject_payroll_break_audit")
        .execute(&pool)
        .await
        .expect("audit failure trigger should be removed");

    let reloaded = app
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("setting reload should be valid"),
        )
        .await
        .expect("admin should reload global payroll break setting");
    assert_eq!(reloaded.status(), StatusCode::OK);
    let reloaded_json: Value = serde_json::from_slice(
        &reloaded
            .into_body()
            .collect()
            .await
            .expect("reloaded setting body should be readable")
            .to_bytes(),
    )
    .expect("reloaded setting should be JSON");
    assert_eq!(reloaded_json, valid_setting);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_global_payroll_night_settings_are_shared_validated_and_audited_atomically() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let setting_uri = "/api/admin/settings/payroll-night";
    let initial = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("night setting read should be valid"),
        )
        .await
        .expect("admin should read the global night setting");
    assert_eq!(initial.status(), StatusCode::OK);
    let initial_json: Value = serde_json::from_slice(
        &initial
            .into_body()
            .collect()
            .await
            .expect("initial setting body should be readable")
            .to_bytes(),
    )
    .expect("initial setting should be JSON");
    assert_eq!(
        initial_json,
        json!({
            "nightShiftStartMinute": 1320,
            "nightShiftEndMinute": 300,
            "nightShiftRate": 1.25
        })
    );

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let staff_read = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("staff read should be valid"),
        )
        .await
        .expect("staff read should be denied");
    assert_eq!(staff_read.status(), StatusCode::FORBIDDEN);
    let staff_write = staff_app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "nightShiftStartMinute": 1200,
                        "nightShiftEndMinute": 300,
                        "nightShiftRate": 1.5
                    })
                    .to_string(),
                ))
                .expect("staff write should be valid"),
        )
        .await
        .expect("staff write should be denied");
    assert_eq!(staff_write.status(), StatusCode::FORBIDDEN);

    for invalid_setting in [
        json!({
            "nightShiftStartMinute": -1,
            "nightShiftEndMinute": 300,
            "nightShiftRate": 1.5
        }),
        json!({
            "nightShiftStartMinute": 1440,
            "nightShiftEndMinute": 300,
            "nightShiftRate": 1.5
        }),
        json!({
            "nightShiftStartMinute": 300,
            "nightShiftEndMinute": 300,
            "nightShiftRate": 1.5
        }),
        json!({
            "nightShiftStartMinute": 1200,
            "nightShiftEndMinute": 300,
            "nightShiftRate": 0.99
        }),
        json!({
            "nightShiftStartMinute": 1200,
            "nightShiftEndMinute": 300,
            "nightShiftRate": 10.01
        }),
    ] {
        let invalid = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(setting_uri)
                    .header("content-type", "application/json")
                    .body(Body::from(invalid_setting.to_string()))
                    .expect("invalid setting should be valid HTTP"),
            )
            .await
            .expect("invalid global night setting should respond");
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }
    let no_invalid_write: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM global_settings WHERE setting_key = 'payrollNightSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("global settings should be readable");
    assert_eq!(no_invalid_write, 0);

    let valid_setting = json!({
        "nightShiftStartMinute": 1200,
        "nightShiftEndMinute": 300,
        "nightShiftRate": 1.5
    });
    let saved = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(valid_setting.to_string()))
                .expect("night setting save should be valid"),
        )
        .await
        .expect("admin should save global night settings");
    assert_eq!(saved.status(), StatusCode::OK);
    let saved_json: Value = serde_json::from_slice(
        &saved
            .into_body()
            .collect()
            .await
            .expect("saved setting body should be readable")
            .to_bytes(),
    )
    .expect("saved setting should be JSON");
    assert_eq!(saved_json, valid_setting);

    let first_audit: (String, String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, entity_id, before_json, after_json FROM audit_log WHERE action = 'global_setting.update' AND entity_id = 'payrollNightSettings' ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("setting audit should be stored");
    assert_eq!(first_audit.0, "S-TEST-ADMIN");
    assert_eq!(first_audit.1, "global_setting.update");
    assert_eq!(first_audit.2, "payrollNightSettings");
    assert_eq!(
        serde_json::from_str::<Value>(&first_audit.3).unwrap(),
        Value::Null
    );
    assert_eq!(
        serde_json::from_str::<Value>(&first_audit.4).unwrap(),
        valid_setting
    );

    sqlx::query(
        "CREATE TRIGGER reject_payroll_night_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'global_setting.update' AND NEW.entity_id = 'payrollNightSettings' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("setting audit failure should be simulated");
    let failed_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "nightShiftStartMinute": 1320,
                        "nightShiftEndMinute": 300,
                        "nightShiftRate": 1.25
                    })
                    .to_string(),
                ))
                .expect("night setting update should be valid"),
        )
        .await
        .expect("audit failure should respond");
    assert_eq!(failed_update.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let retained: String = sqlx::query_scalar(
        "SELECT setting_value FROM global_settings WHERE setting_key = 'payrollNightSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("saved setting should remain readable after rollback");
    assert_eq!(
        serde_json::from_str::<Value>(&retained).unwrap(),
        valid_setting
    );
    sqlx::query("DROP TRIGGER reject_payroll_night_audit")
        .execute(&pool)
        .await
        .expect("audit failure trigger should be removed");

    let reloaded = app
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("setting reload should be valid"),
        )
        .await
        .expect("admin should reload global night setting");
    assert_eq!(reloaded.status(), StatusCode::OK);
    let reloaded_json: Value = serde_json::from_slice(
        &reloaded
            .into_body()
            .collect()
            .await
            .expect("reloaded setting body should be readable")
            .to_bytes(),
    )
    .expect("reloaded setting should be JSON");
    assert_eq!(reloaded_json, valid_setting);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_global_payroll_overtime_settings_are_shared_validated_and_audited_atomically() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let setting_uri = "/api/admin/settings/payroll-overtime";
    let initial = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("overtime setting read should be valid"),
        )
        .await
        .expect("admin should read the global overtime setting");
    assert_eq!(initial.status(), StatusCode::OK);
    let initial_json: Value = serde_json::from_slice(
        &initial
            .into_body()
            .collect()
            .await
            .expect("initial setting body should be readable")
            .to_bytes(),
    )
    .expect("initial setting should be JSON");
    assert_eq!(initial_json, json!({ "overtimeRate": 1.25 }));

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let staff_read = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("staff read should be valid"),
        )
        .await
        .expect("staff read should be denied");
    assert_eq!(staff_read.status(), StatusCode::FORBIDDEN);
    let staff_write = staff_app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "overtimeRate": 1.5 }).to_string()))
                .expect("staff write should be valid"),
        )
        .await
        .expect("staff write should be denied");
    assert_eq!(staff_write.status(), StatusCode::FORBIDDEN);

    for invalid_payload in [
        json!({ "overtimeRate": 0.0 }).to_string(),
        json!({ "overtimeRate": -0.01 }).to_string(),
        r#"{"overtimeRate":1e999}"#.to_owned(),
    ] {
        let invalid = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(setting_uri)
                    .header("content-type", "application/json")
                    .body(Body::from(invalid_payload))
                    .expect("invalid setting should be valid HTTP"),
            )
            .await
            .expect("invalid global overtime setting should respond");
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }
    let no_invalid_write: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM global_settings WHERE setting_key = 'payrollOvertimeSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("global settings should be readable");
    assert_eq!(no_invalid_write, 0);

    let valid_setting = json!({ "overtimeRate": 1.5 });
    let saved = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(valid_setting.to_string()))
                .expect("overtime setting save should be valid"),
        )
        .await
        .expect("admin should save global overtime settings");
    assert_eq!(saved.status(), StatusCode::OK);
    let saved_json: Value = serde_json::from_slice(
        &saved
            .into_body()
            .collect()
            .await
            .expect("saved setting body should be readable")
            .to_bytes(),
    )
    .expect("saved setting should be JSON");
    assert_eq!(saved_json, valid_setting);

    let first_audit: (String, String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, entity_id, before_json, after_json FROM audit_log WHERE action = 'global_setting.update' AND entity_id = 'payrollOvertimeSettings' ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("setting audit should be stored");
    assert_eq!(first_audit.0, "S-TEST-ADMIN");
    assert_eq!(first_audit.1, "global_setting.update");
    assert_eq!(first_audit.2, "payrollOvertimeSettings");
    assert_eq!(
        serde_json::from_str::<Value>(&first_audit.3).unwrap(),
        Value::Null
    );
    assert_eq!(
        serde_json::from_str::<Value>(&first_audit.4).unwrap(),
        valid_setting
    );

    sqlx::query(
        "CREATE TRIGGER reject_payroll_overtime_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'global_setting.update' AND NEW.entity_id = 'payrollOvertimeSettings' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("setting audit failure should be simulated");
    let failed_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "overtimeRate": 1.75 }).to_string()))
                .expect("overtime setting update should be valid"),
        )
        .await
        .expect("audit failure should respond");
    assert_eq!(failed_update.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let retained: String = sqlx::query_scalar(
        "SELECT setting_value FROM global_settings WHERE setting_key = 'payrollOvertimeSettings'",
    )
    .fetch_one(&pool)
    .await
    .expect("saved setting should remain readable after rollback");
    assert_eq!(
        serde_json::from_str::<Value>(&retained).unwrap(),
        valid_setting
    );
    sqlx::query("DROP TRIGGER reject_payroll_overtime_audit")
        .execute(&pool)
        .await
        .expect("audit failure trigger should be removed");

    let reloaded = app
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("setting reload should be valid"),
        )
        .await
        .expect("admin should reload global overtime setting");
    assert_eq!(reloaded.status(), StatusCode::OK);
    let reloaded_json: Value = serde_json::from_slice(
        &reloaded
            .into_body()
            .collect()
            .await
            .expect("reloaded setting body should be readable")
            .to_bytes(),
    )
    .expect("reloaded setting should be JSON");
    assert_eq!(reloaded_json, valid_setting);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_global_self_edit_window_settings_are_validated_and_audited_atomically() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let setting_uri = "/api/admin/settings/attendance-edit-window";

    // Arrange
    let initial = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("setting read should be valid"),
        )
        .await
        .expect("admin should read the default setting");
    assert_eq!(initial.status(), StatusCode::OK);

    // Act
    let initial_json: Value = serde_json::from_slice(
        &initial
            .into_body()
            .collect()
            .await
            .expect("initial setting body should be readable")
            .to_bytes(),
    )
    .expect("initial setting should be JSON");

    // Assert
    assert_eq!(initial_json, json!({ "selfEditWindowMinutes": 60 }));

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "U1")
            .await
            .expect("staff should receive a session"),
    };
    let staff_read = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("staff read should be valid HTTP"),
        )
        .await
        .expect("staff read should be denied");
    assert_eq!(staff_read.status(), StatusCode::FORBIDDEN);
    let staff_write = staff_app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "selfEditWindowMinutes": 60 }).to_string(),
                ))
                .expect("staff write should be valid HTTP"),
        )
        .await
        .expect("staff write should be denied");
    assert_eq!(staff_write.status(), StatusCode::FORBIDDEN);

    for invalid_payload in [
        json!({ "selfEditWindowMinutes": -1 }).to_string(),
        json!({ "selfEditWindowMinutes": 1441 }).to_string(),
        json!({ "selfEditWindowMinutes": 1.5 }).to_string(),
    ] {
        let invalid = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(setting_uri)
                    .header("content-type", "application/json")
                    .body(Body::from(invalid_payload))
                    .expect("invalid setting should be valid HTTP"),
            )
            .await
            .expect("invalid setting should respond");
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }
    let no_invalid_write: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM global_settings WHERE setting_key = 'selfEditWindowMinutes'",
    )
    .fetch_one(&pool)
    .await
    .expect("global settings should be readable");
    assert_eq!(no_invalid_write, 0);

    let valid_setting = json!({ "selfEditWindowMinutes": 60 });
    let saved = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(valid_setting.to_string()))
                .expect("valid setting save should be valid HTTP"),
        )
        .await
        .expect("admin should save the setting");
    assert_eq!(saved.status(), StatusCode::OK);
    let saved_json: Value = serde_json::from_slice(
        &saved
            .into_body()
            .collect()
            .await
            .expect("saved setting body should be readable")
            .to_bytes(),
    )
    .expect("saved setting should be JSON");
    assert_eq!(saved_json, valid_setting);

    let first_audit: (String, String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, entity_id, before_json, after_json FROM audit_log WHERE action = 'global_setting.update' AND entity_id = 'selfEditWindowMinutes' ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("setting audit should be stored");
    assert_eq!(first_audit.0, "S-TEST-ADMIN");
    assert_eq!(first_audit.1, "global_setting.update");
    assert_eq!(first_audit.2, "selfEditWindowMinutes");
    assert_eq!(
        serde_json::from_str::<Value>(&first_audit.3).unwrap(),
        Value::Null
    );
    assert_eq!(
        serde_json::from_str::<Value>(&first_audit.4).unwrap(),
        valid_setting
    );

    for allowed_minutes in [1440, 0] {
        let allowed_setting = json!({ "selfEditWindowMinutes": allowed_minutes });
        let allowed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(setting_uri)
                    .header("content-type", "application/json")
                    .body(Body::from(allowed_setting.to_string()))
                    .expect("boundary setting should be valid HTTP"),
            )
            .await
            .expect("boundary setting should respond");
        assert_eq!(allowed.status(), StatusCode::OK);
        let allowed_json: Value = serde_json::from_slice(
            &allowed
                .into_body()
                .collect()
                .await
                .expect("boundary setting response should be readable")
                .to_bytes(),
        )
        .expect("boundary setting response should be JSON");
        assert_eq!(allowed_json, allowed_setting);
    }
    let restored = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(valid_setting.to_string()))
                .expect("setting restore should be valid HTTP"),
        )
        .await
        .expect("setting should be restored for audit rollback test");
    assert_eq!(restored.status(), StatusCode::OK);

    sqlx::query(
        "CREATE TRIGGER reject_self_edit_window_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'global_setting.update' AND NEW.entity_id = 'selfEditWindowMinutes' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit failure should be simulated");
    let failed_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(setting_uri)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "selfEditWindowMinutes": 30 }).to_string(),
                ))
                .expect("setting update should be valid HTTP"),
        )
        .await
        .expect("audit failure should respond");
    assert_eq!(failed_update.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let retained: String = sqlx::query_scalar(
        "SELECT setting_value FROM global_settings WHERE setting_key = 'selfEditWindowMinutes'",
    )
    .fetch_one(&pool)
    .await
    .expect("saved setting should remain readable after rollback");
    assert_eq!(
        serde_json::from_str::<Value>(&retained).unwrap(),
        valid_setting
    );
    sqlx::query("DROP TRIGGER reject_self_edit_window_audit")
        .execute(&pool)
        .await
        .expect("audit trigger should be removed");

    sqlx::query(
        "UPDATE global_settings SET setting_value = ? WHERE setting_key = 'selfEditWindowMinutes'",
    )
    .bind(json!({ "selfEditWindowMinutes": -1 }).to_string())
    .execute(&pool)
    .await
    .expect("corrupt setting should be written for the read failure test");
    let corrupt_read = app
        .oneshot(
            Request::builder()
                .uri(setting_uri)
                .body(Body::empty())
                .expect("corrupt setting read should be valid HTTP"),
        )
        .await
        .expect("corrupt setting should respond");
    assert_eq!(corrupt_read.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_can_toggle_passcode_login_when_google_is_configured() {
    let google = GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .expect("Google test configuration should be valid"),
        Arc::new(DisabledProviderClient::default()),
    );
    let (app, pool, path) =
        test_app_with_login_methods(LoginMethods::new(true, Some(Arc::new(google)))).await;
    let settings_uri = "/api/admin/settings/auth-methods/passcode";

    let initial = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("settings read should be valid HTTP"),
        )
        .await
        .expect("admin should read passcode settings");
    assert_eq!(initial.status(), StatusCode::OK);
    assert!(
        initial.headers()[axum::http::header::CACHE_CONTROL]
            .to_str()
            .expect("admin setting response should include cache policy")
            .contains("no-store")
    );
    let initial_json: Value = serde_json::from_slice(
        &initial
            .into_body()
            .collect()
            .await
            .expect("initial setting body should be readable")
            .to_bytes(),
    )
    .expect("initial setting should be JSON");
    assert_eq!(initial_json, json!({ "enabled": true }));

    let options = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .expect("login options request should be valid"),
        )
        .await
        .expect("login options should respond");
    let options_json: Value = serde_json::from_slice(
        &options
            .into_body()
            .collect()
            .await
            .expect("login options body should be readable")
            .to_bytes(),
    )
    .expect("login options should be JSON");
    assert_eq!(
        options_json,
        json!({ "passcodeEnabled": true, "googleEnabled": true })
    );

    let disabled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .expect("passcode setting update should be valid HTTP"),
        )
        .await
        .expect("admin should disable passcode login");
    assert_eq!(disabled.status(), StatusCode::OK);

    let options_after_disable = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .expect("login options request should be valid"),
        )
        .await
        .expect("login options should respond after disabling passcode");
    let options_after_disable_json: Value = serde_json::from_slice(
        &options_after_disable
            .into_body()
            .collect()
            .await
            .expect("login options body should be readable")
            .to_bytes(),
    )
    .expect("login options should be JSON");
    assert_eq!(
        options_after_disable_json,
        json!({ "passcodeEnabled": false, "googleEnabled": true })
    );

    let disabled_login = app
        .router
        .clone()
        .oneshot(passcode_login_request("U1", "12345678", "192.0.2.10:1234"))
        .await
        .expect("disabled passcode endpoint should respond");
    assert_eq!(disabled_login.status(), StatusCode::NOT_FOUND);

    let enabled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": true }).to_string()))
                .expect("passcode setting update should be valid HTTP"),
        )
        .await
        .expect("admin should re-enable passcode login");
    assert_eq!(enabled.status(), StatusCode::OK);

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'global_setting' AND entity_id = 'passcodeLoginEnabled' AND action = 'global_setting.update'",
    )
    .fetch_one(&pool)
    .await
    .expect("passcode setting changes should be audited");
    assert_eq!(audit_count, 2);
    let latest_audit: (String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, before_json, after_json, action FROM audit_log WHERE entity_type = 'global_setting' AND entity_id = 'passcodeLoginEnabled' ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("latest passcode setting audit should be readable");
    assert_eq!(latest_audit.0, "S-TEST-ADMIN");
    assert_eq!(
        serde_json::from_str::<Value>(&latest_audit.1).unwrap(),
        json!({ "enabled": false })
    );
    assert_eq!(
        serde_json::from_str::<Value>(&latest_audit.2).unwrap(),
        json!({ "enabled": true })
    );
    assert_eq!(latest_audit.3, "global_setting.update");

    sqlx::query(
        "CREATE TRIGGER reject_passcode_login_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'global_setting.update' AND NEW.entity_id = 'passcodeLoginEnabled' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit failure should be simulated");
    let failed_disable = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .expect("passcode setting update should be valid HTTP"),
        )
        .await
        .expect("audit failure should respond");
    assert_eq!(failed_disable.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let retained: String = sqlx::query_scalar(
        "SELECT setting_value FROM global_settings WHERE setting_key = 'passcodeLoginEnabled'",
    )
    .fetch_one(&pool)
    .await
    .expect("saved passcode setting should remain readable after audit failure");
    assert_eq!(
        serde_json::from_str::<Value>(&retained).unwrap(),
        json!({ "enabled": true })
    );
    let audit_count_after_failure: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'global_setting' AND entity_id = 'passcodeLoginEnabled' AND action = 'global_setting.update'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit state should remain readable after failed save");
    assert_eq!(audit_count_after_failure, 2);
    sqlx::query("DROP TRIGGER reject_passcode_login_audit")
        .execute(&pool)
        .await
        .expect("audit trigger should be removed");

    sqlx::query(
        "UPDATE global_settings SET setting_value = 'not-json' WHERE setting_key = 'passcodeLoginEnabled'",
    )
    .execute(&pool)
    .await
    .expect("corrupt setting should be stored to simulate damaged data");
    let corrupt_options = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .expect("login options request should be valid"),
        )
        .await
        .expect("corrupt login settings should respond");
    assert_eq!(corrupt_options.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let corrupt_login = app
        .router
        .oneshot(passcode_login_request("U1", "12345678", "192.0.2.10:1234"))
        .await
        .expect("corrupt login setting should fail closed");
    assert_eq!(corrupt_login.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn passcode_cannot_be_disabled_as_the_last_login_method() {
    let (app, pool, path) = test_app_with_login_methods(LoginMethods::new(true, None)).await;
    let settings_uri = "/api/admin/settings/auth-methods/passcode";

    let invalid_bodies = [
        "{}",
        r#"{"enabled":"false"}"#,
        r#"{"enabled":false,"extra":true}"#,
    ];
    for body in invalid_bodies {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(settings_uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .expect("invalid setting request should be valid HTTP"),
            )
            .await
            .expect("invalid setting should respond");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    let staff = TestApp {
        router: app.router.clone(),
        session: {
            sqlx::query(
                "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff One', 'staff', 'active', '2024-01-01')",
            )
            .execute(&pool)
            .await
            .expect("staff should be inserted");
            create_session(&pool, "U1")
                .await
                .expect("staff should receive a session")
        },
    };
    let staff_write = staff
        .clone()
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("staff settings read request should be valid HTTP"),
        )
        .await
        .expect("staff settings read should be denied");
    assert_eq!(staff_write.status(), StatusCode::FORBIDDEN);

    let staff_write = staff
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .expect("staff update request should be valid HTTP"),
        )
        .await
        .expect("staff update should be denied");
    assert_eq!(staff_write.status(), StatusCode::FORBIDDEN);

    let last_method = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .expect("passcode setting update should be valid HTTP"),
        )
        .await
        .expect("disabling the last method should respond");
    assert_eq!(last_method.status(), StatusCode::CONFLICT);

    let unchanged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM global_settings WHERE setting_key = 'passcodeLoginEnabled'",
    )
    .fetch_one(&pool)
    .await
    .expect("global settings should be readable");
    assert_eq!(unchanged, 0);
    let options = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .expect("login options request should be valid"),
        )
        .await
        .expect("login options should respond");
    let options_json: Value = serde_json::from_slice(
        &options
            .into_body()
            .collect()
            .await
            .expect("login options body should be readable")
            .to_bytes(),
    )
    .expect("login options should be JSON");
    assert_eq!(
        options_json,
        json!({ "passcodeEnabled": true, "googleEnabled": false })
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn google_login_method_toggle_updates_options_and_closes_existing_flows() {
    let provider = Arc::new(DisabledProviderClient::default());
    let google = GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "google-secret-must-not-leak",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .expect("Google test configuration should be valid"),
        provider.clone(),
    );
    let (app, pool, path) =
        test_app_with_login_methods(LoginMethods::new(true, Some(Arc::new(google)))).await;
    let settings_uri = "/api/admin/settings/auth-methods/google";

    // Arrange: no persisted Google preference uses the configured provider as its default.
    let initial = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("Google settings read should be valid HTTP"),
        )
        .await
        .expect("admin should read Google login settings");
    assert_eq!(initial.status(), StatusCode::OK);
    assert!(
        initial.headers()[axum::http::header::CACHE_CONTROL]
            .to_str()
            .expect("settings should include a cache policy")
            .contains("no-store")
    );
    let initial_json: Value = serde_json::from_slice(
        &initial
            .into_body()
            .collect()
            .await
            .expect("initial Google setting should be readable")
            .to_bytes(),
    )
    .expect("Google settings should be JSON");
    assert_eq!(
        initial_json,
        json!({ "enabled": true, "configured": true, "effective": true })
    );

    // Act: disable only Google and inspect the login options.
    let disabled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .expect("Google settings update should be valid HTTP"),
        )
        .await
        .expect("admin should disable Google login");
    assert_eq!(disabled.status(), StatusCode::OK);
    let disabled_body = disabled
        .into_body()
        .collect()
        .await
        .expect("disabled setting response should be readable")
        .to_bytes();
    let disabled_text = String::from_utf8(disabled_body.to_vec())
        .expect("Google settings response should be UTF-8");
    assert!(!disabled_text.contains("google-secret-must-not-leak"));
    assert_eq!(
        serde_json::from_str::<Value>(&disabled_text).unwrap(),
        json!({ "enabled": false, "configured": true, "effective": false })
    );

    let options = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .expect("login options request should be valid"),
        )
        .await
        .expect("login options should reflect the Google setting");
    let options_json: Value = serde_json::from_slice(
        &options
            .into_body()
            .collect()
            .await
            .expect("login options body should be readable")
            .to_bytes(),
    )
    .expect("login options should be JSON");
    assert_eq!(
        options_json,
        json!({ "passcodeEnabled": true, "googleEnabled": false })
    );

    // Assert: a disabled method cannot start a flow, and a pending callback clears all flow cookies.
    let start = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/google")
                .body(Body::empty())
                .expect("disabled Google start should be valid HTTP"),
        )
        .await
        .expect("disabled Google start should respond");
    assert_eq!(start.status(), StatusCode::NOT_FOUND);
    let callback = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/google/callback?state=late-state&code=unused-code")
                .header(
                    "cookie",
                    "pallog_oidc_state=old-state; pallog_oidc_verifier=old-verifier; pallog_clock_return=old-return",
                )
                .body(Body::empty())
                .expect("late callback should be valid HTTP"),
        )
        .await
        .expect("late callback should be rejected");
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(callback.headers()["location"], "/login?error=google");
    assert_eq!(
        callback
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter(|value| value.to_str().unwrap().contains("Max-Age=0"))
            .count(),
        3
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);

    // The opposite method cannot be disabled while Google is off.
    let last_method = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/settings/auth-methods/passcode")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .expect("last-method update should be valid HTTP"),
        )
        .await
        .expect("last-method update should be rejected");
    assert_eq!(last_method.status(), StatusCode::CONFLICT);

    let persisted: String = sqlx::query_scalar(
        "SELECT setting_value FROM global_settings WHERE setting_key = 'googleLoginEnabled'",
    )
    .fetch_one(&pool)
    .await
    .expect("Google preference should be saved");
    assert_eq!(persisted, r#"{"enabled":false}"#);
    assert!(!persisted.contains("google-secret-must-not-leak"));
    let audit: (String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, before_json, after_json FROM audit_log WHERE entity_type = 'global_setting' AND entity_id = 'googleLoginEnabled' AND action = 'global_setting.update' ORDER BY rowid DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("Google setting change should be audited");
    assert_eq!(audit.0, "S-TEST-ADMIN");
    assert_eq!(audit.1, "null");
    assert_eq!(audit.2, persisted);
    assert!(!audit.2.contains("google-secret-must-not-leak"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn google_login_toggle_rejects_unconfigured_provider_and_bad_requests() {
    let (app, pool, path) = test_app_with_login_methods(LoginMethods::new(true, None)).await;
    let settings_uri = "/api/admin/settings/auth-methods/google";

    // Arrange: an unavailable provider is not a usable login method.
    let initial = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("Google settings read should be valid HTTP"),
        )
        .await
        .expect("Google settings should be readable");
    assert_eq!(initial.status(), StatusCode::OK);
    let initial_json: Value = serde_json::from_slice(
        &initial
            .into_body()
            .collect()
            .await
            .expect("unconfigured setting should be readable")
            .to_bytes(),
    )
    .expect("unconfigured setting should be JSON");
    assert_eq!(
        initial_json,
        json!({ "enabled": false, "configured": false, "effective": false })
    );

    // Act: invalid JSON shape and unavailable-provider enable are rejected.
    for body in [
        "{}",
        r#"{"enabled":"true"}"#,
        r#"{"enabled":true,"extra":1}"#,
    ] {
        let invalid = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(settings_uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .expect("invalid settings request should be valid HTTP"),
            )
            .await
            .expect("invalid settings should respond");
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }
    let unavailable = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": true }).to_string()))
                .expect("enable request should be valid HTTP"),
        )
        .await
        .expect("unavailable provider should be rejected");
    assert_eq!(unavailable.status(), StatusCode::CONFLICT);

    // Assert: no desired-state row is written when enabling is impossible.
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM global_settings WHERE setting_key = 'googleLoginEnabled'",
    )
    .fetch_one(&pool)
    .await
    .expect("global setting state should be readable");
    assert_eq!(rows, 0);
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('googleLoginEnabled', '{\"enabled\":true}', 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("preference from a configured deployment should be retained");
    let unavailable_status = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("Google settings request should be valid HTTP"),
        )
        .await
        .expect("unavailable desired state should remain inspectable");
    let unavailable_json: Value = serde_json::from_slice(
        &unavailable_status
            .into_body()
            .collect()
            .await
            .expect("unavailable status body should be readable")
            .to_bytes(),
    )
    .expect("unavailable status should be JSON");
    assert_eq!(
        unavailable_json,
        json!({ "enabled": true, "configured": false, "effective": false })
    );
    let last_method = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/admin/settings/auth-methods/passcode")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .expect("passcode update should be valid HTTP"),
        )
        .await
        .expect("unavailable Google provider should not satisfy the last-method guard");
    assert_eq!(last_method.status(), StatusCode::CONFLICT);
    let options = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .expect("login options request should be valid"),
        )
        .await
        .expect("login options should respond");
    let options_json: Value = serde_json::from_slice(
        &options
            .into_body()
            .collect()
            .await
            .expect("login options body should be readable")
            .to_bytes(),
    )
    .expect("login options should be JSON");
    assert_eq!(
        options_json,
        json!({ "passcodeEnabled": true, "googleEnabled": false })
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_cross_operation_audit_includes_attendance_settings_and_payroll() {
    let (app, pool, path) = test_app().await;
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')")
        .execute(&pool).await.expect("store");
    for (id, action, entity, store, before, after) in [
        (
            "AUD-3",
            "attendance.admin_correct_record",
            "attendance",
            Some("S1"),
            "{\"clockIn\":\"09:00\"}",
            "{\"clockIn\":\"09:15\"}",
        ),
        (
            "AUD-2",
            "global_setting.update",
            "global_setting",
            None,
            "{\"day\":25}",
            "{\"day\":20}",
        ),
        (
            "AUD-1",
            "payroll.month_lock",
            "payroll_month",
            Some("S1"),
            "{\"isLocked\":false}",
            "{\"isLocked\":true}",
        ),
    ] {
        sqlx::query("INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, before_json, after_json, created_at) VALUES (?, 'S-TEST-ADMIN', ?, ?, 'record-1', ?, ?, ?, '2026-10-10 12:00:00')")
            .bind(id).bind(action).bind(entity).bind(store).bind(before).bind(after)
            .execute(&pool).await.expect("audit row");
    }
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/audit?limit=2")
                .body(Body::empty())
                .expect("audit request"),
        )
        .await
        .expect("audit response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["records"].as_array().unwrap().len(), 2);
    assert_eq!(body["records"][0]["auditId"], "AUD-3");
    assert_eq!(body["records"][0]["entityType"], "attendance");
    assert_eq!(body["records"][0]["before"]["clockIn"], "09:00");
    assert_eq!(body["records"][0]["actorName"], "Test Administrator");
    assert_eq!(body["nextCursor"]["beforeAuditId"], "AUD-2");

    let filtered = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/audit?entityType=payroll_month&targetStoreId=S1")
                .body(Body::empty())
                .expect("filtered audit request"),
        )
        .await
        .expect("filtered audit response");
    assert_eq!(filtered.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&filtered.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["records"].as_array().unwrap().len(), 1);
    assert_eq!(body["records"][0]["auditId"], "AUD-1");

    let invalid = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/audit?limit=0")
                .body(Body::empty())
                .expect("invalid audit request"),
        )
        .await
        .expect("invalid audit response");
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/audit")
                .body(Body::empty())
                .expect("audit page request"),
        )
        .await
        .expect("audit page response");
    assert_eq!(page.status(), StatusCode::OK);
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Staff 1', 'staff', 'active', '2024-01-01')")
        .execute(&pool).await.expect("staff");
    let staff_session = create_session(&pool, "S-001").await.expect("staff session");
    let denied = app
        .router
        .clone()
        .oneshot(authenticated_request(
            &staff_session,
            axum::http::Method::GET,
            "/api/admin/audit",
            Body::empty(),
        ))
        .await
        .expect("staff audit response");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_settings_audit_is_filtered_ordered_and_cursor_paged() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores");
    for (audit_id, entity_type, entity_id, target_store_id, before, after) in [
        (
            "Z-S1",
            "store_setting",
            "S1",
            Some("S1"),
            r#"{"calendarId":"old-s1@example.test"}"#,
            r#"{"calendarId":"new-s1@example.test"}"#,
        ),
        (
            "Y-GLOBAL",
            "global_setting",
            "payrollNightSettings",
            None,
            r#"{"nightShiftRate":1.25}"#,
            r#"{"nightShiftRate":1.5}"#,
        ),
        ("X-S1", "store_setting", "S1", Some("S1"), "false", "true"),
        (
            "W-S2",
            "store_setting",
            "S2",
            Some("S2"),
            r#"{"calendarId":null}"#,
            r#"{"calendarId":"s2@example.test"}"#,
        ),
    ] {
        sqlx::query(
            "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, before_json, after_json, created_at) VALUES (?, 'S-TEST-ADMIN', 'settings.test', ?, ?, ?, ?, ?, '2026-10-03 12:00:00')",
        )
        .bind(audit_id)
        .bind(entity_type)
        .bind(entity_id)
        .bind(target_store_id)
        .bind(before)
        .bind(after)
        .execute(&pool)
        .await
        .expect("audit row");
    }

    let page_one = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/admin/settings/audit?limit=2")
                .body(Body::empty())
                .expect("first audit page request"),
        )
        .await
        .expect("first audit page response");
    assert_eq!(page_one.status(), StatusCode::OK);
    assert_eq!(page_one.headers()["cache-control"], "no-store");
    let page_one: Value = serde_json::from_slice(
        &page_one
            .into_body()
            .collect()
            .await
            .expect("first page body")
            .to_bytes(),
    )
    .expect("first page JSON");
    assert_eq!(page_one["records"].as_array().unwrap().len(), 2);
    assert_eq!(page_one["records"][0]["auditId"], "Z-S1");
    assert_eq!(page_one["records"][1]["auditId"], "Y-GLOBAL");
    assert_eq!(page_one["records"][0]["actorStaffId"], "S-TEST-ADMIN");
    assert_eq!(page_one["records"][0]["actorName"], "Test Administrator");
    assert_eq!(
        page_one["records"][0]["before"]["calendarId"],
        "old-s1@example.test"
    );
    assert_eq!(
        page_one["records"][0]["after"]["calendarId"],
        "new-s1@example.test"
    );
    assert_eq!(page_one["records"][0]["targetStoreId"], "S1");
    assert_eq!(
        page_one["nextCursor"]["beforeCreatedAt"],
        "2026-10-03 12:00:00"
    );
    assert_eq!(page_one["nextCursor"]["beforeAuditId"], "Y-GLOBAL");

    let page_two = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/admin/settings/audit?limit=2&beforeCreatedAt=2026-10-03%2012%3A00%3A00&beforeAuditId=Y-GLOBAL")
                .body(Body::empty())
                .expect("second audit page request"),
        )
        .await
        .expect("second audit page response");
    assert_eq!(page_two.status(), StatusCode::OK);
    let page_two: Value = serde_json::from_slice(
        &page_two
            .into_body()
            .collect()
            .await
            .expect("second page body")
            .to_bytes(),
    )
    .expect("second page JSON");
    assert_eq!(page_two["records"][0]["auditId"], "X-S1");
    assert_eq!(page_two["records"][1]["auditId"], "W-S2");
    assert!(page_two["nextCursor"].is_null());

    let s1_page = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/admin/settings/audit?targetStoreId=S1&limit=10")
                .body(Body::empty())
                .expect("S1 audit request"),
        )
        .await
        .expect("S1 audit response");
    assert_eq!(s1_page.status(), StatusCode::OK);
    let s1_page: Value = serde_json::from_slice(
        &s1_page
            .into_body()
            .collect()
            .await
            .expect("S1 audit body")
            .to_bytes(),
    )
    .expect("S1 audit JSON");
    assert_eq!(s1_page["records"].as_array().unwrap().len(), 2);
    assert!(
        s1_page["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|record| record["targetStoreId"] == "S1")
    );

    for uri in [
        "/api/admin/settings/audit?limit=0",
        "/api/admin/settings/audit?limit=101",
        "/api/admin/settings/audit?beforeAuditId=Z-S1",
        "/api/admin/settings/audit?beforeCreatedAt=not-a-time&beforeAuditId=Z-S1",
        "/api/admin/settings/audit?beforeCreatedAt=2026-02-31%2012%3A00%3A00&beforeAuditId=Z-S1",
        "/api/admin/settings/audit?unknown=1",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .expect("invalid audit query request"),
            )
            .await
            .expect("invalid audit query response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
    }
    let unknown_store = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/admin/settings/audit?targetStoreId=UNKNOWN")
                .body(Body::empty())
                .expect("unknown store audit request"),
        )
        .await
        .expect("unknown store audit response");
    assert_eq!(unknown_store.status(), StatusCode::NOT_FOUND);

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-001', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff");
    let staff_session = create_session(&pool, "S-001").await.expect("staff session");
    let staff_response = app
        .router
        .clone()
        .oneshot(authenticated_request(
            &staff_session,
            axum::http::Method::GET,
            "/api/admin/settings/audit",
            Body::empty(),
        ))
        .await
        .expect("staff audit response");
    assert_eq!(staff_response.status(), StatusCode::FORBIDDEN);
    let unauthenticated = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/settings/audit")
                .body(Body::empty())
                .expect("unauthenticated audit request"),
        )
        .await
        .expect("unauthenticated audit response");
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_settings_audit_fails_closed_for_corrupt_json() {
    let (app, pool, path) = test_app().await;
    let mut connection = pool.acquire().await.expect("database connection");
    sqlx::query("PRAGMA ignore_check_constraints = ON")
        .execute(&mut *connection)
        .await
        .expect("temporarily bypass the audit JSON check for corruption test");
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, before_json, after_json) VALUES ('BROKEN', 'S-TEST-ADMIN', 'global_setting.update', 'global_setting', 'setting', '{bad json', '{}')",
    )
    .execute(&mut *connection)
    .await
    .expect("corrupt audit row");
    drop(connection);

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/admin/settings/audit")
                .body(Body::empty())
                .expect("corrupt audit request"),
        )
        .await
        .expect("corrupt audit response");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    sqlx::query("DROP TABLE audit_log")
        .execute(&pool)
        .await
        .expect("remove audit table to simulate a database read failure");
    let database_error = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/admin/settings/audit")
                .body(Body::empty())
                .expect("database failure audit request"),
        )
        .await
        .expect("database failure audit response");
    assert_eq!(database_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn concurrent_login_method_disable_keeps_one_method_enabled() {
    let google = GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "race-test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .expect("Google test configuration should be valid"),
        Arc::new(DisabledProviderClient::default()),
    );
    let (app, pool, path) =
        test_app_with_login_methods(LoginMethods::new(true, Some(Arc::new(google)))).await;
    let passcode_request = Request::builder()
        .method("PUT")
        .uri("/api/admin/settings/auth-methods/passcode")
        .header("content-type", "application/json")
        .body(Body::from(json!({ "enabled": false }).to_string()))
        .expect("passcode disable request should be valid HTTP");
    let google_request = Request::builder()
        .method("PUT")
        .uri("/api/admin/settings/auth-methods/google")
        .header("content-type", "application/json")
        .body(Body::from(json!({ "enabled": false }).to_string()))
        .expect("Google disable request should be valid HTTP");

    // Act: race both last-method transitions using the same configured administrator session.
    let (passcode_result, google_result) = tokio::join!(
        app.clone().oneshot(passcode_request),
        app.clone().oneshot(google_request)
    );
    let passcode_status = passcode_result
        .expect("passcode transition should respond")
        .status();
    let google_status = google_result
        .expect("Google transition should respond")
        .status();

    // Assert: serialized transactions allow exactly one disable operation.
    assert!(
        (passcode_status == StatusCode::OK && google_status == StatusCode::CONFLICT)
            || (passcode_status == StatusCode::CONFLICT && google_status == StatusCode::OK),
        "expected one successful toggle and one conflict, got passcode={passcode_status}, google={google_status}"
    );
    let options = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .expect("login options request should be valid"),
        )
        .await
        .expect("login options should respond after concurrent updates");
    let options_json: Value = serde_json::from_slice(
        &options
            .into_body()
            .collect()
            .await
            .expect("login options body should be readable")
            .to_bytes(),
    )
    .expect("login options should be JSON");
    assert_ne!(
        options_json["passcodeEnabled"], options_json["googleEnabled"],
        "exactly one login method should remain effective"
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn google_login_settings_enforce_admin_csrf_and_atomic_audit() {
    let google = GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "audit-test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .expect("Google test configuration should be valid"),
        Arc::new(DisabledProviderClient::default()),
    );
    let (app, pool, path) =
        test_app_with_login_methods(LoginMethods::new(true, Some(Arc::new(google)))).await;
    let settings_uri = "/api/admin/settings/auth-methods/google";

    // Arrange: only an administrator session can read or write the new settings route.
    let unauthenticated = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("unauthenticated request should be valid HTTP"),
        )
        .await
        .expect("unauthenticated request should respond");
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U-GOOGLE', 'Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    let staff = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "U-GOOGLE")
            .await
            .expect("staff should receive a session"),
    };
    let forbidden = staff
        .clone()
        .oneshot(
            Request::builder()
                .uri(settings_uri)
                .body(Body::empty())
                .expect("staff settings request should be valid HTTP"),
        )
        .await
        .expect("staff should be rejected");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    let staff_write = staff
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .expect("staff update request should be valid HTTP"),
        )
        .await
        .expect("staff write should be denied");
    assert_eq!(staff_write.status(), StatusCode::FORBIDDEN);

    let request_without_csrf = Request::builder()
        .method("PUT")
        .uri(settings_uri)
        .header("content-type", "application/json")
        .header(
            "cookie",
            format!(
                "pallog_session={}; pallog_csrf={}",
                app.session.session_token, app.session.csrf_token
            ),
        )
        .header("host", "localhost")
        .header("origin", "http://localhost")
        .body(Body::from(json!({ "enabled": false }).to_string()))
        .expect("request without a CSRF header should be valid HTTP");
    let csrf_rejected = app
        .router
        .clone()
        .oneshot(request_without_csrf)
        .await
        .expect("missing CSRF should be rejected");
    assert_eq!(csrf_rejected.status(), StatusCode::FORBIDDEN);

    // Act: make audit insertion fail at the SQLite boundary.
    sqlx::query(
        "CREATE TRIGGER reject_google_login_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'global_setting.update' AND NEW.entity_id = 'googleLoginEnabled' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit failure trigger should be created");
    let failed_save = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(settings_uri)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "enabled": false }).to_string()))
                .expect("Google setting update should be valid HTTP"),
        )
        .await
        .expect("audit failure should return an HTTP response");

    // Assert: the setting and audit entry both remain absent after rollback.
    assert_eq!(failed_save.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let failure_text = String::from_utf8(
        failed_save
            .into_body()
            .collect()
            .await
            .expect("failure response body should be readable")
            .to_bytes()
            .to_vec(),
    )
    .expect("failure response should be UTF-8");
    assert!(!failure_text.contains("audit-test-secret"));
    let setting_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM global_settings WHERE setting_key = 'googleLoginEnabled'",
    )
    .fetch_one(&pool)
    .await
    .expect("Google preference count should be readable");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE entity_type = 'global_setting' AND entity_id = 'googleLoginEnabled' AND action = 'global_setting.update'",
    )
    .fetch_one(&pool)
    .await
    .expect("Google audit count should be readable");
    assert_eq!(setting_count, 0);
    assert_eq!(audit_count, 0);
    sqlx::query("DROP TRIGGER reject_google_login_audit")
        .execute(&pool)
        .await
        .expect("audit trigger should be removed");

    // A corrupt saved preference makes both public login options and OIDC start fail closed.
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('googleLoginEnabled', 'not-json', 'S-TEST-ADMIN')",
    )
    .execute(&pool)
    .await
    .expect("corrupt setting should be stored for this failure test");
    let options = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/options")
                .body(Body::empty())
                .expect("login options request should be valid"),
        )
        .await
        .expect("corrupt login options should respond");
    assert_eq!(options.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let start = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/google")
                .body(Body::empty())
                .expect("Google login start request should be valid"),
        )
        .await
        .expect("corrupt login preference should fail closed");
    assert_eq!(start.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let callback = app
        .router
        .oneshot(
            Request::builder()
                .uri("/api/auth/google/callback?state=late-state&code=unused-code")
                .header(
                    "cookie",
                    "pallog_oidc_state=old-state; pallog_oidc_verifier=old-verifier; pallog_clock_return=old-return",
                )
                .body(Body::empty())
                .expect("Google callback request should be valid"),
        )
        .await
        .expect("corrupt callback should fail closed");
    assert_eq!(callback.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        callback
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter(|value| value.to_str().unwrap().contains("Max-Age=0"))
            .count(),
        3
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn google_callback_bootstraps_active_staff_with_matching_verified_email_without_prior_passcode()
 {
    // Arrange
    let provider = Arc::new(DisabledProviderClient::default());
    let google = Arc::new(GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .unwrap(),
        provider.clone(),
    ));
    let (app, pool, path) =
        test_app_with_login_methods(LoginMethods::new(true, Some(google))).await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES
            ('S-MIGRATED-1', 'Migrated 1', 'migrated1@example.test', 'staff', 'active', '2024-01-01'),
            ('S-MIGRATED-2', 'Migrated 2', 'Migrated2@Example.test', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let public_key = private_key.to_public_key();
    let jwks_body = serde_json::to_vec(&json!({"keys":[{
        "kty":"RSA",
        "kid":"bootstrap-test-key",
        "n":URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
        "e":URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
        "use":"sig",
        "alg":"RS256"
    }]}))
    .unwrap();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"bootstrap-test-key"}"#);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Act & Assert: two distinct migrated staff bootstrap on first login (triangulation)
    for (index, (expected_staff_id, sub, email)) in [
        ("S-MIGRATED-1", "google-sub-m1", "migrated1@example.test"),
        ("S-MIGRATED-2", "google-sub-m2", "migrated2@example.test"),
    ]
    .into_iter()
    .enumerate()
    {
        let start = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/google")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::SEE_OTHER);
        let url = url::Url::parse(start.headers()["location"].to_str().unwrap()).unwrap();
        let query = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        let state = query["state"].as_ref();
        let nonce = query["nonce"].as_ref();
        let cookies = start
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>();
        let state_cookie = cookies
            .iter()
            .find(|v| v.starts_with("pallog_oidc_state="))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let verifier_cookie = cookies
            .iter()
            .find(|v| v.starts_with("pallog_oidc_verifier="))
            .unwrap()
            .split(';')
            .next()
            .unwrap();

        let claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "iss":"https://accounts.google.com",
                "aud":"test-client.apps.googleusercontent.com",
                "sub":sub,
                "email":email,
                "exp":now + 300,
                "iat":now,
                "nonce":nonce,
                "email_verified":true
            }))
            .unwrap(),
        );
        let signing_input = format!("{header}.{claims}");
        let sig = private_key
            .sign(
                Pkcs1v15Sign::new::<Sha256>(),
                &Sha256::digest(signing_input.as_bytes()),
            )
            .unwrap();
        let id_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));
        provider.push_response(OidcHttpResponse {
            status: 200,
            body: serde_json::to_vec(&json!({"id_token":id_token})).unwrap(),
        });
        if index == 0 {
            provider.push_response(OidcHttpResponse {
                status: 200,
                body: jwks_body.clone(),
            });
        }

        let callback = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/auth/google/callback?state={state}&code=code-{index}"
                    ))
                    .header("cookie", format!("{state_cookie}; {verifier_cookie}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(callback.status(), StatusCode::SEE_OTHER);
        assert_eq!(callback.headers()["location"], "/");
        let session_token = callback
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| v.strip_prefix("pallog_session="))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let resolved = resolve_session(&pool, session_token)
            .await
            .unwrap()
            .expect("bootstrapped Google login should issue a valid session");
        assert_eq!(resolved.staff_id(), expected_staff_id);
        let stored_sub: String = sqlx::query_scalar(
            "SELECT provider_subject FROM auth_identities WHERE provider = 'google' AND staff_id = ?",
        )
        .bind(expected_staff_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored_sub, sub);
    }

    // Act & Assert: another Google sub claiming the same email is rejected once sub is pinned
    let steal_start = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let steal_url = url::Url::parse(steal_start.headers()["location"].to_str().unwrap()).unwrap();
    let steal_query = steal_url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    let steal_state = steal_query["state"].as_ref();
    let steal_nonce = steal_query["nonce"].as_ref();
    let steal_cookies = steal_start
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>();
    let steal_state_cookie = steal_cookies
        .iter()
        .find(|v| v.starts_with("pallog_oidc_state="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let steal_verifier_cookie = steal_cookies
        .iter()
        .find(|v| v.starts_with("pallog_oidc_verifier="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let steal_claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss":"https://accounts.google.com",
            "aud":"test-client.apps.googleusercontent.com",
            "sub":"attacker-different-sub",
            "email":"migrated1@example.test",
            "exp":now + 300,
            "iat":now,
            "nonce":steal_nonce,
            "email_verified":true
        }))
        .unwrap(),
    );
    let steal_signing_input = format!("{header}.{steal_claims}");
    let steal_sig = private_key
        .sign(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(steal_signing_input.as_bytes()),
        )
        .unwrap();
    let steal_token = format!(
        "{steal_signing_input}.{}",
        URL_SAFE_NO_PAD.encode(steal_sig)
    );
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"id_token":steal_token})).unwrap(),
    });
    let steal_callback = app
        .router
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={steal_state}&code=steal-code"
                ))
                .header(
                    "cookie",
                    format!("{steal_state_cookie}; {steal_verifier_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(steal_callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(steal_callback.headers()["location"], "/login?error=google");

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_and_admin_can_unlink_google_identity_with_csrf_and_lockout_protection() {
    // Arrange
    let provider = Arc::new(DisabledProviderClient::default());
    let google = Arc::new(GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .unwrap(),
        provider.clone(),
    ));
    let (admin_app, pool, path) =
        test_app_with_login_methods(LoginMethods::new(true, Some(google))).await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-STAFF-1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    pallog::auth::link_google_identity(&pool, "S-TEST-ADMIN", "sub-admin-1")
        .await
        .unwrap();
    pallog::auth::link_google_identity(&pool, "S-STAFF-1", "sub-staff-1")
        .await
        .unwrap();
    let staff_session = create_session(&pool, "S-STAFF-1").await.unwrap();
    let staff_app = TestApp {
        router: admin_app.router.clone(),
        session: staff_session.clone(),
    };

    // Assert: GET /api/staff/me/google-identity preserves exact 3-field shape
    let me_status = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_status.status(), StatusCode::OK);
    let me_status_json: Value =
        serde_json::from_slice(&me_status.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        me_status_json,
        json!({"configured":true,"enabled":true,"linked":true})
    );

    // Act & Assert: staff DELETE without CSRF -> 403
    let missing_csrf = admin_app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/staff/me/google-identity")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        staff_session.session_token, staff_session.csrf_token
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

    // Act & Assert: staff DELETE without passcode -> 409 Conflict
    let self_no_passcode = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/staff/me/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(self_no_passcode.status(), StatusCode::CONFLICT);

    // Arrange: grant staff a passcode
    let _staff_passcode = issue_initial_passcode(&pool, "S-STAFF-1").await.unwrap();

    // Act & Assert: staff DELETE with passcode -> 200 {"linked":false}, session remains active
    let self_unlink = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/staff/me/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(self_unlink.status(), StatusCode::OK);
    let self_unlink_json: Value =
        serde_json::from_slice(&self_unlink.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(self_unlink_json, json!({"linked":false}));

    let me_after = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_after.status(), StatusCode::OK);

    // Act & Assert: unlinked sub-staff-1 cannot log in via Google anymore
    let old_sub_start = admin_app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let old_url = url::Url::parse(old_sub_start.headers()["location"].to_str().unwrap()).unwrap();
    let old_query = old_url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    let old_state = old_query["state"].as_ref();
    let old_nonce = old_query["nonce"].as_ref();
    let old_cookies = old_sub_start
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>();
    let old_state_cookie = old_cookies
        .iter()
        .find(|v| v.starts_with("pallog_oidc_state="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let old_verifier_cookie = old_cookies
        .iter()
        .find(|v| v.starts_with("pallog_oidc_verifier="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let public_key = private_key.to_public_key();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"unlink-key"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss":"https://accounts.google.com",
            "aud":"test-client.apps.googleusercontent.com",
            "sub":"sub-staff-1",
            "exp":now + 300,
            "iat":now,
            "nonce":old_nonce,
            "email_verified":true
        }))
        .unwrap(),
    );
    let signing_input = format!("{header}.{claims}");
    let sig = private_key
        .sign(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(signing_input.as_bytes()),
        )
        .unwrap();
    let id_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"id_token":id_token})).unwrap(),
    });
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"keys":[{
            "kty":"RSA",
            "kid":"unlink-key",
            "n":URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
            "e":URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
            "use":"sig",
            "alg":"RS256"
        }]}))
        .unwrap(),
    });
    let rejected_login = admin_app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google/callback?state={old_state}&code=old-code"
                ))
                .header(
                    "cookie",
                    format!("{old_state_cookie}; {old_verifier_cookie}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected_login.status(), StatusCode::SEE_OTHER);
    assert_eq!(rejected_login.headers()["location"], "/login?error=google");

    // Arrange: re-link S-STAFF-1 to another Google sub and test admin routes
    pallog::auth::link_google_identity(&pool, "S-STAFF-1", "sub-staff-2")
        .await
        .unwrap();
    sqlx::query("DELETE FROM passcode_credentials WHERE staff_id = 'S-STAFF-1'")
        .execute(&pool)
        .await
        .unwrap();

    // Act & Assert: anonymous -> 401, non-admin -> 403, admin missing CSRF -> 403
    let anon_get = admin_app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/staff/S-STAFF-1/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon_get.status(), StatusCode::UNAUTHORIZED);
    let staff_admin_get = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/staff/S-STAFF-1/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(staff_admin_get.status(), StatusCode::FORBIDDEN);
    let staff_admin_del = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/admin/staff/S-STAFF-1/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(staff_admin_del.status(), StatusCode::FORBIDDEN);
    let admin_missing_csrf = admin_app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/admin/staff/S-STAFF-1/google-identity")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        admin_app.session.session_token, admin_app.session.csrf_token
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_missing_csrf.status(), StatusCode::FORBIDDEN);

    // Act & Assert: admin GET status & DELETE unlink (revokes staff session + writes audit)
    let admin_get = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/staff/S-STAFF-1/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_get.status(), StatusCode::OK);
    let admin_get_json: Value =
        serde_json::from_slice(&admin_get.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        admin_get_json,
        json!({
            "linked":true,
            "passcodeConfigured":false,
            "emailBootstrapEligible":false
        })
    );

    let admin_del = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/admin/staff/S-STAFF-1/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_del.status(), StatusCode::OK);

    let admin_get_unlinked = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/staff/S-STAFF-1/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_get_unlinked.status(), StatusCode::OK);
    let admin_get_unlinked_json: Value = serde_json::from_slice(
        &admin_get_unlinked
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(
        admin_get_unlinked_json,
        json!({
            "linked": false,
            "passcodeConfigured": false,
            "emailBootstrapEligible": false
        })
    );
    let staff_me_revoked = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/auth/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(staff_me_revoked.status(), StatusCode::UNAUTHORIZED);
    let admin_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'auth.google_identity.admin_unlink' AND target_staff_id = 'S-STAFF-1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(admin_audit_count, 1);

    // Act & Assert: last usable admin cannot be unlinked -> 409 Conflict
    let last_admin_unlink = admin_app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/admin/staff/S-TEST-ADMIN/google-identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(last_admin_unlink.status(), StatusCode::CONFLICT);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn access_log_records_staff_id_and_allows_admin_only() {
    let (_test_app, pool, path) = test_app().await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-AL-ADMIN', 'AL Admin', 'admin', 'active', '2026-01-01'), ('S-AL-STAFF', 'AL Staff', 'staff', 'active', '2026-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    let admin_session = pallog::auth::create_session(&pool, "S-AL-ADMIN")
        .await
        .unwrap();
    let staff_session = pallog::auth::create_session(&pool, "S-AL-STAFF")
        .await
        .unwrap();
    let app = pallog::web::create_router(pool.clone());

    // Unauthenticated -> 401
    let unauth_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/admin/access-logs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_res.status(), StatusCode::UNAUTHORIZED);

    // Non-admin staff -> 403
    let staff_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/admin/access-logs")
                .header(
                    "cookie",
                    format!("pallog_session={}", staff_session.session_token),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(staff_res.status(), StatusCode::FORBIDDEN);

    // Poll briefly for async tokio::spawn access log writes to flush under parallel load
    let mut payload = Value::Null;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let admin_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/admin/access-logs")
                    .header(
                        "cookie",
                        format!("pallog_session={}", admin_session.session_token),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(admin_res.status(), StatusCode::OK);
        let body = admin_res.into_body().collect().await.unwrap().to_bytes();
        let candidate: Value = serde_json::from_slice(&body).unwrap();
        let has_entry = candidate["entries"].as_array().is_some_and(|arr| {
            arr.iter().any(|e| {
                e["path"] == "/api/admin/access-logs"
                    && e["staffId"] == "S-AL-STAFF"
                    && e["statusCode"] == 403
            })
        });
        payload = candidate;
        if has_entry {
            break;
        }
    }
    assert_eq!(payload["hasMore"], false);
    let arr = payload["entries"].as_array().unwrap();
    assert!(!arr.is_empty());
    assert!(arr.iter().any(|e| e["path"] == "/api/admin/access-logs"
        && e["staffId"] == "S-AL-STAFF"
        && e["statusCode"] == 403));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_priority_and_month_preference_round_trip() {
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-PRIO-1', 'Priority Staff', 'staff', 'active', '2026-01-01'), ('S-PRIO-2', 'Other Staff', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test staff should be inserted");

    let staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-PRIO-1")
            .await
            .expect("staff 1 should receive a session"),
    };
    let other_staff_app = TestApp {
        router: app.router.clone(),
        session: create_session(&pool, "S-PRIO-2")
            .await
            .expect("staff 2 should receive a session"),
    };

    // Invalid priority -> 400
    let invalid_prio = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-PRIO-1/shift-requests/2026-11/intervals")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[
                        {"date":"2026-11-01","preferredStart":"09:00","preferredEnd":"13:00","priority":"urgent"}
                    ]})
                    .to_string(),
                ))
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(invalid_prio.status(), StatusCode::BAD_REQUEST);

    // Valid priority must, backup, default normal
    let save_prio = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-PRIO-1/shift-requests/2026-11/intervals")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"entries":[
                        {"date":"2026-11-01","preferredStart":"09:00","preferredEnd":"13:00","priority":"must","note":"15時以降は別件"},
                        {"date":"2026-11-02","preferredStart":"10:00","preferredEnd":"15:00","priority":"backup"},
                        {"date":"2026-11-03","preferredStart":"11:00","preferredEnd":"16:00"}
                    ]})
                    .to_string(),
                ))
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(save_prio.status(), StatusCode::OK);

    let read_intervals = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/S-PRIO-1/shift-requests/2026-11/intervals")
                .body(Body::empty())
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(read_intervals.status(), StatusCode::OK);
    let interval_json: Value = serde_json::from_slice(
        &read_intervals
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let entries = interval_json.as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["priority"], "must");
    assert_eq!(entries[0]["note"], "15時以降は別件");
    assert_eq!(entries[1]["priority"], "backup");
    assert_eq!(entries[2]["priority"], "normal");

    let admin_requests = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/shift-requests/2026-11")
                .body(Body::empty())
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(admin_requests.status(), StatusCode::OK);
    let admin_req_json: Value = serde_json::from_slice(
        &admin_requests
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    let admin_entries = admin_req_json.as_array().unwrap();
    let d1 = admin_entries
        .iter()
        .find(|r| r["staffId"] == "S-PRIO-1" && r["date"] == "2026-11-01")
        .expect("admin should see S-PRIO-1 day 1");
    assert_eq!(d1["priority"], "must");
    assert_eq!(d1["note"], "15時以降は別件");

    // Default preference GET before saving -> normal / ""
    let default_pref = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/S-PRIO-1/shift-requests/2026-11/preference")
                .body(Body::empty())
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(default_pref.status(), StatusCode::OK);
    let default_pref_json: Value =
        serde_json::from_slice(&default_pref.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(default_pref_json["volumePreference"], "normal");
    assert_eq!(default_pref_json["message"], "");

    // Non-owner cannot read/write another staff's preference -> 403
    let forbidden_pref = other_staff_app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-PRIO-1/shift-requests/2026-11/preference")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"volumePreference":"more","message":"nope"}).to_string(),
                ))
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(forbidden_pref.status(), StatusCode::FORBIDDEN);

    // Invalid volumePreference -> 400
    let invalid_pref = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-PRIO-1/shift-requests/2026-11/preference")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"volumePreference":"extreme","message":"x"}).to_string(),
                ))
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(invalid_pref.status(), StatusCode::BAD_REQUEST);

    // Valid preference PUT + staff GET + admin GET list
    let save_pref = staff_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/staff/S-PRIO-1/shift-requests/2026-11/preference")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"volumePreference":"more","message":"今月は週4希望です"}).to_string(),
                ))
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(save_pref.status(), StatusCode::OK);

    let read_pref = staff_app
        .oneshot(
            Request::builder()
                .uri("/api/staff/S-PRIO-1/shift-requests/2026-11/preference")
                .body(Body::empty())
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(read_pref.status(), StatusCode::OK);
    let read_pref_json: Value =
        serde_json::from_slice(&read_pref.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(read_pref_json["volumePreference"], "more");
    assert_eq!(read_pref_json["message"], "今月は週4希望です");

    let admin_prefs = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/shift-requests/2026-11/preferences")
                .body(Body::empty())
                .expect("request valid"),
        )
        .await
        .expect("router responds");
    assert_eq!(admin_prefs.status(), StatusCode::OK);
    let admin_prefs_json: Value =
        serde_json::from_slice(&admin_prefs.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let prefs_arr = admin_prefs_json.as_array().unwrap();
    assert_eq!(prefs_arr.len(), 1);
    assert_eq!(prefs_arr[0]["staffId"], "S-PRIO-1");
    assert_eq!(prefs_arr[0]["volumePreference"], "more");
    assert_eq!(prefs_arr[0]["message"], "今月は週4希望です");

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn admin_confirmed_shifts_page_requires_admin_and_serves_multi_store_viewer() {
    // Arrange
    let (router, pool, path) = raw_test_app().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-ADMIN-V', 'Admin Viewer', 'admin', 'active', '2024-01-01'), ('S-STAFF-V', 'Staff Viewer', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff fixture should be inserted");
    let staff_session = create_session(&pool, "S-STAFF-V")
        .await
        .expect("staff session should be created");
    let admin_session = create_session(&pool, "S-ADMIN-V")
        .await
        .expect("admin session should be created");

    // Act & Assert: unauthenticated redirects to /login
    let unauthenticated = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/shifts")
                .body(Body::empty())
                .expect("unauthenticated request should be valid"),
        )
        .await
        .expect("router should respond");
    assert!(
        unauthenticated.status().is_redirection(),
        "unauthenticated request should redirect, got {}",
        unauthenticated.status()
    );
    assert_eq!(unauthenticated.headers()["location"], "/login");

    // Act & Assert: non-admin staff is forbidden
    let staff_response = router
        .clone()
        .oneshot(authenticated_request(
            &staff_session,
            axum::http::Method::GET,
            "/admin/shifts",
            Body::empty(),
        ))
        .await
        .expect("router should respond");
    assert_eq!(staff_response.status(), StatusCode::FORBIDDEN);

    // Act & Assert: admin receives no-store HTML with confirmed-shifts tab active
    let admin_response = router
        .oneshot(authenticated_request(
            &admin_session,
            axum::http::Method::GET,
            "/admin/shifts",
            Body::empty(),
        ))
        .await
        .expect("router should respond");
    assert_eq!(admin_response.status(), StatusCode::OK);
    assert_eq!(admin_response.headers()["cache-control"], "no-store");
    let body = admin_response
        .into_body()
        .collect()
        .await
        .expect("body should be readable")
        .to_bytes();
    let html = String::from_utf8(body.to_vec()).expect("page should be UTF-8");
    assert!(html.contains("data-admin-tab=\"confirmed-shifts\" aria-current=\"page\""));
    assert!(html.contains("人の配置タイムライン"));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn rapid_sequential_mutations_do_not_fail_with_sqlite_busy_snapshot_under_access_logging() {
    // Arrange
    let (app, pool, path) = test_app().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-RAPID', 'Rapid Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility) VALUES ('U-RAPID', 'Rapid Staff', 'rapid@example.test', 'staff', '08000000000', 'active', '2026-01-01', '', 500, '')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U-RAPID', 'ST-RAPID')",
    )
    .execute(&pool)
    .await
    .expect("membership should be inserted");

    // Act & Assert: rapid sequential writes immediately after prior requests' spawned access_logs writes
    for i in 1..=8_u32 {
        let day = format!("2026-11-{i:02}");
        let update_staff = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/staff/U-RAPID")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": format!("Rapid Staff {i}"),
                            "email": "rapid@example.test",
                            "role": "staff",
                            "phone": "08000000000",
                            "joinDate": "2026-01-01",
                            "note": "",
                            "transportCost": 500,
                            "shiftVisibility": ""
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            update_staff.status(),
            StatusCode::OK,
            "staff update iteration {i}"
        );

        let replace_req = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/staff/U-RAPID/shift-requests/2026-11")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"entries":[{"date":day,"preferredStart":"09:00","preferredEnd":"17:00","note":""}]})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            replace_req.status(),
            StatusCode::OK,
            "shift request replace iteration {i}"
        );

        let create_shift = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stores/ST-RAPID/shifts")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "staffId": "U-RAPID",
                            "date": day,
                            "startTime": "09:00",
                            "endTime": "17:00"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            create_shift.status(),
            StatusCode::CREATED,
            "create shift iteration {i}"
        );
        let created_json: Value =
            serde_json::from_slice(&create_shift.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let shift_id = created_json["shiftId"].as_str().unwrap();

        let cancel_shift = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/stores/ST-RAPID/shifts/{shift_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            cancel_shift.status(),
            StatusCode::OK,
            "cancel shift iteration {i}"
        );
    }

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn pages_send_a_content_security_policy_without_replacing_stricter_ones() {
    let (app, pool, path) = test_app().await;
    let response = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.headers()["content-security-policy"],
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    );
    remove_test_database(pool, path).await;
}

async fn seed_review_store_and_staff(pool: &SqlitePool) {
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-REVIEW', 'Review', 'Asia/Tokyo', 'active')")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U-REVIEW', 'Reviewee', 'staff', 'active', '2024-01-01')")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U-REVIEW', 'ST-REVIEW')",
    )
    .execute(pool)
    .await
    .unwrap();
}

async fn review_json(app: &TestApp, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, value)
}

#[tokio::test]
async fn summary_counts_overnight_confirmed_shifts_and_additional_request_intervals() {
    let (app, pool, path) = test_app().await;
    seed_review_store_and_staff(&pool).await;
    let (status, body) = review_json(
        &app,
        "PUT",
        "/api/staff/U-REVIEW/shift-requests/2026-12/intervals",
        json!({"entries":[
            {"date":"2026-12-01","preferredStart":"09:00","preferredEnd":"12:00","additionalIntervals":[{"preferredStart":"13:00","preferredEnd":"15:00"}]},
            {"date":"2026-12-02","preferredStart":"00:00","preferredEnd":"00:00"}
        ]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The day-off month must be saveable again without changes.
    let (status, body) = review_json(
        &app,
        "PUT",
        "/api/staff/U-REVIEW/shift-requests/2026-12/intervals",
        json!({"entries":[
            {"date":"2026-12-01","preferredStart":"09:00","preferredEnd":"12:00","additionalIntervals":[{"preferredStart":"13:00","preferredEnd":"15:00"}]},
            {"date":"2026-12-02","preferredStart":"00:00","preferredEnd":"00:00"}
        ]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = review_json(
        &app,
        "PUT",
        "/api/admin/stores/ST-REVIEW/shifts/2026-12",
        json!({"staffIds":["U-REVIEW"],"shifts":[{"staffId":"U-REVIEW","date":"2026-12-05","startTime":"22:00","endTime":"02:00"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, summary) = review_json(
        &app,
        "GET",
        "/api/admin/stores/ST-REVIEW/shift-request-summary/2026-12",
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{summary}");
    assert_eq!(summary[0]["requestedDays"], 1, "{summary}");
    assert_eq!(summary[0]["requestedHours"], 5.0, "{summary}");
    assert_eq!(summary[0]["confirmedHours"], 4.0, "{summary}");

    let (_, visible) = review_json(&app, "GET", "/api/shift-requests/2026-12", json!(null)).await;
    assert_eq!(
        visible[0]["additionalIntervals"][0]["preferredStart"], "13:00",
        "{visible}"
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn monthly_save_rejects_a_stale_base_snapshot() {
    let (app, pool, path) = test_app().await;
    seed_review_store_and_staff(&pool).await;
    let uri = "/api/admin/stores/ST-REVIEW/shifts/2026-12";
    let first = json!({"staffIds":["U-REVIEW"],"baseShifts":[],"shifts":[{"staffId":"U-REVIEW","date":"2026-12-05","startTime":"09:00","endTime":"12:00"}]});
    let (status, saved) = review_json(&app, "PUT", uri, first).await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    // A second editor still holds the empty month and would cancel the shift above.
    let stale = json!({"staffIds":["U-REVIEW"],"baseShifts":[],"shifts":[]});
    let (status, body) = review_json(&app, "PUT", uri, stale).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let active: i64 =
        sqlx::query_scalar("SELECT count(*) FROM confirmed_shifts WHERE status = 'confirmed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(active, 1);

    let fresh = json!({"staffIds":["U-REVIEW"],"baseShifts":[{"shiftId":saved[0]["shiftId"],"staffId":"U-REVIEW","date":"2026-12-05","startTime":"09:00","endTime":"12:00"}],"shifts":[]});
    let (status, body) = review_json(&app, "PUT", uri, fresh).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn pending_access_logs_never_exhaust_the_connection_pool() {
    let (app, pool, path) = test_app().await;
    // Another writer holds the database while a burst of requests is logged.
    let blocker = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    for _ in 0..20 {
        let response = app
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let mut free = Vec::new();
    for _ in 0..3 {
        free.push(
            tokio::time::timeout(std::time::Duration::from_secs(1), pool.acquire())
                .await
                .expect("log writes must leave connections for requests")
                .unwrap(),
        );
    }
    drop(free);
    blocker.rollback().await.unwrap();

    // Nothing is dropped once the writer is free again.
    let mut logged = 0;
    for _ in 0..100 {
        logged =
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM access_logs WHERE path = '/login'")
                .fetch_one(&pool)
                .await
                .unwrap();
        if logged == 20 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(logged, 20);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_adjustment_candidates_do_not_count_a_day_off_as_a_requested_day() {
    let (app, pool, path) = test_app().await;
    seed_review_store_and_staff(&pool).await;
    sqlx::query("INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end) VALUES ('R-OFF', 'U-REVIEW', '2026-12', '2026-12-01', '00:00', '00:00'), ('R-WORK', 'U-REVIEW', '2026-12', '2026-12-02', '09:00', '12:00')")
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = review_json(
        &app,
        "GET",
        "/api/admin/stores/ST-REVIEW/shift-adjustment-candidates/2026-12",
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[0]["requestedDays"], 1, "{body}");
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn plan_generation_rejects_a_malformed_month_and_unreadable_payroll_settings() {
    let (app, pool, path) = test_app().await;
    seed_review_store_and_staff(&pool).await;
    for month in ["abcdefg", "2026-13"] {
        let uri = format!("/api/admin/stores/ST-REVIEW/shift-plan-drafts/{month}/generate");
        let (status, body) = review_json(&app, "POST", &uri, json!(null)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{month}: {body}");
    }
    sqlx::query("INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('payrollBreakSettings', 'not json', 'S-TEST-ADMIN') ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value")
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = review_json(
        &app,
        "POST",
        "/api/admin/stores/ST-REVIEW/shift-plan-drafts/2026-12/generate",
        json!(null),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let drafts: i64 = sqlx::query_scalar("SELECT count(*) FROM shift_plan_drafts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(drafts, 0);
    remove_test_database(pool, path).await;
}

/// Runs one Google callback that must not sign anyone in, and returns the access log row it left.
/// Only the Google HTTP boundary is replaced; routing, SQLite and the access log are real.
async fn failed_google_callback_log(case: &str) -> (i64, Option<String>, Option<String>) {
    let (_router, pool, path) = raw_test_app().await;
    let provider = Arc::new(DisabledProviderClient::default());
    let google = GoogleOidcService::new(
        GoogleOidcConfig::new(
            "test-client.apps.googleusercontent.com",
            "test-secret",
            "https://pallog.example.test/api/auth/google/callback",
        )
        .unwrap(),
        provider.clone(),
    );
    let app = create_router_with_login_methods(
        pool.clone(),
        "",
        LoginMethods::new(true, Some(Arc::new(google))),
    )
    .unwrap();
    let start = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/google")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let start_url =
        url::Url::parse(start.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let query = start_url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    let state = query.get("state").unwrap().to_string();
    let nonce = query.get("nonce").unwrap().to_string();
    let cookie = start
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");

    let mut callback_query = format!("state={state}&code=fixture-code");
    match case {
        "cancelled" => callback_query = format!("state={state}&error=access_denied"),
        "missing_code" => callback_query = format!("state={state}"),
        "unknown_state" => callback_query = "state=unknown&code=fixture-code".to_owned(),
        "malformed_query" => callback_query = "code=fixture-code".to_owned(),
        // No queued response: the token exchange fails at the HTTP boundary.
        "provider_failure" => {}
        "unlinked_account" => push_signed_google_responses(&provider, "unlinked-sub", &nonce),
        "database_failure" => {
            sqlx::query("DROP TABLE oidc_login_transactions")
                .execute(&pool)
                .await
                .unwrap();
        }
        "disabled" => {
            sqlx::query(
                "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-SETTER', 'Setter', 'admin', 'active', '2026-01-01')",
            )
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('googleLoginEnabled', '{\"enabled\":false}', 'S-SETTER')",
            )
            .execute(&pool)
            .await
            .unwrap();
        }
        other => panic!("unknown case: {other}"),
    }

    let callback = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/google/callback?{callback_query}"))
                .header("cookie", cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(callback.status(), StatusCode::SEE_OTHER, "case {case}");
    let row = wait_for_google_callback_log(&pool).await;
    remove_test_database(pool, path).await;
    row
}

async fn wait_for_google_callback_log(pool: &SqlitePool) -> (i64, Option<String>, Option<String>) {
    for _ in 0..100 {
        let row = sqlx::query_as(
            "SELECT status_code, staff_id, error_summary FROM access_logs WHERE path = '/api/auth/google/callback'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        if let Some(row) = row {
            return row;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("Google callback was not written to the access log");
}

fn push_signed_google_responses(provider: &DisabledProviderClient, sub: &str, nonce: &str) {
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"http-test-key"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss":"https://accounts.google.com",
            "aud":"test-client.apps.googleusercontent.com",
            "sub":sub,
            "exp":now + 300,
            "iat":now,
            "nonce":nonce,
            "email_verified":true
        }))
        .unwrap(),
    );
    let signing_input = format!("{header}.{claims}");
    let signature = private_key
        .sign(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(signing_input.as_bytes()),
        )
        .unwrap();
    let id_token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature));
    let public_key = private_key.to_public_key();
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"id_token":id_token})).unwrap(),
    });
    provider.push_response(OidcHttpResponse {
        status: 200,
        body: serde_json::to_vec(&json!({"keys":[{
            "kty":"RSA",
            "kid":"http-test-key",
            "n":URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
            "e":URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
            "use":"sig",
            "alg":"RS256"
        }]}))
        .unwrap(),
    });
}

#[tokio::test]
async fn failed_google_login_is_written_to_the_access_log_with_its_reason() {
    for (case, reason) in [
        ("cancelled", "キャンセルまたは拒否"),
        ("missing_code", "認可コードがありません"),
        ("unknown_state", "無効または期限切れ"),
        ("malformed_query", "形式が不正"),
        ("provider_failure", "Googleとの通信"),
        ("unlinked_account", "紐付いていない"),
        ("database_failure", "データベース"),
        ("disabled", "Googleログインは無効になっています"),
    ] {
        // Arrange / Act
        let (status_code, staff_id, error_summary) = failed_google_callback_log(case).await;

        // Assert
        assert_eq!(status_code, 303, "case {case}");
        assert_eq!(staff_id, None, "case {case}");
        let summary = error_summary.unwrap_or_default();
        assert!(
            summary.starts_with("Googleログイン失敗") && summary.contains(reason),
            "case {case}: {summary:?}"
        );
    }
}

#[tokio::test]
async fn access_log_errors_only_filter_includes_redirected_login_failures() {
    // Arrange
    let (_test_app, pool, path) = test_app().await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-AL-ADMIN', 'AL Admin', 'admin', 'active', '2026-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO access_logs (client_ip, method, path, status_code, duration_ms, error_summary) VALUES ('127.0.0.1', 'GET', '/fixture/redirected-failure', 303, 1, 'Googleログイン失敗: fixture'), ('127.0.0.1', 'GET', '/fixture/redirected-success', 303, 1, NULL), ('127.0.0.1', 'GET', '/fixture/http-error', 401, 1, NULL)")
        .execute(&pool)
        .await
        .unwrap();
    let session = pallog::auth::create_session(&pool, "S-AL-ADMIN")
        .await
        .unwrap();
    let app = pallog::web::create_router(pool.clone());

    // Act
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/access-logs?errorsOnly=true&path=%2Ffixture%2F")
                .header(
                    "cookie",
                    format!("pallog_session={}", session.session_token),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // Assert
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let payload: Value = serde_json::from_slice(&body).unwrap();
    let paths = payload["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["path"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        ["/fixture/http-error", "/fixture/redirected-failure"]
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn access_log_login_only_filter_returns_only_login_events() {
    // Arrange
    let (_test_app, pool, path) = test_app().await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S-AL-ADMIN2', 'AL Admin 2', 'admin', 'active', '2026-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO access_logs (client_ip, staff_id, method, path, status_code, duration_ms, error_summary) VALUES \
         ('127.0.0.1', 'S-AL-ADMIN2', 'POST', '/api/auth/passcode/login', 200, 10, NULL), \
         ('127.0.0.1', NULL, 'POST', '/api/auth/passcode/login', 401, 5, 'invalid passcode'), \
         ('127.0.0.1', 'S-AL-ADMIN2', 'GET', '/api/auth/google/callback', 303, 15, NULL), \
         ('127.0.0.1', 'S-AL-ADMIN2', 'GET', '/api/me', 200, 2, NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let session = pallog::auth::create_session(&pool, "S-AL-ADMIN2")
        .await
        .unwrap();
    let app = pallog::web::create_router(pool.clone());

    // Act
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/access-logs?loginOnly=true")
                .header(
                    "cookie",
                    format!("pallog_session={}", session.session_token),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // Assert
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let payload: Value = serde_json::from_slice(&body).unwrap();
    let paths = payload["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["path"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            "/api/auth/google/callback",
            "/api/auth/passcode/login",
            "/api/auth/passcode/login"
        ]
    );
    remove_test_database(pool, path).await;
}
