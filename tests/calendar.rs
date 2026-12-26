use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use pallog::auth::{NewSession, create_session};
use pallog::calendar::{
    CalendarHttpClient, CalendarHttpError, CalendarHttpFuture, CalendarHttpMethod,
    CalendarHttpRequest, CalendarHttpResponse, CalendarMethods, GoogleCalendarConfig,
    GoogleCalendarService,
};
use pallog::db::connect_and_migrate;
use pallog::google_oidc::LoginMethods;
use pallog::web::create_router_with_calendar_methods;
use serde_json::Value;
use sqlx::SqlitePool;
use tower::ServiceExt;

#[derive(Clone)]
struct MockCalendarHttpClient {
    responses: Arc<Mutex<VecDeque<Result<CalendarHttpResponse, CalendarHttpError>>>>,
    requests: Arc<Mutex<Vec<CalendarHttpRequest>>>,
}

impl MockCalendarHttpClient {
    fn new(
        responses: impl IntoIterator<Item = Result<CalendarHttpResponse, CalendarHttpError>>,
    ) -> Self {
        Self {
            responses: Arc::new(Mutex::new(responses.into_iter().collect())),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn requests(&self) -> Vec<CalendarHttpRequest> {
        self.requests.lock().expect("request lock").clone()
    }
}

impl CalendarHttpClient for MockCalendarHttpClient {
    fn send<'a>(&'a self, request: CalendarHttpRequest) -> CalendarHttpFuture<'a> {
        Box::pin(async move {
            self.requests.lock().expect("request lock").push(request);
            self.responses
                .lock()
                .expect("response lock")
                .pop_front()
                .expect("a provider response was queued")
        })
    }
}

fn response(status: u16, body: &str) -> Result<CalendarHttpResponse, CalendarHttpError> {
    Ok(CalendarHttpResponse {
        status,
        body: body.as_bytes().to_vec(),
    })
}

async fn database() -> (SqlitePool, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "pallog-calendar-{}-{}.sqlite3",
        std::process::id(),
        rand_id()
    ));
    let pool = connect_and_migrate(&path).await.expect("database setup");
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('S2', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("stores");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2024-01-01'), ('U2', 'Staff 2', 'staff', 'active', '2024-01-01'), ('U3', 'Admin 1', 'admin', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff");
    (pool, path)
}

async fn remove_database(pool: SqlitePool, path: std::path::PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

fn calendar_settings_request(
    method: &str,
    uri: &str,
    session: Option<&NewSession>,
    include_csrf: bool,
    body: Option<Value>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "localhost")
        .header("origin", "http://localhost");
    if let Some(session) = session {
        let cookie = if include_csrf {
            format!(
                "pallog_session={}; pallog_csrf={}",
                session.session_token, session.csrf_token
            )
        } else {
            format!("pallog_session={}", session.session_token)
        };
        builder = builder.header("cookie", cookie);
        if include_csrf {
            builder = builder.header("x-csrf-token", &session.csrf_token);
        }
    }
    let body = if let Some(body) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&body).expect("request JSON"))
    } else {
        Body::empty()
    };
    builder.body(body).expect("calendar settings request")
}

async fn calendar_settings_response(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("calendar settings response body")
        .to_bytes();
    let json = serde_json::from_slice(&body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()));
    (status, json)
}

fn link_response() -> Result<CalendarHttpResponse, CalendarHttpError> {
    response(
        200,
        r#"{"access_token":"link-access","refresh_token":"private-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
    )
}

fn access_token_response() -> Result<CalendarHttpResponse, CalendarHttpError> {
    response(
        200,
        r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
    )
}

fn rand_id() -> String {
    use rand_core::{OsRng, RngCore};
    let mut bytes = [0; 8];
    OsRng.try_fill_bytes(&mut bytes).expect("test randomness");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn service(http: Arc<dyn CalendarHttpClient>) -> GoogleCalendarService {
    GoogleCalendarService::new(
        GoogleCalendarConfig::new(
            "client.apps.googleusercontent.com",
            "client-secret",
            "https://pallog.example.test/api/auth/google-calendar/callback",
            [7; 32],
        )
        .expect("calendar config"),
        http,
    )
}

async fn link_staff_calendar(pool: &SqlitePool, service: &GoogleCalendarService) {
    link_staff_calendar_as(pool, service, "U1").await;
}

async fn link_staff_calendar_as(
    pool: &SqlitePool,
    service: &GoogleCalendarService,
    staff_id: &str,
) {
    let start = service
        .begin_link(pool, staff_id)
        .await
        .expect("start link");
    assert!(start.authorization_url.contains("access_type=offline"));
    assert!(start.authorization_url.contains("calendar.events"));
    let linked = service
        .complete_link(
            pool,
            &start.state_cookie,
            &start.state_cookie,
            &start.verifier_cookie,
            "authorization-code",
        )
        .await
        .expect("complete link");
    assert!(linked);
}

#[tokio::test]
async fn store_calendar_sync_only_writes_configured_stores_confirmed_shifts() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'store-one@example.test'), ('S2', 'calendarId', 'store-two@example.test')",
    )
    .execute(&pool)
    .await
    .expect("store calendar settings");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-S1-U1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed'), ('SH-S1-U2', 'S1', 'U2', '2026-11-04', '10:00', '14:00', 'confirmed'), ('SH-S2-U1', 'S2', 'U1', '2026-11-05', '11:00', '15:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shifts");
    let http = MockCalendarHttpClient::new([
        response(
            200,
            r#"{"access_token":"link-access","refresh_token":"admin-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(200, r#"{"id":"pallog-event-1"}"#),
        response(200, r#"{"id":"pallog-event-2"}"#),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(200, r#"{"id":"pallog-event-1"}"#),
        response(200, r#"{"id":"pallog-event-2"}"#),
    ]);
    let service = service(Arc::new(http.clone()));
    link_staff_calendar_as(&pool, &service, "U3").await;

    // Act
    let result = service
        .sync_store_calendar(&pool, "U3", "S1", "2026-11")
        .await;

    // Assert
    assert!(
        result.is_ok(),
        "store calendar sync failed: {result:?}; requests: {:?}",
        http.requests()
            .iter()
            .map(|request| (request.method, request.url.as_str()))
            .collect::<Vec<_>>()
    );
    let summary = result.expect("store calendar sync result");
    assert_eq!(summary.upserted, 2);
    assert_eq!(summary.deleted, 0);
    let repeated = service
        .sync_store_calendar(&pool, "U3", "S1", "2026-11")
        .await
        .expect("repeat store calendar sync");
    assert_eq!(repeated.upserted, 2);
    assert_eq!(repeated.deleted, 0);
    let event_requests = http
        .requests()
        .into_iter()
        .filter(|request| request.method == CalendarHttpMethod::Put)
        .collect::<Vec<_>>();
    assert_eq!(event_requests.len(), 4);
    assert_eq!(event_requests[0].url, event_requests[2].url);
    assert_eq!(event_requests[1].url, event_requests[3].url);
    for request in &event_requests {
        assert!(
            request
                .url
                .contains("/calendars/store-one%40example.test/events/")
                || request
                    .url
                    .contains("/calendars/store-one@example.test/events/"),
            "unexpected calendar URL: {}",
            request.url
        );
        let payload: Value =
            serde_json::from_slice(request.body.as_deref().expect("calendar event payload"))
                .expect("event JSON");
        assert_eq!(
            payload["extendedProperties"]["private"]["pallogStoreId"],
            "S1"
        );
    }
    let payload_text = event_requests
        .iter()
        .map(|request| String::from_utf8_lossy(request.body.as_deref().unwrap_or_default()))
        .collect::<String>();
    assert!(payload_text.contains("SH-S1-U1"));
    assert!(payload_text.contains("SH-S1-U2"));
    assert!(!payload_text.contains("SH-S2-U1"));
    assert!(
        event_requests
            .iter()
            .all(|request| !request.url.contains("store-two"))
    );
    let mappings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM google_calendar_store_sync_events WHERE store_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("S1 mappings should be readable");
    let other_store_mappings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM google_calendar_store_sync_events WHERE store_id = 'S2'",
    )
    .fetch_one(&pool)
    .await
    .expect("S2 mappings should be readable");
    assert_eq!(mappings, 2);
    assert_eq!(other_store_mappings, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn store_calendar_provider_failure_keeps_successful_rows_retryable() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'store-one@example.test')",
    )
    .execute(&pool)
    .await
    .expect("store calendar setting");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-S1-U1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed'), ('SH-S1-U2', 'S1', 'U2', '2026-11-04', '10:00', '14:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shifts");
    let http = MockCalendarHttpClient::new([
        response(
            200,
            r#"{"access_token":"link-access","refresh_token":"admin-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(200, r#"{"id":"first-event"}"#),
        response(403, r#"{"error":{"message":"calendar permission denied"}}"#),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(200, r#"{"id":"first-event"}"#),
        response(200, r#"{"id":"second-event"}"#),
    ]);
    let service = service(Arc::new(http.clone()));
    link_staff_calendar_as(&pool, &service, "U3").await;

    // Act
    let failed = service
        .sync_store_calendar(&pool, "U3", "S1", "2026-11")
        .await;
    let mappings_after_failure: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM google_calendar_store_sync_events WHERE store_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("partial mapping count");
    let retried = service
        .sync_store_calendar(&pool, "U3", "S1", "2026-11")
        .await;

    // Assert
    assert!(matches!(
        failed,
        Err(pallog::calendar::GoogleCalendarError::Provider)
    ));
    assert_eq!(mappings_after_failure, 1);
    assert_eq!(retried.expect("retry result").upserted, 2);
    let mapped_ids: Vec<String> = sqlx::query_scalar(
        "SELECT shift_id FROM google_calendar_store_sync_events WHERE store_id = 'S1' ORDER BY shift_id",
    )
    .fetch_all(&pool)
    .await
    .expect("all store shifts mapped after retry");
    assert_eq!(mapped_ids, ["SH-S1-U1", "SH-S1-U2"]);
    let event_urls = http
        .requests()
        .into_iter()
        .filter(|request| request.method == CalendarHttpMethod::Put)
        .map(|request| request.url)
        .collect::<Vec<_>>();
    assert_eq!(event_urls.len(), 4);
    assert_eq!(event_urls[0], event_urls[2]);
    assert_eq!(event_urls[1], event_urls[3]);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn store_calendar_id_change_deletes_old_event_before_saving_new_mapping() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'old-store@example.test')",
    )
    .execute(&pool)
    .await
    .expect("initial calendar setting");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-S1-U1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shift");
    let http = MockCalendarHttpClient::new([
        response(
            200,
            r#"{"access_token":"link-access","refresh_token":"admin-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(200, r#"{"id":"old-calendar-event"}"#),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(204, ""),
        response(201, r#"{"id":"new-calendar-event"}"#),
    ]);
    let service = service(Arc::new(http.clone()));
    link_staff_calendar_as(&pool, &service, "U3").await;
    service
        .sync_store_calendar(&pool, "U3", "S1", "2026-11")
        .await
        .expect("initial sync");
    sqlx::query(
        "UPDATE store_settings SET setting_value = 'new-store@example.test' WHERE store_id = 'S1' AND setting_key = 'calendarId'",
    )
    .execute(&pool)
    .await
    .expect("change calendar setting");

    // Act
    let result = service
        .sync_store_calendar(&pool, "U3", "S1", "2026-11")
        .await;

    // Assert
    let summary = result.expect("sync after calendar ID change");
    assert_eq!(summary.upserted, 1);
    assert_eq!(summary.deleted, 1);
    let mappings: Vec<(String, String)> = sqlx::query_as(
        "SELECT shift_id, calendar_id FROM google_calendar_store_sync_events WHERE store_id = 'S1'",
    )
    .fetch_all(&pool)
    .await
    .expect("mapping uses new calendar");
    assert_eq!(
        mappings,
        [("SH-S1-U1".to_owned(), "new-store@example.test".to_owned())]
    );
    let requests = http.requests();
    let provider_events = requests
        .iter()
        .filter(|request| {
            matches!(
                request.method,
                CalendarHttpMethod::Put | CalendarHttpMethod::Delete
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(provider_events.len(), 3);
    assert_eq!(provider_events[0].method, CalendarHttpMethod::Put);
    assert!(provider_events[0].url.contains("old-store@example.test"));
    assert_eq!(provider_events[1].method, CalendarHttpMethod::Delete);
    assert!(provider_events[1].url.contains("old-store@example.test"));
    assert_eq!(provider_events[2].method, CalendarHttpMethod::Put);
    assert!(provider_events[2].url.contains("new-store@example.test"));
    remove_database(pool, path).await;
}

#[tokio::test]
async fn store_calendar_sync_removes_cancelled_events_without_touching_other_stores() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'store-one@example.test'), ('S2', 'calendarId', 'store-two@example.test')",
    )
    .execute(&pool)
    .await
    .expect("store calendar settings");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-S1-U1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed'), ('SH-S2-U1', 'S2', 'U1', '2026-11-03', '14:00', '18:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shifts");
    let http = MockCalendarHttpClient::new([
        response(
            200,
            r#"{"access_token":"link-access","refresh_token":"admin-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(200, r#"{"id":"s1-event"}"#),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(204, ""),
    ]);
    let service = service(Arc::new(http.clone()));
    link_staff_calendar_as(&pool, &service, "U3").await;
    service
        .sync_store_calendar(&pool, "U3", "S1", "2026-11")
        .await
        .expect("initial S1 sync");
    sqlx::query(
        "INSERT INTO google_calendar_store_sync_events (store_id, shift_id, event_id, calendar_id, shift_date) VALUES ('S2', 'SH-S2-U1', 'pallogs2event', 'store-two@example.test', '2026-11-03')",
    )
    .execute(&pool)
    .await
    .expect("S2 mapping");
    sqlx::query("UPDATE confirmed_shifts SET status = 'cancelled' WHERE shift_id = 'SH-S1-U1'")
        .execute(&pool)
        .await
        .expect("cancel S1 shift");

    // Act
    let summary = service
        .sync_store_calendar(&pool, "U3", "S1", "2026-11")
        .await
        .expect("sync cancellation");

    // Assert
    assert_eq!(summary.upserted, 0);
    assert_eq!(summary.deleted, 1);
    let mappings: Vec<(String, String)> = sqlx::query_as(
        "SELECT store_id, shift_id FROM google_calendar_store_sync_events ORDER BY store_id",
    )
    .fetch_all(&pool)
    .await
    .expect("remaining mapping");
    assert_eq!(mappings, [("S2".to_owned(), "SH-S2-U1".to_owned())]);
    let deletes = http
        .requests()
        .into_iter()
        .filter(|request| request.method == CalendarHttpMethod::Delete)
        .collect::<Vec<_>>();
    assert_eq!(deletes.len(), 1);
    assert!(deletes[0].url.contains("store-one@example.test"));
    assert!(!deletes[0].url.contains("store-two@example.test"));
    remove_database(pool, path).await;
}

#[tokio::test]
async fn store_calendar_sync_api_requires_admin_csrf_and_linked_account() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'store-one@example.test')",
    )
    .execute(&pool)
    .await
    .expect("store calendar setting");
    let http = MockCalendarHttpClient::new([]);
    let service = Arc::new(service(Arc::new(http.clone())));
    let router = create_router_with_calendar_methods(
        pool.clone(),
        "",
        LoginMethods::default(),
        CalendarMethods::new(Some(service)),
    )
    .expect("router");
    let staff = create_session(&pool, "U1").await.expect("staff session");
    let admin = create_session(&pool, "U3").await.expect("admin session");

    // Act
    let staff_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/calendar/sync/2026-11")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        staff.session_token, staff.csrf_token
                    ),
                )
                .header("x-csrf-token", &staff.csrf_token)
                .body(Body::empty())
                .expect("staff request"),
        )
        .await
        .expect("staff response");
    let csrf_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/calendar/sync/2026-11")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .header("cookie", format!("pallog_session={}", admin.session_token))
                .body(Body::empty())
                .expect("CSRF-less admin request"),
        )
        .await
        .expect("CSRF response");
    let admin_response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/stores/S1/calendar/sync/2026-11")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        admin.session_token, admin.csrf_token
                    ),
                )
                .header("x-csrf-token", &admin.csrf_token)
                .body(Body::empty())
                .expect("admin request"),
        )
        .await
        .expect("admin response");

    // Assert
    assert_eq!(staff_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(csrf_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(admin_response.status(), StatusCode::CONFLICT);
    assert!(http.requests().is_empty());
    remove_database(pool, path).await;
}

#[tokio::test]
async fn store_calendar_settings_save_reload_and_sync_are_store_scoped() {
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'old-s1@example.test'), ('S2', 'calendarId', 's2@example.test')",
    )
    .execute(&pool)
    .await
    .expect("store calendar settings");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-S1-U1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed'), ('SH-S2-U2', 'S2', 'U2', '2026-11-04', '14:00', '18:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shifts");
    let http = MockCalendarHttpClient::new([
        link_response(),
        access_token_response(),
        response(200, r#"{"items":[]}"#),
        access_token_response(),
        response(200, r#"{"items":[]}"#),
        access_token_response(),
        response(201, r#"{"id":"s1-event"}"#),
        access_token_response(),
        response(201, r#"{"id":"s2-event"}"#),
    ]);
    let service = Arc::new(service(Arc::new(http.clone())));
    link_staff_calendar_as(&pool, &service, "U3").await;
    let router = create_router_with_calendar_methods(
        pool.clone(),
        "",
        LoginMethods::default(),
        CalendarMethods::new(Some(service)),
    )
    .expect("router");
    let admin = create_session(&pool, "U3").await.expect("admin session");

    let (s1_status, s1_before) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "GET",
                "/api/stores/S1/calendar",
                Some(&admin),
                true,
                None,
            ))
            .await
            .expect("S1 settings response"),
    )
    .await;
    let (s2_status, s2_before) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "GET",
                "/api/stores/S2/calendar",
                Some(&admin),
                true,
                None,
            ))
            .await
            .expect("S2 settings response"),
    )
    .await;
    assert_eq!(s1_status, StatusCode::OK);
    assert_eq!(
        s1_before,
        serde_json::json!({"storeId":"S1","calendarId":"old-s1@example.test"})
    );
    assert_eq!(s2_status, StatusCode::OK);
    assert_eq!(
        s2_before,
        serde_json::json!({"storeId":"S2","calendarId":"s2@example.test"})
    );

    let (save_status, saved) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "PUT",
                "/api/stores/S1/calendar",
                Some(&admin),
                true,
                Some(serde_json::json!({"calendarId":"new-s1@example.test"})),
            ))
            .await
            .expect("save response"),
    )
    .await;
    assert_eq!(save_status, StatusCode::OK);
    assert_eq!(
        saved,
        serde_json::json!({"storeId":"S1","calendarId":"new-s1@example.test"})
    );

    let (s1_reload_status, s1_after) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "GET",
                "/api/stores/S1/calendar",
                Some(&admin),
                true,
                None,
            ))
            .await
            .expect("S1 reload"),
    )
    .await;
    let (s2_reload_status, s2_after) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "GET",
                "/api/stores/S2/calendar",
                Some(&admin),
                true,
                None,
            ))
            .await
            .expect("S2 reload"),
    )
    .await;
    assert_eq!(s1_reload_status, StatusCode::OK);
    assert_eq!(s1_after, saved);
    assert_eq!(s2_reload_status, StatusCode::OK);
    assert_eq!(s2_after, s2_before);
    assert_eq!(
        s1_after
            .as_object()
            .expect("settings object")
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["calendarId", "storeId"]
    );
    let saved_text = serde_json::to_string(&saved).expect("saved response JSON");
    for secret_field in ["access_token", "refresh_token", "client_secret"] {
        assert!(!saved_text.contains(secret_field));
    }

    let (same_value_status, same_value_response) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "PUT",
                "/api/stores/S1/calendar",
                Some(&admin),
                true,
                Some(serde_json::json!({"calendarId":"new-s1@example.test"})),
            ))
            .await
            .expect("idempotent save response"),
    )
    .await;
    assert_eq!(same_value_status, StatusCode::OK);
    assert_eq!(same_value_response, saved);
    let audit_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'store_setting.update'")
            .fetch_one(&pool)
            .await
            .expect("single audit for changed value");
    assert_eq!(audit_count, 1);

    for uri in [
        "/api/admin/stores/S1/calendar/sync/2026-11",
        "/api/admin/stores/S2/calendar/sync/2026-11",
    ] {
        let response = router
            .clone()
            .oneshot(calendar_settings_request(
                "POST",
                uri,
                Some(&admin),
                true,
                None,
            ))
            .await
            .expect("store sync response");
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
    }

    let requests = http.requests();
    let validation = requests
        .iter()
        .find(|request| {
            request.method == CalendarHttpMethod::Get && request.url.contains("maxResults=1")
        })
        .expect("read-only validation request");
    assert!(validation.url.contains("new-s1@example.test"));
    let event_urls = requests
        .iter()
        .filter(|request| request.method == CalendarHttpMethod::Put)
        .map(|request| request.url.as_str())
        .collect::<Vec<_>>();
    assert_eq!(event_urls.len(), 2);
    assert!(event_urls[0].contains("new-s1@example.test"));
    assert!(event_urls[1].contains("s2@example.test"));
    assert!(!event_urls[0].contains("s2@example.test"));
    assert!(!event_urls[1].contains("new-s1@example.test"));

    let audit: (String, String, String, String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, action, entity_type, entity_id, target_store_id, before_json || char(31) || after_json FROM audit_log WHERE action = 'store_setting.update'",
    )
    .fetch_one(&pool)
    .await
    .expect("store calendar audit");
    assert_eq!(audit.0, "U3");
    assert_eq!(audit.1, "store_setting.update");
    assert_eq!(audit.2, "store_setting");
    assert_eq!(audit.3, "S1");
    assert_eq!(audit.4, "S1");
    let (before, after) = audit
        .5
        .split_once('\u{1f}')
        .expect("audit before and after");
    assert_eq!(
        serde_json::from_str::<Value>(before).unwrap(),
        serde_json::json!({"calendarId":"old-s1@example.test"})
    );
    assert_eq!(
        serde_json::from_str::<Value>(after).unwrap(),
        serde_json::json!({"calendarId":"new-s1@example.test"})
    );
    remove_database(pool, path).await;
}

#[tokio::test]
async fn store_calendar_settings_reject_invalid_input_and_require_admin_csrf_and_link() {
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'old-s1@example.test')",
    )
    .execute(&pool)
    .await
    .expect("old setting");
    let http = MockCalendarHttpClient::new([]);
    let router = create_router_with_calendar_methods(
        pool.clone(),
        "",
        LoginMethods::default(),
        CalendarMethods::new(Some(Arc::new(service(Arc::new(http.clone()))))),
    )
    .expect("router");
    let admin = create_session(&pool, "U3").await.expect("admin session");
    let staff = create_session(&pool, "U1").await.expect("staff session");

    for invalid_id in [
        String::new(),
        " padded@example.test ".to_owned(),
        "bad\ncalendar@example.test".to_owned(),
        "x".repeat(257),
    ] {
        let (status, _) = calendar_settings_response(
            router
                .clone()
                .oneshot(calendar_settings_request(
                    "PUT",
                    "/api/stores/S1/calendar",
                    Some(&admin),
                    true,
                    Some(serde_json::json!({"calendarId":invalid_id})),
                ))
                .await
                .expect("invalid setting response"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let (staff_status, _) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "GET",
                "/api/stores/S1/calendar",
                Some(&staff),
                true,
                None,
            ))
            .await
            .expect("staff get response"),
    )
    .await;
    let (unauthenticated_status, _) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "GET",
                "/api/stores/S1/calendar",
                None,
                false,
                None,
            ))
            .await
            .expect("unauthenticated response"),
    )
    .await;
    let (csrf_status, _) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "PUT",
                "/api/stores/S1/calendar",
                Some(&admin),
                false,
                Some(serde_json::json!({"calendarId":"valid@example.test"})),
            ))
            .await
            .expect("csrf response"),
    )
    .await;
    let (unlinked_status, unlinked_body) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "PUT",
                "/api/stores/S1/calendar",
                Some(&admin),
                true,
                Some(serde_json::json!({"calendarId":"valid@example.test"})),
            ))
            .await
            .expect("unlinked response"),
    )
    .await;
    let no_service_router = create_router_with_calendar_methods(
        pool.clone(),
        "",
        LoginMethods::default(),
        CalendarMethods::default(),
    )
    .expect("router without Google Calendar service");
    let (service_missing_status, _) = calendar_settings_response(
        no_service_router
            .oneshot(calendar_settings_request(
                "PUT",
                "/api/stores/S1/calendar",
                Some(&admin),
                true,
                Some(serde_json::json!({"calendarId":"valid@example.test"})),
            ))
            .await
            .expect("missing service response"),
    )
    .await;
    let (missing_store_status, _) = calendar_settings_response(
        router
            .clone()
            .oneshot(calendar_settings_request(
                "GET",
                "/api/stores/UNKNOWN/calendar",
                Some(&admin),
                true,
                None,
            ))
            .await
            .expect("missing store response"),
    )
    .await;
    let stored_id: String = sqlx::query_scalar(
        "SELECT setting_value FROM store_settings WHERE store_id = 'S1' AND setting_key = 'calendarId'",
    )
    .fetch_one(&pool)
    .await
    .expect("stored calendar ID");
    let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .expect("audit count");
    assert_eq!(staff_status, StatusCode::FORBIDDEN);
    assert_eq!(unauthenticated_status, StatusCode::UNAUTHORIZED);
    assert_eq!(csrf_status, StatusCode::FORBIDDEN);
    assert_eq!(unlinked_status, StatusCode::CONFLICT);
    assert_eq!(service_missing_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(missing_store_status, StatusCode::NOT_FOUND);
    assert_eq!(
        unlinked_body["error"],
        "Google Calendar account is not linked"
    );
    assert_eq!(stored_id, "old-s1@example.test");
    assert_eq!(audit_count, 0);
    assert!(http.requests().is_empty());
    remove_database(pool, path).await;
}

#[tokio::test]
async fn store_calendar_settings_provider_and_audit_failures_keep_old_id() {
    let mut oversized_json = String::from("{\"items\":[\"");
    oversized_json.push_str(&"x".repeat(1024 * 1024));
    oversized_json.push_str("\"]}");
    for (provider_status, provider_body, expected_status) in [
        (
            404,
            r#"{"error":"provider secret detail"}"#.to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            403,
            r#"{"error":"provider secret detail"}"#.to_owned(),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (200, "[]".to_owned(), StatusCode::BAD_GATEWAY),
        (200, oversized_json, StatusCode::BAD_GATEWAY),
    ] {
        let (pool, path) = database().await;
        sqlx::query(
            "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'old-s1@example.test')",
        )
        .execute(&pool)
        .await
        .expect("old setting");
        let http = MockCalendarHttpClient::new([
            link_response(),
            access_token_response(),
            response(provider_status, &provider_body),
        ]);
        let service = Arc::new(service(Arc::new(http.clone())));
        link_staff_calendar_as(&pool, &service, "U3").await;
        let router = create_router_with_calendar_methods(
            pool.clone(),
            "",
            LoginMethods::default(),
            CalendarMethods::new(Some(service)),
        )
        .expect("router");
        let admin = create_session(&pool, "U3").await.expect("admin session");
        let (status, body) = calendar_settings_response(
            router
                .oneshot(calendar_settings_request(
                    "PUT",
                    "/api/stores/S1/calendar",
                    Some(&admin),
                    true,
                    Some(serde_json::json!({"calendarId":"new-s1@example.test"})),
                ))
                .await
                .expect("provider failure response"),
        )
        .await;
        assert_eq!(status, expected_status);
        let body_text = serde_json::to_string(&body).expect("error JSON");
        assert!(!body_text.contains("provider secret detail"));
        assert!(!body_text.contains("access_token"));
        let stored_id: String = sqlx::query_scalar(
            "SELECT setting_value FROM store_settings WHERE store_id = 'S1' AND setting_key = 'calendarId'",
        )
        .fetch_one(&pool)
        .await
        .expect("old setting remains");
        let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
            .fetch_one(&pool)
            .await
            .expect("no audit for failed verification");
        assert_eq!(stored_id, "old-s1@example.test");
        assert_eq!(audit_count, 0);
        remove_database(pool, path).await;
    }

    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('S1', 'calendarId', 'old-s1@example.test')",
    )
    .execute(&pool)
    .await
    .expect("old setting");
    sqlx::query(
        "CREATE TRIGGER reject_store_calendar_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'store_setting.update' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit rejection trigger");
    let http = MockCalendarHttpClient::new([
        link_response(),
        access_token_response(),
        response(200, r#"{"items":[]}"#),
    ]);
    let service = Arc::new(service(Arc::new(http)));
    link_staff_calendar_as(&pool, &service, "U3").await;
    let router = create_router_with_calendar_methods(
        pool.clone(),
        "",
        LoginMethods::default(),
        CalendarMethods::new(Some(service)),
    )
    .expect("router");
    let admin = create_session(&pool, "U3").await.expect("admin session");
    let (status, _) = calendar_settings_response(
        router
            .oneshot(calendar_settings_request(
                "PUT",
                "/api/stores/S1/calendar",
                Some(&admin),
                true,
                Some(serde_json::json!({"calendarId":"new-s1@example.test"})),
            ))
            .await
            .expect("audit failure response"),
    )
    .await;
    let stored_id: String = sqlx::query_scalar(
        "SELECT setting_value FROM store_settings WHERE store_id = 'S1' AND setting_key = 'calendarId'",
    )
    .fetch_one(&pool)
    .await
    .expect("setting after audit rollback");
    let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .expect("audit count after failure");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(stored_id, "old-s1@example.test");
    assert_eq!(audit_count, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn store_calendar_mapping_cannot_claim_another_stores_shift() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-S1-U1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shift");

    // Act
    let result = sqlx::query(
        "INSERT INTO google_calendar_store_sync_events (store_id, shift_id, event_id, calendar_id, shift_date) VALUES ('S2', 'SH-S1-U1', 'pallogeventid', 'store-two@example.test', '2026-11-03')",
    )
    .execute(&pool)
    .await;

    // Assert
    assert!(result.is_err());
    let mappings: i64 =
        sqlx::query_scalar("SELECT count(*) FROM google_calendar_store_sync_events")
            .fetch_one(&pool)
            .await
            .expect("mapping count");
    assert_eq!(mappings, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn personal_calendar_sync_only_writes_its_staff_shifts_across_stores() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-U1-S1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed'), ('SH-U1-S2', 'S2', 'U1', '2026-11-04', '14:00', '18:00', 'confirmed'), ('SH-U2-S1', 'S1', 'U2', '2026-11-05', '10:00', '12:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("shifts");
    let http = MockCalendarHttpClient::new([
        response(
            200,
            r#"{"access_token":"link-access","refresh_token":"private-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(200, r#"{"id":"pallog-test-event-1"}"#),
        response(200, r#"{"id":"pallog-test-event-2"}"#),
    ]);
    let service = service(Arc::new(http.clone()));
    link_staff_calendar(&pool, &service).await;

    // Act
    let result = service.sync_personal_calendar(&pool, "U1", "2026-11").await;
    // Assert
    assert!(
        result.is_ok(),
        "sync error: {result:?}; requests: {:?}",
        http.requests()
            .iter()
            .map(|request| (request.method, request.url.as_str()))
            .collect::<Vec<_>>()
    );
    let summary = result.expect("sync result is successful");

    assert_eq!(summary.upserted, 2);
    assert_eq!(summary.deleted, 0);
    let requests = http.requests();
    let event_requests = requests
        .iter()
        .filter(|request| {
            request
                .url
                .contains("/calendar/v3/calendars/primary/events/")
        })
        .collect::<Vec<_>>();
    assert_eq!(event_requests.len(), 2);
    let event_payloads = event_requests
        .iter()
        .map(|request| {
            assert_eq!(request.method, CalendarHttpMethod::Put);
            assert!(!request.url.contains("SH-U1"));
            serde_json::from_slice::<Value>(request.body.as_deref().expect("event payload"))
                .expect("valid event JSON")
        })
        .collect::<Vec<_>>();
    let payload_text = serde_json::to_string(&event_payloads).expect("serialize payloads");
    assert!(payload_text.contains("Store 1"));
    assert!(payload_text.contains("Store 2"));
    assert!(!payload_text.contains("Staff 2"));

    let encrypted: Vec<u8> = sqlx::query_scalar(
        "SELECT encrypted_refresh_token FROM google_calendar_connections WHERE staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .expect("encrypted refresh token");
    assert!(
        !encrypted
            .windows(b"private-refresh-token".len())
            .any(|window| window == b"private-refresh-token")
    );
    let synced_ids: Vec<String> = sqlx::query_scalar(
        "SELECT shift_id FROM google_calendar_sync_events WHERE staff_id = 'U1' ORDER BY shift_id",
    )
    .fetch_all(&pool)
    .await
    .expect("sync mappings");
    assert_eq!(synced_ids, ["SH-U1-S1", "SH-U1-S2"]);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn provider_failure_is_reported_and_not_recorded_as_a_successful_sync() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-U1-S1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("shift");
    let http = MockCalendarHttpClient::new([
        response(
            200,
            r#"{"access_token":"link-access","refresh_token":"private-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(
            401,
            r#"{"error":{"code":401,"message":"invalid credentials"}}"#,
        ),
    ]);
    let service = service(Arc::new(http));
    link_staff_calendar(&pool, &service).await;

    // Act
    let result = service.sync_personal_calendar(&pool, "U1", "2026-11").await;
    // Assert
    assert!(result.is_err());
    let mapped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM google_calendar_sync_events WHERE staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .expect("mapping count");
    assert_eq!(mapped, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn expired_google_refresh_token_is_not_reported_as_a_successful_sync() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-U1-S1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("shift");
    let http = MockCalendarHttpClient::new([
        response(
            200,
            r#"{"access_token":"link-access","refresh_token":"private-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(400, r#"{"error":"invalid_grant"}"#),
    ]);
    let service = service(Arc::new(http));
    link_staff_calendar(&pool, &service).await;

    // Act
    let result = service.sync_personal_calendar(&pool, "U1", "2026-11").await;

    // Assert
    assert!(matches!(
        result,
        Err(pallog::calendar::GoogleCalendarError::Provider)
    ));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM google_calendar_sync_events WHERE staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .expect("mapping count");
    assert_eq!(count, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn encrypted_calendar_tokens_cannot_be_reassigned_to_another_staff_member() {
    // Arrange
    let (pool, path) = database().await;
    let http = MockCalendarHttpClient::new([
        response(
            200,
            r#"{"access_token":"link-access","refresh_token":"private-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
    ]);
    let service = service(Arc::new(http.clone()));
    link_staff_calendar(&pool, &service).await;
    sqlx::query(
        "INSERT INTO google_calendar_connections (staff_id, encrypted_refresh_token) SELECT 'U2', encrypted_refresh_token FROM google_calendar_connections WHERE staff_id = 'U1'",
    )
    .execute(&pool)
    .await
    .expect("simulate a misassigned encrypted token row");

    // Act
    let result = service.sync_personal_calendar(&pool, "U2", "2026-11").await;

    // Assert
    assert!(matches!(
        result,
        Err(pallog::calendar::GoogleCalendarError::Encryption)
    ));
    assert_eq!(http.requests().len(), 1);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn repeated_sync_is_idempotent_and_cancelled_shifts_are_removed() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-U1-S1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("shift");
    let http = MockCalendarHttpClient::new([
        response(
            200,
            r#"{"access_token":"link-access","refresh_token":"private-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(200, r#"{"id":"pallog-event"}"#),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(200, r#"{"id":"pallog-event"}"#),
        response(
            200,
            r#"{"access_token":"sync-access","token_type":"Bearer","expires_in":3600}"#,
        ),
        response(204, ""),
    ]);
    let service = service(Arc::new(http.clone()));
    link_staff_calendar(&pool, &service).await;

    // Act
    let first = service
        .sync_personal_calendar(&pool, "U1", "2026-11")
        .await
        .expect("first sync");
    let second = service
        .sync_personal_calendar(&pool, "U1", "2026-11")
        .await
        .expect("repeat sync");
    sqlx::query("UPDATE confirmed_shifts SET status = 'cancelled' WHERE shift_id = 'SH-U1-S1'")
        .execute(&pool)
        .await
        .expect("cancel shift");
    let third = service
        .sync_personal_calendar(&pool, "U1", "2026-11")
        .await
        .expect("sync cancelled shift");

    // Assert
    assert_eq!(first.upserted, 1);
    assert_eq!(second.upserted, 1);
    assert_eq!(third.upserted, 0);
    assert_eq!(third.deleted, 1);
    let event_requests = http
        .requests()
        .into_iter()
        .filter(|request| {
            request
                .url
                .contains("/calendar/v3/calendars/primary/events/")
        })
        .collect::<Vec<_>>();
    assert_eq!(event_requests.len(), 3);
    assert_eq!(event_requests[0].method, CalendarHttpMethod::Put);
    assert_eq!(event_requests[1].method, CalendarHttpMethod::Put);
    assert_eq!(event_requests[2].method, CalendarHttpMethod::Delete);
    assert_eq!(event_requests[0].url, event_requests[1].url);
    let mappings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM google_calendar_sync_events WHERE staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .expect("sync mapping count");
    assert_eq!(mappings, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn calendar_link_state_cannot_be_consumed_for_another_staff_member() {
    // Arrange
    let (pool, path) = database().await;
    let http = MockCalendarHttpClient::new([]);
    let service = service(Arc::new(http.clone()));
    let start = service.begin_link(&pool, "U1").await.expect("start link");

    // Act
    let linked = service
        .complete_link(
            &pool,
            &start.state_cookie,
            "different-state-cookie",
            &start.verifier_cookie,
            "authorization-code",
        )
        .await
        .expect("mismatched state is rejected safely");
    // Assert
    assert!(!linked);
    assert!(http.requests().is_empty());
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM google_calendar_link_transactions")
        .fetch_one(&pool)
        .await
        .expect("pending count");
    assert_eq!(pending, 1);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn authenticated_calendar_link_callback_saves_tokens_for_the_session_owner() {
    // Arrange
    let (pool, path) = database().await;
    let http = MockCalendarHttpClient::new([response(
        200,
        r#"{"access_token":"link-access","refresh_token":"private-refresh-token","scope":"https://www.googleapis.com/auth/calendar.events","token_type":"Bearer","expires_in":3600}"#,
    )]);
    let service = Arc::new(service(Arc::new(http)));
    let router = create_router_with_calendar_methods(
        pool.clone(),
        "",
        LoginMethods::default(),
        CalendarMethods::new(Some(service)),
    )
    .expect("router");
    let session = create_session(&pool, "U1").await.expect("staff session");
    let csrfless_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/staff/me/calendar/connect")
                .header("host", "localhost")
                .header(
                    "cookie",
                    format!("pallog_session={}", session.session_token),
                )
                .body(Body::empty())
                .expect("CSRF-less connect request"),
        )
        .await
        .expect("CSRF-less response");
    assert_eq!(csrfless_response.status(), StatusCode::FORBIDDEN);
    let pending_links: i64 =
        sqlx::query_scalar("SELECT count(*) FROM google_calendar_link_transactions")
            .fetch_one(&pool)
            .await
            .expect("pending OAuth link count");
    assert_eq!(pending_links, 0);
    // Act
    let connect_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/staff/me/calendar/connect?staffId=U2")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        session.session_token, session.csrf_token
                    ),
                )
                .header("x-csrf-token", &session.csrf_token)
                .body(Body::empty())
                .expect("connect request"),
        )
        .await
        .expect("connect response");
    assert_eq!(connect_response.status(), StatusCode::OK);
    let cookies = connect_response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or_default().to_owned())
        .collect::<Vec<_>>();
    let authorization_body = connect_response
        .into_body()
        .collect()
        .await
        .expect("authorization body")
        .to_bytes();
    let authorization_json: Value =
        serde_json::from_slice(&authorization_body).expect("authorization JSON");
    let authorization_url = authorization_json["authorizationUrl"]
        .as_str()
        .expect("authorization URL");
    let state_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_calendar_state="))
        .expect("state cookie");
    let verifier_cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pallog_calendar_verifier="))
        .expect("PKCE verifier cookie");
    let state = state_cookie
        .split_once('=')
        .map(|(_, value)| value)
        .expect("state value");
    assert!(authorization_url.contains(&format!("state={state}")));

    let callback_response = router
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/auth/google-calendar/callback?state={state}&code=auth-code"
                ))
                .header("host", "localhost")
                .header("cookie", format!("{state_cookie}; {verifier_cookie}"))
                .body(Body::empty())
                .expect("callback request"),
        )
        .await
        .expect("callback response");
    // Assert
    assert_eq!(callback_response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        callback_response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("/?calendar=linked")
    );
    let body = callback_response
        .into_body()
        .collect()
        .await
        .expect("empty redirect body");
    assert!(body.to_bytes().is_empty());

    let owner: String = sqlx::query_scalar(
        "SELECT staff_id FROM google_calendar_connections WHERE staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .expect("linked owner");
    assert_eq!(owner, "U1");
    let other_staff_tokens: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM google_calendar_connections WHERE staff_id = 'U2'",
    )
    .fetch_one(&pool)
    .await
    .expect("other staff linkage");
    assert_eq!(other_staff_tokens, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn personal_calendar_api_uses_authenticated_identity_and_rejects_unlinked_syncs() {
    // Arrange
    let (pool, path) = database().await;
    let service = Arc::new(service(Arc::new(MockCalendarHttpClient::new([]))));
    let router = create_router_with_calendar_methods(
        pool.clone(),
        "",
        LoginMethods::default(),
        CalendarMethods::new(Some(service)),
    )
    .expect("router");
    let session = create_session(&pool, "U1").await.expect("staff session");
    // Act
    let status_response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/staff/me/calendar")
                .header("host", "localhost")
                .header(
                    "cookie",
                    format!("pallog_session={}", session.session_token),
                )
                .body(Body::empty())
                .expect("calendar status request"),
        )
        .await
        .expect("calendar status response");
    assert_eq!(status_response.status(), StatusCode::OK);
    let status_body = status_response
        .into_body()
        .collect()
        .await
        .expect("calendar status body")
        .to_bytes();
    let status_json: Value = serde_json::from_slice(&status_body).expect("status JSON");
    // Assert
    assert_eq!(status_json["configured"], true);
    assert_eq!(status_json["linked"], false);

    let sync_response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/staff/me/calendar/sync/2026-11")
                .header("host", "localhost")
                .header("origin", "http://localhost")
                .header(
                    "cookie",
                    format!(
                        "pallog_session={}; pallog_csrf={}",
                        session.session_token, session.csrf_token
                    ),
                )
                .header("x-csrf-token", &session.csrf_token)
                .body(Body::empty())
                .expect("sync request"),
        )
        .await
        .expect("sync response");
    assert_eq!(sync_response.status(), StatusCode::CONFLICT);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn sync_mapping_cannot_claim_another_staff_members_shift() {
    // Arrange
    let (pool, path) = database().await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-U1-S1', 'S1', 'U1', '2026-11-03', '09:00', '13:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("shift");

    // Act
    let result = sqlx::query(
        "INSERT INTO google_calendar_sync_events (staff_id, shift_id, event_id, store_id, shift_date) VALUES ('U2', 'SH-U1-S1', 'pallogeventid', 'S1', '2026-11-03')",
    )
    .execute(&pool)
    .await;

    // Assert
    assert!(result.is_err());
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM google_calendar_sync_events")
        .fetch_one(&pool)
        .await
        .expect("mapping count");
    assert_eq!(count, 0);
    remove_database(pool, path).await;
}
