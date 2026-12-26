use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pallog::attendance::{
    AdminAttendanceBreakIntervalsCorrectionInput, AdminAttendanceCorrectionError,
    AdminAttendanceProxyError, AdminAttendanceProxyInput, AdminAttendanceRecordCorrectionInput,
    AttendanceBreakIntervalInput, AttendanceTimeCorrectionError, ClockInError, ClockOutError,
    StoreQrTokenError, StoreQrTokenService, TodayAttendanceState, admin_attendance_audit_for_store,
    admin_correct_attendance_break_intervals, admin_correct_attendance_overrides,
    admin_correct_attendance_record, admin_proxy_create_attendance, clock_in_at, clock_out_at,
    clock_out_at_with_qr, correct_attendance_break_intervals, correct_attendance_break_minutes,
    correct_attendance_memo, correct_attendance_times, correct_attendance_transport_cost,
    monthly_attendance_for_staff, monthly_payroll_for_staff, recompute_store_month_payroll,
    record_missed_clock_in, today_attendance_for_staff,
};
use pallog::db::connect_and_migrate;
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use url::Url;

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

type PayrollSnapshotBeforeAdminCorrection = (
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
);

fn service_with_key(key: [u8; 32]) -> StoreQrTokenService {
    let encoded = STANDARD.encode(key);
    StoreQrTokenService::from_base64(Some(&encoded)).expect("32-byte key should be accepted")
}

#[test]
fn qr_token_is_bound_to_store_and_local_date() {
    // Arrange
    let service = service_with_key([0x3a; 32]);

    // Act
    let s1_today = service
        .create_token("S1", "2026-11-01")
        .expect("valid S1 token");
    let s1_today_again = service
        .create_token("S1", "2026-11-01")
        .expect("same daily token");
    let s2_today = service
        .create_token("S2", "2026-11-01")
        .expect("valid S2 token");
    let s1_tomorrow = service
        .create_token("S1", "2026-11-02")
        .expect("valid next-day token");

    // Assert
    assert_eq!(s1_today, s1_today_again);
    assert_ne!(s1_today, s2_today);
    assert_ne!(s1_today, s1_tomorrow);
    assert!(service.verify_token("S1", "2026-11-01", &s1_today).is_ok());
    assert!(matches!(
        service.verify_token("S2", "2026-11-01", &s1_today),
        Err(StoreQrTokenError::InvalidToken)
    ));
    assert!(matches!(
        service.verify_token("S1", "2026-11-02", &s1_today),
        Err(StoreQrTokenError::InvalidToken)
    ));
    assert!(service.verify_token("S2", "2026-11-01", &s2_today).is_ok());
    assert!(
        service
            .verify_token("S1", "2026-11-02", &s1_tomorrow)
            .is_ok()
    );
}

#[test]
fn clock_qr_url_uses_common_path_and_encodes_the_opaque_store_id() {
    // Arrange
    let key = [0x5c; 32];
    let encoded_secret = STANDARD.encode(key);
    let service = service_with_key(key);

    // Act
    let qr_url = service
        .create_clock_url(" S&1 ", "2026-11-01")
        .expect("QR URL");
    let parsed =
        Url::parse(&format!("https://pallog.example.test{qr_url}")).expect("QR URL is valid");
    let query = parsed.query_pairs().into_owned().collect::<Vec<_>>();

    // Assert
    assert_eq!(parsed.path(), "/clock");
    assert_eq!(query.len(), 3);
    assert_eq!(query[0], ("store_id".to_owned(), " S&1 ".to_owned()));
    assert_eq!(query[1], ("date".to_owned(), "2026-11-01".to_owned()));
    assert_eq!(query[2].0, "token");
    assert_eq!(query[2].1.len(), 43);
    assert!(
        service
            .verify_token(&query[0].1, &query[1].1, &query[2].1)
            .is_ok()
    );
    assert!(!qr_url.contains(&encoded_secret));
    assert!(qr_url.starts_with("/clock?"));
}

#[test]
fn malformed_or_tampered_qr_data_is_rejected_explicitly() {
    // Arrange
    let service = service_with_key([0x71; 32]);
    let token = service
        .create_token("S1", "2024-02-29")
        .expect("leap day is valid");
    let first = if token.starts_with('A') { 'B' } else { 'A' };
    let tampered = format!("{first}{}", &token[1..]);

    // Act
    let tampered_result = service.verify_token("S1", "2024-02-29", &tampered);
    let impossible_date = service.create_token("S1", "2025-02-29");
    let malformed_token = service.verify_token("S1", "2024-02-29", "not-a-token");

    // Assert
    let token_error = tampered_result.expect_err("modified HMAC must fail");
    assert!(matches!(token_error, StoreQrTokenError::InvalidToken));
    assert!(token_error.to_string().contains("token"));
    let date_error = impossible_date.expect_err("invalid Gregorian date must fail");
    assert!(matches!(date_error, StoreQrTokenError::InvalidLocalDate));
    assert!(date_error.to_string().contains("date"));
    assert!(matches!(
        malformed_token,
        Err(StoreQrTokenError::InvalidToken)
    ));
}

#[test]
fn qr_service_fails_closed_when_master_key_is_missing_or_invalid() {
    // Arrange
    let short_key = STANDARD.encode([0x21; 31]);
    let long_key = STANDARD.encode([0x21; 33]);

    // Act
    let missing = StoreQrTokenService::from_base64(None);
    let malformed = StoreQrTokenService::from_base64(Some("not-base64!"));
    let short = StoreQrTokenService::from_base64(Some(&short_key));
    let long = StoreQrTokenService::from_base64(Some(&long_key));

    // Assert
    let missing_error = missing.err().expect("missing key must fail closed");
    assert!(matches!(missing_error, StoreQrTokenError::MasterKeyMissing));
    assert!(missing_error.to_string().contains("PALLOG_QR_MASTER_KEY"));
    for result in [malformed, short, long] {
        let error = result.err().expect("invalid key must fail closed");
        assert!(matches!(error, StoreQrTokenError::InvalidMasterKey));
        assert!(error.to_string().contains("32-byte"));
    }
}

#[test]
fn qr_tokens_remain_verifiable_after_service_restart_with_the_persisted_key() {
    let encoded_key = STANDARD.encode([0x5a; 32]);
    let running_service = StoreQrTokenService::from_base64(Some(&encoded_key)).unwrap();
    let token = running_service
        .create_token("STORE-01", "2026-10-23")
        .unwrap();

    let restarted_service = StoreQrTokenService::from_base64(Some(&encoded_key)).unwrap();
    restarted_service
        .verify_token("STORE-01", "2026-10-23", &token)
        .expect("the persistent master key must preserve issued QR tokens across restart");

    let rotated_key = STANDARD.encode([0x6b; 32]);
    let rotated_service = StoreQrTokenService::from_base64(Some(&rotated_key)).unwrap();
    assert!(matches!(
        rotated_service.verify_token("STORE-01", "2026-10-23", &token),
        Err(StoreQrTokenError::InvalidToken)
    ));
}

#[tokio::test]
async fn clock_in_records_store_day_and_local_time_from_the_server_timestamp() {
    // Arrange
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let service = service_with_key([0x2d; 32]);
    let timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("timestamp should be valid")
        .timestamp();

    // Act
    let record = clock_in_at(&pool, "U1", "S1", None, None, timestamp, Ok(&service))
        .await
        .expect("member should clock in at the assigned store");

    // Assert
    assert_eq!(record.staff_id, "U1");
    assert_eq!(record.store_id, "S1");
    assert_eq!(record.local_date, "2026-11-01");
    assert_eq!(record.clock_in_at, timestamp);
    assert_eq!(record.clock_in_local_time, "09:00:00");
    assert!(!record.qr_used);
    let stored: (String, String, i64, i64) = sqlx::query_as(
        "SELECT local_date, store_id, clock_in_at, clock_in_qr_used FROM attendance WHERE attendance_id = ?",
    )
    .bind(record.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("attendance should be persisted");
    assert_eq!(
        stored,
        ("2026-11-01".to_owned(), "S1".to_owned(), timestamp, 0)
    );
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_in_requires_membership_and_rejects_qr_for_another_store_or_day() {
    // Arrange
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let service = service_with_key([0x19; 32]);
    let timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("timestamp should be valid")
        .timestamp();
    let s2_token = service
        .create_token("S2", "2026-11-01")
        .expect("S2 token should be generated");
    let previous_day_token = service
        .create_token("S1", "2026-10-31")
        .expect("previous-day token should be generated");
    let valid_token = service
        .create_token("S1", "2026-11-01")
        .expect("current-day token should be generated");

    // Act
    let wrong_store = clock_in_at(
        &pool,
        "U1",
        "S1",
        Some("2026-11-01"),
        Some(&s2_token),
        timestamp,
        Ok(&service),
    )
    .await;
    let wrong_day = clock_in_at(
        &pool,
        "U1",
        "S1",
        Some("2026-10-31"),
        Some(&previous_day_token),
        timestamp,
        Ok(&service),
    )
    .await;
    let unlinked = clock_in_at(&pool, "U2", "S1", None, None, timestamp, Ok(&service)).await;
    let unavailable_verifier = clock_in_at(
        &pool,
        "U1",
        "S1",
        Some("2026-11-01"),
        Some(&valid_token),
        timestamp,
        Err(StoreQrTokenError::MasterKeyMissing),
    )
    .await;
    let incomplete_qr = clock_in_at(
        &pool,
        "U1",
        "S1",
        Some("2026-11-01"),
        None,
        timestamp,
        Ok(&service),
    )
    .await;

    // Assert
    assert!(matches!(wrong_store, Err(ClockInError::InvalidQrToken)));
    assert!(matches!(wrong_day, Err(ClockInError::InvalidQrToken)));
    assert!(matches!(unlinked, Err(ClockInError::StoreUnavailable)));
    assert!(matches!(
        unavailable_verifier,
        Err(ClockInError::QrConfiguration(
            StoreQrTokenError::MasterKeyMissing
        ))
    ));
    assert!(matches!(
        incomplete_qr,
        Err(ClockInError::IncompleteQrContext)
    ));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attendance")
        .fetch_one(&pool)
        .await
        .expect("attendance count should be readable");
    assert_eq!(count, 0);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_in_is_idempotent_per_store_local_day_but_separate_between_stores() {
    // Arrange
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("second store should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S2')")
        .execute(&pool)
        .await
        .expect("second membership should be inserted");
    let service = service_with_key([0x62; 32]);
    let before_local_midnight = chrono::DateTime::parse_from_rfc3339("2026-10-31T15:00:00Z")
        .expect("timestamp should be valid")
        .timestamp();
    let after_local_midnight = chrono::DateTime::parse_from_rfc3339("2026-11-01T08:00:00Z")
        .expect("timestamp should be valid")
        .timestamp();
    let s2_clock_in = chrono::DateTime::parse_from_rfc3339("2026-11-01T01:00:00Z")
        .expect("timestamp should be valid")
        .timestamp();
    let s1_qr_token = service
        .create_token("S1", "2026-11-01")
        .expect("S1 day token should be created");

    // Act
    let first_s1 = clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        before_local_midnight,
        Ok(&service),
    )
    .await
    .expect("first S1 clock-in should succeed");
    let repeated_s1 = clock_in_at(
        &pool,
        "U1",
        "S1",
        Some("2026-11-01"),
        Some(&s1_qr_token),
        after_local_midnight,
        Ok(&service),
    )
    .await
    .expect("same S1 local-day clock-in should be idempotent");
    let first_s2 = clock_in_at(&pool, "U1", "S2", None, None, s2_clock_in, Ok(&service))
        .await
        .expect("same-day S2 clock-in should be separate");

    // Assert
    assert_eq!(first_s1.local_date, "2026-11-01");
    assert_eq!(repeated_s1.local_date, "2026-11-01");
    assert_eq!(repeated_s1.attendance_id, first_s1.attendance_id);
    assert_eq!(repeated_s1.clock_in_at, first_s1.clock_in_at);
    assert!(!first_s1.already_recorded);
    assert!(repeated_s1.already_recorded);
    assert!(!repeated_s1.qr_used);
    assert_eq!(repeated_s1.clock_out_at, None);
    assert_eq!(repeated_s1.clock_out_local_time, None);
    assert_ne!(first_s2.attendance_id, first_s1.attendance_id);
    assert!(!first_s2.already_recorded);
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT store_id, local_date, clock_in_at FROM attendance WHERE staff_id = 'U1' ORDER BY store_id",
    )
    .fetch_all(&pool)
    .await
    .expect("attendance rows should be readable");
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0],
        (
            "S1".to_owned(),
            "2026-11-01".to_owned(),
            before_local_midnight
        )
    );
    assert_eq!(
        rows[1],
        ("S2".to_owned(), "2026-11-01".to_owned(), s2_clock_in)
    );
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn concurrent_clock_ins_for_the_same_store_local_day_return_one_row() {
    // Arrange
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let service = service_with_key([0x67; 32]);
    let timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("timestamp should be valid")
        .timestamp();

    // Act
    let (first, second) = tokio::join!(
        clock_in_at(&pool, "U1", "S1", None, None, timestamp, Ok(&service)),
        clock_in_at(&pool, "U1", "S1", None, None, timestamp, Ok(&service)),
    );

    // Assert
    assert!(first.is_ok(), "first request should succeed: {first:?}");
    assert!(second.is_ok(), "retry should succeed: {second:?}");
    let first = first.expect("first request should return an attendance");
    let second = second.expect("retry should return the attendance");
    assert_eq!(first.attendance_id, second.attendance_id);
    assert_ne!(first.already_recorded, second.already_recorded);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attendance")
        .fetch_one(&pool)
        .await
        .expect("attendance count should be readable");
    assert_eq!(count, 1);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_completes_the_same_attendance_and_formats_store_local_time() {
    // Arrange
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let service = service_with_key([0x58; 32]);
    let clock_in_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("clock-in timestamp should be valid")
        .timestamp();
    let clock_out_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T08:00:00Z")
        .expect("clock-out timestamp should be valid")
        .timestamp();
    let opened = clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("staff member should clock in");

    // Act
    let closed = clock_out_at(&pool, "U1", "S1", clock_out_timestamp).await;

    // Assert
    assert!(
        closed.is_ok(),
        "open attendance should be closed: {closed:?}"
    );
    let closed = closed.expect("clock-out should succeed");
    assert_eq!(closed.attendance_id, opened.attendance_id);
    assert_eq!(closed.staff_id, "U1");
    assert_eq!(closed.store_id, "S1");
    assert_eq!(closed.local_date, "2026-11-01");
    assert_eq!(closed.clock_in_at, clock_in_timestamp);
    assert_eq!(closed.clock_out_at, clock_out_timestamp);
    assert_eq!(closed.clock_out_local_time, "17:00:00");
    assert_eq!(closed.transport_cost, 1000.0);
    assert_eq!(closed.payroll_break_minutes, 0.0);
    assert_eq!(
        (closed.base_pay, closed.night_pay, closed.overtime_pay),
        (9600, 0, 0)
    );
    assert_eq!(closed.total_pay, 9600);
    let repeated_clock_in_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T09:00:00Z")
        .expect("repeated clock-in timestamp should be valid")
        .timestamp();
    let repeated = clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        repeated_clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("repeated clock-in should return the completed attendance");
    assert_eq!(repeated.attendance_id, opened.attendance_id);
    assert_eq!(repeated.clock_in_at, clock_in_timestamp);
    assert_eq!(repeated.clock_out_at, Some(clock_out_timestamp));
    assert_eq!(repeated.clock_out_local_time.as_deref(), Some("17:00:00"));
    assert!(repeated.already_recorded);
    sqlx::query("UPDATE staff SET transport_cost = 2000 WHERE staff_id = 'U1'")
        .execute(&pool)
        .await
        .expect("changing the standard should not change a saved row");
    assert!(matches!(
        clock_out_at(&pool, "U1", "S1", clock_out_timestamp + 1).await,
        Err(ClockOutError::NoOpenAttendance)
    ));
    let stored_transport_cost: f64 = sqlx::query_scalar(
        "SELECT CAST(transport_cost AS REAL) FROM attendance WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("saved cost should be queryable");
    assert_eq!(stored_transport_cost, 1000.0);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM attendance WHERE staff_id = 'U1' AND store_id = 'S1' AND clock_out_at IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("completed attendance count should be readable");
    assert_eq!(count, 1);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn normal_clock_and_self_correction_actions_are_audited_with_before_after() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('selfEditWindowMinutes', ?, 'U1')")
        .bind(serde_json::json!({ "selfEditWindowMinutes": 600 }).to_string())
        .execute(&pool)
        .await
        .expect("extended self-edit window should be configured");
    let service = service_with_key([0x37; 32]);
    let clock_in_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .unwrap()
        .timestamp();
    let clock_out_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T08:00:00Z")
        .unwrap()
        .timestamp();
    let opened = clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("clock-in should succeed");
    let repeated = clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        clock_in_timestamp + 60,
        Ok(&service),
    )
    .await
    .expect("repeated clock-in should be idempotent");
    assert!(repeated.already_recorded);
    clock_out_at(&pool, "U1", "S1", clock_out_timestamp)
        .await
        .expect("clock-out should succeed");
    let correction_now = clock_out_timestamp + 30 * 60;
    correct_attendance_times(
        &pool,
        "U1",
        opened.attendance_id,
        Some("09:15"),
        Some("17:15"),
        correction_now,
    )
    .await
    .expect("time correction should succeed");
    correct_attendance_break_minutes(&pool, "U1", opened.attendance_id, 15, correction_now)
        .await
        .expect("break correction should succeed");
    correct_attendance_memo(&pool, "U1", opened.attendance_id, "checked", correction_now)
        .await
        .expect("memo correction should succeed");
    correct_attendance_transport_cost(&pool, "U1", opened.attendance_id, 1500.0, correction_now)
        .await
        .expect("transport correction should succeed");

    let audit = sqlx::query_as::<_, (String, String, String, String, String, String, String)>(
        "SELECT action, actor_staff_id, target_staff_id, target_store_id, target_month, before_json, after_json FROM audit_log WHERE entity_type = 'attendance' AND entity_id = ? ORDER BY rowid",
    )
    .bind(opened.attendance_id.to_string())
    .fetch_all(&pool)
    .await
    .expect("attendance audit should be readable");
    let actions: Vec<String> = audit.iter().map(|row| row.0.clone()).collect();
    assert_eq!(
        actions,
        [
            "attendance.clock_in",
            "attendance.clock_out",
            "attendance.self_correct_times",
            "attendance.self_correct_break",
            "attendance.self_correct_memo",
            "attendance.self_correct_transport_cost",
        ]
    );
    for row in &audit {
        assert_eq!(row.1, "U1");
        assert_eq!(row.2, "U1");
        assert_eq!(row.3, "S1");
        assert_eq!(row.4, "2026-11");
        assert!(serde_json::from_str::<serde_json::Value>(&row.5).is_ok());
        assert!(serde_json::from_str::<serde_json::Value>(&row.6).is_ok());
    }
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn attendance_action_audit_failure_rolls_back_clock_in_and_clock_out() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let service = service_with_key([0x38; 32]);
    let timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .unwrap()
        .timestamp();
    sqlx::query("CREATE TRIGGER reject_clock_in_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'attendance.clock_in' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")
        .execute(&pool)
        .await
        .expect("clock-in audit trigger should be installed");
    assert!(
        clock_in_at(&pool, "U1", "S1", None, None, timestamp, Ok(&service))
            .await
            .is_err()
    );
    let attendance_count: i64 = sqlx::query_scalar("SELECT count(*) FROM attendance")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attendance_count, 0);
    sqlx::query("DROP TRIGGER reject_clock_in_audit")
        .execute(&pool)
        .await
        .unwrap();
    let opened = clock_in_at(&pool, "U1", "S1", None, None, timestamp, Ok(&service))
        .await
        .expect("clock-in should succeed after audit recovery");
    sqlx::query("CREATE TRIGGER reject_clock_out_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'attendance.clock_out' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")
        .execute(&pool)
        .await
        .expect("clock-out audit trigger should be installed");
    let clock_out_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T08:00:00Z")
        .unwrap()
        .timestamp();
    assert!(
        clock_out_at(&pool, "U1", "S1", clock_out_timestamp)
            .await
            .is_err()
    );
    let stored_clock_out: Option<i64> =
        sqlx::query_scalar("SELECT clock_out_at FROM attendance WHERE attendance_id = ?")
            .bind(opened.attendance_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_clock_out, None);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_qr_is_store_and_day_bound_and_recorded_separately() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Store 2', 'Asia/Tokyo', 'active')")
        .execute(&pool)
        .await
        .expect("second store should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S2')")
        .execute(&pool)
        .await
        .expect("staff should have membership in the second store");
    let clock_in_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("clock-in timestamp should be valid")
        .timestamp();
    let clock_out_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T08:00:00Z")
        .expect("clock-out timestamp should be valid")
        .timestamp();
    let service = service_with_key([0x6d; 32]);
    let token = service
        .create_token("S1", "2026-11-01")
        .expect("S1 daily token should be generated");
    let first = clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("S1 clock-in should succeed");
    let second = clock_in_at(
        &pool,
        "U1",
        "S2",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("S2 clock-in should succeed");

    assert!(matches!(
        clock_out_at_with_qr(
            &pool,
            "U1",
            "S1",
            Some("2026-10-31"),
            Some(&token),
            clock_out_timestamp,
            Ok(Some(&service)),
        )
        .await,
        Err(ClockOutError::InvalidQrToken)
    ));
    assert!(matches!(
        clock_out_at_with_qr(
            &pool,
            "U1",
            "S1",
            Some("2026-11-01"),
            None,
            clock_out_timestamp,
            Ok(Some(&service)),
        )
        .await,
        Err(ClockOutError::IncompleteQrContext)
    ));
    assert!(matches!(
        clock_out_at_with_qr(
            &pool,
            "U1",
            "S2",
            Some("2026-11-01"),
            Some(&token),
            clock_out_timestamp,
            Ok(Some(&service)),
        )
        .await,
        Err(ClockOutError::InvalidQrToken)
    ));
    assert!(matches!(
        clock_out_at_with_qr(
            &pool,
            "U1",
            "S1",
            Some("2026-11-01"),
            Some(&token),
            clock_out_timestamp,
            Err(StoreQrTokenError::MasterKeyMissing),
        )
        .await,
        Err(ClockOutError::QrConfiguration(
            StoreQrTokenError::MasterKeyMissing
        ))
    ));

    let closed = clock_out_at_with_qr(
        &pool,
        "U1",
        "S1",
        Some("2026-11-01"),
        Some(&token),
        clock_out_timestamp,
        Ok(Some(&service)),
    )
    .await
    .expect("valid same-store daily QR should close attendance");
    assert!(closed.clock_out_qr_used);
    assert_eq!(closed.attendance_id, first.attendance_id);
    let flags: (i64, i64) = sqlx::query_as(
        "SELECT clock_in_qr_used, clock_out_qr_used FROM attendance WHERE attendance_id = ?",
    )
    .bind(first.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("clock QR flags should be readable");
    assert_eq!(flags, (0, 1));
    let second_clock_out: Option<i64> =
        sqlx::query_scalar("SELECT clock_out_at FROM attendance WHERE attendance_id = ?")
            .bind(second.attendance_id)
            .fetch_one(&pool)
            .await
            .expect("other store attendance should remain open");
    assert_eq!(second_clock_out, None);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_requires_an_explicit_standard_cost_and_keeps_zero_distinct_from_unset() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("UPDATE staff SET transport_cost_configured = 0 WHERE staff_id = 'U1'")
        .execute(&pool)
        .await
        .expect("standard cost should be unset");
    let service = service_with_key([0x5a; 32]);
    let clock_in_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("clock-in timestamp should be valid")
        .timestamp();
    let clock_out_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T08:00:00Z")
        .expect("clock-out timestamp should be valid")
        .timestamp();
    clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("staff should clock in");

    let missing = clock_out_at(&pool, "U1", "S1", clock_out_timestamp).await;
    let state_after_failure: (Option<i64>, Option<f64>) = sqlx::query_as(
        "SELECT clock_out_at, CAST(transport_cost AS REAL) FROM attendance WHERE staff_id = 'U1' AND store_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("failed close should leave the record available");
    sqlx::query(
        "UPDATE staff SET transport_cost = 0, transport_cost_configured = 1 WHERE staff_id = 'U1'",
    )
    .execute(&pool)
    .await
    .expect("an explicit zero cost should be configurable");
    let explicit_zero = clock_out_at(&pool, "U1", "S1", clock_out_timestamp)
        .await
        .expect("configured zero is a valid amount");

    assert!(matches!(
        missing,
        Err(ClockOutError::TransportCostNotConfigured)
    ));
    assert_eq!(state_after_failure, (None, None));
    assert_eq!(explicit_zero.transport_cost, 0.0);
    let stored_transport_cost: f64 = sqlx::query_scalar(
        "SELECT CAST(transport_cost AS REAL) FROM attendance WHERE staff_id = 'U1' AND store_id = 'S1'",
    )
    .fetch_one(&pool)
    .await
    .expect("explicit zero should be persisted");
    assert_eq!(stored_transport_cost, 0.0);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_uses_effective_wage_and_persists_deterministic_payroll_snapshot() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("UPDATE wage_history SET effective_to = '2026-10-31' WHERE wage_id = 'W-U1'")
        .execute(&pool)
        .await
        .expect("prior wage should end the day before the revision");
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-U1-2', 'U1', 1300, '2026-11-01')",
    )
    .execute(&pool)
    .await
    .expect("new wage should be effective on the attendance date");
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let service = service_with_key([0x57; 32]);
    let clock_in_timestamp = timestamp("2026-11-01T13:00:00Z");
    let clock_out_timestamp = timestamp("2026-11-01T21:00:00Z");
    let opened = clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("staff member should clock in");
    sqlx::query(
        "UPDATE attendance SET break_minutes = 30, overtime_minutes_override = 60 WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .execute(&pool)
    .await
    .expect("test should set the saved break and overtime overrides");

    let closed = clock_out_at(&pool, "U1", "S1", clock_out_timestamp)
        .await
        .expect("payroll should use the wage effective on the local work date");
    assert_eq!(closed.local_date, "2026-11-01");
    assert_eq!(closed.payroll_break_minutes, 30.0);
    assert_eq!(
        (
            closed.base_pay,
            closed.night_pay,
            closed.overtime_pay,
            closed.total_pay
        ),
        (9750, 2275, 325, 12350)
    );

    let saved: (String, f64, f64, i64, i64, i64, i64, String) = sqlx::query_as(
        "SELECT payroll_wage_id, CAST(payroll_hourly_wage AS REAL), CAST(payroll_break_minutes AS REAL), payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot FROM attendance WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("payroll provenance should be saved");
    assert_eq!(
        (
            saved.0.as_str(),
            saved.1,
            saved.2,
            saved.3,
            saved.4,
            saved.5,
            saved.6
        ),
        ("W-U1-2", 1300.0, 30.0, 9750, 2275, 325, 12350)
    );
    let settings: serde_json::Value =
        serde_json::from_str(&saved.7).expect("settings snapshot should be JSON");
    assert_eq!(settings["nightShiftStartMinute"], 1320);
    assert_eq!(settings["nightShiftEndMinute"], 300);
    assert_eq!(settings["nightShiftRate"], 1.25);
    assert_eq!(settings["overtimeRate"], 1.25);

    assert!(matches!(
        clock_out_at(&pool, "U1", "S1", clock_out_timestamp + 1).await,
        Err(ClockOutError::NoOpenAttendance)
    ));
    let repeated: (i64, i64) = sqlx::query_as(
        "SELECT payroll_total_pay, COUNT(*) OVER () FROM attendance WHERE staff_id = 'U1' AND store_id = 'S1' AND local_date = '2026-11-01'",
    )
    .fetch_one(&pool)
    .await
    .expect("repeated clock-out should preserve one payroll row");
    assert_eq!(repeated, (12350, 1));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_uses_the_saved_global_auto_break_setting_for_every_store() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("second store should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S2')")
        .execute(&pool)
        .await
        .expect("staff should belong to the second store");
    let value = serde_json::json!({
        "autoBreakEnabled": true,
        "breakRule1ThresholdHours": 6.0,
        "breakRule1Minutes": 45.0,
        "breakRule2ThresholdHours": 8.0,
        "breakRule2Minutes": 60.0
    })
    .to_string();
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('payrollBreakSettings', ?, 'U1')",
    )
    .bind(value)
    .execute(&pool)
    .await
    .expect("global break setting should be saved");
    let service = service_with_key([0x58; 32]);
    let clock_in_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("clock-in timestamp should be valid")
        .timestamp();
    let seven_hour_clock_out = chrono::DateTime::parse_from_rfc3339("2026-11-01T07:00:00Z")
        .expect("clock-out timestamp should be valid")
        .timestamp();
    let nine_hour_clock_out = chrono::DateTime::parse_from_rfc3339("2026-11-01T09:00:00Z")
        .expect("second clock-out timestamp should be valid")
        .timestamp();
    clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("staff should clock in");
    clock_in_at(
        &pool,
        "U1",
        "S2",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("staff should clock in at the second store");

    let closed = clock_out_at(&pool, "U1", "S1", seven_hour_clock_out)
        .await
        .expect("clock-out should apply the global break rule");
    assert_eq!(closed.payroll_break_minutes, 45.0);
    let closed_at_second_store = clock_out_at(&pool, "U1", "S2", nine_hour_clock_out)
        .await
        .expect("second store should apply the same global break rule");
    assert_eq!(closed_at_second_store.payroll_break_minutes, 60.0);
    for store_id in ["S1", "S2"] {
        let snapshot: String = sqlx::query_scalar(
            "SELECT payroll_settings_snapshot FROM attendance WHERE staff_id = 'U1' AND store_id = ? AND local_date = '2026-11-01'",
        )
        .bind(store_id)
        .fetch_one(&pool)
        .await
        .expect("settings snapshot should be saved");
        let snapshot: serde_json::Value =
            serde_json::from_str(&snapshot).expect("settings snapshot should be JSON");
        assert_eq!(snapshot["autoBreakEnabled"]["value"], true);
        assert_eq!(snapshot["breakRule1Minutes"], 45.0);
        assert_eq!(snapshot["breakRule2Minutes"], 60.0);
    }
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_uses_global_night_window_and_rate_in_each_store() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("second store should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S2')")
        .execute(&pool)
        .await
        .expect("staff should belong to the second store");
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('payrollNightSettings', ?, 'U1')",
    )
    .bind(
        serde_json::json!({
            "nightShiftStartMinute": 1200,
            "nightShiftEndMinute": 1380,
            "nightShiftRate": 1.5
        })
        .to_string(),
    )
    .execute(&pool)
    .await
    .expect("global night setting should be saved");
    let service = service_with_key([0x59; 32]);
    let clock_in_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T10:00:00Z")
        .expect("clock-in timestamp should be valid")
        .timestamp();
    let clock_out_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T12:00:00Z")
        .expect("clock-out timestamp should be valid")
        .timestamp();
    for store_id in ["S1", "S2"] {
        clock_in_at(
            &pool,
            "U1",
            store_id,
            None,
            None,
            clock_in_timestamp,
            Ok(&service),
        )
        .await
        .expect("staff should clock in at each store");
    }

    for store_id in ["S1", "S2"] {
        let closed = clock_out_at(&pool, "U1", store_id, clock_out_timestamp)
            .await
            .expect("night settings should be shared by all stores");
        assert_eq!(closed.base_pay, 2400);
        assert_eq!(closed.night_pay, 600);
        assert_eq!(closed.total_pay, 3000);
        let snapshot: String = sqlx::query_scalar(
            "SELECT payroll_settings_snapshot FROM attendance WHERE staff_id = 'U1' AND store_id = ? AND local_date = '2026-11-01'",
        )
        .bind(store_id)
        .fetch_one(&pool)
        .await
        .expect("settings snapshot should be saved");
        let snapshot: serde_json::Value =
            serde_json::from_str(&snapshot).expect("snapshot should be JSON");
        assert_eq!(snapshot["nightShiftStartMinute"], 1200);
        assert_eq!(snapshot["nightShiftEndMinute"], 1380);
        assert_eq!(snapshot["nightShiftRate"], 1.5);
    }
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_uses_one_global_overtime_rate_and_only_explicit_minutes() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("second store should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S2')")
        .execute(&pool)
        .await
        .expect("staff should belong to the second store");
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('payrollOvertimeSettings', ?, 'U1')",
    )
    .bind(serde_json::json!({ "overtimeRate": 1.5 }).to_string())
    .execute(&pool)
    .await
    .expect("global overtime setting should be saved");
    let service = service_with_key([0x60; 32]);
    let clock_in_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("clock-in timestamp should be valid")
        .timestamp();
    let clock_out_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T09:00:00Z")
        .expect("clock-out timestamp should be valid")
        .timestamp();
    for store_id in ["S1", "S2"] {
        let opened = clock_in_at(
            &pool,
            "U1",
            store_id,
            None,
            None,
            clock_in_timestamp,
            Ok(&service),
        )
        .await
        .expect("staff should clock in at each store");
        sqlx::query("UPDATE attendance SET overtime_minutes_override = 60 WHERE attendance_id = ?")
            .bind(opened.attendance_id)
            .execute(&pool)
            .await
            .expect("test should set explicit overtime minutes");
        let closed = clock_out_at(&pool, "U1", store_id, clock_out_timestamp)
            .await
            .expect("global overtime settings should apply at each store");
        assert_eq!(closed.base_pay, 10_800);
        assert_eq!(closed.overtime_pay, 600);
        assert_eq!(closed.total_pay, 11_400);
        let snapshot: String = sqlx::query_scalar(
            "SELECT payroll_settings_snapshot FROM attendance WHERE attendance_id = ?",
        )
        .bind(opened.attendance_id)
        .fetch_one(&pool)
        .await
        .expect("settings snapshot should be saved");
        let snapshot: serde_json::Value =
            serde_json::from_str(&snapshot).expect("snapshot should be JSON");
        assert_eq!(snapshot["overtimeRate"], 1.5);
    }

    let next_day_clock_in = chrono::DateTime::parse_from_rfc3339("2026-11-02T00:00:00Z")
        .expect("next-day clock-in timestamp should be valid")
        .timestamp();
    let next_day_clock_out = chrono::DateTime::parse_from_rfc3339("2026-11-02T09:00:00Z")
        .expect("next-day clock-out timestamp should be valid")
        .timestamp();
    clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        next_day_clock_in,
        Ok(&service),
    )
    .await
    .expect("staff should clock in without an overtime override");
    let no_override = clock_out_at(&pool, "U1", "S1", next_day_clock_out)
        .await
        .expect("long shift should be paid without inferred overtime");
    assert_eq!(no_override.base_pay, 10_800);
    assert_eq!(no_override.overtime_pay, 0);
    assert_eq!(no_override.total_pay, 10_800);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn recomputing_a_legacy_payroll_row_uses_the_global_break_setting() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('payrollBreakSettings', ?, 'U1')",
    )
    .bind(
        serde_json::json!({
            "autoBreakEnabled": true,
            "breakRule1ThresholdHours": 6.0,
            "breakRule1Minutes": 45.0,
            "breakRule2ThresholdHours": 8.0,
            "breakRule2Minutes": 60.0
        })
        .to_string(),
    )
    .execute(&pool)
    .await
    .expect("global break setting should be saved");
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('payrollNightSettings', ?, 'U1')",
    )
    .bind(
        serde_json::json!({
            "nightShiftStartMinute": 900,
            "nightShiftEndMinute": 1020,
            "nightShiftRate": 1.5
        })
        .to_string(),
    )
    .execute(&pool)
    .await
    .expect("global night setting should be saved");
    let clock_in = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("clock-in timestamp should be valid")
        .timestamp();
    let clock_out = chrono::DateTime::parse_from_rfc3339("2026-11-01T07:00:00Z")
        .expect("clock-out timestamp should be valid")
        .timestamp();
    let attendance_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, transport_cost) VALUES ('U1', 'S1', '2026-11-01', ?, 0, ?, 0) RETURNING attendance_id",
    )
    .bind(clock_in)
    .bind(clock_out)
    .fetch_one(&pool)
    .await
    .expect("legacy payroll row should be inserted");

    let result = recompute_store_month_payroll(&pool, "U1", "S1", "2026-11")
        .await
        .expect("legacy row should be recalculated with the global setting");
    assert_eq!(result.recomputed_count, 1);
    let (break_minutes, night_pay, snapshot): (f64, i64, String) = sqlx::query_as(
        "SELECT CAST(payroll_break_minutes AS REAL), payroll_night_pay, payroll_settings_snapshot FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("recomputed payroll should be readable");
    assert_eq!(break_minutes, 45.0);
    assert_eq!(night_pay, 600);
    let snapshot: serde_json::Value =
        serde_json::from_str(&snapshot).expect("recomputed snapshot should be JSON");
    assert_eq!(snapshot["autoBreakEnabled"]["value"], true);
    assert_eq!(snapshot["nightShiftStartMinute"], 900);
    assert_eq!(snapshot["nightShiftRate"], 1.5);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_keeps_attendance_open_when_wage_or_payroll_write_fails() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let service = service_with_key([0x56; 32]);
    let clock_in_timestamp = timestamp("2026-11-01T00:00:00Z");
    let clock_out_timestamp = timestamp("2026-11-01T08:00:00Z");
    let opened = clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("staff member should clock in");
    let invalid_calculation = clock_out_at(&pool, "U1", "S1", clock_in_timestamp - 1).await;
    assert!(matches!(
        invalid_calculation,
        Err(ClockOutError::PayrollCalculation)
    ));
    let state_after_calculation_error: (Option<i64>, Option<f64>, Option<i64>) = sqlx::query_as(
        "SELECT clock_out_at, CAST(transport_cost AS REAL), payroll_total_pay FROM attendance WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("calculation error must leave attendance untouched");
    assert_eq!(state_after_calculation_error, (None, None, None));
    sqlx::query("DELETE FROM wage_history WHERE staff_id = 'U1'")
        .execute(&pool)
        .await
        .expect("test should remove the effective wage");

    let missing_wage = clock_out_at(&pool, "U1", "S1", clock_out_timestamp).await;
    assert!(matches!(missing_wage, Err(ClockOutError::NoEffectiveWage)));
    let still_open: (Option<i64>, Option<f64>, Option<i64>) = sqlx::query_as(
        "SELECT clock_out_at, CAST(transport_cost AS REAL), payroll_total_pay FROM attendance WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("missing wage must leave attendance untouched");
    assert_eq!(still_open, (None, None, None));

    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-U1', 'U1', 1200, '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("effective wage should be restored");
    sqlx::query("CREATE TRIGGER fail_payroll_update BEFORE UPDATE ON attendance WHEN NEW.payroll_total_pay IS NOT NULL BEGIN SELECT RAISE(ABORT, 'payroll update failed'); END")
        .execute(&pool)
        .await
        .expect("test should make the payroll update fail");
    let failed_update = clock_out_at(&pool, "U1", "S1", clock_out_timestamp).await;
    assert!(matches!(failed_update, Err(ClockOutError::Database(_))));
    let still_open_after_database_error: (Option<i64>, Option<f64>, Option<i64>) =
        sqlx::query_as(
            "SELECT clock_out_at, CAST(transport_cost AS REAL), payroll_total_pay FROM attendance WHERE attendance_id = ?",
        )
        .bind(opened.attendance_id)
        .fetch_one(&pool)
        .await
        .expect("database error must roll back the checkout and payroll fields");
    assert_eq!(still_open_after_database_error, (None, None, None));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_fails_closed_when_more_than_one_attendance_is_open() {
    // Arrange
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('U1', 'S1', '2026-11-01', 1793491200, 0), ('U1', 'S1', '2026-11-02', 1793577600, 0)",
    )
    .execute(&pool)
    .await
    .expect("two legacy open rows should be inserted");

    // Act
    let result = clock_out_at(&pool, "U1", "S1", 1793539200).await;

    // Assert
    assert!(matches!(
        result,
        Err(ClockOutError::MultipleOpenAttendances)
    ));
    let completed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM attendance WHERE staff_id = 'U1' AND store_id = 'S1' AND clock_out_at IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("attendance rows should be readable");
    assert_eq!(completed, 0);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn clock_out_correction_uses_original_timestamp_for_a_fixed_server_deadline() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let clock_in_at = timestamp("2026-11-01T00:00:00Z");
    let original_clock_out_at = timestamp("2026-11-01T01:00:00Z");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at) VALUES ('U1', 'S1', '2026-11-01', ?, ?, 1, ?, ?) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(original_clock_out_at)
    .bind(original_clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");

    let initial_correction = correct_attendance_times(
        &pool,
        "U1",
        attendance_id,
        None,
        Some("10:15"),
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let boundary_correction = correct_attendance_times(
        &pool,
        "U1",
        attendance_id,
        None,
        Some("10:15"),
        timestamp("2026-11-01T02:00:00Z"),
    )
    .await;
    let expired_correction = correct_attendance_times(
        &pool,
        "U1",
        attendance_id,
        None,
        Some("10:15"),
        timestamp("2026-11-01T02:01:00Z"),
    )
    .await;
    let stored: (i64, i64, i64) = sqlx::query_as(
        "SELECT clock_out_at, clock_out_original_at, clock_in_qr_used FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("attendance should remain readable");

    assert!(initial_correction.is_ok());
    assert!(boundary_correction.is_ok());
    assert!(matches!(
        expired_correction,
        Err(AttendanceTimeCorrectionError::CorrectionWindowExpired)
    ));
    assert_eq!(
        stored,
        (timestamp("2026-11-01T01:15:00Z"), original_clock_out_at, 1)
    );
    let pending_snapshot: (Option<i64>, Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT payroll_base_pay, payroll_total_pay, payroll_settings_snapshot FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("uncalculated attendance should remain readable");
    assert_eq!(pending_snapshot, (None, None, None));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn missed_clock_in_can_only_be_recorded_inside_the_server_window() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Unlinked Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("unlinked store should be inserted");
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };

    let created = record_missed_clock_in(
        &pool,
        "U1",
        "S1",
        "10:00",
        None,
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let unlinked = record_missed_clock_in(
        &pool,
        "U1",
        "S2",
        "10:00",
        None,
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let duplicate_open = record_missed_clock_in(
        &pool,
        "U1",
        "S1",
        "10:30",
        None,
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let expired = record_missed_clock_in(
        &pool,
        "U1",
        "S1",
        "10:00",
        None,
        timestamp("2026-11-01T02:01:00Z"),
    )
    .await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attendance WHERE staff_id = 'U1'")
        .fetch_one(&pool)
        .await
        .expect("attendance rows should be countable");

    assert!(created.is_ok());
    let created = created.expect("recent missed clock-in should be recorded");
    assert_eq!(created.local_date, "2026-11-01");
    assert_eq!(created.clock_in_at, timestamp("2026-11-01T01:00:00Z"));
    assert!(!created.qr_used);
    assert!(matches!(
        unlinked,
        Err(AttendanceTimeCorrectionError::StoreUnavailable)
    ));
    assert!(matches!(
        duplicate_open,
        Err(AttendanceTimeCorrectionError::OpenAttendanceExists)
    ));
    assert!(matches!(
        expired,
        Err(AttendanceTimeCorrectionError::CorrectionWindowExpired)
    ));
    assert_eq!(count, 1);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn missed_clock_in_and_clock_out_can_be_recorded_together() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };

    let created = record_missed_clock_in(
        &pool,
        "U1",
        "S1",
        "09:00",
        Some("17:00"),
        timestamp("2026-11-01T08:30:00Z"),
    )
    .await
    .expect("recent missed clock-out should allow a complete attendance record");
    let originals: (i64, Option<i64>) = sqlx::query_as(
        "SELECT clock_in_original_at, clock_out_original_at FROM attendance WHERE attendance_id = ?",
    )
    .bind(created.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("original timestamps should be saved");
    let expired = record_missed_clock_in(
        &pool,
        "U1",
        "S1",
        "09:00",
        Some("17:00"),
        timestamp("2026-11-01T09:01:00Z"),
    )
    .await;

    assert_eq!(created.local_date, "2026-11-01");
    assert_eq!(created.clock_in_local_time, "09:00:00");
    assert_eq!(created.clock_out_local_time.as_deref(), Some("17:00:00"));
    assert_eq!(
        created.clock_out_at,
        Some(timestamp("2026-11-01T08:00:00Z"))
    );
    let saved_transport_cost: f64 = sqlx::query_scalar(
        "SELECT CAST(transport_cost AS REAL) FROM attendance WHERE attendance_id = ?",
    )
    .bind(created.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("completed missed attendance should save the standard cost");
    assert_eq!(saved_transport_cost, 1000.0);
    assert!(!created.qr_used);
    assert_eq!(
        originals,
        (
            timestamp("2026-11-01T00:00:00Z"),
            Some(timestamp("2026-11-01T08:00:00Z"))
        )
    );
    assert!(matches!(
        expired,
        Err(AttendanceTimeCorrectionError::CorrectionWindowExpired)
    ));
    let audit: (String, String, String, String) = sqlx::query_as(
        "SELECT action, actor_staff_id, target_store_id, target_month FROM audit_log WHERE entity_id = ?",
    )
    .bind(created.attendance_id.to_string())
    .fetch_one(&pool)
    .await
    .expect("missed clock-in should be audited");
    assert_eq!(
        audit,
        (
            "attendance.self_missed_clock_in".to_owned(),
            "U1".to_owned(),
            "S1".to_owned(),
            "2026-11".to_owned()
        )
    );
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn self_time_and_break_corrections_refresh_completed_payroll_snapshot_atomically() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('selfEditWindowMinutes', '{\"selfEditWindowMinutes\":600}', 'U1')")
        .execute(&pool)
        .await
        .expect("self-edit window should be long enough for the fixture");
    let service = service_with_key([0x57; 32]);
    let clock_in_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .unwrap()
        .timestamp();
    let clock_out_timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T08:00:00Z")
        .unwrap()
        .timestamp();
    let opened = clock_in_at(
        &pool,
        "U1",
        "S1",
        None,
        None,
        clock_in_timestamp,
        Ok(&service),
    )
    .await
    .expect("clock-in should succeed");
    clock_out_at(&pool, "U1", "S1", clock_out_timestamp)
        .await
        .expect("clock-out should compute the initial payroll snapshot");
    let original: (i64, i64, i64) = sqlx::query_as(
        "SELECT payroll_base_pay, payroll_total_pay, payroll_break_minutes FROM attendance WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("initial payroll snapshot should be present");

    let correction_now = clock_out_timestamp + 30 * 60;
    correct_attendance_times(
        &pool,
        "U1",
        opened.attendance_id,
        Some("10:00"),
        None,
        correction_now,
    )
    .await
    .expect("time correction should recalculate the snapshot");
    let after_time: (i64, i64, i64) = sqlx::query_as(
        "SELECT payroll_base_pay, payroll_total_pay, payroll_break_minutes FROM attendance WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("updated time payroll snapshot should be present");
    assert!(after_time.0 < original.0);
    assert!(after_time.1 < original.1);

    correct_attendance_break_minutes(&pool, "U1", opened.attendance_id, 30, correction_now)
        .await
        .expect("break correction should recalculate the snapshot");
    let after_break: (i64, i64, i64) = sqlx::query_as(
        "SELECT payroll_base_pay, payroll_total_pay, payroll_break_minutes FROM attendance WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("updated break payroll snapshot should be present");
    assert_eq!(after_break.2, 30);
    assert!(after_break.0 < after_time.0);
    assert!(after_break.1 < after_time.1);
    let staff_payroll = monthly_payroll_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("staff payroll should reflect the corrected snapshot");
    assert_eq!(staff_payroll.entries.len(), 1);
    assert_eq!(staff_payroll.entries[0].base_pay, Some(after_break.0));
    assert_eq!(staff_payroll.entries[0].total_pay, Some(after_break.1));

    sqlx::query("CREATE TRIGGER fail_self_time_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'attendance.self_correct_times' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")
        .execute(&pool)
        .await
        .expect("audit failure trigger should be installed");
    let rejected = correct_attendance_times(
        &pool,
        "U1",
        opened.attendance_id,
        Some("09:30"),
        None,
        correction_now,
    )
    .await;
    assert!(matches!(
        rejected,
        Err(AttendanceTimeCorrectionError::Database(_))
    ));
    let after_failed_audit: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT clock_in_at, payroll_base_pay, payroll_total_pay, payroll_break_minutes FROM attendance WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("failed correction should leave the attendance row readable");
    let expected_clock_in = chrono::DateTime::parse_from_rfc3339("2026-11-01T01:00:00Z")
        .unwrap()
        .timestamp();
    assert_eq!(
        after_failed_audit,
        (expected_clock_in, after_break.0, after_break.1, 30)
    );
    sqlx::query("DROP TRIGGER fail_self_time_audit")
        .execute(&pool)
        .await
        .expect("audit trigger should be removed before payroll failure check");
    sqlx::query("UPDATE attendance SET payroll_settings_snapshot = '{}' WHERE attendance_id = ?")
        .bind(opened.attendance_id)
        .execute(&pool)
        .await
        .expect("test should corrupt only the saved payroll settings fixture");
    let payroll_failure = correct_attendance_times(
        &pool,
        "U1",
        opened.attendance_id,
        Some("09:30"),
        None,
        correction_now,
    )
    .await;
    assert!(matches!(
        payroll_failure,
        Err(AttendanceTimeCorrectionError::PayrollRecalculation)
    ));
    let after_payroll_failure: (i64, i64, i64) = sqlx::query_as(
        "SELECT clock_in_at, payroll_base_pay, payroll_total_pay FROM attendance WHERE attendance_id = ?",
    )
    .bind(opened.attendance_id)
    .fetch_one(&pool)
    .await
    .expect("failed recalculation should leave the attendance row readable");
    assert_eq!(
        after_payroll_failure,
        (expected_clock_in, after_break.0, after_break.1)
    );
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn attendance_break_correction_is_self_scoped_and_uses_the_original_clock_out_deadline() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let clock_in_at = timestamp("2026-11-01T00:00:00Z");
    let clock_out_at = timestamp("2026-11-01T01:00:00Z");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S1', '2026-11-01', ?, ?, 0, ?, ?, 30) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance with a 30-minute break should be inserted");

    let database_negative =
        sqlx::query("UPDATE attendance SET break_minutes = -1 WHERE attendance_id = ?")
            .bind(attendance_id)
            .execute(&pool)
            .await;
    let database_over_day =
        sqlx::query("UPDATE attendance SET break_minutes = 1441 WHERE attendance_id = ?")
            .bind(attendance_id)
            .execute(&pool)
            .await;
    let negative = correct_attendance_break_minutes(
        &pool,
        "U1",
        attendance_id,
        -1,
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let over_shift = correct_attendance_break_minutes(
        &pool,
        "U1",
        attendance_id,
        61,
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let over_day = correct_attendance_break_minutes(
        &pool,
        "U1",
        attendance_id,
        1441,
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let invalid_state: Option<i64> =
        sqlx::query_scalar("SELECT break_minutes FROM attendance WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("rejected values should leave the old break unchanged");
    let correction = correct_attendance_break_minutes(
        &pool,
        "U1",
        attendance_id,
        45,
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let history_after_correction = monthly_attendance_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("corrected own attendance should reload");
    let boundary = correct_attendance_break_minutes(
        &pool,
        "U1",
        attendance_id,
        30,
        timestamp("2026-11-01T02:00:00Z"),
    )
    .await;
    let expired = correct_attendance_break_minutes(
        &pool,
        "U1",
        attendance_id,
        40,
        timestamp("2026-11-01T02:01:00Z"),
    )
    .await;
    let history = monthly_attendance_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("own attendance should reload");

    assert!(matches!(
        negative,
        Err(AttendanceTimeCorrectionError::InvalidBreakMinutes)
    ));
    assert!(database_negative.is_err());
    assert!(database_over_day.is_err());
    assert!(matches!(
        over_shift,
        Err(AttendanceTimeCorrectionError::BreakExceedsWorkedMinutes)
    ));
    assert!(matches!(
        over_day,
        Err(AttendanceTimeCorrectionError::InvalidBreakMinutes)
    ));
    assert_eq!(invalid_state, Some(30));
    assert!(correction.is_ok());
    assert_eq!(history_after_correction[0].break_minutes, Some(45));
    assert!(boundary.is_ok());
    assert!(matches!(
        expired,
        Err(AttendanceTimeCorrectionError::CorrectionWindowExpired)
    ));
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].break_minutes, Some(30));
    let stored_times: (i64, i64, i64) = sqlx::query_as(
        "SELECT clock_in_at, clock_out_at, clock_out_original_at FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("times should remain unchanged by break correction");
    assert_eq!(stored_times, (clock_in_at, clock_out_at, clock_out_at));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn attendance_time_correction_cannot_make_saved_break_longer_than_the_shift() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let clock_in_at = timestamp("2026-11-01T00:00:00Z");
    let clock_out_at = timestamp("2026-11-01T01:00:00Z");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S1', '2026-11-01', ?, ?, 0, ?, ?, 45) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");

    let result = correct_attendance_times(
        &pool,
        "U1",
        attendance_id,
        None,
        Some("09:30"),
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let stored_clock_out: i64 =
        sqlx::query_scalar("SELECT clock_out_at FROM attendance WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("attendance should remain unchanged");

    assert!(matches!(
        result,
        Err(AttendanceTimeCorrectionError::BreakExceedsWorkedMinutes)
    ));
    assert_eq!(stored_clock_out, clock_out_at);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn attendance_break_correction_rejects_other_staff_other_store_and_open_rows() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Unlinked Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("unlinked store should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U2', 'S1')")
        .execute(&pool)
        .await
        .expect("other staff membership should be inserted");
    let clock_in_at = 1_793_491_200_i64;
    let clock_out_at = clock_in_at + 3_600;
    let other_staff_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U2', 'S1', '2026-11-01', ?, ?, 0, ?, ?, 30) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("other staff attendance should be inserted");
    let other_store_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S2', '2026-11-02', ?, ?, 0, ?, ?, 30) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("unlinked store attendance should be inserted");
    let open_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used) VALUES ('U1', 'S1', '2026-11-03', ?, ?, 0) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .fetch_one(&pool)
    .await
    .expect("open attendance should be inserted");

    let now = clock_out_at + 30 * 60;
    let other_staff = correct_attendance_break_minutes(&pool, "U1", other_staff_id, 45, now).await;
    let other_store = correct_attendance_break_minutes(&pool, "U1", other_store_id, 45, now).await;
    let open = correct_attendance_break_minutes(&pool, "U1", open_id, 45, now).await;

    assert!(matches!(
        other_staff,
        Err(AttendanceTimeCorrectionError::AttendanceNotFound)
    ));
    assert!(matches!(
        other_store,
        Err(AttendanceTimeCorrectionError::AttendanceNotFound)
    ));
    assert!(matches!(
        open,
        Err(AttendanceTimeCorrectionError::AttendanceNotCompleted)
    ));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn configured_self_edit_window_restricts_all_corrections_and_fails_closed() {
    // Arrange
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let clock_in_at = timestamp("2026-11-01T00:00:00Z");
    let clock_out_at = timestamp("2026-11-01T00:01:00Z");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes, memo, transport_cost) VALUES ('U1', 'S1', '2026-11-01', ?, ?, 0, ?, ?, 0, 'original memo', 1000) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('selfEditWindowMinutes', ?, 'U1')",
    )
    .bind(serde_json::json!({ "selfEditWindowMinutes": 30 }).to_string())
    .execute(&pool)
    .await
    .expect("custom global self-edit window should be saved");
    let after_window = timestamp("2026-11-01T00:32:00Z");

    // Act
    let time_correction = correct_attendance_times(
        &pool,
        "U1",
        attendance_id,
        Some("08:59"),
        None,
        after_window,
    )
    .await;
    let break_correction =
        correct_attendance_break_minutes(&pool, "U1", attendance_id, 0, after_window).await;
    let memo_correction =
        correct_attendance_memo(&pool, "U1", attendance_id, "changed memo", after_window).await;
    let transport_correction =
        correct_attendance_transport_cost(&pool, "U1", attendance_id, 2000.0, after_window).await;

    // Assert
    for result in [
        time_correction,
        break_correction,
        memo_correction,
        transport_correction,
    ] {
        assert!(matches!(
            result,
            Err(AttendanceTimeCorrectionError::CorrectionWindowExpired)
        ));
    }

    sqlx::query(
        "UPDATE global_settings SET setting_value = ? WHERE setting_key = 'selfEditWindowMinutes'",
    )
    .bind(serde_json::json!({ "selfEditWindowMinutes": 0 }).to_string())
    .execute(&pool)
    .await
    .expect("zero-minute setting should disable self-correction");
    let disabled_result = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        "must remain unchanged",
        timestamp("2026-11-01T00:02:00Z"),
    )
    .await;
    assert!(matches!(
        disabled_result,
        Err(AttendanceTimeCorrectionError::CorrectionWindowExpired)
    ));
    let memo_after_disabled_attempt: String =
        sqlx::query_scalar("SELECT memo FROM attendance WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("memo should remain readable after self-correction is disabled");
    assert_eq!(memo_after_disabled_attempt, "original memo");

    sqlx::query(
        "UPDATE global_settings SET setting_value = ? WHERE setting_key = 'selfEditWindowMinutes'",
    )
    .bind(serde_json::json!({ "selfEditWindowMinutes": -1 }).to_string())
    .execute(&pool)
    .await
    .expect("invalid setting should be stored to simulate corruption");
    let invalid_setting_result = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        "must not be saved",
        timestamp("2026-11-01T00:02:00Z"),
    )
    .await;
    assert!(invalid_setting_result.is_err());
    let stored_memo: String =
        sqlx::query_scalar("SELECT memo FROM attendance WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("memo should remain readable");
    assert_eq!(stored_memo, "original memo");

    sqlx::query("ALTER TABLE global_settings RENAME TO unavailable_global_settings")
        .execute(&pool)
        .await
        .expect("setting lookup failure should be simulated");
    let unavailable_setting_result = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        "must also remain unsaved",
        timestamp("2026-11-01T00:02:00Z"),
    )
    .await;
    assert!(matches!(
        unavailable_setting_result,
        Err(AttendanceTimeCorrectionError::Database(_))
    ));
    let unchanged_memo: String =
        sqlx::query_scalar("SELECT memo FROM attendance WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_one(&pool)
            .await
            .expect("memo should remain readable after setting failure");
    assert_eq!(unchanged_memo, "original memo");
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn attendance_memo_correction_is_self_scoped_and_uses_the_original_attendance_deadline() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('selfEditWindowMinutes', ?, 'U1')",
    )
    .bind(serde_json::json!({ "selfEditWindowMinutes": 60 }).to_string())
    .execute(&pool)
    .await
    .expect("global self-edit window should be saved");
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let clock_in_at = timestamp("2026-11-01T00:00:00Z");
    let clock_out_at = timestamp("2026-11-01T01:00:00Z");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes, memo) VALUES ('U1', 'S1', '2026-11-01', ?, ?, 1, ?, ?, 30, 'old memo') RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");

    let too_long = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        &"あ".repeat(501),
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let control_character = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        "late\u{0007}train",
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let correction = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        "  late train  ",
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let history_after_correction = monthly_attendance_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("corrected own attendance should reload");
    let cleared = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        "  ",
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let history_after_clear = monthly_attendance_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("cleared own memo should reload");
    let boundary = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        "last-minute update",
        timestamp("2026-11-01T01:59:00Z"),
    )
    .await;
    let exact_deadline = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        "late train confirmed",
        timestamp("2026-11-01T02:00:00Z"),
    )
    .await;
    let expired = correct_attendance_memo(
        &pool,
        "U1",
        attendance_id,
        "too late",
        timestamp("2026-11-01T02:01:00Z"),
    )
    .await;
    let history = monthly_attendance_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("own attendance should reload");
    let stored: (i64, i64, i64, i64, Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT clock_in_at, clock_out_at, clock_in_qr_used, clock_out_original_at, break_minutes, memo FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("attendance should remain readable");

    assert!(matches!(
        too_long,
        Err(AttendanceTimeCorrectionError::InvalidMemo)
    ));
    assert!(matches!(
        control_character,
        Err(AttendanceTimeCorrectionError::InvalidMemo)
    ));
    assert!(correction.is_ok());
    assert_eq!(
        history_after_correction[0].memo.as_deref(),
        Some("late train")
    );
    assert!(cleared.is_ok());
    assert_eq!(history_after_clear[0].memo, None);
    assert!(boundary.is_ok());
    assert!(exact_deadline.is_ok());
    assert!(matches!(
        expired,
        Err(AttendanceTimeCorrectionError::CorrectionWindowExpired)
    ));
    assert_eq!(history[0].memo.as_deref(), Some("late train confirmed"));
    assert_eq!(
        stored,
        (
            clock_in_at,
            clock_out_at,
            1,
            clock_out_at,
            Some(30),
            Some("late train confirmed".to_owned())
        )
    );
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn attendance_memo_correction_rejects_other_staff_other_store_and_open_records_after_deadline()
 {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Unlinked Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("unlinked store should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U2', 'S1')")
        .execute(&pool)
        .await
        .expect("other staff membership should be inserted");
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let clock_in_at = timestamp("2026-11-01T00:00:00Z");
    let clock_out_at = timestamp("2026-11-01T01:00:00Z");
    let other_staff_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at) VALUES ('U2', 'S1', '2026-11-01', ?, ?, 0, ?, ?) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("other staff attendance should be inserted");
    let other_store_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at) VALUES ('U1', 'S2', '2026-11-01', ?, ?, 0, ?, ?) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("unlinked store attendance should be inserted");
    let open_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used) VALUES ('U1', 'S1', '2026-11-01', ?, ?, 0) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .fetch_one(&pool)
    .await
    .expect("open attendance should be inserted");

    let now = timestamp("2026-11-01T02:01:00Z");
    let other_staff = correct_attendance_memo(&pool, "U1", other_staff_id, "late train", now).await;
    let other_store = correct_attendance_memo(&pool, "U1", other_store_id, "late train", now).await;
    let open_within_window = correct_attendance_memo(
        &pool,
        "U1",
        open_id,
        "late train",
        timestamp("2026-11-01T00:45:00Z"),
    )
    .await;
    let open_after_deadline = correct_attendance_memo(
        &pool,
        "U1",
        open_id,
        "too late",
        timestamp("2026-11-01T01:01:00Z"),
    )
    .await;

    assert!(matches!(
        other_staff,
        Err(AttendanceTimeCorrectionError::AttendanceNotFound)
    ));
    assert!(matches!(
        other_store,
        Err(AttendanceTimeCorrectionError::AttendanceNotFound)
    ));
    assert!(open_within_window.is_ok());
    assert!(matches!(
        open_after_deadline,
        Err(AttendanceTimeCorrectionError::CorrectionWindowExpired)
    ));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn attendance_transport_cost_correction_updates_only_the_own_daily_snapshot() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let timestamp = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .expect("timestamp should be valid")
            .timestamp()
    };
    let clock_in_at = timestamp("2026-11-01T00:00:00Z");
    let clock_out_at = timestamp("2026-11-01T01:00:00Z");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, transport_cost) VALUES ('U1', 'S1', '2026-11-01', ?, ?, 1, ?, ?, 1000) RETURNING attendance_id",
    )
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");

    let corrected = correct_attendance_transport_cost(
        &pool,
        "U1",
        attendance_id,
        500.0,
        timestamp("2026-11-01T01:45:00Z"),
    )
    .await;
    let history = monthly_attendance_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("corrected attendance should remain in the monthly read model");
    let standard_cost: f64 =
        sqlx::query_scalar("SELECT CAST(transport_cost AS REAL) FROM staff WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .expect("staff standard transport cost should remain readable");
    let invalid = correct_attendance_transport_cost(
        &pool,
        "U1",
        attendance_id,
        -1.0,
        timestamp("2026-11-01T01:46:00Z"),
    )
    .await;
    let boundary = correct_attendance_transport_cost(
        &pool,
        "U1",
        attendance_id,
        750.0,
        timestamp("2026-11-01T02:00:00Z"),
    )
    .await;
    let expired = correct_attendance_transport_cost(
        &pool,
        "U1",
        attendance_id,
        900.0,
        timestamp("2026-11-01T02:00:01Z"),
    )
    .await;
    let final_history = monthly_attendance_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("attendance should still be readable after rejected correction");

    assert!(corrected.is_ok());
    assert_eq!(history[0].attendance_id, attendance_id);
    assert_eq!(history[0].transport_cost, Some(500.0));
    assert_eq!(standard_cost, 1000.0);
    assert!(matches!(
        invalid,
        Err(AttendanceTimeCorrectionError::InvalidAttendanceTransportCost)
    ));
    assert!(boundary.is_ok());
    assert!(matches!(
        expired,
        Err(AttendanceTimeCorrectionError::CorrectionWindowExpired)
    ));
    assert_eq!(final_history[0].transport_cost, Some(750.0));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn attendance_transport_cost_correction_rejects_foreign_unassigned_missing_and_open_rows() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Unlinked Store', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("unlinked store should be inserted");
    let own_unassigned_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, transport_cost) VALUES ('U1', 'S2', '2026-11-01', 1793491200, 1793491200, 0, 1793494800, 1793494800, 1000) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("attendance at an unassigned store should be inserted");
    let foreign_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, transport_cost) VALUES ('U2', 'S1', '2026-11-01', 1793491200, 1793491200, 0, 1793494800, 1793494800, 1000) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("other staff attendance should be inserted");
    let open_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, transport_cost) VALUES ('U1', 'S1', '2026-11-02', 1793577600, 1793577600, 0, 1000) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("open attendance should be inserted");
    let timestamp = chrono::DateTime::parse_from_rfc3339("2026-11-01T01:30:00Z")
        .expect("timestamp should be valid")
        .timestamp();

    let foreign =
        correct_attendance_transport_cost(&pool, "U1", foreign_id, 500.0, timestamp).await;
    let unassigned =
        correct_attendance_transport_cost(&pool, "U1", own_unassigned_id, 500.0, timestamp).await;
    let missing = correct_attendance_transport_cost(&pool, "U1", 999_999, 500.0, timestamp).await;
    let open = correct_attendance_transport_cost(&pool, "U1", open_id, 500.0, timestamp).await;
    let values: Vec<(i64, Option<f64>)> = sqlx::query_as(
        "SELECT attendance_id, CAST(transport_cost AS REAL) FROM attendance WHERE attendance_id IN (?, ?, ?) ORDER BY attendance_id",
    )
    .bind(foreign_id)
    .bind(own_unassigned_id)
    .bind(open_id)
    .fetch_all(&pool)
    .await
    .expect("rejected rows should remain readable");

    assert!(matches!(
        foreign,
        Err(AttendanceTimeCorrectionError::AttendanceForbidden)
    ));
    assert!(matches!(
        unassigned,
        Err(AttendanceTimeCorrectionError::AttendanceForbidden)
    ));
    assert!(matches!(
        missing,
        Err(AttendanceTimeCorrectionError::AttendanceNotFound)
    ));
    assert!(matches!(
        open,
        Err(AttendanceTimeCorrectionError::AttendanceNotCompleted)
    ));
    assert_eq!(
        values,
        vec![
            (own_unassigned_id, Some(1000.0)),
            (foreign_id, Some(1000.0)),
            (open_id, Some(1000.0))
        ]
    );
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn admin_attendance_override_audits_actor_and_changes_only_the_selected_store() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Store 2', 'Asia/Tokyo', 'active')")
        .execute(&pool)
        .await
        .expect("second store should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S2')")
        .execute(&pool)
        .await
        .expect("user should belong to both stores");
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADM', 'Administrator', 'admin', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .expect("admin actor should be inserted");
    let s1_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S1', '2026-11-01', 1793491200, 1793491200, 0, 1793520000, 1793520000, 20) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("S1 record should be inserted");
    let s2_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S2', '2026-11-01', 1793491200, 1793520000, 0, 1793523600, 1793523600, 30) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("S2 record should be inserted");

    recompute_store_month_payroll(&pool, "ADM", "S1", "2026-11")
        .await
        .expect("S1 should have an initial complete payroll snapshot");
    let initial_payroll: (Option<i64>, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT payroll_base_pay, payroll_overtime_pay, payroll_total_pay FROM attendance WHERE attendance_id = ?",
    )
    .bind(s1_id)
    .fetch_one(&pool)
    .await
    .expect("initial S1 payroll should be readable");

    admin_correct_attendance_overrides(
        &pool,
        "ADM",
        "S1",
        s1_id,
        Some(45),
        Some(75.5),
        "店長確認済み",
    )
    .await
    .expect("the selected store record should be corrected and audited");
    let first_corrected_payroll: (Option<i64>, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT payroll_base_pay, payroll_overtime_pay, payroll_total_pay FROM attendance WHERE attendance_id = ?",
    )
    .bind(s1_id)
    .fetch_one(&pool)
    .await
    .expect("first correction should refresh the payroll snapshot");
    assert_ne!(first_corrected_payroll, initial_payroll);
    admin_correct_attendance_overrides(&pool, "ADM", "S1", s1_id, Some(50), Some(80.0), "再確認")
        .await
        .expect("a second override should append a new audit entry");
    let final_payroll: (Option<i64>, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT payroll_base_pay, payroll_overtime_pay, payroll_total_pay FROM attendance WHERE attendance_id = ?",
    )
    .bind(s1_id)
    .fetch_one(&pool)
    .await
    .expect("second correction should refresh the payroll snapshot");
    assert_ne!(final_payroll, first_corrected_payroll);

    let values = sqlx::query_as::<_, (String, Option<i64>, Option<f64>)>(
        "SELECT store_id, break_minutes, CAST(overtime_minutes_override AS REAL) FROM attendance WHERE attendance_id IN (?, ?) ORDER BY attendance_id",
    )
    .bind(s1_id)
    .bind(s2_id)
    .fetch_all(&pool)
    .await
    .expect("both store rows should remain readable");
    assert_eq!(values[0], ("S1".to_owned(), Some(50), Some(80.0)));
    assert_eq!(values[1], ("S2".to_owned(), Some(30), None));

    let audit = admin_attendance_audit_for_store(&pool, "S1", s1_id)
        .await
        .expect("S1 audit should be readable");
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0].actor_staff_id, "ADM");
    assert_eq!(audit[0].actor_name, "Administrator");
    assert_eq!(audit[0].reason.as_deref(), Some("店長確認済み"));
    assert_eq!(audit[0].before["breakMinutes"], 20);
    assert!(audit[0].before["overtimeMinutesOverride"].is_null());
    assert_eq!(audit[0].after["breakMinutes"], 45);
    assert_eq!(audit[0].after["overtimeMinutesOverride"], 75.5);
    assert_eq!(audit[1].reason.as_deref(), Some("再確認"));
    assert_eq!(audit[1].before["breakMinutes"], 45);
    assert_eq!(audit[1].before["overtimeMinutesOverride"], 75.5);
    assert_eq!(audit[1].after["breakMinutes"], 50);
    assert_eq!(audit[1].after["overtimeMinutesOverride"], 80.0);
    assert!(matches!(
        admin_attendance_audit_for_store(&pool, "S1", s2_id).await,
        Err(AdminAttendanceCorrectionError::AttendanceNotFound)
    ));

    let invalid = admin_correct_attendance_overrides(
        &pool,
        "ADM",
        "S1",
        s1_id,
        Some(1441),
        None,
        "invalid override",
    )
    .await;
    assert!(matches!(
        invalid,
        Err(AdminAttendanceCorrectionError::InvalidInput)
    ));
    let excessive_break = admin_correct_attendance_overrides(
        &pool,
        "ADM",
        "S1",
        s1_id,
        Some(481),
        None,
        "休憩が勤務時間を超える",
    )
    .await;
    assert!(matches!(
        excessive_break,
        Err(AdminAttendanceCorrectionError::InvalidInput)
    ));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn failed_admin_attendance_audit_rolls_back_the_override() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADM', 'Administrator', 'admin', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .expect("admin actor should be inserted");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S1', '2026-11-01', 1793491200, 1793491200, 0, 1793520000, 1793520000, 20) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("attendance should be inserted");
    recompute_store_month_payroll(&pool, "ADM", "S1", "2026-11")
        .await
        .expect("completed attendance should have an initial payroll snapshot");
    let before: PayrollSnapshotBeforeAdminCorrection = sqlx::query_as(
            "SELECT break_minutes, payroll_base_pay, payroll_overtime_pay, payroll_total_pay, CAST(payroll_settings_snapshot IS NOT NULL AS INTEGER) FROM attendance WHERE attendance_id = ?",
        )
        .bind(attendance_id)
        .fetch_one(&pool)
        .await
        .expect("snapshot should be readable before failed correction");
    sqlx::query("CREATE TRIGGER fail_admin_attendance_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'attendance.admin_override' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")
        .execute(&pool)
        .await
        .expect("audit failure trigger should be installed");

    let result = admin_correct_attendance_overrides(
        &pool,
        "ADM",
        "S1",
        attendance_id,
        Some(60),
        Some(30.0),
        "修正理由",
    )
    .await;
    assert!(matches!(
        result,
        Err(AdminAttendanceCorrectionError::Database(_))
    ));
    let stored = sqlx::query_as::<_, (Option<i64>, Option<f64>, Option<i64>, Option<i64>, Option<i64>)>(
        "SELECT break_minutes, CAST(overtime_minutes_override AS REAL), payroll_base_pay, payroll_overtime_pay, payroll_total_pay FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("attendance remains readable after rollback");
    assert_eq!(stored, (Some(20), None, before.1, before.2, before.3));
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'attendance.admin_override'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit table should remain readable");
    assert_eq!(audit_count, 0);

    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn admin_attendance_record_correction_updates_and_audits_fields() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADM', 'Administrator', 'admin', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .expect("admin actor should be inserted");
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes, memo, transport_cost) VALUES ('U1', 'S1', '2025-05-03', 1746230400, 1746230400, 0, 1746262800, 1746262800, 30, 'before', 1000) RETURNING attendance_id",
    )
    .fetch_one(&pool)
    .await
    .expect("attendance row should be inserted");
    recompute_store_month_payroll(&pool, "ADM", "S1", "2025-05")
        .await
        .expect("record should receive an initial payroll snapshot");

    admin_correct_attendance_record(
        &pool,
        AdminAttendanceRecordCorrectionInput {
            actor_staff_id: "ADM",
            store_id: "S1",
            attendance_id,
            clock_in_local_time: "09:15",
            clock_out_local_time: Some("18:30"),
            memo: Some("corrected memo"),
            transport_cost: Some(1250.0),
            reason: "領収書とシフト表を確認",
        },
    )
    .await
    .expect("admin correction should save record fields and audit together");

    let stored = sqlx::query_as::<_, (i64, i64, Option<String>, Option<f64>)>(
        "SELECT clock_in_at, clock_out_at, memo, CAST(transport_cost AS REAL) FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("corrected row should remain readable");
    assert_ne!(stored.0, 1746230400);
    assert_ne!(stored.1, 1746262800);
    assert_eq!(stored.2.as_deref(), Some("corrected memo"));
    assert_eq!(stored.3, Some(1250.0));
    let audit = admin_attendance_audit_for_store(&pool, "S1", attendance_id)
        .await
        .expect("admin audit should be available");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].action, "attendance.admin_correct_record");
    assert_eq!(audit[0].reason.as_deref(), Some("領収書とシフト表を確認"));
    assert_eq!(audit[0].before["memo"], "before");
    assert_eq!(audit[0].after["memo"], "corrected memo");
    assert_eq!(audit[0].before["transportCost"], 1000.0);
    assert_eq!(audit[0].after["transportCost"], 1250.0);
    assert!(matches!(
        admin_correct_attendance_record(
            &pool,
            AdminAttendanceRecordCorrectionInput {
                actor_staff_id: "ADM",
                store_id: "S2",
                attendance_id,
                clock_in_local_time: "10:00",
                clock_out_local_time: Some("18:00"),
                memo: None,
                transport_cost: None,
                reason: "別店舗からの要求",
            },
        )
        .await,
        Err(AdminAttendanceCorrectionError::AttendanceNotFound)
    ));
    sqlx::query("CREATE TRIGGER fail_admin_record_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'attendance.admin_correct_record' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")
        .execute(&pool)
        .await
        .expect("record audit failure trigger should be installed");
    let failed = admin_correct_attendance_record(
        &pool,
        AdminAttendanceRecordCorrectionInput {
            actor_staff_id: "ADM",
            store_id: "S1",
            attendance_id,
            clock_in_local_time: "10:00",
            clock_out_local_time: Some("17:00"),
            memo: Some("must roll back"),
            transport_cost: Some(2000.0),
            reason: "監査失敗確認",
        },
    )
    .await;
    assert!(matches!(
        failed,
        Err(AdminAttendanceCorrectionError::Database(_))
    ));
    let after_failed: (i64, i64, Option<String>, Option<f64>) = sqlx::query_as(
        "SELECT clock_in_at, clock_out_at, memo, CAST(transport_cost AS REAL) FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("attendance should remain readable after rollback");
    assert_eq!(after_failed, stored);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn admin_proxy_attendance_is_idempotent_store_scoped_and_audited() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('S2', 'Store 2', 'Asia/Tokyo', 'active')")
        .execute(&pool)
        .await
        .expect("second store should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S2')")
        .execute(&pool)
        .await
        .expect("U1 should be assigned to both stores");
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADM', 'Administrator', 'admin', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .expect("admin actor should be inserted");
    let now = chrono::DateTime::parse_from_rfc3339("2026-10-23T00:00:00Z")
        .expect("test time should be valid")
        .timestamp();

    let created = admin_proxy_create_attendance(
        &pool,
        AdminAttendanceProxyInput {
            actor_staff_id: "ADM",
            store_id: "S1",
            staff_id: "U1",
            local_date: "2026-10-22",
            clock_in_local_time: "22:00",
            clock_out_local_time: Some("06:00"),
            break_minutes: Some(30),
            overtime_minutes_override: Some(45.5),
            reason: "打刻忘れの確認",
            now_unix_seconds: now,
        },
    )
    .await
    .expect("admin should proxy-create attendance");
    assert!(created.created);
    assert!(created.attendance_id > 0);

    let retry = admin_proxy_create_attendance(
        &pool,
        AdminAttendanceProxyInput {
            actor_staff_id: "ADM",
            store_id: "S1",
            staff_id: "U1",
            local_date: "2026-10-22",
            clock_in_local_time: "22:00",
            clock_out_local_time: Some("06:00"),
            break_minutes: Some(30),
            overtime_minutes_override: Some(45.5),
            reason: "打刻忘れの確認",
            now_unix_seconds: now,
        },
    )
    .await
    .expect("repeating the request should return the existing row");
    assert_eq!(retry.attendance_id, created.attendance_id);
    assert!(!retry.created);

    let rows = sqlx::query_as::<
        _,
        (
            String,
            String,
            i64,
            Option<i64>,
            Option<i64>,
            Option<f64>,
            Option<f64>,
        ),
    >(
        "SELECT store_id, local_date, clock_in_at, clock_out_at, break_minutes, overtime_minutes_override, CAST(transport_cost AS REAL) FROM attendance WHERE attendance_id = ?",
    )
    .bind(created.attendance_id)
    .fetch_all(&pool)
    .await
    .expect("proxy attendance should be readable");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "S1");
    assert_eq!(rows[0].1, "2026-10-22");
    assert_eq!(rows[0].3, Some(rows[0].2 + 8 * 60 * 60));
    assert_eq!(rows[0].4, Some(30));
    assert_eq!(rows[0].5, Some(45.5));
    assert_eq!(rows[0].6, Some(1000.0));
    let total_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM attendance WHERE staff_id = 'U1' AND local_date = '2026-10-22'",
    )
    .fetch_one(&pool)
    .await
    .expect("store rows should be counted");
    assert_eq!(total_rows, 1);
    let audit = admin_attendance_audit_for_store(&pool, "S1", created.attendance_id)
        .await
        .expect("proxy create audit should be readable");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].actor_staff_id, "ADM");
    assert_eq!(audit[0].reason.as_deref(), Some("打刻忘れの確認"));
    assert!(audit[0].before.is_null());
    assert_eq!(audit[0].after["localDate"], "2026-10-22");
    assert_eq!(audit[0].after["clockInLocalTime"], "22:00");
    assert_eq!(audit[0].after["clockOutLocalTime"], "06:00");
    let invalid_reason = admin_proxy_create_attendance(
        &pool,
        AdminAttendanceProxyInput {
            actor_staff_id: "ADM",
            store_id: "S1",
            staff_id: "U1",
            local_date: "2026-10-21",
            clock_in_local_time: "09:00",
            clock_out_local_time: Some("17:00"),
            break_minutes: None,
            overtime_minutes_override: None,
            reason: "  ",
            now_unix_seconds: now,
        },
    )
    .await;
    assert!(matches!(
        invalid_reason,
        Err(AdminAttendanceProxyError::InvalidInput)
    ));
    let cross_store = admin_attendance_audit_for_store(&pool, "S2", created.attendance_id).await;
    assert!(matches!(
        cross_store,
        Err(AdminAttendanceCorrectionError::AttendanceNotFound)
    ));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn failed_admin_proxy_audit_rolls_back_the_new_attendance() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADM', 'Administrator', 'admin', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .expect("admin actor should be inserted");
    sqlx::query("CREATE TRIGGER fail_admin_proxy_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'attendance.proxy_create' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")
        .execute(&pool)
        .await
        .expect("audit failure trigger should be installed");
    let now = chrono::DateTime::parse_from_rfc3339("2026-10-23T00:00:00Z")
        .expect("test time should be valid")
        .timestamp();

    let result = admin_proxy_create_attendance(
        &pool,
        AdminAttendanceProxyInput {
            actor_staff_id: "ADM",
            store_id: "S1",
            staff_id: "U1",
            local_date: "2026-10-22",
            clock_in_local_time: "09:00",
            clock_out_local_time: Some("17:00"),
            break_minutes: Some(30),
            overtime_minutes_override: None,
            reason: "確認済み",
            now_unix_seconds: now,
        },
    )
    .await;
    assert!(matches!(
        result,
        Err(AdminAttendanceProxyError::Database(_))
    ));
    let attendance_count: i64 = sqlx::query_scalar("SELECT count(*) FROM attendance")
        .fetch_one(&pool)
        .await
        .expect("attendance table should be readable");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'attendance.proxy_create'",
    )
    .fetch_one(&pool)
    .await
    .expect("audit table should be readable");
    assert_eq!(attendance_count, 0);
    assert_eq!(audit_count, 0);
    remove_attendance_database(pool, path).await;
}

async fn open_shift_pool() -> (SqlitePool, PathBuf) {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-open-shift-{}-{id}-{}.sqlite3",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    (pool, path)
}

fn utc_seconds(value: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(value)
        .expect("timestamp should be valid")
        .timestamp()
}

#[tokio::test]
async fn overnight_shift_stays_open_after_midnight_and_can_be_clocked_out() {
    // Arrange: 22:00 JST clock-in, then 02:00 JST on the next day.
    let (pool, path) = open_shift_pool().await;
    let service = service_with_key([0x61; 32]);
    let clock_in = utc_seconds("2026-11-01T13:00:00Z");
    let after_midnight = utc_seconds("2026-11-01T17:00:00Z");
    clock_in_at(&pool, "U1", "S1", None, None, clock_in, Ok(&service))
        .await
        .expect("staff member should clock in");

    // Act
    let today = today_attendance_for_staff(&pool, "U1", after_midnight)
        .await
        .expect("today status should load");
    let second_clock_in =
        clock_in_at(&pool, "U1", "S1", None, None, after_midnight, Ok(&service)).await;
    let closed = clock_out_at(&pool, "U1", "S1", after_midnight).await;

    // Assert
    assert_eq!(today[0].status, TodayAttendanceState::ClockedIn);
    assert_eq!(today[0].local_date, "2026-11-01");
    assert!(matches!(
        second_clock_in,
        Err(ClockInError::PreviousShiftOpen)
    ));
    assert_eq!(
        closed.expect("overnight shift should close").local_date,
        "2026-11-01"
    );
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn forgotten_clock_out_does_not_block_later_days_or_become_a_long_shift() {
    // Arrange: the 11-01 clock-out was forgotten for 24 hours.
    let (pool, path) = open_shift_pool().await;
    let service = service_with_key([0x62; 32]);
    let first = utc_seconds("2026-11-01T00:00:00Z");
    let next_day = utc_seconds("2026-11-02T00:00:00Z");
    clock_in_at(&pool, "U1", "S1", None, None, first, Ok(&service))
        .await
        .expect("first clock-in");

    // Act
    let today = today_attendance_for_staff(&pool, "U1", next_day)
        .await
        .expect("today status should load");
    let stale_clock_out = clock_out_at(&pool, "U1", "S1", next_day).await;
    clock_in_at(&pool, "U1", "S1", None, None, next_day, Ok(&service))
        .await
        .expect("a stale open shift must not block a new clock-in");
    let closed = clock_out_at(&pool, "U1", "S1", next_day + 8 * 3600).await;

    // Assert
    assert_eq!(today[0].status, TodayAttendanceState::NotClockedIn);
    assert!(matches!(
        stale_clock_out,
        Err(ClockOutError::StaleOpenAttendance)
    ));
    assert_eq!(
        closed.expect("new shift should close").local_date,
        "2026-11-02"
    );
    let still_open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM attendance WHERE local_date = '2026-11-01' AND clock_out_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("stale row should be readable");
    assert_eq!(still_open, 1);
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn memo_correction_requires_the_owner_to_still_belong_to_the_store() {
    // Arrange: another staff member stays assigned after the owner is removed.
    let (pool, path) = open_shift_pool().await;
    let service = service_with_key([0x63; 32]);
    let clock_in = utc_seconds("2026-11-01T00:00:00Z");
    let opened = clock_in_at(&pool, "U1", "S1", None, None, clock_in, Ok(&service))
        .await
        .expect("clock-in");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U2', 'S1')")
        .execute(&pool)
        .await
        .expect("second member");
    sqlx::query("DELETE FROM staff_store_memberships WHERE staff_id = 'U1'")
        .execute(&pool)
        .await
        .expect("owner membership removed");

    // Act
    let result =
        correct_attendance_memo(&pool, "U1", opened.attendance_id, "late", clock_in + 60).await;

    // Assert
    assert!(matches!(
        result,
        Err(AttendanceTimeCorrectionError::AttendanceNotFound)
    ));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn self_transport_cost_correction_rejects_fractions_and_excessive_amounts() {
    // Arrange
    let (pool, path) = open_shift_pool().await;
    let service = service_with_key([0x64; 32]);
    let clock_in = utc_seconds("2026-11-01T00:00:00Z");
    let clock_out = clock_in + 3600;
    let opened = clock_in_at(&pool, "U1", "S1", None, None, clock_in, Ok(&service))
        .await
        .expect("clock-in");
    clock_out_at(&pool, "U1", "S1", clock_out)
        .await
        .expect("clock-out");

    for rejected in [100.5, 100_001.0] {
        // Act
        let result = correct_attendance_transport_cost(
            &pool,
            "U1",
            opened.attendance_id,
            rejected,
            clock_out + 60,
        )
        .await;

        // Assert
        assert!(
            matches!(
                result,
                Err(AttendanceTimeCorrectionError::InvalidAttendanceTransportCost)
            ),
            "{rejected}"
        );
    }
    correct_attendance_transport_cost(&pool, "U1", opened.attendance_id, 100_000.0, clock_out + 60)
        .await
        .expect("the maximum itself is allowed");
    remove_attendance_database(pool, path).await;
}

async fn seed_clock_in_member(pool: &SqlitePool) {
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active')",
    )
    .execute(pool)
    .await
    .expect("store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, transport_cost, transport_cost_configured) VALUES ('U1', 'User 1', 'staff', 'active', '2024-01-01', 1000, 1), ('U2', 'User 2', 'staff', 'active', '2024-01-01', 1000, 1)",
    )
    .execute(pool)
    .await
    .expect("staff should be inserted");
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'S1')")
        .execute(pool)
        .await
        .expect("membership should be inserted");
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W-U1', 'U1', 1200, '2024-01-01')",
    )
    .execute(pool)
    .await
    .expect("staff member should have an effective hourly wage");
}

async fn remove_attendance_database(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

#[tokio::test]
async fn break_intervals_save_exact_times_and_minutes_and_clear_without_inference() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-attendance-break-interval-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    let clock_in = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("valid clock-in")
        .timestamp();
    let clock_out = chrono::DateTime::parse_from_rfc3339("2026-11-01T12:00:00Z")
        .expect("valid clock-out")
        .timestamp();
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S1', '2026-11-01', ?, ?, 0, ?, ?, 45) RETURNING attendance_id",
    )
    .bind(clock_in)
    .bind(clock_in)
    .bind(clock_out)
    .bind(clock_out)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");
    let now = chrono::DateTime::parse_from_rfc3339("2026-11-01T12:30:00Z")
        .expect("valid current time")
        .timestamp();
    let intervals = vec![
        AttendanceBreakIntervalInput {
            start_local_time: "2026-11-01T12:00".into(),
            end_local_time: "2026-11-01T12:30".into(),
        },
        AttendanceBreakIntervalInput {
            start_local_time: "2026-11-01T15:00".into(),
            end_local_time: "2026-11-01T15:15".into(),
        },
    ];

    correct_attendance_break_intervals(&pool, "U1", attendance_id, 0, 45, &intervals, now)
        .await
        .expect("staff member should save matching break intervals");
    let saved: (i64, i64, i64) = sqlx::query_as(
        "SELECT break_minutes, break_revision, (SELECT count(*) FROM attendance_break_intervals WHERE attendance_id = attendance.attendance_id) FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&pool)
    .await
    .expect("saved break fields should reload");
    assert_eq!(saved, (45, 1, 2));

    let history = monthly_attendance_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("staff history should include break details");
    assert_eq!(history[0].break_revision, 1);
    assert_eq!(history[0].break_intervals.len(), 2);
    assert_eq!(
        history[0].break_intervals[0].start_local_time,
        "2026-11-01T12:00"
    );
    assert_eq!(
        history[0].break_intervals[0].end_local_time,
        "2026-11-01T12:30"
    );
    assert_eq!(
        history[0].break_intervals[1].start_local_time,
        "2026-11-01T15:00"
    );

    let scalar_change = correct_attendance_break_minutes(&pool, "U1", attendance_id, 30, now).await;
    assert!(matches!(
        scalar_change,
        Err(AttendanceTimeCorrectionError::InvalidBreakIntervals)
    ));
    let stale =
        correct_attendance_break_intervals(&pool, "U1", attendance_id, 0, 45, &intervals, now)
            .await;
    assert!(matches!(
        stale,
        Err(AttendanceTimeCorrectionError::ConcurrentUpdate)
    ));

    correct_attendance_break_intervals(&pool, "U1", attendance_id, 1, 45, &[], now)
        .await
        .expect("empty interval list should clear detail and retain aggregate minutes");
    let cleared = monthly_attendance_for_staff(&pool, "U1", "2026-11")
        .await
        .expect("cleared attendance history should reload");
    assert_eq!(cleared[0].break_minutes, Some(45));
    assert_eq!(cleared[0].break_revision, 2);
    assert!(cleared[0].break_intervals.is_empty());
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn admin_break_intervals_are_store_scoped_and_reason_audited() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-admin-break-interval-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    seed_clock_in_member(&pool).await;
    sqlx::query("UPDATE staff SET role = 'admin' WHERE staff_id = 'U2'")
        .execute(&pool)
        .await
        .expect("admin actor should be configured");
    let clock_in = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
        .expect("valid clock-in")
        .timestamp();
    let clock_out = chrono::DateTime::parse_from_rfc3339("2026-11-01T12:00:00Z")
        .expect("valid clock-out")
        .timestamp();
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes) VALUES ('U1', 'S1', '2026-11-01', ?, ?, 0, ?, ?, 30) RETURNING attendance_id",
    )
    .bind(clock_in)
    .bind(clock_in)
    .bind(clock_out)
    .bind(clock_out)
    .fetch_one(&pool)
    .await
    .expect("completed attendance should be inserted");
    let intervals = [AttendanceBreakIntervalInput {
        start_local_time: "2026-11-01T13:00".into(),
        end_local_time: "2026-11-01T13:30".into(),
    }];

    admin_correct_attendance_break_intervals(
        &pool,
        AdminAttendanceBreakIntervalsCorrectionInput {
            actor_staff_id: "U2",
            store_id: "S1",
            attendance_id,
            expected_break_revision: 0,
            break_minutes: 30,
            intervals: &intervals,
            reason: "休憩時刻を確認して登録",
        },
    )
    .await
    .expect("administrator should save a store-scoped break interval");
    let audit = admin_attendance_audit_for_store(&pool, "S1", attendance_id)
        .await
        .expect("audit history should load");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].reason.as_deref(), Some("休憩時刻を確認して登録"));
    let wrong_store = admin_correct_attendance_break_intervals(
        &pool,
        AdminAttendanceBreakIntervalsCorrectionInput {
            actor_staff_id: "U2",
            store_id: "S2",
            attendance_id,
            expected_break_revision: 1,
            break_minutes: 30,
            intervals: &intervals,
            reason: "別店舗からの変更を拒否",
        },
    )
    .await;
    assert!(matches!(
        wrong_store,
        Err(AdminAttendanceCorrectionError::AttendanceNotFound)
    ));
    remove_attendance_database(pool, path).await;
}

#[tokio::test]
async fn self_correction_accepts_a_clock_out_after_midnight() {
    // Arrange: 22:00 JST to 01:00 JST on the following day.
    let (pool, path) = open_shift_pool().await;
    let service = service_with_key([0x65; 32]);
    let clock_in = utc_seconds("2026-11-01T13:00:00Z");
    let clock_out = utc_seconds("2026-11-01T16:00:00Z");
    let opened = clock_in_at(&pool, "U1", "S1", None, None, clock_in, Ok(&service))
        .await
        .expect("clock-in");
    clock_out_at(&pool, "U1", "S1", clock_out)
        .await
        .expect("clock-out");

    // Act
    correct_attendance_times(
        &pool,
        "U1",
        opened.attendance_id,
        None,
        Some("00:30"),
        clock_out + 60,
    )
    .await
    .expect("00:30 belongs to the following day");

    // Assert
    let saved: i64 =
        sqlx::query_scalar("SELECT clock_out_at FROM attendance WHERE attendance_id = ?")
            .bind(opened.attendance_id)
            .fetch_one(&pool)
            .await
            .expect("row");
    assert_eq!(saved, utc_seconds("2026-11-01T15:30:00Z"));
    remove_attendance_database(pool, path).await;
}
