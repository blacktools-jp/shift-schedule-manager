use pallog::db::{
    DatabaseStartupError, backup_database, connect_and_migrate, database_paths_match,
    restore_database,
};
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

fn new_database_path() -> PathBuf {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "pallog-db-test-{}-{id}.sqlite3",
        std::process::id()
    ))
}

#[test]
fn configured_database_target_guard_matches_paths_with_canonical_parents() {
    let configured = new_database_path();
    let alias = configured
        .parent()
        .unwrap()
        .join(".")
        .join(configured.file_name().unwrap());
    let isolated = new_database_path();

    assert!(database_paths_match(&configured, &alias).unwrap());
    assert!(!database_paths_match(&configured, &isolated).unwrap());
}

async fn remove_database(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

async fn assert_insert_fails(pool: &SqlitePool, query: &str) {
    assert!(sqlx::query(query).execute(pool).await.is_err(), "{query}");
}

async fn insert_legacy_break_attendance(pool: &SqlitePool) -> i64 {
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('BREAK-STORE', 'Break Store', 'Asia/Tokyo', 'active')",
    )
    .execute(pool)
    .await
    .expect("legacy break store should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('BREAK-STAFF', 'Break Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(pool)
    .await
    .expect("legacy break staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('BREAK-STAFF', 'BREAK-STORE')",
    )
    .execute(pool)
    .await
    .expect("legacy break membership should be inserted");
    sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, break_minutes) VALUES ('BREAK-STAFF', 'BREAK-STORE', '2026-10-27', 0, 0, 7200, 45) RETURNING attendance_id",
    )
    .fetch_one(pool)
    .await
    .expect("legacy duration-only attendance should be inserted")
}

#[tokio::test]
async fn connection_applies_migrations_once_and_exposes_core_tables() {
    let path = new_database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("SQLite should connect and migrations should apply");

    let core_table_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('stores', 'staff', 'staff_store_memberships', 'wage_history', 'shift_requests', 'shift_request_intervals', 'shift_request_month_preferences', 'confirmed_shifts', 'store_settings', 'global_settings', 'auth_identities', 'passcode_credentials', 'sessions', 'passcode_ip_attempts', 'oidc_login_transactions', 'audit_log', 'headcount_rules', 'headcount_templates', 'headcount_template_rules', 'monthly_headcount_rules', 'google_calendar_link_transactions', 'google_calendar_connections', 'google_calendar_sync_events', 'google_calendar_store_sync_events', 'attendance', 'attendance_break_intervals', 'daily_other_expenses', 'payroll_month_locks', 'store_expenses', 'store_expense_attachments', 'notification_outbox', 'google_identity_link_transactions', 'store_clock_qr_devices', 'google_email_bootstrap_blocks')"
    )
    .fetch_one(&pool)
    .await
    .expect("core table count query should succeed");
    let migration_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&pool)
            .await
            .expect("migration history query should succeed");

    assert_eq!(core_table_count, 34);
    assert_eq!(migration_count, 45);
    let attendance_correction_columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('attendance') WHERE name IN ('clock_in_original_at', 'clock_out_original_at') ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .expect("attendance correction baseline columns should be queryable");
    assert_eq!(
        attendance_correction_columns,
        vec!["clock_in_original_at", "clock_out_original_at"]
    );
    let attendance_break_columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('attendance') WHERE name IN ('break_minutes', 'break_revision') ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .expect("attendance break column should be queryable");
    assert_eq!(
        attendance_break_columns,
        vec!["break_minutes", "break_revision"]
    );
    let attendance_memo_columns: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('attendance') WHERE name = 'memo'")
            .fetch_all(&pool)
            .await
            .expect("attendance memo column should be queryable");
    assert_eq!(attendance_memo_columns, vec!["memo"]);
    let daily_expense_memo_columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('daily_other_expenses') WHERE name = 'memo'",
    )
    .fetch_all(&pool)
    .await
    .expect("daily expense memo column should be queryable");
    assert_eq!(daily_expense_memo_columns, vec!["memo"]);
    let store_expense_columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('store_expenses') WHERE name IN ('store_id', 'target_month', 'label', 'amount_yen', 'note', 'created_by', 'created_at') ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .expect("store expense columns should be queryable");
    assert_eq!(
        store_expense_columns,
        vec![
            "amount_yen",
            "created_at",
            "created_by",
            "label",
            "note",
            "store_id",
            "target_month"
        ]
    );
    let attendance_transport_columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('attendance') WHERE name = 'transport_cost'",
    )
    .fetch_all(&pool)
    .await
    .expect("attendance transportation-cost column should be queryable");
    assert_eq!(attendance_transport_columns, vec!["transport_cost"]);
    let attendance_overtime_columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('attendance') WHERE name = 'overtime_minutes_override'",
    )
    .fetch_all(&pool)
    .await
    .expect("attendance overtime-override column should be queryable");
    assert_eq!(
        attendance_overtime_columns,
        vec!["overtime_minutes_override"]
    );
    let attendance_payroll_columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('attendance') WHERE name IN ('payroll_wage_id', 'payroll_hourly_wage', 'payroll_break_minutes', 'payroll_base_pay', 'payroll_night_pay', 'payroll_overtime_pay', 'payroll_total_pay', 'payroll_settings_snapshot') ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .expect("attendance payroll snapshot columns should be queryable");
    assert_eq!(
        attendance_payroll_columns,
        vec![
            "payroll_base_pay",
            "payroll_break_minutes",
            "payroll_hourly_wage",
            "payroll_night_pay",
            "payroll_overtime_pay",
            "payroll_settings_snapshot",
            "payroll_total_pay",
            "payroll_wage_id",
        ]
    );
    let audit_reason_columns: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('audit_log') WHERE name = 'reason'")
            .fetch_all(&pool)
            .await
            .expect("audit reason column should be queryable");
    assert_eq!(audit_reason_columns, vec!["reason"]);
    let staff_transport_columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('staff') WHERE name = 'transport_cost_configured'",
    )
    .fetch_all(&pool)
    .await
    .expect("staff transportation-cost configuration flag should be queryable");
    assert_eq!(staff_transport_columns, vec!["transport_cost_configured"]);
    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&pool)
        .await
        .expect("journal mode query should succeed");
    let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(&pool)
        .await
        .expect("busy timeout query should succeed");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(busy_timeout, 10_000);

    let second_pool = connect_and_migrate(&path)
        .await
        .expect("a second startup should reuse the same SQLite file");
    let second_migration_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&second_pool)
            .await
            .expect("migration history query should succeed after repeat startup");

    assert_eq!(second_migration_count, 45);
    second_pool.close().await;
    remove_database(pool, path).await;
}

#[tokio::test]
async fn shift_requests_has_nullable_preferred_store_id() {
    let path = new_database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("SQLite should connect and migrations should apply");

    let preferred_store_column: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT name, type, \"notnull\" FROM pragma_table_info('shift_requests') WHERE name = 'preferred_store_id'",
    )
    .fetch_optional(&pool)
    .await
    .expect("preferred store schema should be queryable");

    remove_database(pool, path).await;

    assert_eq!(
        preferred_store_column,
        Some(("preferred_store_id".to_owned(), "TEXT".to_owned(), 0)),
        "preferred store must be stored in a nullable text column"
    );
}

#[tokio::test]
async fn shift_request_intervals_migration_preserves_legacy_requests_and_cascades() {
    let path = new_database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("SQLite should connect and migrations should apply");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('INTERVAL-STAFF', 'Interval Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("legacy staff row should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at, preferred_store_id) VALUES ('R-INTERVAL-LEGACY', 'INTERVAL-STAFF', '2026-11', '2026-11-02', '09:00', '12:00', 'legacy note', '2026-10-20 09:00:00', NULL)",
    )
    .execute(&pool)
    .await
    .expect("legacy one-interval request should be inserted");

    sqlx::query("DROP TABLE IF EXISTS shift_request_intervals")
        .execute(&pool)
        .await
        .expect("isolated fixture should model schema version 0039");
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 40")
        .execute(&pool)
        .await
        .expect("isolated fixture should mark version 0040 as unapplied");
    pool.close().await;

    let upgraded = connect_and_migrate(&path)
        .await
        .expect("startup should add the interval table without replacing legacy rows");
    let legacy_request: (String, String, String, String, String, String, Option<String>) =
        sqlx::query_as(
            "SELECT request_id, staff_id, request_date, preferred_start, preferred_end, note, preferred_store_id FROM shift_requests WHERE request_id = 'R-INTERVAL-LEGACY'",
        )
        .fetch_one(&upgraded)
        .await
        .expect("legacy request should remain readable after migration");
    let interval_count: i64 = sqlx::query_scalar("SELECT count(*) FROM shift_request_intervals")
        .fetch_one(&upgraded)
        .await
        .expect("new interval table should exist after migration");

    assert_eq!(
        legacy_request,
        (
            "R-INTERVAL-LEGACY".to_owned(),
            "INTERVAL-STAFF".to_owned(),
            "2026-11-02".to_owned(),
            "09:00".to_owned(),
            "12:00".to_owned(),
            "legacy note".to_owned(),
            None,
        ),
        "migration should preserve all existing one-interval request fields"
    );
    assert_eq!(interval_count, 0, "legacy requests need no backfill");

    let interval_columns: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_table_info('shift_request_intervals') ORDER BY cid",
    )
    .fetch_all(&upgraded)
    .await
    .expect("interval table columns should be queryable");
    assert_eq!(
        interval_columns,
        vec![
            "request_id",
            "ordinal",
            "preferred_start",
            "preferred_end",
            "preferred_store_id",
        ]
    );
    sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('R-INTERVAL-LEGACY', 2, '13:00', '17:00', 'STORE-B'), ('R-INTERVAL-LEGACY', 1, '12:00', '13:00', NULL)",
    )
    .execute(&upgraded)
    .await
    .expect("ordered additional intervals should be inserted");
    let duplicate_ordinal = sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('R-INTERVAL-LEGACY', 1, '17:00', '18:00', NULL)",
    )
    .execute(&upgraded)
    .await;
    assert!(
        duplicate_ordinal.is_err(),
        "an ordinal must be unique per request"
    );
    let zero_ordinal = sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('R-INTERVAL-LEGACY', 0, '17:00', '18:00', NULL)",
    )
    .execute(&upgraded)
    .await;
    assert!(zero_ordinal.is_err(), "the parent row is interval zero");
    let zero_duration = sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('R-INTERVAL-LEGACY', 3, '17:00', '17:00', NULL)",
    )
    .execute(&upgraded)
    .await;
    assert!(zero_duration.is_err(), "zero-hour intervals are invalid");
    let reversed = sqlx::query(
        "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('R-INTERVAL-LEGACY', 4, '18:00', '17:00', NULL)",
    )
    .execute(&upgraded)
    .await;
    assert!(reversed.is_err(), "an interval end must be after its start");
    let intervals: Vec<(i64, String, String, Option<String>)> = sqlx::query_as(
        "SELECT ordinal, preferred_start, preferred_end, preferred_store_id FROM shift_request_intervals WHERE request_id = 'R-INTERVAL-LEGACY' ORDER BY ordinal",
    )
    .fetch_all(&upgraded)
    .await
    .expect("interval rows should be queryable in stable order");
    assert_eq!(
        intervals,
        vec![
            (1, "12:00".to_owned(), "13:00".to_owned(), None),
            (
                2,
                "13:00".to_owned(),
                "17:00".to_owned(),
                Some("STORE-B".to_owned()),
            ),
        ]
    );
    let migration_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&upgraded)
            .await
            .expect("migration count should be queryable");
    assert_eq!(migration_count, 45);
    upgraded.close().await;

    let repeated_startup = connect_and_migrate(&path)
        .await
        .expect("repeated startup should not duplicate or remove interval rows");
    let repeated_intervals: Vec<(i64, String, String, Option<String>)> = sqlx::query_as(
        "SELECT ordinal, preferred_start, preferred_end, preferred_store_id FROM shift_request_intervals WHERE request_id = 'R-INTERVAL-LEGACY' ORDER BY ordinal",
    )
    .fetch_all(&repeated_startup)
    .await
    .expect("intervals should remain readable after repeated startup");
    assert_eq!(repeated_intervals, intervals);
    sqlx::query("DELETE FROM shift_requests WHERE request_id = 'R-INTERVAL-LEGACY'")
        .execute(&repeated_startup)
        .await
        .expect("deleting the parent request should succeed");
    let remaining_intervals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shift_request_intervals WHERE request_id = 'R-INTERVAL-LEGACY'",
    )
    .fetch_one(&repeated_startup)
    .await
    .expect("child interval count should remain queryable");
    assert_eq!(
        remaining_intervals, 0,
        "parent deletion cascades to children"
    );

    remove_database(repeated_startup, path).await;
}

#[tokio::test]
async fn preferred_store_migration_preserves_legacy_requests_as_unassigned() {
    let path = new_database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("SQLite should connect and migrations should apply");

    sqlx::query("DROP TABLE shift_request_intervals")
        .execute(&pool)
        .await
        .expect("the isolated fixture should model schema version 0039");
    let removed_interval_migration = sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 40")
        .execute(&pool)
        .await
        .expect("the isolated fixture should mark version 0040 as unapplied");
    assert_eq!(removed_interval_migration.rows_affected(), 1);
    sqlx::query("ALTER TABLE shift_requests DROP COLUMN preferred_store_id")
        .execute(&pool)
        .await
        .expect("the isolated fixture should model schema version 0038");
    let removed_migration = sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 39")
        .execute(&pool)
        .await
        .expect("the isolated fixture should mark version 0039 as unapplied");
    assert_eq!(removed_migration.rows_affected(), 1);
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('LEGACY-STORE-STAFF', 'Legacy Store Staff', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("legacy request staff should be inserted");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at) VALUES ('R-LEGACY-STORE', 'LEGACY-STORE-STAFF', '2025-03', '2025-03-05', '09:00', '17:00', 'legacy request', '2025-02-20 10:00:00')",
    )
    .execute(&pool)
    .await
    .expect("legacy shift request should be inserted before the upgrade");
    pool.close().await;

    let upgraded = connect_and_migrate(&path)
        .await
        .expect("startup should upgrade the isolated version 0038 database");
    let legacy_request: (String, String, String, String, String, String, Option<String>) =
        sqlx::query_as(
            "SELECT request_id, staff_id, target_month, request_date, preferred_start, preferred_end, preferred_store_id FROM shift_requests WHERE request_id = 'R-LEGACY-STORE'",
        )
        .fetch_one(&upgraded)
        .await
        .expect("legacy request should remain readable after migration");
    let migration_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&upgraded)
            .await
            .expect("migration count should be readable after upgrade");

    assert_eq!(
        legacy_request,
        (
            "R-LEGACY-STORE".to_owned(),
            "LEGACY-STORE-STAFF".to_owned(),
            "2025-03".to_owned(),
            "2025-03-05".to_owned(),
            "09:00".to_owned(),
            "17:00".to_owned(),
            None,
        ),
        "migration should preserve every legacy request field and leave its store preference NULL"
    );
    assert_eq!(migration_count, 45);
    upgraded.close().await;

    let repeated_startup = connect_and_migrate(&path)
        .await
        .expect("a repeated startup should leave the upgraded database readable");
    let repeated_request: (String, String, String, String, String, String, Option<String>) =
        sqlx::query_as(
            "SELECT request_id, staff_id, target_month, request_date, preferred_start, preferred_end, preferred_store_id FROM shift_requests WHERE request_id = 'R-LEGACY-STORE'",
        )
        .fetch_one(&repeated_startup)
        .await
        .expect("legacy request should remain readable after repeated startup");
    let repeated_migration_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&repeated_startup)
            .await
            .expect("migration count should remain readable after repeated startup");

    assert_eq!(repeated_request, legacy_request);
    assert_eq!(repeated_migration_count, 45);
    remove_database(repeated_startup, path).await;
}

#[tokio::test]
async fn attendance_break_interval_migration_preserves_legacy_duration_without_inference() {
    let path = new_database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("SQLite should connect and migrations should apply");
    let attendance_id = insert_legacy_break_attendance(&pool).await;

    sqlx::query("DROP TABLE attendance_break_intervals")
        .execute(&pool)
        .await
        .expect("the isolated fixture should model schema version 0035");
    sqlx::query("ALTER TABLE attendance DROP COLUMN break_revision")
        .execute(&pool)
        .await
        .expect("the isolated fixture should remove only the version 0036 revision column");
    let removed_migration = sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 36")
        .execute(&pool)
        .await
        .expect("the isolated fixture should mark version 0036 as unapplied");
    assert_eq!(removed_migration.rows_affected(), 1);
    pool.close().await;

    let upgraded = connect_and_migrate(&path)
        .await
        .expect("startup should upgrade the isolated version 0035 database");
    let (break_minutes, break_revision): (i64, i64) = sqlx::query_as(
        "SELECT break_minutes, break_revision FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&upgraded)
    .await
    .expect("legacy attendance should remain readable after upgrade");
    let interval_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM attendance_break_intervals WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&upgraded)
    .await
    .expect("interval table should be present after upgrade");
    let migration_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success = 1")
            .fetch_one(&upgraded)
            .await
            .expect("migration count should be readable");
    let foreign_key_violations = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&upgraded)
        .await
        .expect("foreign-key check should run");

    assert_eq!(break_minutes, 45);
    assert_eq!(break_revision, 0);
    assert_eq!(
        interval_count, 0,
        "old duration must not become guessed times"
    );
    assert_eq!(migration_count, 45);
    assert!(foreign_key_violations.is_empty());
    remove_database(upgraded, path).await;
}

#[tokio::test]
async fn attendance_break_interval_schema_rejects_invalid_rows_and_parent_deletion() {
    let path = new_database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("SQLite should connect and migrations should apply");
    let attendance_id = insert_legacy_break_attendance(&pool).await;

    assert_insert_fails(
        &pool,
        "INSERT INTO attendance_break_intervals (attendance_id, ordinal, start_at, end_at) VALUES (999999, 0, 60, 120)",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO attendance_break_intervals (attendance_id, ordinal, start_at, end_at) VALUES (1, -1, 60, 120)",
    )
    .await;
    sqlx::query(
        "INSERT INTO attendance_break_intervals (attendance_id, ordinal, start_at, end_at) VALUES (?, 0, 600, 1200)",
    )
    .bind(attendance_id)
    .execute(&pool)
    .await
    .expect("a whole-minute positive interval should be stored");
    assert_insert_fails(
        &pool,
        "INSERT INTO attendance_break_intervals (attendance_id, ordinal, start_at, end_at) VALUES (1, 0, 1200, 1800)",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO attendance_break_intervals (attendance_id, ordinal, start_at, end_at) VALUES (1, 1, 601, 1200)",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO attendance_break_intervals (attendance_id, ordinal, start_at, end_at) VALUES (1, 1, 1200, 1200)",
    )
    .await;
    assert!(
        sqlx::query("DELETE FROM attendance WHERE attendance_id = ?")
            .bind(attendance_id)
            .execute(&pool)
            .await
            .is_err()
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn live_database_backup_is_verified_and_reports_representative_counts() {
    let source = new_database_path();
    let target = source.with_file_name(format!(
        "pallog-db-backup-{}-{}.sqlite3",
        std::process::id(),
        NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let pool = connect_and_migrate(&source)
        .await
        .expect("source database should be initialized");
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('BACKUP-STORE', 'Backup Store', 'Asia/Tokyo', 'active')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('BACKUP-ADMIN', 'Backup Admin', 'admin', 'active', '2026-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('BACKUP-ADMIN', 'BACKUP-STORE')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('BACKUP-REQUEST', 'BACKUP-ADMIN', '2026-11', '2026-11-02', '09:00', '12:00', 'backup request')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('BACKUP-REQUEST', 1, '13:00', '17:00', 'BACKUP-STORE')")
        .execute(&pool)
        .await
        .unwrap();
    let mut pending_write = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('UNCOMMITTED-STORE', 'Uncommitted Store', 'Asia/Tokyo', 'active')")
        .execute(&mut *pending_write)
        .await
        .unwrap();

    let report = backup_database(&source, &target)
        .await
        .expect("consistent backup of the live database should succeed");

    assert_eq!(report.status, "verified");
    assert_eq!(report.integrity_check, "ok");
    assert_eq!(report.foreign_key_check, "ok");
    assert_eq!(report.migrations.status, "current");
    assert_eq!(
        report.migrations.applied_count,
        report.migrations.expected_count
    );
    assert!(report.bytes > 0);
    assert_eq!(report.table_count("stores"), Some(1));
    assert_eq!(report.table_count("staff"), Some(1));
    assert_eq!(report.table_count("staff_store_memberships"), Some(1));
    assert_eq!(report.table_count("shift_request_intervals"), Some(1));
    assert_eq!(report.table_count("store_expense_attachments"), Some(0));
    assert!(target.is_file());
    pending_write
        .commit()
        .await
        .expect("the live database should remain writable after backup");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let source_store_count: i64 = sqlx::query_scalar("SELECT count(*) FROM stores")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(source_store_count, 2, "backup must not mutate its source");
    remove_database(pool, source).await;
    let _ = std::fs::remove_file(&target);
}

#[tokio::test]
async fn backup_refuses_to_overwrite_targets_or_accept_migration_drift() {
    let source = new_database_path();
    let target = source.with_file_name(format!(
        "pallog-db-backup-{}-{}.sqlite3",
        std::process::id(),
        NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let pool = connect_and_migrate(&source)
        .await
        .expect("source database should be initialized");
    std::fs::write(&target, b"keep existing target").unwrap();

    assert!(backup_database(&source, &target).await.is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"keep existing target");
    assert!(backup_database(&source, &source).await.is_err());

    std::fs::remove_file(&target).unwrap();
    sqlx::query("UPDATE _sqlx_migrations SET checksum = X'00' WHERE version = (SELECT min(version) FROM _sqlx_migrations)")
        .execute(&pool)
        .await
        .unwrap();
    assert!(backup_database(&source, &target).await.is_err());
    assert!(
        !target.exists(),
        "an unverified snapshot must not be published"
    );

    remove_database(pool, source).await;
}

#[tokio::test]
async fn backup_verification_failure_does_not_publish_a_partial_target() {
    let source = new_database_path();
    let target = source.with_file_name(format!(
        "pallog-db-backup-{}-{}.sqlite3",
        std::process::id(),
        NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let pool = connect_and_migrate(&source)
        .await
        .expect("source database should be initialized");
    sqlx::query("DROP TABLE stores")
        .execute(&pool)
        .await
        .expect("test should remove a representative table");

    assert!(backup_database(&source, &target).await.is_err());
    assert!(
        !target.exists(),
        "an unverified snapshot is never published"
    );
    let staged_files = std::fs::read_dir(source.parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_name().to_string_lossy().starts_with(&format!(
                ".{}.pallog-",
                target.file_name().unwrap().to_string_lossy()
            ))
        })
        .count();
    assert_eq!(
        staged_files, 0,
        "failed verification removes its staging file"
    );

    remove_database(pool, source).await;
}

#[tokio::test]
async fn restore_publishes_only_a_verified_isolated_snapshot_and_preserves_live_source() {
    let live_source = new_database_path();
    let backup = live_source.with_file_name(format!(
        "pallog-db-backup-{}-{}.sqlite3",
        std::process::id(),
        NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let restored = live_source.with_file_name(format!(
        "pallog-db-restored-{}-{}.sqlite3",
        std::process::id(),
        NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let pool = connect_and_migrate(&live_source)
        .await
        .expect("live database should be initialized");
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('RESTORE-STORE', 'Restore Store', 'Asia/Tokyo', 'active')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('RESTORE-ADMIN', 'Restore Admin', 'admin', 'active', '2026-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note) VALUES ('RESTORE-REQUEST', 'RESTORE-ADMIN', '2026-11', '2026-11-02', '09:00', '12:00', 'restore request')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES ('RESTORE-REQUEST', 1, '13:00', '17:00', NULL)")
        .execute(&pool)
        .await
        .unwrap();
    backup_database(&live_source, &backup)
        .await
        .expect("live DB should produce a verified backup");

    let report = restore_database(&backup, &restored)
        .await
        .expect("verified backup should restore to an isolated database");

    assert_eq!(report.status, "verified");
    assert_eq!(report.integrity_check, "ok");
    assert_eq!(report.foreign_key_check, "ok");
    assert_eq!(report.migrations.status, "current");
    assert_eq!(report.migrations.applied_count, 45);
    assert_eq!(report.migrations.expected_count, 45);
    assert_eq!(report.table_count("stores"), Some(1));
    assert_eq!(report.table_count("staff"), Some(1));
    assert_eq!(report.table_count("shift_request_intervals"), Some(1));
    assert!(report.source_bytes > 0);
    assert!(report.restored_bytes > 0);
    assert!(restored.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&restored).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let restored_bytes_before = std::fs::read(&restored).unwrap();
    assert!(restore_database(&backup, &restored).await.is_err());
    assert_eq!(
        std::fs::read(&restored).unwrap(),
        restored_bytes_before,
        "restore never replaces an existing isolated target"
    );
    assert!(restore_database(&backup, &backup).await.is_err());
    assert!(database_paths_match(&live_source, &live_source).unwrap());
    assert!(!database_paths_match(&live_source, &restored).unwrap());

    let source_store_count: i64 = sqlx::query_scalar("SELECT count(*) FROM stores")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        source_store_count, 1,
        "isolated restore must not alter live data"
    );
    remove_database(pool, live_source).await;
    let _ = std::fs::remove_file(&backup);
    let _ = std::fs::remove_file(&restored);
}

#[tokio::test]
async fn restore_rejects_corrupt_or_drifting_backups_without_publishing_target() {
    let backup = new_database_path();
    let restored = backup.with_file_name(format!(
        "pallog-db-restored-{}-{}.sqlite3",
        std::process::id(),
        NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let pool = connect_and_migrate(&backup)
        .await
        .expect("backup source should be initialized");
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('RESTORE-ADMIN', 'Restore Admin', 'admin', 'active', '2026-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE _sqlx_migrations SET checksum = X'00' WHERE version = (SELECT min(version) FROM _sqlx_migrations)")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    assert!(restore_database(&backup, &restored).await.is_err());
    assert!(
        !restored.exists(),
        "an invalid backup must never be published"
    );
    std::fs::write(&backup, b"not a SQLite database").unwrap();
    assert!(restore_database(&backup, &restored).await.is_err());
    assert!(!restored.exists(), "a corrupt file must never be published");

    let _ = std::fs::remove_file(&backup);
    let _ = std::fs::remove_file(backup.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(backup.with_extension("sqlite3-shm"));
}

#[tokio::test]
async fn shared_staff_can_belong_to_multiple_stores_and_constraints_are_enforced() {
    let path = new_database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("SQLite should connect and migrations should apply");

    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store One', 'Asia/Tokyo', 'active'), ('ST-02', 'Store Two', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("both stores should be inserted");
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('S001', 'Test Staff', 'Person@example.com', 'admin', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("shared staff should be inserted once");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S001', 'ST-01'), ('S001', 'ST-02')",
    )
    .execute(&pool)
    .await
    .expect("shared staff should be assignable to both stores");
    sqlx::query(
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('ST-01', 'calendarId', 'store-one@example.test'), ('ST-02', 'calendarId', 'store-two@example.test')",
    )
    .execute(&pool)
    .await
    .expect("store setting should be inserted");
    let store_one_calendar: String = sqlx::query_scalar(
        "SELECT setting_value FROM store_settings WHERE store_id = 'ST-01' AND setting_key = 'calendarId'",
    )
    .fetch_one(&pool)
    .await
    .expect("first store setting should be readable");
    let store_two_calendar: String = sqlx::query_scalar(
        "SELECT setting_value FROM store_settings WHERE store_id = 'ST-02' AND setting_key = 'calendarId'",
    )
    .fetch_one(&pool)
    .await
    .expect("second store setting should be readable");
    assert_eq!(store_one_calendar, "store-one@example.test");
    assert_eq!(store_two_calendar, "store-two@example.test");
    assert_insert_fails(
        &pool,
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('MISSING', 'calendarId', 'missing@example.test')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('ST-01', 'calendarId', 'duplicate@example.test')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('ST-01', 'clockQrSecret', 'must-not-be-stored-here')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES ('ST-01', 'defaultShiftStart', '25:00')",
    )
    .await;
    sqlx::query(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W001', 'S001', 1200, '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("one shared staff wage history should be inserted once");
    assert_insert_fails(
        &pool,
        "INSERT INTO payroll_month_locks (store_id, target_month, locked_by) VALUES ('ST-01', '2026-13', 'S001')",
    )
    .await;

    let staff_count: i64 = sqlx::query_scalar("SELECT count(*) FROM staff WHERE staff_id = 'S001'")
        .fetch_one(&pool)
        .await
        .expect("staff count query should succeed");
    let membership_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM staff_store_memberships WHERE staff_id = 'S001'")
            .fetch_one(&pool)
            .await
            .expect("membership count query should succeed");
    assert_eq!(staff_count, 1);
    assert_eq!(membership_count, 2);

    let wage_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM wage_history WHERE staff_id = 'S001'")
            .fetch_one(&pool)
            .await
            .expect("wage history count query should succeed");
    assert_eq!(wage_count, 1);
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, note) VALUES ('R001', 'S001', '2026-02', '2026-02-01', 'shared monthly request')",
    )
    .execute(&pool)
    .await
    .expect("one global staff shift request should be inserted");
    let shift_request_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shift_requests WHERE staff_id = 'S001' AND target_month = '2026-02'",
    )
    .fetch_one(&pool)
    .await
    .expect("shift request count query should succeed");
    assert_eq!(shift_request_count, 1);
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH001', 'ST-01', 'S001', '2026-03-01', '09:00', '17:00', 'confirmed'), ('SH002', 'ST-02', 'S001', '2026-03-01', '10:00', '18:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("one staff member can have a different shift at two stores on one date");
    let shift_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM confirmed_shifts WHERE staff_id = 'S001' AND shift_date = '2026-03-01'",
    )
    .fetch_one(&pool)
    .await
    .expect("confirmed shift count query should succeed");
    assert_eq!(shift_count, 2);

    assert_insert_fails(
        &pool,
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('S001', 'ST-01')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('S002', 'Duplicate Email', 'person@example.com', 'staff', 'active', '2026-01-01')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('S003', 'Invalid Role', NULL, 'owner', 'active', '2026-01-01')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('MISSING', 'ST-01')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('', 'Empty ID', 'Asia/Tokyo', 'active')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W002', 'S001', -1, '2026-02-01')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from, effective_to) VALUES ('W003', 'S001', 1200, '2026-03-01', '2026-02-28')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W004', 'S001', 1300, '2026-01-01')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W005', 'MISSING', 1200, '2026-01-01')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from) VALUES ('W006', 'S001', 1300, '2026-02-01')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date) VALUES ('R002', 'S001', '2026-02', '2026-02-01')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date) VALUES ('R003', 'S001', '2026-03', '2026-02-02')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date) VALUES ('R004', 'S001', '2026-02', 'not-a-date')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start) VALUES ('R005', 'S001', '2026-02', '2026-02-02', '24:60')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date) VALUES ('R006', 'MISSING', '2026-02', '2026-02-03')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH003', 'ST-01', 'S001', '2026-03-01', '09:00', '17:00', 'confirmed')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH004', 'MISSING', 'S001', '2026-03-02', '09:00', '17:00', 'confirmed')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH005', 'ST-01', 'S001', '2026-03-02', '09:00', '17:00', 'draft')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH006', 'ST-01', 'S001', 'bad-date', '09:00', '17:00', 'confirmed')",
    )
    .await;
    assert_insert_fails(
        &pool,
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH007', 'ST-01', 'S001', '2026-03-02', '25:00', '17:00', 'confirmed')",
    )
    .await;

    remove_database(pool, path).await;
}

#[tokio::test]
async fn invalid_database_path_returns_connection_error() {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-db-test-directory-{}-{id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).expect("test directory should be created");
    let result = connect_and_migrate(&path).await;

    assert!(matches!(result, Err(DatabaseStartupError::Connect(_))));
    std::fs::remove_dir_all(path).expect("test directory should be removable");
}

#[tokio::test]
async fn google_email_bootstrap_blocks_schema_cascades_with_staff_deletion() {
    let path = new_database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("SQLite should connect and migrations should apply");

    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('STAFF-BLOCK-TEST', 'Block Test', 'block@example.com', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("test staff row should be created");

    sqlx::query(
        "INSERT INTO google_email_bootstrap_blocks (staff_id, blocked_email) VALUES ('STAFF-BLOCK-TEST', 'block@example.com')",
    )
    .execute(&pool)
    .await
    .expect("block entry should be insertable");

    let blocked: Option<String> = sqlx::query_scalar(
        "SELECT blocked_email FROM google_email_bootstrap_blocks WHERE staff_id = 'STAFF-BLOCK-TEST'",
    )
    .fetch_optional(&pool)
    .await
    .expect("query should succeed");
    assert_eq!(blocked.as_deref(), Some("block@example.com"));

    sqlx::query("DELETE FROM staff WHERE staff_id = 'STAFF-BLOCK-TEST'")
        .execute(&pool)
        .await
        .expect("staff deletion should cascade");

    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM google_email_bootstrap_blocks WHERE staff_id = 'STAFF-BLOCK-TEST'",
    )
    .fetch_one(&pool)
    .await
    .expect("count query should succeed");
    assert_eq!(count, 0, "bootstrap block must cascade with staff row");

    remove_database(pool, path).await;
}
