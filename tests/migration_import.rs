use pallog::db::connect_and_migrate;
use pallog::migration_import::{
    MigrationApplyOutcome, MigrationCsvBundle, MigrationDryRunStatus, apply_migration_bundle,
    dry_run_migration_bundle,
};
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);
const OPERATOR: &str = "ADMIN";
const ATTENDANCE_HEADERS: &str = "SourceLogId,StoreId,StaffId,LocalDate,TargetMonth,ClockInAt,ClockOutAt,BreakMinutesAuto,BreakMinutesOverride,Status,LastEditedBy,LastEditedAt,EditableBySelfUntil,Note,WorkedMinutes,NightMinutes,OvertimeMinutes,BasePay,NightPay,OvertimePay,TotalPay,ClockInViaQr,ClockOutViaQr,OvertimeMinutesOverride,TransportCost,OtherCost,ExpenseMemo";

async fn test_database() -> (SqlitePool, PathBuf) {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-migration-import-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    sqlx::query("INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('ADMIN', 'Initial Admin', 'admin@example.test', 'admin', 'active', '2024-01-01')")
        .execute(&pool)
        .await
        .unwrap();
    (pool, path)
}

fn valid_bundle() -> MigrationCsvBundle {
    MigrationCsvBundle {
        staff: "StaffId,Name,Email,Role,Phone,Status,JoinDate,Note\nADMIN,Initial Admin,admin@example.test,admin,,active,2024-01-01,\nU1,Mika,mika@example.test,staff,,active,2024-04-01,crew\n".to_owned(),
        wage_history: "WageId,StaffId,HourlyWage,EffectiveFrom,EffectiveTo,CreatedBy,CreatedAt\nW1,U1,1200.5,2024-04-01,2025-03-31,admin@example.test,2024-04-01T09:00:00Z\nW2,U1,1300,2025-04-01,,admin@example.test,2025-04-01T09:00:00Z\n".to_owned(),
        stores: "店舗ID,店舗名,タイムゾーン,状態\nS1,Central,Asia/Tokyo,active\n".to_owned(),
        memberships: "StoreId,StaffId\nS1,ADMIN\nS1,U1\n".to_owned(),
        store_settings: "StoreId,Key,Value\nS1,defaultShiftStart,09:00\n".to_owned(),
        global_settings: "Key,Value\nshiftRequestDeadlineDay,25\n".to_owned(),
        shift_requests: "RequestId,StaffId,TargetMonth,Date,PreferredStart,PreferredEnd,Note,SubmittedAt\nR1,U1,2026-11,2026-11-03,09:00,17:00,month start,2026-10-01 09:00:00\n".to_owned(),
        confirmed_shifts: "SourceShiftId,StoreId,StaffId,Date,StartTime,EndTime,Status,CreatedByEmail,UpdatedAt\nGAS-SHIFT-1,S1,U1,2026-11-03,09:00,17:00,confirmed,admin@example.test,2026-10-02T09:00:00Z\n".to_owned(),
        attendance: format!("{ATTENDANCE_HEADERS}\nGAS-LOG-1,S1,U1,2026-11-01,2026-11,2026-11-01T00:00:00+09:00,2026-11-01T08:00:00+09:00,45,,closed,U1,2026-11-01T08:00:00+09:00,2026-11-01T09:00:00+09:00,checked,435,120,30,5000,400,300,5700,yes,no,30,500.25,250,taxi\n"),
        payroll_summary: "StoreId,StaffId,TargetMonth,TotalWorkedMinutes,TotalNightMinutes,TotalOvertimeMinutes,TotalBasePay,TotalNightPay,TotalOvertimePay,TotalPay,Locked\nS1,U1,2026-11,435,120,30,5000,400,300,5700,FALSE\n".to_owned(),
        store_expenses: "SourceExpenseId,StoreId,TargetMonth,Label,Amount,Note,CreatedByEmail,CreatedAt\nSE-GAS-1,S1,2026-11,Rent,2000,November rent,admin@example.test,2026-11-02T00:00:00Z\n".to_owned(),
        audit_log: "LogId,Timestamp,ActorEmail,ActorRole,Action,TargetTable,TargetId,BeforeValue,AfterValue\nL1,2026-10-01T10:00:00Z,admin@example.test,admin,EDIT,Staff,U1,{},{}\n".to_owned(),
    }
}

async fn count(pool: &SqlitePool, table: &str) -> i64 {
    let query = format!("SELECT count(*) FROM {table}");
    sqlx::query_scalar(&query).fetch_one(pool).await.unwrap()
}

async fn cleanup(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

#[tokio::test]
async fn dry_run_checks_the_complete_bundle_without_writing_to_target_database() {
    let (pool, path) = test_database().await;
    let report = dry_run_migration_bundle(&pool, OPERATOR, &valid_bundle())
        .await
        .expect("complete valid migration bundle should pass dry-run");

    assert_eq!(report.status, MigrationDryRunStatus::Ready);
    assert!(report.reused_bootstrap_admin);
    assert_eq!(report.invalid_count, 0);
    assert_eq!(report.entities.len(), 12);
    assert!(!format!("{report:?}").contains("admin@example.test"));
    assert_eq!(count(&pool, "stores").await, 0);
    assert_eq!(count(&pool, "staff").await, 1);
    assert_eq!(count(&pool, "attendance").await, 0);
    assert_eq!(count(&pool, "migration_import_runs").await, 0);

    cleanup(pool, path).await;
}

#[tokio::test]
async fn dry_run_rejects_confirmed_shift_without_source_updated_at() {
    let (pool, path) = test_database().await;
    let mut bundle = valid_bundle();
    bundle.confirmed_shifts = bundle.confirmed_shifts.replace(
        "admin@example.test,2026-10-02T09:00:00Z",
        "admin@example.test,",
    );

    let report = dry_run_migration_bundle(&pool, OPERATOR, &bundle)
        .await
        .expect("invalid source metadata should be reported as a row issue");

    assert_eq!(report.status, MigrationDryRunStatus::Invalid);
    let confirmed = report
        .entities
        .iter()
        .find(|entity| entity.entity == "confirmed_shifts")
        .expect("confirmed-shift report should exist");
    assert_eq!(confirmed.invalid_count, 1);
    assert_eq!(confirmed.issues[0].errors, ["invalid_updated_at"]);
    assert_eq!(count(&pool, "confirmed_shifts").await, 0);

    bundle.confirmed_shifts = bundle.confirmed_shifts.replace(
        "admin@example.test,\n",
        "admin@example.test,not-a-timestamp\n",
    );
    let malformed = dry_run_migration_bundle(&pool, OPERATOR, &bundle)
        .await
        .expect("malformed source timestamps should be reported as row issues");
    let confirmed = malformed
        .entities
        .iter()
        .find(|entity| entity.entity == "confirmed_shifts")
        .expect("confirmed-shift report should exist");
    assert_eq!(confirmed.issues[0].errors, ["invalid_updated_at"]);

    cleanup(pool, path).await;
}

#[tokio::test]
async fn dry_run_refuses_a_target_with_preexisting_migration_archive_rows() {
    let (pool, path) = test_database().await;
    let import_run_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO migration_import_runs (source_sha256, operator_staff_id, outcome, result_json) VALUES (?, ?, 'rejected', '{}') RETURNING import_run_id",
    )
    .bind("a".repeat(64))
    .bind(OPERATOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO migration_source_records (source_entity, source_key, import_run_id, line_number, record_json) VALUES ('attendance', 'old-row', ?, 2, '[]')")
        .bind(import_run_id)
        .execute(&pool)
        .await
        .unwrap();

    let error = dry_run_migration_bundle(&pool, OPERATOR, &valid_bundle())
        .await
        .expect_err("preexisting archived source rows should make the target non-pristine");

    assert!(matches!(
        error,
        pallog::migration_import::MigrationImportError::TargetNotEmpty
    ));
    cleanup(pool, path).await;
}

#[tokio::test]
async fn dry_run_refuses_a_target_with_any_existing_business_rows() {
    let (pool, path) = test_database().await;
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('S-EXISTING', 'Existing', 'Asia/Tokyo', 'active')")
        .execute(&pool)
        .await
        .unwrap();

    let error = dry_run_migration_bundle(&pool, OPERATOR, &valid_bundle())
        .await
        .expect_err("a target with existing business data should not accept a full import");

    assert!(matches!(
        error,
        pallog::migration_import::MigrationImportError::TargetNotEmpty
    ));
    cleanup(pool, path).await;
}

#[tokio::test]
async fn apply_imports_all_entities_once_and_keeps_unmapped_gas_values() {
    let (pool, path) = test_database().await;
    let mut bundle = valid_bundle();
    let long_audit_id = "L".repeat(300);
    bundle.audit_log = bundle
        .audit_log
        .replace("L1,", &format!("{long_audit_id},"));
    let applied = apply_migration_bundle(&pool, OPERATOR, &bundle)
        .await
        .expect("complete migration should commit");
    assert_eq!(applied.outcome, MigrationApplyOutcome::Imported);
    assert!(applied.imported_rows > 0);

    assert_eq!(count(&pool, "stores").await, 1);
    assert_eq!(count(&pool, "staff").await, 2);
    assert_eq!(count(&pool, "staff_store_memberships").await, 2);
    assert_eq!(count(&pool, "wage_history").await, 2);
    assert_eq!(count(&pool, "shift_requests").await, 1);
    assert_eq!(count(&pool, "confirmed_shifts").await, 1);
    assert_eq!(count(&pool, "attendance").await, 1);
    assert_eq!(count(&pool, "store_expenses").await, 1);
    assert_eq!(count(&pool, "migration_payroll_summaries").await, 1);
    assert_eq!(count(&pool, "migration_source_records").await, 15);
    assert_eq!(count(&pool, "migration_import_runs").await, 1);

    let archived_attendance = sqlx::query_scalar::<_, String>(
        "SELECT record_json FROM migration_source_records WHERE source_entity = 'attendance' AND source_key = 'GAS-LOG-1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(archived_attendance.contains("2026-11-01T00:00:00+09:00"));
    assert!(archived_attendance.contains("2026-11-01T08:00:00+09:00"));
    assert!(archived_attendance.contains("no"));
    let archived_audit = sqlx::query_as::<_, (String, String)>(
        "SELECT source_key, record_json FROM migration_source_records WHERE source_entity = 'audit_log'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(archived_audit.0.starts_with("sha256:"));
    assert!(archived_audit.0.len() <= 256);
    assert!(archived_audit.1.contains(&long_audit_id));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT total_pay FROM migration_payroll_summaries")
            .fetch_one(&pool)
            .await
            .unwrap(),
        5700
    );

    let replay = apply_migration_bundle(&pool, OPERATOR, &bundle)
        .await
        .expect("same source hash should be a no-op");
    assert_eq!(replay.outcome, MigrationApplyOutcome::AlreadyImported);
    assert_eq!(count(&pool, "attendance").await, 1);
    assert_eq!(count(&pool, "migration_source_records").await, 15);
    assert_eq!(count(&pool, "migration_import_runs").await, 1);

    cleanup(pool, path).await;
}

#[tokio::test]
async fn invalid_bundle_is_rejected_without_any_partial_import() {
    let (pool, path) = test_database().await;
    let mut bundle = valid_bundle();
    bundle.store_expenses = bundle.store_expenses.replace(",Rent,2000,", ",Rent,-2000,");

    let result = apply_migration_bundle(&pool, OPERATOR, &bundle)
        .await
        .expect("invalid source rows should become a rejected result");
    assert_eq!(result.outcome, MigrationApplyOutcome::Rejected);
    assert_eq!(count(&pool, "stores").await, 0);
    assert_eq!(count(&pool, "staff").await, 1);
    assert_eq!(count(&pool, "attendance").await, 0);
    assert_eq!(count(&pool, "migration_source_records").await, 0);
    assert_eq!(count(&pool, "migration_payroll_summaries").await, 0);
    assert_eq!(count(&pool, "migration_import_runs").await, 1);
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT outcome FROM migration_import_runs")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "rejected"
    );
    let rejection: String = sqlx::query_scalar("SELECT result_json FROM migration_import_runs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(rejection.contains("\"reason\":\"invalid_source\""));
    assert!(rejection.contains("\"invalidCount\":1"));
    assert!(rejection.contains("\"sourceSha256\""));
    assert!(!rejection.contains("Rent"));
    assert!(!rejection.contains("mika@example.test"));

    cleanup(pool, path).await;
}

#[tokio::test]
async fn apply_rejects_cross_store_shift_overlap_before_any_import_writes() {
    let (pool, path) = test_database().await;
    let mut bundle = valid_bundle();
    bundle.stores = "店舗ID,店舗名,タイムゾーン,状態\nS1,Central,Asia/Tokyo,active\nS2,West,America/Los_Angeles,active\n".to_owned();
    bundle.memberships = "StoreId,StaffId\nS1,ADMIN\nS1,U1\nS2,U1\n".to_owned();
    bundle.confirmed_shifts = "SourceShiftId,StoreId,StaffId,Date,StartTime,EndTime,Status,CreatedByEmail,UpdatedAt\nSHIFT-TOKYO,S1,U1,2025-03-02,09:00,12:00,confirmed,admin@example.test,2026-10-02T09:00:00Z\nSHIFT-LA,S2,U1,2025-03-01,16:00,19:00,confirmed,admin@example.test,2026-10-02T09:01:00Z\n".to_owned();

    let result = apply_migration_bundle(&pool, OPERATOR, &bundle)
        .await
        .expect("overlapping source rows should return a rejected result");

    assert_eq!(result.outcome, MigrationApplyOutcome::Rejected);
    assert_eq!(result.imported_rows, 0);
    assert_eq!(count(&pool, "stores").await, 0);
    assert_eq!(count(&pool, "confirmed_shifts").await, 0);
    assert_eq!(count(&pool, "migration_source_records").await, 0);
    assert_eq!(count(&pool, "migration_import_runs").await, 1);
    let rejection: String = sqlx::query_scalar("SELECT result_json FROM migration_import_runs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(rejection.contains("overlapping_staff_shift"));

    cleanup(pool, path).await;
}

#[tokio::test]
async fn database_failure_after_writes_rolls_back_the_whole_bundle() {
    let (pool, path) = test_database().await;
    sqlx::query("CREATE TRIGGER reject_imported_expense BEFORE INSERT ON store_expenses BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        .execute(&pool)
        .await
        .unwrap();

    let error = apply_migration_bundle(&pool, OPERATOR, &valid_bundle())
        .await
        .expect_err("injected failure should fail the transaction");
    assert!(matches!(
        error,
        pallog::migration_import::MigrationImportError::Database
    ));
    assert_eq!(count(&pool, "stores").await, 0);
    assert_eq!(count(&pool, "staff").await, 1);
    assert_eq!(count(&pool, "wage_history").await, 0);
    assert_eq!(count(&pool, "confirmed_shifts").await, 0);
    assert_eq!(count(&pool, "attendance").await, 0);
    assert_eq!(count(&pool, "migration_source_records").await, 0);
    assert_eq!(count(&pool, "migration_payroll_summaries").await, 0);
    assert_eq!(count(&pool, "migration_import_runs").await, 1);
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT outcome FROM migration_import_runs")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "rejected"
    );
    let rejection: String = sqlx::query_scalar("SELECT result_json FROM migration_import_runs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(rejection.contains("\"reason\":\"apply_failed\""));

    cleanup(pool, path).await;
}
