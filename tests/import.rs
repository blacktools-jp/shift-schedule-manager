use pallog::db::connect_and_migrate;
use pallog::import::{
    AttendanceCsvDryRunError, AttendanceCsvHeaderError, AttendanceCsvRowErrorCode,
    AttendanceCsvRowStatus, ConfirmedShiftCsvDryRunError, ConfirmedShiftCsvHeaderError,
    ConfirmedShiftCsvRowErrorCode, ConfirmedShiftCsvRowStatus, PayrollSummaryCsvDryRunError,
    PayrollSummaryCsvHeaderError, PayrollSummaryCsvRowErrorCode, PayrollSummaryCsvRowStatus,
    SettingsCsvDryRunError, SettingsCsvHeaderError, SettingsCsvRowErrorCode, SettingsCsvRowStatus,
    SettingsCsvScope, ShiftRequestCsvDryRunError, ShiftRequestCsvHeaderError,
    ShiftRequestCsvRowErrorCode, ShiftRequestCsvRowStatus, StaffCsvDryRunError,
    StaffCsvHeaderError, StaffCsvRowErrorCode, StaffCsvRowStatus, StaffCsvSchema,
    StoreCsvDryRunError, StoreCsvHeaderError, StoreCsvRowErrorCode, StoreCsvRowStatus,
    StoreExpenseCsvDryRunError, StoreExpenseCsvHeaderError, StoreExpenseCsvRowErrorCode,
    StoreExpenseCsvRowStatus, dry_run_attendance_csv, dry_run_confirmed_shift_csv,
    dry_run_payroll_summary_csv, dry_run_settings_csv, dry_run_shift_request_csv,
    dry_run_staff_csv, dry_run_store_csv, dry_run_store_expense_csv, dry_run_wage_history_csv,
};
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

const STAFF_HEADERS: &str = "StaffId,Name,Email,Role,Phone,Status,JoinDate,Note";
const EXTENDED_STAFF_HEADERS: &str =
    "StaffId,Name,Email,Role,Phone,Status,JoinDate,Note,TransportCost,ShiftVisibility";
const STORE_HEADERS: &str = "店舗ID,店舗名,タイムゾーン,状態";
const STORE_SETTINGS_HEADERS: &str = "StoreId,Key,Value";
const GLOBAL_SETTINGS_HEADERS: &str = "Key,Value";
const SHIFT_REQUEST_HEADERS: &str =
    "RequestId,StaffId,TargetMonth,Date,PreferredStart,PreferredEnd,Note,SubmittedAt";
const CONFIRMED_SHIFT_HEADERS: &str = "StoreId,StaffId,Date,StartTime,EndTime,Status";
const ATTENDANCE_HEADERS: &str = "SourceLogId,StoreId,StaffId,LocalDate,TargetMonth,ClockInAt,ClockOutAt,BreakMinutesAuto,BreakMinutesOverride,Status,LastEditedBy,LastEditedAt,EditableBySelfUntil,Note,WorkedMinutes,NightMinutes,OvertimeMinutes,BasePay,NightPay,OvertimePay,TotalPay,ClockInViaQr,ClockOutViaQr,OvertimeMinutesOverride,TransportCost,OtherCost,ExpenseMemo";
const PAYROLL_SUMMARY_HEADERS: &str = "StoreId,StaffId,TargetMonth,TotalWorkedMinutes,TotalNightMinutes,TotalOvertimeMinutes,TotalBasePay,TotalNightPay,TotalOvertimePay,TotalPay,Locked";
const STORE_EXPENSE_HEADERS: &str =
    "SourceExpenseId,StoreId,TargetMonth,Label,Amount,Note,CreatedByEmail,CreatedAt";
const WAGE_HISTORY_HEADERS: &str =
    "WageId,StaffId,HourlyWage,EffectiveFrom,EffectiveTo,CreatedBy,CreatedAt";

#[tokio::test]
async fn wage_history_csv_dry_run_validates_and_preserves_revision_rows_without_writes() {
    let (pool, path) = test_database().await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Mika', 'staff', 'active', '2024-04-01')")
        .execute(&pool).await.unwrap();
    let input = format!(
        "{WAGE_HISTORY_HEADERS}\nW1,U1,1200.5,2024-04-01,2025-03-31,owner@example.test,2024-04-01T09:00:00Z\nW2,U1,1300,2025-04-01,,owner@example.test,2025-04-01T09:00:00Z\n"
    );

    let report = dry_run_wage_history_csv(&pool, input.as_bytes())
        .await
        .expect("valid wage history should be inspectable");
    assert_eq!(report.total_rows, 2);
    assert_eq!(report.valid_count, 2);
    assert_eq!(report.invalid_count, 0);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM wage_history")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );

    pool.close().await;
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn wage_history_csv_dry_run_reports_duplicate_and_invalid_rows_without_values() {
    let (pool, path) = test_database().await;
    sqlx::query("INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Mika', 'staff', 'active', '2024-04-01')")
        .execute(&pool).await.unwrap();
    let input = format!(
        "{WAGE_HISTORY_HEADERS}\nW1,U1,1200,2024-04-01,,owner@example.test,2024-04-01T09:00:00Z\nW1,U1,-5,not-a-date,,owner@example.test,2024-04-02T09:00:00Z\nW3,missing,1200,2024-04-03,,owner@example.test,2024-04-03T09:00:00Z\n"
    );

    let report = dry_run_wage_history_csv(&pool, input.as_bytes())
        .await
        .expect("row errors should be returned as a report");
    assert_eq!(report.total_rows, 3);
    assert_eq!(report.valid_count, 1);
    assert_eq!(report.invalid_count, 2);
    assert_eq!(report.rows[1].line_number, 3);
    assert!(!format!("{report:?}").contains("owner@example.test"));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM wage_history")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );

    pool.close().await;
    let _ = std::fs::remove_file(path);
}

async fn test_database() -> (SqlitePool, PathBuf) {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-import-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("temporary import test database should migrate");
    (pool, path)
}

async fn staff_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM staff")
        .fetch_one(pool)
        .await
        .expect("staff count should be queryable")
}

async fn store_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM stores")
        .fetch_one(pool)
        .await
        .expect("store count should be queryable")
}

async fn store_setting_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM store_settings")
        .fetch_one(pool)
        .await
        .expect("store settings count should be queryable")
}

async fn global_setting_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM global_settings")
        .fetch_one(pool)
        .await
        .expect("global settings count should be queryable")
}

async fn shift_request_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM shift_requests")
        .fetch_one(pool)
        .await
        .expect("shift request count should be queryable")
}

async fn confirmed_shift_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM confirmed_shifts")
        .fetch_one(pool)
        .await
        .expect("confirmed shift count should be queryable")
}

async fn attendance_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM attendance")
        .fetch_one(pool)
        .await
        .expect("attendance count should be queryable")
}

async fn payroll_month_lock_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM payroll_month_locks")
        .fetch_one(pool)
        .await
        .expect("payroll month lock count should be queryable")
}

async fn store_expense_count(pool: &SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM store_expenses")
        .fetch_one(pool)
        .await
        .expect("store expense count should be queryable")
}

fn valid_attendance_fields(
    source_log_id: &str,
    store_id: &str,
    staff_id: &str,
    local_date: &str,
    clock_in_at: &str,
    clock_out_at: &str,
    status: &str,
) -> Vec<String> {
    vec![
        source_log_id.to_owned(),
        store_id.to_owned(),
        staff_id.to_owned(),
        local_date.to_owned(),
        local_date[..7].to_owned(),
        clock_in_at.to_owned(),
        clock_out_at.to_owned(),
        "45".to_owned(),
        "".to_owned(),
        status.to_owned(),
        "admin@example.test".to_owned(),
        "2026-11-01T09:00:00Z".to_owned(),
        "2026-11-01T10:00:00Z".to_owned(),
        "shift note".to_owned(),
        "435".to_owned(),
        "120".to_owned(),
        "30".to_owned(),
        "5000".to_owned(),
        "400".to_owned(),
        "300".to_owned(),
        "5700".to_owned(),
        "yes".to_owned(),
        "no".to_owned(),
        "30".to_owned(),
        "500.25".to_owned(),
        "250".to_owned(),
        "taxi receipt".to_owned(),
    ]
}

fn attendance_csv_row(fields: &[String]) -> String {
    csv_record(&fields.iter().map(String::as_str).collect::<Vec<_>>())
}

fn valid_payroll_summary_fields(
    store_id: &str,
    staff_id: &str,
    target_month: &str,
    locked: &str,
) -> Vec<String> {
    vec![
        store_id.to_owned(),
        staff_id.to_owned(),
        target_month.to_owned(),
        "435".to_owned(),
        "120".to_owned(),
        "30".to_owned(),
        "5000".to_owned(),
        "400".to_owned(),
        "300".to_owned(),
        "5700".to_owned(),
        locked.to_owned(),
    ]
}

fn payroll_summary_csv_row(fields: &[String]) -> String {
    csv_record(&fields.iter().map(String::as_str).collect::<Vec<_>>())
}

fn valid_store_expense_fields(fields: [&str; 8]) -> Vec<String> {
    fields.into_iter().map(str::to_owned).collect()
}

fn store_expense_csv_row(fields: &[String]) -> String {
    csv_record(&fields.iter().map(String::as_str).collect::<Vec<_>>())
}

async fn insert_shift_test_staff(pool: &SqlitePool, staff_id: &str) {
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, ?, 'staff', 'active', '2024-01-01')",
    )
    .bind(staff_id)
    .bind(format!("{staff_id} Name"))
    .execute(pool)
    .await
    .expect("shift request test staff should insert");
}

async fn insert_confirmed_shift_test_store(pool: &SqlitePool, store_id: &str) {
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES (?, ?, 'Asia/Tokyo', 'active')",
    )
    .bind(store_id)
    .bind(format!("{store_id} Shop"))
    .execute(pool)
    .await
    .expect("confirmed shift test store should insert");
}

async fn add_confirmed_shift_test_membership(pool: &SqlitePool, staff_id: &str, store_id: &str) {
    sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES (?, ?)")
        .bind(staff_id)
        .bind(store_id)
        .execute(pool)
        .await
        .expect("confirmed shift test membership should insert");
}

async fn insert_confirmed_shift_test_row(
    pool: &SqlitePool,
    shift_id: &str,
    store_id: &str,
    staff_id: &str,
    date: &str,
    status: &str,
) {
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES (?, ?, ?, ?, '09:00', '17:00', ?)",
    )
    .bind(shift_id)
    .bind(store_id)
    .bind(staff_id)
    .bind(date)
    .bind(status)
    .execute(pool)
    .await
    .expect("existing confirmed shift should insert");
}

fn shift_request_csv_row(fields: &[&str]) -> String {
    csv_record(fields)
}

fn csv_record(fields: &[&str]) -> String {
    let cells = fields
        .iter()
        .map(|field| format!("\"{}\"", field.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(",");
    format!("{cells}\r\n")
}

async fn remove_test_database(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
}

#[tokio::test]
async fn staff_csv_dry_run_reports_valid_duplicate_and_invalid_rows_without_writes() {
    let (pool, path) = test_database().await;
    let input = format!(
        "{STAFF_HEADERS}\r\nU1,Valid Staff,u1@example.test,staff,09000000000,active,2024-01-01,first\r\nU1,Repeated Staff,,staff,,active,2024-01-02,second\r\nU2,Invalid Role,,manager,,active,2024-01-03,third\r\n"
    );
    let before = staff_count(&pool).await;

    let report = dry_run_staff_csv(&pool, input.as_bytes())
        .await
        .expect("valid, duplicate, and invalid rows should produce a report");

    assert_eq!(report.schema, StaffCsvSchema::Legacy);
    assert_eq!(report.total_rows, 3);
    assert_eq!(
        (
            report.valid_count,
            report.duplicate_count,
            report.invalid_count
        ),
        (1, 1, 1)
    );
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, StaffCsvRowStatus::Valid);
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(report.rows[1].status, StaffCsvRowStatus::Duplicate);
    assert_eq!(
        report.rows[1].errors,
        vec![StaffCsvRowErrorCode::DuplicateStaffId]
    );
    assert_eq!(report.rows[2].line_number, 4);
    assert_eq!(report.rows[2].status, StaffCsvRowStatus::Invalid);
    assert_eq!(
        report.rows[2].errors,
        vec![StaffCsvRowErrorCode::InvalidRole]
    );
    assert_eq!(staff_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_csv_dry_run_accepts_the_legacy_optional_column_extension_and_bom() {
    let (pool, path) = test_database().await;
    let input = format!(
        "\u{feff}{EXTENDED_STAFF_HEADERS}\r\nE1,\"Name, One\",,staff,,active,2024-01-01,\"first line\nsecond line\",500.5,admin_only\r\nE2,Second Staff,,staff,,active,2024-01-02,note,,\r\n"
    );
    let before = staff_count(&pool).await;

    let report = dry_run_staff_csv(&pool, input.as_bytes())
        .await
        .expect("the extended legacy schema should be recognized");

    assert_eq!(report.schema, StaffCsvSchema::Extended);
    assert_eq!(report.total_rows, 2);
    assert_eq!(report.valid_count, 2);
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, StaffCsvRowStatus::Valid);
    assert_eq!(report.rows[1].line_number, 4);
    assert_eq!(report.rows[1].status, StaffCsvRowStatus::Valid);
    assert_eq!(staff_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_csv_dry_run_rejects_unknown_duplicate_and_misordered_headers_with_line_numbers() {
    let (pool, path) = test_database().await;
    let before = staff_count(&pool).await;
    let unknown =
        format!("{STAFF_HEADERS},Unexpected\r\nU1,Staff,,staff,,active,2024-01-01,note,extra\r\n");
    assert_eq!(
        dry_run_staff_csv(&pool, unknown.as_bytes()).await,
        Err(StaffCsvDryRunError::Header {
            line_number: 1,
            error: StaffCsvHeaderError::UnknownColumn("Unexpected".to_owned())
        })
    );

    let duplicate = format!("{STAFF_HEADERS},Note\r\n");
    assert_eq!(
        dry_run_staff_csv(&pool, duplicate.as_bytes()).await,
        Err(StaffCsvDryRunError::Header {
            line_number: 1,
            error: StaffCsvHeaderError::DuplicateColumn("Note".to_owned())
        })
    );

    let misordered = "Name,StaffId,Email,Role,Phone,Status,JoinDate,Note\r\nStaff,U1,,staff,,active,2024-01-01,note\r\n";
    assert_eq!(
        dry_run_staff_csv(&pool, misordered.as_bytes()).await,
        Err(StaffCsvDryRunError::Header {
            line_number: 1,
            error: StaffCsvHeaderError::UnsupportedOrder
        })
    );
    assert_eq!(staff_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_csv_dry_run_marks_blank_ids_and_invalid_extended_values_as_row_errors() {
    let (pool, path) = test_database().await;
    let input = format!(
        "{EXTENDED_STAFF_HEADERS}\r\n,No ID,,staff,,active,2024-01-01,,0,\r\nE2,Invalid Cost,,staff,,active,2024-01-01,,NaN,admin_only\r\nE3,Invalid Visibility,,staff,,active,2024-01-01,,100,public\r\nE4,Valid Extended,,staff,,active,2024-01-01,,,\r\n"
    );
    let before = staff_count(&pool).await;

    let report = dry_run_staff_csv(&pool, input.as_bytes())
        .await
        .expect("row-level errors should not abort other-row validation");

    assert_eq!(
        (
            report.valid_count,
            report.duplicate_count,
            report.invalid_count
        ),
        (1, 0, 3)
    );
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![StaffCsvRowErrorCode::BlankStaffId]
    );
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(
        report.rows[1].errors,
        vec![StaffCsvRowErrorCode::InvalidTransportCost]
    );
    assert_eq!(report.rows[2].line_number, 4);
    assert_eq!(
        report.rows[2].errors,
        vec![StaffCsvRowErrorCode::InvalidShiftVisibility]
    );
    assert_eq!(report.rows[3].line_number, 5);
    assert_eq!(report.rows[3].status, StaffCsvRowStatus::Valid);
    assert_eq!(staff_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_csv_dry_run_detects_database_id_and_case_insensitive_email_duplicates() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('EXISTING', 'Existing Staff', 'repeat@example.test', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("existing staff should be inserted");
    let before = staff_count(&pool).await;
    let input = format!(
        "{STAFF_HEADERS}\r\nEXISTING,Same ID,,staff,,active,2024-01-02,id\r\nNEW,Same Email,Repeat@Example.Test,staff,,active,2024-01-02,email\r\n"
    );

    let report = dry_run_staff_csv(&pool, input.as_bytes())
        .await
        .expect("existing identifiers should be classified as duplicates");

    assert_eq!(
        (
            report.valid_count,
            report.duplicate_count,
            report.invalid_count
        ),
        (0, 2, 0)
    );
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![StaffCsvRowErrorCode::DuplicateStaffId]
    );
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(
        report.rows[1].errors,
        vec![StaffCsvRowErrorCode::DuplicateEmail]
    );
    assert_eq!(staff_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_csv_dry_run_rejects_empty_and_malformed_files_without_writes() {
    let (pool, path) = test_database().await;
    let before = staff_count(&pool).await;
    assert_eq!(
        dry_run_staff_csv(&pool, b"").await,
        Err(StaffCsvDryRunError::EmptyFile)
    );
    let mut malformed = format!("{STAFF_HEADERS}\r\nU1,").into_bytes();
    malformed.push(0xff);
    malformed.extend_from_slice(b",,staff,,active,2024-01-01,note\r\n");
    assert!(matches!(
        dry_run_staff_csv(&pool, &malformed).await,
        Err(StaffCsvDryRunError::MalformedCsv { line_number: 2 })
    ));
    assert_eq!(staff_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn staff_csv_dry_run_reports_database_failure_without_writing() {
    let (pool, path) = test_database().await;
    pool.close().await;

    assert_eq!(
        dry_run_staff_csv(&pool, format!("{STAFF_HEADERS}\n").as_bytes()).await,
        Err(StaffCsvDryRunError::Database)
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn store_csv_dry_run_accepts_export_schema_and_does_not_write() {
    let (pool, path) = test_database().await;
    let input = format!("\u{feff}{STORE_HEADERS}\r\nS1,\"North, Main\",Asia/Tokyo,active\r\n");
    let before = store_count(&pool).await;

    let report = dry_run_store_csv(&pool, input.as_bytes())
        .await
        .expect("one valid store row should produce a dry-run report");

    assert_eq!(report.total_rows, 1);
    assert_eq!((report.valid_count, report.invalid_count), (1, 0));
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, StoreCsvRowStatus::Valid);
    assert!(report.rows[0].errors.is_empty());
    assert_eq!(store_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_csv_dry_run_marks_existing_and_prior_csv_id_or_name_duplicates_invalid() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('EXISTING', 'Central Shop', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("existing store should be inserted");
    let before = store_count(&pool).await;
    let input = format!(
        "{STORE_HEADERS}\r\nEXISTING,New Place,Asia/Tokyo,active\r\nS1,New Place,Asia/Tokyo,active\r\nEXISTING,Other Place,Asia/Tokyo,active\r\nS2,CENTRAL SHOP,Asia/Tokyo,inactive\r\n"
    );

    let report = dry_run_store_csv(&pool, input.as_bytes())
        .await
        .expect("duplicate identifiers should be row errors");

    assert_eq!(report.total_rows, 4);
    assert_eq!((report.valid_count, report.invalid_count), (0, 4));
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![StoreCsvRowErrorCode::DuplicateStoreId]
    );
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(
        report.rows[1].errors,
        vec![StoreCsvRowErrorCode::DuplicateStoreName]
    );
    assert_eq!(report.rows[2].line_number, 4);
    assert_eq!(
        report.rows[2].errors,
        vec![StoreCsvRowErrorCode::DuplicateStoreId]
    );
    assert_eq!(report.rows[3].line_number, 5);
    assert_eq!(
        report.rows[3].errors,
        vec![StoreCsvRowErrorCode::DuplicateStoreName]
    );
    assert!(
        report
            .rows
            .iter()
            .all(|row| row.status == StoreCsvRowStatus::Invalid)
    );
    assert_eq!(store_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_csv_dry_run_rejects_unknown_header_columns() {
    let (pool, path) = test_database().await;
    let input = format!("{STORE_HEADERS},SecretSetting\r\nS1,Shop,Asia/Tokyo,active,x\r\n");
    let before = store_count(&pool).await;

    assert_eq!(
        dry_run_store_csv(&pool, input.as_bytes()).await,
        Err(StoreCsvDryRunError::Header {
            line_number: 1,
            error: StoreCsvHeaderError::UnknownColumn("SecretSetting".to_owned())
        })
    );
    assert_eq!(store_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_csv_dry_run_rejects_duplicate_missing_and_misordered_headers() {
    let (pool, path) = test_database().await;
    let before = store_count(&pool).await;
    let duplicate = format!("{STORE_HEADERS},状態\r\n");
    assert_eq!(
        dry_run_store_csv(&pool, duplicate.as_bytes()).await,
        Err(StoreCsvDryRunError::Header {
            line_number: 1,
            error: StoreCsvHeaderError::DuplicateColumn("状態".to_owned())
        })
    );

    let missing = "店舗ID,店舗名,タイムゾーン\r\n";
    assert_eq!(
        dry_run_store_csv(&pool, missing.as_bytes()).await,
        Err(StoreCsvDryRunError::Header {
            line_number: 1,
            error: StoreCsvHeaderError::MissingColumn("状態".to_owned())
        })
    );

    let misordered = "店舗名,店舗ID,タイムゾーン,状態\r\nShop,S1,Asia/Tokyo,active\r\n";
    assert_eq!(
        dry_run_store_csv(&pool, misordered.as_bytes()).await,
        Err(StoreCsvDryRunError::Header {
            line_number: 1,
            error: StoreCsvHeaderError::UnsupportedOrder
        })
    );
    assert_eq!(store_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_csv_dry_run_reports_invalid_store_fields_and_physical_source_lines() {
    let (pool, path) = test_database().await;
    let input = format!(
        "{STORE_HEADERS}\r\n,No ID,Asia/Tokyo,active\r\nS1,Unknown Status,Asia/Tokyo,paused\r\nS2,Bad Timezone,Local/Unknown,active\r\nS3,,Asia/Tokyo,active\r\nS4,\"Invalid\nName\",Asia/Tokyo,active\r\nS5,Valid After Newline,Asia/Tokyo,active\r\n"
    );
    let before = store_count(&pool).await;

    let report = dry_run_store_csv(&pool, input.as_bytes())
        .await
        .expect("invalid rows should not prevent other-row validation");

    assert_eq!(report.total_rows, 6);
    assert_eq!((report.valid_count, report.invalid_count), (1, 5));
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![StoreCsvRowErrorCode::BlankStoreId]
    );
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(
        report.rows[1].errors,
        vec![StoreCsvRowErrorCode::InvalidStoreStatus]
    );
    assert_eq!(report.rows[2].line_number, 4);
    assert_eq!(
        report.rows[2].errors,
        vec![StoreCsvRowErrorCode::InvalidStoreTimezone]
    );
    assert_eq!(report.rows[3].line_number, 5);
    assert_eq!(
        report.rows[3].errors,
        vec![StoreCsvRowErrorCode::BlankStoreName]
    );
    assert_eq!(report.rows[4].line_number, 6);
    assert_eq!(
        report.rows[4].errors,
        vec![StoreCsvRowErrorCode::InvalidStoreName]
    );
    assert_eq!(report.rows[5].line_number, 8);
    assert_eq!(report.rows[5].status, StoreCsvRowStatus::Valid);
    assert_eq!(store_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_csv_dry_run_rejects_invalid_ids_and_column_counts_with_lines() {
    let (pool, path) = test_database().await;
    let long_id = "S".repeat(65);
    let input = format!(
        "{STORE_HEADERS}\r\n S1,Whitespace ID,Asia/Tokyo,active\r\n{long_id},Long ID,Asia/Tokyo,active\r\nS3,Wrong Columns,Asia/Tokyo,active,extra\r\n"
    );
    let before = store_count(&pool).await;

    let report = dry_run_store_csv(&pool, input.as_bytes())
        .await
        .expect("bad IDs and field counts should be reported by row");

    assert_eq!((report.valid_count, report.invalid_count), (0, 3));
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![StoreCsvRowErrorCode::InvalidStoreId]
    );
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(
        report.rows[1].errors,
        vec![StoreCsvRowErrorCode::InvalidStoreId]
    );
    assert_eq!(report.rows[2].line_number, 4);
    assert_eq!(
        report.rows[2].errors,
        vec![StoreCsvRowErrorCode::InvalidColumnCount]
    );
    assert_eq!(store_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_csv_dry_run_reports_database_failure_without_writing() {
    let (pool, path) = test_database().await;
    pool.close().await;

    assert_eq!(
        dry_run_store_csv(&pool, format!("{STORE_HEADERS}\n").as_bytes()).await,
        Err(StoreCsvDryRunError::Database)
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn settings_csv_dry_run_accepts_store_timezone_and_shift_setting_without_writes() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Central Shop', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    let before = (
        store_count(&pool).await,
        store_setting_count(&pool).await,
        global_setting_count(&pool).await,
    );
    let input = format!(
        "{STORE_SETTINGS_HEADERS}\r\nS1,timezone,Asia/Tokyo\r\nS1,defaultShiftStart,09:00\r\n"
    );

    let report = dry_run_settings_csv(&pool, input.as_bytes())
        .await
        .expect("known store settings should validate");

    assert_eq!(report.scope, SettingsCsvScope::Store);
    assert_eq!(report.total_rows, 2);
    assert_eq!((report.valid_count, report.invalid_count), (2, 0));
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, SettingsCsvRowStatus::Valid);
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(report.rows[1].status, SettingsCsvRowStatus::Valid);
    assert_eq!(
        (
            store_count(&pool).await,
            store_setting_count(&pool).await,
            global_setting_count(&pool).await,
        ),
        before
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn settings_csv_dry_run_reports_unknown_store_key_timezone_and_bad_time_by_line() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Central Shop', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    let before = (
        store_count(&pool).await,
        store_setting_count(&pool).await,
        global_setting_count(&pool).await,
    );
    let input = format!(
        "{STORE_SETTINGS_HEADERS}\r\nS1,timezone,Unknown/Zone\r\nS1,customSetting,value\r\nUNKNOWN,defaultShiftStart,09:00\r\nS1,defaultShiftStart,25:00\r\n"
    );

    let report = dry_run_settings_csv(&pool, input.as_bytes())
        .await
        .expect("invalid settings should be row errors");

    assert_eq!(report.scope, SettingsCsvScope::Store);
    assert_eq!((report.valid_count, report.invalid_count), (0, 4));
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![SettingsCsvRowErrorCode::InvalidTimezone]
    );
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(
        report.rows[1].errors,
        vec![SettingsCsvRowErrorCode::UnknownSettingKey]
    );
    assert_eq!(report.rows[2].line_number, 4);
    assert_eq!(
        report.rows[2].errors,
        vec![SettingsCsvRowErrorCode::UnknownStore]
    );
    assert_eq!(report.rows[3].line_number, 5);
    assert_eq!(
        report.rows[3].errors,
        vec![SettingsCsvRowErrorCode::InvalidSettingValue]
    );
    assert_eq!(
        (
            store_count(&pool).await,
            store_setting_count(&pool).await,
            global_setting_count(&pool).await,
        ),
        before
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn settings_csv_dry_run_validates_global_values_and_rejects_unknown_keys() {
    let (pool, path) = test_database().await;
    let before = (
        store_count(&pool).await,
        store_setting_count(&pool).await,
        global_setting_count(&pool).await,
    );
    let mut input = format!("{GLOBAL_SETTINGS_HEADERS}\r\n");
    for (key, value) in [
        ("shiftRequestDeadlineDay", "25"),
        (
            "payrollNightSettings",
            r#"{"nightShiftStartMinute":1320,"nightShiftEndMinute":300,"nightShiftRate":1.25}"#,
        ),
        (
            "payrollBreakSettings",
            r#"{"autoBreakEnabled":false,"breakRule1ThresholdHours":6,"breakRule1Minutes":45,"breakRule2ThresholdHours":8,"breakRule2Minutes":60}"#,
        ),
        ("payrollOvertimeSettings", r#"{"overtimeRate":1.25}"#),
        ("selfEditWindowMinutes", r#"{"selfEditWindowMinutes":60}"#),
        ("passcodeLoginEnabled", r#"{"enabled":true}"#),
        ("googleLoginEnabled", r#"{"enabled":true}"#),
        ("unrecognizedSetting", "value"),
        ("shiftRequestDeadlineDay", "32"),
        ("payrollNightSettings", ""),
    ] {
        input.push_str(&csv_record(&[key, value]));
    }

    let report = dry_run_settings_csv(&pool, input.as_bytes())
        .await
        .expect("known and unknown global keys should be reported");

    assert_eq!(report.scope, SettingsCsvScope::Global);
    assert_eq!(report.total_rows, 10);
    assert_eq!((report.valid_count, report.invalid_count), (7, 3));
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, SettingsCsvRowStatus::Valid);
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(report.rows[1].status, SettingsCsvRowStatus::Valid);
    assert_eq!(report.rows[7].line_number, 9);
    assert_eq!(
        report.rows[7].errors,
        vec![SettingsCsvRowErrorCode::UnknownSettingKey]
    );
    assert_eq!(report.rows[8].line_number, 10);
    assert_eq!(
        report.rows[8].errors,
        vec![SettingsCsvRowErrorCode::InvalidSettingValue]
    );
    assert_eq!(report.rows[9].line_number, 11);
    assert_eq!(
        report.rows[9].errors,
        vec![SettingsCsvRowErrorCode::BlankSettingValue]
    );
    assert_eq!(
        (
            store_count(&pool).await,
            store_setting_count(&pool).await,
            global_setting_count(&pool).await,
        ),
        before
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn settings_csv_dry_run_rejects_duplicate_headers_and_duplicate_setting_rows() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Central Shop', 'Asia/Tokyo', 'active')",
    )
    .execute(&pool)
    .await
    .expect("store should be inserted");
    let before = (
        store_count(&pool).await,
        store_setting_count(&pool).await,
        global_setting_count(&pool).await,
    );

    let duplicate_header = "StoreId,Key,Key\r\nS1,defaultShiftStart,09:00\r\n";
    assert_eq!(
        dry_run_settings_csv(&pool, duplicate_header.as_bytes()).await,
        Err(SettingsCsvDryRunError::Header {
            line_number: 1,
            error: SettingsCsvHeaderError::DuplicateColumn("Key".to_owned())
        })
    );

    let unknown_column = "StoreId,Key,Value,PrivateToken\r\n";
    assert_eq!(
        dry_run_settings_csv(&pool, unknown_column.as_bytes()).await,
        Err(SettingsCsvDryRunError::Header {
            line_number: 1,
            error: SettingsCsvHeaderError::UnknownColumn("PrivateToken".to_owned())
        })
    );

    let duplicate_rows = concat!(
        "StoreId,Key,Value\r\n",
        "S1,defaultShiftStart,09:00\r\n",
        "S1,defaultShiftStart,10:00\r\n"
    );
    let report = dry_run_settings_csv(&pool, duplicate_rows.as_bytes())
        .await
        .expect("duplicate setting rows should produce a report");
    assert_eq!((report.valid_count, report.invalid_count), (1, 1));
    assert_eq!(report.rows[0].status, SettingsCsvRowStatus::Valid);
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(
        report.rows[1].errors,
        vec![SettingsCsvRowErrorCode::DuplicateSettingKey]
    );
    assert_eq!(
        (
            store_count(&pool).await,
            store_setting_count(&pool).await,
            global_setting_count(&pool).await,
        ),
        before
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn settings_csv_dry_run_reports_database_failure_without_writing() {
    let (pool, path) = test_database().await;
    pool.close().await;

    assert_eq!(
        dry_run_settings_csv(&pool, b"StoreId,Key,Value\n").await,
        Err(SettingsCsvDryRunError::Database)
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn shift_request_csv_dry_run_accepts_global_requests_and_never_writes() {
    let (pool, path) = test_database().await;
    insert_shift_test_staff(&pool, "U1").await;
    insert_shift_test_staff(&pool, "U2").await;
    let before = shift_request_count(&pool).await;
    let input = format!(
        "\u{feff}{SHIFT_REQUEST_HEADERS}\r\n{}{}",
        shift_request_csv_row(&[
            "R1",
            "U1",
            "2026-11",
            "2026-11-03",
            "09:00",
            "17:00",
            "月初希望",
            "2026-10-01 09:00:00",
        ]),
        shift_request_csv_row(&[
            "R2",
            "U2",
            "2026-11",
            "2026-11-04",
            "",
            "",
            "終日不可",
            "2026-10-02 10:00:00",
        ])
    );

    let result = dry_run_shift_request_csv(&pool, input.as_bytes()).await;
    assert!(
        result.is_ok(),
        "valid global shift requests should dry-run: {result:?}"
    );
    let report = result.expect("valid global shift requests should dry-run");

    assert_eq!(report.total_rows, 2);
    assert_eq!(report.valid_count, 2);
    assert_eq!(report.invalid_count, 0);
    assert_eq!(report.rows.len(), 2);
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, ShiftRequestCsvRowStatus::Valid);
    assert!(report.rows[0].errors.is_empty());
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(report.rows[1].status, ShiftRequestCsvRowStatus::Valid);
    assert!(report.rows[1].errors.is_empty());
    assert_eq!(shift_request_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_csv_dry_run_rejects_store_id_and_invalid_headers_at_line_one() {
    let (pool, path) = test_database().await;
    let with_store = format!("{SHIFT_REQUEST_HEADERS},store_id\n");
    assert_eq!(
        dry_run_shift_request_csv(&pool, with_store.as_bytes()).await,
        Err(ShiftRequestCsvDryRunError::Header {
            line_number: 1,
            error: ShiftRequestCsvHeaderError::UnknownColumn("store_id".to_owned()),
        })
    );

    let duplicate = format!("{SHIFT_REQUEST_HEADERS}\n").replace("StaffId", "RequestId");
    assert_eq!(
        dry_run_shift_request_csv(&pool, duplicate.as_bytes()).await,
        Err(ShiftRequestCsvDryRunError::Header {
            line_number: 1,
            error: ShiftRequestCsvHeaderError::DuplicateColumn("RequestId".to_owned()),
        })
    );

    let missing = SHIFT_REQUEST_HEADERS
        .split(',')
        .filter(|header| *header != "SubmittedAt")
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        dry_run_shift_request_csv(&pool, format!("{missing}\n").as_bytes()).await,
        Err(ShiftRequestCsvDryRunError::Header {
            line_number: 1,
            error: ShiftRequestCsvHeaderError::MissingColumn("SubmittedAt".to_owned()),
        })
    );

    let reordered =
        "TargetMonth,StaffId,RequestId,Date,PreferredStart,PreferredEnd,Note,SubmittedAt\n";
    assert_eq!(
        dry_run_shift_request_csv(&pool, reordered.as_bytes()).await,
        Err(ShiftRequestCsvDryRunError::Header {
            line_number: 1,
            error: ShiftRequestCsvHeaderError::UnsupportedOrder,
        })
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_csv_dry_run_reports_invalid_references_dates_times_and_required_fields() {
    let (pool, path) = test_database().await;
    insert_shift_test_staff(&pool, "U1").await;
    let before = shift_request_count(&pool).await;
    let mut input = format!("{SHIFT_REQUEST_HEADERS}\n");
    let cases: [(&[&str], ShiftRequestCsvRowErrorCode); 12] = [
        (
            &[
                "R1",
                "U-UNKNOWN",
                "2026-11",
                "2026-11-01",
                "",
                "",
                "",
                "sent",
            ],
            ShiftRequestCsvRowErrorCode::UnknownStaff,
        ),
        (
            &["R2", "U1", "2026-13", "2026-11-02", "", "", "", "sent"],
            ShiftRequestCsvRowErrorCode::InvalidTargetMonth,
        ),
        (
            &["R3", "U1", "2026-11", "2026-11-31", "", "", "", "sent"],
            ShiftRequestCsvRowErrorCode::InvalidRequestDate,
        ),
        (
            &["R4", "U1", "2026-11", "2026-10-31", "", "", "", "sent"],
            ShiftRequestCsvRowErrorCode::RequestDateOutsideTargetMonth,
        ),
        (
            &["R5", "U1", "2026-11", "2026-11-05", "24:00", "", "", "sent"],
            ShiftRequestCsvRowErrorCode::InvalidPreferredStart,
        ),
        (
            &["R6", "U1", "2026-11", "2026-11-06", "", "09:75", "", "sent"],
            ShiftRequestCsvRowErrorCode::InvalidPreferredEnd,
        ),
        (
            &["", "U1", "2026-11", "2026-11-07", "", "", "", "sent"],
            ShiftRequestCsvRowErrorCode::BlankRequestId,
        ),
        (
            &["R8", "U1", "2026-11", "2026-11-08", "", "", "", ""],
            ShiftRequestCsvRowErrorCode::BlankSubmittedAt,
        ),
        (
            &["R9", "U1", "2026-11", "2026-11-09", "", "", ""],
            ShiftRequestCsvRowErrorCode::InvalidColumnCount,
        ),
        (
            &["R10", "U1", "2026-11", "2026-11-10", "😃a1", "", "", "sent"],
            ShiftRequestCsvRowErrorCode::InvalidPreferredStart,
        ),
        (
            &[
                "R11",
                "U1",
                "2026-11",
                "2026-11-11",
                "",
                "",
                "",
                "sent",
                "extra",
            ],
            ShiftRequestCsvRowErrorCode::InvalidColumnCount,
        ),
        (
            &["", "", "", "", "", "", "", ""],
            ShiftRequestCsvRowErrorCode::EmptyRow,
        ),
    ];
    for (fields, _) in &cases {
        input.push_str(&shift_request_csv_row(fields));
    }
    let report = dry_run_shift_request_csv(&pool, input.as_bytes())
        .await
        .expect("invalid rows should produce a report instead of failing the file");

    assert_eq!(report.total_rows, cases.len());
    assert_eq!(report.valid_count, 0);
    assert_eq!(report.invalid_count, cases.len());
    for (index, (_, expected_error)) in cases.iter().enumerate() {
        let row = &report.rows[index];
        assert_eq!(row.line_number, index as u64 + 2);
        assert_eq!(row.status, ShiftRequestCsvRowStatus::Invalid);
        assert!(
            row.errors.contains(expected_error),
            "row {} errors: {:?}",
            row.line_number,
            row.errors
        );
    }
    assert_eq!(shift_request_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_csv_dry_run_detects_database_and_prior_csv_duplicates() {
    let (pool, path) = test_database().await;
    insert_shift_test_staff(&pool, "U1").await;
    insert_shift_test_staff(&pool, "U2").await;
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at) VALUES ('R-DB', 'U1', '2026-11', '2026-11-02', '09:00', '17:00', '', '2026-10-01 09:00:00')",
    )
    .execute(&pool)
    .await
    .expect("existing shift request should insert");
    let before = shift_request_count(&pool).await;
    let mut input = format!("{SHIFT_REQUEST_HEADERS}\n");
    for fields in [
        ["R-DB", "U2", "2026-11", "2026-11-10", "", "", "", "sent"],
        ["R-DATE", "U1", "2026-11", "2026-11-02", "", "", "", "sent"],
        ["R-FILE", "U2", "2026-11", "2026-11-11", "", "", "", "sent"],
        ["R-FILE", "U1", "2026-11", "2026-11-12", "", "", "", "sent"],
        [
            "R-DATE-FILE",
            "U2",
            "2026-11",
            "2026-11-11",
            "",
            "",
            "",
            "sent",
        ],
    ] {
        input.push_str(&shift_request_csv_row(&fields));
    }

    let report = dry_run_shift_request_csv(&pool, input.as_bytes())
        .await
        .expect("duplicate rows should be reported");

    assert_eq!(report.valid_count, 1);
    assert_eq!(report.invalid_count, 4);
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![ShiftRequestCsvRowErrorCode::DuplicateRequestId]
    );
    assert_eq!(
        report.rows[1].errors,
        vec![ShiftRequestCsvRowErrorCode::DuplicateStaffDate]
    );
    assert_eq!(report.rows[2].status, ShiftRequestCsvRowStatus::Valid);
    assert_eq!(
        report.rows[3].errors,
        vec![ShiftRequestCsvRowErrorCode::DuplicateRequestId]
    );
    assert_eq!(
        report.rows[4].errors,
        vec![ShiftRequestCsvRowErrorCode::DuplicateStaffDate]
    );
    assert_eq!(shift_request_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_csv_dry_run_reports_empty_malformed_and_physical_line_numbers() {
    let (pool, path) = test_database().await;
    assert_eq!(
        dry_run_shift_request_csv(&pool, b"").await,
        Err(ShiftRequestCsvDryRunError::EmptyFile)
    );
    let before = shift_request_count(&pool).await;
    let mut malformed = format!("{SHIFT_REQUEST_HEADERS}\r\nR1,").into_bytes();
    malformed.push(0xff);
    malformed.extend_from_slice(b",2026-11,2026-11-03,,,note,sent\r\n");
    assert_eq!(
        dry_run_shift_request_csv(&pool, &malformed).await,
        Err(ShiftRequestCsvDryRunError::MalformedCsv { line_number: 2 })
    );

    insert_shift_test_staff(&pool, "U1").await;
    let input = format!(
        "{SHIFT_REQUEST_HEADERS}\r\n{}{}",
        shift_request_csv_row(&[
            "R-MULTI",
            "U1",
            "2026-11",
            "2026-11-03",
            "",
            "",
            "first line\nsecond line",
            "sent",
        ]),
        shift_request_csv_row(&[
            "R-NEXT",
            "U1",
            "2026-11",
            "2026-11-04",
            "",
            "",
            "next physical record",
            "sent",
        ])
    );
    let report = dry_run_shift_request_csv(&pool, input.as_bytes())
        .await
        .expect("quoted multiline notes should parse");
    assert_eq!(report.valid_count, 2);
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[1].line_number, 4);
    assert_eq!(shift_request_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_csv_dry_run_accepts_lf_and_cr_record_endings() {
    let (pool, path) = test_database().await;
    insert_shift_test_staff(&pool, "U1").await;

    for (index, line_ending) in ["\n", "\r"].into_iter().enumerate() {
        let mut input = format!("{SHIFT_REQUEST_HEADERS}{line_ending}");
        input.push_str(
            &shift_request_csv_row(&[
                if index == 0 { "R-LF" } else { "R-CR" },
                "U1",
                "2026-11",
                if index == 0 {
                    "2026-11-05"
                } else {
                    "2026-11-06"
                },
                "09:00",
                "17:00",
                "line ending",
                "sent",
            ])
            .replace("\r\n", line_ending),
        );

        let report = dry_run_shift_request_csv(&pool, input.as_bytes())
            .await
            .expect("LF and CR line endings should parse");
        assert_eq!(report.valid_count, 1);
        assert_eq!(report.rows[0].line_number, 2);
    }

    assert_eq!(shift_request_count(&pool).await, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_request_csv_dry_run_reports_database_failures() {
    let (pool, path) = test_database().await;
    pool.close().await;
    assert_eq!(
        dry_run_shift_request_csv(&pool, format!("{SHIFT_REQUEST_HEADERS}\n").as_bytes()).await,
        Err(ShiftRequestCsvDryRunError::Database)
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_accepts_store_scoped_rows_and_cancelled_history() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_confirmed_shift_test_store(&pool, "S2").await;
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S2").await;
    let before = confirmed_shift_count(&pool).await;
    let input = format!(
        "\u{feff}{CONFIRMED_SHIFT_HEADERS}\r\n{}{}{}",
        csv_record(&["S1", "U1", "2026-11-01", "09:00", "17:00", "confirmed",]),
        csv_record(&["S2", "U1", "2026-11-01", "17:00", "20:00", "confirmed",]),
        csv_record(&["S1", "U1", "2026-11-02", "09:00", "17:00", "cancelled",])
    );

    let result = dry_run_confirmed_shift_csv(&pool, input.as_bytes()).await;
    assert!(
        result.is_ok(),
        "valid store-scoped rows should dry-run: {result:?}"
    );
    let report = result.expect("valid store-scoped rows should dry-run");

    assert_eq!(report.total_rows, 3);
    assert_eq!(report.valid_count, 3);
    assert_eq!(report.invalid_count, 0);
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, ConfirmedShiftCsvRowStatus::Valid);
    assert_eq!(report.rows[1].status, ConfirmedShiftCsvRowStatus::Valid);
    assert_eq!(report.rows[2].status, ConfirmedShiftCsvRowStatus::Valid);
    assert_eq!(confirmed_shift_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_rejects_cross_store_overlap_across_timezones() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_confirmed_shift_test_store(&pool, "S2").await;
    sqlx::query("UPDATE stores SET timezone = 'America/Los_Angeles' WHERE store_id = 'S2'")
        .execute(&pool)
        .await
        .expect("second store timezone should update");
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S2").await;
    let before = confirmed_shift_count(&pool).await;
    let input = format!(
        "{CONFIRMED_SHIFT_HEADERS}\n{}{}",
        csv_record(&["S1", "U1", "2025-03-02", "09:00", "12:00", "confirmed"]),
        csv_record(&["S2", "U1", "2025-03-01", "16:00", "19:00", "confirmed"])
    );

    let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
        .await
        .expect("cross-store overlap should be reported per row");

    assert_eq!(report.total_rows, 2);
    assert_eq!(report.valid_count, 0);
    assert_eq!(report.invalid_count, 2);
    assert_eq!(report.rows[0].status, ConfirmedShiftCsvRowStatus::Invalid);
    assert_eq!(report.rows[1].status, ConfirmedShiftCsvRowStatus::Invalid);
    assert_eq!(
        report.rows[0].errors,
        vec![ConfirmedShiftCsvRowErrorCode::OverlappingStaffShift]
    );
    assert_eq!(
        report.rows[1].errors,
        vec![ConfirmedShiftCsvRowErrorCode::OverlappingStaffShift]
    );
    assert_eq!(confirmed_shift_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_rejects_zero_length_interval_without_writes() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    let before = confirmed_shift_count(&pool).await;
    let input = format!(
        "{CONFIRMED_SHIFT_HEADERS}\n{}",
        csv_record(&["S1", "U1", "2025-03-01", "09:00", "09:00", "confirmed"])
    );

    let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
        .await
        .expect("zero length interval should be reported per row");

    assert_eq!(report.valid_count, 0);
    assert_eq!(report.invalid_count, 1);
    assert_eq!(report.rows[0].status, ConfirmedShiftCsvRowStatus::Invalid);
    assert_eq!(
        report.rows[0].errors,
        vec![ConfirmedShiftCsvRowErrorCode::ZeroLengthShift]
    );
    assert_eq!(confirmed_shift_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_allows_overlapping_cancelled_history() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_confirmed_shift_test_store(&pool, "S2").await;
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S2").await;
    let before = confirmed_shift_count(&pool).await;
    let input = format!(
        "{CONFIRMED_SHIFT_HEADERS}\n{}{}",
        csv_record(&["S1", "U1", "2025-03-01", "09:00", "12:00", "confirmed"]),
        csv_record(&["S2", "U1", "2025-03-01", "09:00", "12:00", "cancelled"])
    );

    let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
        .await
        .expect("cancelled history should not block a confirmed interval");

    assert_eq!(report.valid_count, 2);
    assert_eq!(report.invalid_count, 0);
    assert!(
        report
            .rows
            .iter()
            .all(|row| row.status == ConfirmedShiftCsvRowStatus::Valid)
    );
    assert_eq!(confirmed_shift_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_rejects_overlap_with_existing_active_shift() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_confirmed_shift_test_store(&pool, "S2").await;
    sqlx::query("UPDATE stores SET timezone = 'America/Los_Angeles' WHERE store_id = 'S2'")
        .execute(&pool)
        .await
        .expect("second store timezone should update");
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S2").await;
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-EXISTING', 'S1', 'U1', '2025-03-02', '09:00', '12:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("existing active shift should insert");
    let before = confirmed_shift_count(&pool).await;
    let input = format!(
        "{CONFIRMED_SHIFT_HEADERS}\n{}",
        csv_record(&["S2", "U1", "2025-03-01", "16:00", "19:00", "confirmed"])
    );

    let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
        .await
        .expect("overlap with an existing active shift should be reported");

    assert_eq!(report.valid_count, 0);
    assert_eq!(report.invalid_count, 1);
    assert_eq!(
        report.rows[0].errors,
        vec![ConfirmedShiftCsvRowErrorCode::OverlappingStaffShift]
    );
    assert_eq!(confirmed_shift_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_rejects_store_local_dst_gaps_and_folds() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    sqlx::query("UPDATE stores SET timezone = 'America/Los_Angeles' WHERE store_id = 'S1'")
        .execute(&pool)
        .await
        .expect("store timezone should update");
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    let before = confirmed_shift_count(&pool).await;
    let input = format!(
        "{CONFIRMED_SHIFT_HEADERS}\n{}{}",
        csv_record(&["S1", "U1", "2025-03-09", "02:30", "04:00", "confirmed"]),
        csv_record(&["S1", "U1", "2025-11-02", "01:30", "02:30", "confirmed"])
    );

    let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
        .await
        .expect("DST gaps and folds should be reported per row");

    assert_eq!(report.valid_count, 0);
    assert_eq!(report.invalid_count, 2);
    assert!(report.rows.iter().all(|row| {
        row.status == ConfirmedShiftCsvRowStatus::Invalid
            && row.errors == vec![ConfirmedShiftCsvRowErrorCode::InvalidLocalInterval]
    }));
    assert_eq!(confirmed_shift_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_rejects_missing_stores_staff_and_membership_by_line() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    insert_shift_test_staff(&pool, "U2").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    let before = confirmed_shift_count(&pool).await;
    let input = format!(
        "{CONFIRMED_SHIFT_HEADERS}\n{}{}{}{}{}",
        csv_record(&["S9", "U1", "2026-11-01", "09:00", "17:00", "confirmed"]),
        csv_record(&["S1", "U9", "2026-11-02", "09:00", "17:00", "confirmed"]),
        csv_record(&["S1", "U2", "2026-11-03", "09:00", "17:00", "confirmed"]),
        csv_record(&["", "U1", "2026-11-04", "09:00", "17:00", "confirmed"]),
        csv_record(&["S1", "", "2026-11-05", "09:00", "17:00", "confirmed"])
    );

    let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
        .await
        .expect("unresolved references should be reported per row");

    assert_eq!(report.valid_count, 0);
    assert_eq!(report.invalid_count, 5);
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![ConfirmedShiftCsvRowErrorCode::UnknownStore]
    );
    assert_eq!(
        report.rows[1].errors,
        vec![ConfirmedShiftCsvRowErrorCode::UnknownStaff]
    );
    assert_eq!(
        report.rows[2].errors,
        vec![ConfirmedShiftCsvRowErrorCode::MissingMembership]
    );
    assert_eq!(
        report.rows[3].errors,
        vec![ConfirmedShiftCsvRowErrorCode::BlankStoreId]
    );
    assert_eq!(
        report.rows[4].errors,
        vec![ConfirmedShiftCsvRowErrorCode::BlankStaffId]
    );
    assert_eq!(confirmed_shift_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_reports_invalid_dates_times_status_and_widths() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    let before = confirmed_shift_count(&pool).await;
    let mut input = format!("{CONFIRMED_SHIFT_HEADERS}\n");
    let cases: [(&[&str], ConfirmedShiftCsvRowErrorCode); 8] = [
        (
            &["S1", "U1", "2026-02-30", "09:00", "17:00", "confirmed"],
            ConfirmedShiftCsvRowErrorCode::InvalidDate,
        ),
        (
            &["S1", "U1", "2026-11-02", "24:00", "17:00", "confirmed"],
            ConfirmedShiftCsvRowErrorCode::InvalidStartTime,
        ),
        (
            &["S1", "U1", "2026-11-03", "09:00", "09:60", "confirmed"],
            ConfirmedShiftCsvRowErrorCode::InvalidEndTime,
        ),
        (
            &["S1", "U1", "2026-11-04", "😃a1", "17:00", "confirmed"],
            ConfirmedShiftCsvRowErrorCode::InvalidStartTime,
        ),
        (
            &["S1", "U1", "2026-11-05", "09:00", "17:00", "draft"],
            ConfirmedShiftCsvRowErrorCode::InvalidStatus,
        ),
        (
            &["S1", "U1", "2026-11-06", "09:00", "17:00"],
            ConfirmedShiftCsvRowErrorCode::InvalidColumnCount,
        ),
        (
            &[
                "S1",
                "U1",
                "2026-11-07",
                "09:00",
                "17:00",
                "confirmed",
                "extra",
            ],
            ConfirmedShiftCsvRowErrorCode::InvalidColumnCount,
        ),
        (
            &["", "", "", "", "", ""],
            ConfirmedShiftCsvRowErrorCode::EmptyRow,
        ),
    ];
    for (fields, _) in &cases {
        input.push_str(&csv_record(fields));
    }

    let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
        .await
        .expect("invalid values should be reported per row");

    assert_eq!(report.total_rows, cases.len());
    assert_eq!(report.valid_count, 0);
    assert_eq!(report.invalid_count, cases.len());
    for (index, (_, expected_error)) in cases.iter().enumerate() {
        let row = &report.rows[index];
        assert_eq!(row.line_number, index as u64 + 2);
        assert_eq!(row.status, ConfirmedShiftCsvRowStatus::Invalid);
        assert!(
            row.errors.contains(expected_error),
            "row {} errors: {:?}",
            row.line_number,
            row.errors
        );
    }
    assert_eq!(confirmed_shift_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_detects_database_and_prior_file_slot_duplicates() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_confirmed_shift_test_store(&pool, "S2").await;
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S2").await;
    insert_confirmed_shift_test_row(&pool, "SH-DB", "S1", "U1", "2026-11-01", "cancelled").await;
    let before = confirmed_shift_count(&pool).await;
    let input = format!(
        "{CONFIRMED_SHIFT_HEADERS}\n{}{}{}{}",
        csv_record(&["S1", "U1", "2026-11-01", "09:00", "17:00", "confirmed"]),
        csv_record(&["S1", "U1", "2026-11-02", "09:00", "17:00", "confirmed"]),
        csv_record(&["S1", "U1", "2026-11-02", "10:00", "18:00", "cancelled"]),
        csv_record(&["S2", "U1", "2026-11-02", "17:00", "20:00", "confirmed"])
    );

    let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
        .await
        .expect("duplicate store-scoped slots should be reported");

    assert_eq!(report.valid_count, 2);
    assert_eq!(report.invalid_count, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![ConfirmedShiftCsvRowErrorCode::DuplicateStoreStaffDate]
    );
    assert_eq!(report.rows[1].status, ConfirmedShiftCsvRowStatus::Valid);
    assert_eq!(
        report.rows[2].errors,
        vec![ConfirmedShiftCsvRowErrorCode::DuplicateStoreStaffDate]
    );
    assert_eq!(report.rows[3].status, ConfirmedShiftCsvRowStatus::Valid);
    assert_eq!(confirmed_shift_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_rejects_invalid_headers_at_line_one() {
    let (pool, path) = test_database().await;
    let unknown = format!("{CONFIRMED_SHIFT_HEADERS},PrivateField\n");
    assert_eq!(
        dry_run_confirmed_shift_csv(&pool, unknown.as_bytes()).await,
        Err(ConfirmedShiftCsvDryRunError::Header {
            line_number: 1,
            error: ConfirmedShiftCsvHeaderError::UnknownColumn("PrivateField".to_owned()),
        })
    );
    let duplicate = format!("{CONFIRMED_SHIFT_HEADERS}\n").replace("Date", "StaffId");
    assert_eq!(
        dry_run_confirmed_shift_csv(&pool, duplicate.as_bytes()).await,
        Err(ConfirmedShiftCsvDryRunError::Header {
            line_number: 1,
            error: ConfirmedShiftCsvHeaderError::DuplicateColumn("StaffId".to_owned()),
        })
    );
    let missing = "StaffId,Date,StartTime,EndTime,Status\n";
    assert_eq!(
        dry_run_confirmed_shift_csv(&pool, missing.as_bytes()).await,
        Err(ConfirmedShiftCsvDryRunError::Header {
            line_number: 1,
            error: ConfirmedShiftCsvHeaderError::MissingColumn("StoreId".to_owned()),
        })
    );
    let reordered = "StaffId,StoreId,Date,StartTime,EndTime,Status\n";
    assert_eq!(
        dry_run_confirmed_shift_csv(&pool, reordered.as_bytes()).await,
        Err(ConfirmedShiftCsvDryRunError::Header {
            line_number: 1,
            error: ConfirmedShiftCsvHeaderError::UnsupportedOrder,
        })
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_reports_malformed_and_multiline_physical_lines() {
    let (pool, path) = test_database().await;
    assert_eq!(
        dry_run_confirmed_shift_csv(&pool, b"").await,
        Err(ConfirmedShiftCsvDryRunError::EmptyFile)
    );
    let mut malformed = format!("{CONFIRMED_SHIFT_HEADERS}\r\nS1,").into_bytes();
    malformed.push(0xff);
    malformed.extend_from_slice(b",2026-11-01,09:00,17:00,confirmed\r\n");
    assert_eq!(
        dry_run_confirmed_shift_csv(&pool, &malformed).await,
        Err(ConfirmedShiftCsvDryRunError::MalformedCsv { line_number: 2 })
    );

    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;
    let input = format!(
        "{CONFIRMED_SHIFT_HEADERS}\r\n{}{}",
        csv_record(&["S1", "U1", "2026-11-01", "09:00", "17:00", "con\nfirmed"]),
        csv_record(&["S1", "U1", "2026-11-02", "09:00", "17:00", "confirmed"])
    );
    let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
        .await
        .expect("quoted multiline CSV fields should retain physical line numbers");
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(
        report.rows[0].errors,
        vec![ConfirmedShiftCsvRowErrorCode::InvalidStatus]
    );
    assert_eq!(report.rows[1].line_number, 4);
    assert_eq!(report.rows[1].status, ConfirmedShiftCsvRowStatus::Valid);
    assert_eq!(confirmed_shift_count(&pool).await, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_accepts_lf_and_cr_line_endings() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    add_confirmed_shift_test_membership(&pool, "U1", "S1").await;

    for (index, line_ending) in ["\n", "\r"].into_iter().enumerate() {
        let mut input = format!("{CONFIRMED_SHIFT_HEADERS}{line_ending}");
        input.push_str(
            &csv_record(&[
                "S1",
                "U1",
                if index == 0 {
                    "2026-11-03"
                } else {
                    "2026-11-04"
                },
                "09:00",
                "17:00",
                "confirmed",
            ])
            .replace("\r\n", line_ending),
        );
        let report = dry_run_confirmed_shift_csv(&pool, input.as_bytes())
            .await
            .expect("LF and CR line endings should parse");
        assert_eq!(report.valid_count, 1);
        assert_eq!(report.rows[0].line_number, 2);
    }
    assert_eq!(confirmed_shift_count(&pool).await, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn confirmed_shift_csv_dry_run_reports_database_failures() {
    let (pool, path) = test_database().await;
    pool.close().await;
    assert_eq!(
        dry_run_confirmed_shift_csv(&pool, format!("{CONFIRMED_SHIFT_HEADERS}\n").as_bytes()).await,
        Err(ConfirmedShiftCsvDryRunError::Database)
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn attendance_csv_dry_run_accepts_complete_closed_and_open_rows_without_writes() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_confirmed_shift_test_store(&pool, "S2").await;
    insert_shift_test_staff(&pool, "U1").await;
    insert_shift_test_staff(&pool, "U2").await;
    sqlx::query("UPDATE stores SET status = 'inactive' WHERE store_id = 'S2'")
        .execute(&pool)
        .await
        .expect("historical store should be inactive");
    sqlx::query("UPDATE staff SET status = 'inactive' WHERE staff_id = 'U2'")
        .execute(&pool)
        .await
        .expect("historical staff should be inactive");
    let before = (
        store_count(&pool).await,
        staff_count(&pool).await,
        attendance_count(&pool).await,
    );

    let closed = valid_attendance_fields(
        "GAS-A-1",
        "S1",
        "U1",
        "2026-11-01",
        "2026-11-01T00:00:00Z",
        "2026-11-01T08:00:00Z",
        "closed",
    );
    let mut closed = closed;
    closed[5] = "2026-11-01T00:00:00.123Z".to_owned();
    closed[6] = "2026-11-01T08:00:00.123Z".to_owned();
    closed[11] = "2026-11-01T08:00:00.123Z".to_owned();
    let mut open = vec![String::new(); 27];
    open[0] = "GAS-A-2".to_owned();
    open[1] = "S2".to_owned();
    open[2] = "U1".to_owned();
    open[3] = "2026-11-01".to_owned();
    open[4] = "2026-11".to_owned();
    open[5] = "2026-11-01T01:00:00Z".to_owned();
    open[9] = "working".to_owned();
    open[10] = "U1".to_owned();
    open[11] = "2026-11-01T01:00:00Z".to_owned();
    open[21] = "no".to_owned();
    let inactive_staff = valid_attendance_fields(
        "GAS-A-3",
        "S1",
        "U2",
        "2026-11-01",
        "2026-11-01T02:00:00Z",
        "2026-11-01T10:00:00Z",
        "closed",
    );
    let input = format!(
        "\u{feff}{ATTENDANCE_HEADERS}\r\n{}{}{}",
        attendance_csv_row(&closed),
        attendance_csv_row(&open),
        attendance_csv_row(&inactive_staff)
    );

    let report = dry_run_attendance_csv(&pool, input.as_bytes())
        .await
        .expect("complete GAS attendance rows should dry-run");

    assert_eq!(
        (report.total_rows, report.valid_count, report.invalid_count),
        (3, 3, 0)
    );
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, AttendanceCsvRowStatus::Valid);
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(report.rows[1].status, AttendanceCsvRowStatus::Valid);
    assert_eq!(report.rows[2].line_number, 4);
    assert_eq!(report.rows[2].status, AttendanceCsvRowStatus::Valid);
    let serialized = serde_json::to_string(&report).expect("report should serialize");
    assert!(!serialized.contains("admin@example.test"));
    assert!(!serialized.contains("shift note"));
    assert!(!serialized.contains("taxi receipt"));
    assert_eq!(
        (
            store_count(&pool).await,
            staff_count(&pool).await,
            attendance_count(&pool).await
        ),
        before
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_csv_dry_run_reports_source_field_errors_by_line() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;

    let long_value = "x".repeat(501);
    let cases = [
        (0, "", AttendanceCsvRowErrorCode::BlankSourceLogId),
        (2, "", AttendanceCsvRowErrorCode::BlankStaffId),
        (3, "2026-02-30", AttendanceCsvRowErrorCode::InvalidLocalDate),
        (4, "2026-13", AttendanceCsvRowErrorCode::InvalidTargetMonth),
        (4, "2026-10", AttendanceCsvRowErrorCode::TargetMonthMismatch),
        (
            5,
            "not-rfc3339",
            AttendanceCsvRowErrorCode::InvalidClockInAt,
        ),
        (
            5,
            "2026-11-01T00:00:00.000001Z",
            AttendanceCsvRowErrorCode::InvalidClockInAt,
        ),
        (
            6,
            "not-rfc3339",
            AttendanceCsvRowErrorCode::InvalidClockOutAt,
        ),
        (
            7,
            "1441",
            AttendanceCsvRowErrorCode::InvalidBreakMinutesAuto,
        ),
        (
            8,
            "-1",
            AttendanceCsvRowErrorCode::InvalidBreakMinutesOverride,
        ),
        (9, "draft", AttendanceCsvRowErrorCode::InvalidStatus),
        (
            10,
            "bad\u{0001}editor",
            AttendanceCsvRowErrorCode::InvalidEditor,
        ),
        (
            11,
            "bad-time",
            AttendanceCsvRowErrorCode::InvalidLastEditedAt,
        ),
        (
            12,
            "bad-time",
            AttendanceCsvRowErrorCode::InvalidEditableUntil,
        ),
        (
            13,
            long_value.as_str(),
            AttendanceCsvRowErrorCode::InvalidNote,
        ),
        (14, "1.5", AttendanceCsvRowErrorCode::InvalidWorkedMinutes),
        (15, "-1", AttendanceCsvRowErrorCode::InvalidNightMinutes),
        (16, "bad", AttendanceCsvRowErrorCode::InvalidOvertimeMinutes),
        (17, "-1", AttendanceCsvRowErrorCode::InvalidBasePay),
        (18, "NaN", AttendanceCsvRowErrorCode::InvalidNightPay),
        (19, "1.25", AttendanceCsvRowErrorCode::InvalidOvertimePay),
        (
            20,
            "9007199254740992",
            AttendanceCsvRowErrorCode::InvalidTotalPay,
        ),
        (21, "true", AttendanceCsvRowErrorCode::InvalidClockInQr),
        (22, "maybe", AttendanceCsvRowErrorCode::InvalidClockOutQr),
        (
            23,
            "1441",
            AttendanceCsvRowErrorCode::InvalidOvertimeOverride,
        ),
        (24, "0.001", AttendanceCsvRowErrorCode::InvalidTransportCost),
        (25, "-1", AttendanceCsvRowErrorCode::InvalidOtherCost),
        (
            26,
            long_value.as_str(),
            AttendanceCsvRowErrorCode::InvalidExpenseMemo,
        ),
    ];
    let mut rows = Vec::new();
    let mut expected = Vec::new();
    for (index, (column, value, error)) in cases.iter().enumerate() {
        let mut fields = valid_attendance_fields(
            &format!("GAS-A-{index}"),
            "S1",
            "U1",
            &format!("2026-11-{:02}", index + 1),
            &format!("2026-11-{:02}T00:00:00Z", index + 1),
            &format!("2026-11-{:02}T08:00:00Z", index + 1),
            "closed",
        );
        fields[*column] = (*value).to_owned();
        rows.push(attendance_csv_row(&fields));
        expected.push(*error);
    }
    let mut invalid_epoch = valid_attendance_fields(
        "GAS-NEGATIVE-EPOCH",
        "S1",
        "U1",
        "1970-01-01",
        "1969-12-31T23:59:59Z",
        "",
        "working",
    );
    invalid_epoch[4] = "1970-01".to_owned();
    invalid_epoch[7..].fill(String::new());
    invalid_epoch[9] = "working".to_owned();
    rows.push(attendance_csv_row(&invalid_epoch));
    expected.push(AttendanceCsvRowErrorCode::InvalidClockInAt);

    let input = format!("{ATTENDANCE_HEADERS}\r\n{}", rows.concat());
    let before = attendance_count(&pool).await;
    let report = dry_run_attendance_csv(&pool, input.as_bytes())
        .await
        .expect("invalid values should be reported without aborting other rows");

    assert_eq!(report.valid_count, 0);
    assert_eq!(report.invalid_count, expected.len());
    for (index, (row, expected_error)) in report.rows.iter().zip(expected).enumerate() {
        assert_eq!(row.line_number, index as u64 + 2);
        assert_eq!(row.status, AttendanceCsvRowStatus::Invalid);
        assert_eq!(row.errors, vec![expected_error], "row {}", index + 2);
    }
    assert_eq!(attendance_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_csv_dry_run_checks_store_timezone_status_and_break_range() {
    let (pool, path) = test_database().await;
    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store 1', 'Asia/Tokyo', 'active'), ('BAD-TZ', 'Bad timezone', 'Not/AZone', 'inactive')")
        .execute(&pool).await.expect("stores should insert");
    insert_shift_test_staff(&pool, "U1").await;
    let mut rows = Vec::new();
    let mut expected = Vec::new();

    let mut blank_store = valid_attendance_fields(
        "A1",
        "S1",
        "U1",
        "2026-11-01",
        "2026-11-01T00:00:00Z",
        "2026-11-01T08:00:00Z",
        "closed",
    );
    blank_store[1] = "".to_owned();
    rows.push(attendance_csv_row(&blank_store));
    expected.push(AttendanceCsvRowErrorCode::BlankStoreId);

    let unknown_store = valid_attendance_fields(
        "A2",
        "MISSING",
        "U1",
        "2026-11-02",
        "2026-11-02T00:00:00Z",
        "2026-11-02T08:00:00Z",
        "closed",
    );
    rows.push(attendance_csv_row(&unknown_store));
    expected.push(AttendanceCsvRowErrorCode::UnknownStore);

    let unknown_staff = valid_attendance_fields(
        "A3",
        "S1",
        "MISSING",
        "2026-11-03",
        "2026-11-03T00:00:00Z",
        "2026-11-03T08:00:00Z",
        "closed",
    );
    rows.push(attendance_csv_row(&unknown_staff));
    expected.push(AttendanceCsvRowErrorCode::UnknownStaff);

    let bad_timezone = valid_attendance_fields(
        "A4",
        "BAD-TZ",
        "U1",
        "2026-11-04",
        "2026-11-04T00:00:00Z",
        "2026-11-04T08:00:00Z",
        "closed",
    );
    rows.push(attendance_csv_row(&bad_timezone));
    expected.push(AttendanceCsvRowErrorCode::InvalidStoreTimezone);

    let date_mismatch = valid_attendance_fields(
        "A5",
        "S1",
        "U1",
        "2026-11-05",
        "2026-11-01T00:00:00Z",
        "2026-11-01T08:00:00Z",
        "closed",
    );
    rows.push(attendance_csv_row(&date_mismatch));
    expected.push(AttendanceCsvRowErrorCode::ClockInDateMismatch);

    let before_clock_in = valid_attendance_fields(
        "A6",
        "S1",
        "U1",
        "2026-11-06",
        "2026-11-06T00:00:00Z",
        "2026-11-06T00:00:00Z",
        "closed",
    );
    rows.push(attendance_csv_row(&before_clock_in));
    expected.push(AttendanceCsvRowErrorCode::ClockOutBeforeClockIn);

    let break_exceeds = valid_attendance_fields(
        "A7",
        "S1",
        "U1",
        "2026-11-07",
        "2026-11-07T00:00:00Z",
        "2026-11-07T00:15:00Z",
        "closed",
    );
    rows.push(attendance_csv_row(&break_exceeds));
    expected.push(AttendanceCsvRowErrorCode::BreakExceedsWorkedMinutes);

    let status_mismatch = valid_attendance_fields(
        "A8",
        "S1",
        "U1",
        "2026-11-08",
        "2026-11-08T00:00:00Z",
        "2026-11-08T08:00:00Z",
        "working",
    );
    rows.push(attendance_csv_row(&status_mismatch));
    expected.push(AttendanceCsvRowErrorCode::StatusClockOutMismatch);

    let input = format!("{ATTENDANCE_HEADERS}\n{}", rows.concat());
    let report = dry_run_attendance_csv(&pool, input.as_bytes())
        .await
        .expect("store/date/status/time errors should be row reports");
    assert_eq!(report.invalid_count, expected.len());
    for (index, (row, expected_error)) in report.rows.iter().zip(expected).enumerate() {
        assert_eq!(row.line_number, index as u64 + 2);
        assert_eq!(row.errors, vec![expected_error], "row {}", index + 2);
    }
    assert_eq!(attendance_count(&pool).await, 0);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_csv_dry_run_rejects_header_errors_and_reports_physical_lines() {
    let (pool, path) = test_database().await;
    let unknown = format!("{ATTENDANCE_HEADERS},Secret\n");
    assert_eq!(
        dry_run_attendance_csv(&pool, unknown.as_bytes()).await,
        Err(AttendanceCsvDryRunError::Header {
            line_number: 1,
            error: AttendanceCsvHeaderError::UnknownColumn("Secret".to_owned()),
        })
    );
    let duplicate = ATTENDANCE_HEADERS.replacen("StaffId", "SourceLogId", 1);
    assert_eq!(
        dry_run_attendance_csv(&pool, format!("{duplicate}\n").as_bytes()).await,
        Err(AttendanceCsvDryRunError::Header {
            line_number: 1,
            error: AttendanceCsvHeaderError::DuplicateColumn("SourceLogId".to_owned()),
        })
    );
    let missing = ATTENDANCE_HEADERS
        .split(',')
        .filter(|header| *header != "StoreId")
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        dry_run_attendance_csv(&pool, format!("{missing}\n").as_bytes()).await,
        Err(AttendanceCsvDryRunError::Header {
            line_number: 1,
            error: AttendanceCsvHeaderError::MissingColumn("StoreId".to_owned()),
        })
    );
    let reordered = ATTENDANCE_HEADERS.replacen("SourceLogId,StoreId", "StoreId,SourceLogId", 1);
    assert_eq!(
        dry_run_attendance_csv(&pool, format!("{reordered}\n").as_bytes()).await,
        Err(AttendanceCsvDryRunError::Header {
            line_number: 1,
            error: AttendanceCsvHeaderError::UnsupportedOrder,
        })
    );
    assert_eq!(
        dry_run_attendance_csv(&pool, b"").await,
        Err(AttendanceCsvDryRunError::EmptyFile)
    );

    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    let mut first = valid_attendance_fields(
        "A1",
        "S1",
        "U1",
        "2026-11-01",
        "2026-11-01T00:00:00Z",
        "2026-11-01T08:00:00Z",
        "closed",
    );
    first[13] = "note, with quote \" and\nsecond physical line".to_owned();
    let second = valid_attendance_fields(
        "A2",
        "S1",
        "U1",
        "2026-11-02",
        "2026-11-02T00:00:00Z",
        "2026-11-02T08:00:00Z",
        "closed",
    );
    let input = format!(
        "\u{feff}{ATTENDANCE_HEADERS}\r\n{}{}",
        attendance_csv_row(&first),
        attendance_csv_row(&second)
    );
    let report = dry_run_attendance_csv(&pool, input.as_bytes())
        .await
        .expect("quoted multiline fields should preserve physical start lines");
    assert_eq!(report.valid_count, 2);
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[1].line_number, 4);

    for (index, ending) in ["\n", "\r"].into_iter().enumerate() {
        let date = if index == 0 {
            "2026-11-03"
        } else {
            "2026-11-04"
        };
        let fields = valid_attendance_fields(
            &format!("LINE-END-{index}"),
            "S1",
            "U1",
            date,
            &format!("{date}T00:00:00Z"),
            &format!("{date}T08:00:00Z"),
            "closed",
        );
        let line_ending_input = format!(
            "{ATTENDANCE_HEADERS}{ending}{}",
            attendance_csv_row(&fields).replace("\r\n", ending)
        );
        let line_ending_report = dry_run_attendance_csv(&pool, line_ending_input.as_bytes())
            .await
            .expect("LF and CR attendance CSV should parse");
        assert_eq!(line_ending_report.valid_count, 1);
    }

    let short_row = csv_record(&["A-SHORT", "S1"]);
    let short_report = dry_run_attendance_csv(
        &pool,
        format!("{ATTENDANCE_HEADERS}\n{short_row}").as_bytes(),
    )
    .await
    .expect("incorrect row width should be reported");
    assert_eq!(
        short_report.rows[0].errors,
        vec![AttendanceCsvRowErrorCode::InvalidColumnCount]
    );

    let mut malformed = format!("{ATTENDANCE_HEADERS}\r\nGAS-A,S1,").into_bytes();
    malformed.push(0xff);
    malformed.extend_from_slice(b",2026-11-01,2026-11,2026-11-01T00:00:00Z\r\n");
    assert_eq!(
        dry_run_attendance_csv(&pool, &malformed).await,
        Err(AttendanceCsvDryRunError::MalformedCsv { line_number: 2 })
    );
    let empty_row = format!("{ATTENDANCE_HEADERS}\n{}\n", ",".repeat(26));
    let empty_report = dry_run_attendance_csv(&pool, empty_row.as_bytes())
        .await
        .expect("all-empty row should be reported");
    assert_eq!(
        empty_report.rows[0].errors,
        vec![AttendanceCsvRowErrorCode::EmptyRow]
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_csv_dry_run_detects_source_and_store_day_duplicates() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_confirmed_shift_test_store(&pool, "S2").await;
    insert_shift_test_staff(&pool, "U1").await;
    sqlx::query("INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('U1', 'S1', '2026-11-01', 1793491200, 1)")
        .execute(&pool).await.expect("existing attendance should insert");
    let before = attendance_count(&pool).await;

    let mut invalid_duplicate_id = valid_attendance_fields(
        "INVALID-FIRST",
        "S1",
        "U1",
        "2026-11-04",
        "2026-11-04T00:00:00Z",
        "2026-11-04T08:00:00Z",
        "closed",
    );
    invalid_duplicate_id[20] = "not-a-number".to_owned();
    let fields = [
        valid_attendance_fields(
            "DB-SLOT",
            "S1",
            "U1",
            "2026-11-01",
            "2026-11-01T00:00:00Z",
            "2026-11-01T08:00:00Z",
            "closed",
        ),
        valid_attendance_fields(
            "FILE-ID",
            "S1",
            "U1",
            "2026-11-02",
            "2026-11-02T00:00:00Z",
            "2026-11-02T08:00:00Z",
            "closed",
        ),
        valid_attendance_fields(
            "FILE-ID",
            "S1",
            "U1",
            "2026-11-03",
            "2026-11-03T00:00:00Z",
            "2026-11-03T08:00:00Z",
            "closed",
        ),
        valid_attendance_fields(
            "SECOND-SLOT",
            "S1",
            "U1",
            "2026-11-02",
            "2026-11-02T01:00:00Z",
            "2026-11-02T09:00:00Z",
            "closed",
        ),
        valid_attendance_fields(
            "OTHER-STORE",
            "S2",
            "U1",
            "2026-11-02",
            "2026-11-02T00:00:00Z",
            "2026-11-02T08:00:00Z",
            "closed",
        ),
        invalid_duplicate_id,
        valid_attendance_fields(
            "INVALID-FIRST",
            "S1",
            "U1",
            "2026-11-05",
            "2026-11-05T00:00:00Z",
            "2026-11-05T08:00:00Z",
            "closed",
        ),
    ];
    let input = format!(
        "{ATTENDANCE_HEADERS}\n{}",
        fields
            .iter()
            .map(|row| attendance_csv_row(row))
            .collect::<String>()
    );
    let report = dry_run_attendance_csv(&pool, input.as_bytes())
        .await
        .expect("DB/file duplicate attendance slots should be reported");

    assert_eq!((report.valid_count, report.invalid_count), (2, 5));
    assert_eq!(
        report.rows[0].errors,
        vec![AttendanceCsvRowErrorCode::DuplicateStoreStaffDate]
    );
    assert_eq!(report.rows[1].status, AttendanceCsvRowStatus::Valid);
    assert_eq!(
        report.rows[2].errors,
        vec![AttendanceCsvRowErrorCode::DuplicateSourceLogId]
    );
    assert_eq!(
        report.rows[3].errors,
        vec![AttendanceCsvRowErrorCode::DuplicateStoreStaffDate]
    );
    assert_eq!(report.rows[4].status, AttendanceCsvRowStatus::Valid);
    assert_eq!(
        report.rows[5].errors,
        vec![AttendanceCsvRowErrorCode::InvalidTotalPay]
    );
    assert_eq!(
        report.rows[6].errors,
        vec![AttendanceCsvRowErrorCode::DuplicateSourceLogId]
    );
    assert_eq!(attendance_count(&pool).await, before);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn attendance_csv_dry_run_returns_database_failure_without_writes() {
    let (pool, path) = test_database().await;
    pool.close().await;
    assert_eq!(
        dry_run_attendance_csv(&pool, format!("{ATTENDANCE_HEADERS}\n").as_bytes()).await,
        Err(AttendanceCsvDryRunError::Database)
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn payroll_summary_csv_dry_run_accepts_store_scoped_shared_staff_without_writes() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_confirmed_shift_test_store(&pool, "S2").await;
    insert_shift_test_staff(&pool, "U1").await;
    sqlx::query("UPDATE stores SET status = 'inactive' WHERE store_id = 'S2'")
        .execute(&pool)
        .await
        .expect("historical payroll store should be inactive");
    let before = (
        store_count(&pool).await,
        staff_count(&pool).await,
        attendance_count(&pool).await,
        payroll_month_lock_count(&pool).await,
    );
    let first = valid_payroll_summary_fields("S1", "U1", "2026-11", "FALSE");
    let second = valid_payroll_summary_fields("S2", "U1", "2026-11", "TRUE");
    let input = format!(
        "\u{feff}{PAYROLL_SUMMARY_HEADERS}\r\n{}{}",
        payroll_summary_csv_row(&first),
        payroll_summary_csv_row(&second)
    );

    let report = dry_run_payroll_summary_csv(&pool, input.as_bytes())
        .await
        .expect("GAS payroll rows should validate in explicit stores");

    assert_eq!(
        (report.total_rows, report.valid_count, report.invalid_count),
        (2, 2, 0)
    );
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, PayrollSummaryCsvRowStatus::Valid);
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(report.rows[1].status, PayrollSummaryCsvRowStatus::Valid);
    assert_eq!(
        (
            store_count(&pool).await,
            staff_count(&pool).await,
            attendance_count(&pool).await,
            payroll_month_lock_count(&pool).await,
        ),
        before
    );
    let serialized = serde_json::to_string(&report).expect("report should serialize");
    assert!(!serialized.contains("S1"));
    assert!(!serialized.contains("5700"));
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn payroll_summary_csv_dry_run_reports_missing_references_and_invalid_values_by_line() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    let before = (
        store_count(&pool).await,
        staff_count(&pool).await,
        attendance_count(&pool).await,
        payroll_month_lock_count(&pool).await,
    );
    let cases = [
        (0, "", PayrollSummaryCsvRowErrorCode::BlankStoreId),
        (0, "MISSING", PayrollSummaryCsvRowErrorCode::UnknownStore),
        (1, "", PayrollSummaryCsvRowErrorCode::BlankStaffId),
        (1, "U99", PayrollSummaryCsvRowErrorCode::UnknownStaff),
        (
            2,
            "2026-13",
            PayrollSummaryCsvRowErrorCode::InvalidTargetMonth,
        ),
        (
            3,
            "-1",
            PayrollSummaryCsvRowErrorCode::InvalidTotalWorkedMinutes,
        ),
        (
            4,
            "1.5",
            PayrollSummaryCsvRowErrorCode::InvalidTotalNightMinutes,
        ),
        (
            5,
            "9007199254740992",
            PayrollSummaryCsvRowErrorCode::InvalidTotalOvertimeMinutes,
        ),
        (6, "-1", PayrollSummaryCsvRowErrorCode::InvalidTotalBasePay),
        (
            7,
            "1.2",
            PayrollSummaryCsvRowErrorCode::InvalidTotalNightPay,
        ),
        (
            8,
            "abc",
            PayrollSummaryCsvRowErrorCode::InvalidTotalOvertimePay,
        ),
        (9, "", PayrollSummaryCsvRowErrorCode::InvalidTotalPay),
        (10, "yes", PayrollSummaryCsvRowErrorCode::InvalidLocked),
    ];
    let rows = cases
        .iter()
        .map(|(index, value, _)| {
            let mut fields = valid_payroll_summary_fields("S1", "U1", "2026-11", "FALSE");
            fields[*index] = (*value).to_owned();
            fields
        })
        .collect::<Vec<_>>();
    let input = format!(
        "{PAYROLL_SUMMARY_HEADERS}\n{}",
        rows.iter()
            .map(|row| payroll_summary_csv_row(row))
            .collect::<String>()
    );
    let report = dry_run_payroll_summary_csv(&pool, input.as_bytes())
        .await
        .expect("invalid payroll values should be reported by row");

    assert_eq!((report.valid_count, report.invalid_count), (0, cases.len()));
    for (index, (_, _, error)) in cases.iter().enumerate() {
        assert_eq!(report.rows[index].line_number, index as u64 + 2);
        assert_eq!(report.rows[index].errors, vec![*error]);
    }
    assert_eq!(
        (
            store_count(&pool).await,
            staff_count(&pool).await,
            attendance_count(&pool).await,
            payroll_month_lock_count(&pool).await,
        ),
        before
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn payroll_summary_csv_dry_run_rejects_duplicate_rows_and_bad_headers() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    let fields = valid_payroll_summary_fields("S1", "U1", "2026-11", "FALSE");
    let input = format!(
        "{PAYROLL_SUMMARY_HEADERS}\r\n{}{}",
        payroll_summary_csv_row(&fields),
        payroll_summary_csv_row(&fields)
    );
    let report = dry_run_payroll_summary_csv(&pool, input.as_bytes())
        .await
        .expect("duplicate monthly rows should be reported");
    assert_eq!((report.valid_count, report.invalid_count), (1, 1));
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(
        report.rows[1].errors,
        vec![PayrollSummaryCsvRowErrorCode::DuplicateStoreStaffMonth]
    );

    assert_eq!(
        dry_run_payroll_summary_csv(
            &pool,
            format!("{PAYROLL_SUMMARY_HEADERS},Extra\n").as_bytes()
        )
        .await,
        Err(PayrollSummaryCsvDryRunError::Header {
            line_number: 1,
            error: PayrollSummaryCsvHeaderError::UnknownColumn("Extra".to_owned()),
        })
    );
    let duplicate = PAYROLL_SUMMARY_HEADERS.replacen("StaffId", "StoreId", 1);
    assert_eq!(
        dry_run_payroll_summary_csv(&pool, format!("{duplicate}\n").as_bytes()).await,
        Err(PayrollSummaryCsvDryRunError::Header {
            line_number: 1,
            error: PayrollSummaryCsvHeaderError::DuplicateColumn("StoreId".to_owned()),
        })
    );
    let missing = PAYROLL_SUMMARY_HEADERS
        .split(',')
        .filter(|header| *header != "StoreId")
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        dry_run_payroll_summary_csv(&pool, format!("{missing}\n").as_bytes()).await,
        Err(PayrollSummaryCsvDryRunError::Header {
            line_number: 1,
            error: PayrollSummaryCsvHeaderError::MissingColumn("StoreId".to_owned()),
        })
    );
    let reordered = PAYROLL_SUMMARY_HEADERS.replacen("StoreId,StaffId", "StaffId,StoreId", 1);
    assert_eq!(
        dry_run_payroll_summary_csv(&pool, format!("{reordered}\n").as_bytes()).await,
        Err(PayrollSummaryCsvDryRunError::Header {
            line_number: 1,
            error: PayrollSummaryCsvHeaderError::UnsupportedOrder,
        })
    );
    let short_row = csv_record(&["S1", "U1"]);
    let short = dry_run_payroll_summary_csv(
        &pool,
        format!("{PAYROLL_SUMMARY_HEADERS}\n{short_row}").as_bytes(),
    )
    .await
    .expect("short records should be reported instead of failing the file");
    assert_eq!(
        short.rows[0].errors,
        vec![PayrollSummaryCsvRowErrorCode::InvalidColumnCount]
    );
    let empty_row = format!("{PAYROLL_SUMMARY_HEADERS}\n{}\n", ",".repeat(10));
    let empty_report = dry_run_payroll_summary_csv(&pool, empty_row.as_bytes())
        .await
        .expect("empty rows should be reported");
    assert_eq!(
        empty_report.rows[0].errors,
        vec![PayrollSummaryCsvRowErrorCode::EmptyRow]
    );
    let mut malformed = format!("{PAYROLL_SUMMARY_HEADERS}\r\nS1,U1,").into_bytes();
    malformed.push(0xff);
    malformed.extend_from_slice(b",435,120,30,5000,400,300,5700,FALSE\r\n");
    assert_eq!(
        dry_run_payroll_summary_csv(&pool, &malformed).await,
        Err(PayrollSummaryCsvDryRunError::MalformedCsv { line_number: 2 })
    );
    assert_eq!(
        dry_run_payroll_summary_csv(&pool, b"").await,
        Err(PayrollSummaryCsvDryRunError::EmptyFile)
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn payroll_summary_csv_dry_run_reports_database_failure() {
    let (pool, path) = test_database().await;
    pool.close().await;
    assert_eq!(
        dry_run_payroll_summary_csv(&pool, format!("{PAYROLL_SUMMARY_HEADERS}\n").as_bytes()).await,
        Err(PayrollSummaryCsvDryRunError::Database)
    );
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn store_expense_csv_dry_run_accepts_store_scoped_rows_and_preserves_source_values() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_confirmed_shift_test_store(&pool, "S2").await;
    insert_shift_test_staff(&pool, "U1").await;
    sqlx::query("UPDATE staff SET email = 'admin@example.test' WHERE staff_id = 'U1'")
        .execute(&pool)
        .await
        .expect("expense creator staff should have the source email");
    sqlx::query("UPDATE stores SET status = 'inactive' WHERE store_id = 'S2'")
        .execute(&pool)
        .await
        .expect("historical expense store should be inactive");
    let before = (
        store_count(&pool).await,
        staff_count(&pool).await,
        store_expense_count(&pool).await,
    );
    let first = valid_store_expense_fields([
        "SE_1",
        "S1",
        "2026-11",
        "Rent",
        "2000",
        "November rent",
        "admin@example.test",
        "2026-11-02T00:00:00.123Z",
    ]);
    let second = valid_store_expense_fields([
        "SE_2",
        "S2",
        "2026-11",
        "Supplies",
        "0",
        "",
        "ADMIN@EXAMPLE.TEST",
        "2026-11-03T00:00:00Z",
    ]);
    let input = format!(
        "\u{feff}{STORE_EXPENSE_HEADERS}\r\n{}{}",
        store_expense_csv_row(&first),
        store_expense_csv_row(&second)
    );

    let report = dry_run_store_expense_csv(&pool, input.as_bytes())
        .await
        .expect("historical store expenses with mapped admin email should validate");

    assert_eq!(
        (report.total_rows, report.valid_count, report.invalid_count),
        (2, 2, 0)
    );
    assert_eq!(report.rows[0].line_number, 2);
    assert_eq!(report.rows[0].status, StoreExpenseCsvRowStatus::Valid);
    assert_eq!(report.rows[1].line_number, 3);
    assert_eq!(report.rows[1].status, StoreExpenseCsvRowStatus::Valid);
    let serialized = serde_json::to_string(&report).expect("report should serialize");
    assert!(!serialized.contains("SE_1"));
    assert!(!serialized.contains("admin@example.test"));
    assert!(!serialized.contains("2000"));
    assert_eq!(
        (
            store_count(&pool).await,
            staff_count(&pool).await,
            store_expense_count(&pool).await,
        ),
        before
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_expense_csv_dry_run_reports_invalid_source_fields_by_line_without_writes() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    sqlx::query("UPDATE staff SET email = 'admin@example.test' WHERE staff_id = 'U1'")
        .execute(&pool)
        .await
        .expect("expense creator staff should have the source email");
    let before = (
        store_count(&pool).await,
        staff_count(&pool).await,
        store_expense_count(&pool).await,
    );
    let long_label = "x".repeat(201);
    let long_note = "x".repeat(501);
    let cases = [
        (0, "", StoreExpenseCsvRowErrorCode::BlankSourceExpenseId),
        (
            0,
            " SE_BAD ",
            StoreExpenseCsvRowErrorCode::InvalidSourceExpenseId,
        ),
        (1, "", StoreExpenseCsvRowErrorCode::BlankStoreId),
        (1, "MISSING", StoreExpenseCsvRowErrorCode::UnknownStore),
        (
            2,
            "2026-13",
            StoreExpenseCsvRowErrorCode::InvalidTargetMonth,
        ),
        (3, "", StoreExpenseCsvRowErrorCode::BlankLabel),
        (3, " Rent ", StoreExpenseCsvRowErrorCode::InvalidLabel),
        (
            3,
            long_label.as_str(),
            StoreExpenseCsvRowErrorCode::InvalidLabel,
        ),
        (4, "-1", StoreExpenseCsvRowErrorCode::InvalidAmount),
        (4, "2000.5", StoreExpenseCsvRowErrorCode::InvalidAmount),
        (
            4,
            "9007199254740992",
            StoreExpenseCsvRowErrorCode::InvalidAmount,
        ),
        (
            5,
            long_note.as_str(),
            StoreExpenseCsvRowErrorCode::InvalidNote,
        ),
        (6, "", StoreExpenseCsvRowErrorCode::BlankCreatorEmail),
        (
            6,
            " admin@example.test ",
            StoreExpenseCsvRowErrorCode::InvalidCreatorEmail,
        ),
        (
            6,
            "missing@example.test",
            StoreExpenseCsvRowErrorCode::UnknownCreatorEmail,
        ),
        (
            7,
            "not-rfc3339",
            StoreExpenseCsvRowErrorCode::InvalidCreatedAt,
        ),
        (
            7,
            "2026-11-02T00:00:00.123456Z",
            StoreExpenseCsvRowErrorCode::InvalidCreatedAt,
        ),
    ];
    let rows = cases
        .iter()
        .enumerate()
        .map(|(index, (field, value, _))| {
            let source_expense_id = format!("SE_BAD_{index}");
            let mut fields = valid_store_expense_fields([
                &source_expense_id,
                "S1",
                "2026-11",
                "Rent",
                "2000",
                "",
                "admin@example.test",
                "2026-11-02T00:00:00Z",
            ]);
            fields[*field] = (*value).to_owned();
            fields
        })
        .collect::<Vec<_>>();
    let input = format!(
        "{STORE_EXPENSE_HEADERS}\n{}",
        rows.iter()
            .map(|row| store_expense_csv_row(row))
            .collect::<String>()
    );
    let report = dry_run_store_expense_csv(&pool, input.as_bytes())
        .await
        .expect("invalid store expense fields should be reported by row");

    assert_eq!((report.valid_count, report.invalid_count), (0, cases.len()));
    for (index, (_, _, error)) in cases.iter().enumerate() {
        assert_eq!(report.rows[index].line_number, index as u64 + 2);
        assert_eq!(report.rows[index].errors, vec![*error]);
    }
    assert_eq!(
        (
            store_count(&pool).await,
            staff_count(&pool).await,
            store_expense_count(&pool).await,
        ),
        before
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_expense_csv_dry_run_rejects_duplicate_ids_and_invalid_csv_structure() {
    let (pool, path) = test_database().await;
    insert_confirmed_shift_test_store(&pool, "S1").await;
    insert_shift_test_staff(&pool, "U1").await;
    sqlx::query("UPDATE staff SET email = 'admin@example.test' WHERE staff_id = 'U1'")
        .execute(&pool)
        .await
        .expect("expense creator staff should have the source email");
    let fields = valid_store_expense_fields([
        "SE_DUP",
        "S1",
        "2026-11",
        "Rent",
        "2000",
        "",
        "admin@example.test",
        "2026-11-02T00:00:00Z",
    ]);
    let input = format!(
        "{STORE_EXPENSE_HEADERS}\r\n{}{}",
        store_expense_csv_row(&fields),
        store_expense_csv_row(&fields)
    );
    let report = dry_run_store_expense_csv(&pool, input.as_bytes())
        .await
        .expect("duplicate source IDs should be reported");
    assert_eq!((report.valid_count, report.invalid_count), (1, 1));
    assert_eq!(
        report.rows[1].errors,
        vec![StoreExpenseCsvRowErrorCode::DuplicateSourceExpenseId]
    );

    let duplicate_header = STORE_EXPENSE_HEADERS.replacen("StoreId", "SourceExpenseId", 1);
    assert_eq!(
        dry_run_store_expense_csv(&pool, format!("{duplicate_header}\n").as_bytes()).await,
        Err(StoreExpenseCsvDryRunError::Header {
            line_number: 1,
            error: StoreExpenseCsvHeaderError::DuplicateColumn("SourceExpenseId".to_owned()),
        })
    );
    let missing_header = STORE_EXPENSE_HEADERS
        .split(',')
        .filter(|header| *header != "StoreId")
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        dry_run_store_expense_csv(&pool, format!("{missing_header}\n").as_bytes()).await,
        Err(StoreExpenseCsvDryRunError::Header {
            line_number: 1,
            error: StoreExpenseCsvHeaderError::MissingColumn("StoreId".to_owned()),
        })
    );
    let reordered =
        STORE_EXPENSE_HEADERS.replacen("SourceExpenseId,StoreId", "StoreId,SourceExpenseId", 1);
    assert_eq!(
        dry_run_store_expense_csv(&pool, format!("{reordered}\n").as_bytes()).await,
        Err(StoreExpenseCsvDryRunError::Header {
            line_number: 1,
            error: StoreExpenseCsvHeaderError::UnsupportedOrder,
        })
    );
    assert_eq!(
        dry_run_store_expense_csv(&pool, b"").await,
        Err(StoreExpenseCsvDryRunError::EmptyFile)
    );
    let mut malformed = format!("{STORE_EXPENSE_HEADERS}\r\nSE_1,S1,").into_bytes();
    malformed.push(0xff);
    malformed.extend_from_slice(b",Rent,2000,,admin@example.test,2026-11-02T00:00:00Z\r\n");
    assert_eq!(
        dry_run_store_expense_csv(&pool, &malformed).await,
        Err(StoreExpenseCsvDryRunError::MalformedCsv { line_number: 2 })
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn store_expense_csv_dry_run_reports_database_failure() {
    let (pool, path) = test_database().await;
    pool.close().await;
    assert_eq!(
        dry_run_store_expense_csv(&pool, format!("{STORE_EXPENSE_HEADERS}\n").as_bytes()).await,
        Err(StoreExpenseCsvDryRunError::Database)
    );
    let _ = std::fs::remove_file(&path);
}
