use std::collections::HashSet;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::DateTime;
use csv::{ReaderBuilder, StringRecord, WriterBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, SqliteConnection, SqlitePool};

use crate::db::connect_and_migrate;
use crate::import::{
    PayrollSummaryCsvRowStatus, dry_run_attendance_csv, dry_run_confirmed_shift_csv,
    dry_run_payroll_summary_csv, dry_run_settings_csv, dry_run_shift_request_csv,
    dry_run_staff_csv, dry_run_store_csv, dry_run_store_expense_csv, dry_run_wage_history_csv,
};

const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
const STAFF_HEADERS: [&str; 8] = [
    "StaffId", "Name", "Email", "Role", "Phone", "Status", "JoinDate", "Note",
];
const EXTENDED_STAFF_HEADERS: [&str; 10] = [
    "StaffId",
    "Name",
    "Email",
    "Role",
    "Phone",
    "Status",
    "JoinDate",
    "Note",
    "TransportCost",
    "ShiftVisibility",
];
const STORE_HEADERS: [&str; 4] = ["店舗ID", "店舗名", "タイムゾーン", "状態"];
const MEMBERSHIP_HEADERS: [&str; 2] = ["StoreId", "StaffId"];
const CONFIRMED_SHIFT_IMPORT_HEADERS: [&str; 9] = [
    "SourceShiftId",
    "StoreId",
    "StaffId",
    "Date",
    "StartTime",
    "EndTime",
    "Status",
    "CreatedByEmail",
    "UpdatedAt",
];
const CONFIRMED_SHIFT_DRY_RUN_HEADERS: [&str; 6] = [
    "StoreId",
    "StaffId",
    "Date",
    "StartTime",
    "EndTime",
    "Status",
];
const AUDIT_LOG_HEADERS: [&str; 9] = [
    "LogId",
    "Timestamp",
    "ActorEmail",
    "ActorRole",
    "Action",
    "TargetTable",
    "TargetId",
    "BeforeValue",
    "AfterValue",
];

static NEXT_STAGING_DB_ID: AtomicU64 = AtomicU64::new(0);
const STAGING_REMOVE_RETRY_LIMIT: usize = 600;
const STAGING_REMOVE_RETRY_DELAY: Duration = Duration::from_millis(50);

/// A complete, normalized migration package. Every field is required, including
/// header-only CSVs for source sheets that have no rows.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MigrationCsvBundle {
    pub staff: String,
    pub wage_history: String,
    pub stores: String,
    pub memberships: String,
    pub store_settings: String,
    pub global_settings: String,
    pub shift_requests: String,
    pub confirmed_shifts: String,
    pub attendance: String,
    pub payroll_summary: String,
    pub store_expenses: String,
    pub audit_log: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MigrationDryRunStatus {
    Ready,
    Invalid,
    AlreadyImported,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MigrationRowIssue {
    pub line_number: u64,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MigrationEntityReport {
    pub entity: String,
    pub total_rows: usize,
    pub valid_count: usize,
    pub duplicate_count: usize,
    pub invalid_count: usize,
    pub issues: Vec<MigrationRowIssue>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MigrationDryRunReport {
    pub source_sha256: String,
    pub status: MigrationDryRunStatus,
    pub reused_bootstrap_admin: bool,
    pub total_rows: usize,
    pub valid_count: usize,
    pub duplicate_count: usize,
    pub invalid_count: usize,
    pub entities: Vec<MigrationEntityReport>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MigrationApplyOutcome {
    Imported,
    AlreadyImported,
    Rejected,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MigrationApplyResult {
    pub source_sha256: String,
    pub outcome: MigrationApplyOutcome,
    pub imported_rows: usize,
    pub reused_bootstrap_admin: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MigrationRejectionAudit<'a> {
    source_sha256: &'a str,
    outcome: MigrationApplyOutcome,
    imported_rows: usize,
    reused_bootstrap_admin: bool,
    reason: &'a str,
    total_rows: usize,
    valid_count: usize,
    duplicate_count: usize,
    invalid_count: usize,
    entities: &'a [MigrationEntityReport],
}

#[derive(Debug)]
pub enum MigrationImportError {
    InvalidInput,
    TargetNotEmpty,
    Database,
    StagingDatabase,
}

impl Display for MigrationImportError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "migration package or operator is invalid",
            Self::TargetNotEmpty => "migration import requires a pristine domain database",
            Self::Database => "migration could not be applied to the database",
            Self::StagingDatabase => {
                "migration validation could not initialize its isolated workspace"
            }
        })
    }
}

impl Error for MigrationImportError {}

#[derive(FromRow)]
struct BootstrapStaff {
    staff_id: String,
    name: String,
    email: Option<String>,
    phone: String,
    join_date: String,
    note: String,
    transport_cost: f64,
    shift_visibility: String,
    transport_cost_configured: i64,
}

#[derive(Clone)]
struct ParsedCsv {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

struct CanonicalPayrollSummaryCsv {
    csv: String,
    collapsed_source_rows: Vec<(usize, Vec<usize>)>,
}

struct BootstrapAdminSplit {
    rows_without_actor: Vec<u8>,
    actor_row: Option<Vec<String>>,
    conflict: bool,
}

/// Validates every source family against a temporary SQLite database populated
/// with the same staff/store rows that would be imported. The production DB is
/// only read during this step.
pub async fn dry_run_migration_bundle(
    pool: &SqlitePool,
    operator_staff_id: &str,
    bundle: &MigrationCsvBundle,
) -> Result<MigrationDryRunReport, MigrationImportError> {
    validate_bundle_size(bundle)?;
    let source_sha256 = bundle_sha256(bundle);
    if let Some(result) = completed_import(pool, &source_sha256).await? {
        return Ok(MigrationDryRunReport {
            source_sha256,
            status: MigrationDryRunStatus::AlreadyImported,
            reused_bootstrap_admin: result.reused_bootstrap_admin,
            total_rows: result.imported_rows,
            valid_count: result.imported_rows,
            duplicate_count: 0,
            invalid_count: 0,
            entities: Vec::new(),
        });
    }
    if !target_is_pristine(pool, operator_staff_id).await? {
        return Err(MigrationImportError::TargetNotEmpty);
    }

    let actor = sqlx::query_as::<_, BootstrapStaff>(
        "SELECT staff_id, name, email, phone, join_date, note, CAST(transport_cost AS REAL) AS transport_cost, shift_visibility, transport_cost_configured FROM staff WHERE staff_id = ? AND role = 'admin' AND status = 'active'",
    )
    .bind(operator_staff_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| MigrationImportError::Database)?
    .ok_or(MigrationImportError::InvalidInput)?;

    let (staging_pool, staging_path) = create_staging_database().await?;
    let result = validate_in_staging(&staging_pool, &actor, bundle).await;
    staging_pool.close().await;
    remove_staging_database(&staging_path).await?;
    let (mut entities, reused_bootstrap_admin) = result?;
    let totals = report_totals(&entities);
    let status = if totals.3 == 0 && totals.2 == 0 {
        MigrationDryRunStatus::Ready
    } else {
        MigrationDryRunStatus::Invalid
    };
    Ok(MigrationDryRunReport {
        source_sha256,
        status,
        reused_bootstrap_admin,
        total_rows: totals.0,
        valid_count: totals.1,
        duplicate_count: totals.2,
        invalid_count: totals.3,
        entities: std::mem::take(&mut entities),
    })
}

/// Applies the complete package in one SQLite `BEGIN IMMEDIATE` transaction.
/// Invalid rows write only a sanitized rejection record after the data
/// transaction is rolled back; no source values enter the result JSON.
pub async fn apply_migration_bundle(
    pool: &SqlitePool,
    operator_staff_id: &str,
    bundle: &MigrationCsvBundle,
) -> Result<MigrationApplyResult, MigrationImportError> {
    validate_bundle_size(bundle)?;
    let source_sha256 = bundle_sha256(bundle);
    if let Some(result) = completed_import(pool, &source_sha256).await? {
        return Ok(MigrationApplyResult {
            source_sha256,
            outcome: MigrationApplyOutcome::AlreadyImported,
            imported_rows: result.imported_rows,
            reused_bootstrap_admin: result.reused_bootstrap_admin,
        });
    }

    let report = dry_run_migration_bundle(pool, operator_staff_id, bundle).await?;
    if report.status == MigrationDryRunStatus::AlreadyImported {
        return Ok(MigrationApplyResult {
            source_sha256,
            outcome: MigrationApplyOutcome::AlreadyImported,
            imported_rows: report.valid_count,
            reused_bootstrap_admin: report.reused_bootstrap_admin,
        });
    }
    if report.status != MigrationDryRunStatus::Ready {
        record_rejected_attempt(
            pool,
            &source_sha256,
            operator_staff_id,
            &report,
            "invalid_source",
        )
        .await?;
        return Ok(MigrationApplyResult {
            source_sha256,
            outcome: MigrationApplyOutcome::Rejected,
            imported_rows: 0,
            reused_bootstrap_admin: report.reused_bootstrap_admin,
        });
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| MigrationImportError::Database)?;
    if let Some(result_json) = sqlx::query_scalar::<_, String>(
        "SELECT result_json FROM migration_import_runs WHERE source_sha256 = ? AND outcome = 'succeeded' LIMIT 1",
    )
    .bind(&source_sha256)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| MigrationImportError::Database)?
    {
        let result: MigrationApplyResult =
            serde_json::from_str(&result_json).map_err(|_| MigrationImportError::Database)?;
        transaction
            .rollback()
            .await
            .map_err(|_| MigrationImportError::Database)?;
        return Ok(MigrationApplyResult {
            source_sha256,
            outcome: MigrationApplyOutcome::AlreadyImported,
            imported_rows: result.imported_rows,
            reused_bootstrap_admin: result.reused_bootstrap_admin,
        });
    }
    if !target_is_pristine_connection(&mut transaction, operator_staff_id).await? {
        transaction
            .rollback()
            .await
            .map_err(|_| MigrationImportError::Database)?;
        record_rejected_attempt(
            pool,
            &source_sha256,
            operator_staff_id,
            &report,
            "target_changed",
        )
        .await?;
        return Ok(MigrationApplyResult {
            source_sha256,
            outcome: MigrationApplyOutcome::Rejected,
            imported_rows: 0,
            reused_bootstrap_admin: report.reused_bootstrap_admin,
        });
    }

    let import_run_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO migration_import_runs (source_sha256, operator_staff_id, outcome, result_json) VALUES (?, ?, 'in_progress', '{}') RETURNING import_run_id",
    )
    .bind(&source_sha256)
    .bind(operator_staff_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| MigrationImportError::Database)?;
    let apply_result = apply_bundle_to_database(
        &mut transaction,
        import_run_id,
        operator_staff_id,
        bundle,
        &report,
    )
    .await;
    let imported_rows = match apply_result {
        Ok(count) => count,
        Err(error) => {
            transaction
                .rollback()
                .await
                .map_err(|_| MigrationImportError::Database)?;
            record_rejected_attempt(
                pool,
                &source_sha256,
                operator_staff_id,
                &report,
                "apply_failed",
            )
            .await?;
            return Err(error);
        }
    };
    let result = MigrationApplyResult {
        source_sha256: source_sha256.clone(),
        outcome: MigrationApplyOutcome::Imported,
        imported_rows,
        reused_bootstrap_admin: report.reused_bootstrap_admin,
    };
    let result_json = serde_json::to_string(&result).map_err(|_| MigrationImportError::Database)?;
    sqlx::query("UPDATE migration_import_runs SET outcome = 'succeeded', result_json = ? WHERE import_run_id = ?")
        .bind(result_json)
        .bind(import_run_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| MigrationImportError::Database)?;
    transaction
        .commit()
        .await
        .map_err(|_| MigrationImportError::Database)?;
    Ok(result)
}

async fn record_rejected_attempt(
    pool: &SqlitePool,
    source_sha256: &str,
    operator_staff_id: &str,
    report: &MigrationDryRunReport,
    reason: &str,
) -> Result<(), MigrationImportError> {
    let result = MigrationRejectionAudit {
        source_sha256,
        outcome: MigrationApplyOutcome::Rejected,
        imported_rows: 0,
        reused_bootstrap_admin: report.reused_bootstrap_admin,
        reason,
        total_rows: report.total_rows,
        valid_count: report.valid_count,
        duplicate_count: report.duplicate_count,
        invalid_count: report.invalid_count,
        entities: &report.entities,
    };
    let json = serde_json::to_string(&result).map_err(|_| MigrationImportError::Database)?;
    sqlx::query("INSERT INTO migration_import_runs (source_sha256, operator_staff_id, outcome, result_json) VALUES (?, ?, 'rejected', ?)")
        .bind(source_sha256)
        .bind(operator_staff_id)
        .bind(json)
        .execute(pool)
        .await
        .map_err(|_| MigrationImportError::Database)?;
    Ok(())
}

async fn target_is_pristine_connection(
    connection: &mut SqliteConnection,
    operator_staff_id: &str,
) -> Result<bool, MigrationImportError> {
    let active_admin: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND role = 'admin' AND status = 'active')",
    )
    .bind(operator_staff_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(|_| MigrationImportError::Database)?;
    if !active_admin {
        return Ok(false);
    }
    let counts = sqlx::query_as::<_, (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64)>(
        "SELECT (SELECT count(*) FROM staff), (SELECT count(*) FROM stores), (SELECT count(*) FROM staff_store_memberships), (SELECT count(*) FROM wage_history), (SELECT count(*) FROM shift_requests), (SELECT count(*) FROM confirmed_shifts), (SELECT count(*) FROM attendance), (SELECT count(*) FROM store_settings), (SELECT count(*) FROM global_settings), (SELECT count(*) FROM payroll_month_locks), (SELECT count(*) FROM store_expenses), (SELECT count(*) FROM audit_log), (SELECT count(*) FROM migration_source_records), (SELECT count(*) FROM migration_payroll_summaries)",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(|_| MigrationImportError::Database)?;
    let domain_counts = [
        counts.1, counts.2, counts.3, counts.4, counts.5, counts.6, counts.7, counts.8, counts.9,
        counts.10, counts.11, counts.12, counts.13,
    ];
    Ok(counts.0 == 1 && domain_counts.iter().all(|count| *count == 0))
}

async fn apply_bundle_to_database(
    connection: &mut SqliteConnection,
    import_run_id: i64,
    operator_staff_id: &str,
    bundle: &MigrationCsvBundle,
    report: &MigrationDryRunReport,
) -> Result<usize, MigrationImportError> {
    let BootstrapAdminSplit {
        rows_without_actor: staff_without_actor,
        actor_row,
        conflict,
    } = split_bootstrap_admin_row(&bundle.staff, operator_staff_id)?;
    if conflict {
        return Err(MigrationImportError::InvalidInput);
    }
    if let Some(row) = actor_row.as_ref() {
        update_staff_profile_connection(connection, row).await?;
    }

    let stores =
        parse_csv(bundle.stores.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in stores.rows {
        sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES (?, ?, ?, ?)")
            .bind(&row[0])
            .bind(&row[1])
            .bind(&row[2])
            .bind(&row[3])
            .execute(&mut *connection)
            .await
            .map_err(|_| MigrationImportError::Database)?;
    }

    let staff = parse_csv(&staff_without_actor).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in staff.rows {
        insert_staff_row(connection, &row).await?;
    }
    let memberships =
        parse_csv(bundle.memberships.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in memberships.rows {
        sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES (?, ?)")
            .bind(&row[1])
            .bind(&row[0])
            .execute(&mut *connection)
            .await
            .map_err(|_| MigrationImportError::Database)?;
    }

    let wages = parse_csv(bundle.wage_history.as_bytes())
        .map_err(|_| MigrationImportError::InvalidInput)?;
    for row in wages.rows {
        sqlx::query("INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from, effective_to, created_by, created_at) VALUES (?, ?, ?, ?, NULLIF(?, ''), ?, ?)")
            .bind(&row[0])
            .bind(&row[1])
            .bind(row[2].parse::<f64>().map_err(|_| MigrationImportError::InvalidInput)?)
            .bind(&row[3])
            .bind(&row[4])
            .bind(&row[5])
            .bind(&row[6])
            .execute(&mut *connection)
            .await
            .map_err(|_| MigrationImportError::Database)?;
    }

    apply_settings(
        connection,
        operator_staff_id,
        &bundle.store_settings,
        &bundle.global_settings,
    )
    .await?;
    apply_shift_requests(connection, &bundle.shift_requests).await?;
    apply_confirmed_shifts(connection, &bundle.confirmed_shifts).await?;
    apply_attendance(connection, &bundle.attendance).await?;
    let payroll_summary = canonicalize_payroll_summary_csv(&bundle.payroll_summary)?;
    apply_payroll_summaries(connection, import_run_id, &payroll_summary.csv).await?;
    apply_store_expenses(connection, &bundle.store_expenses).await?;

    for (entity, csv) in bundle.files() {
        archive_source_rows(connection, import_run_id, entity, csv.as_bytes()).await?;
    }
    Ok(report.valid_count)
}

async fn update_staff_profile_connection(
    connection: &mut SqliteConnection,
    row: &[String],
) -> Result<(), MigrationImportError> {
    let transport_cost = row
        .get(8)
        .filter(|_| row.len() == EXTENDED_STAFF_HEADERS.len())
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<f64>()
                .map_err(|_| MigrationImportError::InvalidInput)
        })
        .transpose()?
        .unwrap_or(0.0);
    sqlx::query("UPDATE staff SET name = ?, email = NULLIF(?, ''), phone = ?, join_date = ?, note = ?, transport_cost = ?, transport_cost_configured = ?, shift_visibility = ? WHERE staff_id = ?")
        .bind(&row[1])
        .bind(&row[2])
        .bind(&row[4])
        .bind(&row[6])
        .bind(&row[7])
        .bind(transport_cost)
        .bind(i64::from(row.len() == EXTENDED_STAFF_HEADERS.len() && !row[8].is_empty()))
        .bind(row.get(9).map(String::as_str).unwrap_or_default())
        .bind(&row[0])
        .execute(&mut *connection)
        .await
        .map_err(|_| MigrationImportError::Database)?;
    Ok(())
}

async fn insert_staff_row(
    connection: &mut SqliteConnection,
    row: &[String],
) -> Result<(), MigrationImportError> {
    let transport_cost = row
        .get(8)
        .filter(|_| row.len() == EXTENDED_STAFF_HEADERS.len())
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<f64>()
                .map_err(|_| MigrationImportError::InvalidInput)
        })
        .transpose()?
        .unwrap_or(0.0);
    sqlx::query("INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility, transport_cost_configured) VALUES (?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&row[0])
        .bind(&row[1])
        .bind(&row[2])
        .bind(&row[3])
        .bind(&row[4])
        .bind(&row[5])
        .bind(&row[6])
        .bind(&row[7])
        .bind(transport_cost)
        .bind(row.get(9).map(String::as_str).unwrap_or_default())
        .bind(i64::from(row.len() == EXTENDED_STAFF_HEADERS.len() && !row[8].is_empty()))
        .execute(&mut *connection)
        .await
        .map_err(|_| MigrationImportError::Database)?;
    Ok(())
}

async fn apply_settings(
    connection: &mut SqliteConnection,
    operator_staff_id: &str,
    store_settings_csv: &str,
    global_settings_csv: &str,
) -> Result<(), MigrationImportError> {
    let store_settings =
        parse_csv(store_settings_csv.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in store_settings.rows {
        if row[1] == "timezone" {
            sqlx::query("UPDATE stores SET timezone = ? WHERE store_id = ?")
                .bind(&row[2])
                .bind(&row[0])
                .execute(&mut *connection)
                .await
                .map_err(|_| MigrationImportError::Database)?;
        } else {
            sqlx::query("INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES (?, ?, ?)")
                .bind(&row[0])
                .bind(&row[1])
                .bind(&row[2])
                .execute(&mut *connection)
                .await
                .map_err(|_| MigrationImportError::Database)?;
        }
    }
    let global_settings = parse_csv(global_settings_csv.as_bytes())
        .map_err(|_| MigrationImportError::InvalidInput)?;
    for row in global_settings.rows {
        sqlx::query(
            "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?)",
        )
        .bind(&row[0])
        .bind(&row[1])
        .bind(operator_staff_id)
        .execute(&mut *connection)
        .await
        .map_err(|_| MigrationImportError::Database)?;
    }
    Ok(())
}

async fn apply_shift_requests(
    connection: &mut SqliteConnection,
    input: &str,
) -> Result<(), MigrationImportError> {
    let parsed = parse_csv(input.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in parsed.rows {
        sqlx::query("INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&row[0])
            .bind(&row[1])
            .bind(&row[2])
            .bind(&row[3])
            .bind(&row[4])
            .bind(&row[5])
            .bind(&row[6])
            .bind(&row[7])
            .execute(&mut *connection)
            .await
            .map_err(|_| MigrationImportError::Database)?;
    }
    Ok(())
}

async fn apply_confirmed_shifts(
    connection: &mut SqliteConnection,
    input: &str,
) -> Result<(), MigrationImportError> {
    let parsed = parse_csv(input.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in parsed.rows {
        sqlx::query("INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at) VALUES ('SH' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&row[1])
            .bind(&row[2])
            .bind(&row[3])
            .bind(&row[4])
            .bind(&row[5])
            .bind(&row[6])
            .bind(&row[7])
            .bind(&row[8])
            .execute(&mut *connection)
            .await
            .map_err(|_| MigrationImportError::Database)?;
    }
    Ok(())
}

async fn apply_attendance(
    connection: &mut SqliteConnection,
    input: &str,
) -> Result<(), MigrationImportError> {
    let parsed = parse_csv(input.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in parsed.rows {
        let clock_in = parse_unix_seconds(&row[5]).ok_or(MigrationImportError::InvalidInput)?;
        let clock_out = parse_optional_unix_seconds(&row[6])?;
        let original_break = parse_optional_i64(&row[8])?.or(parse_optional_i64(&row[7])?);
        let clock_in_qr = i64::from(row[21] == "yes");
        let transport_cost = parse_optional_f64(&row[24])?;
        let overtime_override = parse_optional_i64(&row[23])?;
        let payroll_break = original_break;
        let base_pay = parse_optional_i64(&row[17])?;
        let night_pay = parse_optional_i64(&row[18])?;
        let overtime_pay = parse_optional_i64(&row[19])?;
        let total_pay = parse_optional_i64(&row[20])?;
        let attendance_id = sqlx::query_scalar::<_, i64>("INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, clock_in_original_at, clock_out_original_at, break_minutes, memo, transport_cost, overtime_minutes_override, payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?) RETURNING attendance_id")
            .bind(&row[2])
            .bind(&row[1])
            .bind(&row[3])
            .bind(clock_in)
            .bind(clock_in_qr)
            .bind(clock_out)
            .bind(clock_in)
            .bind(clock_out)
            .bind(original_break)
            .bind(&row[13])
            .bind(transport_cost)
            .bind(overtime_override)
            .bind(payroll_break)
            .bind(base_pay)
            .bind(night_pay)
            .bind(overtime_pay)
            .bind(total_pay)
            .fetch_one(&mut *connection)
            .await
            .map_err(|_| MigrationImportError::Database)?;
        if let Some(other_cost) = parse_optional_i64(&row[25])? {
            sqlx::query("INSERT INTO daily_other_expenses (attendance_id, amount_yen, memo) VALUES (?, ?, NULLIF(trim(?), ''))")
                .bind(attendance_id)
                .bind(other_cost)
                .bind(&row[26])
                .execute(&mut *connection)
                .await
                .map_err(|_| MigrationImportError::Database)?;
        } else if !row[26].trim().is_empty() {
            sqlx::query("INSERT INTO daily_other_expenses (attendance_id, amount_yen, memo) VALUES (?, 0, NULLIF(trim(?), ''))")
                .bind(attendance_id)
                .bind(&row[26])
                .execute(&mut *connection)
                .await
                .map_err(|_| MigrationImportError::Database)?;
        }
    }
    Ok(())
}

fn parse_unix_seconds(value: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|date| date.timestamp())
}

fn parse_optional_unix_seconds(value: &str) -> Result<Option<i64>, MigrationImportError> {
    if value.is_empty() {
        return Ok(None);
    }
    parse_unix_seconds(value)
        .map(Some)
        .ok_or(MigrationImportError::InvalidInput)
}

fn parse_optional_i64(value: &str) -> Result<Option<i64>, MigrationImportError> {
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<i64>()
        .map(Some)
        .map_err(|_| MigrationImportError::InvalidInput)
}

fn parse_optional_f64(value: &str) -> Result<Option<f64>, MigrationImportError> {
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<f64>()
        .ok()
        .filter(|number| number.is_finite())
        .map(Some)
        .ok_or(MigrationImportError::InvalidInput)
}

async fn apply_payroll_summaries(
    connection: &mut SqliteConnection,
    import_run_id: i64,
    input: &str,
) -> Result<(), MigrationImportError> {
    let parsed = parse_csv(input.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in parsed.rows {
        let locked = i64::from(row[10] == "TRUE");
        sqlx::query("INSERT INTO migration_payroll_summaries (import_run_id, store_id, staff_id, target_month, total_worked_minutes, total_night_minutes, total_overtime_minutes, total_base_pay, total_night_pay, total_overtime_pay, total_pay, source_locked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(import_run_id)
            .bind(&row[0])
            .bind(&row[1])
            .bind(&row[2])
            .bind(row[3].parse::<i64>().map_err(|_| MigrationImportError::InvalidInput)?)
            .bind(row[4].parse::<i64>().map_err(|_| MigrationImportError::InvalidInput)?)
            .bind(row[5].parse::<i64>().map_err(|_| MigrationImportError::InvalidInput)?)
            .bind(row[6].parse::<i64>().map_err(|_| MigrationImportError::InvalidInput)?)
            .bind(row[7].parse::<i64>().map_err(|_| MigrationImportError::InvalidInput)?)
            .bind(row[8].parse::<i64>().map_err(|_| MigrationImportError::InvalidInput)?)
            .bind(row[9].parse::<i64>().map_err(|_| MigrationImportError::InvalidInput)?)
            .bind(locked)
            .execute(&mut *connection)
            .await
            .map_err(|_| MigrationImportError::Database)?;
    }
    Ok(())
}

async fn apply_store_expenses(
    connection: &mut SqliteConnection,
    input: &str,
) -> Result<(), MigrationImportError> {
    let parsed = parse_csv(input.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in parsed.rows {
        let creator_id = sqlx::query_scalar::<_, String>(
            "SELECT staff_id FROM staff WHERE lower(email) = lower(?)",
        )
        .bind(&row[6])
        .fetch_optional(&mut *connection)
        .await
        .map_err(|_| MigrationImportError::Database)?
        .ok_or(MigrationImportError::InvalidInput)?;
        sqlx::query("INSERT INTO store_expenses (expense_id, store_id, target_month, label, amount_yen, note, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&row[0])
            .bind(&row[1])
            .bind(&row[2])
            .bind(&row[3])
            .bind(row[4].parse::<i64>().map_err(|_| MigrationImportError::InvalidInput)?)
            .bind(&row[5])
            .bind(creator_id)
            .bind(&row[7])
            .execute(&mut *connection)
            .await
            .map_err(|_| MigrationImportError::Database)?;
    }
    Ok(())
}

async fn archive_source_rows(
    connection: &mut SqliteConnection,
    import_run_id: i64,
    entity: &str,
    input: &[u8],
) -> Result<(), MigrationImportError> {
    let parsed = parse_csv(input).map_err(|_| MigrationImportError::InvalidInput)?;
    for (index, row) in parsed.rows.iter().enumerate() {
        let mut key = source_record_key(entity, row).ok_or(MigrationImportError::InvalidInput)?;
        if entity == "payroll_summary" {
            key.push_str(&format!(":source_row_{}", index + 2));
        }
        let key = if key.len() <= 256 {
            key
        } else {
            format!("sha256:{:x}", Sha256::digest(key.as_bytes()))
        };
        let record_json = serde_json::to_string(row).map_err(|_| MigrationImportError::Database)?;
        sqlx::query("INSERT INTO migration_source_records (source_entity, source_key, import_run_id, line_number, record_json) VALUES (?, ?, ?, ?, ?)")
            .bind(entity)
            .bind(key)
            .bind(import_run_id)
            .bind((index + 2) as i64)
            .bind(record_json)
            .execute(&mut *connection)
            .await
            .map_err(|_| MigrationImportError::Database)?;
    }
    Ok(())
}

fn source_record_key(entity: &str, row: &[String]) -> Option<String> {
    match entity {
        "staff" | "wage_history" | "stores" | "shift_requests" | "attendance"
        | "store_expenses" | "audit_log" => row.first().cloned(),
        "memberships" => Some(format!("{}:{}", row.first()?, row.get(1)?)),
        "store_settings" => Some(format!("{}:{}", row.first()?, row.get(1)?)),
        "global_settings" => row.first().cloned(),
        "confirmed_shifts" => row.first().cloned(),
        "payroll_summary" => Some(format!("{}:{}:{}", row.first()?, row.get(1)?, row.get(2)?)),
        _ => None,
    }
}

async fn validate_in_staging(
    stage: &SqlitePool,
    actor: &BootstrapStaff,
    bundle: &MigrationCsvBundle,
) -> Result<(Vec<MigrationEntityReport>, bool), MigrationImportError> {
    sqlx::query("INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility, transport_cost_configured) VALUES (?, ?, ?, 'admin', ?, 'active', ?, ?, ?, ?, ?)")
        .bind(&actor.staff_id)
        .bind(&actor.name)
        .bind(&actor.email)
        .bind(&actor.phone)
        .bind(&actor.join_date)
        .bind(&actor.note)
        .bind(actor.transport_cost)
        .bind(&actor.shift_visibility)
        .bind(actor.transport_cost_configured)
        .execute(stage)
        .await
        .map_err(|_| MigrationImportError::StagingDatabase)?;

    let BootstrapAdminSplit {
        rows_without_actor: staff_without_actor,
        actor_row,
        conflict,
    } = split_bootstrap_admin_row(&bundle.staff, &actor.staff_id)?;
    if conflict {
        return Ok((
            vec![single_issue_report(
                "staff",
                1,
                "bootstrap_admin_must_be_active_admin",
            )],
            actor_row.is_some(),
        ));
    }
    if let Some(row) = actor_row.as_ref() {
        update_staff_profile(stage, row).await?;
    }

    let staff_report = dry_run_staff_csv(stage, &staff_without_actor)
        .await
        .map(|report| summarize_report("staff", &report))
        .unwrap_or_else(|_| single_issue_report("staff", 1, "invalid_file"));
    let stores_report = dry_run_store_csv(stage, bundle.stores.as_bytes())
        .await
        .map(|report| summarize_report("stores", &report))
        .unwrap_or_else(|_| single_issue_report("stores", 1, "invalid_file"));
    let base_failed = staff_report.invalid_count + staff_report.duplicate_count > 0
        || stores_report.invalid_count + stores_report.duplicate_count > 0;
    let mut entities = vec![staff_report, stores_report];
    if base_failed {
        adjust_staff_report_for_reused_actor(&mut entities[0], actor_row.is_some());
        return Ok((entities, actor_row.is_some()));
    }

    seed_staging_stores(stage, &bundle.stores).await?;
    seed_staging_staff(stage, &staff_without_actor).await?;
    let (memberships, membership_report) = validate_memberships(stage, &bundle.memberships).await?;
    entities.push(membership_report);
    if entities[2].invalid_count > 0 || entities[2].duplicate_count > 0 {
        adjust_staff_report_for_reused_actor(&mut entities[0], actor_row.is_some());
        return Ok((entities, actor_row.is_some()));
    }
    for (store_id, staff_id) in &memberships {
        sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES (?, ?)")
            .bind(staff_id)
            .bind(store_id)
            .execute(stage)
            .await
            .map_err(|_| MigrationImportError::StagingDatabase)?;
    }

    entities.extend(validate_remaining_entities(stage, bundle).await?);
    adjust_staff_report_for_reused_actor(&mut entities[0], actor_row.is_some());
    Ok((entities, actor_row.is_some()))
}

async fn validate_remaining_entities(
    stage: &SqlitePool,
    bundle: &MigrationCsvBundle,
) -> Result<Vec<MigrationEntityReport>, MigrationImportError> {
    let mut reports = Vec::new();
    let settings_store = dry_run_settings_csv(stage, bundle.store_settings.as_bytes())
        .await
        .map(|report| summarize_report("store_settings", &report))
        .unwrap_or_else(|_| single_issue_report("store_settings", 1, "invalid_file"));
    reports.push(settings_store);
    let settings_global = dry_run_settings_csv(stage, bundle.global_settings.as_bytes())
        .await
        .map(|report| summarize_report("global_settings", &report))
        .unwrap_or_else(|_| single_issue_report("global_settings", 1, "invalid_file"));
    reports.push(settings_global);
    reports.push(
        dry_run_wage_history_csv(stage, bundle.wage_history.as_bytes())
            .await
            .map(|report| summarize_report("wage_history", &report))
            .unwrap_or_else(|_| single_issue_report("wage_history", 1, "invalid_file")),
    );
    reports.push(
        dry_run_shift_request_csv(stage, bundle.shift_requests.as_bytes())
            .await
            .map(|report| summarize_report("shift_requests", &report))
            .unwrap_or_else(|_| single_issue_report("shift_requests", 1, "invalid_file")),
    );

    let (confirmed_csv, mut confirmed_metadata_report) =
        prepare_confirmed_shift_dry_run(&bundle.confirmed_shifts)?;
    let mut confirmed_report = dry_run_confirmed_shift_csv(stage, &confirmed_csv)
        .await
        .map(|report| summarize_report("confirmed_shifts", &report))
        .unwrap_or_else(|_| single_issue_report("confirmed_shifts", 1, "invalid_file"));
    merge_issues(&mut confirmed_report, &mut confirmed_metadata_report);
    reports.push(confirmed_report);
    reports.push(
        dry_run_attendance_csv(stage, bundle.attendance.as_bytes())
            .await
            .map(|report| summarize_report("attendance", &report))
            .unwrap_or_else(|_| single_issue_report("attendance", 1, "invalid_file")),
    );
    let payroll_report = match canonicalize_payroll_summary_csv(&bundle.payroll_summary) {
        Ok(canonical) => match dry_run_payroll_summary_csv(stage, canonical.csv.as_bytes()).await {
            Ok(dry_run) => {
                let mut report = summarize_report("payroll_summary", &dry_run);
                let collapsed_count = canonical
                    .collapsed_source_rows
                    .iter()
                    .map(|(_, source_rows)| source_rows.len())
                    .sum::<usize>();
                for (canonical_row_index, source_row_indexes) in &canonical.collapsed_source_rows {
                    if source_row_indexes.is_empty() {
                        continue;
                    }
                    let row_report = dry_run.rows.get(*canonical_row_index);
                    if row_report.is_some_and(|row| row.status == PayrollSummaryCsvRowStatus::Valid)
                    {
                        report.valid_count += source_row_indexes.len();
                    } else {
                        let errors = row_report
                            .and_then(|row| serde_json::to_value(&row.errors).ok())
                            .and_then(|value| value.as_array().cloned())
                            .into_iter()
                            .flatten()
                            .filter_map(|error| error.as_str().map(str::to_owned))
                            .collect::<Vec<_>>();
                        for source_row_index in source_row_indexes {
                            report.invalid_count += 1;
                            report.issues.push(MigrationRowIssue {
                                line_number: (source_row_index + 2) as u64,
                                errors: if errors.is_empty() {
                                    vec!["duplicate_of_invalid_payroll_summary".to_owned()]
                                } else {
                                    errors.clone()
                                },
                            });
                        }
                    }
                }
                report.total_rows += collapsed_count;
                report
            }
            Err(_) => single_issue_report("payroll_summary", 1, "invalid_file"),
        },
        Err(_) => single_issue_report("payroll_summary", 1, "invalid_file"),
    };
    reports.push(payroll_report);
    reports.push(
        dry_run_store_expense_csv(stage, bundle.store_expenses.as_bytes())
            .await
            .map(|report| summarize_report("store_expenses", &report))
            .unwrap_or_else(|_| single_issue_report("store_expenses", 1, "invalid_file")),
    );
    reports.push(validate_audit_log(&bundle.audit_log)?);
    Ok(reports)
}

fn summarize_report<T: Serialize>(entity: &str, report: &T) -> MigrationEntityReport {
    let value = serde_json::to_value(report).unwrap_or_default();
    let total_rows = value
        .get("totalRows")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as usize;
    let valid_count = value
        .get("validCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as usize;
    let duplicate_count = value
        .get("duplicateCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as usize;
    let invalid_count = value
        .get("invalidCount")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(total_rows.saturating_sub(valid_count + duplicate_count) as u64)
        as usize;
    let issues = value
        .get("rows")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let status = row.get("status")?.as_str()?;
            if status == "valid" {
                return None;
            }
            let line_number = row.get("lineNumber")?.as_u64()?;
            let errors = row
                .get("errors")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect();
            Some(MigrationRowIssue {
                line_number,
                errors,
            })
        })
        .collect();
    MigrationEntityReport {
        entity: entity.to_owned(),
        total_rows,
        valid_count,
        duplicate_count,
        invalid_count,
        issues,
    }
}

fn single_issue_report(entity: &str, total_rows: usize, error: &str) -> MigrationEntityReport {
    MigrationEntityReport {
        entity: entity.to_owned(),
        total_rows,
        valid_count: 0,
        duplicate_count: 0,
        invalid_count: total_rows.max(1),
        issues: vec![MigrationRowIssue {
            line_number: 1,
            errors: vec![error.to_owned()],
        }],
    }
}

fn adjust_staff_report_for_reused_actor(report: &mut MigrationEntityReport, reused: bool) {
    if reused {
        report.total_rows += 1;
        report.valid_count += 1;
    }
}

fn report_totals(reports: &[MigrationEntityReport]) -> (usize, usize, usize, usize) {
    reports.iter().fold((0, 0, 0, 0), |total, report| {
        (
            total.0 + report.total_rows,
            total.1 + report.valid_count,
            total.2 + report.duplicate_count,
            total.3 + report.invalid_count,
        )
    })
}

fn validate_bundle_size(bundle: &MigrationCsvBundle) -> Result<(), MigrationImportError> {
    let sizes = bundle
        .files()
        .into_iter()
        .map(|(_, contents)| contents.len())
        .collect::<Vec<_>>();
    if sizes.iter().any(|size| *size > MAX_FILE_BYTES)
        || sizes.iter().sum::<usize>() > MAX_BUNDLE_BYTES
    {
        return Err(MigrationImportError::InvalidInput);
    }
    Ok(())
}

fn bundle_sha256(bundle: &MigrationCsvBundle) -> String {
    let mut hasher = Sha256::new();
    for (name, contents) in bundle.files() {
        hasher.update((name.len() as u64).to_be_bytes());
        hasher.update(name.as_bytes());
        hasher.update((contents.len() as u64).to_be_bytes());
        hasher.update(contents.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

impl MigrationCsvBundle {
    fn files(&self) -> [(&'static str, &String); 12] {
        [
            ("staff", &self.staff),
            ("wage_history", &self.wage_history),
            ("stores", &self.stores),
            ("memberships", &self.memberships),
            ("store_settings", &self.store_settings),
            ("global_settings", &self.global_settings),
            ("shift_requests", &self.shift_requests),
            ("confirmed_shifts", &self.confirmed_shifts),
            ("attendance", &self.attendance),
            ("payroll_summary", &self.payroll_summary),
            ("store_expenses", &self.store_expenses),
            ("audit_log", &self.audit_log),
        ]
    }
}

async fn create_staging_database() -> Result<(SqlitePool, PathBuf), MigrationImportError> {
    let id = NEXT_STAGING_DB_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-migration-stage-{}-{id}.sqlite3",
        std::process::id()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&path)
        .map_err(|_| MigrationImportError::StagingDatabase)?;
    drop(file);
    let pool = match connect_and_migrate(&path).await {
        Ok(pool) => pool,
        Err(_) => {
            remove_staging_database(&path).await?;
            return Err(MigrationImportError::StagingDatabase);
        }
    };
    Ok((pool, path))
}

async fn remove_staging_database(path: &Path) -> Result<(), MigrationImportError> {
    for path in [
        path.to_path_buf(),
        path.with_extension("sqlite3-wal"),
        path.with_extension("sqlite3-shm"),
    ] {
        let mut attempt = 0;
        loop {
            match std::fs::remove_file(&path) {
                Ok(()) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(error)
                    if cfg!(windows)
                        && matches!(error.raw_os_error(), Some(32 | 33))
                        && attempt < STAGING_REMOVE_RETRY_LIMIT =>
                {
                    attempt += 1;
                    tokio::time::sleep(STAGING_REMOVE_RETRY_DELAY).await;
                }
                Err(_) => return Err(MigrationImportError::StagingDatabase),
            }
        }
    }
    Ok(())
}

fn parse_csv(input: &[u8]) -> Result<ParsedCsv, ()> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let mut raw_headers = StringRecord::new();
    if !reader.read_record(&mut raw_headers).map_err(|_| ())? {
        return Err(());
    }
    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect();
    let mut rows = Vec::new();
    loop {
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => rows.push(record.iter().map(str::to_owned).collect()),
            Err(_) => return Err(()),
        }
    }
    Ok(ParsedCsv { headers, rows })
}

fn encode_csv(headers: &[String], rows: &[Vec<String>]) -> Result<Vec<u8>, ()> {
    let mut writer = WriterBuilder::new().from_writer(Vec::new());
    writer.write_record(headers).map_err(|_| ())?;
    for row in rows {
        writer.write_record(row).map_err(|_| ())?;
    }
    writer.into_inner().map_err(|_| ()).map_err(|_| ())
}

fn split_bootstrap_admin_row(
    input: &str,
    operator_staff_id: &str,
) -> Result<BootstrapAdminSplit, MigrationImportError> {
    let parsed = parse_csv(input.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    if parsed.headers != STAFF_HEADERS && parsed.headers != EXTENDED_STAFF_HEADERS {
        return Ok(BootstrapAdminSplit {
            rows_without_actor: input.as_bytes().to_vec(),
            actor_row: None,
            conflict: false,
        });
    }
    let mut retained = Vec::new();
    let mut matching_actor = None;
    let mut conflict = None;
    for row in parsed.rows {
        if row.first().is_some_and(|id| id == operator_staff_id) && matching_actor.is_none() {
            let is_admin = row.get(3).is_some_and(|role| role == "admin");
            let is_active = row.get(5).is_some_and(|status| status == "active");
            if is_admin && is_active {
                matching_actor = Some(row);
            } else {
                conflict = Some(());
                retained.push(row);
            }
        } else {
            retained.push(row);
        }
    }
    let encoded =
        encode_csv(&parsed.headers, &retained).map_err(|_| MigrationImportError::InvalidInput)?;
    Ok(BootstrapAdminSplit {
        rows_without_actor: encoded,
        actor_row: matching_actor,
        conflict: conflict.is_some(),
    })
}

async fn update_staff_profile(
    pool: &SqlitePool,
    row: &[String],
) -> Result<(), MigrationImportError> {
    let transport_cost = row
        .get(8)
        .filter(|_| row.len() == EXTENDED_STAFF_HEADERS.len())
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<f64>()
                .map_err(|_| MigrationImportError::InvalidInput)
        })
        .transpose()?
        .unwrap_or(0.0);
    let shift_visibility = row.get(9).map(String::as_str).unwrap_or_default();
    sqlx::query("UPDATE staff SET name = ?, email = NULLIF(?, ''), phone = ?, join_date = ?, note = ?, transport_cost = ?, transport_cost_configured = ?, shift_visibility = ? WHERE staff_id = ?")
        .bind(&row[1])
        .bind(&row[2])
        .bind(&row[4])
        .bind(&row[6])
        .bind(&row[7])
        .bind(transport_cost)
        .bind(i64::from(row.len() == EXTENDED_STAFF_HEADERS.len() && !row[8].is_empty()))
        .bind(shift_visibility)
        .bind(&row[0])
        .execute(pool)
        .await
        .map_err(|_| MigrationImportError::StagingDatabase)?;
    Ok(())
}

async fn seed_staging_stores(pool: &SqlitePool, input: &str) -> Result<(), MigrationImportError> {
    let parsed = parse_csv(input.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    if parsed.headers != STORE_HEADERS {
        return Err(MigrationImportError::InvalidInput);
    }
    for row in parsed.rows {
        if row.len() != STORE_HEADERS.len() {
            continue;
        }
        sqlx::query(
            "INSERT OR IGNORE INTO stores (store_id, name, timezone, status) VALUES (?, ?, ?, ?)",
        )
        .bind(&row[0])
        .bind(&row[1])
        .bind(&row[2])
        .bind(&row[3])
        .execute(pool)
        .await
        .map_err(|_| MigrationImportError::StagingDatabase)?;
    }
    Ok(())
}

async fn seed_staging_staff(pool: &SqlitePool, input: &[u8]) -> Result<(), MigrationImportError> {
    let parsed = parse_csv(input).map_err(|_| MigrationImportError::InvalidInput)?;
    for row in parsed.rows {
        if row.len() != STAFF_HEADERS.len() && row.len() != EXTENDED_STAFF_HEADERS.len() {
            continue;
        }
        let transport_cost = row
            .get(8)
            .filter(|_| row.len() == EXTENDED_STAFF_HEADERS.len())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<f64>().ok())
            .unwrap_or(0.0);
        let shift_visibility = row.get(9).map(String::as_str).unwrap_or_default();
        sqlx::query("INSERT OR IGNORE INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, shift_visibility, transport_cost_configured) VALUES (?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&row[0])
            .bind(&row[1])
            .bind(&row[2])
            .bind(&row[3])
            .bind(&row[4])
            .bind(&row[5])
            .bind(&row[6])
            .bind(&row[7])
            .bind(transport_cost)
            .bind(shift_visibility)
            .bind(i64::from(row.len() == EXTENDED_STAFF_HEADERS.len() && !row[8].is_empty()))
            .execute(pool)
            .await
            .map_err(|_| MigrationImportError::StagingDatabase)?;
    }
    Ok(())
}

fn membership_report(
    input: &str,
    stores: &HashSet<String>,
    staff: &HashSet<String>,
) -> (Vec<(String, String)>, MigrationEntityReport) {
    let Ok(parsed) = parse_csv(input.as_bytes()) else {
        return (
            Vec::new(),
            single_issue_report("memberships", 1, "invalid_file"),
        );
    };
    if parsed
        .headers
        .iter()
        .map(String::as_str)
        .ne(MEMBERSHIP_HEADERS)
    {
        return (
            Vec::new(),
            single_issue_report("memberships", 1, "invalid_header"),
        );
    }
    let mut known = HashSet::new();
    let mut memberships = Vec::new();
    let mut report = MigrationEntityReport {
        entity: "memberships".to_owned(),
        total_rows: parsed.rows.len(),
        valid_count: 0,
        duplicate_count: 0,
        invalid_count: 0,
        issues: Vec::new(),
    };
    for (index, row) in parsed.rows.iter().enumerate() {
        let line_number = (index + 2) as u64;
        let mut errors = Vec::new();
        if row.len() != MEMBERSHIP_HEADERS.len() {
            errors.push("invalid_column_count".to_owned());
        } else {
            if !stores.contains(&row[0]) {
                errors.push("unknown_store".to_owned());
            }
            if !staff.contains(&row[1]) {
                errors.push("unknown_staff".to_owned());
            }
            if !known.insert((row[0].clone(), row[1].clone())) {
                errors.push("duplicate_membership".to_owned());
            }
        }
        if errors.is_empty() {
            memberships.push((row[0].clone(), row[1].clone()));
            report.valid_count += 1;
        } else {
            report.invalid_count += 1;
            report.issues.push(MigrationRowIssue {
                line_number,
                errors,
            });
        }
    }
    (memberships, report)
}

async fn validate_memberships(
    stage: &SqlitePool,
    input: &str,
) -> Result<(Vec<(String, String)>, MigrationEntityReport), MigrationImportError> {
    let stores = sqlx::query_scalar::<_, String>("SELECT store_id FROM stores")
        .fetch_all(stage)
        .await
        .map_err(|_| MigrationImportError::StagingDatabase)?
        .into_iter()
        .collect::<HashSet<_>>();
    let staff = sqlx::query_scalar::<_, String>("SELECT staff_id FROM staff")
        .fetch_all(stage)
        .await
        .map_err(|_| MigrationImportError::StagingDatabase)?
        .into_iter()
        .collect::<HashSet<_>>();
    let (memberships, report) = membership_report(input, &stores, &staff);
    Ok((memberships, report))
}

fn validate_audit_log(input: &str) -> Result<MigrationEntityReport, MigrationImportError> {
    let Ok(parsed) = parse_csv(input.as_bytes()) else {
        return Ok(single_issue_report("audit_log", 1, "invalid_file"));
    };
    if parsed
        .headers
        .iter()
        .map(String::as_str)
        .ne(AUDIT_LOG_HEADERS)
    {
        return Ok(single_issue_report("audit_log", 1, "invalid_header"));
    }
    let mut ids = HashSet::new();
    let mut report = MigrationEntityReport {
        entity: "audit_log".to_owned(),
        total_rows: parsed.rows.len(),
        valid_count: 0,
        duplicate_count: 0,
        invalid_count: 0,
        issues: Vec::new(),
    };
    for (index, row) in parsed.rows.iter().enumerate() {
        let mut errors = Vec::new();
        if row.len() != AUDIT_LOG_HEADERS.len() {
            errors.push("invalid_column_count".to_owned());
        } else {
            if row[0].trim().is_empty() || row[0].chars().any(char::is_control) {
                errors.push("invalid_log_id".to_owned());
            }
            if row[1].trim().is_empty() || row[1].chars().any(char::is_control) {
                errors.push("invalid_timestamp".to_owned());
            }
            if row[2].trim().is_empty() || row[2].chars().any(char::is_control) {
                errors.push("invalid_actor_email".to_owned());
            }
            if !matches!(row[3].as_str(), "admin" | "staff") {
                errors.push("invalid_actor_role".to_owned());
            }
            if row[4].trim().is_empty()
                || row[4].chars().any(char::is_control)
                || row[5].trim().is_empty()
                || row[5].chars().any(char::is_control)
            {
                errors.push("invalid_audit_target".to_owned());
            }
            let allows_missing_target_id = row[4] == "EDIT_STAFF" && row[5] == "Staff";
            if (row[6].trim().is_empty() && !allows_missing_target_id)
                || row[6].chars().any(char::is_control)
            {
                errors.push("invalid_audit_target".to_owned());
            }
            if !ids.insert(row[0].clone()) {
                errors.push("duplicate_log_id".to_owned());
            }
        }
        if errors.is_empty() {
            report.valid_count += 1;
        } else {
            report.invalid_count += 1;
            report.issues.push(MigrationRowIssue {
                line_number: (index + 2) as u64,
                errors,
            });
        }
    }
    Ok(report)
}

fn canonicalize_payroll_summary_csv(
    input: &str,
) -> Result<CanonicalPayrollSummaryCsv, MigrationImportError> {
    let parsed = parse_csv(input.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    let mut writer = WriterBuilder::new().from_writer(Vec::new());
    writer
        .write_record(&parsed.headers)
        .map_err(|_| MigrationImportError::InvalidInput)?;

    let mut canonical_rows: Vec<Vec<String>> = Vec::with_capacity(parsed.rows.len());
    let mut first_row_by_key = std::collections::HashMap::<(String, String, String), usize>::new();
    let mut collapsed_source_rows = Vec::<Vec<usize>>::new();
    for (source_row_index, row) in parsed.rows.into_iter().enumerate() {
        if row.len() == 11
            && matches!(row[10].as_str(), "TRUE" | "FALSE")
            && valid_payroll_totals(&row[3..10]).is_some()
        {
            let key = (row[0].clone(), row[1].clone(), row[2].clone());
            if let Some(first_index) = first_row_by_key.get(&key).copied() {
                let first_row = &mut canonical_rows[first_index];
                if first_row.len() == 11
                    && matches!(first_row[10].as_str(), "TRUE" | "FALSE")
                    && valid_payroll_totals(&first_row[3..10]) == valid_payroll_totals(&row[3..10])
                {
                    if row[10] == "TRUE" {
                        first_row[10] = "TRUE".to_owned();
                    }
                    collapsed_source_rows[first_index].push(source_row_index);
                    continue;
                }
            } else {
                first_row_by_key.insert(key, canonical_rows.len());
            }
        }
        canonical_rows.push(row);
        collapsed_source_rows.push(Vec::new());
    }

    for row in canonical_rows {
        writer
            .write_record(&row)
            .map_err(|_| MigrationImportError::InvalidInput)?;
    }
    let bytes = writer
        .into_inner()
        .map_err(|_| MigrationImportError::InvalidInput)?;
    let csv = String::from_utf8(bytes).map_err(|_| MigrationImportError::InvalidInput)?;
    Ok(CanonicalPayrollSummaryCsv {
        csv,
        collapsed_source_rows: collapsed_source_rows.into_iter().enumerate().collect(),
    })
}

fn valid_payroll_totals(values: &[String]) -> Option<Vec<u64>> {
    if values.len() != 7 {
        return None;
    }
    values
        .iter()
        .map(|value| {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            value
                .parse::<u64>()
                .ok()
                .filter(|number| *number <= 9_007_199_254_740_991)
        })
        .collect()
}

fn prepare_confirmed_shift_dry_run(
    input: &str,
) -> Result<(Vec<u8>, MigrationEntityReport), MigrationImportError> {
    let parsed = parse_csv(input.as_bytes()).map_err(|_| MigrationImportError::InvalidInput)?;
    if parsed
        .headers
        .iter()
        .map(String::as_str)
        .ne(CONFIRMED_SHIFT_IMPORT_HEADERS)
    {
        return Ok((
            format!("{}\n", CONFIRMED_SHIFT_DRY_RUN_HEADERS.join(",")).into_bytes(),
            single_issue_report("confirmed_shifts", 1, "invalid_header"),
        ));
    }
    let mut csv_rows = Vec::with_capacity(parsed.rows.len());
    let mut source_ids = HashSet::new();
    let mut metadata_issues = Vec::new();
    for (index, row) in parsed.rows.iter().enumerate() {
        let mut errors = Vec::new();
        if row.len() != CONFIRMED_SHIFT_IMPORT_HEADERS.len() {
            errors.push("invalid_column_count".to_owned());
            csv_rows.push(vec![String::new(); CONFIRMED_SHIFT_DRY_RUN_HEADERS.len()]);
        } else {
            if row[0].trim().is_empty()
                || row[0].len() > 100
                || row[0].chars().any(char::is_control)
            {
                errors.push("invalid_source_shift_id".to_owned());
            }
            if !source_ids.insert(row[0].clone()) {
                errors.push("duplicate_source_shift_id".to_owned());
            }
            if row[7].len() > 254 || row[7].chars().any(char::is_control) {
                errors.push("invalid_created_by_email".to_owned());
            }
            if row[8].trim().is_empty()
                || row[8].len() > 100
                || row[8].chars().any(char::is_control)
                || DateTime::parse_from_rfc3339(&row[8]).is_err()
            {
                errors.push("invalid_updated_at".to_owned());
            }
            csv_rows.push(row[1..7].to_vec());
        }
        if !errors.is_empty() {
            metadata_issues.push(MigrationRowIssue {
                line_number: (index + 2) as u64,
                errors,
            });
        }
    }
    let headers = CONFIRMED_SHIFT_DRY_RUN_HEADERS
        .iter()
        .map(|header| (*header).to_owned())
        .collect::<Vec<_>>();
    let bytes = encode_csv(&headers, &csv_rows).map_err(|_| MigrationImportError::InvalidInput)?;
    Ok((
        bytes,
        MigrationEntityReport {
            entity: "confirmed_shifts".to_owned(),
            total_rows: parsed.rows.len(),
            valid_count: parsed.rows.len().saturating_sub(metadata_issues.len()),
            duplicate_count: 0,
            invalid_count: metadata_issues.len(),
            issues: metadata_issues,
        },
    ))
}

fn merge_issues(report: &mut MigrationEntityReport, metadata: &mut MigrationEntityReport) {
    report.total_rows = report.total_rows.max(metadata.total_rows);
    report.issues.append(&mut metadata.issues);
    report.issues.sort_by_key(|issue| issue.line_number);
    report.issues.dedup_by(|later, earlier| {
        if later.line_number == earlier.line_number {
            earlier.errors.append(&mut later.errors);
            earlier.errors.sort();
            earlier.errors.dedup();
            true
        } else {
            false
        }
    });
    report.invalid_count = report.issues.len();
    report.valid_count = report
        .total_rows
        .saturating_sub(report.invalid_count + report.duplicate_count);
}

async fn target_is_pristine(
    pool: &SqlitePool,
    operator_staff_id: &str,
) -> Result<bool, MigrationImportError> {
    let active_admin: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND role = 'admin' AND status = 'active')",
    )
    .bind(operator_staff_id)
    .fetch_one(pool)
    .await
    .map_err(|_| MigrationImportError::Database)?;
    if !active_admin {
        return Ok(false);
    }
    let counts = sqlx::query_as::<_, (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64)>(
        "SELECT (SELECT count(*) FROM staff), (SELECT count(*) FROM stores), (SELECT count(*) FROM staff_store_memberships), (SELECT count(*) FROM wage_history), (SELECT count(*) FROM shift_requests), (SELECT count(*) FROM confirmed_shifts), (SELECT count(*) FROM attendance), (SELECT count(*) FROM store_settings), (SELECT count(*) FROM global_settings), (SELECT count(*) FROM payroll_month_locks), (SELECT count(*) FROM store_expenses), (SELECT count(*) FROM audit_log), (SELECT count(*) FROM migration_source_records), (SELECT count(*) FROM migration_payroll_summaries)",
    )
    .fetch_one(pool)
    .await
    .map_err(|_| MigrationImportError::Database)?;
    let domain_counts = [
        counts.1, counts.2, counts.3, counts.4, counts.5, counts.6, counts.7, counts.8, counts.9,
        counts.10, counts.11, counts.12, counts.13,
    ];
    Ok(counts.0 == 1 && domain_counts.iter().all(|count| *count == 0))
}

async fn completed_import(
    pool: &SqlitePool,
    hash: &str,
) -> Result<Option<MigrationApplyResult>, MigrationImportError> {
    let result_json = sqlx::query_scalar::<_, String>(
        "SELECT result_json FROM migration_import_runs WHERE source_sha256 = ? AND outcome = 'succeeded' LIMIT 1",
    )
    .bind(hash)
    .fetch_optional(pool)
    .await
    .map_err(|_| MigrationImportError::Database)?;
    result_json
        .map(|json| serde_json::from_str(&json).map_err(|_| MigrationImportError::Database))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::{
        canonicalize_payroll_summary_csv, parse_csv, remove_staging_database, validate_audit_log,
    };

    const PAYROLL_HEADER: &str = "StoreId,StaffId,TargetMonth,TotalWorkedMinutes,TotalNightMinutes,TotalOvertimeMinutes,TotalBasePay,TotalNightPay,TotalOvertimePay,TotalPay,Locked";

    #[test]
    fn identical_payroll_rows_collapse_and_preserve_a_locked_copy() {
        let input = format!(
            "{PAYROLL_HEADER}\nS1,U1,2025-01,120,5,0,1500,100,0,1600,FALSE\nS1,U1,2025-01,120,5,0,1500,100,0,1600,TRUE\n"
        );

        let canonicalized = canonicalize_payroll_summary_csv(&input).unwrap();
        let canonical = parse_csv(canonicalized.csv.as_bytes()).unwrap();

        assert_eq!(canonical.rows.len(), 1);
        assert_eq!(canonical.rows[0][10], "TRUE");
        assert_eq!(canonicalized.collapsed_source_rows, vec![(0, vec![1])]);
    }

    #[test]
    fn payroll_rows_with_different_totals_remain_for_dry_run_rejection() {
        let input = format!(
            "{PAYROLL_HEADER}\nS1,U1,2025-01,120,5,0,1500,100,0,1600,FALSE\nS1,U1,2025-01,120,5,0,1500,100,0,1601,FALSE\n"
        );

        let canonicalized = canonicalize_payroll_summary_csv(&input).unwrap();
        let canonical = parse_csv(canonicalized.csv.as_bytes()).unwrap();

        assert_eq!(canonical.rows.len(), 2);
        assert_eq!(
            canonicalized.collapsed_source_rows,
            vec![(0, vec![]), (1, vec![])]
        );
    }

    #[test]
    fn blank_audit_target_id_is_allowed_only_for_staff_edit_records() {
        let input = concat!(
            "LogId,Timestamp,ActorEmail,ActorRole,Action,TargetTable,TargetId,BeforeValue,AfterValue\n",
            "L1,2025-01-01T00:00:00Z,admin@example.test,admin,EDIT_STAFF,Staff,,{},{}\n",
            "L2,2025-01-01T00:00:00Z,admin@example.test,admin,EDIT_ATTENDANCE,AttendanceLog,,{},{}\n"
        );

        let report = validate_audit_log(input).unwrap();

        assert_eq!(report.valid_count, 1);
        assert_eq!(report.invalid_count, 1);
        assert_eq!(report.issues[0].line_number, 3);
        assert_eq!(report.issues[0].errors, vec!["invalid_audit_target"]);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn stage_cleanup_retries_a_transient_windows_file_lock() {
        use std::{
            fs::{self, OpenOptions},
            os::windows::fs::OpenOptionsExt,
            thread,
            time::Duration,
        };

        let path = std::env::temp_dir().join(format!(
            "pallog-stage-cleanup-test-{}-{}.sqlite3",
            std::process::id(),
            super::NEXT_STAGING_DB_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::write(&path, b"synthetic staging database")
            .expect("test staging file should be created");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&path)
            .expect("test staging file should be exclusively locked");
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            drop(lock);
        });

        remove_staging_database(&path)
            .await
            .expect("cleanup should wait for the transient file lock");
        release.join().expect("lock release should finish");
        assert!(
            !path.exists(),
            "staging file should be removed after unlock"
        );
    }
}
