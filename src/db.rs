use std::error::Error;
use std::fmt::{Display, Formatter};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{FromRow, SqlitePool, migrate::MigrateError};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");
static NEXT_BACKUP_TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SqliteDiagnosticReport {
    pub status: &'static str,
    pub integrity_check: &'static str,
    pub integrity_issue_count: usize,
    pub foreign_key_check: &'static str,
    pub foreign_key_violation_count: usize,
    pub migrations: MigrationDiagnostic,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MigrationDiagnostic {
    pub status: &'static str,
    pub applied_count: usize,
    pub expected_count: usize,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseBackupReport {
    pub status: &'static str,
    pub integrity_check: &'static str,
    pub foreign_key_check: &'static str,
    pub migrations: MigrationDiagnostic,
    pub bytes: u64,
    pub table_counts: Vec<BackupTableCount>,
}

impl DatabaseBackupReport {
    pub fn table_count(&self, table: &str) -> Option<u64> {
        self.table_counts
            .iter()
            .find(|count| count.table == table)
            .map(|count| count.rows)
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupTableCount {
    pub table: &'static str,
    pub rows: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseRestoreReport {
    pub status: &'static str,
    pub integrity_check: &'static str,
    pub foreign_key_check: &'static str,
    pub migrations: MigrationDiagnostic,
    pub source_bytes: u64,
    pub restored_bytes: u64,
    pub table_counts: Vec<BackupTableCount>,
}

impl DatabaseRestoreReport {
    pub fn table_count(&self, table: &str) -> Option<u64> {
        self.table_counts
            .iter()
            .find(|count| count.table == table)
            .map(|count| count.rows)
    }
}

#[derive(Debug)]
pub enum DatabaseBackupError {
    InvalidPath,
    SameSourceAndTarget,
    TargetAlreadyExists,
    SourceMigrationDrift,
    SnapshotVerificationFailed,
    Sqlite(sqlx::Error),
    Io(io::Error),
}

impl Display for DatabaseBackupError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath => formatter.write_str("database backup path is invalid"),
            Self::SameSourceAndTarget => {
                formatter.write_str("database backup target must differ from its source")
            }
            Self::TargetAlreadyExists => {
                formatter.write_str("database backup target already exists")
            }
            Self::SourceMigrationDrift => {
                formatter.write_str("source database migrations do not match this application")
            }
            Self::SnapshotVerificationFailed => {
                formatter.write_str("database backup verification failed")
            }
            Self::Sqlite(_) => formatter.write_str("SQLite database backup failed"),
            Self::Io(_) => formatter.write_str("database backup file operation failed"),
        }
    }
}

impl Error for DatabaseBackupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

struct StagingBackup(PathBuf);

impl Drop for StagingBackup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[derive(FromRow)]
struct AppliedMigrationRecord {
    version: i64,
    success: bool,
    checksum: Vec<u8>,
}

/// Runs read-only SQLite integrity, foreign-key, and embedded migration checks.
/// The report intentionally contains status and aggregate counts only.
pub async fn diagnose_sqlite(pool: &SqlitePool) -> Result<SqliteDiagnosticReport, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let integrity_results = sqlx::query_scalar::<_, String>("PRAGMA integrity_check")
        .fetch_all(&mut *transaction)
        .await?;
    let integrity_ok = integrity_results.as_slice() == ["ok"];
    let integrity_issue_count = if integrity_ok {
        0
    } else {
        integrity_results.len().max(1)
    };

    let foreign_key_rows = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&mut *transaction)
        .await?;
    let foreign_key_violation_count = foreign_key_rows.len();
    let foreign_keys_ok = foreign_key_violation_count == 0;

    let applied = sqlx::query_as::<_, AppliedMigrationRecord>(
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut *transaction)
    .await?;
    let expected = MIGRATOR.iter().collect::<Vec<_>>();
    let migrations_current = expected.len() == applied.len()
        && expected.iter().zip(&applied).all(|(expected, applied)| {
            expected.version == applied.version
                && applied.success
                && expected.checksum.as_ref() == applied.checksum.as_slice()
        });
    let applied_count = applied.iter().filter(|migration| migration.success).count();

    let healthy = integrity_ok && foreign_keys_ok && migrations_current;
    transaction.commit().await?;
    Ok(SqliteDiagnosticReport {
        status: if healthy { "healthy" } else { "failed" },
        integrity_check: if integrity_ok { "ok" } else { "failed" },
        integrity_issue_count,
        foreign_key_check: if foreign_keys_ok { "ok" } else { "failed" },
        foreign_key_violation_count,
        migrations: MigrationDiagnostic {
            status: if migrations_current {
                "current"
            } else {
                "drift"
            },
            applied_count,
            expected_count: expected.len(),
        },
    })
}

/// Checks only embedded migration metadata for readiness probes.
/// Unlike `diagnose_sqlite`, this avoids full integrity and foreign-key scans.
pub async fn migrations_are_current(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let applied = sqlx::query_as::<_, AppliedMigrationRecord>(
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await?;
    let expected = MIGRATOR.iter().collect::<Vec<_>>();
    Ok(expected.len() == applied.len()
        && expected.iter().zip(&applied).all(|(expected, applied)| {
            expected.version == applied.version
                && applied.success
                && expected.checksum.as_ref() == applied.checksum.as_slice()
        }))
}

/// Creates a point-in-time SQLite snapshot with `VACUUM INTO`, verifies the
/// staged database, then publishes it without replacing an existing path.
/// The source is opened read-only and is never migrated or copied as a file.
pub async fn backup_database(
    source_path: impl AsRef<Path>,
    target_path: impl AsRef<Path>,
) -> Result<DatabaseBackupReport, DatabaseBackupError> {
    let source = source_path
        .as_ref()
        .canonicalize()
        .map_err(|_| DatabaseBackupError::InvalidPath)?;
    if !source.is_file() {
        return Err(DatabaseBackupError::InvalidPath);
    }
    let target = normalized_target_path(target_path.as_ref())?;
    if source == target {
        return Err(DatabaseBackupError::SameSourceAndTarget);
    }
    match fs::symlink_metadata(&target) {
        Ok(_) => return Err(DatabaseBackupError::TargetAlreadyExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(DatabaseBackupError::Io(error)),
    }

    let source_pool = open_read_only_pool(&source).await?;
    if !migrations_are_current(&source_pool)
        .await
        .map_err(DatabaseBackupError::Sqlite)?
    {
        source_pool.close().await;
        return Err(DatabaseBackupError::SourceMigrationDrift);
    }

    let target_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(DatabaseBackupError::InvalidPath)?;
    let staging = create_staging_backup(
        target.parent().ok_or(DatabaseBackupError::InvalidPath)?,
        target_name,
    )
    .map_err(DatabaseBackupError::Io)?;
    let staging_name = staging
        .0
        .to_str()
        .ok_or(DatabaseBackupError::InvalidPath)?
        .to_owned();

    sqlx::query("VACUUM INTO ?")
        .bind(staging_name)
        .execute(&source_pool)
        .await
        .map_err(DatabaseBackupError::Sqlite)?;
    source_pool.close().await;

    let snapshot_pool = open_read_only_pool(&staging.0).await?;
    let diagnostics = match diagnose_sqlite(&snapshot_pool).await {
        Ok(diagnostics) => diagnostics,
        Err(error) => {
            snapshot_pool.close().await;
            return Err(DatabaseBackupError::Sqlite(error));
        }
    };
    if diagnostics.status != "healthy" {
        snapshot_pool.close().await;
        return Err(DatabaseBackupError::SnapshotVerificationFailed);
    }
    let table_counts = backup_table_counts(&snapshot_pool).await;
    snapshot_pool.close().await;
    let table_counts = table_counts?;

    let bytes = fs::metadata(&staging.0)
        .map_err(DatabaseBackupError::Io)?
        .len();
    if bytes == 0 {
        return Err(DatabaseBackupError::SnapshotVerificationFailed);
    }
    OpenOptions::new()
        .write(true)
        .open(&staging.0)
        .and_then(|file| file.sync_all())
        .map_err(DatabaseBackupError::Io)?;
    fs::hard_link(&staging.0, &target).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            DatabaseBackupError::TargetAlreadyExists
        } else {
            DatabaseBackupError::Io(error)
        }
    })?;

    Ok(DatabaseBackupReport {
        status: "verified",
        integrity_check: diagnostics.integrity_check,
        foreign_key_check: diagnostics.foreign_key_check,
        migrations: diagnostics.migrations,
        bytes,
        table_counts,
    })
}

/// Restores a verified snapshot to a new isolated path without replacing any
/// existing database. The source is not modified and the target is published
/// only after diagnostics and representative counts match.
pub async fn restore_database(
    backup_path: impl AsRef<Path>,
    target_path: impl AsRef<Path>,
) -> Result<DatabaseRestoreReport, DatabaseBackupError> {
    let backup = backup_path
        .as_ref()
        .canonicalize()
        .map_err(|_| DatabaseBackupError::InvalidPath)?;
    if !backup.is_file() {
        return Err(DatabaseBackupError::InvalidPath);
    }
    let target = normalized_target_path(target_path.as_ref())?;
    if backup == target {
        return Err(DatabaseBackupError::SameSourceAndTarget);
    }
    match fs::symlink_metadata(&target) {
        Ok(_) => return Err(DatabaseBackupError::TargetAlreadyExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(DatabaseBackupError::Io(error)),
    }

    let backup_pool = open_read_only_pool(&backup).await?;
    let source_diagnostics = match diagnose_sqlite(&backup_pool).await {
        Ok(diagnostics) => diagnostics,
        Err(error) => {
            backup_pool.close().await;
            return Err(DatabaseBackupError::Sqlite(error));
        }
    };
    if source_diagnostics.migrations.status != "current" {
        backup_pool.close().await;
        return Err(DatabaseBackupError::SourceMigrationDrift);
    }
    if source_diagnostics.status != "healthy" {
        backup_pool.close().await;
        return Err(DatabaseBackupError::SnapshotVerificationFailed);
    }
    let source_counts = match backup_table_counts(&backup_pool).await {
        Ok(counts) => counts,
        Err(error) => {
            backup_pool.close().await;
            return Err(error);
        }
    };
    let source_bytes = fs::metadata(&backup)
        .map_err(DatabaseBackupError::Io)?
        .len();
    if source_bytes == 0 {
        backup_pool.close().await;
        return Err(DatabaseBackupError::SnapshotVerificationFailed);
    }

    let target_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(DatabaseBackupError::InvalidPath)?;
    let staging = create_staging_backup(
        target.parent().ok_or(DatabaseBackupError::InvalidPath)?,
        target_name,
    )
    .map_err(DatabaseBackupError::Io)?;
    let staging_name = staging
        .0
        .to_str()
        .ok_or(DatabaseBackupError::InvalidPath)?
        .to_owned();

    sqlx::query("VACUUM INTO ?")
        .bind(staging_name)
        .execute(&backup_pool)
        .await
        .map_err(DatabaseBackupError::Sqlite)?;
    backup_pool.close().await;

    let restored_pool = open_read_only_pool(&staging.0).await?;
    let restored_diagnostics = match diagnose_sqlite(&restored_pool).await {
        Ok(diagnostics) => diagnostics,
        Err(error) => {
            restored_pool.close().await;
            return Err(DatabaseBackupError::Sqlite(error));
        }
    };
    let restored_counts = backup_table_counts(&restored_pool).await;
    restored_pool.close().await;
    let restored_counts = restored_counts?;
    if restored_diagnostics.status != "healthy"
        || restored_diagnostics.migrations != source_diagnostics.migrations
        || restored_counts != source_counts
    {
        return Err(DatabaseBackupError::SnapshotVerificationFailed);
    }

    let restored_bytes = fs::metadata(&staging.0)
        .map_err(DatabaseBackupError::Io)?
        .len();
    if restored_bytes == 0 {
        return Err(DatabaseBackupError::SnapshotVerificationFailed);
    }
    OpenOptions::new()
        .write(true)
        .open(&staging.0)
        .and_then(|file| file.sync_all())
        .map_err(DatabaseBackupError::Io)?;
    fs::hard_link(&staging.0, &target).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            DatabaseBackupError::TargetAlreadyExists
        } else {
            DatabaseBackupError::Io(error)
        }
    })?;

    Ok(DatabaseRestoreReport {
        status: "verified",
        integrity_check: restored_diagnostics.integrity_check,
        foreign_key_check: restored_diagnostics.foreign_key_check,
        migrations: restored_diagnostics.migrations,
        source_bytes,
        restored_bytes,
        table_counts: restored_counts,
    })
}

/// Compares a configured database path with a prospective isolated target.
/// Missing source files are compared by canonical parent plus file name.
pub fn database_paths_match(
    configured_database: impl AsRef<Path>,
    target_path: impl AsRef<Path>,
) -> Result<bool, DatabaseBackupError> {
    let configured = match configured_database.as_ref().canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            normalized_target_path(configured_database.as_ref())?
        }
        Err(error) => return Err(DatabaseBackupError::Io(error)),
    };
    let target = normalized_target_path(target_path.as_ref())?;
    Ok(configured == target)
}

fn normalized_target_path(target: &Path) -> Result<PathBuf, DatabaseBackupError> {
    let name = target.file_name().ok_or(DatabaseBackupError::InvalidPath)?;
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .map_err(|_| DatabaseBackupError::InvalidPath)?;
    Ok(parent.join(name))
}

fn create_staging_backup(parent: &Path, target_name: &str) -> io::Result<StagingBackup> {
    for _ in 0..16 {
        let sequence = NEXT_BACKUP_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let nonce = OsRng.next_u64() ^ sequence;
        let name = format!(
            ".{target_name}.pallog-{}-{nonce:016x}.tmp",
            std::process::id()
        );
        let path = parent.join(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => {
                drop(file);
                return Ok(StagingBackup(path));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not reserve a temporary SQLite backup path",
    ))
}

async fn open_read_only_pool(path: &Path) -> Result<SqlitePool, DatabaseBackupError> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(10));
    SqlitePoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .map_err(DatabaseBackupError::Sqlite)
}

async fn backup_table_counts(
    pool: &SqlitePool,
) -> Result<Vec<BackupTableCount>, DatabaseBackupError> {
    const TABLES: [&str; 9] = [
        "stores",
        "staff",
        "staff_store_memberships",
        "shift_requests",
        "shift_request_intervals",
        "confirmed_shifts",
        "attendance",
        "audit_log",
        "store_expense_attachments",
    ];
    let mut counts = Vec::with_capacity(TABLES.len());
    for table in TABLES {
        let count = sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(pool)
            .await
            .map_err(DatabaseBackupError::Sqlite)?;
        let rows =
            u64::try_from(count).map_err(|_| DatabaseBackupError::SnapshotVerificationFailed)?;
        counts.push(BackupTableCount { table, rows });
    }
    Ok(counts)
}

/// Failures while connecting to SQLite or applying database migrations.
#[derive(Debug)]
pub enum DatabaseStartupError {
    Connect(sqlx::Error),
    Migration(MigrateError),
}

impl Display for DatabaseStartupError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(_) => formatter.write_str("failed to connect to SQLite"),
            Self::Migration(_) => formatter.write_str("failed to apply SQLite migrations"),
        }
    }
}

impl Error for DatabaseStartupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Connect(error) => Some(error),
            Self::Migration(error) => Some(error),
        }
    }
}

/// Opens a small SQLite pool and applies every embedded migration.
///
/// WAL allows readers to proceed while a writer is active. SQLite still has a
/// single writer, so a bounded pool plus a busy timeout avoids consuming VPS
/// resources while allowing brief concurrent write bursts to complete.
pub async fn connect_and_migrate(
    database_path: impl AsRef<Path>,
) -> Result<SqlitePool, DatabaseStartupError> {
    let options = SqliteConnectOptions::new()
        .filename(database_path.as_ref())
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(10));

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .map_err(DatabaseStartupError::Connect)?;

    MIGRATOR
        .run(&pool)
        .await
        .map_err(DatabaseStartupError::Migration)?;

    Ok(pool)
}
