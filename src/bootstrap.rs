use std::error::Error;
use std::fmt::{Display, Formatter};

use sqlx::SqlitePool;

use crate::auth::{PasscodeError, generate_initial_passcode, hash_passcode};

/// Failures while creating the first administrator from a local CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapError {
    InvalidInput,
    ActiveAdminExists,
    StaffIdAlreadyExists,
    Passcode(PasscodeError),
    Database,
}

impl Display for BootstrapError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "bootstrap staff ID or name is invalid",
            Self::ActiveAdminExists => "an active administrator already exists",
            Self::StaffIdAlreadyExists => "the staff ID already exists",
            Self::Passcode(PasscodeError::RandomnessUnavailable) => {
                "secure passcode generation is unavailable"
            }
            Self::Passcode(_) => "secure passcode generation failed",
            Self::Database => "initial administrator could not be created",
        })
    }
}

impl Error for BootstrapError {}

/// Creates the first active admin atomically and returns its random passcode once.
/// Only the Argon2id hash is persisted; this function is not wired to an HTTP route.
pub async fn bootstrap_initial_admin(
    pool: &SqlitePool,
    staff_id: &str,
    name: &str,
) -> Result<String, BootstrapError> {
    if !valid_staff_id(staff_id) || !valid_name(name) {
        return Err(BootstrapError::InvalidInput);
    }

    let passcode = generate_initial_passcode().map_err(BootstrapError::Passcode)?;
    let password_hash = hash_passcode(&passcode).map_err(BootstrapError::Passcode)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| BootstrapError::Database)?;

    let active_admin_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff WHERE role = 'admin' AND status = 'active')",
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| BootstrapError::Database)?;
    if active_admin_exists {
        return Err(BootstrapError::ActiveAdminExists);
    }

    let staff_id_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ?)")
            .bind(staff_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| BootstrapError::Database)?;
    if staff_id_exists {
        return Err(BootstrapError::StaffIdAlreadyExists);
    }

    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, ?, 'admin', 'active', date('now'))",
    )
    .bind(staff_id)
    .bind(name)
    .execute(&mut *transaction)
    .await
    .map_err(|_| BootstrapError::Database)?;
    sqlx::query("INSERT INTO passcode_credentials (staff_id, password_hash) VALUES (?, ?)")
        .bind(staff_id)
        .bind(password_hash)
        .execute(&mut *transaction)
        .await
        .map_err(|_| BootstrapError::Database)?;

    transaction
        .commit()
        .await
        .map_err(|_| BootstrapError::Database)?;
    Ok(passcode)
}

fn valid_staff_id(value: &str) -> bool {
    !value.trim().is_empty()
        && value == value.trim()
        && value.len() <= 255
        && !value.chars().any(char::is_control)
}

fn valid_name(value: &str) -> bool {
    !value.trim().is_empty()
        && value == value.trim()
        && value.chars().count() <= 200
        && !value.chars().any(char::is_control)
}
