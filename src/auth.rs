use crate::mcp_oauth::revoke_staff_grants;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::global_settings::{
    read_google_login_settings_in_transaction, read_passcode_login_settings_in_transaction,
};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use subtle::ConstantTimeEq;
use tokio::sync::{OnceCell, Semaphore};

const PASSCODE_LENGTH: usize = 8;
const PASSCODE_RANGE: u64 = 100_000_000;
const PASSCODE_ACCEPT_BOUND: u64 = (u32::MAX as u64 + 1) / PASSCODE_RANGE * PASSCODE_RANGE;
const ARGON2_MEMORY_KIB: u32 = 19 * 1024;
const ARGON2_ITERATIONS: u32 = 2;
const ARGON2_PARALLELISM: u32 = 1;
const ARGON2_OUTPUT_BYTES: usize = 32;
const ARGON2_PHC_PREFIX: &str = "$argon2id$v=19$m=19456,t=2,p=1$";
const PASSCODE_FAILURE_LIMIT: i64 = 5;
const PASSCODE_FAILURE_WINDOW_SECONDS: i64 = 15 * 60;
const PASSCODE_LOCK_SECONDS: i64 = 15 * 60;
const SESSION_IDLE_SECONDS: i64 = 30 * 60;
const SESSION_ABSOLUTE_SECONDS: i64 = 12 * 60 * 60;
const SESSION_TOKEN_BYTES: usize = 32;
const IP_FAILURE_LIMIT: i64 = 30;
const IP_FAILURE_WINDOW_SECONDS: i64 = 15 * 60;
const IP_LOCK_SECONDS: i64 = 15 * 60;
const ARGON2_MAX_CONCURRENCY: usize = 2;

static ARGON2_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
static DUMMY_PASSCODE_HASH: OnceCell<String> = OnceCell::const_new();

/// Failures while linking or resolving a Google identity for a shared staff account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthIdentityError {
    InvalidInput,
    StaffNotFound,
    Conflict,
    NotLinked,
    NotAuthorized,
    LastAuthenticationMethod,
    SessionInvalid,
    ClockUnavailable,
    Database,
}

impl Display for AuthIdentityError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput => formatter.write_str("Google identity input is invalid"),
            Self::StaffNotFound => formatter.write_str("staff account was not found"),
            Self::Conflict => formatter.write_str("Google identity is already linked"),
            Self::NotLinked => formatter.write_str("Google identity is not linked"),
            Self::NotAuthorized => formatter.write_str("administrator is not active"),
            Self::LastAuthenticationMethod => {
                formatter.write_str("cannot unlink the last usable authentication method")
            }
            Self::SessionInvalid => formatter.write_str("authenticated session is no longer valid"),
            Self::ClockUnavailable => formatter.write_str("system clock is unavailable"),
            Self::Database => formatter.write_str("Google identity operation failed"),
        }
    }
}

/// Administrator-facing Google link and bootstrap status for one staff account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminStaffGoogleIdentityStatus {
    pub linked: bool,
    pub passcode_configured: bool,
    pub email_bootstrap_eligible: bool,
}

impl Error for AuthIdentityError {}

/// Failures while generating, hashing, or verifying a passcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasscodeError {
    InvalidInput,
    InvalidHash,
    RandomnessUnavailable,
    HashOperationFailed,
}

impl Display for PasscodeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput => formatter.write_str("passcode must contain exactly 8 digits"),
            Self::InvalidHash => formatter.write_str("stored passcode hash is invalid"),
            Self::RandomnessUnavailable => formatter.write_str("secure randomness is unavailable"),
            Self::HashOperationFailed => formatter.write_str("passcode hash operation failed"),
        }
    }
}

impl Error for PasscodeError {}

/// Result returned for both an unknown account and an incorrect or locked passcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasscodeAttempt {
    Authenticated,
    InvalidCredentials,
}

/// Internal failure class for the public passcode login flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasscodeLoginError {
    Credential,
    Internal,
}

impl Display for PasscodeLoginError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("passcode login could not be completed")
    }
}

impl Error for PasscodeLoginError {}

/// Failures while creating or changing a stored passcode credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasscodeCredentialError {
    InvalidInput,
    NotFound,
    AlreadyConfigured,
    NotAuthorized,
    InvalidCredentials,
    RandomnessUnavailable,
    HashOperationFailed,
    ClockUnavailable,
    Database,
}

impl Display for PasscodeCredentialError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput => formatter.write_str("passcode credential input is invalid"),
            Self::NotFound => formatter.write_str("staff account was not found"),
            Self::AlreadyConfigured => formatter.write_str("passcode is already configured"),
            Self::NotAuthorized => formatter.write_str("administrator is not active"),
            Self::InvalidCredentials => formatter.write_str("invalid credentials"),
            Self::RandomnessUnavailable => formatter.write_str("secure randomness is unavailable"),
            Self::HashOperationFailed => formatter.write_str("passcode hash operation failed"),
            Self::ClockUnavailable => formatter.write_str("system clock is unavailable"),
            Self::Database => formatter.write_str("passcode credential operation failed"),
        }
    }
}

impl Error for PasscodeCredentialError {}

/// A newly issued credential returned to the administrator exactly once.
/// This intentionally does not implement `Debug` or `Serialize`.
pub struct AdminIssuedPasscode {
    passcode: String,
    reset: bool,
}

impl AdminIssuedPasscode {
    pub fn passcode(&self) -> &str {
        &self.passcode
    }

    pub fn reset(&self) -> bool {
        self.reset
    }
}

/// Errors encountered while creating, looking up, or revoking an authenticated session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    StaffUnavailable,
    RandomnessUnavailable,
    ClockUnavailable,
    Database,
}

impl Display for SessionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaffUnavailable => formatter.write_str("staff account is not active"),
            Self::RandomnessUnavailable => formatter.write_str("secure randomness is unavailable"),
            Self::ClockUnavailable => formatter.write_str("system clock is unavailable"),
            Self::Database => formatter.write_str("session operation failed"),
        }
    }
}

impl Error for SessionError {}

/// Plain tokens are returned only at creation; the database stores their SHA-256 hashes.
#[derive(Clone, PartialEq, Eq)]
pub struct NewSession {
    pub staff_id: String,
    pub role: String,
    pub session_token: String,
    pub csrf_token: String,
}

/// Verified identity attached to one request after session and CSRF checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedSession {
    staff_id: String,
    role: String,
    session_hash: [u8; SESSION_TOKEN_BYTES],
    csrf_hash: [u8; SESSION_TOKEN_BYTES],
}

impl AuthenticatedSession {
    pub fn staff_id(&self) -> &str {
        &self.staff_id
    }

    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }

    pub(crate) fn session_hash(&self) -> &[u8; SESSION_TOKEN_BYTES] {
        &self.session_hash
    }

    /// Builds the actor for an MCP bearer token already resolved against the database.
    /// The CSRF hash stays zeroed because bearer calls never use cookie-based CSRF checks.
    pub(crate) fn for_mcp_token(
        staff_id: String,
        role: String,
        token_hash: [u8; SESSION_TOKEN_BYTES],
    ) -> Self {
        Self {
            staff_id,
            role,
            session_hash: token_hash,
            csrf_hash: [0; SESSION_TOKEN_BYTES],
        }
    }
}

#[cfg(test)]
pub(crate) fn test_authenticated_session(
    staff_id: &str,
    role: &str,
    session_hash: [u8; SESSION_TOKEN_BYTES],
) -> AuthenticatedSession {
    AuthenticatedSession {
        staff_id: staff_id.to_owned(),
        role: role.to_owned(),
        session_hash,
        csrf_hash: [0; SESSION_TOKEN_BYTES],
    }
}

/// Creates a 256-bit opaque session and double-submit CSRF token for an active staff member.
pub async fn create_session(pool: &SqlitePool, staff_id: &str) -> Result<NewSession, SessionError> {
    let now = session_unix_now()?;
    let expires_at = now
        .checked_add(SESSION_ABSOLUTE_SECONDS)
        .ok_or(SessionError::ClockUnavailable)?;
    let role = sqlx::query_scalar::<_, String>(
        "SELECT role FROM staff WHERE staff_id = ? AND status = 'active'",
    )
    .bind(staff_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| SessionError::Database)?
    .ok_or(SessionError::StaffUnavailable)?;

    let (session_token, session_hash) = new_opaque_token()?;
    let (csrf_token, csrf_hash) = new_opaque_token()?;
    sqlx::query("DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at <= ?")
        .bind(now)
        .bind(now.saturating_sub(SESSION_IDLE_SECONDS))
        .execute(pool)
        .await
        .map_err(|_| SessionError::Database)?;
    let result = sqlx::query(
        "INSERT INTO sessions (session_hash, csrf_hash, staff_id, created_at, last_seen_at, expires_at) SELECT ?, ?, staff_id, ?, ?, ? FROM staff WHERE staff_id = ? AND status = 'active'",
    )
    .bind(session_hash.as_slice())
    .bind(csrf_hash.as_slice())
    .bind(now)
    .bind(now)
    .bind(expires_at)
    .bind(staff_id)
    .execute(pool)
    .await
    .map_err(|_| SessionError::Database)?;
    if result.rows_affected() == 0 {
        return Err(SessionError::StaffUnavailable);
    }

    Ok(NewSession {
        staff_id: staff_id.to_owned(),
        role,
        session_token,
        csrf_token,
    })
}

/// Looks up an opaque session, enforcing active staff, 30-minute idle and 12-hour absolute expiry.
pub async fn resolve_session(
    pool: &SqlitePool,
    token: &str,
) -> Result<Option<AuthenticatedSession>, SessionError> {
    let Some(session_hash) = opaque_token_hash(token) else {
        return Ok(None);
    };
    let now = session_unix_now()?;
    let idle_cutoff = now.saturating_sub(SESSION_IDLE_SECONDS);
    let row = sqlx::query_as::<_, SessionRow>(
        "SELECT sessions.staff_id, staff.role, sessions.csrf_hash FROM sessions INNER JOIN staff ON staff.staff_id = sessions.staff_id WHERE sessions.session_hash = ? AND staff.status = 'active' AND sessions.expires_at > ? AND sessions.last_seen_at > ?",
    )
    .bind(session_hash.as_slice())
    .bind(now)
    .bind(idle_cutoff)
    .fetch_optional(pool)
    .await
    .map_err(|_| SessionError::Database)?;
    let Some(row) = row else {
        return Ok(None);
    };

    let updated = sqlx::query(
        "UPDATE sessions SET last_seen_at = ? WHERE session_hash = ? AND expires_at > ? AND last_seen_at > ?",
    )
    .bind(now)
    .bind(session_hash.as_slice())
    .bind(now)
    .bind(idle_cutoff)
    .execute(pool)
    .await
    .map_err(|_| SessionError::Database)?;
    if updated.rows_affected() != 1 {
        return Ok(None);
    }

    let Ok(csrf_hash) = <[u8; SESSION_TOKEN_BYTES]>::try_from(row.csrf_hash) else {
        return Err(SessionError::Database);
    };

    Ok(Some(AuthenticatedSession {
        staff_id: row.staff_id,
        role: row.role,
        session_hash,
        csrf_hash,
    }))
}

/// Validates a CSRF token in constant time against the hash bound to a session.
pub fn csrf_token_valid(session: &AuthenticatedSession, token: &str) -> bool {
    let Some(token_hash) = opaque_token_hash(token) else {
        return false;
    };
    bool::from(session.csrf_hash.ct_eq(&token_hash))
}

/// Revokes a session. Malformed or already-revoked tokens are harmless no-ops.
pub async fn revoke_session(pool: &SqlitePool, token: &str) -> Result<(), SessionError> {
    let Some(session_hash) = opaque_token_hash(token) else {
        return Ok(());
    };
    sqlx::query("DELETE FROM sessions WHERE session_hash = ?")
        .bind(session_hash.as_slice())
        .execute(pool)
        .await
        .map_err(|_| SessionError::Database)?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    staff_id: String,
    role: String,
    csrf_hash: Vec<u8>,
}

pub(crate) fn new_opaque_token() -> Result<(String, [u8; SESSION_TOKEN_BYTES]), SessionError> {
    let mut token = [0; SESSION_TOKEN_BYTES];
    OsRng
        .try_fill_bytes(&mut token)
        .map_err(|_| SessionError::RandomnessUnavailable)?;
    let encoded = token
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("");
    let hash = Sha256::digest(encoded.as_bytes()).into();
    Ok((encoded, hash))
}

pub(crate) fn opaque_token_hash(token: &str) -> Option<[u8; SESSION_TOKEN_BYTES]> {
    if token.len() != SESSION_TOKEN_BYTES * 2 || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some(Sha256::digest(token.as_bytes()).into())
}

fn session_unix_now() -> Result<i64, SessionError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SessionError::ClockUnavailable)?
        .as_secs()
        .try_into()
        .map_err(|_| SessionError::ClockUnavailable)
}

/// Generates a uniformly distributed, zero-padded eight-digit initial passcode.
pub fn generate_initial_passcode() -> Result<String, PasscodeError> {
    loop {
        let mut bytes = [0_u8; 4];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| PasscodeError::RandomnessUnavailable)?;
        let candidate = u32::from_be_bytes(bytes) as u64;
        if candidate < PASSCODE_ACCEPT_BOUND {
            return Ok(format!("{:0PASSCODE_LENGTH$}", candidate % PASSCODE_RANGE));
        }
    }
}

/// Hashes an eight-digit passcode using the configured Argon2id parameters.
pub fn hash_passcode(passcode: &str) -> Result<String, PasscodeError> {
    if !valid_passcode(passcode) {
        return Err(PasscodeError::InvalidInput);
    }

    let mut salt_bytes = [0_u8; 16];
    OsRng
        .try_fill_bytes(&mut salt_bytes)
        .map_err(|_| PasscodeError::RandomnessUnavailable)?;
    let salt =
        SaltString::encode_b64(&salt_bytes).map_err(|_| PasscodeError::HashOperationFailed)?;
    argon2_instance()?
        .hash_password(passcode.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| PasscodeError::HashOperationFailed)
}

/// Verifies a passcode hash created by this service without exposing hash errors as success.
pub fn verify_passcode(passcode: &str, encoded_hash: &str) -> Result<bool, PasscodeError> {
    if !valid_passcode(passcode) {
        return Err(PasscodeError::InvalidInput);
    }
    if !encoded_hash.starts_with(ARGON2_PHC_PREFIX) {
        return Err(PasscodeError::InvalidHash);
    }

    let parsed_hash = PasswordHash::new(encoded_hash).map_err(|_| PasscodeError::InvalidHash)?;
    if parsed_hash.algorithm.as_str() != "argon2id" {
        return Err(PasscodeError::InvalidHash);
    }

    match argon2_instance()?.verify_password(passcode.as_bytes(), &parsed_hash) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(_) => Err(PasscodeError::InvalidHash),
    }
}

fn valid_passcode(passcode: &str) -> bool {
    passcode.len() == PASSCODE_LENGTH && passcode.bytes().all(|byte| byte.is_ascii_digit())
}

fn argon2_instance() -> Result<Argon2<'static>, PasscodeError> {
    let parameters = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(ARGON2_OUTPUT_BYTES),
    )
    .map_err(|_| PasscodeError::HashOperationFailed)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, parameters))
}

/// Issues an initial passcode to one pre-registered staff account.
///
/// The caller receives the generated code once. Only its Argon2id hash is stored.
pub async fn issue_initial_passcode(
    pool: &SqlitePool,
    staff_id: &str,
) -> Result<String, PasscodeCredentialError> {
    if !valid_identity_value(staff_id) {
        return Err(PasscodeCredentialError::InvalidInput);
    }

    let passcode = generate_initial_passcode().map_err(map_passcode_error)?;
    let password_hash = hash_passcode_bounded(passcode.clone())
        .await
        .map_err(map_passcode_error)?;
    let result = sqlx::query(
        "INSERT INTO passcode_credentials (staff_id, password_hash) SELECT staff_id, ? FROM staff WHERE staff_id = ?",
    )
    .bind(password_hash)
    .bind(staff_id)
    .execute(pool)
    .await
    .map_err(map_passcode_database_error)?;
    if result.rows_affected() == 0 {
        return Err(PasscodeCredentialError::NotFound);
    }

    Ok(passcode)
}

/// Issues or resets an active staff member's passcode as an administrator.
/// Credential replacement, lockout reset, session revocation, and audit are
/// committed together. The returned plaintext is never persisted.
pub async fn admin_issue_or_reset_passcode(
    pool: &SqlitePool,
    actor_staff_id: &str,
    target_staff_id: &str,
) -> Result<AdminIssuedPasscode, PasscodeCredentialError> {
    if !valid_identity_value(actor_staff_id) || !valid_identity_value(target_staff_id) {
        return Err(PasscodeCredentialError::InvalidInput);
    }

    let actor_authorized: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND role = 'admin' AND status = 'active')",
    )
    .bind(actor_staff_id)
    .fetch_one(pool)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;
    if !actor_authorized {
        return Err(PasscodeCredentialError::NotAuthorized);
    }
    let target_active: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND status = 'active')",
    )
    .bind(target_staff_id)
    .fetch_one(pool)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;
    if !target_active {
        return Err(PasscodeCredentialError::NotFound);
    }

    let passcode = generate_initial_passcode().map_err(map_passcode_error)?;
    let password_hash = hash_passcode_bounded(passcode.clone())
        .await
        .map_err(map_passcode_error)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| PasscodeCredentialError::Database)?;

    let actor_authorized: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND role = 'admin' AND status = 'active')",
    )
    .bind(actor_staff_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;
    if !actor_authorized {
        return Err(PasscodeCredentialError::NotAuthorized);
    }

    let target_active: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND status = 'active')",
    )
    .bind(target_staff_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;
    if !target_active {
        return Err(PasscodeCredentialError::NotFound);
    }

    let had_credential: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passcode_credentials WHERE staff_id = ?)")
            .bind(target_staff_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| PasscodeCredentialError::Database)?;
    sqlx::query(
        "INSERT INTO passcode_credentials (staff_id, password_hash) VALUES (?, ?) ON CONFLICT(staff_id) DO UPDATE SET password_hash = excluded.password_hash, failed_attempts = 0, failed_window_started_at = NULL, locked_until = NULL, changed_at = CURRENT_TIMESTAMP",
    )
    .bind(target_staff_id)
    .bind(password_hash)
    .execute(&mut *transaction)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;
    sqlx::query("DELETE FROM sessions WHERE staff_id = ?")
        .bind(target_staff_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| PasscodeCredentialError::Database)?;
    revoke_staff_grants(&mut transaction, target_staff_id)
        .await
        .map_err(|_| PasscodeCredentialError::Database)?;

    let action = if had_credential {
        "passcode.reset"
    } else {
        "passcode.issue"
    };
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, ?, 'passcode_credential', ?, ?, '{}', '{}')",
    )
    .bind(actor_staff_id)
    .bind(action)
    .bind(target_staff_id)
    .bind(target_staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;

    transaction
        .commit()
        .await
        .map_err(|_| PasscodeCredentialError::Database)?;
    Ok(AdminIssuedPasscode {
        passcode,
        reset: had_credential,
    })
}

/// Verifies a staff passcode and stores the account's five-attempt, 15-minute lockout.
pub async fn verify_staff_passcode(
    pool: &SqlitePool,
    staff_id: &str,
    passcode: &str,
) -> Result<PasscodeAttempt, PasscodeCredentialError> {
    passcode_attempt(pool, staff_id, passcode, None).await
}

/// Changes a passcode only after verifying the current code for an active account.
pub async fn change_staff_passcode(
    pool: &SqlitePool,
    staff_id: &str,
    current_passcode: &str,
    new_passcode: &str,
) -> Result<(), PasscodeCredentialError> {
    if !valid_identity_value(staff_id) || !valid_passcode(new_passcode) {
        return Err(PasscodeCredentialError::InvalidInput);
    }

    match passcode_attempt(pool, staff_id, current_passcode, Some(new_passcode)).await? {
        PasscodeAttempt::Authenticated => Ok(()),
        PasscodeAttempt::InvalidCredentials => Err(PasscodeCredentialError::InvalidCredentials),
    }
}

async fn passcode_attempt(
    pool: &SqlitePool,
    staff_id: &str,
    passcode: &str,
    replacement_passcode: Option<&str>,
) -> Result<PasscodeAttempt, PasscodeCredentialError> {
    let now = unix_now()?;
    let attempt_code = if valid_passcode(passcode) {
        passcode
    } else {
        "00000000"
    };
    let credential = sqlx::query_as::<_, PasscodeCredentialRow>(
        "SELECT passcode_credentials.password_hash, staff.status, passcode_credentials.failed_attempts, passcode_credentials.failed_window_started_at, passcode_credentials.locked_until FROM passcode_credentials INNER JOIN staff ON staff.staff_id = passcode_credentials.staff_id WHERE passcode_credentials.staff_id = ?",
    )
    .bind(staff_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;

    let Some(credential) = credential else {
        let dummy_hash = dummy_passcode_hash().await.map_err(map_passcode_error)?;
        verify_passcode_bounded(attempt_code.to_owned(), dummy_hash)
            .await
            .map_err(map_passcode_error)?;
        return Ok(PasscodeAttempt::InvalidCredentials);
    };

    if credential.status != "active"
        || credential
            .locked_until
            .is_some_and(|locked_until| locked_until > now)
    {
        verify_passcode_bounded(attempt_code.to_owned(), credential.password_hash)
            .await
            .map_err(map_passcode_error)?;
        return Ok(PasscodeAttempt::InvalidCredentials);
    }

    let verified =
        verify_passcode_bounded(attempt_code.to_owned(), credential.password_hash.clone())
            .await
            .map_err(map_passcode_error)?;
    let accepted = valid_passcode(passcode) && verified;
    if !accepted {
        record_passcode_failure(pool, staff_id, &credential.password_hash, now).await?;
        return Ok(PasscodeAttempt::InvalidCredentials);
    }

    // Argon2 is intentionally outside the SQLite write transaction. Holding a
    // read snapshot while hashing made concurrent logins fail with SQLITE_BUSY
    // when they later attempted to update the same database.
    let replacement_hash = if let Some(replacement_passcode) = replacement_passcode {
        Some(
            hash_passcode_bounded(replacement_passcode.to_owned())
                .await
                .map_err(map_passcode_error)?,
        )
    } else {
        None
    };
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| PasscodeCredentialError::Database)?;
    let current = sqlx::query_as::<_, PasscodeCredentialRow>(
        "SELECT passcode_credentials.password_hash, staff.status, passcode_credentials.failed_attempts, passcode_credentials.failed_window_started_at, passcode_credentials.locked_until FROM passcode_credentials INNER JOIN staff ON staff.staff_id = passcode_credentials.staff_id WHERE passcode_credentials.staff_id = ?",
    )
    .bind(staff_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;
    let credentials_unchanged = current.as_ref().is_some_and(|current| {
        current.password_hash == credential.password_hash
            && current.status == "active"
            && current.locked_until.is_none_or(|until| until <= now)
    });
    if !credentials_unchanged {
        transaction
            .commit()
            .await
            .map_err(|_| PasscodeCredentialError::Database)?;
        return Ok(PasscodeAttempt::InvalidCredentials);
    }

    if let Some(replacement_hash) = replacement_hash {
        sqlx::query(
            "UPDATE passcode_credentials SET password_hash = ?, changed_at = CURRENT_TIMESTAMP, failed_attempts = 0, failed_window_started_at = NULL, locked_until = NULL WHERE staff_id = ?",
        )
        .bind(replacement_hash)
        .bind(staff_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| PasscodeCredentialError::Database)?;
    } else {
        sqlx::query(
            "UPDATE passcode_credentials SET failed_attempts = 0, failed_window_started_at = NULL, locked_until = NULL WHERE staff_id = ?",
        )
        .bind(staff_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| PasscodeCredentialError::Database)?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| PasscodeCredentialError::Database)?;
    Ok(PasscodeAttempt::Authenticated)
}

async fn record_passcode_failure(
    pool: &SqlitePool,
    staff_id: &str,
    verified_password_hash: &str,
    now: i64,
) -> Result<(), PasscodeCredentialError> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| PasscodeCredentialError::Database)?;
    let current = sqlx::query_as::<_, PasscodeCredentialRow>(
        "SELECT passcode_credentials.password_hash, staff.status, passcode_credentials.failed_attempts, passcode_credentials.failed_window_started_at, passcode_credentials.locked_until FROM passcode_credentials INNER JOIN staff ON staff.staff_id = passcode_credentials.staff_id WHERE passcode_credentials.staff_id = ?",
    )
    .bind(staff_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;
    let Some(current) = current.filter(|current| {
        current.password_hash == verified_password_hash
            && current.status == "active"
            && current.locked_until.is_none_or(|until| until <= now)
    }) else {
        transaction
            .commit()
            .await
            .map_err(|_| PasscodeCredentialError::Database)?;
        return Ok(());
    };

    let window_started_at = match current.failed_window_started_at {
        Some(started_at)
            if now >= started_at && now - started_at < PASSCODE_FAILURE_WINDOW_SECONDS =>
        {
            started_at
        }
        _ => now,
    };
    let failed_attempts = if current.failed_window_started_at == Some(window_started_at) {
        current.failed_attempts.saturating_add(1)
    } else {
        1
    }
    .min(PASSCODE_FAILURE_LIMIT);
    let locked_until = (failed_attempts >= PASSCODE_FAILURE_LIMIT)
        .then_some(now.saturating_add(PASSCODE_LOCK_SECONDS));
    sqlx::query(
        "UPDATE passcode_credentials SET failed_attempts = ?, failed_window_started_at = ?, locked_until = ? WHERE staff_id = ? AND password_hash = ?",
    )
    .bind(failed_attempts)
    .bind(window_started_at)
    .bind(locked_until)
    .bind(staff_id)
    .bind(verified_password_hash)
    .execute(&mut *transaction)
    .await
    .map_err(|_| PasscodeCredentialError::Database)?;
    transaction
        .commit()
        .await
        .map_err(|_| PasscodeCredentialError::Database)
}

#[derive(sqlx::FromRow)]
struct PasscodeCredentialRow {
    password_hash: String,
    status: String,
    failed_attempts: i64,
    failed_window_started_at: Option<i64>,
    locked_until: Option<i64>,
}

async fn dummy_passcode_hash() -> Result<String, PasscodeError> {
    DUMMY_PASSCODE_HASH
        .get_or_try_init(|| hash_passcode_bounded("00000000".to_owned()))
        .await
        .cloned()
}

async fn hash_passcode_bounded(passcode: String) -> Result<String, PasscodeError> {
    run_bounded_argon2(move || hash_passcode(&passcode)).await
}

async fn verify_passcode_bounded(
    passcode: String,
    encoded_hash: String,
) -> Result<bool, PasscodeError> {
    run_bounded_argon2(move || verify_passcode(&passcode, &encoded_hash)).await
}

async fn run_bounded_argon2<T, F>(operation: F) -> Result<T, PasscodeError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, PasscodeError> + Send + 'static,
{
    let slots = ARGON2_SLOTS.get_or_init(|| Arc::new(Semaphore::new(ARGON2_MAX_CONCURRENCY)));
    run_with_slots(slots.clone(), operation).await
}

async fn run_with_slots<T, F>(slots: Arc<Semaphore>, operation: F) -> Result<T, PasscodeError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, PasscodeError> + Send + 'static,
{
    let permit = slots
        .acquire_owned()
        .await
        .map_err(|_| PasscodeError::HashOperationFailed)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await
    .map_err(|_| PasscodeError::HashOperationFailed)?
}

/// Validates a passcode and creates a session while applying account and IP lockouts.
pub async fn passcode_login(
    pool: &SqlitePool,
    staff_id: &str,
    passcode: &str,
    client_ip: IpAddr,
) -> Result<Option<NewSession>, PasscodeLoginError> {
    let now = unix_now().map_err(|_| PasscodeLoginError::Internal)?;
    let ip_hash = Sha256::digest(client_ip.to_string().as_bytes()).to_vec();
    if ip_attempt_is_locked(pool, &ip_hash, now).await? {
        return Ok(None);
    }

    let result = verify_staff_passcode(pool, staff_id, passcode)
        .await
        .map_err(|error| match error {
            PasscodeCredentialError::Database
            | PasscodeCredentialError::ClockUnavailable
            | PasscodeCredentialError::HashOperationFailed
            | PasscodeCredentialError::RandomnessUnavailable => PasscodeLoginError::Internal,
            _ => PasscodeLoginError::Credential,
        })?;
    match result {
        PasscodeAttempt::InvalidCredentials => {
            record_ip_failure(pool, &ip_hash, now).await?;
            Ok(None)
        }
        PasscodeAttempt::Authenticated => {
            sqlx::query("DELETE FROM passcode_ip_attempts WHERE ip_hash = ?")
                .bind(&ip_hash)
                .execute(pool)
                .await
                .map_err(|_| PasscodeLoginError::Internal)?;
            match create_session(pool, staff_id).await {
                Ok(session) => Ok(Some(session)),
                Err(SessionError::StaffUnavailable) => Ok(None),
                Err(_) => Err(PasscodeLoginError::Internal),
            }
        }
    }
}

async fn ip_attempt_is_locked(
    pool: &SqlitePool,
    ip_hash: &[u8],
    now: i64,
) -> Result<bool, PasscodeLoginError> {
    purge_expired_passcode_ip_attempts_at(pool, now).await?;
    let locked_until = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT locked_until FROM passcode_ip_attempts WHERE ip_hash = ?",
    )
    .bind(ip_hash)
    .fetch_optional(pool)
    .await
    .map_err(|_| PasscodeLoginError::Internal)?
    .flatten();
    Ok(locked_until.is_some_and(|until| until > now))
}

/// Deletes expired, pseudonymous IP rate-limit buckets.
pub async fn purge_expired_passcode_ip_attempts(
    pool: &SqlitePool,
) -> Result<(), PasscodeLoginError> {
    let now = unix_now().map_err(|_| PasscodeLoginError::Internal)?;
    purge_expired_passcode_ip_attempts_at(pool, now).await
}

async fn purge_expired_passcode_ip_attempts_at(
    pool: &SqlitePool,
    now: i64,
) -> Result<(), PasscodeLoginError> {
    sqlx::query("DELETE FROM passcode_ip_attempts WHERE (locked_until IS NOT NULL AND locked_until <= ?) OR (locked_until IS NULL AND window_started_at <= ?)")
        .bind(now)
        .bind(now.saturating_sub(IP_FAILURE_WINDOW_SECONDS))
        .execute(pool)
        .await
        .map_err(|_| PasscodeLoginError::Internal)?;
    Ok(())
}

async fn record_ip_failure(
    pool: &SqlitePool,
    ip_hash: &[u8],
    now: i64,
) -> Result<(), PasscodeLoginError> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| PasscodeLoginError::Internal)?;
    let prior = sqlx::query_as::<_, (i64, i64, Option<i64>)>(
        "SELECT failed_attempts, window_started_at, locked_until FROM passcode_ip_attempts WHERE ip_hash = ?",
    )
    .bind(ip_hash)
    .fetch_optional(&mut *transaction)
    .await
        .map_err(|_| PasscodeLoginError::Internal)?;

    let (attempts, started_at) = match prior {
        Some((_, _, Some(until))) if until > now => {
            transaction
                .commit()
                .await
                .map_err(|_| PasscodeLoginError::Internal)?;
            return Ok(());
        }
        Some((attempts, started_at, None))
            if now >= started_at && now - started_at < IP_FAILURE_WINDOW_SECONDS =>
        {
            (attempts.saturating_add(1).min(IP_FAILURE_LIMIT), started_at)
        }
        _ => (1, now),
    };
    let locked_until =
        (attempts >= IP_FAILURE_LIMIT).then_some(now.saturating_add(IP_LOCK_SECONDS));
    sqlx::query(
        "INSERT INTO passcode_ip_attempts (ip_hash, failed_attempts, window_started_at, locked_until) VALUES (?, ?, ?, ?) ON CONFLICT(ip_hash) DO UPDATE SET failed_attempts = excluded.failed_attempts, window_started_at = excluded.window_started_at, locked_until = excluded.locked_until",
    )
    .bind(ip_hash)
    .bind(attempts)
    .bind(started_at)
    .bind(locked_until)
    .execute(&mut *transaction)
    .await
    .map_err(|_| PasscodeLoginError::Internal)?;
    transaction
        .commit()
        .await
        .map_err(|_| PasscodeLoginError::Internal)
}

fn unix_now() -> Result<i64, PasscodeCredentialError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PasscodeCredentialError::ClockUnavailable)?
        .as_secs()
        .try_into()
        .map_err(|_| PasscodeCredentialError::ClockUnavailable)
}

fn map_passcode_error(error: PasscodeError) -> PasscodeCredentialError {
    match error {
        PasscodeError::InvalidInput => PasscodeCredentialError::InvalidInput,
        PasscodeError::RandomnessUnavailable => PasscodeCredentialError::RandomnessUnavailable,
        PasscodeError::InvalidHash | PasscodeError::HashOperationFailed => {
            PasscodeCredentialError::HashOperationFailed
        }
    }
}

fn map_passcode_database_error(error: sqlx::Error) -> PasscodeCredentialError {
    if let Some(database_error) = error.as_database_error() {
        if database_error.is_unique_violation() {
            return PasscodeCredentialError::AlreadyConfigured;
        }
        if database_error.is_foreign_key_violation() {
            return PasscodeCredentialError::NotFound;
        }
    }
    PasscodeCredentialError::Database
}

/// Links a Google OpenID Connect subject to one pre-registered shared staff ID.
///
/// The subject is an immutable provider identifier. Email is intentionally not
/// accepted here, so an email match cannot silently claim an existing account.
pub async fn link_google_identity(
    pool: &SqlitePool,
    staff_id: &str,
    provider_subject: &str,
) -> Result<(), AuthIdentityError> {
    if !valid_identity_value(staff_id) || !valid_identity_value(provider_subject) {
        return Err(AuthIdentityError::InvalidInput);
    }

    let result = sqlx::query(
        "INSERT INTO auth_identities (provider, provider_subject, staff_id) SELECT 'google', ?, staff_id FROM staff WHERE staff_id = ?",
    )
    .bind(provider_subject)
    .bind(staff_id)
    .execute(pool)
    .await
    .map_err(map_identity_database_error)?;

    if result.rows_affected() == 0 {
        return Err(AuthIdentityError::StaffNotFound);
    }

    Ok(())
}

/// Links a previously verified Google `sub` to the staff member who owns the
/// still-active browser session. Email is never used for account selection.
pub async fn link_google_identity_for_session(
    pool: &SqlitePool,
    session: &AuthenticatedSession,
    provider_subject: &str,
) -> Result<(), AuthIdentityError> {
    if !valid_identity_value(provider_subject) {
        return Err(AuthIdentityError::InvalidInput);
    }
    let now = session_unix_now().map_err(|_| AuthIdentityError::ClockUnavailable)?;
    let idle_cutoff = now.saturating_sub(SESSION_IDLE_SECONDS);
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| AuthIdentityError::Database)?;
    let session_is_active =
        ensure_active_session_in_transaction(&mut transaction, session, now, idle_cutoff).await?;
    if !session_is_active {
        return Err(AuthIdentityError::SessionInvalid);
    }

    let result = sqlx::query(
        "INSERT INTO auth_identities (provider, provider_subject, staff_id) SELECT 'google', ?, staff_id FROM staff WHERE staff_id = ? AND status = 'active'",
    )
    .bind(provider_subject)
    .bind(session.staff_id())
    .execute(&mut *transaction)
    .await
    .map_err(map_identity_database_error)?;
    if result.rows_affected() != 1 {
        return Err(AuthIdentityError::StaffNotFound);
    }
    insert_google_identity_audit(
        &mut transaction,
        session.staff_id(),
        "auth.google_identity.link",
        session.staff_id(),
        "{\"linked\":false}",
        "{\"linked\":true}",
    )
    .await?;
    clear_google_email_bootstrap_block(&mut transaction, session.staff_id()).await?;
    transaction
        .commit()
        .await
        .map_err(|_| AuthIdentityError::Database)
}

/// Resolves an active staff account from a verified Google subject.
pub async fn resolve_google_staff_id(
    pool: &SqlitePool,
    provider_subject: &str,
) -> Result<Option<String>, AuthIdentityError> {
    if !valid_identity_value(provider_subject) {
        return Err(AuthIdentityError::InvalidInput);
    }

    sqlx::query_scalar::<_, String>(
        "SELECT auth_identities.staff_id FROM auth_identities INNER JOIN staff ON staff.staff_id = auth_identities.staff_id WHERE auth_identities.provider = 'google' AND auth_identities.provider_subject = ? AND staff.status = 'active'",
    )
    .bind(provider_subject)
    .fetch_optional(pool)
    .await
    .map_err(|_| AuthIdentityError::Database)
}

/// Resolves an active staff account from a verified Google subject, or bootstraps
/// an unlinked active account when its pre-registered email matches a verified Google email.
pub async fn resolve_or_bootstrap_google_staff_id(
    pool: &SqlitePool,
    provider_subject: &str,
    verified_email: Option<&str>,
    email_verified: bool,
) -> Result<Option<String>, AuthIdentityError> {
    if !valid_identity_value(provider_subject) {
        return Err(AuthIdentityError::InvalidInput);
    }

    if let Some(staff_id) = resolve_google_staff_id(pool, provider_subject).await? {
        return Ok(Some(staff_id));
    }

    let Some(normalized_email) = email_verified
        .then(|| normalize_verified_google_email(verified_email))
        .flatten()
    else {
        return Ok(None);
    };

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| AuthIdentityError::Database)?;

    let existing_subject_owner = sqlx::query_as::<_, (String, String)>(
        "SELECT staff.staff_id, staff.status FROM auth_identities INNER JOIN staff ON staff.staff_id = auth_identities.staff_id WHERE auth_identities.provider = 'google' AND auth_identities.provider_subject = ?",
    )
    .bind(provider_subject)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    if let Some((staff_id, status)) = existing_subject_owner {
        return Ok((status == "active").then_some(staff_id));
    }

    let Some(staff_id) = sqlx::query_scalar::<_, String>(
        "SELECT staff_id FROM staff \
         WHERE email IS NOT NULL AND lower(email) = ? AND status = 'active' \
           AND NOT EXISTS ( \
               SELECT 1 FROM google_email_bootstrap_blocks \
               WHERE google_email_bootstrap_blocks.staff_id = staff.staff_id \
                 AND google_email_bootstrap_blocks.blocked_email = lower(staff.email) \
           )",
    )
    .bind(&normalized_email)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)?
    else {
        return Ok(None);
    };

    let already_linked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM auth_identities WHERE provider = 'google' AND staff_id = ?)",
    )
    .bind(&staff_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    if already_linked {
        return Ok(None);
    }

    sqlx::query(
        "INSERT INTO auth_identities (provider, provider_subject, staff_id) VALUES ('google', ?, ?)",
    )
    .bind(provider_subject)
    .bind(&staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(map_identity_database_error)?;

    insert_google_identity_audit(
        &mut transaction,
        &staff_id,
        "auth.google_identity.bootstrap_email",
        &staff_id,
        "{\"linked\":false}",
        "{\"linked\":true,\"source\":\"verified_email\"}",
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(|_| AuthIdentityError::Database)?;
    Ok(Some(staff_id))
}

/// Unlinks the authenticated staff member's Google identity while preventing self-lockout.
pub async fn unlink_google_identity_for_session(
    pool: &SqlitePool,
    session: &AuthenticatedSession,
    default_passcode_enabled: bool,
) -> Result<(), AuthIdentityError> {
    let now = session_unix_now().map_err(|_| AuthIdentityError::ClockUnavailable)?;
    let idle_cutoff = now.saturating_sub(SESSION_IDLE_SECONDS);
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| AuthIdentityError::Database)?;
    let session_is_active =
        ensure_active_session_in_transaction(&mut transaction, session, now, idle_cutoff).await?;
    if !session_is_active {
        return Err(AuthIdentityError::SessionInvalid);
    }

    let linked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM auth_identities WHERE provider = 'google' AND staff_id = ?)",
    )
    .bind(session.staff_id())
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    if !linked {
        return Err(AuthIdentityError::NotLinked);
    }

    let passcode_settings =
        read_passcode_login_settings_in_transaction(&mut transaction, default_passcode_enabled)
            .await
            .map_err(|_| AuthIdentityError::Database)?;
    let has_passcode: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passcode_credentials WHERE staff_id = ?)")
            .bind(session.staff_id())
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| AuthIdentityError::Database)?;
    if !(default_passcode_enabled && passcode_settings.enabled && has_passcode) {
        return Err(AuthIdentityError::LastAuthenticationMethod);
    }

    let deleted =
        sqlx::query("DELETE FROM auth_identities WHERE provider = 'google' AND staff_id = ?")
            .bind(session.staff_id())
            .execute(&mut *transaction)
            .await
            .map_err(|_| AuthIdentityError::Database)?;
    if deleted.rows_affected() != 1 {
        return Err(AuthIdentityError::NotLinked);
    }

    sqlx::query("DELETE FROM sessions WHERE staff_id = ? AND session_hash <> ?")
        .bind(session.staff_id())
        .bind(session.session_hash().as_slice())
        .execute(&mut *transaction)
        .await
        .map_err(|_| AuthIdentityError::Database)?;
    revoke_staff_grants(&mut transaction, session.staff_id())
        .await
        .map_err(|_| AuthIdentityError::Database)?;

    record_google_email_bootstrap_block(&mut transaction, session.staff_id()).await?;

    insert_google_identity_audit(
        &mut transaction,
        session.staff_id(),
        "auth.google_identity.unlink",
        session.staff_id(),
        "{\"linked\":true}",
        "{\"linked\":false}",
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(|_| AuthIdentityError::Database)
}

/// Reads Google identity linkage and bootstrap eligibility for a target staff account.
pub async fn admin_read_google_identity_status(
    pool: &SqlitePool,
    actor_staff_id: &str,
    target_staff_id: &str,
) -> Result<AdminStaffGoogleIdentityStatus, AuthIdentityError> {
    if !valid_identity_value(actor_staff_id) || !valid_identity_value(target_staff_id) {
        return Err(AuthIdentityError::InvalidInput);
    }
    let actor_authorized: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND role = 'admin' AND status = 'active')",
    )
    .bind(actor_staff_id)
    .fetch_one(pool)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    if !actor_authorized {
        return Err(AuthIdentityError::NotAuthorized);
    }

    let Some((status, email)) = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT status, email FROM staff WHERE staff_id = ?",
    )
    .bind(target_staff_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| AuthIdentityError::Database)?
    else {
        return Err(AuthIdentityError::StaffNotFound);
    };

    let linked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM auth_identities WHERE provider = 'google' AND staff_id = ?)",
    )
    .bind(target_staff_id)
    .fetch_one(pool)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    let passcode_configured: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passcode_credentials WHERE staff_id = ?)")
            .bind(target_staff_id)
            .fetch_one(pool)
            .await
            .map_err(|_| AuthIdentityError::Database)?;
    let is_blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM google_email_bootstrap_blocks WHERE staff_id = ? AND blocked_email = lower(?))",
    )
    .bind(target_staff_id)
    .bind(email.as_deref().unwrap_or_default())
    .fetch_one(pool)
    .await
    .map_err(|_| AuthIdentityError::Database)?;

    let email_bootstrap_eligible = !linked
        && !is_blocked
        && status == "active"
        && normalize_verified_google_email(email.as_deref()).is_some();

    Ok(AdminStaffGoogleIdentityStatus {
        linked,
        passcode_configured,
        email_bootstrap_eligible,
    })
}

/// Unlinks a staff member's Google identity as an administrator and revokes their sessions.
pub async fn admin_unlink_google_identity(
    pool: &SqlitePool,
    actor_staff_id: &str,
    target_staff_id: &str,
    default_passcode_enabled: bool,
    google_configured: bool,
) -> Result<(), AuthIdentityError> {
    if !valid_identity_value(actor_staff_id) || !valid_identity_value(target_staff_id) {
        return Err(AuthIdentityError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| AuthIdentityError::Database)?;

    let actor_authorized: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND role = 'admin' AND status = 'active')",
    )
    .bind(actor_staff_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    if !actor_authorized {
        return Err(AuthIdentityError::NotAuthorized);
    }

    let target_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ?)")
            .bind(target_staff_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| AuthIdentityError::Database)?;
    if !target_exists {
        return Err(AuthIdentityError::StaffNotFound);
    }

    let linked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM auth_identities WHERE provider = 'google' AND staff_id = ?)",
    )
    .bind(target_staff_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    if !linked {
        return Err(AuthIdentityError::NotLinked);
    }

    let passcode_settings =
        read_passcode_login_settings_in_transaction(&mut transaction, default_passcode_enabled)
            .await
            .map_err(|_| AuthIdentityError::Database)?;
    let google_settings =
        read_google_login_settings_in_transaction(&mut transaction, google_configured)
            .await
            .map_err(|_| AuthIdentityError::Database)?;
    let passcode_enabled = default_passcode_enabled && passcode_settings.enabled;
    let google_enabled = google_configured && google_settings.enabled;

    if actor_staff_id == target_staff_id {
        let has_passcode: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM passcode_credentials WHERE staff_id = ?)",
        )
        .bind(target_staff_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| AuthIdentityError::Database)?;
        if !(passcode_enabled && has_passcode) {
            return Err(AuthIdentityError::LastAuthenticationMethod);
        }
    }

    let deleted =
        sqlx::query("DELETE FROM auth_identities WHERE provider = 'google' AND staff_id = ?")
            .bind(target_staff_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| AuthIdentityError::Database)?;
    if deleted.rows_affected() != 1 {
        return Err(AuthIdentityError::NotLinked);
    }

    let admin_can_login: bool = sqlx::query_scalar(
        "SELECT EXISTS (\
            SELECT 1 FROM staff AS administrator \
            WHERE administrator.role = 'admin' AND administrator.status = 'active' \
              AND ((? = 1 AND EXISTS (\
                    SELECT 1 FROM passcode_credentials AS credential \
                    WHERE credential.staff_id = administrator.staff_id \
                )) OR (? = 1 AND EXISTS (\
                    SELECT 1 FROM auth_identities AS identity \
                    WHERE identity.staff_id = administrator.staff_id AND identity.provider = 'google' \
                )))\
        )",
    )
    .bind(passcode_enabled)
    .bind(google_enabled)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    if !admin_can_login {
        return Err(AuthIdentityError::LastAuthenticationMethod);
    }

    sqlx::query("DELETE FROM sessions WHERE staff_id = ?")
        .bind(target_staff_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| AuthIdentityError::Database)?;
    revoke_staff_grants(&mut transaction, target_staff_id)
        .await
        .map_err(|_| AuthIdentityError::Database)?;

    record_google_email_bootstrap_block(&mut transaction, target_staff_id).await?;

    insert_google_identity_audit(
        &mut transaction,
        actor_staff_id,
        "auth.google_identity.admin_unlink",
        target_staff_id,
        "{\"linked\":true}",
        "{\"linked\":false}",
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(|_| AuthIdentityError::Database)
}

async fn ensure_active_session_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    session: &AuthenticatedSession,
    now: i64,
    idle_cutoff: i64,
) -> Result<bool, AuthIdentityError> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sessions INNER JOIN staff ON staff.staff_id = sessions.staff_id WHERE sessions.session_hash = ? AND sessions.staff_id = ? AND sessions.expires_at > ? AND sessions.last_seen_at > ? AND staff.status = 'active')",
    )
    .bind(session.session_hash().as_slice())
    .bind(session.staff_id())
    .bind(now)
    .bind(idle_cutoff)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)
}

async fn insert_google_identity_audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    actor_staff_id: &str,
    action: &str,
    target_staff_id: &str,
    before_json: &str,
    after_json: &str,
) -> Result<(), AuthIdentityError> {
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, ?, 'auth_identity', ?, ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(action)
    .bind(target_staff_id)
    .bind(target_staff_id)
    .bind(before_json)
    .bind(after_json)
    .execute(&mut **transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    Ok(())
}

async fn record_google_email_bootstrap_block(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    staff_id: &str,
) -> Result<(), AuthIdentityError> {
    sqlx::query(
        "INSERT INTO google_email_bootstrap_blocks (staff_id, blocked_email, created_at) \
         SELECT staff_id, lower(email), CURRENT_TIMESTAMP FROM staff WHERE staff_id = ? AND email IS NOT NULL \
         ON CONFLICT(staff_id) DO UPDATE SET blocked_email = excluded.blocked_email, created_at = CURRENT_TIMESTAMP",
    )
    .bind(staff_id)
    .execute(&mut **transaction)
    .await
    .map_err(|_| AuthIdentityError::Database)?;
    Ok(())
}

pub(crate) async fn clear_google_email_bootstrap_block(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    staff_id: &str,
) -> Result<(), AuthIdentityError> {
    sqlx::query("DELETE FROM google_email_bootstrap_blocks WHERE staff_id = ?")
        .bind(staff_id)
        .execute(&mut **transaction)
        .await
        .map_err(|_| AuthIdentityError::Database)?;
    Ok(())
}

fn normalize_verified_google_email(email: Option<&str>) -> Option<String> {
    let email = email?;
    if email.is_empty()
        || email != email.trim()
        || email.len() > 254
        || email.chars().any(char::is_control)
    {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return None;
    }
    Some(email.to_ascii_lowercase())
}

fn valid_identity_value(value: &str) -> bool {
    !value.trim().is_empty()
        && value == value.trim()
        && value.len() <= 255
        && !value.chars().any(char::is_control)
}

fn map_identity_database_error(error: sqlx::Error) -> AuthIdentityError {
    if let Some(database_error) = error.as_database_error() {
        if database_error.is_unique_violation() {
            return AuthIdentityError::Conflict;
        }
        if database_error.is_foreign_key_violation() {
            return AuthIdentityError::StaffNotFound;
        }
    }
    AuthIdentityError::Database
}

#[cfg(test)]
mod bounded_kdf_tests {
    use super::{PasscodeError, run_with_slots};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Semaphore;
    use tokio::task::JoinSet;

    #[tokio::test]
    async fn bounded_worker_limit_is_two_and_permits_are_released_after_errors() {
        let slots = Arc::new(Semaphore::new(2));
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let mut tasks = JoinSet::new();
        for _ in 0..10 {
            let slots = slots.clone();
            let active = active.clone();
            let maximum = maximum.clone();
            tasks.spawn(async move {
                run_with_slots(slots, move || {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    maximum.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(15));
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok::<_, PasscodeError>(())
                })
                .await
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap().unwrap();
        }
        assert_eq!(maximum.load(Ordering::SeqCst), 2);

        let failed = run_with_slots(slots.clone(), || {
            Err::<(), _>(PasscodeError::HashOperationFailed)
        })
        .await;
        assert_eq!(failed, Err(PasscodeError::HashOperationFailed));
        run_with_slots(slots, || Ok::<_, PasscodeError>(()))
            .await
            .unwrap();
    }
}
