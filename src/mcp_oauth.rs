//! MCP OAuth client registry and redirect URI rules.

use std::collections::HashSet;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use sqlx::{Sqlite, SqlitePool, Transaction};
use subtle::ConstantTimeEq;
use url::Url;

use crate::auth::{new_opaque_token, opaque_token_hash};

pub const MCP_AUTH_CODE_SECONDS: i64 = 300;
pub const MCP_ACCESS_TOKEN_SECONDS: i64 = 3600;
pub const MCP_REFRESH_TOKEN_SECONDS: i64 = 2_592_000;
pub const MCP_MAX_CLIENTS: i64 = 500;
/// A registration without any grant may be evicted after this long when the cap is reached.
pub const MCP_UNUSED_CLIENT_GRACE_SECONDS: i64 = 3600;
pub const MCP_DEFAULT_CLIENT_NAME: &str = "外部AI";

/// Failures of the MCP OAuth registry. Variants never carry secrets or raw input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpOAuthError {
    InvalidClientMetadata,
    TooManyClients,
    InvalidClient,
    InvalidRequest,
    InvalidGrant,
    Database,
    ClockUnavailable,
    RandomnessUnavailable,
}

/// A dynamically registered public client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
}

/// Accepts https URLs with a host, and http only for loopback hosts.
/// Fragments and userinfo are rejected. Length must be 1..=2000 bytes.
pub fn is_allowed_redirect_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.len() > 2000 {
        return false;
    }
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    if url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        _ => false,
    }
}

/// Returns the lowercased host of a redirect URI, for consent screens and audit logs.
pub fn redirect_host(uri: &str) -> Option<String> {
    Url::parse(uri)
        .ok()?
        .host_str()
        .map(str::to_ascii_lowercase)
}

fn now_unix() -> Result<i64, McpOAuthError> {
    let seconds: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| McpOAuthError::ClockUnavailable)?
        .as_secs();
    seconds
        .try_into()
        .map_err(|_| McpOAuthError::ClockUnavailable)
}

/// Registers a public client. Name defaults to the Japanese fallback when missing or blank.
pub async fn register_client(
    pool: &SqlitePool,
    client_name: Option<&str>,
    redirect_uris: &[String],
) -> Result<RegisteredClient, McpOAuthError> {
    let name = match client_name.map(str::trim) {
        Some(value) if !value.is_empty() => value.to_owned(),
        _ => MCP_DEFAULT_CLIENT_NAME.to_owned(),
    };
    if name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(McpOAuthError::InvalidClientMetadata);
    }
    if redirect_uris.is_empty() || redirect_uris.len() > 5 {
        return Err(McpOAuthError::InvalidClientMetadata);
    }
    if redirect_uris
        .iter()
        .any(|uri| !is_allowed_redirect_uri(uri))
    {
        return Err(McpOAuthError::InvalidClientMetadata);
    }
    let mut seen = HashSet::with_capacity(redirect_uris.len());
    if redirect_uris.iter().any(|uri| !seen.insert(uri.as_str())) {
        return Err(McpOAuthError::InvalidClientMetadata);
    }

    let mut bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| McpOAuthError::RandomnessUnavailable)?;
    let client_id = format!(
        "MC{}",
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let uris_json = serde_json::to_string(redirect_uris).map_err(|_| McpOAuthError::Database)?;
    let now = now_unix()?;

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| McpOAuthError::Database)?;
    ensure_client_capacity(&mut transaction, now).await?;
    sqlx::query(
        "INSERT INTO mcp_oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&client_id)
    .bind(&name)
    .bind(&uris_json)
    .bind(now)
    .execute(&mut *transaction)
    .await
    .map_err(|_| McpOAuthError::Database)?;
    transaction
        .commit()
        .await
        .map_err(|_| McpOAuthError::Database)?;

    Ok(RegisteredClient {
        client_id,
        client_name: name,
        redirect_uris: redirect_uris.to_vec(),
    })
}

async fn ensure_client_capacity(
    transaction: &mut Transaction<'_, Sqlite>,
    now: i64,
) -> Result<(), McpOAuthError> {
    if client_count(transaction).await? < MCP_MAX_CLIENTS {
        return Ok(());
    }
    sqlx::query("DELETE FROM mcp_oauth_tokens WHERE refresh_expires_at <= ?")
        .bind(now)
        .execute(&mut **transaction)
        .await
        .map_err(|_| McpOAuthError::Database)?;
    sqlx::query("DELETE FROM mcp_oauth_codes WHERE expires_at <= ?")
        .bind(now)
        .execute(&mut **transaction)
        .await
        .map_err(|_| McpOAuthError::Database)?;
    sqlx::query(
        "DELETE FROM mcp_oauth_clients WHERE created_at < ? AND client_id NOT IN (SELECT client_id FROM mcp_oauth_tokens) AND client_id NOT IN (SELECT client_id FROM mcp_oauth_codes)",
    )
    .bind(now.saturating_sub(MCP_UNUSED_CLIENT_GRACE_SECONDS))
    .execute(&mut **transaction)
    .await
    .map_err(|_| McpOAuthError::Database)?;
    if client_count(transaction).await? < MCP_MAX_CLIENTS {
        Ok(())
    } else {
        Err(McpOAuthError::TooManyClients)
    }
}

async fn client_count(transaction: &mut Transaction<'_, Sqlite>) -> Result<i64, McpOAuthError> {
    sqlx::query_scalar("SELECT count(*) FROM mcp_oauth_clients")
        .fetch_one(&mut **transaction)
        .await
        .map_err(|_| McpOAuthError::Database)
}

/// Removes every MCP grant (tokens and pending codes) held for one staff member.
/// Returns the number of deleted token rows.
pub async fn revoke_staff_grants(
    connection: &mut sqlx::SqliteConnection,
    staff_id: &str,
) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM mcp_oauth_codes WHERE staff_id = ?")
        .bind(staff_id)
        .execute(&mut *connection)
        .await?;
    let tokens = sqlx::query("DELETE FROM mcp_oauth_tokens WHERE staff_id = ?")
        .bind(staff_id)
        .execute(&mut *connection)
        .await?;
    Ok(tokens.rows_affected())
}

/// Returns the client name only when the redirect URI matches a registered URI exactly.
pub async fn client_name_for_redirect(
    pool: &SqlitePool,
    client_id: &str,
    redirect_uri: &str,
) -> Result<Option<String>, McpOAuthError> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT client_name, redirect_uris_json FROM mcp_oauth_clients WHERE client_id = ?",
    )
    .bind(client_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| McpOAuthError::Database)?;
    let Some((name, uris_json)) = row else {
        return Ok(None);
    };
    let uris: Vec<String> =
        serde_json::from_str(&uris_json).map_err(|_| McpOAuthError::Database)?;
    Ok(uris.iter().any(|uri| uri == redirect_uri).then_some(name))
}

/// Access and refresh tokens as returned to the client. Only their hashes are stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpTokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
}

fn is_valid_challenge(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Issues a one-time authorization code for an active staff member and writes the audit row
/// in the same transaction. No code is issued if the audit row cannot be written.
pub async fn issue_authorization_code(
    pool: &SqlitePool,
    client_id: &str,
    staff_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
) -> Result<String, McpOAuthError> {
    if !is_valid_challenge(code_challenge) {
        return Err(McpOAuthError::InvalidRequest);
    }
    let client_name = client_name_for_redirect(pool, client_id, redirect_uri)
        .await?
        .ok_or(McpOAuthError::InvalidClient)?;
    let active: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM staff WHERE staff_id = ? AND status = 'active'")
            .bind(staff_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| McpOAuthError::Database)?;
    if active.is_none() {
        return Err(McpOAuthError::InvalidGrant);
    }
    let redirect_host = redirect_host(redirect_uri).ok_or(McpOAuthError::InvalidRequest)?;
    let now = now_unix()?;

    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| McpOAuthError::Database)?;
    sqlx::query("DELETE FROM mcp_oauth_codes WHERE expires_at <= ?")
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| McpOAuthError::Database)?;
    let (code, code_hash) = new_opaque_token().map_err(|_| McpOAuthError::RandomnessUnavailable)?;
    sqlx::query(
        "INSERT INTO mcp_oauth_codes (code_hash, client_id, staff_id, redirect_uri, code_challenge, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(code_hash.as_slice())
    .bind(client_id)
    .bind(staff_id)
    .bind(redirect_uri)
    .bind(code_challenge)
    .bind(now + MCP_AUTH_CODE_SECONDS)
    .execute(&mut *tx)
    .await
    .map_err(|_| McpOAuthError::Database)?;
    let after = serde_json::json!({
        "clientName": client_name,
        "redirectHost": redirect_host,
    })
    .to_string();
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'mcp.authorize', 'mcp_client', ?, ?, ?)",
    )
    .bind(staff_id)
    .bind(client_id)
    .bind(staff_id)
    .bind(&after)
    .execute(&mut *tx)
    .await
    .map_err(|_| McpOAuthError::Database)?;
    tx.commit().await.map_err(|_| McpOAuthError::Database)?;
    Ok(code)
}

/// Exchanges a one-time code for tokens. The code is consumed even when a later check fails.
pub async fn exchange_authorization_code(
    pool: &SqlitePool,
    code: &str,
    client_id: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<McpTokenPair, McpOAuthError> {
    if !is_valid_verifier(code_verifier) {
        return Err(McpOAuthError::InvalidRequest);
    }
    let Some(code_hash) = opaque_token_hash(code) else {
        return Err(McpOAuthError::InvalidGrant);
    };
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| McpOAuthError::Database)?;
    let consumed: Option<(String, String, String, String, i64)> = sqlx::query_as(
        "DELETE FROM mcp_oauth_codes WHERE code_hash = ? RETURNING client_id, staff_id, redirect_uri, code_challenge, expires_at",
    )
    .bind(code_hash.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| McpOAuthError::Database)?;
    let Some((row_client, staff_id, row_redirect, challenge, expires_at)) = consumed else {
        tx.rollback().await.map_err(|_| McpOAuthError::Database)?;
        return Err(McpOAuthError::InvalidGrant);
    };
    let now = now_unix()?;
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let challenge_ok: bool = computed.as_bytes().ct_eq(challenge.as_bytes()).into();
    let staff_active: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM staff WHERE staff_id = ? AND status = 'active'")
            .bind(&staff_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| McpOAuthError::Database)?;
    let valid = expires_at > now
        && row_client == client_id
        && row_redirect == redirect_uri
        && challenge_ok
        && staff_active.is_some();
    if !valid {
        tx.commit().await.map_err(|_| McpOAuthError::Database)?;
        return Err(McpOAuthError::InvalidGrant);
    }
    let pair = insert_token_pair(&mut tx, client_id, &staff_id, now).await?;
    tx.commit().await.map_err(|_| McpOAuthError::Database)?;
    Ok(pair)
}

async fn insert_token_pair(
    tx: &mut Transaction<'_, Sqlite>,
    client_id: &str,
    staff_id: &str,
    now: i64,
) -> Result<McpTokenPair, McpOAuthError> {
    let (access_token, access_hash) =
        new_opaque_token().map_err(|_| McpOAuthError::RandomnessUnavailable)?;
    let (refresh_token, refresh_hash) =
        new_opaque_token().map_err(|_| McpOAuthError::RandomnessUnavailable)?;
    sqlx::query(
        "INSERT INTO mcp_oauth_tokens (access_hash, refresh_hash, client_id, staff_id, access_expires_at, refresh_expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(access_hash.as_slice())
    .bind(refresh_hash.as_slice())
    .bind(client_id)
    .bind(staff_id)
    .bind(now + MCP_ACCESS_TOKEN_SECONDS)
    .bind(now + MCP_REFRESH_TOKEN_SECONDS)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|_| McpOAuthError::Database)?;
    Ok(McpTokenPair {
        access_token,
        refresh_token,
        expires_in: MCP_ACCESS_TOKEN_SECONDS,
    })
}

/// The staff member and role behind a valid access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpTokenOwner {
    pub staff_id: String,
    pub role: String,
    pub token_hash: [u8; 32],
}

/// Rotates a refresh token. The old pair is deleted even when the checks fail.
pub async fn refresh_token_pair(
    pool: &SqlitePool,
    refresh_token: &str,
    client_id: &str,
) -> Result<McpTokenPair, McpOAuthError> {
    let Some(refresh_hash) = opaque_token_hash(refresh_token) else {
        return Err(McpOAuthError::InvalidGrant);
    };
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| McpOAuthError::Database)?;
    let removed: Option<(String, String, i64)> = sqlx::query_as(
        "DELETE FROM mcp_oauth_tokens WHERE refresh_hash = ? RETURNING client_id, staff_id, refresh_expires_at",
    )
    .bind(refresh_hash.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| McpOAuthError::Database)?;
    let Some((row_client, staff_id, refresh_expires_at)) = removed else {
        tx.rollback().await.map_err(|_| McpOAuthError::Database)?;
        return Err(McpOAuthError::InvalidGrant);
    };
    let now = now_unix()?;
    let staff_active: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM staff WHERE staff_id = ? AND status = 'active'")
            .bind(&staff_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| McpOAuthError::Database)?;
    let valid = refresh_expires_at > now && row_client == client_id && staff_active.is_some();
    if !valid {
        tx.commit().await.map_err(|_| McpOAuthError::Database)?;
        return Err(McpOAuthError::InvalidGrant);
    }
    let pair = insert_token_pair(&mut tx, client_id, &staff_id, now).await?;
    tx.commit().await.map_err(|_| McpOAuthError::Database)?;
    Ok(pair)
}

/// Resolves an access token to an active staff member. Unknown, expired and malformed tokens
/// return Ok(None).
pub async fn resolve_access_token(
    pool: &SqlitePool,
    access_token: &str,
) -> Result<Option<McpTokenOwner>, McpOAuthError> {
    let Some(token_hash) = opaque_token_hash(access_token) else {
        return Ok(None);
    };
    let now = now_unix()?;
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT t.staff_id, s.role FROM mcp_oauth_tokens AS t INNER JOIN staff AS s ON s.staff_id = t.staff_id WHERE t.access_hash = ? AND s.status = 'active' AND t.access_expires_at > ?",
    )
    .bind(token_hash.as_slice())
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|_| McpOAuthError::Database)?;
    Ok(row.map(|(staff_id, role)| McpTokenOwner {
        staff_id,
        role,
        token_hash,
    }))
}

/// Public origin of this PalLog instance, read from `PALLOG_PUBLIC_ORIGIN`.
/// The random confirmation signing key is shared by router clones and discarded on process restart.
#[derive(Clone)]
pub struct McpConfig {
    origin: String,
    confirmation_signing_key: [u8; 32],
}

impl fmt::Debug for McpConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpConfig")
            .field("origin", &self.origin)
            .field("confirmation_signing_key", &"[REDACTED]")
            .finish()
    }
}

impl McpConfig {
    /// Accepts an https origin, or an http origin for localhost and loopback hosts only.
    /// Paths, queries, fragments and userinfo are rejected.
    pub fn new(origin: &str) -> Result<Self, String> {
        let invalid = || "PALLOG_PUBLIC_ORIGIN が不正です".to_owned();
        let url = Url::parse(origin).map_err(|_| invalid())?;
        let host_ok = match url.scheme() {
            "https" => url.host_str().is_some(),
            "http" => matches!(url.host_str(), Some("localhost" | "127.0.0.1")),
            _ => false,
        };
        if !host_ok
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(invalid());
        }
        let mut confirmation_signing_key = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut confirmation_signing_key)
            .map_err(|_| "MCP確認ID用の署名鍵を生成できません".to_owned())?;
        Ok(Self {
            origin: url.origin().ascii_serialization(),
            confirmation_signing_key,
        })
    }

    /// Reads `PALLOG_PUBLIC_ORIGIN`. Unset means MCP is disabled. Blank or non-Unicode is an error.
    pub fn from_env() -> Result<Option<Self>, String> {
        let invalid = || "PALLOG_PUBLIC_ORIGIN が不正です".to_owned();
        match std::env::var("PALLOG_PUBLIC_ORIGIN") {
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(invalid()),
            Ok(value) => {
                if value.trim().is_empty() {
                    return Err(invalid());
                }
                Self::new(value.trim()).map(Some)
            }
        }
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn resource(&self) -> String {
        format!("{}/mcp", self.origin)
    }

    pub(crate) fn confirmation_signing_key(&self) -> &[u8; 32] {
        &self.confirmation_signing_key
    }
}
