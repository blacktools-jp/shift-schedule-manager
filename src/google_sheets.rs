//! Short-lived, server-side Google Sheets access for the one-time GAS migration.
//!
//! Google OAuth access is limited to the current admin session and kept only in
//! process memory until Google expires it or the ten-minute migration window ends.
//! The browser receives neither the token nor source rows; source rows and the
//! normalized bundle exist only while each request is executing.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{
    DateTime, Duration as ChronoDuration, LocalResult, NaiveDate, NaiveDateTime, NaiveTime,
    SecondsFormat, TimeZone,
};
use chrono_tz::Tz;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroize;

use crate::auth::AuthenticatedSession;
use crate::migration_import::{
    MigrationApplyOutcome, MigrationCsvBundle, MigrationDryRunReport, apply_migration_bundle,
    dry_run_migration_bundle,
};
use crate::payroll::{PayrollBreakSettings, PayrollNightSettings, PayrollOvertimeSettings};

const GOOGLE_AUTHORIZATION_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_SHEETS_API_ORIGIN: &str = "https://sheets.googleapis.com";
const SHEETS_SCOPE: &str = "https://www.googleapis.com/auth/spreadsheets.readonly";
const CALLBACK_PATH: &str = "/api/admin/migration/google/callback";
const OAUTH_TTL_SECONDS: i64 = 5 * 60;
const MIGRATION_STATE_TTL_SECONDS: i64 = 10 * 60;
const MAX_METADATA_BYTES: usize = 1024 * 1024;
const MAX_VALUES_BYTES: usize = 16 * 1024 * 1024;
const MAX_NORMALIZED_BYTES: usize = 64 * 1024 * 1024;
const MAX_HTTP_TIMEOUT_SECONDS: &str = "12";

const TAB_HEADERS: &[(&str, &[&str])] = &[
    (
        "Staff",
        &[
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
        ],
    ),
    (
        "WageHistory",
        &[
            "WageId",
            "StaffId",
            "HourlyWage",
            "EffectiveFrom",
            "EffectiveTo",
            "CreatedBy",
            "CreatedAt",
        ],
    ),
    (
        "ShiftRequest",
        &[
            "RequestId",
            "StaffId",
            "TargetMonth",
            "Date",
            "PreferredStart",
            "PreferredEnd",
            "Note",
            "SubmittedAt",
        ],
    ),
    (
        "ConfirmedShift",
        &[
            "ShiftId",
            "StaffId",
            "Date",
            "StartTime",
            "EndTime",
            "Status",
            "CreatedBy",
            "UpdatedAt",
        ],
    ),
    (
        "AttendanceLog",
        &[
            "LogId",
            "StaffId",
            "Date",
            "TargetMonth",
            "ClockIn",
            "ClockOut",
            "BreakMinutesAuto",
            "BreakMinutesOverride",
            "Status",
            "LastEditedBy",
            "LastEditedAt",
            "EditableBySelfUntil",
            "Note",
            "WorkedMinutes",
            "NightMinutes",
            "OvertimeMinutes",
            "BasePay",
            "NightPay",
            "OvertimePay",
            "TotalPay",
            "ClockInViaQr",
            "ClockOutViaQr",
            "TransportCost",
            "OtherCost",
            "ExpenseMemo",
            "OvertimeMinutesOverride",
        ],
    ),
    (
        "StoreExpense",
        &[
            "ExpenseId",
            "TargetMonth",
            "Label",
            "Amount",
            "Note",
            "CreatedBy",
            "CreatedAt",
        ],
    ),
    (
        "PayrollSummary",
        &[
            "StaffId",
            "TargetMonth",
            "TotalWorkedMinutes",
            "TotalNightMinutes",
            "TotalOvertimeMinutes",
            "TotalBasePay",
            "TotalNightPay",
            "TotalOvertimePay",
            "TotalPay",
            "Locked",
        ],
    ),
    (
        "AuditLog",
        &[
            "LogId",
            "Timestamp",
            "ActorEmail",
            "ActorRole",
            "Action",
            "TargetTable",
            "TargetId",
            "BeforeValue",
            "AfterValue",
        ],
    ),
    ("Settings", &["Key", "Value"]),
];

fn unformatted_columns(title: &str) -> &'static [usize] {
    match title {
        "Staff" => &[6],
        "WageHistory" => &[3, 4, 6],
        "ShiftRequest" => &[2, 3, 4, 5, 7],
        "ConfirmedShift" => &[2, 3, 4, 7],
        "AttendanceLog" => &[2, 4, 5, 10, 11],
        "StoreExpense" => &[1, 6],
        "PayrollSummary" => &[1],
        "AuditLog" => &[1],
        _ => &[],
    }
}

fn overlay_unformatted_columns(
    formatted_rows: &mut [Vec<String>],
    unformatted_rows: &[Vec<String>],
    columns: &[usize],
) {
    for (row_index, row) in formatted_rows.iter_mut().enumerate().skip(1) {
        let Some(raw_row) = unformatted_rows.get(row_index) else {
            continue;
        };
        for column in columns {
            row.resize(row.len().max(column + 1), String::new());
            row[*column] = raw_row.get(*column).cloned().unwrap_or_default();
        }
    }
}

const SETTINGS_KEYS_READABLE: &[&str] = &[
    "STORE_NAME",
    "TIMEZONE",
    "NIGHT_SHIFT_START",
    "NIGHT_SHIFT_END",
    "NIGHT_SHIFT_RATE",
    "BREAK_RULE_1_THRESHOLD_HOURS",
    "BREAK_RULE_1_MINUTES",
    "BREAK_RULE_2_THRESHOLD_HOURS",
    "BREAK_RULE_2_MINUTES",
    "OVERTIME_RATE",
    "SELF_EDIT_WINDOW_MINUTES",
    "SHIFT_REQUEST_DEADLINE_DAY",
    "STORE_CALENDAR_ID",
];

#[derive(Clone)]
pub struct GoogleSheetsOAuthConfig {
    client_id: String,
    client_secret: String,
    redirect_uri: Url,
}

impl std::fmt::Debug for GoogleSheetsOAuthConfig {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GoogleSheetsOAuthConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

impl GoogleSheetsOAuthConfig {
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: &str,
        allow_loopback_http: bool,
    ) -> Result<Self, GoogleSheetsError> {
        let client_id = client_id.into();
        let client_secret = client_secret.into();
        if !valid_config_part(&client_id, true) || !valid_config_part(&client_secret, false) {
            return Err(GoogleSheetsError::Unavailable);
        }
        let redirect_uri = Url::parse(redirect_uri).map_err(|_| GoogleSheetsError::Unavailable)?;
        let host = redirect_uri
            .host_str()
            .ok_or(GoogleSheetsError::Unavailable)?;
        let loopback = allow_loopback_http
            && redirect_uri.scheme() == "http"
            && matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
        if (redirect_uri.scheme() != "https" && !loopback)
            || !redirect_uri.username().is_empty()
            || redirect_uri.password().is_some()
            || redirect_uri.path() != CALLBACK_PATH
            || redirect_uri.query().is_some()
            || redirect_uri.fragment().is_some()
        {
            return Err(GoogleSheetsError::Unavailable);
        }
        Ok(Self {
            client_id,
            client_secret,
            redirect_uri,
        })
    }

    pub fn from_env() -> Option<Self> {
        let allow_loopback_http =
            std::env::var("PALLOG_ENV").ok().as_deref() == Some("development");
        Self::new(
            std::env::var("PALLOG_GOOGLE_SHEETS_CLIENT_ID").ok()?,
            std::env::var("PALLOG_GOOGLE_SHEETS_CLIENT_SECRET").ok()?,
            &std::env::var("PALLOG_GOOGLE_SHEETS_REDIRECT_URI").ok()?,
            allow_loopback_http,
        )
        .ok()
    }
}

fn valid_config_part(value: &str, is_client_id: bool) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.trim() == value
        && !value.chars().any(char::is_control)
        && (!is_client_id || value.ends_with(".apps.googleusercontent.com"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoogleSheetsError {
    Unavailable,
    InvalidInput,
    Unauthorized,
    Expired,
    Provider,
    InvalidSource,
    SourceChanged,
    InvalidMigration,
    Database,
}

impl Display for GoogleSheetsError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "Google Sheets migration is unavailable",
            Self::InvalidInput => "Google Sheets migration request is invalid",
            Self::Unauthorized => "Google Sheets migration is not authorized",
            Self::Expired => "Google Sheets migration request expired",
            Self::Provider => "Google Sheets could not be read",
            Self::InvalidSource => "Google Sheets format is not supported",
            Self::SourceChanged => "Google Sheets changed after the dry-run",
            Self::InvalidMigration => "Google Sheets could not be imported",
            Self::Database => "Google Sheets migration could not be completed",
        })
    }
}

impl Error for GoogleSheetsError {}

pub type GoogleSheetsHttpFuture<'a> = Pin<
    Box<dyn Future<Output = Result<GoogleSheetsHttpResponse, GoogleSheetsHttpError>> + Send + 'a>,
>;

#[derive(Clone)]
pub struct GoogleSheetsHttpRequest {
    method: GoogleSheetsHttpMethod,
    url: String,
    access_token: Option<String>,
    body: Option<Vec<u8>>,
    max_response_bytes: usize,
}

#[derive(Clone, Copy)]
enum GoogleSheetsHttpMethod {
    Get,
    PostForm,
}

pub struct GoogleSheetsHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct GoogleSheetsHttpError;

pub trait GoogleSheetsHttpClient: Send + Sync {
    fn send<'a>(&'a self, request: GoogleSheetsHttpRequest) -> GoogleSheetsHttpFuture<'a>;
}

#[derive(Clone, Copy)]
pub struct CurlGoogleSheetsHttpClient;

impl GoogleSheetsHttpClient for CurlGoogleSheetsHttpClient {
    fn send<'a>(&'a self, request: GoogleSheetsHttpRequest) -> GoogleSheetsHttpFuture<'a> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || curl_google_request(request))
                .await
                .map_err(|_| GoogleSheetsHttpError)?
        })
    }
}

fn curl_google_request(
    request: GoogleSheetsHttpRequest,
) -> Result<GoogleSheetsHttpResponse, GoogleSheetsHttpError> {
    if !allowed_google_url(&request.url) || request.max_response_bytes > MAX_VALUES_BYTES {
        return Err(GoogleSheetsHttpError);
    }
    let mut command = Command::new("curl");
    command.args([
        "-q",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "5",
        "--max-time",
        MAX_HTTP_TIMEOUT_SECONDS,
        "--max-filesize",
        &request.max_response_bytes.to_string(),
        "--proto",
        "=https",
        "--tlsv1.2",
        "--write-out",
        "\\n%{http_code}",
    ]);
    match request.method {
        GoogleSheetsHttpMethod::Get => {
            command.args(["--request", "GET"]);
            if request.access_token.is_some() {
                command.args(["--header", "@-"]);
                command.stdin(Stdio::piped());
            } else {
                command.stdin(Stdio::null());
            }
        }
        GoogleSheetsHttpMethod::PostForm => {
            command.args([
                "--request",
                "POST",
                "--header",
                "content-type: application/x-www-form-urlencoded",
                "--data-binary",
                "@-",
            ]);
            command.stdin(Stdio::piped());
        }
    }
    command
        .arg("--url")
        .arg(&request.url)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| GoogleSheetsHttpError)?;
    if let Some(mut input) = child.stdin.take() {
        match request.method {
            GoogleSheetsHttpMethod::Get => {
                if let Some(token) = request.access_token.as_deref() {
                    if token.is_empty()
                        || token.len() > 8192
                        || !token
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
                    {
                        let _ = child.kill();
                        return Err(GoogleSheetsHttpError);
                    }
                    input
                        .write_all(format!("Authorization: Bearer {token}\r\n").as_bytes())
                        .map_err(|_| GoogleSheetsHttpError)?;
                }
            }
            GoogleSheetsHttpMethod::PostForm => {
                if let Some(body) = request.body.as_deref() {
                    if body.len() > 32 * 1024 {
                        let _ = child.kill();
                        return Err(GoogleSheetsHttpError);
                    }
                    input.write_all(body).map_err(|_| GoogleSheetsHttpError)?;
                }
            }
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|_| GoogleSheetsHttpError)?;
    if !output.status.success() || output.stdout.len() > request.max_response_bytes + 8 {
        return Err(GoogleSheetsHttpError);
    }
    let separator = output
        .stdout
        .iter()
        .rposition(|byte| *byte == b'\n')
        .ok_or(GoogleSheetsHttpError)?;
    let status = std::str::from_utf8(&output.stdout[separator + 1..])
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or(GoogleSheetsHttpError)?;
    let body = output.stdout[..separator].to_vec();
    if body.len() > request.max_response_bytes {
        return Err(GoogleSheetsHttpError);
    }
    Ok(GoogleSheetsHttpResponse { status, body })
}

fn allowed_google_url(value: &str) -> bool {
    Url::parse(value).ok().is_some_and(|url| {
        url.scheme() == "https"
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && matches!(
                url.host_str(),
                Some("accounts.google.com" | "oauth2.googleapis.com" | "sheets.googleapis.com")
            )
    })
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoogleSheetsAction {
    Inspect,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GoogleSheetsStartRequest {
    pub action: GoogleSheetsAction,
    pub source_url: Option<String>,
    pub store_id: Option<String>,
    pub all_staff_one_store: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GoogleSheetsAuthorizationStart {
    pub authorization_url: String,
    pub state_cookie: String,
    pub verifier_cookie: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GoogleSheetsSafeState {
    pub phase: &'static str,
    pub source_id: Option<String>,
    pub spreadsheet_id: Option<String>,
    pub store_id: Option<String>,
    pub unsupported_keys: Vec<String>,
    pub ignored_secret_keys: Vec<String>,
    pub authorization_ready: bool,
    pub report: Option<MigrationDryRunReport>,
    pub message: &'static str,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GoogleSheetsDryRunRequest {
    pub source_id: String,
    pub unsupported_acknowledged: bool,
    pub store_name: Option<String>,
    pub timezone: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GoogleSheetsApplyRequest {
    pub source_id: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GoogleSheetsApplyResult {
    pub phase: &'static str,
    pub outcome: &'static str,
}

#[derive(Clone)]
struct PendingOAuth {
    challenge: String,
    spreadsheet_id: String,
    store_id: String,
    staff_id: String,
    session_hash: Vec<u8>,
    expires_at: i64,
}

#[derive(Clone)]
struct GoogleAccessToken {
    value: String,
    expires_at: i64,
}

impl GoogleAccessToken {
    fn expose(&self) -> &str {
        &self.value
    }
}

impl Drop for GoogleAccessToken {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Clone)]
struct AuthorizedSource {
    source_id: String,
    spreadsheet_id: String,
    staff_id: String,
    session_hash: Vec<u8>,
    access_token: GoogleAccessToken,
    expires_at: i64,
}

#[derive(Clone)]
struct Inspection {
    source_id: String,
    spreadsheet_id: String,
    store_id: String,
    staff_id: String,
    session_hash: Vec<u8>,
    unsupported_keys: Vec<String>,
    store_name_override: Option<String>,
    timezone_override: Option<String>,
    expires_at: i64,
}

#[derive(Clone)]
struct DryRunState {
    source_id: String,
    spreadsheet_id: String,
    store_id: String,
    staff_id: String,
    session_hash: Vec<u8>,
    source_sha256: String,
    report: MigrationDryRunReport,
    expires_at: i64,
}

#[derive(Default)]
struct GoogleSheetsState {
    pending: HashMap<[u8; 32], PendingOAuth>,
    inspections: HashMap<String, Inspection>,
    dry_runs: HashMap<String, DryRunState>,
    authorized_sources: HashMap<String, AuthorizedSource>,
}

#[derive(Clone)]
pub struct GoogleSheetsMigrationService {
    config: Option<GoogleSheetsOAuthConfig>,
    http: Arc<dyn GoogleSheetsHttpClient>,
    state: Arc<Mutex<GoogleSheetsState>>,
}

impl GoogleSheetsMigrationService {
    pub fn from_env() -> Self {
        Self::new(
            GoogleSheetsOAuthConfig::from_env(),
            Arc::new(CurlGoogleSheetsHttpClient),
        )
    }

    pub fn new(
        config: Option<GoogleSheetsOAuthConfig>,
        http: Arc<dyn GoogleSheetsHttpClient>,
    ) -> Self {
        Self {
            config,
            http,
            state: Arc::new(Mutex::new(GoogleSheetsState::default())),
        }
    }

    pub async fn begin(
        &self,
        actor: &AuthenticatedSession,
        request: GoogleSheetsStartRequest,
    ) -> Result<GoogleSheetsAuthorizationStart, GoogleSheetsError> {
        if !actor.is_admin() {
            return Err(GoogleSheetsError::Unauthorized);
        }
        let config = self.config.as_ref().ok_or(GoogleSheetsError::Unavailable)?;
        let now = unix_now()?;
        let spreadsheet_id = parse_spreadsheet_id(
            request
                .source_url
                .as_deref()
                .ok_or(GoogleSheetsError::InvalidInput)?,
        )?;
        let store_id = valid_store_id(
            request
                .store_id
                .as_deref()
                .ok_or(GoogleSheetsError::InvalidInput)?,
        )?;
        if request.all_staff_one_store != Some(true) {
            return Err(GoogleSheetsError::InvalidInput);
        }

        let (state_token, verifier) = random_token_pair()?;
        let state_hash: [u8; 32] = Sha256::digest(state_token.as_bytes()).into();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut authorization_url = Url::parse(GOOGLE_AUTHORIZATION_ENDPOINT)
            .map_err(|_| GoogleSheetsError::Unavailable)?;
        authorization_url.query_pairs_mut().extend_pairs([
            ("client_id", config.client_id.as_str()),
            ("redirect_uri", config.redirect_uri.as_str()),
            ("response_type", "code"),
            ("scope", SHEETS_SCOPE),
            ("state", state_token.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("access_type", "online"),
        ]);
        let pending = PendingOAuth {
            challenge,
            spreadsheet_id,
            store_id,
            staff_id: actor.staff_id().to_owned(),
            session_hash: actor.session_hash().to_vec(),
            expires_at: now.saturating_add(OAUTH_TTL_SECONDS),
        };
        let mut state = self.state.lock().await;
        state.pending.retain(|_, item| item.expires_at > now);
        state.inspections.retain(|_, item| item.expires_at > now);
        state.dry_runs.retain(|_, item| item.expires_at > now);
        state
            .authorized_sources
            .retain(|_, item| item.expires_at > now);
        state
            .pending
            .retain(|_, item| !binding_matches(actor, &item.staff_id, &item.session_hash));
        state
            .inspections
            .retain(|_, item| !binding_matches(actor, &item.staff_id, &item.session_hash));
        state
            .dry_runs
            .retain(|_, item| !binding_matches(actor, &item.staff_id, &item.session_hash));
        state
            .authorized_sources
            .retain(|_, item| !binding_matches(actor, &item.staff_id, &item.session_hash));
        state.pending.insert(state_hash, pending);
        Ok(GoogleSheetsAuthorizationStart {
            authorization_url: authorization_url.into(),
            state_cookie: state_token,
            verifier_cookie: verifier,
        })
    }

    pub async fn safe_state(
        &self,
        actor: &AuthenticatedSession,
    ) -> Result<GoogleSheetsSafeState, GoogleSheetsError> {
        if !actor.is_admin() {
            return Err(GoogleSheetsError::Unauthorized);
        }
        let now = unix_now()?;
        let mut state = self.state.lock().await;
        state.pending.retain(|_, item| item.expires_at > now);
        state.inspections.retain(|_, item| item.expires_at > now);
        state.dry_runs.retain(|_, item| item.expires_at > now);
        state
            .authorized_sources
            .retain(|_, item| item.expires_at > now);
        if let Some(dry_run) = state.dry_runs.values().find(|item| {
            binding_matches(actor, &item.staff_id, &item.session_hash) && item.expires_at > now
        }) {
            let authorization_ready = state
                .authorized_sources
                .get(&dry_run.source_id)
                .is_some_and(|source| {
                    source.expires_at > now
                        && source.source_id == dry_run.source_id
                        && binding_matches(actor, &source.staff_id, &source.session_hash)
                });
            return Ok(GoogleSheetsSafeState {
                phase: "dry_run",
                source_id: Some(dry_run.source_id.clone()),
                spreadsheet_id: Some(dry_run.spreadsheet_id.clone()),
                store_id: Some(dry_run.store_id.clone()),
                unsupported_keys: state
                    .inspections
                    .get(&dry_run.source_id)
                    .map(|item| item.unsupported_keys.clone())
                    .unwrap_or_default(),
                ignored_secret_keys: vec!["CLOCK_QR_SEED".to_owned()],
                authorization_ready,
                report: Some(dry_run.report.clone()),
                message: if authorization_ready {
                    "Google Sheets dry-run completed. Review the report before applying."
                } else {
                    "Google authorization expired. Recheck the link to continue."
                },
            });
        }
        if let Some(inspection) = state.inspections.values().find(|item| {
            binding_matches(actor, &item.staff_id, &item.session_hash) && item.expires_at > now
        }) {
            let authorization_ready = state
                .authorized_sources
                .get(&inspection.source_id)
                .is_some_and(|source| {
                    source.expires_at > now
                        && source.source_id == inspection.source_id
                        && binding_matches(actor, &source.staff_id, &source.session_hash)
                });
            return Ok(GoogleSheetsSafeState {
                phase: "inspected",
                source_id: Some(inspection.source_id.clone()),
                spreadsheet_id: Some(inspection.spreadsheet_id.clone()),
                store_id: Some(inspection.store_id.clone()),
                unsupported_keys: inspection.unsupported_keys.clone(),
                ignored_secret_keys: vec!["CLOCK_QR_SEED".to_owned()],
                authorization_ready,
                report: None,
                message: if authorization_ready {
                    "Workbook structure inspected. Confirm unsupported settings before dry-run."
                } else {
                    "Google authorization expired. Recheck the link to continue."
                },
            });
        }
        Ok(GoogleSheetsSafeState {
            phase: "idle",
            source_id: None,
            spreadsheet_id: None,
            store_id: None,
            unsupported_keys: Vec::new(),
            ignored_secret_keys: Vec::new(),
            authorization_ready: false,
            report: None,
            message: "Connect a Google Sheets source to inspect it.",
        })
    }

    pub async fn cancel(&self, actor: &AuthenticatedSession) {
        let mut state = self.state.lock().await;
        state
            .pending
            .retain(|_, item| !binding_matches(actor, &item.staff_id, &item.session_hash));
        state
            .inspections
            .retain(|_, item| !binding_matches(actor, &item.staff_id, &item.session_hash));
        state
            .dry_runs
            .retain(|_, item| !binding_matches(actor, &item.staff_id, &item.session_hash));
        state
            .authorized_sources
            .retain(|_, item| !binding_matches(actor, &item.staff_id, &item.session_hash));
    }

    pub async fn complete_callback(
        &self,
        actor: &AuthenticatedSession,
        state_token: &str,
        state_cookie: &str,
        verifier: &str,
        code: &str,
    ) -> Result<GoogleSheetsSafeState, GoogleSheetsError> {
        let now = unix_now()?;
        if state_token.is_empty()
            || state_token.len() > 128
            || code.is_empty()
            || code.len() > 4096
            || verifier.len() < 43
            || verifier.len() > 128
            || !bool::from(state_token.as_bytes().ct_eq(state_cookie.as_bytes()))
        {
            return Err(GoogleSheetsError::Unauthorized);
        }
        let state_hash: [u8; 32] = Sha256::digest(state_token.as_bytes()).into();
        let pending = {
            let mut state = self.state.lock().await;
            state
                .pending
                .remove(&state_hash)
                .ok_or(GoogleSheetsError::Expired)?
        };
        validate_binding(
            actor,
            &pending.staff_id,
            &pending.session_hash,
            pending.expires_at,
            now,
        )?;
        let supplied_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        if !bool::from(
            supplied_challenge
                .as_bytes()
                .ct_eq(pending.challenge.as_bytes()),
        ) {
            return Err(GoogleSheetsError::Unauthorized);
        }
        let access_token = self.exchange_code(code, verifier).await?;
        let inspected = self
            .inspect_source(&pending.spreadsheet_id, access_token.expose())
            .await?;
        let source_id = random_token()?;
        let expires_at = access_token
            .expires_at
            .min(now.saturating_add(MIGRATION_STATE_TTL_SECONDS));
        let inspection = Inspection {
            source_id: source_id.clone(),
            spreadsheet_id: pending.spreadsheet_id.clone(),
            store_id: pending.store_id,
            staff_id: pending.staff_id.clone(),
            session_hash: pending.session_hash.clone(),
            unsupported_keys: inspected.unsupported_keys,
            store_name_override: None,
            timezone_override: None,
            expires_at: now.saturating_add(MIGRATION_STATE_TTL_SECONDS),
        };
        let authorized = AuthorizedSource {
            source_id: source_id.clone(),
            spreadsheet_id: pending.spreadsheet_id,
            staff_id: pending.staff_id,
            session_hash: pending.session_hash,
            access_token,
            expires_at,
        };
        {
            let mut state = self.state.lock().await;
            state.inspections.insert(source_id.clone(), inspection);
            state
                .authorized_sources
                .insert(source_id.clone(), authorized);
        }
        let cleanup_state = self.state.clone();
        let cleanup_source_id = source_id.clone();
        tokio::spawn(async move {
            let expires_at = {
                let state = cleanup_state.lock().await;
                state
                    .authorized_sources
                    .get(&cleanup_source_id)
                    .map(|source| source.expires_at)
            };
            let Some(expires_at) = expires_at else { return };
            let delay = expires_at.saturating_sub(unix_now().unwrap_or(expires_at));
            tokio::time::sleep(Duration::from_secs(delay.max(0) as u64)).await;
            let now = unix_now().unwrap_or(i64::MAX);
            let mut state = cleanup_state.lock().await;
            if state
                .authorized_sources
                .get(&cleanup_source_id)
                .is_some_and(|source| source.expires_at <= now)
            {
                state.authorized_sources.remove(&cleanup_source_id);
                state.inspections.remove(&cleanup_source_id);
                state.dry_runs.remove(&cleanup_source_id);
            }
        });
        self.safe_state(actor).await
    }

    pub async fn dry_run(
        &self,
        pool: &SqlitePool,
        actor: &AuthenticatedSession,
        request: GoogleSheetsDryRunRequest,
    ) -> Result<GoogleSheetsSafeState, GoogleSheetsError> {
        if !actor.is_admin() {
            return Err(GoogleSheetsError::Unauthorized);
        }
        if request.source_id.is_empty()
            || request.source_id.len() > 128
            || !request.unsupported_acknowledged
        {
            return Err(GoogleSheetsError::InvalidInput);
        }
        let now = unix_now()?;
        let inspection = self.get_inspection(actor, &request.source_id, now).await?;
        let authorized = self.get_authorized_source(actor, &inspection, now).await?;
        let bundle = self
            .fetch_and_normalize(
                &inspection.spreadsheet_id,
                &inspection.store_id,
                request.store_name.as_deref(),
                request.timezone.as_deref(),
                authorized.access_token.expose(),
                Some(&inspection.unsupported_keys),
            )
            .await?;
        let report = dry_run_migration_bundle(pool, actor.staff_id(), &bundle)
            .await
            .map_err(|_| GoogleSheetsError::InvalidMigration)?;
        {
            let mut state = self.state.lock().await;
            if let Some(inspection) = state.inspections.get_mut(&request.source_id) {
                inspection.store_name_override = request.store_name;
                inspection.timezone_override = request.timezone;
            }
            state.dry_runs.insert(
                request.source_id.clone(),
                DryRunState {
                    source_id: request.source_id,
                    spreadsheet_id: inspection.spreadsheet_id,
                    store_id: inspection.store_id,
                    staff_id: actor.staff_id().to_owned(),
                    session_hash: actor.session_hash().to_vec(),
                    source_sha256: report.source_sha256.clone(),
                    report,
                    expires_at: authorized.expires_at,
                },
            );
        }
        self.safe_state(actor).await
    }

    pub async fn apply(
        &self,
        pool: &SqlitePool,
        actor: &AuthenticatedSession,
        request: GoogleSheetsApplyRequest,
    ) -> Result<GoogleSheetsApplyResult, GoogleSheetsError> {
        if !actor.is_admin() {
            return Err(GoogleSheetsError::Unauthorized);
        }
        if request.source_id.is_empty() || request.source_id.len() > 128 {
            return Err(GoogleSheetsError::InvalidInput);
        }
        let now = unix_now()?;
        let dry_run = self.get_dry_run(actor, &request.source_id, now).await?;
        if dry_run.report.status != crate::migration_import::MigrationDryRunStatus::Ready {
            return Err(GoogleSheetsError::InvalidMigration);
        }
        let inspection = self.get_inspection(actor, &request.source_id, now).await?;
        let authorized = self.get_authorized_source(actor, &inspection, now).await?;
        let bundle = self
            .fetch_and_normalize(
                &inspection.spreadsheet_id,
                &inspection.store_id,
                inspection.store_name_override.as_deref(),
                inspection.timezone_override.as_deref(),
                authorized.access_token.expose(),
                Some(&inspection.unsupported_keys),
            )
            .await?;
        let checked = dry_run_migration_bundle(pool, actor.staff_id(), &bundle)
            .await
            .map_err(|_| GoogleSheetsError::InvalidMigration)?;
        if checked.source_sha256 != dry_run.source_sha256
            || checked.status != crate::migration_import::MigrationDryRunStatus::Ready
        {
            self.cancel(actor).await;
            return Err(GoogleSheetsError::SourceChanged);
        }
        let result = apply_migration_bundle(pool, actor.staff_id(), &bundle)
            .await
            .map_err(|_| GoogleSheetsError::InvalidMigration)?;
        let outcome = match result.outcome {
            MigrationApplyOutcome::Imported => "imported",
            MigrationApplyOutcome::AlreadyImported => "already_imported",
            MigrationApplyOutcome::Rejected => return Err(GoogleSheetsError::InvalidMigration),
        };
        self.cancel(actor).await;
        Ok(GoogleSheetsApplyResult {
            phase: "applied",
            outcome,
        })
    }

    async fn get_inspection(
        &self,
        actor: &AuthenticatedSession,
        source_id: &str,
        now: i64,
    ) -> Result<Inspection, GoogleSheetsError> {
        let state = self.state.lock().await;
        let inspection = state
            .inspections
            .get(source_id)
            .cloned()
            .ok_or(GoogleSheetsError::Expired)?;
        validate_binding(
            actor,
            &inspection.staff_id,
            &inspection.session_hash,
            inspection.expires_at,
            now,
        )?;
        Ok(inspection)
    }

    async fn get_authorized_source(
        &self,
        actor: &AuthenticatedSession,
        inspection: &Inspection,
        now: i64,
    ) -> Result<AuthorizedSource, GoogleSheetsError> {
        let mut state = self.state.lock().await;
        let authorized = state
            .authorized_sources
            .get(&inspection.source_id)
            .cloned()
            .ok_or(GoogleSheetsError::Expired)?;
        if authorized.expires_at <= now {
            state.authorized_sources.remove(&inspection.source_id);
            state.dry_runs.remove(&inspection.source_id);
            return Err(GoogleSheetsError::Expired);
        }
        validate_binding(
            actor,
            &authorized.staff_id,
            &authorized.session_hash,
            authorized.expires_at,
            now,
        )?;
        if authorized.source_id != inspection.source_id
            || authorized.spreadsheet_id != inspection.spreadsheet_id
            || authorized.expires_at > inspection.expires_at
        {
            return Err(GoogleSheetsError::Unauthorized);
        }
        Ok(authorized)
    }

    async fn get_dry_run(
        &self,
        actor: &AuthenticatedSession,
        source_id: &str,
        now: i64,
    ) -> Result<DryRunState, GoogleSheetsError> {
        let state = self.state.lock().await;
        let dry_run = state
            .dry_runs
            .get(source_id)
            .cloned()
            .ok_or(GoogleSheetsError::Expired)?;
        validate_binding(
            actor,
            &dry_run.staff_id,
            &dry_run.session_hash,
            dry_run.expires_at,
            now,
        )?;
        Ok(dry_run)
    }

    async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<GoogleAccessToken, GoogleSheetsError> {
        let config = self.config.as_ref().ok_or(GoogleSheetsError::Unavailable)?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", config.redirect_uri.as_str())
            .append_pair("client_id", &config.client_id)
            .append_pair("client_secret", &config.client_secret)
            .append_pair("code_verifier", verifier)
            .finish()
            .into_bytes();
        let response = self
            .send(GoogleSheetsHttpRequest {
                method: GoogleSheetsHttpMethod::PostForm,
                url: GOOGLE_TOKEN_ENDPOINT.to_owned(),
                access_token: None,
                body: Some(body),
                max_response_bytes: MAX_METADATA_BYTES,
            })
            .await?;
        if response.status != 200 {
            return Err(GoogleSheetsError::Provider);
        }
        let value: Value =
            serde_json::from_slice(&response.body).map_err(|_| GoogleSheetsError::Provider)?;
        let expires_in = value
            .get("expires_in")
            .and_then(Value::as_i64)
            .filter(|seconds| (1..=3600).contains(seconds))
            .ok_or(GoogleSheetsError::Provider)?;
        if value.get("token_type").and_then(Value::as_str) != Some("Bearer")
            || value
                .get("scope")
                .and_then(Value::as_str)
                .is_some_and(|scope| scope.split_whitespace().collect::<Vec<_>>() != [SHEETS_SCOPE])
        {
            return Err(GoogleSheetsError::Provider);
        }
        let token = value
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or(GoogleSheetsError::Provider)?;
        if token.is_empty()
            || token.len() > 8192
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
        {
            return Err(GoogleSheetsError::Provider);
        }
        Ok(GoogleAccessToken {
            value: token.to_owned(),
            expires_at: unix_now()?.saturating_add(expires_in.min(MIGRATION_STATE_TTL_SECONDS)),
        })
    }

    async fn inspect_source(
        &self,
        spreadsheet_id: &str,
        token: &str,
    ) -> Result<InspectedSource, GoogleSheetsError> {
        self.check_metadata(spreadsheet_id, token).await?;
        for (title, headers) in TAB_HEADERS {
            let rows = self
                .read_values(
                    spreadsheet_id,
                    token,
                    &format!("'{title}'!A1:{}1", column_name(headers.len())),
                    MAX_METADATA_BYTES,
                )
                .await?;
            if rows
                .first()
                .map(|row| row.iter().map(String::as_str).collect::<Vec<_>>())
                != Some(headers.to_vec())
            {
                return Err(GoogleSheetsError::InvalidSource);
            }
        }
        let keys = self
            .read_values(spreadsheet_id, token, "'Settings'!A2:A", MAX_METADATA_BYTES)
            .await?;
        Ok(InspectedSource {
            unsupported_keys: unsupported_setting_keys(&keys)?,
        })
    }

    async fn fetch_and_normalize(
        &self,
        spreadsheet_id: &str,
        store_id: &str,
        store_name_override: Option<&str>,
        timezone_override: Option<&str>,
        token: &str,
        expected_unsupported: Option<&[String]>,
    ) -> Result<MigrationCsvBundle, GoogleSheetsError> {
        self.check_metadata(spreadsheet_id, token).await?;
        let mut tabs = HashMap::<&str, Vec<Vec<String>>>::new();
        for (title, headers) in TAB_HEADERS.iter().filter(|(title, _)| *title != "Settings") {
            let range = format!("'{title}'!A1:{}", column_name(headers.len()));
            let mut rows = self
                .read_values(spreadsheet_id, token, &range, MAX_VALUES_BYTES)
                .await?;
            let raw_rows = self
                .read_unformatted_values(spreadsheet_id, token, &range, MAX_VALUES_BYTES)
                .await?;
            overlay_unformatted_columns(&mut rows, &raw_rows, unformatted_columns(title));
            validate_tab_rows(title, headers, &rows)?;
            tabs.insert(*title, rows);
        }
        let settings_headers = self
            .read_values(
                spreadsheet_id,
                token,
                "'Settings'!A1:B1",
                MAX_METADATA_BYTES,
            )
            .await?;
        if settings_headers
            .first()
            .map(|row| row.iter().map(String::as_str).collect::<Vec<_>>())
            != Some(vec!["Key", "Value"])
        {
            return Err(GoogleSheetsError::InvalidSource);
        }
        let keys = self
            .read_values(spreadsheet_id, token, "'Settings'!A2:A", MAX_METADATA_BYTES)
            .await?;
        let unsupported = unsupported_setting_keys(&keys)?;
        if expected_unsupported.is_some_and(|expected| expected != unsupported.as_slice()) {
            return Err(GoogleSheetsError::SourceChanged);
        }
        let mut settings = HashMap::<String, String>::new();
        for (index, row) in keys.iter().enumerate() {
            let Some(key) = row.first() else { continue };
            if SETTINGS_KEYS_READABLE.contains(&key.as_str()) {
                let sheet_row = index + 2;
                let range = format!("'Settings'!B{sheet_row}:B{sheet_row}");
                let value = self
                    .read_unformatted_values(spreadsheet_id, token, &range, MAX_METADATA_BYTES)
                    .await?
                    .first()
                    .and_then(|r| r.first())
                    .cloned()
                    .unwrap_or_default();
                if settings.insert(key.clone(), value).is_some() {
                    return Err(GoogleSheetsError::InvalidSource);
                }
            }
        }
        normalize_bundle(
            &tabs,
            &settings,
            store_id,
            store_name_override,
            timezone_override,
        )
    }

    async fn check_metadata(
        &self,
        spreadsheet_id: &str,
        token: &str,
    ) -> Result<(), GoogleSheetsError> {
        let mut url = Url::parse(&format!(
            "{GOOGLE_SHEETS_API_ORIGIN}/v4/spreadsheets/{spreadsheet_id}"
        ))
        .map_err(|_| GoogleSheetsError::Provider)?;
        url.query_pairs_mut()
            .append_pair("fields", "spreadsheetId,sheets.properties.title");
        let response = self.get_url(url.into(), token, MAX_METADATA_BYTES).await?;
        if response.status != 200 {
            return Err(GoogleSheetsError::Provider);
        }
        let value: Value =
            serde_json::from_slice(&response.body).map_err(|_| GoogleSheetsError::InvalidSource)?;
        if value.get("spreadsheetId").and_then(Value::as_str) != Some(spreadsheet_id) {
            return Err(GoogleSheetsError::InvalidSource);
        }
        let titles = value
            .get("sheets")
            .and_then(Value::as_array)
            .ok_or(GoogleSheetsError::InvalidSource)?
            .iter()
            .filter_map(|sheet| sheet.get("properties")?.get("title")?.as_str())
            .collect::<Vec<_>>();
        let expected = TAB_HEADERS
            .iter()
            .map(|(title, _)| *title)
            .collect::<HashSet<_>>();
        if titles.len() != expected.len() || titles.iter().any(|title| !expected.contains(title)) {
            return Err(GoogleSheetsError::InvalidSource);
        }
        Ok(())
    }

    async fn read_values(
        &self,
        spreadsheet_id: &str,
        token: &str,
        range: &str,
        max: usize,
    ) -> Result<Vec<Vec<String>>, GoogleSheetsError> {
        self.read_values_with_render_option(spreadsheet_id, token, range, max, "FORMATTED_VALUE")
            .await
    }

    async fn read_unformatted_values(
        &self,
        spreadsheet_id: &str,
        token: &str,
        range: &str,
        max: usize,
    ) -> Result<Vec<Vec<String>>, GoogleSheetsError> {
        self.read_values_with_render_option(spreadsheet_id, token, range, max, "UNFORMATTED_VALUE")
            .await
    }

    async fn read_values_with_render_option(
        &self,
        spreadsheet_id: &str,
        token: &str,
        range: &str,
        max: usize,
        render_option: &str,
    ) -> Result<Vec<Vec<String>>, GoogleSheetsError> {
        let mut url = Url::parse(&format!(
            "{GOOGLE_SHEETS_API_ORIGIN}/v4/spreadsheets/{spreadsheet_id}/values"
        ))
        .map_err(|_| GoogleSheetsError::Provider)?;
        url.path_segments_mut()
            .map_err(|_| GoogleSheetsError::Provider)?
            .push(range);
        url.query_pairs_mut()
            .append_pair("majorDimension", "ROWS")
            .append_pair("valueRenderOption", render_option);
        let response = self.get_url(url.into(), token, max).await?;
        if response.status != 200 {
            return Err(GoogleSheetsError::Provider);
        }
        let value: Value =
            serde_json::from_slice(&response.body).map_err(|_| GoogleSheetsError::InvalidSource)?;
        let Some(values) = value.get("values").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        values
            .iter()
            .map(|row| {
                let cells = row.as_array().ok_or(GoogleSheetsError::InvalidSource)?;
                cells
                    .iter()
                    .map(|cell| match cell {
                        Value::String(text) => Ok(text.clone()),
                        Value::Number(number) => Ok(number.to_string()),
                        Value::Bool(value) => Ok(if *value { "TRUE" } else { "FALSE" }.to_owned()),
                        Value::Null => Ok(String::new()),
                        _ => Err(GoogleSheetsError::InvalidSource),
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect()
    }

    async fn get_url(
        &self,
        url: String,
        token: &str,
        max: usize,
    ) -> Result<GoogleSheetsHttpResponse, GoogleSheetsError> {
        self.send(GoogleSheetsHttpRequest {
            method: GoogleSheetsHttpMethod::Get,
            url,
            access_token: Some(token.to_owned()),
            body: None,
            max_response_bytes: max,
        })
        .await
    }

    async fn send(
        &self,
        request: GoogleSheetsHttpRequest,
    ) -> Result<GoogleSheetsHttpResponse, GoogleSheetsError> {
        if !allowed_google_url(&request.url) || request.max_response_bytes > MAX_VALUES_BYTES {
            return Err(GoogleSheetsError::Provider);
        }
        self.http
            .send(request)
            .await
            .map_err(|_| GoogleSheetsError::Provider)
    }
}

struct InspectedSource {
    unsupported_keys: Vec<String>,
}

fn parse_spreadsheet_id(value: &str) -> Result<String, GoogleSheetsError> {
    let url = Url::parse(value).map_err(|_| GoogleSheetsError::InvalidInput)?;
    if url.scheme() != "https"
        || url.host_str() != Some("docs.google.com")
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some_and(|query| query.len() > 2048)
        || url.fragment().is_some_and(|fragment| fragment.len() > 2048)
    {
        return Err(GoogleSheetsError::InvalidInput);
    }
    let id = url
        .path()
        .split('/')
        .nth(3)
        .ok_or(GoogleSheetsError::InvalidInput)?;
    let path = url.path();
    if !path.starts_with("/spreadsheets/d/")
        || !matches!(path.split('/').count(), 4 | 5)
        || (path.split('/').count() == 5 && path.split('/').nth(4) != Some("edit"))
        || id.len() < 20
        || id.len() > 200
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    {
        return Err(GoogleSheetsError::InvalidInput);
    }
    Ok(id.to_owned())
}

fn valid_store_id(value: &str) -> Result<String, GoogleSheetsError> {
    if value.is_empty()
        || value.len() > 64
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(GoogleSheetsError::InvalidInput);
    }
    Ok(value.to_owned())
}

fn validate_tab_rows(
    title: &str,
    headers: &[&str],
    rows: &[Vec<String>],
) -> Result<(), GoogleSheetsError> {
    if rows
        .first()
        .map(|row| row.iter().map(String::as_str).collect::<Vec<_>>())
        != Some(headers.to_vec())
    {
        return Err(GoogleSheetsError::InvalidSource);
    }
    if rows.iter().skip(1).any(|row| row.len() > headers.len()) {
        return Err(GoogleSheetsError::InvalidSource);
    }
    if title.is_empty() {
        return Err(GoogleSheetsError::InvalidSource);
    }
    Ok(())
}

fn unsupported_setting_keys(rows: &[Vec<String>]) -> Result<Vec<String>, GoogleSheetsError> {
    let mut seen = HashSet::new();
    let mut unsupported = Vec::new();
    for row in rows {
        let Some(key) = row.first() else { continue };
        if key.is_empty() {
            continue;
        }
        if key.len() > 128 || key.chars().any(char::is_control) {
            return Err(GoogleSheetsError::InvalidSource);
        }
        if !seen.insert(key.as_str()) {
            return Err(GoogleSheetsError::InvalidSource);
        }
        if key == "CLOCK_QR_SEED" || !SETTINGS_KEYS_READABLE.contains(&key.as_str()) {
            unsupported.push(key.clone());
        }
    }
    Ok(unsupported)
}

fn column_name(mut number: usize) -> String {
    let mut result = String::new();
    while number > 0 {
        let remainder = (number - 1) % 26;
        result.insert(0, char::from(b'A' + remainder as u8));
        number = (number - 1) / 26;
    }
    result
}

fn validate_binding(
    actor: &AuthenticatedSession,
    staff_id: &str,
    session_hash: &[u8],
    expires_at: i64,
    now: i64,
) -> Result<(), GoogleSheetsError> {
    if expires_at <= now {
        return Err(GoogleSheetsError::Expired);
    }
    if !binding_matches(actor, staff_id, session_hash) {
        return Err(GoogleSheetsError::Unauthorized);
    }
    Ok(())
}

fn binding_matches(actor: &AuthenticatedSession, staff_id: &str, session_hash: &[u8]) -> bool {
    actor.staff_id() == staff_id
        && actor.session_hash().len() == session_hash.len()
        && bool::from(actor.session_hash().as_slice().ct_eq(session_hash))
}

fn random_token_pair() -> Result<(String, String), GoogleSheetsError> {
    Ok((random_token()?, random_token()?))
}

fn random_token() -> Result<String, GoogleSheetsError> {
    let mut bytes = [0_u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| GoogleSheetsError::Unavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn unix_now() -> Result<i64, GoogleSheetsError> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| GoogleSheetsError::Unavailable)?
            .as_secs(),
    )
    .map_err(|_| GoogleSheetsError::Unavailable)
}

fn normalize_date_cell(value: &str, timezone: Tz) -> Result<String, GoogleSheetsError> {
    if value.trim().is_empty() {
        return Ok(String::new());
    }
    let date = if let Some(naive) = spreadsheet_serial_datetime(value) {
        resolve_sheet_datetime(naive, timezone)?.date_naive()
    } else if let Ok(timestamp) = DateTime::parse_from_rfc3339(value.trim()) {
        timestamp.with_timezone(&timezone).date_naive()
    } else if let Some(naive) = parse_local_sheet_datetime(value) {
        naive.date()
    } else {
        parse_local_sheet_date(value).ok_or(GoogleSheetsError::InvalidSource)?
    };
    Ok(date.format("%Y-%m-%d").to_string())
}

fn normalize_month_cell(value: &str, timezone: Tz) -> Result<String, GoogleSheetsError> {
    let trimmed = value.trim();
    if trimmed.len() == 7
        && trimmed.as_bytes().get(4) == Some(&b'-')
        && trimmed[..4].bytes().all(|byte| byte.is_ascii_digit())
        && trimmed[5..].bytes().all(|byte| byte.is_ascii_digit())
    {
        return Ok(trimmed.to_owned());
    }
    normalize_date_cell(value, timezone).map(|date| date.get(..7).unwrap_or_default().to_owned())
}

fn normalize_timestamp_cell(value: &str, timezone: Tz) -> Result<String, GoogleSheetsError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(timestamp.to_rfc3339_opts(SecondsFormat::Millis, true));
    }
    let naive = spreadsheet_serial_datetime(trimmed)
        .or_else(|| parse_local_sheet_datetime(trimmed))
        .or_else(|| parse_local_sheet_date(trimmed).and_then(|date| date.and_hms_opt(0, 0, 0)))
        .ok_or(GoogleSheetsError::InvalidSource)?;
    let timestamp = resolve_sheet_datetime(naive, timezone)?;
    Ok(timestamp.to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn normalize_clock_cell(value: &str) -> Result<String, GoogleSheetsError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let (hour, minute) = if let Ok(serial) = trimmed.parse::<f64>() {
        if !serial.is_finite() || !(0.0..1.0).contains(&serial) {
            return Err(GoogleSheetsError::InvalidSource);
        }
        let seconds = serial * 86_400.0;
        let rounded_minutes = (seconds / 60.0).round();
        if (seconds - rounded_minutes * 60.0).abs() > 1.0 || rounded_minutes >= 1_440.0 {
            return Err(GoogleSheetsError::InvalidSource);
        }
        let minutes = rounded_minutes as u32;
        (minutes / 60, minutes % 60)
    } else {
        let mut pieces = trimmed.split(':');
        let hour = pieces
            .next()
            .filter(|part| {
                (1..=2).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit())
            })
            .and_then(|part| part.parse::<u32>().ok())
            .ok_or(GoogleSheetsError::InvalidSource)?;
        let minute = pieces
            .next()
            .filter(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|part| part.parse::<u32>().ok())
            .ok_or(GoogleSheetsError::InvalidSource)?;
        if let Some(seconds) = pieces.next()
            && seconds.parse::<f64>().ok() != Some(0.0)
        {
            return Err(GoogleSheetsError::InvalidSource);
        }
        if pieces.next().is_some() {
            return Err(GoogleSheetsError::InvalidSource);
        }
        (hour, minute)
    };
    if hour > 23 || minute > 59 {
        return Err(GoogleSheetsError::InvalidSource);
    }
    Ok(format!("{hour:02}:{minute:02}"))
}

fn spreadsheet_serial_datetime(value: &str) -> Option<NaiveDateTime> {
    let serial = value.parse::<f64>().ok()?;
    if !serial.is_finite() {
        return None;
    }
    let micros = (serial * 86_400_000_000.0).round();
    if micros < i64::MIN as f64 || micros > i64::MAX as f64 {
        return None;
    }
    NaiveDate::from_ymd_opt(1899, 12, 30)?
        .and_hms_opt(0, 0, 0)?
        .checked_add_signed(ChronoDuration::microseconds(micros as i64))
}

fn resolve_sheet_datetime(
    naive: NaiveDateTime,
    timezone: Tz,
) -> Result<DateTime<Tz>, GoogleSheetsError> {
    match timezone.from_local_datetime(&naive) {
        LocalResult::Single(timestamp) => Ok(timestamp),
        LocalResult::Ambiguous(_, _) | LocalResult::None => Err(GoogleSheetsError::InvalidSource),
    }
}

fn parse_local_sheet_date(value: &str) -> Option<NaiveDate> {
    let trimmed = value.trim();
    let parts = if trimmed.contains('/') {
        trimmed.split('/').collect::<Vec<_>>()
    } else {
        trimmed.split('-').collect::<Vec<_>>()
    };
    if parts.len() != 3 {
        return None;
    }
    let year = parts[0].parse::<i32>().ok()?;
    let month = parts[1].parse::<u32>().ok()?;
    let day = parts[2].parse::<u32>().ok()?;
    NaiveDate::from_ymd_opt(year, month, day)
}

fn parse_local_sheet_datetime(value: &str) -> Option<NaiveDateTime> {
    let trimmed = value.trim();
    let (date_text, time_text) = trimmed
        .split_once(' ')
        .or_else(|| trimmed.split_once('T'))?;
    let date = parse_local_sheet_date(date_text)?;
    let mut time_parts = time_text.split(':');
    let hour = time_parts.next()?.parse::<u32>().ok()?;
    let minute = time_parts.next()?.parse::<u32>().ok()?;
    let seconds_text = time_parts.next().unwrap_or("0");
    if time_parts.next().is_some() {
        return None;
    }
    let (whole_seconds, fraction) = seconds_text
        .split_once('.')
        .map_or((seconds_text, None), |(whole, fraction)| {
            (whole, Some(fraction))
        });
    let second = whole_seconds.parse::<u32>().ok()?;
    let nanosecond = if let Some(fraction) = fraction {
        if fraction.is_empty()
            || fraction.len() > 9
            || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let padded = format!("{fraction:0<9}");
        padded.parse::<u32>().ok()?
    } else {
        0
    };
    let time = NaiveTime::from_hms_nano_opt(hour, minute, second, nanosecond)?;
    Some(date.and_time(time))
}

fn normalize_bundle(
    tabs: &HashMap<&str, Vec<Vec<String>>>,
    settings: &HashMap<String, String>,
    store_id: &str,
    store_name_override: Option<&str>,
    timezone_override: Option<&str>,
) -> Result<MigrationCsvBundle, GoogleSheetsError> {
    let mut settings = settings.clone();
    let timezone = usable_timezone(&settings, timezone_override)?;
    let timezone_tz = timezone
        .parse::<Tz>()
        .map_err(|_| GoogleSheetsError::InvalidSource)?;
    for key in ["NIGHT_SHIFT_START", "NIGHT_SHIFT_END"] {
        if let Some(value) = settings.get_mut(key) {
            *value = normalize_clock_cell(value)?;
        }
    }
    let store_name = usable_setting(&settings, "STORE_NAME", store_name_override)?;
    let rows = |tab: &str| -> Result<Vec<Vec<String>>, GoogleSheetsError> {
        let headers = TAB_HEADERS
            .iter()
            .find(|(title, _)| *title == tab)
            .map(|(_, headers)| *headers)
            .ok_or(GoogleSheetsError::InvalidSource)?;
        let source = tabs.get(tab).ok_or(GoogleSheetsError::InvalidSource)?;
        source
            .iter()
            .skip(1)
            .map(|row| {
                if row.len() > headers.len() {
                    return Err(GoogleSheetsError::InvalidSource);
                }
                let mut normalized = row.clone();
                normalized.resize(headers.len(), String::new());
                Ok(normalized)
            })
            .collect()
    };

    let mut staff_rows = rows("Staff")?;
    for row in &mut staff_rows {
        row[6] = normalize_date_cell(&row[6], timezone_tz)?;
    }
    let mut memberships = Vec::with_capacity(staff_rows.len());
    for row in &staff_rows {
        memberships.push(vec![store_id.to_owned(), row[0].clone()]);
    }
    let mut wage_rows = rows("WageHistory")?;
    for row in &mut wage_rows {
        row[3] = normalize_date_cell(&row[3], timezone_tz)?;
        row[4] = normalize_date_cell(&row[4], timezone_tz)?;
        row[6] = normalize_timestamp_cell(&row[6], timezone_tz)?;
    }
    let mut shift_request_rows = rows("ShiftRequest")?;
    for row in &mut shift_request_rows {
        row[2] = normalize_month_cell(&row[2], timezone_tz)?;
        row[3] = normalize_date_cell(&row[3], timezone_tz)?;
        row[4] = normalize_clock_cell(&row[4])?;
        row[5] = normalize_clock_cell(&row[5])?;
        row[7] = normalize_timestamp_cell(&row[7], timezone_tz)?;
    }
    let mut confirmed_shift_rows = rows("ConfirmedShift")?;
    for row in &mut confirmed_shift_rows {
        row[2] = normalize_date_cell(&row[2], timezone_tz)?;
        row[3] = normalize_clock_cell(&row[3])?;
        row[4] = normalize_clock_cell(&row[4])?;
        row[7] = normalize_timestamp_cell(&row[7], timezone_tz)?;
    }
    let mut attendance_rows = rows("AttendanceLog")?;
    for row in &mut attendance_rows {
        row[2] = normalize_date_cell(&row[2], timezone_tz)?;
        row[3] = normalize_month_cell(&row[3], timezone_tz)?;
        row[4] = normalize_timestamp_cell(&row[4], timezone_tz)?;
        row[5] = normalize_timestamp_cell(&row[5], timezone_tz)?;
        row[10] = normalize_timestamp_cell(&row[10], timezone_tz)?;
        row[11] = normalize_timestamp_cell(&row[11], timezone_tz)?;
    }
    let mut expense_rows = rows("StoreExpense")?;
    for row in &mut expense_rows {
        row[1] = normalize_month_cell(&row[1], timezone_tz)?;
        row[6] = normalize_timestamp_cell(&row[6], timezone_tz)?;
    }
    let mut payroll_rows = rows("PayrollSummary")?;
    for row in &mut payroll_rows {
        row[1] = normalize_month_cell(&row[1], timezone_tz)?;
    }
    let mut audit_rows = rows("AuditLog")?;
    for row in &mut audit_rows {
        row[1] = normalize_timestamp_cell(&row[1], timezone_tz)?;
    }

    let mut stores = vec![vec![
        "店舗ID".to_owned(),
        "店舗名".to_owned(),
        "タイムゾーン".to_owned(),
        "状態".to_owned(),
    ]];
    stores.push(vec![
        store_id.to_owned(),
        store_name,
        timezone,
        "active".to_owned(),
    ]);

    let mut store_settings = vec![vec![
        "StoreId".to_owned(),
        "Key".to_owned(),
        "Value".to_owned(),
    ]];
    if let Some(calendar_id) = settings
        .get("STORE_CALENDAR_ID")
        .filter(|value| !value.is_empty())
    {
        store_settings.push(vec![
            store_id.to_owned(),
            "calendarId".to_owned(),
            calendar_id.clone(),
        ]);
    }

    let night_settings = PayrollNightSettings {
        night_shift_start_minute: setting_clock_minutes(&settings, "NIGHT_SHIFT_START")?,
        night_shift_end_minute: setting_clock_minutes(&settings, "NIGHT_SHIFT_END")?,
        night_shift_rate: setting_number(&settings, "NIGHT_SHIFT_RATE")?,
    };
    let break_settings = PayrollBreakSettings {
        // The source GAS sheet has no auto-break flag. The established Rust/GAS default is false.
        auto_break_enabled: false,
        break_rule_1_threshold_hours: setting_number(&settings, "BREAK_RULE_1_THRESHOLD_HOURS")?,
        break_rule_1_minutes: setting_number(&settings, "BREAK_RULE_1_MINUTES")?,
        break_rule_2_threshold_hours: setting_number(&settings, "BREAK_RULE_2_THRESHOLD_HOURS")?,
        break_rule_2_minutes: setting_number(&settings, "BREAK_RULE_2_MINUTES")?,
    };
    let overtime_settings = PayrollOvertimeSettings {
        overtime_rate: setting_number(&settings, "OVERTIME_RATE")?,
    };
    if !night_settings.is_valid() || !break_settings.is_valid() || !overtime_settings.is_valid() {
        return Err(GoogleSheetsError::InvalidSource);
    }
    let mut global_settings = vec![vec!["Key".to_owned(), "Value".to_owned()]];
    global_settings.push(vec![
        "payrollNightSettings".to_owned(),
        serde_json::to_string(&night_settings).map_err(|_| GoogleSheetsError::InvalidSource)?,
    ]);
    global_settings.push(vec![
        "payrollBreakSettings".to_owned(),
        serde_json::to_string(&break_settings).map_err(|_| GoogleSheetsError::InvalidSource)?,
    ]);
    global_settings.push(vec![
        "payrollOvertimeSettings".to_owned(),
        serde_json::to_string(&overtime_settings).map_err(|_| GoogleSheetsError::InvalidSource)?,
    ]);
    let self_edit_minutes = setting_integer(&settings, "SELF_EDIT_WINDOW_MINUTES")?;
    global_settings.push(vec![
        "selfEditWindowMinutes".to_owned(),
        serde_json::json!({"selfEditWindowMinutes": self_edit_minutes}).to_string(),
    ]);
    let deadline_day = required_setting(&settings, "SHIFT_REQUEST_DEADLINE_DAY")?;
    global_settings.push(vec![
        "shiftRequestDeadlineDay".to_owned(),
        deadline_day.to_owned(),
    ]);

    let confirmed = with_store_id(
        &confirmed_shift_rows,
        &[
            "SourceShiftId",
            "StoreId",
            "StaffId",
            "Date",
            "StartTime",
            "EndTime",
            "Status",
            "CreatedByEmail",
            "UpdatedAt",
        ],
        |row| {
            vec![
                row[0].clone(),
                store_id.to_owned(),
                row[1].clone(),
                row[2].clone(),
                row[3].clone(),
                row[4].clone(),
                row[5].clone(),
                row[6].clone(),
                row[7].clone(),
            ]
        },
        |headers| headers[0] = "SourceShiftId".to_owned(),
    );
    let attendance = with_store_id(
        &attendance_rows,
        &[
            "SourceLogId",
            "StoreId",
            "StaffId",
            "LocalDate",
            "TargetMonth",
            "ClockInAt",
            "ClockOutAt",
            "BreakMinutesAuto",
            "BreakMinutesOverride",
            "Status",
            "LastEditedBy",
            "LastEditedAt",
            "EditableBySelfUntil",
            "Note",
            "WorkedMinutes",
            "NightMinutes",
            "OvertimeMinutes",
            "BasePay",
            "NightPay",
            "OvertimePay",
            "TotalPay",
            "ClockInViaQr",
            "ClockOutViaQr",
            "OvertimeMinutesOverride",
            "TransportCost",
            "OtherCost",
            "ExpenseMemo",
        ],
        |row| {
            vec![
                row[0].clone(),
                store_id.to_owned(),
                row[1].clone(),
                row[2].clone(),
                row[3].clone(),
                row[4].clone(),
                row[5].clone(),
                row[6].clone(),
                row[7].clone(),
                row[8].clone(),
                row[9].clone(),
                row[10].clone(),
                row[11].clone(),
                row[12].clone(),
                row[13].clone(),
                row[14].clone(),
                row[15].clone(),
                row[16].clone(),
                row[17].clone(),
                row[18].clone(),
                row[19].clone(),
                row[20].clone(),
                row[21].clone(),
                row[25].clone(),
                row[22].clone(),
                row[23].clone(),
                row[24].clone(),
            ]
        },
        |headers| {
            headers[0] = "SourceLogId".to_owned();
            headers[3] = "LocalDate".to_owned();
            headers[5] = "ClockInAt".to_owned();
            headers[6] = "ClockOutAt".to_owned();
        },
    );
    let store_expenses = with_store_id(
        &expense_rows,
        &[
            "SourceExpenseId",
            "StoreId",
            "TargetMonth",
            "Label",
            "Amount",
            "Note",
            "CreatedByEmail",
            "CreatedAt",
        ],
        |row| {
            vec![
                row[0].clone(),
                store_id.to_owned(),
                row[1].clone(),
                row[2].clone(),
                row[3].clone(),
                row[4].clone(),
                row[5].clone(),
                row[6].clone(),
            ]
        },
        |headers| {
            headers[0] = "SourceExpenseId".to_owned();
            headers[6] = "CreatedByEmail".to_owned();
        },
    );
    let payroll = with_store_id(
        &payroll_rows,
        &[
            "StoreId",
            "StaffId",
            "TargetMonth",
            "TotalWorkedMinutes",
            "TotalNightMinutes",
            "TotalOvertimeMinutes",
            "TotalBasePay",
            "TotalNightPay",
            "TotalOvertimePay",
            "TotalPay",
            "Locked",
        ],
        |row| {
            vec![
                store_id.to_owned(),
                row[0].clone(),
                row[1].clone(),
                row[2].clone(),
                row[3].clone(),
                row[4].clone(),
                row[5].clone(),
                row[6].clone(),
                row[7].clone(),
                row[8].clone(),
                row[9].clone(),
            ]
        },
        |_| {},
    );

    let bundle = MigrationCsvBundle {
        staff: encode_csv(
            &[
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
            ],
            &staff_rows,
        )?,
        wage_history: encode_csv(
            &[
                "WageId",
                "StaffId",
                "HourlyWage",
                "EffectiveFrom",
                "EffectiveTo",
                "CreatedBy",
                "CreatedAt",
            ],
            &wage_rows,
        )?,
        stores: encode_rows(&stores)?,
        memberships: encode_csv(&["StoreId", "StaffId"], &memberships)?,
        store_settings: encode_rows(&store_settings)?,
        global_settings: encode_rows(&global_settings)?,
        shift_requests: encode_csv(
            &[
                "RequestId",
                "StaffId",
                "TargetMonth",
                "Date",
                "PreferredStart",
                "PreferredEnd",
                "Note",
                "SubmittedAt",
            ],
            &shift_request_rows,
        )?,
        confirmed_shifts: confirmed?,
        attendance: attendance?,
        payroll_summary: payroll?,
        store_expenses: store_expenses?,
        audit_log: encode_csv(
            &[
                "LogId",
                "Timestamp",
                "ActorEmail",
                "ActorRole",
                "Action",
                "TargetTable",
                "TargetId",
                "BeforeValue",
                "AfterValue",
            ],
            &audit_rows,
        )?,
    };
    let total = [
        bundle.staff.len(),
        bundle.wage_history.len(),
        bundle.stores.len(),
        bundle.memberships.len(),
        bundle.store_settings.len(),
        bundle.global_settings.len(),
        bundle.shift_requests.len(),
        bundle.confirmed_shifts.len(),
        bundle.attendance.len(),
        bundle.payroll_summary.len(),
        bundle.store_expenses.len(),
        bundle.audit_log.len(),
    ]
    .iter()
    .sum::<usize>();
    let largest_file = [
        bundle.staff.len(),
        bundle.wage_history.len(),
        bundle.stores.len(),
        bundle.memberships.len(),
        bundle.store_settings.len(),
        bundle.global_settings.len(),
        bundle.shift_requests.len(),
        bundle.confirmed_shifts.len(),
        bundle.attendance.len(),
        bundle.payroll_summary.len(),
        bundle.store_expenses.len(),
        bundle.audit_log.len(),
    ]
    .into_iter()
    .max()
    .unwrap_or_default();
    if total > MAX_NORMALIZED_BYTES || largest_file > MAX_VALUES_BYTES {
        return Err(GoogleSheetsError::InvalidSource);
    }
    Ok(bundle)
}

fn with_store_id<F, H>(
    rows: &[Vec<String>],
    target_headers: &[&str],
    convert: F,
    mutate_headers: H,
) -> Result<String, GoogleSheetsError>
where
    F: Fn(&[String]) -> Vec<String>,
    H: FnOnce(&mut Vec<String>),
{
    let mut headers = target_headers
        .iter()
        .map(|header| (*header).to_owned())
        .collect::<Vec<_>>();
    mutate_headers(&mut headers);
    let converted = rows.iter().map(|row| convert(row)).collect::<Vec<_>>();
    encode_csv(
        &headers.iter().map(String::as_str).collect::<Vec<_>>(),
        &converted,
    )
}

fn encode_csv(headers: &[&str], rows: &[Vec<String>]) -> Result<String, GoogleSheetsError> {
    let mut all = Vec::with_capacity(rows.len() + 1);
    all.push(
        headers
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>(),
    );
    all.extend(rows.iter().cloned());
    encode_rows(&all)
}

fn encode_rows(rows: &[Vec<String>]) -> Result<String, GoogleSheetsError> {
    let mut writer = csv::WriterBuilder::new()
        .has_headers(false)
        .from_writer(Vec::new());
    for row in rows {
        writer
            .write_record(row)
            .map_err(|_| GoogleSheetsError::InvalidSource)?;
    }
    let bytes = writer
        .into_inner()
        .map_err(|_| GoogleSheetsError::InvalidSource)?;
    String::from_utf8(bytes).map_err(|_| GoogleSheetsError::InvalidSource)
}

fn required_setting<'a>(
    settings: &'a HashMap<String, String>,
    key: &str,
) -> Result<&'a str, GoogleSheetsError> {
    settings
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or(GoogleSheetsError::InvalidSource)
}

fn usable_setting(
    settings: &HashMap<String, String>,
    key: &str,
    override_value: Option<&str>,
) -> Result<String, GoogleSheetsError> {
    let source = settings
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty());
    let valid = |value: &str| {
        value.trim() == value && !value.chars().any(char::is_control) && value.len() <= 256
    };
    let chosen = source
        .filter(|value| valid(value))
        .or(override_value)
        .ok_or(GoogleSheetsError::InvalidSource)?;
    if !valid(chosen) {
        return Err(GoogleSheetsError::InvalidSource);
    }
    Ok(chosen.to_owned())
}

fn usable_timezone(
    settings: &HashMap<String, String>,
    override_value: Option<&str>,
) -> Result<String, GoogleSheetsError> {
    let source = settings
        .get("TIMEZONE")
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty());
    if let Some(value) = source
        && crate::domain::StoreTimezone::parse(value).is_ok()
    {
        return Ok(value.to_owned());
    }
    let value = override_value.ok_or(GoogleSheetsError::InvalidSource)?;
    crate::domain::StoreTimezone::parse(value).map_err(|_| GoogleSheetsError::InvalidSource)?;
    Ok(value.to_owned())
}

fn setting_number(settings: &HashMap<String, String>, key: &str) -> Result<f64, GoogleSheetsError> {
    required_setting(settings, key)?
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
        .ok_or(GoogleSheetsError::InvalidSource)
}

fn setting_integer(
    settings: &HashMap<String, String>,
    key: &str,
) -> Result<i64, GoogleSheetsError> {
    required_setting(settings, key)?
        .parse::<i64>()
        .map_err(|_| GoogleSheetsError::InvalidSource)
}

fn setting_clock_minutes(
    settings: &HashMap<String, String>,
    key: &str,
) -> Result<i64, GoogleSheetsError> {
    let value = required_setting(settings, key)?;
    let (hours, minutes) = value
        .split_once(':')
        .ok_or(GoogleSheetsError::InvalidSource)?;
    if minutes.len() != 2
        || !minutes.bytes().all(|byte| byte.is_ascii_digit())
        || !hours.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(GoogleSheetsError::InvalidSource);
    }
    let hours = hours
        .parse::<i64>()
        .map_err(|_| GoogleSheetsError::InvalidSource)?;
    let minutes = minutes
        .parse::<i64>()
        .map_err(|_| GoogleSheetsError::InvalidSource)?;
    if hours > 23 || minutes > 59 {
        return Err(GoogleSheetsError::InvalidSource);
    }
    Ok(hours * 60 + minutes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::test_authenticated_session;
    use crate::db::connect_and_migrate;
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SHEET_ID: &str = "1Abcdefghijklmnopqrstuvwxyz_0123456789-ABCD";
    static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

    const FAKE_SETTINGS: &[(&str, &str)] = &[
        ("STORE_NAME", "One Cafe"),
        ("TIMEZONE", "Asia/Tokyo"),
        ("NIGHT_SHIFT_START", "22:00"),
        ("NIGHT_SHIFT_END", "05:00"),
        ("NIGHT_SHIFT_RATE", "1.25"),
        ("BREAK_RULE_1_THRESHOLD_HOURS", "6"),
        ("BREAK_RULE_1_MINUTES", "45"),
        ("BREAK_RULE_2_THRESHOLD_HOURS", "8"),
        ("BREAK_RULE_2_MINUTES", "60"),
        ("OVERTIME_RATE", "1.25"),
        ("SELF_EDIT_WINDOW_MINUTES", "60"),
        ("SHIFT_REQUEST_DEADLINE_DAY", "25"),
        ("CLOCK_QR_SEED", "secret-qr-seed-must-not-be-read"),
        ("ADMIN_NOTIFY_EMAIL", "private@example.test"),
    ];

    fn fake_database_path() -> PathBuf {
        let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "pallog-google-sheets-test-{}-{id}.sqlite3",
            std::process::id()
        ))
    }

    fn fake_source_rows(title: &str) -> Option<Vec<Vec<String>>> {
        let data: &[&[&str]] = match title {
            "Staff" => &[
                &[
                    "ADMIN",
                    "Initial Admin",
                    "admin@example.test",
                    "admin",
                    "",
                    "active",
                    "2024-01-01",
                    "",
                    "0",
                    "",
                ],
                &[
                    "U1",
                    "Mika",
                    "mika@example.test",
                    "staff",
                    "",
                    "active",
                    "2024-04-01",
                    "crew",
                    "0",
                    "",
                ],
            ],
            "WageHistory" => &[&[
                "W1",
                "U1",
                "1200",
                "2024-04-01",
                "",
                "admin@example.test",
                "2024-04-01T09:00:00Z",
            ]],
            "ShiftRequest" => &[&[
                "R1",
                "U1",
                "2026-11",
                "2026-11-03",
                "09:00",
                "17:00",
                "month start",
                "2026-10-01 09:00:00",
            ]],
            "ConfirmedShift" => &[&[
                "GAS-SHIFT-1",
                "U1",
                "2026-11-03",
                "09:00",
                "17:00",
                "confirmed",
                "admin@example.test",
                "2026-10-02T09:00:00Z",
            ]],
            "AttendanceLog" => &[&[
                "GAS-LOG-1",
                "U1",
                "2026-11-01",
                "2026-11",
                "2026-11-01T00:00:00+09:00",
                "2026-11-01T08:00:00+09:00",
                "45",
                "",
                "closed",
                "U1",
                "2026-11-01T08:00:00+09:00",
                "2026-11-01T09:00:00+09:00",
                "checked",
                "435",
                "120",
                "30",
                "5000",
                "400",
                "300",
                "5700",
                "yes",
                "no",
                "500.25",
                "250",
                "taxi",
                "30",
            ]],
            "StoreExpense" => &[&[
                "SE-GAS-1",
                "2026-11",
                "Rent",
                "2000",
                "November rent",
                "admin@example.test",
                "2026-11-02T00:00:00Z",
            ]],
            "PayrollSummary" => &[&[
                "U1", "2026-11", "435", "120", "30", "5000", "400", "300", "5700", "FALSE",
            ]],
            "AuditLog" => &[&[
                "L1",
                "2026-10-01T10:00:00Z",
                "admin@example.test",
                "admin",
                "EDIT",
                "Staff",
                "U1",
                "{}",
                "{}",
            ]],
            _ => return None,
        };
        let (_, headers) = TAB_HEADERS
            .iter()
            .find(|(candidate, _)| *candidate == title)?;
        let mut rows = vec![headers.iter().map(|header| (*header).to_owned()).collect()];
        rows.extend(
            data.iter()
                .map(|row| row.iter().map(|cell| (*cell).to_owned()).collect()),
        );
        Some(rows)
    }

    fn fake_sheet_response(request: &GoogleSheetsHttpRequest) -> Value {
        if !request.url.contains("/values/") {
            return serde_json::json!({
                "spreadsheetId": SHEET_ID,
                "sheets": TAB_HEADERS.iter().map(|(title, _)| serde_json::json!({ "properties": { "title": title } })).collect::<Vec<_>>()
            });
        }
        let url = Url::parse(&request.url).unwrap();
        let range = url
            .path_segments()
            .and_then(Iterator::last)
            .map(|segment| {
                percent_encoding::percent_decode_str(segment)
                    .decode_utf8_lossy()
                    .into_owned()
            })
            .unwrap();
        if range == "'Settings'!A1:B1" {
            return serde_json::json!({ "values": [["Key", "Value"]] });
        }
        if range == "'Settings'!A2:A" {
            return serde_json::json!({ "values": FAKE_SETTINGS.iter().map(|(key, _)| vec![*key]).collect::<Vec<_>>() });
        }
        if range.starts_with("'Settings'!B") {
            let row = range
                .strip_prefix("'Settings'!B")
                .and_then(|range| range.split_once(":B").map(|(row, _)| row))
                .and_then(|row| row.parse::<usize>().ok());
            if let Some((_, value)) = row.and_then(|row| FAKE_SETTINGS.get(row.saturating_sub(2))) {
                return serde_json::json!({ "values": [[value]] });
            }
            return serde_json::json!({ "values": [] });
        }
        let (title, _) = TAB_HEADERS
            .iter()
            .find(|(title, _)| range.starts_with(&format!("'{title}'!")))
            .unwrap();
        let cell_range = range
            .split_once('!')
            .map(|(_, range)| range)
            .unwrap_or_default();
        let rows = fake_source_rows(title).unwrap_or_else(|| {
            let (_, headers) = TAB_HEADERS
                .iter()
                .find(|(candidate, _)| candidate == title)
                .unwrap();
            vec![headers.iter().map(|header| (*header).to_owned()).collect()]
        });
        let rows = if cell_range.ends_with('1') && !cell_range.ends_with(":") {
            rows.into_iter().take(1).collect::<Vec<_>>()
        } else {
            rows
        };
        serde_json::json!({ "values": rows })
    }

    #[test]
    fn accepts_only_google_spreadsheet_links_with_an_opaque_id() {
        let link = format!(
            "https://docs.google.com/spreadsheets/d/{SHEET_ID}/edit?gid=588930324#gid=588930324"
        );
        assert_eq!(parse_spreadsheet_id(&link).unwrap(), SHEET_ID);
        assert_eq!(
            parse_spreadsheet_id(&format!(
                "https://docs.google.com/spreadsheets/d/{SHEET_ID}"
            ))
            .unwrap(),
            SHEET_ID
        );
        for invalid in [
            format!("http://docs.google.com/spreadsheets/d/{SHEET_ID}/edit"),
            format!("https://evil.example/spreadsheets/d/{SHEET_ID}/edit"),
            format!("https://docs.google.com.evil.example/spreadsheets/d/{SHEET_ID}/edit"),
            format!("https://docs.google.com:444/spreadsheets/d/{SHEET_ID}/edit"),
            format!("https://user@docs.google.com/spreadsheets/d/{SHEET_ID}/edit"),
            "https://docs.google.com/drive/folders/1a2345678901234567890".to_owned(),
        ] {
            assert_eq!(
                parse_spreadsheet_id(&invalid),
                Err(GoogleSheetsError::InvalidInput),
                "{invalid}"
            );
        }
    }

    #[test]
    fn oauth_config_is_strict_and_never_formats_the_client_secret() {
        let config = GoogleSheetsOAuthConfig::new(
            "test.apps.googleusercontent.com",
            "very-secret-client-secret",
            "https://pallog.example/api/admin/migration/google/callback",
            false,
        )
        .unwrap();
        assert!(!format!("{config:?}").contains("very-secret-client-secret"));
        assert!(
            GoogleSheetsOAuthConfig::new(
                "bad-client-id",
                "secret",
                "https://pallog.example/api/admin/migration/google/callback",
                false
            )
            .is_err()
        );
        assert!(
            GoogleSheetsOAuthConfig::new(
                "test.apps.googleusercontent.com",
                "secret",
                "https://pallog.example/api/auth/google/callback",
                false
            )
            .is_err()
        );
        assert!(
            GoogleSheetsOAuthConfig::new(
                "test.apps.googleusercontent.com",
                "secret",
                "http://pallog.example/api/admin/migration/google/callback",
                true
            )
            .is_err()
        );
        assert!(
            GoogleSheetsOAuthConfig::new(
                "test.apps.googleusercontent.com",
                "secret",
                "http://localhost/api/admin/migration/google/callback",
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn fixed_http_allowlist_rejects_arbitrary_destinations() {
        assert!(allowed_google_url(
            "https://sheets.googleapis.com/v4/spreadsheets/abc"
        ));
        assert!(allowed_google_url("https://oauth2.googleapis.com/token"));
        assert!(!allowed_google_url(
            "http://sheets.googleapis.com/v4/spreadsheets/abc"
        ));
        assert!(!allowed_google_url(
            "https://sheets.googleapis.com.attacker.example/v4/spreadsheets/abc"
        ));
        assert!(!allowed_google_url(
            "https://user:pass@sheets.googleapis.com/v4/spreadsheets/abc"
        ));
    }

    #[test]
    fn normalization_maps_one_store_and_keeps_csv_quoting_and_supported_settings() {
        let mut tabs = HashMap::new();
        let mut staff = vec![
            TAB_HEADERS[0]
                .1
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>(),
        ];
        staff.push(vec![
            "U-01".to_owned(),
            "Alex, A".to_owned(),
            "alex@example.test".to_owned(),
            "staff".to_owned(),
            "".to_owned(),
            "active".to_owned(),
            "2025-01-01".to_owned(),
            "line one\nline two".to_owned(),
            "0".to_owned(),
            "".to_owned(),
        ]);
        tabs.insert("Staff", staff);
        for (title, headers) in TAB_HEADERS
            .iter()
            .filter(|(title, _)| *title != "Staff" && *title != "Settings")
        {
            tabs.insert(
                *title,
                vec![headers.iter().map(|value| (*value).to_owned()).collect()],
            );
        }
        let mut settings = HashMap::from([
            ("STORE_NAME".to_owned(), "Cafe, A".to_owned()),
            ("TIMEZONE".to_owned(), "Asia/Tokyo".to_owned()),
            ("NIGHT_SHIFT_START".to_owned(), "22:00".to_owned()),
            ("NIGHT_SHIFT_END".to_owned(), "05:00".to_owned()),
            ("NIGHT_SHIFT_RATE".to_owned(), "1.25".to_owned()),
            ("BREAK_RULE_1_THRESHOLD_HOURS".to_owned(), "6".to_owned()),
            ("BREAK_RULE_1_MINUTES".to_owned(), "45".to_owned()),
            ("BREAK_RULE_2_THRESHOLD_HOURS".to_owned(), "8".to_owned()),
            ("BREAK_RULE_2_MINUTES".to_owned(), "60".to_owned()),
            ("OVERTIME_RATE".to_owned(), "1.25".to_owned()),
            ("SELF_EDIT_WINDOW_MINUTES".to_owned(), "60".to_owned()),
            ("SHIFT_REQUEST_DEADLINE_DAY".to_owned(), "20".to_owned()),
            (
                "CLOCK_QR_SEED".to_owned(),
                "must-never-be-exported".to_owned(),
            ),
        ]);
        let bundle = normalize_bundle(&tabs, &settings, "ST-01", None, None).unwrap();
        assert!(bundle.staff.contains("\"Alex, A\""));
        assert!(bundle.staff.contains("\"line one\nline two\""));
        assert!(bundle.memberships.contains("ST-01,U-01"));
        assert!(
            bundle
                .stores
                .contains("ST-01,\"Cafe, A\",Asia/Tokyo,active")
        );
        let mut global_csv = csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(bundle.global_settings.as_bytes());
        let global_rows = global_csv.records().collect::<Result<Vec<_>, _>>().unwrap();
        let night: Value = serde_json::from_str(&global_rows[1][1]).unwrap();
        let breaks: Value = serde_json::from_str(&global_rows[2][1]).unwrap();
        assert_eq!(night["nightShiftStartMinute"], 1320);
        assert_eq!(breaks["autoBreakEnabled"], false);
        assert!(!bundle.global_settings.contains("must-never-be-exported"));
        assert!(!bundle.store_settings.contains("must-never-be-exported"));
        settings.remove("TIMEZONE");
        assert!(normalize_bundle(&tabs, &settings, "ST-01", None, None).is_err());
        assert!(normalize_bundle(&tabs, &settings, "ST-01", None, Some("Asia/Tokyo")).is_ok());
    }

    #[test]
    fn sheets_serial_dates_and_times_normalize_to_import_precision() {
        let timezone = "Asia/Tokyo".parse::<Tz>().unwrap();
        let epoch = NaiveDate::from_ymd_opt(1899, 12, 30)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let source_datetime = NaiveDate::from_ymd_opt(2025, 1, 1)
            .unwrap()
            .and_hms_opt(9, 12, 45)
            .unwrap();
        let serial =
            (source_datetime - epoch).num_microseconds().unwrap() as f64 / 86_400_000_000.0;
        let serial = serial.to_string();

        assert_eq!(
            normalize_date_cell(&serial, timezone).unwrap(),
            "2025-01-01"
        );
        assert_eq!(normalize_month_cell(&serial, timezone).unwrap(), "2025-01");
        assert_eq!(
            normalize_timestamp_cell(&serial, timezone).unwrap(),
            "2025-01-01T09:12:45.000+09:00"
        );
        assert_eq!(normalize_clock_cell("0.3958333333333333").unwrap(), "09:30");
        assert_eq!(
            normalize_timestamp_cell("2025-01-01T09:12:45.123456+09:00", timezone).unwrap(),
            "2025-01-01T09:12:45.123+09:00"
        );
    }

    #[test]
    fn unsupported_setting_names_are_deduplicated_and_values_are_not_part_of_the_result() {
        let rows = vec![
            vec!["CLOCK_QR_SEED".to_owned()],
            vec!["ADMIN_NOTIFY_EMAIL".to_owned()],
            vec!["OVERTIME_THRESHOLD_HOURS".to_owned()],
        ];
        assert_eq!(
            unsupported_setting_keys(&rows).unwrap(),
            [
                "CLOCK_QR_SEED",
                "ADMIN_NOTIFY_EMAIL",
                "OVERTIME_THRESHOLD_HOURS"
            ]
        );
        assert!(unsupported_setting_keys(&[vec!["bad\nkey".to_owned()]]).is_err());
    }

    struct FakeGoogleHttp {
        urls: StdMutex<Vec<String>>,
    }

    impl GoogleSheetsHttpClient for FakeGoogleHttp {
        fn send<'a>(&'a self, request: GoogleSheetsHttpRequest) -> GoogleSheetsHttpFuture<'a> {
            Box::pin(async move {
                self.urls.lock().unwrap().push(request.url.clone());
                let body = match request.method {
                    GoogleSheetsHttpMethod::PostForm => serde_json::json!({
                        "access_token": "test-access-token",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": SHEETS_SCOPE,
                        "refresh_token": "must-not-be-retained"
                    }),
                    GoogleSheetsHttpMethod::Get => fake_sheet_response(&request),
                };
                Ok(GoogleSheetsHttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&body).unwrap(),
                })
            })
        }
    }

    async fn authorize_test_action(
        service: &GoogleSheetsMigrationService,
        actor: &AuthenticatedSession,
        request: GoogleSheetsStartRequest,
    ) -> Result<GoogleSheetsSafeState, GoogleSheetsError> {
        let start = service.begin(actor, request).await?;
        let authorization_url =
            Url::parse(&start.authorization_url).map_err(|_| GoogleSheetsError::Provider)?;
        let pairs = authorization_url
            .query_pairs()
            .into_owned()
            .collect::<HashMap<_, _>>();
        service
            .complete_callback(
                actor,
                pairs.get("state").map(String::as_str).unwrap_or_default(),
                &start.state_cookie,
                &start.verifier_cookie,
                "auth-code",
            )
            .await
    }

    #[tokio::test]
    async fn inspect_oauth_uses_one_time_pkce_and_never_reads_settings_value_cells() {
        let fake = Arc::new(FakeGoogleHttp {
            urls: StdMutex::new(Vec::new()),
        });
        let config = GoogleSheetsOAuthConfig::new(
            "test.apps.googleusercontent.com",
            "test-client-secret",
            "https://pallog.example/api/admin/migration/google/callback",
            false,
        )
        .unwrap();
        let service = GoogleSheetsMigrationService::new(Some(config), fake.clone());
        let actor = test_authenticated_session("A-01", "admin", [1; 32]);
        let start = service
            .begin(
                &actor,
                GoogleSheetsStartRequest {
                    action: GoogleSheetsAction::Inspect,
                    source_url: Some(format!(
                        "https://docs.google.com/spreadsheets/d/{SHEET_ID}/edit?gid=1"
                    )),
                    store_id: Some("ST-01".to_owned()),
                    all_staff_one_store: Some(true),
                },
            )
            .await
            .unwrap();
        let authorization_url = Url::parse(&start.authorization_url).unwrap();
        let pairs = authorization_url
            .query_pairs()
            .into_owned()
            .collect::<HashMap<_, _>>();
        assert_eq!(pairs.get("scope").map(String::as_str), Some(SHEETS_SCOPE));
        assert_eq!(
            pairs.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert_eq!(pairs.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(pairs.get("access_type").map(String::as_str), Some("online"));
        assert!(!start.authorization_url.contains("test-client-secret"));
        let state = pairs.get("state").unwrap();
        let safe = service
            .complete_callback(
                &actor,
                state,
                &start.state_cookie,
                &start.verifier_cookie,
                "auth-code",
            )
            .await
            .unwrap();
        assert_eq!(safe.phase, "inspected");
        assert!(
            safe.unsupported_keys
                .contains(&"ADMIN_NOTIFY_EMAIL".to_owned())
        );
        assert!(
            safe.ignored_secret_keys
                .contains(&"CLOCK_QR_SEED".to_owned())
        );
        assert!(!format!("{safe:?}").contains("test-access-token"));
        let urls = fake.urls.lock().unwrap().clone();
        assert!(urls.iter().all(|url| allowed_google_url(url)));
        assert!(!urls.iter().any(|url| {
            let parsed = Url::parse(url).unwrap();
            let segment = parsed.path_segments().unwrap().next_back().unwrap();
            percent_encoding::percent_decode_str(segment)
                .decode_utf8_lossy()
                .contains("'Settings'!B2")
        }));
        assert!(!urls.iter().any(|url| url.contains("CLOCK_QR_SEED")));
        assert_eq!(
            service
                .complete_callback(
                    &actor,
                    state,
                    &start.state_cookie,
                    &start.verifier_cookie,
                    "auth-code"
                )
                .await
                .unwrap_err(),
            GoogleSheetsError::Expired
        );
    }

    #[tokio::test]
    async fn google_sheets_dry_run_and_apply_use_a_single_store_and_drop_state_afterward() {
        let path = fake_database_path();
        let pool = connect_and_migrate(&path).await.unwrap();
        sqlx::query("INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('ADMIN', 'Initial Admin', 'admin@example.test', 'admin', 'active', '2024-01-01')")
            .execute(&pool)
            .await
            .unwrap();
        let fake = Arc::new(FakeGoogleHttp {
            urls: StdMutex::new(Vec::new()),
        });
        let config = GoogleSheetsOAuthConfig::new(
            "test.apps.googleusercontent.com",
            "test-client-secret",
            "https://pallog.example/api/admin/migration/google/callback",
            false,
        )
        .unwrap();
        let service = GoogleSheetsMigrationService::new(Some(config), fake.clone());
        let actor = test_authenticated_session("ADMIN", "admin", [3; 32]);

        let inspected = authorize_test_action(
            &service,
            &actor,
            GoogleSheetsStartRequest {
                action: GoogleSheetsAction::Inspect,
                source_url: Some(format!(
                    "https://docs.google.com/spreadsheets/d/{SHEET_ID}/edit?gid=588930324"
                )),
                store_id: Some("ST-ONE".to_owned()),
                all_staff_one_store: Some(true),
            },
        )
        .await
        .unwrap();
        assert_eq!(inspected.phase, "inspected");
        assert!(inspected.authorization_ready);
        assert!(
            inspected
                .unsupported_keys
                .contains(&"ADMIN_NOTIFY_EMAIL".to_owned())
        );
        let source_id = inspected.source_id.clone().unwrap();

        let dry_run = service
            .dry_run(
                &pool,
                &actor,
                GoogleSheetsDryRunRequest {
                    source_id: source_id.clone(),
                    unsupported_acknowledged: true,
                    store_name: None,
                    timezone: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(dry_run.phase, "dry_run");
        assert!(dry_run.authorization_ready);
        let report = dry_run.report.as_ref().unwrap();
        assert_eq!(
            report.status,
            crate::migration_import::MigrationDryRunStatus::Ready,
            "{report:?}"
        );
        assert!(!format!("{dry_run:?}").contains("Mika"));
        assert!(!format!("{dry_run:?}").contains("test-access-token"));
        let other_session = test_authenticated_session("ADMIN", "admin", [4; 32]);
        assert_eq!(
            service
                .dry_run(
                    &pool,
                    &other_session,
                    GoogleSheetsDryRunRequest {
                        source_id: source_id.clone(),
                        unsupported_acknowledged: true,
                        store_name: None,
                        timezone: None,
                    },
                )
                .await
                .unwrap_err(),
            GoogleSheetsError::Unauthorized
        );

        let applied = service
            .apply(&pool, &actor, GoogleSheetsApplyRequest { source_id })
            .await
            .unwrap();
        assert_eq!(applied.phase, "applied");
        assert_eq!(applied.outcome, "imported");
        let retained = service.state.lock().await;
        assert!(retained.authorized_sources.is_empty());
        assert!(retained.inspections.is_empty());
        assert!(retained.dry_runs.is_empty());
        drop(retained);
        let store_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM stores WHERE store_id = 'ST-ONE'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let membership_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM staff_store_memberships WHERE store_id = 'ST-ONE'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let attendance_count: i64 = sqlx::query_scalar("SELECT count(*) FROM attendance")
            .fetch_one(&pool)
            .await
            .unwrap();
        let import_outcome: String =
            sqlx::query_scalar("SELECT outcome FROM migration_import_runs WHERE source_sha256 = ?")
                .bind(&report.source_sha256)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(store_count, 1);
        assert_eq!(membership_count, 2);
        assert_eq!(attendance_count, 1);
        assert_eq!(import_outcome, "succeeded");

        let urls = fake.urls.lock().unwrap().clone();
        assert_eq!(
            urls.iter()
                .filter(|url| url.as_str() == GOOGLE_TOKEN_ENDPOINT)
                .count(),
            1,
            "dry-run and apply should reuse the one short-lived OAuth grant"
        );
        assert!(urls.iter().all(|url| allowed_google_url(url)));
        assert!(!urls.iter().any(|url| {
            let parsed = Url::parse(url).unwrap();
            let segment = parsed.path_segments().unwrap().next_back().unwrap();
            percent_encoding::percent_decode_str(segment)
                .decode_utf8_lossy()
                .contains("'Settings'!B14:B14")
        }));
        assert!(
            !urls
                .iter()
                .any(|url| url.contains("secret-qr-seed") || url.contains("private@example.test"))
        );
        pool.close().await;
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
    }

    #[tokio::test]
    async fn non_admin_cannot_start_a_sheets_authorization() {
        let service = GoogleSheetsMigrationService::new(None, Arc::new(CurlGoogleSheetsHttpClient));
        let staff = test_authenticated_session("U-01", "staff", [2; 32]);
        let result = service
            .begin(
                &staff,
                GoogleSheetsStartRequest {
                    action: GoogleSheetsAction::Inspect,
                    source_url: Some(format!(
                        "https://docs.google.com/spreadsheets/d/{SHEET_ID}/edit"
                    )),
                    store_id: Some("ST-01".to_owned()),
                    all_staff_one_store: Some(true),
                },
            )
            .await;
        assert_eq!(result.unwrap_err(), GoogleSheetsError::Unauthorized);
    }
}
