use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, LocalResult, Months, NaiveDate, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use ring::hmac;
use serde::Serialize;
use sqlx::{Sqlite, SqliteConnection, SqlitePool, Transaction};
use url::Url;

use crate::global_settings::{
    GlobalSettingsError, read_attendance_self_edit_window_settings_in_transaction,
    read_current_payroll_settings_in_transaction,
};
use crate::payroll::{PayrollSettings, calc_auto_break_minutes, calc_shift_pay_from_minutes};

const QR_KEY_DERIVATION_CONTEXT: &[u8] = b"PalLog/store-qr/store-key/v1\0";
const QR_TOKEN_CONTEXT: &[u8] = b"PalLog/store-qr/token/v1\0";
const QR_SIGNATURE_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreQrTokenError {
    MasterKeyMissing,
    InvalidMasterKey,
    InvalidStoreId,
    InvalidLocalDate,
    InvalidToken,
    InvalidUrl,
}

impl Display for StoreQrTokenError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MasterKeyMissing => "PALLOG_QR_MASTER_KEY is required",
            Self::InvalidMasterKey => "PALLOG_QR_MASTER_KEY must be valid Base64 for a 32-byte key",
            Self::InvalidStoreId => "store identifier is invalid",
            Self::InvalidLocalDate => "store local date is invalid",
            Self::InvalidToken => "QR token is invalid",
            Self::InvalidUrl => "QR clock URL could not be constructed",
        })
    }
}

impl Error for StoreQrTokenError {}

/// Signs the public store/day context embedded in the common clock URL.
/// The master key is never formatted, logged, or persisted by this service.
pub struct StoreQrTokenService {
    master_key: [u8; 32],
}

impl StoreQrTokenService {
    pub fn from_env() -> Result<Self, StoreQrTokenError> {
        let encoded = std::env::var("PALLOG_QR_MASTER_KEY")
            .map_err(|_| StoreQrTokenError::MasterKeyMissing)?;
        Self::from_base64(Some(&encoded))
    }

    pub fn from_base64(encoded: Option<&str>) -> Result<Self, StoreQrTokenError> {
        let encoded = encoded.ok_or(StoreQrTokenError::MasterKeyMissing)?;
        let key = STANDARD
            .decode(encoded)
            .map_err(|_| StoreQrTokenError::InvalidMasterKey)?;
        let master_key: [u8; 32] = key
            .try_into()
            .map_err(|_| StoreQrTokenError::InvalidMasterKey)?;
        Ok(Self { master_key })
    }

    pub fn create_token(
        &self,
        store_id: &str,
        local_date: &str,
    ) -> Result<String, StoreQrTokenError> {
        validate_store_id(store_id)?;
        if !valid_local_date(local_date) {
            return Err(StoreQrTokenError::InvalidLocalDate);
        }
        let message = token_message(store_id, local_date);
        let key = self.derived_store_key(store_id);
        Ok(URL_SAFE_NO_PAD.encode(hmac::sign(&key, &message).as_ref()))
    }

    pub fn verify_token(
        &self,
        store_id: &str,
        local_date: &str,
        token: &str,
    ) -> Result<(), StoreQrTokenError> {
        validate_store_id(store_id)?;
        if !valid_local_date(local_date) {
            return Err(StoreQrTokenError::InvalidLocalDate);
        }
        let signature = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| StoreQrTokenError::InvalidToken)?;
        if signature.len() != QR_SIGNATURE_BYTES || URL_SAFE_NO_PAD.encode(&signature) != token {
            return Err(StoreQrTokenError::InvalidToken);
        }
        let message = token_message(store_id, local_date);
        let key = self.derived_store_key(store_id);
        hmac::verify(&key, &message, &signature).map_err(|_| StoreQrTokenError::InvalidToken)
    }

    pub fn create_clock_url(
        &self,
        store_id: &str,
        local_date: &str,
    ) -> Result<String, StoreQrTokenError> {
        let token = self.create_token(store_id, local_date)?;
        let mut url = Url::parse("https://pallog.invalid/clock")
            .map_err(|_| StoreQrTokenError::InvalidUrl)?;
        url.query_pairs_mut()
            .append_pair("store_id", store_id)
            .append_pair("date", local_date)
            .append_pair("token", &token);
        let query = url.query().ok_or(StoreQrTokenError::InvalidUrl)?;
        Ok(format!("{}?{query}", url.path()))
    }

    fn derived_store_key(&self, store_id: &str) -> hmac::Key {
        let master_key = hmac::Key::new(hmac::HMAC_SHA256, &self.master_key);
        let store_id_length = (store_id.len() as u64).to_be_bytes();
        let mut derivation_input = Vec::with_capacity(
            QR_KEY_DERIVATION_CONTEXT.len() + store_id_length.len() + store_id.len(),
        );
        derivation_input.extend_from_slice(QR_KEY_DERIVATION_CONTEXT);
        derivation_input.extend_from_slice(&store_id_length);
        derivation_input.extend_from_slice(store_id.as_bytes());
        let derived_key = hmac::sign(&master_key, &derivation_input);
        hmac::Key::new(hmac::HMAC_SHA256, derived_key.as_ref())
    }
}

fn validate_store_id(store_id: &str) -> Result<(), StoreQrTokenError> {
    crate::domain::StoreId::try_from(store_id.to_owned())
        .map(|_| ())
        .map_err(|_| StoreQrTokenError::InvalidStoreId)
}

fn token_message(store_id: &str, local_date: &str) -> Vec<u8> {
    let store_id_length = (store_id.len() as u64).to_be_bytes();
    let mut message = Vec::with_capacity(
        QR_TOKEN_CONTEXT.len() + store_id_length.len() + store_id.len() + local_date.len(),
    );
    message.extend_from_slice(QR_TOKEN_CONTEXT);
    message.extend_from_slice(&store_id_length);
    message.extend_from_slice(store_id.as_bytes());
    message.extend_from_slice(local_date.as_bytes());
    message
}

fn valid_local_date(value: &str) -> bool {
    if value.len() != 10
        || value.as_bytes().get(4) != Some(&b'-')
        || value.as_bytes().get(7) != Some(&b'-')
    {
        return false;
    }
    let Some(year) = value.get(0..4).and_then(|part| part.parse::<u32>().ok()) else {
        return false;
    };
    let Some(month) = value.get(5..7).and_then(|part| part.parse::<u32>().ok()) else {
        return false;
    };
    let Some(day) = value.get(8..10).and_then(|part| part.parse::<u32>().ok()) else {
        return false;
    };
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    day <= days_in_month(year, month)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(400) || (year.is_multiple_of(4) && !year.is_multiple_of(100)) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockInRecord {
    pub attendance_id: i64,
    pub staff_id: String,
    pub store_id: String,
    pub local_date: String,
    pub clock_in_at: i64,
    pub clock_in_local_time: String,
    pub qr_used: bool,
    pub clock_out_at: Option<i64>,
    pub clock_out_local_time: Option<String>,
    pub already_recorded: bool,
}

#[derive(Debug)]
pub enum ClockInError {
    InvalidRequest,
    InvalidStoreId,
    IncompleteQrContext,
    StoreUnavailable,
    InvalidStoreTimezone,
    InvalidTimestamp,
    QrConfiguration(StoreQrTokenError),
    InvalidQrToken,
    PreviousShiftOpen,
    Database(sqlx::Error),
}

impl Display for ClockInError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRequest => "clock-in request is invalid",
            Self::InvalidStoreId => "store identifier is invalid",
            Self::IncompleteQrContext => "QR date and token must be provided together",
            Self::StoreUnavailable => "staff member is not assigned to an active store",
            Self::InvalidStoreTimezone => "store timezone is invalid",
            Self::InvalidTimestamp => "clock-in timestamp is invalid",
            Self::QrConfiguration(_) => "store QR verification is unavailable",
            Self::InvalidQrToken => "store QR token does not match this store and date",
            Self::PreviousShiftOpen => "previous shift is still open; clock out first",
            Self::Database(_) => "attendance record could not be saved",
        })
    }
}

impl Error for ClockInError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::QrConfiguration(error) => Some(error),
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

/// An open attendance older than this is treated as a forgotten clock-out:
/// it can no longer be closed by the staff member and needs an admin correction.
pub const MAX_OPEN_SHIFT_SECONDS: i64 = 18 * 60 * 60;

/// Upper bound for a self-corrected per-day transportation cost, in yen.
pub const MAX_SELF_TRANSPORT_COST_YEN: f64 = 100_000.0;

/// Records one clock-in using the server's Unix timestamp and the store's timezone.
/// `now_unix_seconds` is supplied by the HTTP boundary, never by the request body.
pub async fn clock_in_at(
    pool: &SqlitePool,
    staff_id: &str,
    store_id: &str,
    qr_date: Option<&str>,
    qr_token: Option<&str>,
    now_unix_seconds: i64,
    qr_service: Result<&StoreQrTokenService, StoreQrTokenError>,
) -> Result<ClockInRecord, ClockInError> {
    validate_store_id(store_id).map_err(|_| ClockInError::InvalidStoreId)?;
    let qr_context = match (qr_date, qr_token) {
        (None, None) => None,
        (Some(date), Some(token)) => Some((date, token)),
        _ => return Err(ClockInError::IncompleteQrContext),
    };
    let utc_time = DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(ClockInError::InvalidTimestamp)?;

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(ClockInError::Database)?;
    let timezone_name = sqlx::query_scalar::<_, String>(
        "SELECT stores.timezone FROM stores INNER JOIN staff_store_memberships AS membership ON membership.store_id = stores.store_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE staff.staff_id = ? AND staff.status = 'active' AND stores.store_id = ? AND stores.status = 'active'",
    )
    .bind(staff_id)
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(ClockInError::Database)?
    .ok_or(ClockInError::StoreUnavailable)?;
    let timezone = Tz::from_str(&timezone_name).map_err(|_| ClockInError::InvalidStoreTimezone)?;
    let local_time = utc_time.with_timezone(&timezone);
    let local_date = local_time.format("%Y-%m-%d").to_string();
    let qr_used = if let Some((date, token)) = qr_context {
        let service = qr_service.map_err(ClockInError::QrConfiguration)?;
        if date != local_date || service.verify_token(store_id, date, token).is_err() {
            return Err(ClockInError::InvalidQrToken);
        }
        true
    } else {
        false
    };

    let previous_shift_open = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM attendance WHERE staff_id = ? AND store_id = ? AND clock_out_at IS NULL AND local_date <> ? AND clock_in_at >= ? AND clock_in_at <= ?)",
    )
    .bind(staff_id)
    .bind(store_id)
    .bind(&local_date)
    .bind(now_unix_seconds.saturating_sub(MAX_OPEN_SHIFT_SECONDS))
    .bind(now_unix_seconds)
    .fetch_one(&mut *transaction)
    .await
    .map_err(ClockInError::Database)?;
    if previous_shift_open {
        return Err(ClockInError::PreviousShiftOpen);
    }

    let inserted_attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(staff_id, store_id, local_date) DO NOTHING RETURNING attendance_id",
    )
    .bind(staff_id)
    .bind(store_id)
    .bind(&local_date)
    .bind(now_unix_seconds)
    .bind(now_unix_seconds)
    .bind(qr_used)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(ClockInError::Database)?;

    let (attendance_id, clock_in_at, stored_qr_used, clock_out_at, already_recorded) = if let Some(
        attendance_id,
    ) =
        inserted_attendance_id
    {
        (attendance_id, now_unix_seconds, qr_used, None, false)
    } else {
        sqlx::query_as::<_, (i64, i64, i64, Option<i64>)>(
                "SELECT attendance_id, clock_in_at, clock_in_qr_used, clock_out_at FROM attendance WHERE staff_id = ? AND store_id = ? AND local_date = ?",
            )
            .bind(staff_id)
            .bind(store_id)
            .bind(&local_date)
            .fetch_one(&mut *transaction)
            .await
            .map(|(attendance_id, clock_in_at, qr_used, clock_out_at)| {
                (attendance_id, clock_in_at, qr_used != 0, clock_out_at, true)
            })
            .map_err(ClockInError::Database)?
    };
    let clock_in_time = DateTime::<Utc>::from_timestamp(clock_in_at, 0)
        .ok_or(ClockInError::InvalidTimestamp)?
        .with_timezone(&timezone);
    let clock_in_local_time = clock_in_time.format("%H:%M:%S").to_string();
    let clock_out_local_time = match clock_out_at {
        Some(clock_out_at) => Some(
            DateTime::<Utc>::from_timestamp(clock_out_at, 0)
                .ok_or(ClockInError::InvalidTimestamp)?
                .with_timezone(&timezone)
                .format("%H:%M:%S")
                .to_string(),
        ),
        None => None,
    };
    if !already_recorded {
        record_attendance_audit(
            &mut transaction,
            staff_id,
            "attendance.clock_in",
            attendance_id,
            serde_json::json!({}),
            serde_json::json!({
                "clockInAt": clock_in_at,
                "clockInQrUsed": stored_qr_used,
            }),
        )
        .await
        .map_err(ClockInError::Database)?;
    }
    transaction.commit().await.map_err(ClockInError::Database)?;

    Ok(ClockInRecord {
        attendance_id,
        staff_id: staff_id.to_owned(),
        store_id: store_id.to_owned(),
        local_date,
        clock_in_at,
        clock_in_local_time,
        qr_used: stored_qr_used,
        clock_out_at,
        clock_out_local_time,
        already_recorded,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClockOutRecord {
    pub attendance_id: i64,
    pub staff_id: String,
    pub store_id: String,
    pub local_date: String,
    pub clock_in_at: i64,
    pub clock_out_at: i64,
    pub clock_out_local_time: String,
    pub clock_out_qr_used: bool,
    pub transport_cost: f64,
    pub payroll_break_minutes: f64,
    pub base_pay: i64,
    pub night_pay: i64,
    pub overtime_pay: i64,
    pub total_pay: i64,
}

#[derive(Debug)]
pub enum ClockOutError {
    InvalidRequest,
    InvalidStoreId,
    IncompleteQrContext,
    StoreUnavailable,
    InvalidStoreTimezone,
    InvalidTimestamp,
    TransportCostNotConfigured,
    InvalidTransportCost,
    NoEffectiveWage,
    AmbiguousEffectiveWage,
    PayrollCalculation,
    NoOpenAttendance,
    MultipleOpenAttendances,
    StaleOpenAttendance,
    QrConfiguration(StoreQrTokenError),
    InvalidQrToken,
    Database(sqlx::Error),
}

impl Display for ClockOutError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRequest => "clock-out request is invalid",
            Self::InvalidStoreId => "store identifier is invalid",
            Self::IncompleteQrContext => "QR date and token must be provided together",
            Self::StoreUnavailable => "staff member is not assigned to an active store",
            Self::InvalidStoreTimezone => "store timezone is invalid",
            Self::InvalidTimestamp => "clock-out timestamp is invalid",
            Self::TransportCostNotConfigured => "staff transportation cost is not configured",
            Self::InvalidTransportCost => "staff transportation cost is invalid",
            Self::NoEffectiveWage => "no wage is effective on the attendance date",
            Self::AmbiguousEffectiveWage => "multiple wages are effective on the attendance date",
            Self::PayrollCalculation => "attendance payroll could not be calculated",
            Self::NoOpenAttendance => "no open attendance exists for this store",
            Self::MultipleOpenAttendances => "multiple open attendance records require review",
            Self::StaleOpenAttendance => {
                "open attendance is too old to clock out; ask an admin to correct it"
            }
            Self::QrConfiguration(_) => "store QR verification is unavailable",
            Self::InvalidQrToken => "store QR token does not match this store and date",
            Self::Database(_) => "attendance record could not be saved",
        })
    }
}

impl Error for ClockOutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::QrConfiguration(error) => Some(error),
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

pub async fn clock_out_at(
    pool: &SqlitePool,
    staff_id: &str,
    store_id: &str,
    now_unix_seconds: i64,
) -> Result<ClockOutRecord, ClockOutError> {
    clock_out_at_with_qr(
        pool,
        staff_id,
        store_id,
        None,
        None,
        now_unix_seconds,
        Ok(None),
    )
    .await
}

pub async fn clock_out_at_with_qr(
    pool: &SqlitePool,
    staff_id: &str,
    store_id: &str,
    qr_date: Option<&str>,
    qr_token: Option<&str>,
    now_unix_seconds: i64,
    qr_service: Result<Option<&StoreQrTokenService>, StoreQrTokenError>,
) -> Result<ClockOutRecord, ClockOutError> {
    validate_store_id(store_id).map_err(|_| ClockOutError::InvalidStoreId)?;
    let qr_context = match (qr_date, qr_token) {
        (None, None) => None,
        (Some(date), Some(token)) => Some((date, token)),
        _ => return Err(ClockOutError::IncompleteQrContext),
    };
    let utc_time = DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(ClockOutError::InvalidTimestamp)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(ClockOutError::Database)?;
    let (timezone_name, configured_transport_cost) = sqlx::query_as::<_, (String, Option<f64>)>(
        "SELECT stores.timezone, CASE WHEN staff.transport_cost_configured = 1 THEN CAST(staff.transport_cost AS REAL) ELSE NULL END FROM stores INNER JOIN staff_store_memberships AS membership ON membership.store_id = stores.store_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE staff.staff_id = ? AND staff.status = 'active' AND stores.store_id = ? AND stores.status = 'active'",
    )
    .bind(staff_id)
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(ClockOutError::Database)?
    .ok_or(ClockOutError::StoreUnavailable)?;
    let timezone = Tz::from_str(&timezone_name).map_err(|_| ClockOutError::InvalidStoreTimezone)?;
    let clock_out_local_time = utc_time.with_timezone(&timezone);
    let clock_out_local_time_text = clock_out_local_time.format("%H:%M:%S").to_string();
    let clock_out_local_date = clock_out_local_time.format("%Y-%m-%d").to_string();
    let clock_out_qr_used = if let Some((date, token)) = qr_context {
        let service = qr_service.map_err(ClockOutError::QrConfiguration)?.ok_or(
            ClockOutError::QrConfiguration(StoreQrTokenError::MasterKeyMissing),
        )?;
        if date != clock_out_local_date || service.verify_token(store_id, date, token).is_err() {
            return Err(ClockOutError::InvalidQrToken);
        }
        true
    } else {
        false
    };

    let mut open_attendances = sqlx::query_as::<_, (i64, String, i64, Option<i64>, Option<f64>)>(
        "SELECT attendance_id, local_date, clock_in_at, break_minutes, CAST(overtime_minutes_override AS REAL) FROM attendance WHERE staff_id = ? AND store_id = ? AND clock_out_at IS NULL AND clock_in_at >= ? ORDER BY local_date DESC, attendance_id DESC LIMIT 2",
    )
    .bind(staff_id)
    .bind(store_id)
    .bind(now_unix_seconds.saturating_sub(MAX_OPEN_SHIFT_SECONDS))
    .fetch_all(&mut *transaction)
    .await
    .map_err(ClockOutError::Database)?;
    if open_attendances.is_empty() {
        let stale_open = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM attendance WHERE staff_id = ? AND store_id = ? AND clock_out_at IS NULL)",
        )
        .bind(staff_id)
        .bind(store_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(ClockOutError::Database)?;
        return Err(if stale_open {
            ClockOutError::StaleOpenAttendance
        } else {
            ClockOutError::NoOpenAttendance
        });
    }
    if open_attendances.len() > 1 {
        return Err(ClockOutError::MultipleOpenAttendances);
    }
    let transport_cost =
        configured_transport_cost.ok_or(ClockOutError::TransportCostNotConfigured)?;
    if !transport_cost.is_finite() || transport_cost < 0.0 {
        return Err(ClockOutError::InvalidTransportCost);
    }
    let (attendance_id, local_date, clock_in_at, break_override, overtime_override) =
        open_attendances.remove(0);
    let mut wage_revisions = sqlx::query_as::<_, (String, f64)>(
        "SELECT wage_id, CAST(hourly_wage AS REAL) FROM wage_history WHERE staff_id = ? AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY effective_from DESC",
    )
    .bind(staff_id)
    .bind(&local_date)
    .bind(&local_date)
    .fetch_all(&mut *transaction)
    .await
    .map_err(ClockOutError::Database)?;
    let (wage_id, hourly_wage) = match wage_revisions.len() {
        0 => return Err(ClockOutError::NoEffectiveWage),
        1 => wage_revisions.remove(0),
        _ => return Err(ClockOutError::AmbiguousEffectiveWage),
    };
    let settings = read_current_payroll_settings_in_transaction(&mut transaction)
        .await
        .map_err(map_clock_out_global_settings_error)?;
    let duration_seconds = now_unix_seconds
        .checked_sub(clock_in_at)
        .filter(|seconds| *seconds > 0)
        .ok_or(ClockOutError::PayrollCalculation)?;
    let bound_minutes = duration_seconds as f64 / 60.0;
    let night_minutes =
        attendance_night_minutes(clock_in_at, now_unix_seconds, timezone, &settings)?;
    let payroll_break_minutes = match break_override {
        Some(minutes) => minutes as f64,
        None => calc_auto_break_minutes(bound_minutes, &settings)
            .map_err(|_| ClockOutError::PayrollCalculation)?,
    };
    let payroll = calc_shift_pay_from_minutes(
        bound_minutes,
        night_minutes,
        payroll_break_minutes,
        hourly_wage,
        overtime_override,
        &settings,
    )
    .map_err(|_| ClockOutError::PayrollCalculation)?;
    let settings_snapshot =
        serde_json::to_string(&settings).map_err(|_| ClockOutError::PayrollCalculation)?;
    let update = sqlx::query(
        "UPDATE attendance SET clock_out_at = ?, clock_out_original_at = ?, clock_out_qr_used = ?, transport_cost = ?, payroll_wage_id = ?, payroll_hourly_wage = ?, payroll_break_minutes = ?, payroll_base_pay = ?, payroll_night_pay = ?, payroll_overtime_pay = ?, payroll_total_pay = ?, payroll_settings_snapshot = ? WHERE attendance_id = ? AND clock_out_at IS NULL",
    )
    .bind(now_unix_seconds)
    .bind(now_unix_seconds)
    .bind(clock_out_qr_used)
    .bind(transport_cost)
    .bind(wage_id)
    .bind(hourly_wage)
    .bind(payroll_break_minutes)
    .bind(payroll.base_pay)
    .bind(payroll.night_pay)
    .bind(payroll.overtime_pay)
    .bind(payroll.total_pay)
    .bind(settings_snapshot)
    .bind(attendance_id)
    .execute(&mut *transaction)
    .await
    .map_err(ClockOutError::Database)?;
    if update.rows_affected() != 1 {
        return Err(ClockOutError::NoOpenAttendance);
    }
    record_attendance_audit(
        &mut transaction,
        staff_id,
        "attendance.clock_out",
        attendance_id,
        serde_json::json!({ "clockOutAt": null, "clockOutQrUsed": false }),
        serde_json::json!({
            "clockOutAt": now_unix_seconds,
            "clockOutQrUsed": clock_out_qr_used,
        }),
    )
    .await
    .map_err(ClockOutError::Database)?;
    transaction
        .commit()
        .await
        .map_err(ClockOutError::Database)?;

    Ok(ClockOutRecord {
        attendance_id,
        staff_id: staff_id.to_owned(),
        store_id: store_id.to_owned(),
        local_date,
        clock_in_at,
        clock_out_at: now_unix_seconds,
        clock_out_local_time: clock_out_local_time_text,
        clock_out_qr_used,
        transport_cost,
        payroll_break_minutes,
        base_pay: payroll.base_pay,
        night_pay: payroll.night_pay,
        overtime_pay: payroll.overtime_pay,
        total_pay: payroll.total_pay,
    })
}

#[derive(Debug)]
pub enum AttendanceTimeCorrectionError {
    InvalidRequest,
    InvalidStoreId,
    StoreUnavailable,
    AttendanceNotFound,
    AttendanceForbidden,
    AttendanceAlreadyExists,
    OpenAttendanceExists,
    AttendanceNotCompleted,
    ClockOutUnavailable,
    InvalidBreakMinutes,
    InvalidBreakIntervals,
    BreakExceedsWorkedMinutes,
    InvalidMemo,
    TransportCostNotConfigured,
    InvalidTransportCost,
    InvalidAttendanceTransportCost,
    CorrectionWindowExpired,
    SelfEditWindowUnavailable,
    InvalidStoreTimezone,
    InvalidLocalTime,
    FutureLocalTime,
    InvalidTimestamp,
    InvalidTimeRange,
    ConcurrentUpdate,
    PayrollRecalculation,
    Database(sqlx::Error),
}

impl Display for AttendanceTimeCorrectionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRequest => "attendance time correction request is invalid",
            Self::InvalidStoreId => "store identifier is invalid",
            Self::StoreUnavailable => "staff member is not assigned to an active store",
            Self::AttendanceNotFound => "attendance record was not found",
            Self::AttendanceForbidden => "attendance record cannot be changed by this staff member",
            Self::AttendanceAlreadyExists => "attendance is already recorded for this store day",
            Self::OpenAttendanceExists => "an open attendance already exists for this store",
            Self::AttendanceNotCompleted => {
                "attendance must be completed before correcting its break"
            }
            Self::ClockOutUnavailable => "attendance has no clock-out time to correct",
            Self::InvalidBreakMinutes => "break minutes must be an integer between 0 and 1440",
            Self::InvalidBreakIntervals => {
                "break intervals are invalid or do not match the recorded break minutes"
            }
            Self::BreakExceedsWorkedMinutes => {
                "break minutes cannot exceed the attendance duration"
            }
            Self::InvalidMemo => {
                "attendance memo must be at most 500 characters and use valid text"
            }
            Self::TransportCostNotConfigured => "staff transportation cost is not configured",
            Self::InvalidTransportCost => "staff transportation cost is invalid",
            Self::InvalidAttendanceTransportCost => "attendance transportation cost is invalid",
            Self::CorrectionWindowExpired => "attendance correction window has expired",
            Self::SelfEditWindowUnavailable => {
                "attendance correction window settings are unavailable"
            }
            Self::InvalidStoreTimezone => "store timezone is invalid",
            Self::InvalidLocalTime => "local time is invalid or ambiguous",
            Self::FutureLocalTime => "attendance time cannot be in the future",
            Self::InvalidTimestamp => "attendance timestamp is invalid",
            Self::InvalidTimeRange => "clock-out must be later than clock-in",
            Self::ConcurrentUpdate => "attendance changed during correction",
            Self::PayrollRecalculation => "attendance payroll snapshot could not be recalculated",
            Self::Database(_) => "attendance time could not be updated",
        })
    }
}

impl Error for AttendanceTimeCorrectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

async fn refresh_completed_attendance_payroll_snapshot(
    transaction: &mut Transaction<'_, Sqlite>,
    attendance_id: i64,
    store_id: &str,
) -> Result<(), AttendanceTimeCorrectionError> {
    let row = sqlx::query_as::<
        _,
        (
            String,
            i64,
            Option<i64>,
            Option<i64>,
            Option<f64>,
            Option<String>,
            Option<f64>,
            Option<f64>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<String>,
            String,
        ),
    >(
        "SELECT attendance.local_date, attendance.clock_in_at, attendance.clock_out_at, attendance.break_minutes, CAST(attendance.overtime_minutes_override AS REAL), attendance.payroll_wage_id, CAST(attendance.payroll_hourly_wage AS REAL), CAST(attendance.payroll_break_minutes AS REAL), attendance.payroll_base_pay, attendance.payroll_night_pay, attendance.payroll_overtime_pay, attendance.payroll_total_pay, attendance.payroll_settings_snapshot, stores.timezone FROM attendance INNER JOIN stores ON stores.store_id = attendance.store_id WHERE attendance.attendance_id = ? AND attendance.store_id = ?",
    )
    .bind(attendance_id)
    .bind(store_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?
    .ok_or(AttendanceTimeCorrectionError::AttendanceNotFound)?;
    let (
        _local_date,
        clock_in_at,
        clock_out_at,
        break_override,
        overtime_override,
        wage_id,
        hourly_wage,
        old_break_snapshot,
        old_base_pay,
        old_night_pay,
        old_overtime_pay,
        old_total_pay,
        settings_snapshot,
        timezone_name,
    ) = row;
    let Some(clock_out_at) = clock_out_at else {
        return Ok(());
    };
    let snapshot_fields_present = [
        wage_id.is_some(),
        hourly_wage.is_some(),
        old_break_snapshot.is_some(),
        old_base_pay.is_some(),
        old_night_pay.is_some(),
        old_overtime_pay.is_some(),
        old_total_pay.is_some(),
        settings_snapshot.is_some(),
    ];
    if snapshot_fields_present.iter().all(|present| !present) {
        return Ok(());
    }
    if snapshot_fields_present.iter().any(|present| !present) {
        return Err(AttendanceTimeCorrectionError::PayrollRecalculation);
    }
    let hourly_wage = hourly_wage.ok_or(AttendanceTimeCorrectionError::PayrollRecalculation)?;
    let snapshot = settings_snapshot.ok_or(AttendanceTimeCorrectionError::PayrollRecalculation)?;
    let settings: PayrollSettings = serde_json::from_str(&snapshot)
        .map_err(|_| AttendanceTimeCorrectionError::PayrollRecalculation)?;
    let timezone = Tz::from_str(&timezone_name)
        .map_err(|_| AttendanceTimeCorrectionError::InvalidStoreTimezone)?;
    let duration_seconds = clock_out_at
        .checked_sub(clock_in_at)
        .filter(|seconds| *seconds > 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimeRange)?;
    let worked_minutes = duration_seconds as f64 / 60.0;
    let night_minutes = attendance_night_minutes(clock_in_at, clock_out_at, timezone, &settings)
        .map_err(|_| AttendanceTimeCorrectionError::PayrollRecalculation)?;
    let payroll_break_minutes = match break_override {
        Some(minutes) => minutes as f64,
        None => calc_auto_break_minutes(worked_minutes, &settings)
            .map_err(|_| AttendanceTimeCorrectionError::PayrollRecalculation)?,
    };
    let payroll = calc_shift_pay_from_minutes(
        worked_minutes,
        night_minutes,
        payroll_break_minutes,
        hourly_wage,
        overtime_override,
        &settings,
    )
    .map_err(|_| AttendanceTimeCorrectionError::PayrollRecalculation)?;
    let update = sqlx::query(
        "UPDATE attendance SET payroll_break_minutes = ?, payroll_base_pay = ?, payroll_night_pay = ?, payroll_overtime_pay = ?, payroll_total_pay = ? WHERE attendance_id = ? AND store_id = ? AND clock_in_at = ? AND clock_out_at = ?",
    )
    .bind(payroll_break_minutes)
    .bind(payroll.base_pay)
    .bind(payroll.night_pay)
    .bind(payroll.overtime_pay)
    .bind(payroll.total_pay)
    .bind(attendance_id)
    .bind(store_id)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .execute(&mut **transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    if update.rows_affected() != 1 {
        return Err(AttendanceTimeCorrectionError::ConcurrentUpdate);
    }
    Ok(())
}

/// Corrects only the supplied time fields for an attendance row owned by the
/// authenticated staff member. Deadlines stay anchored to first-recorded times.
pub async fn correct_attendance_times(
    pool: &SqlitePool,
    staff_id: &str,
    attendance_id: i64,
    clock_in_local_time: Option<&str>,
    clock_out_local_time: Option<&str>,
    now_unix_seconds: i64,
) -> Result<(), AttendanceTimeCorrectionError> {
    if clock_in_local_time.is_none() && clock_out_local_time.is_none() {
        return Err(AttendanceTimeCorrectionError::InvalidRequest);
    }
    DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AttendanceTimeCorrectionError::Database)?;
    let row = sqlx::query_as::<
        _,
        (
        String,
        String,
        i64,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            String,
        ),
    >(
        "SELECT attendance.store_id, attendance.local_date, attendance.clock_in_at, attendance.clock_out_at, attendance.clock_in_original_at, attendance.clock_out_original_at, attendance.break_minutes, stores.timezone FROM attendance INNER JOIN stores ON stores.store_id = attendance.store_id INNER JOIN staff_store_memberships AS membership ON membership.store_id = attendance.store_id AND membership.staff_id = attendance.staff_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE attendance.attendance_id = ? AND attendance.staff_id = ? AND staff.status = 'active' AND stores.status = 'active'",
    )
    .bind(attendance_id)
    .bind(staff_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?
    .ok_or(AttendanceTimeCorrectionError::AttendanceNotFound)?;
    let (
        _store_id,
        local_date,
        current_clock_in_at,
        current_clock_out_at,
        original_clock_in_at,
        original_clock_out_at,
        break_minutes,
        timezone_name,
    ) = row;
    let timezone = Tz::from_str(&timezone_name)
        .map_err(|_| AttendanceTimeCorrectionError::InvalidStoreTimezone)?;
    let self_edit_window_minutes = read_self_edit_window_minutes(&mut transaction).await?;
    let original_clock_in_at =
        original_clock_in_at.ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;
    let mut corrected_clock_in_at = current_clock_in_at;
    let mut corrected_clock_out_at = current_clock_out_at;

    if let Some(value) = clock_in_local_time {
        ensure_correction_window(
            now_unix_seconds,
            original_clock_in_at,
            self_edit_window_minutes,
        )?;
        let timestamp = local_time_timestamp(&local_date, value, timezone)?;
        if timestamp > now_unix_seconds {
            return Err(AttendanceTimeCorrectionError::FutureLocalTime);
        }
        corrected_clock_in_at = timestamp;
    }
    if let Some(value) = clock_out_local_time {
        let current_clock_out_at =
            current_clock_out_at.ok_or(AttendanceTimeCorrectionError::ClockOutUnavailable)?;
        let original_clock_out_at =
            original_clock_out_at.ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;
        ensure_correction_window(
            now_unix_seconds,
            original_clock_out_at,
            self_edit_window_minutes,
        )?;
        let same_day = local_time_timestamp(&local_date, value, timezone)?;
        // An earlier time means the following day, as long as it stays a plausible shift.
        let timestamp = if same_day < corrected_clock_in_at {
            next_day_timestamp(&local_date, value, timezone)
                .ok()
                .filter(|next| {
                    *next <= now_unix_seconds
                        && *next - corrected_clock_in_at <= MAX_OPEN_SHIFT_SECONDS
                })
                .unwrap_or(same_day)
        } else {
            same_day
        };
        if timestamp > now_unix_seconds {
            return Err(AttendanceTimeCorrectionError::FutureLocalTime);
        }
        corrected_clock_out_at = Some(timestamp);
        // Keep the saved value referenced so a corrupt future value fails closed.
        if current_clock_out_at > now_unix_seconds {
            return Err(AttendanceTimeCorrectionError::InvalidTimestamp);
        }
    }
    if corrected_clock_out_at.is_some_and(|clock_out_at| clock_out_at <= corrected_clock_in_at) {
        return Err(AttendanceTimeCorrectionError::InvalidTimeRange);
    }
    if corrected_clock_out_at.is_some_and(|clock_out_at| {
        break_minutes.is_some_and(|minutes| {
            clock_out_at
                .checked_sub(corrected_clock_in_at)
                .is_none_or(|duration| duration < 0 || minutes > duration / 60)
        })
    }) {
        return Err(AttendanceTimeCorrectionError::BreakExceedsWorkedMinutes);
    }
    let invalid_saved_interval: bool = if let Some(clock_out_at) = corrected_clock_out_at {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM attendance_break_intervals WHERE attendance_id = ? AND (start_at < ? OR end_at > ?))",
        )
        .bind(attendance_id)
        .bind(corrected_clock_in_at)
        .bind(clock_out_at)
        .fetch_one(&mut *transaction)
        .await
        .map_err(AttendanceTimeCorrectionError::Database)?
    } else {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM attendance_break_intervals WHERE attendance_id = ?)",
        )
        .bind(attendance_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(AttendanceTimeCorrectionError::Database)?
    };
    if invalid_saved_interval {
        return Err(AttendanceTimeCorrectionError::InvalidBreakIntervals);
    }

    let update = sqlx::query(
        "UPDATE attendance SET clock_in_at = ?, clock_out_at = ? WHERE attendance_id = ? AND staff_id = ? AND clock_in_at = ? AND clock_out_at IS ? AND break_minutes IS ?",
    )
    .bind(corrected_clock_in_at)
    .bind(corrected_clock_out_at)
    .bind(attendance_id)
    .bind(staff_id)
    .bind(current_clock_in_at)
    .bind(current_clock_out_at)
    .bind(break_minutes)
    .execute(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    if update.rows_affected() != 1 {
        return Err(AttendanceTimeCorrectionError::ConcurrentUpdate);
    }
    refresh_completed_attendance_payroll_snapshot(&mut transaction, attendance_id, &_store_id)
        .await?;
    record_attendance_audit(
        &mut transaction,
        staff_id,
        "attendance.self_correct_times",
        attendance_id,
        serde_json::json!({
            "clockInAt": current_clock_in_at,
            "clockOutAt": current_clock_out_at,
        }),
        serde_json::json!({
            "clockInAt": corrected_clock_in_at,
            "clockOutAt": corrected_clock_out_at,
        }),
    )
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AttendanceTimeCorrectionError::Database)
}

/// Updates only a completed attendance row's manual break duration. The
/// deadline remains anchored to the first recorded clock-out timestamp.
pub async fn correct_attendance_break_minutes(
    pool: &SqlitePool,
    staff_id: &str,
    attendance_id: i64,
    break_minutes: i64,
    now_unix_seconds: i64,
) -> Result<(), AttendanceTimeCorrectionError> {
    if !(0..=1440).contains(&break_minutes) {
        return Err(AttendanceTimeCorrectionError::InvalidBreakMinutes);
    }
    DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AttendanceTimeCorrectionError::Database)?;
    let row = sqlx::query_as::<_, (String, String, i64, Option<i64>, Option<i64>, Option<i64>, i64, i64)>(
        "SELECT attendance.store_id, attendance.local_date, attendance.clock_in_at, attendance.clock_out_at, attendance.clock_out_original_at, attendance.break_minutes, attendance.break_revision, EXISTS(SELECT 1 FROM attendance_break_intervals WHERE attendance_id = attendance.attendance_id) FROM attendance INNER JOIN stores ON stores.store_id = attendance.store_id INNER JOIN staff_store_memberships AS membership ON membership.store_id = attendance.store_id AND membership.staff_id = attendance.staff_id INNER JOIN staff ON staff.staff_id = attendance.staff_id WHERE attendance.attendance_id = ? AND attendance.staff_id = ? AND staff.status = 'active' AND stores.status = 'active'",
    )
    .bind(attendance_id)
    .bind(staff_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?
    .ok_or(AttendanceTimeCorrectionError::AttendanceNotFound)?;
    let (
        _store_id,
        _local_date,
        clock_in_at,
        clock_out_at,
        original_clock_out_at,
        current_break_minutes,
        break_revision,
        has_break_intervals,
    ) = row;
    let self_edit_window_minutes = read_self_edit_window_minutes(&mut transaction).await?;
    let clock_out_at = clock_out_at.ok_or(AttendanceTimeCorrectionError::AttendanceNotCompleted)?;
    let original_clock_out_at =
        original_clock_out_at.ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;
    ensure_correction_window(
        now_unix_seconds,
        original_clock_out_at,
        self_edit_window_minutes,
    )?;
    let duration = clock_out_at
        .checked_sub(clock_in_at)
        .filter(|duration| *duration >= 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimeRange)?;
    if break_minutes > duration / 60 {
        return Err(AttendanceTimeCorrectionError::BreakExceedsWorkedMinutes);
    }
    if has_break_intervals != 0 && current_break_minutes != Some(break_minutes) {
        return Err(AttendanceTimeCorrectionError::InvalidBreakIntervals);
    }

    let update = sqlx::query(
        "UPDATE attendance SET break_minutes = ?, break_revision = break_revision + CASE WHEN break_minutes IS ? THEN 0 ELSE 1 END WHERE attendance_id = ? AND staff_id = ? AND clock_in_at = ? AND clock_out_at = ? AND break_minutes IS ? AND break_revision = ?",
    )
    .bind(break_minutes)
    .bind(break_minutes)
    .bind(attendance_id)
    .bind(staff_id)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(current_break_minutes)
    .bind(break_revision)
    .execute(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    if update.rows_affected() != 1 {
        return Err(AttendanceTimeCorrectionError::ConcurrentUpdate);
    }
    refresh_completed_attendance_payroll_snapshot(&mut transaction, attendance_id, &_store_id)
        .await?;
    record_attendance_audit(
        &mut transaction,
        staff_id,
        "attendance.self_correct_break",
        attendance_id,
        serde_json::json!({ "breakMinutes": current_break_minutes }),
        serde_json::json!({ "breakMinutes": break_minutes }),
    )
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AttendanceTimeCorrectionError::Database)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttendanceBreakIntervalInput {
    pub start_local_time: String,
    pub end_local_time: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AttendanceBreakInterval {
    pub ordinal: i64,
    pub start_at: i64,
    pub end_at: i64,
    pub start_local_time: String,
    pub end_local_time: String,
}

fn parse_local_datetime_timestamp(value: &str, timezone: Tz) -> Option<i64> {
    let (date, time) = value.split_once('T')?;
    if date.len() != 10 || time.len() != 5 || value.len() != 16 {
        return None;
    }
    local_time_timestamp(date, time, timezone).ok()
}

fn validate_break_intervals(
    intervals: &[AttendanceBreakIntervalInput],
    break_minutes: i64,
    clock_in_at: i64,
    clock_out_at: i64,
    timezone: Tz,
) -> Result<Vec<AttendanceBreakInterval>, AttendanceTimeCorrectionError> {
    if !(0..=1440).contains(&break_minutes) {
        return Err(AttendanceTimeCorrectionError::InvalidBreakMinutes);
    }
    if intervals.len() > 1440 {
        return Err(AttendanceTimeCorrectionError::InvalidBreakIntervals);
    }
    let worked_seconds = clock_out_at
        .checked_sub(clock_in_at)
        .filter(|seconds| *seconds >= 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimeRange)?;
    if break_minutes > worked_seconds / 60 {
        return Err(AttendanceTimeCorrectionError::BreakExceedsWorkedMinutes);
    }
    let mut total_seconds = 0_i64;
    let mut previous_end = None;
    let mut normalized = Vec::with_capacity(intervals.len());
    for (index, interval) in intervals.iter().enumerate() {
        let start_at = parse_local_datetime_timestamp(&interval.start_local_time, timezone)
            .ok_or(AttendanceTimeCorrectionError::InvalidBreakIntervals)?;
        let end_at = parse_local_datetime_timestamp(&interval.end_local_time, timezone)
            .ok_or(AttendanceTimeCorrectionError::InvalidBreakIntervals)?;
        if start_at < 0
            || end_at <= start_at
            || start_at < clock_in_at
            || end_at > clock_out_at
            || previous_end.is_some_and(|value| start_at < value)
        {
            return Err(AttendanceTimeCorrectionError::InvalidBreakIntervals);
        }
        total_seconds = total_seconds
            .checked_add(end_at - start_at)
            .ok_or(AttendanceTimeCorrectionError::InvalidBreakIntervals)?;
        previous_end = Some(end_at);
        normalized.push(AttendanceBreakInterval {
            ordinal: i64::try_from(index)
                .map_err(|_| AttendanceTimeCorrectionError::InvalidBreakIntervals)?,
            start_at,
            end_at,
            start_local_time: interval.start_local_time.clone(),
            end_local_time: interval.end_local_time.clone(),
        });
    }
    if !normalized.is_empty() && (total_seconds % 60 != 0 || total_seconds / 60 != break_minutes) {
        return Err(AttendanceTimeCorrectionError::InvalidBreakIntervals);
    }
    Ok(normalized)
}

async fn load_attendance_break_intervals(
    transaction: &mut Transaction<'_, Sqlite>,
    attendance_id: i64,
    timezone: Tz,
) -> Result<Vec<AttendanceBreakInterval>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT ordinal, start_at, end_at FROM attendance_break_intervals WHERE attendance_id = ? ORDER BY ordinal",
    )
    .bind(attendance_id)
    .fetch_all(&mut **transaction)
    .await?;
    rows.into_iter()
        .map(|(ordinal, start_at, end_at)| {
            Ok(AttendanceBreakInterval {
                ordinal,
                start_at,
                end_at,
                start_local_time: local_datetime_for_store(start_at, timezone)
                    .ok_or_else(|| sqlx::Error::Protocol("invalid break start timestamp".into()))?,
                end_local_time: local_datetime_for_store(end_at, timezone)
                    .ok_or_else(|| sqlx::Error::Protocol("invalid break end timestamp".into()))?,
            })
        })
        .collect()
}

fn break_intervals_by_attendance(
    rows: Vec<(i64, i64, i64, i64)>,
    timezone: Tz,
) -> Option<BTreeMap<i64, Vec<AttendanceBreakInterval>>> {
    let mut by_attendance = BTreeMap::<i64, Vec<AttendanceBreakInterval>>::new();
    for (attendance_id, ordinal, start_at, end_at) in rows {
        by_attendance
            .entry(attendance_id)
            .or_default()
            .push(AttendanceBreakInterval {
                ordinal,
                start_at,
                end_at,
                start_local_time: local_datetime_for_store(start_at, timezone)?,
                end_local_time: local_datetime_for_store(end_at, timezone)?,
            });
    }
    Some(by_attendance)
}

async fn persist_attendance_break_intervals(
    transaction: &mut Transaction<'_, Sqlite>,
    attendance_id: i64,
    current_revision: i64,
    expected_revision: i64,
    break_minutes: i64,
    normalized: &[AttendanceBreakInterval],
) -> Result<i64, sqlx::Error> {
    let next_revision = current_revision
        .checked_add(1)
        .ok_or(sqlx::Error::Protocol(
            "attendance break revision overflow".into(),
        ))?;
    let updated = sqlx::query(
        "UPDATE attendance SET break_minutes = ?, break_revision = ? WHERE attendance_id = ? AND break_revision = ?",
    )
    .bind(break_minutes)
    .bind(next_revision)
    .bind(attendance_id)
    .bind(expected_revision)
    .execute(&mut **transaction)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(sqlx::Error::RowNotFound);
    }
    sqlx::query("DELETE FROM attendance_break_intervals WHERE attendance_id = ?")
        .bind(attendance_id)
        .execute(&mut **transaction)
        .await?;
    for interval in normalized {
        sqlx::query(
            "INSERT INTO attendance_break_intervals (attendance_id, ordinal, start_at, end_at) VALUES (?, ?, ?, ?)",
        )
        .bind(attendance_id)
        .bind(interval.ordinal)
        .bind(interval.start_at)
        .bind(interval.end_at)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(next_revision)
}

/// Replaces a completed attendance's exact break intervals and payroll break
/// total atomically. An empty interval list deliberately keeps a duration-only
/// value without inventing historical start/end times.
pub async fn correct_attendance_break_intervals(
    pool: &SqlitePool,
    staff_id: &str,
    attendance_id: i64,
    expected_break_revision: i64,
    break_minutes: i64,
    intervals: &[AttendanceBreakIntervalInput],
    now_unix_seconds: i64,
) -> Result<(), AttendanceTimeCorrectionError> {
    if attendance_id <= 0 || expected_break_revision < 0 {
        return Err(AttendanceTimeCorrectionError::InvalidRequest);
    }
    DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AttendanceTimeCorrectionError::Database)?;
    let row = sqlx::query_as::<_, (String, i64, Option<i64>, Option<i64>, Option<i64>, i64, String)>(
        "SELECT attendance.store_id, attendance.clock_in_at, attendance.clock_out_at, attendance.clock_out_original_at, attendance.break_minutes, attendance.break_revision, stores.timezone FROM attendance INNER JOIN stores ON stores.store_id = attendance.store_id INNER JOIN staff_store_memberships AS membership ON membership.store_id = attendance.store_id AND membership.staff_id = attendance.staff_id INNER JOIN staff ON staff.staff_id = attendance.staff_id WHERE attendance.attendance_id = ? AND attendance.staff_id = ? AND staff.status = 'active' AND stores.status = 'active'",
    )
    .bind(attendance_id)
    .bind(staff_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?
    .ok_or(AttendanceTimeCorrectionError::AttendanceNotFound)?;
    let (
        store_id,
        clock_in_at,
        clock_out_at,
        original_clock_out_at,
        current_break_minutes,
        current_revision,
        timezone,
    ) = row;
    if current_revision != expected_break_revision {
        return Err(AttendanceTimeCorrectionError::ConcurrentUpdate);
    }
    let clock_out_at = clock_out_at.ok_or(AttendanceTimeCorrectionError::AttendanceNotCompleted)?;
    let original_clock_out_at =
        original_clock_out_at.ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;
    let self_edit_window_minutes = read_self_edit_window_minutes(&mut transaction).await?;
    ensure_correction_window(
        now_unix_seconds,
        original_clock_out_at,
        self_edit_window_minutes,
    )?;
    let timezone =
        Tz::from_str(&timezone).map_err(|_| AttendanceTimeCorrectionError::InvalidStoreTimezone)?;
    let normalized = validate_break_intervals(
        intervals,
        break_minutes,
        clock_in_at,
        clock_out_at,
        timezone,
    )?;
    let before_intervals =
        load_attendance_break_intervals(&mut transaction, attendance_id, timezone)
            .await
            .map_err(AttendanceTimeCorrectionError::Database)?;
    let next_revision = persist_attendance_break_intervals(
        &mut transaction,
        attendance_id,
        current_revision,
        expected_break_revision,
        break_minutes,
        &normalized,
    )
    .await
    .map_err(|error| match error {
        sqlx::Error::RowNotFound => AttendanceTimeCorrectionError::ConcurrentUpdate,
        other => AttendanceTimeCorrectionError::Database(other),
    })?;
    refresh_completed_attendance_payroll_snapshot(&mut transaction, attendance_id, &store_id)
        .await?;
    record_attendance_audit(
        &mut transaction,
        staff_id,
        "attendance.self_correct_break_intervals",
        attendance_id,
        serde_json::json!({
            "breakMinutes": current_break_minutes,
            "breakRevision": current_revision,
            "breakIntervals": before_intervals,
        }),
        serde_json::json!({
            "breakMinutes": break_minutes,
            "breakRevision": next_revision,
            "breakIntervals": normalized,
        }),
    )
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AttendanceTimeCorrectionError::Database)
}

/// Updates only the authenticated staff member's memo. Completed records use
/// the first recorded clock-out for the deadline; open rows use clock-in.
pub async fn correct_attendance_memo(
    pool: &SqlitePool,
    staff_id: &str,
    attendance_id: i64,
    memo: &str,
    now_unix_seconds: i64,
) -> Result<(), AttendanceTimeCorrectionError> {
    let memo = memo.trim();
    if memo.chars().count() > 500
        || memo
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(AttendanceTimeCorrectionError::InvalidMemo);
    }
    DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AttendanceTimeCorrectionError::Database)?;
    let row = sqlx::query_as::<
        _,
        (
            i64,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            i64,
            Option<i64>,
            Option<String>,
        ),
    >(
        "SELECT attendance.clock_in_at, attendance.clock_out_at, attendance.clock_in_original_at, attendance.clock_out_original_at, attendance.clock_in_qr_used, attendance.break_minutes, attendance.memo FROM attendance INNER JOIN stores ON stores.store_id = attendance.store_id INNER JOIN staff_store_memberships AS membership ON membership.store_id = attendance.store_id AND membership.staff_id = attendance.staff_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE attendance.attendance_id = ? AND attendance.staff_id = ? AND staff.status = 'active' AND stores.status = 'active'",
    )
    .bind(attendance_id)
    .bind(staff_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?
    .ok_or(AttendanceTimeCorrectionError::AttendanceNotFound)?;
    let (
        clock_in_at,
        clock_out_at,
        original_clock_in_at,
        original_clock_out_at,
        clock_in_qr_used,
        break_minutes,
        current_memo,
    ) = row;
    let self_edit_window_minutes = read_self_edit_window_minutes(&mut transaction).await?;
    let original_timestamp = if clock_out_at.is_some() {
        original_clock_out_at.ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?
    } else {
        original_clock_in_at.ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?
    };
    ensure_correction_window(
        now_unix_seconds,
        original_timestamp,
        self_edit_window_minutes,
    )?;
    let corrected_memo = (!memo.is_empty()).then_some(memo);

    let update = sqlx::query(
        "UPDATE attendance SET memo = ? WHERE attendance_id = ? AND staff_id = ? AND clock_in_at = ? AND clock_out_at IS ? AND clock_in_qr_used = ? AND break_minutes IS ? AND memo IS ?",
    )
    .bind(corrected_memo)
    .bind(attendance_id)
    .bind(staff_id)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_in_qr_used)
    .bind(break_minutes)
    .bind(&current_memo)
    .execute(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    if update.rows_affected() != 1 {
        return Err(AttendanceTimeCorrectionError::ConcurrentUpdate);
    }
    record_attendance_audit(
        &mut transaction,
        staff_id,
        "attendance.self_correct_memo",
        attendance_id,
        serde_json::json!({ "memo": current_memo }),
        serde_json::json!({ "memo": corrected_memo }),
    )
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AttendanceTimeCorrectionError::Database)
}

/// Overrides only the transport-cost snapshot for one completed attendance
/// record owned by the authenticated staff member. The deadline remains
/// anchored to the original clock-out, and the staff-wide default is untouched.
pub async fn correct_attendance_transport_cost(
    pool: &SqlitePool,
    staff_id: &str,
    attendance_id: i64,
    transport_cost: f64,
    now_unix_seconds: i64,
) -> Result<(), AttendanceTimeCorrectionError> {
    if !transport_cost.is_finite()
        || transport_cost.fract() != 0.0
        || !(0.0..=MAX_SELF_TRANSPORT_COST_YEN).contains(&transport_cost)
    {
        return Err(AttendanceTimeCorrectionError::InvalidAttendanceTransportCost);
    }
    DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AttendanceTimeCorrectionError::Database)?;
    let row = sqlx::query_as::<
        _,
        (
            String,
            Option<i64>,
            Option<i64>,
            Option<f64>,
            i64,
            Option<String>,
            Option<String>,
        ),
    >(
        "SELECT attendance.staff_id, attendance.clock_out_at, attendance.clock_out_original_at, CAST(attendance.transport_cost AS REAL), staff_store_memberships.staff_id IS NOT NULL, staff.status, stores.status FROM attendance LEFT JOIN stores ON stores.store_id = attendance.store_id LEFT JOIN staff_store_memberships ON staff_store_memberships.store_id = attendance.store_id AND staff_store_memberships.staff_id = attendance.staff_id LEFT JOIN staff ON staff.staff_id = attendance.staff_id WHERE attendance.attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?
    .ok_or(AttendanceTimeCorrectionError::AttendanceNotFound)?;
    let (
        owner_staff_id,
        clock_out_at,
        original_clock_out_at,
        current_transport_cost,
        has_store_membership,
        staff_status,
        store_status,
    ) = row;

    if owner_staff_id != staff_id
        || has_store_membership == 0
        || staff_status.as_deref() != Some("active")
        || store_status.as_deref() != Some("active")
    {
        return Err(AttendanceTimeCorrectionError::AttendanceForbidden);
    }
    let clock_out_at = clock_out_at.ok_or(AttendanceTimeCorrectionError::AttendanceNotCompleted)?;
    let self_edit_window_minutes = read_self_edit_window_minutes(&mut transaction).await?;
    let original_clock_out_at =
        original_clock_out_at.ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;
    ensure_correction_window(
        now_unix_seconds,
        original_clock_out_at,
        self_edit_window_minutes,
    )?;

    let update = sqlx::query(
        "UPDATE attendance SET transport_cost = ? WHERE attendance_id = ? AND staff_id = ? AND clock_out_at = ? AND clock_out_original_at = ? AND transport_cost IS ? AND EXISTS (SELECT 1 FROM staff_store_memberships AS membership INNER JOIN stores ON stores.store_id = membership.store_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE membership.store_id = attendance.store_id AND membership.staff_id = attendance.staff_id AND stores.status = 'active' AND staff.status = 'active')",
    )
    .bind(transport_cost)
    .bind(attendance_id)
    .bind(staff_id)
    .bind(clock_out_at)
    .bind(original_clock_out_at)
    .bind(current_transport_cost)
    .execute(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    if update.rows_affected() != 1 {
        return Err(AttendanceTimeCorrectionError::ConcurrentUpdate);
    }
    record_attendance_audit(
        &mut transaction,
        staff_id,
        "attendance.self_correct_transport_cost",
        attendance_id,
        serde_json::json!({ "transportCost": current_transport_cost }),
        serde_json::json!({ "transportCost": transport_cost }),
    )
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AttendanceTimeCorrectionError::Database)
}

/// Adds a missing clock-in, optionally together with its clock-out, for the
/// authenticated staff member's current store-local day. The server checks the
/// 60-minute window against the entered clock-out when present, otherwise the
/// entered clock-in.
pub async fn record_missed_clock_in(
    pool: &SqlitePool,
    staff_id: &str,
    store_id: &str,
    clock_in_local_time: &str,
    clock_out_local_time: Option<&str>,
    now_unix_seconds: i64,
) -> Result<ClockInRecord, AttendanceTimeCorrectionError> {
    validate_store_id(store_id).map_err(|_| AttendanceTimeCorrectionError::InvalidStoreId)?;
    let utc_time = DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AttendanceTimeCorrectionError::Database)?;
    let (timezone_name, configured_transport_cost) = sqlx::query_as::<_, (String, Option<f64>)>(
        "SELECT stores.timezone, CASE WHEN staff.transport_cost_configured = 1 THEN CAST(staff.transport_cost AS REAL) ELSE NULL END FROM stores INNER JOIN staff_store_memberships AS membership ON membership.store_id = stores.store_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE staff.staff_id = ? AND staff.status = 'active' AND stores.store_id = ? AND stores.status = 'active'",
    )
    .bind(staff_id)
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?
    .ok_or(AttendanceTimeCorrectionError::StoreUnavailable)?;
    let timezone = Tz::from_str(&timezone_name)
        .map_err(|_| AttendanceTimeCorrectionError::InvalidStoreTimezone)?;
    let self_edit_window_minutes = read_self_edit_window_minutes(&mut transaction).await?;
    let local_now = utc_time.with_timezone(&timezone);
    let local_date = local_now.format("%Y-%m-%d").to_string();
    let clock_in_at = local_time_timestamp(&local_date, clock_in_local_time, timezone)?;
    if clock_in_at > now_unix_seconds {
        return Err(AttendanceTimeCorrectionError::FutureLocalTime);
    }
    let clock_out_at = if let Some(clock_out_local_time) = clock_out_local_time {
        let timestamp = local_time_timestamp(&local_date, clock_out_local_time, timezone)?;
        if timestamp > now_unix_seconds {
            return Err(AttendanceTimeCorrectionError::FutureLocalTime);
        }
        if timestamp <= clock_in_at {
            return Err(AttendanceTimeCorrectionError::InvalidTimeRange);
        }
        ensure_correction_window(now_unix_seconds, timestamp, self_edit_window_minutes)?;
        Some(timestamp)
    } else {
        ensure_correction_window(now_unix_seconds, clock_in_at, self_edit_window_minutes)?;
        None
    };
    let configured_transport_cost = if clock_out_at.is_some() {
        let cost = configured_transport_cost
            .ok_or(AttendanceTimeCorrectionError::TransportCostNotConfigured)?;
        if !cost.is_finite() || cost < 0.0 {
            return Err(AttendanceTimeCorrectionError::InvalidTransportCost);
        }
        Some(cost)
    } else {
        None
    };

    let has_open_attendance = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM attendance WHERE staff_id = ? AND store_id = ? AND clock_out_at IS NULL AND clock_in_at >= ?)",
    )
    .bind(staff_id)
    .bind(store_id)
    .bind(now_unix_seconds.saturating_sub(MAX_OPEN_SHIFT_SECONDS))
    .fetch_one(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    if has_open_attendance {
        return Err(AttendanceTimeCorrectionError::OpenAttendanceExists);
    }

    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, transport_cost) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?) ON CONFLICT(staff_id, store_id, local_date) DO NOTHING RETURNING attendance_id",
    )
    .bind(staff_id)
    .bind(store_id)
    .bind(&local_date)
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .bind(configured_transport_cost)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?
    .ok_or(AttendanceTimeCorrectionError::AttendanceAlreadyExists)?;
    let clock_in_local_time = DateTime::<Utc>::from_timestamp(clock_in_at, 0)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?
        .with_timezone(&timezone)
        .format("%H:%M:%S")
        .to_string();
    let clock_out_local_time = clock_out_at
        .map(|timestamp| {
            DateTime::<Utc>::from_timestamp(timestamp, 0)
                .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)
                .map(|value| {
                    value
                        .with_timezone(&timezone)
                        .format("%H:%M:%S")
                        .to_string()
                })
        })
        .transpose()?;
    record_attendance_audit(
        &mut transaction,
        staff_id,
        "attendance.self_missed_clock_in",
        attendance_id,
        serde_json::json!({}),
        serde_json::json!({
            "clockInAt": clock_in_at,
            "clockOutAt": clock_out_at,
            "clockInQrUsed": false,
        }),
    )
    .await
    .map_err(AttendanceTimeCorrectionError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AttendanceTimeCorrectionError::Database)?;

    Ok(ClockInRecord {
        attendance_id,
        staff_id: staff_id.to_owned(),
        store_id: store_id.to_owned(),
        local_date,
        clock_in_at,
        clock_in_local_time,
        qr_used: false,
        clock_out_at,
        clock_out_local_time,
        already_recorded: false,
    })
}

async fn record_attendance_audit(
    transaction: &mut Transaction<'_, Sqlite>,
    actor_staff_id: &str,
    action: &str,
    attendance_id: i64,
    before: serde_json::Value,
    after: serde_json::Value,
) -> Result<(), sqlx::Error> {
    let (target_staff_id, store_id, local_date) = sqlx::query_as::<_, (String, String, String)>(
        "SELECT staff_id, store_id, local_date FROM attendance WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_one(&mut **transaction)
    .await?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_store_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, ?, 'attendance', ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(action)
    .bind(attendance_id.to_string())
    .bind(target_staff_id)
    .bind(store_id)
    .bind(&local_date[..7])
    .bind(before.to_string())
    .bind(after.to_string())
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn read_self_edit_window_minutes(
    transaction: &mut Transaction<'_, Sqlite>,
) -> Result<i64, AttendanceTimeCorrectionError> {
    read_attendance_self_edit_window_settings_in_transaction(transaction)
        .await
        .map(|settings| settings.self_edit_window_minutes)
        .map_err(|error| match error {
            GlobalSettingsError::Database(database_error) => {
                AttendanceTimeCorrectionError::Database(database_error)
            }
            _ => AttendanceTimeCorrectionError::SelfEditWindowUnavailable,
        })
}

fn ensure_correction_window(
    now_unix_seconds: i64,
    original_timestamp: i64,
    window_minutes: i64,
) -> Result<(), AttendanceTimeCorrectionError> {
    if window_minutes <= 0 {
        return Err(AttendanceTimeCorrectionError::CorrectionWindowExpired);
    }
    let window_seconds = window_minutes
        .checked_mul(60)
        .ok_or(AttendanceTimeCorrectionError::SelfEditWindowUnavailable)?;
    let deadline = original_timestamp
        .checked_add(window_seconds)
        .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;
    if now_unix_seconds < original_timestamp || now_unix_seconds > deadline {
        return Err(AttendanceTimeCorrectionError::CorrectionWindowExpired);
    }
    Ok(())
}

fn next_day_timestamp(
    local_date: &str,
    local_time: &str,
    timezone: Tz,
) -> Result<i64, AttendanceTimeCorrectionError> {
    let next = NaiveDate::parse_from_str(local_date, "%Y-%m-%d")
        .ok()
        .and_then(|date| date.succ_opt())
        .ok_or(AttendanceTimeCorrectionError::InvalidTimestamp)?;
    local_time_timestamp(&next.format("%Y-%m-%d").to_string(), local_time, timezone)
}

fn local_time_timestamp(
    local_date: &str,
    local_time: &str,
    timezone: Tz,
) -> Result<i64, AttendanceTimeCorrectionError> {
    let date = NaiveDate::parse_from_str(local_date, "%Y-%m-%d")
        .map_err(|_| AttendanceTimeCorrectionError::InvalidTimestamp)?;
    let time = NaiveTime::parse_from_str(local_time, "%H:%M")
        .map_err(|_| AttendanceTimeCorrectionError::InvalidLocalTime)?;
    if time.format("%H:%M").to_string() != local_time {
        return Err(AttendanceTimeCorrectionError::InvalidLocalTime);
    }
    let local_datetime = date.and_time(time);
    match timezone.from_local_datetime(&local_datetime) {
        LocalResult::Single(value) => Ok(value.timestamp()),
        LocalResult::Ambiguous(_, _) | LocalResult::None => {
            Err(AttendanceTimeCorrectionError::InvalidLocalTime)
        }
    }
}

fn attendance_night_minutes(
    clock_in_at: i64,
    clock_out_at: i64,
    timezone: Tz,
    settings: &PayrollSettings,
) -> Result<f64, ClockOutError> {
    if clock_out_at <= clock_in_at {
        return Err(ClockOutError::PayrollCalculation);
    }
    let clock_in =
        DateTime::<Utc>::from_timestamp(clock_in_at, 0).ok_or(ClockOutError::PayrollCalculation)?;
    let clock_out = DateTime::<Utc>::from_timestamp(clock_out_at, 0)
        .ok_or(ClockOutError::PayrollCalculation)?;
    let first_date = clock_in
        .with_timezone(&timezone)
        .date_naive()
        .pred_opt()
        .ok_or(ClockOutError::PayrollCalculation)?;
    let last_date = clock_out.with_timezone(&timezone).date_naive();
    if last_date.signed_duration_since(first_date).num_days() > 366 {
        return Err(ClockOutError::PayrollCalculation);
    }
    let night_start = night_time_from_minute(settings.night_shift_start_minute)?;
    let night_end = night_time_from_minute(settings.night_shift_end_minute)?;
    let overnight = settings.night_shift_end_minute <= settings.night_shift_start_minute;
    let mut date = first_date;
    let mut total_overlap_seconds = 0i128;

    loop {
        let end_date = if overnight {
            date.succ_opt().ok_or(ClockOutError::PayrollCalculation)?
        } else {
            date
        };
        let window_start = local_datetime_timestamp(date, night_start, timezone)?;
        let window_end = local_datetime_timestamp(end_date, night_end, timezone)?;
        if window_end <= window_start {
            return Err(ClockOutError::PayrollCalculation);
        }
        let overlap_start = clock_in_at.max(window_start);
        let overlap_end = clock_out_at.min(window_end);
        if overlap_end > overlap_start {
            total_overlap_seconds += i128::from(overlap_end - overlap_start);
        }
        if date >= last_date {
            break;
        }
        date = date.succ_opt().ok_or(ClockOutError::PayrollCalculation)?;
    }

    Ok(total_overlap_seconds as f64 / 60.0)
}

fn night_time_from_minute(minute: i64) -> Result<NaiveTime, ClockOutError> {
    if !(0..1440).contains(&minute) {
        return Err(ClockOutError::PayrollCalculation);
    }
    NaiveTime::from_hms_opt((minute / 60) as u32, (minute % 60) as u32, 0)
        .ok_or(ClockOutError::PayrollCalculation)
}

fn local_datetime_timestamp(
    date: NaiveDate,
    time: NaiveTime,
    timezone: Tz,
) -> Result<i64, ClockOutError> {
    match timezone.from_local_datetime(&date.and_time(time)) {
        LocalResult::Single(value) => Ok(value.timestamp()),
        LocalResult::Ambiguous(_, _) | LocalResult::None => Err(ClockOutError::PayrollCalculation),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TodayAttendanceState {
    NotClockedIn,
    ClockedIn,
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TodayAttendanceRecord {
    pub attendance_id: Option<i64>,
    pub store_id: String,
    pub store_name: String,
    pub local_date: String,
    pub status: TodayAttendanceState,
    pub clock_in_at: Option<i64>,
    pub clock_in_local_time: Option<String>,
    pub clock_out_at: Option<i64>,
    pub clock_out_local_time: Option<String>,
    pub qr_used: Option<bool>,
    pub clock_out_qr_used: Option<bool>,
}

#[derive(Debug)]
pub enum TodayAttendanceError {
    InvalidTimestamp,
    InvalidStoreTimezone,
    Database(sqlx::Error),
}

impl Display for TodayAttendanceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidTimestamp => "current timestamp is invalid",
            Self::InvalidStoreTimezone => "store timezone is invalid",
            Self::Database(_) => "today attendance could not be loaded",
        })
    }
}

impl Error for TodayAttendanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

pub async fn today_attendance_for_staff(
    pool: &SqlitePool,
    staff_id: &str,
    now_unix_seconds: i64,
) -> Result<Vec<TodayAttendanceRecord>, TodayAttendanceError> {
    let utc_time = DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(TodayAttendanceError::InvalidTimestamp)?;
    let mut transaction = pool.begin().await.map_err(TodayAttendanceError::Database)?;
    let stores = sqlx::query_as::<_, (String, String, String)>(
        "SELECT stores.store_id, stores.name, stores.timezone FROM stores INNER JOIN staff_store_memberships AS membership ON membership.store_id = stores.store_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE staff.staff_id = ? AND staff.status = 'active' AND stores.status = 'active' ORDER BY stores.store_id",
    )
    .bind(staff_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(TodayAttendanceError::Database)?;

    let mut today = Vec::with_capacity(stores.len());
    for (store_id, store_name, timezone_name) in stores {
        let timezone =
            Tz::from_str(&timezone_name).map_err(|_| TodayAttendanceError::InvalidStoreTimezone)?;
        let local_date = utc_time
            .with_timezone(&timezone)
            .format("%Y-%m-%d")
            .to_string();
        // A recent open shift wins over today's date so overnight work stays visible.
        let attendance = sqlx::query_as::<_, (i64, i64, i64, Option<i64>, i64, String)>(
            "SELECT attendance_id, clock_in_at, clock_in_qr_used, clock_out_at, clock_out_qr_used, local_date FROM attendance WHERE staff_id = ? AND store_id = ? AND (local_date = ? OR (clock_out_at IS NULL AND clock_in_at >= ? AND clock_in_at <= ?)) ORDER BY (clock_out_at IS NULL) DESC, local_date DESC LIMIT 1",
        )
        .bind(staff_id)
        .bind(&store_id)
        .bind(&local_date)
        .bind(now_unix_seconds.saturating_sub(MAX_OPEN_SHIFT_SECONDS))
        .bind(now_unix_seconds)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(TodayAttendanceError::Database)?;

        let record = match attendance {
            None => TodayAttendanceRecord {
                attendance_id: None,
                store_id,
                store_name,
                local_date,
                status: TodayAttendanceState::NotClockedIn,
                clock_in_at: None,
                clock_in_local_time: None,
                clock_out_at: None,
                clock_out_local_time: None,
                qr_used: None,
                clock_out_qr_used: None,
            },
            Some((
                attendance_id,
                clock_in_at,
                qr_used,
                clock_out_at,
                clock_out_qr_used,
                local_date,
            )) => {
                let clock_in_local_time = local_time_for_store(clock_in_at, timezone)
                    .ok_or(TodayAttendanceError::InvalidTimestamp)?;
                let clock_out_local_time = clock_out_at
                    .map(|timestamp| {
                        local_time_for_store(timestamp, timezone)
                            .ok_or(TodayAttendanceError::InvalidTimestamp)
                    })
                    .transpose()?;
                TodayAttendanceRecord {
                    attendance_id: Some(attendance_id),
                    store_id,
                    store_name,
                    local_date,
                    status: if clock_out_at.is_some() {
                        TodayAttendanceState::Completed
                    } else {
                        TodayAttendanceState::ClockedIn
                    },
                    clock_in_at: Some(clock_in_at),
                    clock_in_local_time: Some(clock_in_local_time),
                    clock_out_at,
                    clock_out_local_time,
                    qr_used: Some(qr_used != 0),
                    clock_out_qr_used: clock_out_at.map(|_| clock_out_qr_used != 0),
                }
            }
        };
        today.push(record);
    }

    transaction
        .commit()
        .await
        .map_err(TodayAttendanceError::Database)?;
    Ok(today)
}

#[derive(Debug, Clone, PartialEq)]
pub struct AttendanceHistoryRecord {
    pub attendance_id: i64,
    pub store_id: String,
    pub store_name: String,
    pub local_date: String,
    pub clock_in_at: i64,
    pub clock_in_local_time: String,
    pub clock_out_at: Option<i64>,
    pub clock_out_local_time: Option<String>,
    pub break_minutes: Option<i64>,
    pub break_revision: i64,
    pub break_intervals: Vec<AttendanceBreakInterval>,
    pub memo: Option<String>,
    pub transport_cost: Option<f64>,
    pub qr_used: bool,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StaffPayrollStatus {
    Calculated,
    Pending,
    Archived,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StaffPayrollEntry {
    pub attendance_id: i64,
    pub store_id: String,
    pub store_name: String,
    pub local_date: String,
    pub clock_in_local_time: String,
    pub clock_out_local_time: String,
    pub status: StaffPayrollStatus,
    pub is_locked: bool,
    pub hourly_wage: Option<f64>,
    pub break_minutes: Option<f64>,
    pub base_pay: Option<i64>,
    pub night_pay: Option<i64>,
    pub overtime_pay: Option<i64>,
    pub total_pay: Option<i64>,
    pub source_locked: Option<bool>,
    pub transport_cost: Option<f64>,
    pub other_expense_amount: Option<i64>,
    pub other_expense_memo: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StaffPayrollMonth {
    pub staff_id: String,
    pub target_month: String,
    pub store_locks: Vec<StaffPayrollStoreLock>,
    pub entries: Vec<StaffPayrollEntry>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct StaffPayrollStoreLock {
    pub store_id: String,
    pub store_name: String,
    pub is_locked: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AdminAttendanceMonth {
    pub store_id: String,
    pub store_name: String,
    pub target_month: String,
    pub staff: Vec<AdminAttendanceStaffMonth>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AdminAttendanceStaffMonth {
    pub staff_id: String,
    pub staff_name: String,
    pub staff_status: String,
    pub days: Vec<AdminAttendanceDay>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AdminAttendanceDay {
    pub date: String,
    pub status: AdminAttendanceDayStatus,
    pub attendance_id: Option<i64>,
    pub clock_in_local_time: Option<String>,
    pub clock_out_local_time: Option<String>,
    pub break_minutes: Option<i64>,
    pub break_revision: i64,
    pub break_intervals: Vec<AttendanceBreakInterval>,
    pub overtime_minutes_override: Option<f64>,
    pub memo: Option<String>,
    pub transport_cost: Option<f64>,
    pub other_expense_amount: Option<i64>,
    pub other_expense_memo: Option<String>,
    pub qr_used: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminAttendanceCsvRecord {
    pub attendance_id: i64,
    pub store_id: String,
    pub store_name: String,
    pub staff_id: String,
    pub staff_name: String,
    pub local_date: String,
    pub clock_in_local_time: String,
    pub clock_out_local_time: Option<String>,
    pub break_minutes: Option<i64>,
    pub qr_used: bool,
    pub memo: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdminAttendanceDayStatus {
    Recorded,
    Unrecorded,
}

#[derive(Debug)]
pub enum AdminAttendanceHistoryError {
    InvalidMonth,
    InvalidLocalDate,
    InvalidStaffFilter,
    InvalidStoreTimezone,
    InvalidStaffJoinDate,
    InvalidTimestamp,
    StoreNotFound,
    StaffNotFound,
    StaffOutsideStore,
    Database(sqlx::Error),
}

impl Display for AdminAttendanceHistoryError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidMonth => "attendance month is invalid",
            Self::InvalidLocalDate => "attendance local date is invalid",
            Self::InvalidStaffFilter => "attendance staff filter is invalid",
            Self::InvalidStoreTimezone => "store timezone is invalid",
            Self::InvalidStaffJoinDate => "staff join date is invalid",
            Self::InvalidTimestamp => "attendance timestamp is invalid",
            Self::StoreNotFound => "store was not found",
            Self::StaffNotFound => "staff member was not found",
            Self::StaffOutsideStore => {
                "staff member has no attendance scope in this store and month"
            }
            Self::Database(_) => "admin attendance could not be loaded",
        })
    }
}

impl Error for AdminAttendanceHistoryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AdminAttendanceAuditEntry {
    pub audit_id: String,
    pub action: String,
    pub actor_staff_id: String,
    pub actor_name: String,
    pub reason: Option<String>,
    pub before: serde_json::Value,
    pub after: serde_json::Value,
    pub created_at: String,
}

#[derive(Debug)]
pub enum AdminAttendanceCorrectionError {
    InvalidInput,
    AttendanceNotFound,
    ConcurrentUpdate,
    PayrollRecalculation,
    Database(sqlx::Error),
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminAttendanceProxyResult {
    pub attendance_id: i64,
    pub created: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct AdminAttendanceProxyInput<'a> {
    pub actor_staff_id: &'a str,
    pub store_id: &'a str,
    pub staff_id: &'a str,
    pub local_date: &'a str,
    pub clock_in_local_time: &'a str,
    pub clock_out_local_time: Option<&'a str>,
    pub break_minutes: Option<i64>,
    pub overtime_minutes_override: Option<f64>,
    pub reason: &'a str,
    pub now_unix_seconds: i64,
}

#[derive(Debug)]
pub enum AdminAttendanceProxyError {
    InvalidInput,
    StoreNotFound,
    StoreUnavailable,
    StaffNotFound,
    StaffOutsideStore,
    InvalidStoreTimezone,
    OpenAttendanceExists,
    Database(sqlx::Error),
}

impl Display for AdminAttendanceProxyError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "proxy attendance input is invalid",
            Self::StoreNotFound => "store was not found",
            Self::StoreUnavailable => "store is not active",
            Self::StaffNotFound => "staff member was not found",
            Self::StaffOutsideStore => "staff member is not an active member of this store",
            Self::InvalidStoreTimezone => "store timezone is invalid",
            Self::OpenAttendanceExists => {
                "staff member already has an open attendance in this store"
            }
            Self::Database(_) => "proxy attendance could not be created",
        })
    }
}

impl Error for AdminAttendanceProxyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

impl Display for AdminAttendanceCorrectionError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "attendance correction is invalid",
            Self::AttendanceNotFound => "attendance record was not found in this store",
            Self::ConcurrentUpdate => "attendance changed during correction",
            Self::PayrollRecalculation => "attendance payroll snapshot could not be recalculated",
            Self::Database(_) => "attendance correction could not be saved or loaded",
        })
    }
}

impl Error for AdminAttendanceCorrectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

/// Creates an administrator-entered attendance record and audit entry in one
/// transaction. The store/staff/local-date unique key makes retries return the
/// existing row without changing it or adding duplicate audit events.
pub async fn admin_proxy_create_attendance(
    pool: &SqlitePool,
    request: AdminAttendanceProxyInput<'_>,
) -> Result<AdminAttendanceProxyResult, AdminAttendanceProxyError> {
    let AdminAttendanceProxyInput {
        actor_staff_id,
        store_id,
        staff_id,
        local_date,
        clock_in_local_time,
        clock_out_local_time,
        break_minutes,
        overtime_minutes_override,
        reason,
        now_unix_seconds,
    } = request;
    let reason = reason.trim();
    let staff_id_valid = crate::domain::StaffId::try_from(staff_id.to_owned()).is_ok();
    if !staff_id_valid
        || validate_store_id(store_id).is_err()
        || !valid_local_date(local_date)
        || reason.is_empty()
        || reason.chars().count() > 500
        || reason.chars().any(char::is_control)
        || break_minutes.is_some_and(|minutes| !(0..=1440).contains(&minutes))
        || overtime_minutes_override
            .is_some_and(|minutes| !minutes.is_finite() || !(0.0..=1440.0).contains(&minutes))
    {
        return Err(AdminAttendanceProxyError::InvalidInput);
    }
    DateTime::<Utc>::from_timestamp(now_unix_seconds, 0)
        .ok_or(AdminAttendanceProxyError::InvalidInput)?;

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AdminAttendanceProxyError::Database)?;
    if let Some(attendance_id) = sqlx::query_scalar::<_, i64>(
        "SELECT attendance_id FROM attendance WHERE staff_id = ? AND store_id = ? AND local_date = ?",
    )
    .bind(staff_id)
    .bind(store_id)
    .bind(local_date)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AdminAttendanceProxyError::Database)?
    {
        transaction
            .commit()
            .await
            .map_err(AdminAttendanceProxyError::Database)?;
        return Ok(AdminAttendanceProxyResult {
            attendance_id,
            created: false,
        });
    }

    let store = sqlx::query_as::<_, (String, String)>(
        "SELECT timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AdminAttendanceProxyError::Database)?
    .ok_or(AdminAttendanceProxyError::StoreNotFound)?;
    if store.1 != "active" {
        return Err(AdminAttendanceProxyError::StoreUnavailable);
    }
    let staff = sqlx::query_as::<_, (String, String, Option<f64>)>(
        "SELECT staff.status, staff.join_date, CASE WHEN staff.transport_cost_configured = 1 THEN CAST(staff.transport_cost AS REAL) ELSE NULL END FROM staff WHERE staff.staff_id = ?",
    )
    .bind(staff_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AdminAttendanceProxyError::Database)?
    .ok_or(AdminAttendanceProxyError::StaffNotFound)?;
    let membership: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff_store_memberships WHERE staff_id = ? AND store_id = ?)",
    )
    .bind(staff_id)
    .bind(store_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(AdminAttendanceProxyError::Database)?;
    if staff.0 != "active" || !membership {
        return Err(AdminAttendanceProxyError::StaffOutsideStore);
    }
    let join_date = NaiveDate::parse_from_str(&staff.1, "%Y-%m-%d")
        .map_err(|_| AdminAttendanceProxyError::InvalidInput)?;
    let attendance_date = NaiveDate::parse_from_str(local_date, "%Y-%m-%d")
        .map_err(|_| AdminAttendanceProxyError::InvalidInput)?;
    if attendance_date < join_date {
        return Err(AdminAttendanceProxyError::InvalidInput);
    }
    let timezone =
        Tz::from_str(&store.0).map_err(|_| AdminAttendanceProxyError::InvalidStoreTimezone)?;
    let clock_in_at = local_time_timestamp(local_date, clock_in_local_time, timezone)
        .map_err(|_| AdminAttendanceProxyError::InvalidInput)?;
    let clock_in_time = NaiveTime::parse_from_str(clock_in_local_time, "%H:%M")
        .map_err(|_| AdminAttendanceProxyError::InvalidInput)?;
    let clock_out_at = if let Some(clock_out_local_time) = clock_out_local_time {
        let clock_out_time = NaiveTime::parse_from_str(clock_out_local_time, "%H:%M")
            .map_err(|_| AdminAttendanceProxyError::InvalidInput)?;
        if clock_out_time.format("%H:%M").to_string() != clock_out_local_time
            || clock_out_time == clock_in_time
        {
            return Err(AdminAttendanceProxyError::InvalidInput);
        }
        let clock_out_date = if clock_out_time < clock_in_time {
            attendance_date
                .succ_opt()
                .ok_or(AdminAttendanceProxyError::InvalidInput)?
        } else {
            attendance_date
        };
        Some(
            local_time_timestamp(
                &clock_out_date.format("%Y-%m-%d").to_string(),
                clock_out_local_time,
                timezone,
            )
            .map_err(|_| AdminAttendanceProxyError::InvalidInput)?,
        )
    } else {
        None
    };
    if clock_in_at > now_unix_seconds
        || clock_out_at.is_some_and(|clock_out_at| clock_out_at > now_unix_seconds)
    {
        return Err(AdminAttendanceProxyError::InvalidInput);
    }
    if let Some(clock_out_at) = clock_out_at {
        let worked_minutes = clock_out_at
            .checked_sub(clock_in_at)
            .filter(|seconds| *seconds > 0)
            .ok_or(AdminAttendanceProxyError::InvalidInput)?
            / 60;
        if break_minutes.is_some_and(|minutes| minutes > worked_minutes) {
            return Err(AdminAttendanceProxyError::InvalidInput);
        }
    } else {
        let has_open_attendance: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM attendance WHERE staff_id = ? AND store_id = ? AND clock_out_at IS NULL)",
        )
        .bind(staff_id)
        .bind(store_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(AdminAttendanceProxyError::Database)?;
        if has_open_attendance {
            return Err(AdminAttendanceProxyError::OpenAttendanceExists);
        }
    }
    let transport_cost = if clock_out_at.is_some() {
        staff.2
    } else {
        None
    };
    let attendance_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_original_at, clock_in_qr_used, clock_out_at, clock_out_original_at, break_minutes, overtime_minutes_override, transport_cost) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?) ON CONFLICT(staff_id, store_id, local_date) DO NOTHING RETURNING attendance_id",
    )
    .bind(staff_id)
    .bind(store_id)
    .bind(local_date)
    .bind(clock_in_at)
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .bind(break_minutes)
    .bind(overtime_minutes_override)
    .bind(transport_cost)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AdminAttendanceProxyError::Database)?;
    let Some(attendance_id) = attendance_id else {
        let existing_id = sqlx::query_scalar::<_, i64>(
            "SELECT attendance_id FROM attendance WHERE staff_id = ? AND store_id = ? AND local_date = ?",
        )
        .bind(staff_id)
        .bind(store_id)
        .bind(local_date)
        .fetch_one(&mut *transaction)
        .await
        .map_err(AdminAttendanceProxyError::Database)?;
        transaction
            .commit()
            .await
            .map_err(AdminAttendanceProxyError::Database)?;
        return Ok(AdminAttendanceProxyResult {
            attendance_id: existing_id,
            created: false,
        });
    };
    let before = serde_json::Value::Null;
    let after = serde_json::json!({
        "staffId": staff_id,
        "storeId": store_id,
        "localDate": local_date,
        "clockInAt": clock_in_at,
        "clockOutAt": clock_out_at,
        "clockInLocalTime": clock_in_local_time,
        "clockOutLocalTime": clock_out_local_time,
        "breakMinutes": break_minutes,
        "overtimeMinutesOverride": overtime_minutes_override,
        "transportCost": transport_cost,
    });
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_store_id, target_month, before_json, after_json, reason) VALUES ('A' || lower(hex(randomblob(16))), ?, 'attendance.proxy_create', 'attendance', ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(attendance_id.to_string())
    .bind(staff_id)
    .bind(store_id)
    .bind(&local_date[..7])
    .bind(before.to_string())
    .bind(after.to_string())
    .bind(reason)
    .execute(&mut *transaction)
    .await
    .map_err(AdminAttendanceProxyError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AdminAttendanceProxyError::Database)?;
    Ok(AdminAttendanceProxyResult {
        attendance_id,
        created: true,
    })
}

/// Saves an administrator's break/overtime overrides and audit row atomically.
/// Store ID is part of both the lookup and update so a multi-store staff member's
/// attendance at another store cannot be changed through a guessed row ID.
pub async fn admin_correct_attendance_overrides(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    attendance_id: i64,
    break_minutes: Option<i64>,
    overtime_minutes_override: Option<f64>,
    reason: &str,
) -> Result<(), AdminAttendanceCorrectionError> {
    let reason = reason.trim();
    if attendance_id <= 0
        || reason.is_empty()
        || reason.chars().count() > 500
        || reason.chars().any(char::is_control)
        || break_minutes.is_some_and(|minutes| !(0..=1440).contains(&minutes))
        || overtime_minutes_override
            .is_some_and(|minutes| !minutes.is_finite() || !(0.0..=1440.0).contains(&minutes))
    {
        return Err(AdminAttendanceCorrectionError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AdminAttendanceCorrectionError::Database)?;
    let row = sqlx::query_as::<
        _,
        (
            String,
            String,
            Option<i64>,
            Option<f64>,
            i64,
            Option<i64>,
            i64,
            i64,
        ),
    >(
        "SELECT staff_id, local_date, break_minutes, CAST(overtime_minutes_override AS REAL), clock_in_at, clock_out_at, break_revision, EXISTS(SELECT 1 FROM attendance_break_intervals WHERE attendance_id = attendance.attendance_id) FROM attendance WHERE attendance_id = ? AND store_id = ?",
    )
    .bind(attendance_id)
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?
    .ok_or(AdminAttendanceCorrectionError::AttendanceNotFound)?;
    let (
        target_staff_id,
        local_date,
        before_break,
        before_overtime,
        clock_in_at,
        clock_out_at,
        break_revision,
        has_break_intervals,
    ) = row;
    if has_break_intervals != 0 && break_minutes != before_break {
        return Err(AdminAttendanceCorrectionError::InvalidInput);
    }
    if let Some(clock_out_at) = clock_out_at {
        let worked_minutes = clock_out_at
            .checked_sub(clock_in_at)
            .filter(|seconds| *seconds >= 0)
            .ok_or(AdminAttendanceCorrectionError::InvalidInput)?
            / 60;
        if break_minutes.is_some_and(|minutes| minutes > worked_minutes) {
            return Err(AdminAttendanceCorrectionError::InvalidInput);
        }
    }
    let after_break_revision = if break_minutes == before_break {
        break_revision
    } else {
        break_revision
            .checked_add(1)
            .ok_or(AdminAttendanceCorrectionError::InvalidInput)?
    };
    let before = serde_json::json!({
        "breakMinutes": before_break,
        "breakRevision": break_revision,
        "overtimeMinutesOverride": before_overtime,
    });
    let after = serde_json::json!({
        "breakMinutes": break_minutes,
        "breakRevision": after_break_revision,
        "overtimeMinutesOverride": overtime_minutes_override,
    });

    let update = sqlx::query(
        "UPDATE attendance SET break_minutes = ?, break_revision = break_revision + CASE WHEN break_minutes IS ? THEN 0 ELSE 1 END, overtime_minutes_override = ? WHERE attendance_id = ? AND store_id = ? AND break_minutes IS ? AND overtime_minutes_override IS ? AND break_revision = ?",
    )
    .bind(break_minutes)
    .bind(break_minutes)
    .bind(overtime_minutes_override)
    .bind(attendance_id)
    .bind(store_id)
    .bind(before_break)
    .bind(before_overtime)
    .bind(break_revision)
    .execute(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?;
    if update.rows_affected() != 1 {
        return Err(AdminAttendanceCorrectionError::ConcurrentUpdate);
    }
    refresh_completed_attendance_payroll_snapshot(&mut transaction, attendance_id, store_id)
        .await
        .map_err(|error| match error {
            AttendanceTimeCorrectionError::Database(error) => {
                AdminAttendanceCorrectionError::Database(error)
            }
            _ => AdminAttendanceCorrectionError::PayrollRecalculation,
        })?;

    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_store_id, target_month, before_json, after_json, reason) VALUES ('A' || lower(hex(randomblob(16))), ?, 'attendance.admin_override', 'attendance', ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(attendance_id.to_string())
    .bind(target_staff_id)
    .bind(store_id)
    .bind(&local_date[..7])
    .bind(before.to_string())
    .bind(after.to_string())
    .bind(reason)
    .execute(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?;

    transaction
        .commit()
        .await
        .map_err(AdminAttendanceCorrectionError::Database)
}

/// Replaces break intervals for one attendance row inside the selected store.
/// The mutation, payroll refresh, revision, and reasoned audit are atomic.
#[derive(Debug, Clone, Copy)]
pub struct AdminAttendanceBreakIntervalsCorrectionInput<'a> {
    pub actor_staff_id: &'a str,
    pub store_id: &'a str,
    pub attendance_id: i64,
    pub expected_break_revision: i64,
    pub break_minutes: i64,
    pub intervals: &'a [AttendanceBreakIntervalInput],
    pub reason: &'a str,
}

pub async fn admin_correct_attendance_break_intervals(
    pool: &SqlitePool,
    request: AdminAttendanceBreakIntervalsCorrectionInput<'_>,
) -> Result<(), AdminAttendanceCorrectionError> {
    let AdminAttendanceBreakIntervalsCorrectionInput {
        actor_staff_id,
        store_id,
        attendance_id,
        expected_break_revision,
        break_minutes,
        intervals,
        reason,
    } = request;
    let reason = reason.trim();
    if validate_store_id(store_id).is_err()
        || attendance_id <= 0
        || expected_break_revision < 0
        || reason.is_empty()
        || reason.chars().count() > 500
        || reason.chars().any(char::is_control)
        || !(0..=1440).contains(&break_minutes)
    {
        return Err(AdminAttendanceCorrectionError::InvalidInput);
    }
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AdminAttendanceCorrectionError::Database)?;
    let row = sqlx::query_as::<_, (String, String, i64, Option<i64>, Option<i64>, i64, i64)>(
        "SELECT attendance.staff_id, attendance.local_date, attendance.clock_in_at, attendance.clock_out_at, attendance.break_minutes, attendance.break_revision, attendance.clock_out_original_at FROM attendance WHERE attendance_id = ? AND store_id = ?",
    )
    .bind(attendance_id)
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?
    .ok_or(AdminAttendanceCorrectionError::AttendanceNotFound)?;
    let (
        target_staff_id,
        local_date,
        clock_in_at,
        clock_out_at,
        current_break_minutes,
        current_revision,
        _clock_out_original_at,
    ) = row;
    if current_revision != expected_break_revision {
        return Err(AdminAttendanceCorrectionError::ConcurrentUpdate);
    }
    let clock_out_at = clock_out_at.ok_or(AdminAttendanceCorrectionError::InvalidInput)?;
    let store_timezone: String =
        sqlx::query_scalar("SELECT timezone FROM stores WHERE store_id = ?")
            .bind(store_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(AdminAttendanceCorrectionError::Database)?
            .ok_or(AdminAttendanceCorrectionError::AttendanceNotFound)?;
    let timezone =
        Tz::from_str(&store_timezone).map_err(|_| AdminAttendanceCorrectionError::InvalidInput)?;
    let normalized = validate_break_intervals(
        intervals,
        break_minutes,
        clock_in_at,
        clock_out_at,
        timezone,
    )
    .map_err(|_| AdminAttendanceCorrectionError::InvalidInput)?;
    let before_intervals =
        load_attendance_break_intervals(&mut transaction, attendance_id, timezone)
            .await
            .map_err(AdminAttendanceCorrectionError::Database)?;
    let next_revision = persist_attendance_break_intervals(
        &mut transaction,
        attendance_id,
        current_revision,
        expected_break_revision,
        break_minutes,
        &normalized,
    )
    .await
    .map_err(|error| match error {
        sqlx::Error::RowNotFound => AdminAttendanceCorrectionError::ConcurrentUpdate,
        other => AdminAttendanceCorrectionError::Database(other),
    })?;
    refresh_completed_attendance_payroll_snapshot(&mut transaction, attendance_id, store_id)
        .await
        .map_err(|error| match error {
            AttendanceTimeCorrectionError::Database(error) => {
                AdminAttendanceCorrectionError::Database(error)
            }
            _ => AdminAttendanceCorrectionError::PayrollRecalculation,
        })?;
    let before = serde_json::json!({
        "breakMinutes": current_break_minutes,
        "breakRevision": current_revision,
        "breakIntervals": before_intervals,
    });
    let after = serde_json::json!({
        "breakMinutes": break_minutes,
        "breakRevision": next_revision,
        "breakIntervals": normalized,
    });
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_store_id, target_month, before_json, after_json, reason) VALUES ('A' || lower(hex(randomblob(16))), ?, 'attendance.admin_correct_break_intervals', 'attendance', ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(attendance_id.to_string())
    .bind(target_staff_id)
    .bind(store_id)
    .bind(&local_date[..7])
    .bind(before.to_string())
    .bind(after.to_string())
    .bind(reason)
    .execute(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AdminAttendanceCorrectionError::Database)
}

#[derive(Debug, Clone, Copy)]
pub struct AdminAttendanceRecordCorrectionInput<'a> {
    pub actor_staff_id: &'a str,
    pub store_id: &'a str,
    pub attendance_id: i64,
    pub clock_in_local_time: &'a str,
    pub clock_out_local_time: Option<&'a str>,
    pub memo: Option<&'a str>,
    pub transport_cost: Option<f64>,
    pub reason: &'a str,
}

/// Corrects the existing time, memo, and transportation snapshot for one
/// store-scoped attendance row. Payroll refresh and the reasoned audit are
/// committed atomically with the correction.
pub async fn admin_correct_attendance_record(
    pool: &SqlitePool,
    request: AdminAttendanceRecordCorrectionInput<'_>,
) -> Result<(), AdminAttendanceCorrectionError> {
    let AdminAttendanceRecordCorrectionInput {
        actor_staff_id,
        store_id,
        attendance_id,
        clock_in_local_time,
        clock_out_local_time,
        memo,
        transport_cost,
        reason,
    } = request;
    let reason = reason.trim();
    let memo = memo.map(str::trim).filter(|value| !value.is_empty());
    if validate_store_id(store_id).is_err()
        || attendance_id <= 0
        || clock_in_local_time.is_empty()
        || reason.is_empty()
        || reason.chars().count() > 500
        || reason.chars().any(char::is_control)
        || memo.is_some_and(|value| {
            value.chars().count() > 500
                || value.chars().any(|character| {
                    character.is_control() && !matches!(character, '\n' | '\r' | '\t')
                })
        })
        || transport_cost.is_some_and(|value| !value.is_finite() || value < 0.0)
    {
        return Err(AdminAttendanceCorrectionError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(AdminAttendanceCorrectionError::Database)?;
    let row = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            i64,
            Option<i64>,
            Option<String>,
            Option<f64>,
            Option<i64>,
        ),
    >(
        "SELECT attendance.staff_id, attendance.local_date, stores.timezone, attendance.clock_in_at, attendance.clock_out_at, attendance.memo, CAST(attendance.transport_cost AS REAL), attendance.break_minutes FROM attendance INNER JOIN stores ON stores.store_id = attendance.store_id WHERE attendance.attendance_id = ? AND attendance.store_id = ?",
    )
    .bind(attendance_id)
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?
    .ok_or(AdminAttendanceCorrectionError::AttendanceNotFound)?;
    let (
        target_staff_id,
        local_date,
        timezone_name,
        before_clock_in,
        before_clock_out,
        before_memo,
        before_transport_cost,
        break_minutes,
    ) = row;
    let timezone =
        Tz::from_str(&timezone_name).map_err(|_| AdminAttendanceCorrectionError::InvalidInput)?;
    let clock_in_at = local_time_timestamp(&local_date, clock_in_local_time, timezone)
        .map_err(|_| AdminAttendanceCorrectionError::InvalidInput)?;
    let clock_out_at = if let Some(value) = clock_out_local_time {
        let mut value = local_time_timestamp(&local_date, value, timezone)
            .map_err(|_| AdminAttendanceCorrectionError::InvalidInput)?;
        if value <= clock_in_at {
            let next_date = NaiveDate::parse_from_str(&local_date, "%Y-%m-%d")
                .ok()
                .and_then(|date| date.succ_opt())
                .ok_or(AdminAttendanceCorrectionError::InvalidInput)?
                .format("%Y-%m-%d")
                .to_string();
            value = local_time_timestamp(&next_date, clock_out_local_time.unwrap(), timezone)
                .map_err(|_| AdminAttendanceCorrectionError::InvalidInput)?;
        }
        Some(value)
    } else {
        None
    };
    if clock_out_at.is_some_and(|value| {
        value <= clock_in_at
            || break_minutes.is_some_and(|minutes| minutes > (value - clock_in_at) / 60)
    }) {
        return Err(AdminAttendanceCorrectionError::InvalidInput);
    }
    let invalid_saved_intervals: bool = if let Some(clock_out_at) = clock_out_at {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM attendance_break_intervals WHERE attendance_id = ? AND (start_at < ? OR end_at > ?))",
        )
        .bind(attendance_id)
        .bind(clock_in_at)
        .bind(clock_out_at)
        .fetch_one(&mut *transaction)
        .await
        .map_err(AdminAttendanceCorrectionError::Database)?
    } else {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM attendance_break_intervals WHERE attendance_id = ?)",
        )
        .bind(attendance_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(AdminAttendanceCorrectionError::Database)?
    };
    if invalid_saved_intervals {
        return Err(AdminAttendanceCorrectionError::InvalidInput);
    }

    let before = serde_json::json!({
        "clockInAt": before_clock_in,
        "clockOutAt": before_clock_out,
        "memo": before_memo,
        "transportCost": before_transport_cost,
    });
    let after = serde_json::json!({
        "clockInAt": clock_in_at,
        "clockOutAt": clock_out_at,
        "memo": memo,
        "transportCost": transport_cost,
    });
    let updated = sqlx::query(
        "UPDATE attendance SET clock_in_at = ?, clock_out_at = ?, clock_out_qr_used = CASE WHEN ? IS NULL THEN 0 ELSE clock_out_qr_used END, memo = ?, transport_cost = ? WHERE attendance_id = ? AND store_id = ? AND clock_in_at = ? AND clock_out_at IS ? AND memo IS ? AND transport_cost IS ?",
    )
    .bind(clock_in_at)
    .bind(clock_out_at)
    .bind(clock_out_at)
    .bind(memo)
    .bind(transport_cost)
    .bind(attendance_id)
    .bind(store_id)
    .bind(before_clock_in)
    .bind(before_clock_out)
    .bind(before_memo.as_deref())
    .bind(before_transport_cost)
    .execute(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?;
    if updated.rows_affected() != 1 {
        return Err(AdminAttendanceCorrectionError::AttendanceNotFound);
    }
    if clock_out_at.is_some() {
        refresh_completed_attendance_payroll_snapshot(&mut transaction, attendance_id, store_id)
            .await
            .map_err(|error| match error {
                AttendanceTimeCorrectionError::Database(error) => {
                    AdminAttendanceCorrectionError::Database(error)
                }
                _ => AdminAttendanceCorrectionError::PayrollRecalculation,
            })?;
    } else {
        sqlx::query("UPDATE attendance SET payroll_wage_id = NULL, payroll_hourly_wage = NULL, payroll_break_minutes = NULL, payroll_base_pay = NULL, payroll_night_pay = NULL, payroll_overtime_pay = NULL, payroll_total_pay = NULL, payroll_settings_snapshot = NULL WHERE attendance_id = ? AND store_id = ?")
            .bind(attendance_id)
            .bind(store_id)
            .execute(&mut *transaction)
            .await
            .map_err(AdminAttendanceCorrectionError::Database)?;
    }
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_store_id, target_month, before_json, after_json, reason) VALUES ('A' || lower(hex(randomblob(16))), ?, 'attendance.admin_correct_record', 'attendance', ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(attendance_id.to_string())
    .bind(target_staff_id)
    .bind(store_id)
    .bind(&local_date[..7])
    .bind(before.to_string())
    .bind(after.to_string())
    .bind(reason)
    .execute(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AdminAttendanceCorrectionError::Database)
}

#[derive(Debug)]
pub enum DailyOtherExpenseError {
    InvalidInput,
    AttendanceNotFound,
    AttendanceNotCompleted,
    InvalidAttendanceDate,
    ExpenseNotFound,
    LockedMonth,
    Database(sqlx::Error),
}

impl Display for DailyOtherExpenseError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "daily other expense input or scope is invalid",
            Self::AttendanceNotFound => "attendance was not found in this store",
            Self::AttendanceNotCompleted => "daily other expense requires completed attendance",
            Self::InvalidAttendanceDate => "attendance local date is invalid",
            Self::ExpenseNotFound => "daily other expense was not found",
            Self::LockedMonth => "payroll month is locked",
            Self::Database(_) => "daily other expense could not be saved",
        })
    }
}

impl Error for DailyOtherExpenseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

const MAX_SAFE_YEN_AMOUNT: i64 = 9_007_199_254_740_991;

#[derive(Clone, Copy)]
enum DailyOtherExpenseMutation {
    Set(i64),
    Delete,
}

/// Adds or updates the one daily expense attached to a completed attendance row.
pub async fn save_daily_other_expense(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    attendance_id: i64,
    amount_yen: i64,
) -> Result<(), DailyOtherExpenseError> {
    mutate_daily_other_expense(
        pool,
        actor_staff_id,
        store_id,
        attendance_id,
        DailyOtherExpenseMutation::Set(amount_yen),
    )
    .await
}

/// Removes the daily expense after checking its attendance store and month lock.
pub async fn delete_daily_other_expense(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    attendance_id: i64,
) -> Result<(), DailyOtherExpenseError> {
    mutate_daily_other_expense(
        pool,
        actor_staff_id,
        store_id,
        attendance_id,
        DailyOtherExpenseMutation::Delete,
    )
    .await
}

/// Sets or clears the memo on an existing completed-day expense without
/// changing its amount.
pub async fn save_daily_other_expense_memo(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    attendance_id: i64,
    memo: &str,
) -> Result<(), DailyOtherExpenseError> {
    if memo.chars().any(char::is_control) {
        return Err(DailyOtherExpenseError::InvalidInput);
    }
    let memo = memo.trim();
    let memo = if memo.is_empty() { None } else { Some(memo) };
    if validate_store_id(store_id).is_err()
        || attendance_id <= 0
        || memo.is_some_and(|value| value.chars().count() > 500)
    {
        return Err(DailyOtherExpenseError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(DailyOtherExpenseError::Database)?;
    let row = sqlx::query_as::<_, (String, String, Option<i64>)>(
        "SELECT staff_id, local_date, clock_out_at FROM attendance WHERE attendance_id = ? AND store_id = ?",
    )
    .bind(attendance_id)
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(DailyOtherExpenseError::Database)?
    .ok_or(DailyOtherExpenseError::AttendanceNotFound)?;
    let (target_staff_id, local_date, clock_out_at) = row;
    if clock_out_at.is_none() {
        return Err(DailyOtherExpenseError::AttendanceNotCompleted);
    }
    if !valid_local_date(&local_date) {
        return Err(DailyOtherExpenseError::InvalidAttendanceDate);
    }
    let target_month = &local_date[..7];
    let month_locked: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM payroll_month_locks WHERE store_id = ? AND target_month = ?)",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_one(&mut *transaction)
    .await
    .map_err(DailyOtherExpenseError::Database)?;
    if month_locked != 0 {
        return Err(DailyOtherExpenseError::LockedMonth);
    }

    let (amount_yen, before_memo) = sqlx::query_as::<_, (i64, Option<String>)>(
        "SELECT amount_yen, memo FROM daily_other_expenses WHERE attendance_id = ?",
    )
    .bind(attendance_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(DailyOtherExpenseError::Database)?
    .ok_or(DailyOtherExpenseError::ExpenseNotFound)?;
    if before_memo.as_deref() == memo {
        transaction
            .commit()
            .await
            .map_err(DailyOtherExpenseError::Database)?;
        return Ok(());
    }

    let updated = sqlx::query(
        "UPDATE daily_other_expenses SET memo = ? WHERE attendance_id = ? AND amount_yen = ? AND memo IS ?",
    )
    .bind(memo)
    .bind(attendance_id)
    .bind(amount_yen)
    .bind(before_memo.as_deref())
    .execute(&mut *transaction)
    .await
    .map_err(DailyOtherExpenseError::Database)?;
    if updated.rows_affected() != 1 {
        return Err(DailyOtherExpenseError::ExpenseNotFound);
    }

    let before = serde_json::json!({ "memo": before_memo });
    let after = serde_json::json!({ "memo": memo });
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_store_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'attendance.daily_other_expense.memo_set', 'attendance', ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(attendance_id.to_string())
    .bind(target_staff_id)
    .bind(store_id)
    .bind(target_month)
    .bind(before.to_string())
    .bind(after.to_string())
    .execute(&mut *transaction)
    .await
    .map_err(DailyOtherExpenseError::Database)?;
    transaction
        .commit()
        .await
        .map_err(DailyOtherExpenseError::Database)
}

async fn mutate_daily_other_expense(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    attendance_id: i64,
    mutation: DailyOtherExpenseMutation,
) -> Result<(), DailyOtherExpenseError> {
    if validate_store_id(store_id).is_err() || attendance_id <= 0 {
        return Err(DailyOtherExpenseError::InvalidInput);
    }
    if matches!(mutation, DailyOtherExpenseMutation::Set(amount) if !(0..=MAX_SAFE_YEN_AMOUNT).contains(&amount))
    {
        return Err(DailyOtherExpenseError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(DailyOtherExpenseError::Database)?;
    let row = sqlx::query_as::<_, (String, String, Option<i64>)>(
        "SELECT staff_id, local_date, clock_out_at FROM attendance WHERE attendance_id = ? AND store_id = ?",
    )
    .bind(attendance_id)
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(DailyOtherExpenseError::Database)?
    .ok_or(DailyOtherExpenseError::AttendanceNotFound)?;
    let (target_staff_id, local_date, clock_out_at) = row;
    if clock_out_at.is_none() {
        return Err(DailyOtherExpenseError::AttendanceNotCompleted);
    }
    if !valid_local_date(&local_date) {
        return Err(DailyOtherExpenseError::InvalidAttendanceDate);
    }
    let target_month = &local_date[..7];
    let month_locked: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM payroll_month_locks WHERE store_id = ? AND target_month = ?)",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_one(&mut *transaction)
    .await
    .map_err(DailyOtherExpenseError::Database)?;
    if month_locked != 0 {
        return Err(DailyOtherExpenseError::LockedMonth);
    }
    let before_amount: Option<i64> =
        sqlx::query_scalar("SELECT amount_yen FROM daily_other_expenses WHERE attendance_id = ?")
            .bind(attendance_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(DailyOtherExpenseError::Database)?;

    let (action, after_amount) = match mutation {
        DailyOtherExpenseMutation::Set(amount_yen) => {
            if before_amount == Some(amount_yen) {
                transaction
                    .commit()
                    .await
                    .map_err(DailyOtherExpenseError::Database)?;
                return Ok(());
            }
            sqlx::query(
                "INSERT INTO daily_other_expenses (attendance_id, amount_yen) VALUES (?, ?) ON CONFLICT(attendance_id) DO UPDATE SET amount_yen = excluded.amount_yen",
            )
            .bind(attendance_id)
            .bind(amount_yen)
            .execute(&mut *transaction)
            .await
            .map_err(DailyOtherExpenseError::Database)?;
            ("attendance.daily_other_expense.set", Some(amount_yen))
        }
        DailyOtherExpenseMutation::Delete => {
            let amount_yen = before_amount.ok_or(DailyOtherExpenseError::ExpenseNotFound)?;
            let deleted = sqlx::query(
                "DELETE FROM daily_other_expenses WHERE attendance_id = ? AND amount_yen = ?",
            )
            .bind(attendance_id)
            .bind(amount_yen)
            .execute(&mut *transaction)
            .await
            .map_err(DailyOtherExpenseError::Database)?;
            if deleted.rows_affected() != 1 {
                return Err(DailyOtherExpenseError::ExpenseNotFound);
            }
            ("attendance.daily_other_expense.delete", None)
        }
    };
    let before = serde_json::json!({ "amountYen": before_amount });
    let after = serde_json::json!({ "amountYen": after_amount });
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_store_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, ?, 'attendance', ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(action)
    .bind(attendance_id.to_string())
    .bind(target_staff_id)
    .bind(store_id)
    .bind(target_month)
    .bind(before.to_string())
    .bind(after.to_string())
    .execute(&mut *transaction)
    .await
    .map_err(DailyOtherExpenseError::Database)?;
    transaction
        .commit()
        .await
        .map_err(DailyOtherExpenseError::Database)
}

/// Reads audit history only after confirming that the attendance row belongs
/// to the store selected in the admin UI.
pub async fn admin_attendance_audit_for_store(
    pool: &SqlitePool,
    store_id: &str,
    attendance_id: i64,
) -> Result<Vec<AdminAttendanceAuditEntry>, AdminAttendanceCorrectionError> {
    if attendance_id <= 0 {
        return Err(AdminAttendanceCorrectionError::InvalidInput);
    }
    let mut transaction = pool
        .begin()
        .await
        .map_err(AdminAttendanceCorrectionError::Database)?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM attendance WHERE attendance_id = ? AND store_id = ?)",
    )
    .bind(attendance_id)
    .bind(store_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?;
    if !exists {
        return Err(AdminAttendanceCorrectionError::AttendanceNotFound);
    }
    let rows = sqlx::query_as::<_, (String, String, String, String, Option<String>, String, String, String)>(
        "SELECT audit_log.audit_id, audit_log.action, audit_log.actor_staff_id, staff.name, audit_log.reason, audit_log.before_json, audit_log.after_json, audit_log.created_at FROM audit_log INNER JOIN staff ON staff.staff_id = audit_log.actor_staff_id WHERE audit_log.target_store_id = ? AND audit_log.entity_type = 'attendance' AND audit_log.entity_id = ? ORDER BY audit_log.created_at, audit_log.rowid",
    )
    .bind(store_id)
    .bind(attendance_id.to_string())
    .fetch_all(&mut *transaction)
    .await
    .map_err(AdminAttendanceCorrectionError::Database)?;
    transaction
        .commit()
        .await
        .map_err(AdminAttendanceCorrectionError::Database)?;

    rows.into_iter()
        .map(
            |(audit_id, action, actor_staff_id, actor_name, reason, before, after, created_at)| {
                Ok(AdminAttendanceAuditEntry {
                    audit_id,
                    action,
                    actor_staff_id,
                    actor_name,
                    reason,
                    before: serde_json::from_str(&before)
                        .map_err(|_| AdminAttendanceCorrectionError::InvalidInput)?,
                    after: serde_json::from_str(&after)
                        .map_err(|_| AdminAttendanceCorrectionError::InvalidInput)?,
                    created_at,
                })
            },
        )
        .collect()
}

/// Loads recorded attendance for one store-local month for CSV export.
/// The read transaction keeps the store timezone and exported rows consistent.
pub async fn admin_attendance_csv_for_store(
    pool: &SqlitePool,
    store_id: &str,
    target_month: &str,
) -> Result<Vec<AdminAttendanceCsvRecord>, AdminAttendanceHistoryError> {
    let (month_start, next_month_start) =
        attendance_month_range(target_month).ok_or(AdminAttendanceHistoryError::InvalidMonth)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(AdminAttendanceHistoryError::Database)?;
    let (store_name, timezone_name) = sqlx::query_as::<_, (String, String)>(
        "SELECT name, timezone FROM stores WHERE store_id = ?",
    )
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AdminAttendanceHistoryError::Database)?
    .ok_or(AdminAttendanceHistoryError::StoreNotFound)?;
    let timezone = Tz::from_str(&timezone_name)
        .map_err(|_| AdminAttendanceHistoryError::InvalidStoreTimezone)?;
    let rows = sqlx::query_as::<
        _,
        (
            i64,
            String,
            String,
            String,
            String,
            i64,
            Option<i64>,
            Option<i64>,
            i64,
            Option<String>,
        ),
    >(
        "SELECT attendance.attendance_id, attendance.store_id, attendance.staff_id, staff.name, attendance.local_date, attendance.clock_in_at, attendance.clock_out_at, attendance.break_minutes, attendance.clock_in_qr_used, attendance.memo FROM attendance INNER JOIN staff ON staff.staff_id = attendance.staff_id WHERE attendance.store_id = ? AND attendance.local_date >= ? AND attendance.local_date < ? ORDER BY attendance.local_date, attendance.clock_in_at, staff.name, attendance.attendance_id",
    )
    .bind(store_id)
    .bind(&month_start)
    .bind(&next_month_start)
    .fetch_all(&mut *transaction)
    .await
    .map_err(AdminAttendanceHistoryError::Database)?;

    let mut records = Vec::with_capacity(rows.len());
    for (
        attendance_id,
        row_store_id,
        staff_id,
        staff_name,
        local_date,
        clock_in_at,
        clock_out_at,
        break_minutes,
        qr_used,
        memo,
    ) in rows
    {
        let parsed_date = NaiveDate::parse_from_str(&local_date, "%Y-%m-%d")
            .map_err(|_| AdminAttendanceHistoryError::InvalidLocalDate)?;
        if parsed_date.format("%Y-%m-%d").to_string() != local_date
            || parsed_date.format("%Y-%m").to_string() != target_month
        {
            return Err(AdminAttendanceHistoryError::InvalidLocalDate);
        }
        let clock_in_local_time = local_time_for_store(clock_in_at, timezone)
            .ok_or(AdminAttendanceHistoryError::InvalidTimestamp)?;
        let clock_out_local_time = clock_out_at
            .map(|timestamp| {
                local_time_for_store(timestamp, timezone)
                    .ok_or(AdminAttendanceHistoryError::InvalidTimestamp)
            })
            .transpose()?;
        records.push(AdminAttendanceCsvRecord {
            attendance_id,
            store_id: row_store_id,
            store_name: store_name.clone(),
            staff_id,
            staff_name,
            local_date,
            clock_in_local_time,
            clock_out_local_time,
            break_minutes,
            qr_used: qr_used != 0,
            memo,
        });
    }
    transaction
        .commit()
        .await
        .map_err(AdminAttendanceHistoryError::Database)?;
    Ok(records)
}

/// Loads one store-local month for administrators. Active store members get
/// an explicit unrecorded state for every eligible date; historical records
/// remain visible even after a member or staff account is deactivated.
pub async fn admin_monthly_attendance_for_store(
    pool: &SqlitePool,
    store_id: &str,
    target_month: &str,
    staff_filter: Option<&str>,
) -> Result<AdminAttendanceMonth, AdminAttendanceHistoryError> {
    let (month_start, next_month_start) =
        attendance_month_range(target_month).ok_or(AdminAttendanceHistoryError::InvalidMonth)?;
    if staff_filter.is_some_and(|staff_id| staff_id.trim().is_empty()) {
        return Err(AdminAttendanceHistoryError::InvalidStaffFilter);
    }
    let month_start_date = NaiveDate::parse_from_str(&month_start, "%Y-%m-%d")
        .map_err(|_| AdminAttendanceHistoryError::InvalidMonth)?;
    let next_month_start_date = NaiveDate::parse_from_str(&next_month_start, "%Y-%m-%d")
        .map_err(|_| AdminAttendanceHistoryError::InvalidMonth)?;

    let mut transaction = pool
        .begin()
        .await
        .map_err(AdminAttendanceHistoryError::Database)?;
    let (store_name, timezone_name) = sqlx::query_as::<_, (String, String)>(
        "SELECT name, timezone FROM stores WHERE store_id = ?",
    )
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(AdminAttendanceHistoryError::Database)?
    .ok_or(AdminAttendanceHistoryError::StoreNotFound)?;
    let timezone = Tz::from_str(&timezone_name)
        .map_err(|_| AdminAttendanceHistoryError::InvalidStoreTimezone)?;

    if let Some(staff_id) = staff_filter {
        let staff_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ?)")
                .bind(staff_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(AdminAttendanceHistoryError::Database)?;
        if !staff_exists {
            return Err(AdminAttendanceHistoryError::StaffNotFound);
        }
    }

    let staff_rows = sqlx::query_as::<_, (String, String, String, String, i64)>(
        "SELECT staff.staff_id, staff.name, staff.status, staff.join_date, staff_store_memberships.staff_id IS NOT NULL FROM staff LEFT JOIN staff_store_memberships ON staff_store_memberships.staff_id = staff.staff_id AND staff_store_memberships.store_id = ? WHERE (staff_store_memberships.staff_id IS NOT NULL OR EXISTS (SELECT 1 FROM attendance WHERE attendance.staff_id = staff.staff_id AND attendance.store_id = ? AND attendance.local_date >= ? AND attendance.local_date < ?)) AND (? IS NULL OR staff.staff_id = ?) ORDER BY staff.name, staff.staff_id",
    )
    .bind(store_id)
    .bind(store_id)
    .bind(&month_start)
    .bind(&next_month_start)
    .bind(staff_filter)
    .bind(staff_filter)
    .fetch_all(&mut *transaction)
    .await
    .map_err(AdminAttendanceHistoryError::Database)?;
    if staff_filter.is_some() && staff_rows.is_empty() {
        return Err(AdminAttendanceHistoryError::StaffOutsideStore);
    }

    let attendance_rows = sqlx::query_as::<
        _,
        (
            i64,
            String,
            String,
            i64,
            Option<i64>,
            Option<i64>,
            i64,
            Option<f64>,
            Option<String>,
            Option<f64>,
            Option<i64>,
            Option<String>,
            i64,
        ),
    >(
        "SELECT attendance.attendance_id, attendance.staff_id, attendance.local_date, attendance.clock_in_at, attendance.clock_out_at, attendance.break_minutes, attendance.break_revision, CAST(attendance.overtime_minutes_override AS REAL), attendance.memo, CAST(attendance.transport_cost AS REAL), daily_other_expenses.amount_yen, daily_other_expenses.memo, attendance.clock_in_qr_used FROM attendance LEFT JOIN daily_other_expenses ON daily_other_expenses.attendance_id = attendance.attendance_id WHERE attendance.store_id = ? AND attendance.local_date >= ? AND attendance.local_date < ? AND (? IS NULL OR attendance.staff_id = ?) ORDER BY attendance.local_date, attendance.staff_id, attendance.attendance_id",
    )
    .bind(store_id)
    .bind(&month_start)
    .bind(&next_month_start)
    .bind(staff_filter)
    .bind(staff_filter)
    .fetch_all(&mut *transaction)
    .await
    .map_err(AdminAttendanceHistoryError::Database)?;

    let interval_rows = sqlx::query_as::<_, (i64, i64, i64, i64)>(
        "SELECT intervals.attendance_id, intervals.ordinal, intervals.start_at, intervals.end_at FROM attendance_break_intervals AS intervals INNER JOIN attendance ON attendance.attendance_id = intervals.attendance_id WHERE attendance.store_id = ? AND attendance.local_date >= ? AND attendance.local_date < ? AND (? IS NULL OR attendance.staff_id = ?) ORDER BY intervals.attendance_id, intervals.ordinal",
    )
    .bind(store_id)
    .bind(&month_start)
    .bind(&next_month_start)
    .bind(staff_filter)
    .bind(staff_filter)
    .fetch_all(&mut *transaction)
    .await
    .map_err(AdminAttendanceHistoryError::Database)?;
    let mut intervals_by_attendance = break_intervals_by_attendance(interval_rows, timezone)
        .ok_or(AdminAttendanceHistoryError::InvalidTimestamp)?;

    let mut records_by_staff = BTreeMap::<String, BTreeMap<String, AdminAttendanceDay>>::new();
    for (
        attendance_id,
        staff_id,
        local_date,
        clock_in_at,
        clock_out_at,
        break_minutes,
        break_revision,
        overtime_minutes_override,
        memo,
        transport_cost,
        other_expense_amount,
        other_expense_memo,
        qr_used,
    ) in attendance_rows
    {
        let clock_in_local_time = local_time_for_store(clock_in_at, timezone)
            .ok_or(AdminAttendanceHistoryError::InvalidTimestamp)?;
        let clock_out_local_time = clock_out_at
            .map(|timestamp| {
                local_time_for_store(timestamp, timezone)
                    .ok_or(AdminAttendanceHistoryError::InvalidTimestamp)
            })
            .transpose()?;
        records_by_staff.entry(staff_id).or_default().insert(
            local_date.clone(),
            AdminAttendanceDay {
                date: local_date,
                status: AdminAttendanceDayStatus::Recorded,
                attendance_id: Some(attendance_id),
                clock_in_local_time: Some(clock_in_local_time),
                clock_out_local_time,
                break_minutes,
                break_revision,
                break_intervals: intervals_by_attendance
                    .remove(&attendance_id)
                    .unwrap_or_default(),
                overtime_minutes_override,
                memo,
                transport_cost,
                other_expense_amount,
                other_expense_memo,
                qr_used: Some(qr_used != 0),
            },
        );
    }

    let mut staff = Vec::with_capacity(staff_rows.len());
    for (staff_id, staff_name, staff_status, join_date, is_current_member) in staff_rows {
        let join_date = NaiveDate::parse_from_str(&join_date, "%Y-%m-%d")
            .map_err(|_| AdminAttendanceHistoryError::InvalidStaffJoinDate)?;
        let include_unrecorded_days = is_current_member != 0 && staff_status == "active";
        let mut recorded_days = records_by_staff.remove(&staff_id).unwrap_or_default();
        let mut days = Vec::new();
        let mut date = month_start_date.max(join_date);
        while date < next_month_start_date {
            let date_text = date.format("%Y-%m-%d").to_string();
            if let Some(record) = recorded_days.remove(&date_text) {
                days.push(record);
            } else if include_unrecorded_days {
                days.push(AdminAttendanceDay {
                    date: date_text,
                    status: AdminAttendanceDayStatus::Unrecorded,
                    attendance_id: None,
                    clock_in_local_time: None,
                    clock_out_local_time: None,
                    break_minutes: None,
                    break_revision: 0,
                    break_intervals: Vec::new(),
                    overtime_minutes_override: None,
                    memo: None,
                    transport_cost: None,
                    other_expense_amount: None,
                    other_expense_memo: None,
                    qr_used: None,
                });
            }
            date = date
                .succ_opt()
                .ok_or(AdminAttendanceHistoryError::InvalidMonth)?;
        }
        days.extend(recorded_days.into_values());
        days.sort_by(|left, right| left.date.cmp(&right.date));
        staff.push(AdminAttendanceStaffMonth {
            staff_id,
            staff_name,
            staff_status,
            days,
        });
    }

    transaction
        .commit()
        .await
        .map_err(AdminAttendanceHistoryError::Database)?;
    Ok(AdminAttendanceMonth {
        store_id: store_id.to_owned(),
        store_name,
        target_month: target_month.to_owned(),
        staff,
    })
}

#[derive(Debug)]
pub enum AttendanceHistoryError {
    InvalidMonth,
    InvalidStoreTimezone,
    InvalidTimestamp,
    InvalidPayrollSnapshot,
    Database(sqlx::Error),
}

impl Display for AttendanceHistoryError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidMonth => "attendance month is invalid",
            Self::InvalidStoreTimezone => "store timezone is invalid",
            Self::InvalidTimestamp => "attendance timestamp is invalid",
            Self::InvalidPayrollSnapshot => "attendance payroll snapshot is invalid",
            Self::Database(_) => "attendance history could not be loaded",
        })
    }
}

impl Error for AttendanceHistoryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

pub async fn monthly_attendance_for_staff(
    pool: &SqlitePool,
    staff_id: &str,
    target_month: &str,
) -> Result<Vec<AttendanceHistoryRecord>, AttendanceHistoryError> {
    let (month_start, next_month_start) =
        attendance_month_range(target_month).ok_or(AttendanceHistoryError::InvalidMonth)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(AttendanceHistoryError::Database)?;
    let rows = sqlx::query_as::<
        _,
        (
            i64,
            String,
            String,
            String,
            String,
            i64,
            Option<i64>,
            Option<i64>,
            i64,
            Option<String>,
            Option<f64>,
            i64,
        ),
    >(
        "SELECT attendance.attendance_id, attendance.store_id, stores.name, stores.timezone, attendance.local_date, attendance.clock_in_at, attendance.clock_out_at, attendance.break_minutes, attendance.break_revision, attendance.memo, CAST(attendance.transport_cost AS REAL), attendance.clock_in_qr_used FROM attendance INNER JOIN stores ON stores.store_id = attendance.store_id INNER JOIN staff_store_memberships AS membership ON membership.store_id = attendance.store_id AND membership.staff_id = attendance.staff_id INNER JOIN staff ON staff.staff_id = attendance.staff_id WHERE attendance.staff_id = ? AND staff.status = 'active' AND stores.status = 'active' AND attendance.local_date >= ? AND attendance.local_date < ? ORDER BY attendance.local_date DESC, attendance.store_id, attendance.clock_in_at DESC",
    )
    .bind(staff_id)
    .bind(&month_start)
    .bind(&next_month_start)
    .fetch_all(&mut *transaction)
    .await
    .map_err(AttendanceHistoryError::Database)?;

    let interval_rows = sqlx::query_as::<_, (i64, i64, i64, i64, String)>(
        "SELECT intervals.attendance_id, intervals.ordinal, intervals.start_at, intervals.end_at, stores.timezone FROM attendance_break_intervals AS intervals INNER JOIN attendance ON attendance.attendance_id = intervals.attendance_id INNER JOIN stores ON stores.store_id = attendance.store_id INNER JOIN staff ON staff.staff_id = attendance.staff_id WHERE attendance.staff_id = ? AND staff.status = 'active' AND stores.status = 'active' AND attendance.local_date >= ? AND attendance.local_date < ? ORDER BY intervals.attendance_id, intervals.ordinal",
    )
    .bind(staff_id)
    .bind(&month_start)
    .bind(&next_month_start)
    .fetch_all(&mut *transaction)
    .await
    .map_err(AttendanceHistoryError::Database)?;
    let mut intervals_by_attendance = BTreeMap::<i64, Vec<AttendanceBreakInterval>>::new();
    for (attendance_id, ordinal, start_at, end_at, timezone_name) in interval_rows {
        let timezone = Tz::from_str(&timezone_name)
            .map_err(|_| AttendanceHistoryError::InvalidStoreTimezone)?;
        let start_local_time = local_datetime_for_store(start_at, timezone)
            .ok_or(AttendanceHistoryError::InvalidTimestamp)?;
        let end_local_time = local_datetime_for_store(end_at, timezone)
            .ok_or(AttendanceHistoryError::InvalidTimestamp)?;
        intervals_by_attendance
            .entry(attendance_id)
            .or_default()
            .push(AttendanceBreakInterval {
                ordinal,
                start_at,
                end_at,
                start_local_time,
                end_local_time,
            });
    }

    let mut history = Vec::with_capacity(rows.len());
    for (
        attendance_id,
        store_id,
        store_name,
        timezone_name,
        local_date,
        clock_in_at,
        clock_out_at,
        break_minutes,
        break_revision,
        memo,
        transport_cost,
        qr_used,
    ) in rows
    {
        let timezone = Tz::from_str(&timezone_name)
            .map_err(|_| AttendanceHistoryError::InvalidStoreTimezone)?;
        let clock_in_local_time = local_time_for_store(clock_in_at, timezone)
            .ok_or(AttendanceHistoryError::InvalidTimestamp)?;
        let clock_out_local_time = clock_out_at
            .map(|timestamp| {
                local_time_for_store(timestamp, timezone)
                    .ok_or(AttendanceHistoryError::InvalidTimestamp)
            })
            .transpose()?;
        history.push(AttendanceHistoryRecord {
            attendance_id,
            store_id,
            store_name,
            local_date,
            clock_in_at,
            clock_in_local_time,
            clock_out_at,
            clock_out_local_time,
            break_minutes,
            break_revision,
            break_intervals: intervals_by_attendance
                .remove(&attendance_id)
                .unwrap_or_default(),
            memo,
            transport_cost,
            qr_used: qr_used != 0,
        });
    }

    transaction
        .commit()
        .await
        .map_err(AttendanceHistoryError::Database)?;
    Ok(history)
}

#[derive(sqlx::FromRow)]
struct StaffPayrollEntryRow {
    attendance_id: i64,
    store_id: String,
    store_name: String,
    timezone_name: String,
    local_date: String,
    clock_in_at: i64,
    clock_out_at: i64,
    payroll_snapshot_state: i64,
    hourly_wage: Option<f64>,
    break_minutes: Option<f64>,
    base_pay: Option<i64>,
    night_pay: Option<i64>,
    overtime_pay: Option<i64>,
    total_pay: Option<i64>,
    transport_cost: Option<f64>,
    other_expense_amount: Option<i64>,
    other_expense_memo: Option<String>,
}

pub async fn monthly_payroll_for_staff(
    pool: &SqlitePool,
    staff_id: &str,
    target_month: &str,
) -> Result<StaffPayrollMonth, AttendanceHistoryError> {
    let (month_start, next_month_start) =
        attendance_month_range(target_month).ok_or(AttendanceHistoryError::InvalidMonth)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(AttendanceHistoryError::Database)?;
    let store_locks = sqlx::query_as::<_, StaffPayrollStoreLock>(
        "SELECT stores.store_id, stores.name AS store_name, EXISTS(SELECT 1 FROM payroll_month_locks WHERE payroll_month_locks.store_id = stores.store_id AND payroll_month_locks.target_month = ?) AS is_locked FROM stores INNER JOIN staff_store_memberships AS membership ON membership.store_id = stores.store_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE staff.staff_id = ? AND staff.status = 'active' AND stores.status = 'active' ORDER BY stores.store_id",
    )
    .bind(target_month)
    .bind(staff_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(AttendanceHistoryError::Database)?;
    let mut archive_by_store = BTreeMap::new();
    for store in &store_locks {
        if let Some(archive) = verified_migration_payroll_archive(
            &mut transaction,
            &store.store_id,
            target_month,
            &month_start,
            &next_month_start,
        )
        .await?
        {
            archive_by_store.insert(store.store_id.clone(), archive);
        }
    }
    let rows = sqlx::query_as::<_, StaffPayrollEntryRow>(
        "SELECT attendance.attendance_id AS attendance_id, attendance.store_id AS store_id, stores.name AS store_name, stores.timezone AS timezone_name, attendance.local_date AS local_date, attendance.clock_in_at AS clock_in_at, attendance.clock_out_at AS clock_out_at, CASE WHEN attendance.payroll_wage_id IS NULL AND attendance.payroll_hourly_wage IS NULL AND attendance.payroll_break_minutes IS NULL AND attendance.payroll_base_pay IS NULL AND attendance.payroll_night_pay IS NULL AND attendance.payroll_overtime_pay IS NULL AND attendance.payroll_total_pay IS NULL AND attendance.payroll_settings_snapshot IS NULL THEN 0 WHEN attendance.payroll_wage_id IS NOT NULL AND attendance.payroll_hourly_wage IS NOT NULL AND attendance.payroll_break_minutes IS NOT NULL AND attendance.payroll_base_pay IS NOT NULL AND attendance.payroll_night_pay IS NOT NULL AND attendance.payroll_overtime_pay IS NOT NULL AND attendance.payroll_total_pay IS NOT NULL AND attendance.payroll_settings_snapshot IS NOT NULL THEN 2 ELSE 1 END AS payroll_snapshot_state, CAST(attendance.payroll_hourly_wage AS REAL) AS hourly_wage, CAST(attendance.payroll_break_minutes AS REAL) AS break_minutes, attendance.payroll_base_pay AS base_pay, attendance.payroll_night_pay AS night_pay, attendance.payroll_overtime_pay AS overtime_pay, attendance.payroll_total_pay AS total_pay, CAST(attendance.transport_cost AS REAL) AS transport_cost, daily_other_expenses.amount_yen AS other_expense_amount, daily_other_expenses.memo AS other_expense_memo FROM attendance INNER JOIN stores ON stores.store_id = attendance.store_id INNER JOIN staff_store_memberships AS membership ON membership.store_id = attendance.store_id AND membership.staff_id = attendance.staff_id INNER JOIN staff ON staff.staff_id = attendance.staff_id LEFT JOIN daily_other_expenses ON daily_other_expenses.attendance_id = attendance.attendance_id WHERE attendance.staff_id = ? AND staff.status = 'active' AND stores.status = 'active' AND attendance.clock_out_at IS NOT NULL AND attendance.local_date >= ? AND attendance.local_date < ? ORDER BY attendance.local_date DESC, attendance.store_id, attendance.clock_in_at DESC",
    )
    .bind(staff_id)
    .bind(month_start)
    .bind(next_month_start)
    .fetch_all(&mut *transaction)
    .await
    .map_err(AttendanceHistoryError::Database)?;

    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let StaffPayrollEntryRow {
            attendance_id,
            store_id,
            store_name,
            timezone_name,
            local_date,
            clock_in_at,
            clock_out_at,
            payroll_snapshot_state,
            hourly_wage,
            break_minutes,
            base_pay,
            night_pay,
            overtime_pay,
            total_pay,
            transport_cost,
            other_expense_amount,
            other_expense_memo,
        } = row;
        let archived_source = archive_by_store
            .get(&store_id)
            .and_then(|archive| archive.get(staff_id));
        if payroll_snapshot_state == 1 && archived_source.is_none() {
            return Err(AttendanceHistoryError::InvalidPayrollSnapshot);
        }
        let has_complete_payroll_snapshot = payroll_snapshot_state == 2;

        let timezone = Tz::from_str(&timezone_name)
            .map_err(|_| AttendanceHistoryError::InvalidStoreTimezone)?;
        let clock_in_local_time = local_time_for_store(clock_in_at, timezone)
            .ok_or(AttendanceHistoryError::InvalidTimestamp)?;
        let clock_out_local_time = local_time_for_store(clock_out_at, timezone)
            .ok_or(AttendanceHistoryError::InvalidTimestamp)?;
        let is_locked = store_locks
            .iter()
            .find(|store| store.store_id == store_id)
            .is_some_and(|store| store.is_locked);
        let is_archived_entry = payroll_snapshot_state == 1 && archived_source.is_some();
        entries.push(StaffPayrollEntry {
            attendance_id,
            store_id,
            store_name,
            local_date,
            clock_in_local_time,
            clock_out_local_time,
            status: if is_archived_entry {
                StaffPayrollStatus::Archived
            } else if has_complete_payroll_snapshot {
                StaffPayrollStatus::Calculated
            } else {
                StaffPayrollStatus::Pending
            },
            is_locked,
            hourly_wage,
            break_minutes,
            base_pay,
            night_pay,
            overtime_pay,
            total_pay,
            source_locked: if is_archived_entry {
                archived_source.map(|source| source.source_locked)
            } else {
                None
            },
            transport_cost,
            other_expense_amount,
            other_expense_memo,
        });
    }

    transaction
        .commit()
        .await
        .map_err(AttendanceHistoryError::Database)?;

    Ok(StaffPayrollMonth {
        staff_id: staff_id.to_owned(),
        target_month: target_month.to_owned(),
        store_locks,
        entries,
    })
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StorePayrollSummaryStatus {
    Calculated,
    Pending,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AdminStorePayrollStaffSummary {
    pub staff_id: String,
    pub staff_name: String,
    pub payroll_status: StorePayrollSummaryStatus,
    pub source_locked: Option<bool>,
    pub attendance_count: usize,
    pub pending_count: usize,
    pub worked_minutes: Option<f64>,
    pub night_minutes: Option<f64>,
    pub overtime_minutes: Option<f64>,
    pub payroll_total_yen: Option<i64>,
    pub transport_cost_yen: Option<f64>,
    pub daily_other_expense_yen: i64,
    pub grand_total_yen: Option<f64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AdminStorePayrollTotals {
    pub staff_count: usize,
    pub worked_minutes: Option<f64>,
    pub night_minutes: Option<f64>,
    pub overtime_minutes: Option<f64>,
    pub payroll_total_yen: Option<i64>,
    pub transport_cost_yen: Option<f64>,
    pub daily_other_expense_yen: i64,
    pub store_expense_yen: i64,
    pub grand_total_yen: Option<f64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AdminStorePayrollSummary {
    pub store_id: String,
    pub store_name: String,
    pub target_month: String,
    pub is_locked: bool,
    pub provenance: StorePayrollSummaryProvenance,
    pub staff: Vec<AdminStorePayrollStaffSummary>,
    pub totals: AdminStorePayrollTotals,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StorePayrollSummaryProvenance {
    AttendanceSnapshot,
    MigrationArchive,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AdminStorePayrollCsvRecord {
    pub store_id: String,
    pub store_name: String,
    pub target_month: String,
    pub is_locked: bool,
    pub staff_id: String,
    pub staff_name: String,
    pub local_date: String,
    pub is_calculated: bool,
    pub worked_minutes: Option<f64>,
    pub night_minutes: Option<f64>,
    pub overtime_minutes: Option<f64>,
    pub hourly_wage: Option<f64>,
    pub break_minutes: Option<f64>,
    pub base_pay_yen: Option<i64>,
    pub night_pay_yen: Option<i64>,
    pub overtime_pay_yen: Option<i64>,
    pub total_pay_yen: Option<i64>,
}

#[derive(Debug)]
pub enum StorePayrollSummaryError {
    InvalidStoreId,
    InvalidMonth,
    StoreNotFound,
    InvalidStoreTimezone,
    InvalidLocalDate,
    InvalidPayrollSnapshot,
    PayrollCalculation,
    InvalidTotal,
    Database(sqlx::Error),
}

impl Display for StorePayrollSummaryError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidStoreId => "payroll summary store identifier is invalid",
            Self::InvalidMonth => "payroll summary month is invalid",
            Self::StoreNotFound => "payroll summary store was not found",
            Self::InvalidStoreTimezone => "payroll summary store timezone is invalid",
            Self::InvalidLocalDate => "payroll summary attendance local date is invalid",
            Self::InvalidPayrollSnapshot => "payroll summary contains an invalid payroll snapshot",
            Self::PayrollCalculation => "payroll summary could not calculate shift totals",
            Self::InvalidTotal => "payroll summary total is outside the supported range",
            Self::Database(_) => "payroll summary could not be loaded",
        })
    }
}

impl Error for StorePayrollSummaryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct MigrationPayrollArchiveRow {
    import_run_id: i64,
    staff_id: String,
    total_worked_minutes: i64,
    total_night_minutes: i64,
    total_overtime_minutes: i64,
    total_base_pay: i64,
    total_night_pay: i64,
    total_overtime_pay: i64,
    total_pay: i64,
    source_locked: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct MigrationPayrollAttendanceRow {
    staff_id: String,
    clock_out_at: Option<i64>,
    payroll_wage_id: Option<String>,
    payroll_hourly_wage: Option<f64>,
    payroll_break_minutes: Option<f64>,
    payroll_base_pay: Option<i64>,
    payroll_night_pay: Option<i64>,
    payroll_overtime_pay: Option<i64>,
    payroll_total_pay: Option<i64>,
    payroll_settings_snapshot: Option<String>,
}

#[derive(Debug, Clone)]
struct MigrationPayrollArchiveSummary {
    total_worked_minutes: i64,
    total_night_minutes: i64,
    total_overtime_minutes: i64,
    total_base_pay: i64,
    total_night_pay: i64,
    total_overtime_pay: i64,
    total_pay: i64,
    source_locked: bool,
}

#[derive(Default)]
struct MigrationPayrollAttendancePay {
    base_pay: i64,
    night_pay: i64,
    overtime_pay: i64,
    total_pay: i64,
}

#[derive(Debug)]
enum PayrollArchiveError {
    Invalid,
    Database(sqlx::Error),
}

impl From<PayrollArchiveError> for AttendanceHistoryError {
    fn from(error: PayrollArchiveError) -> Self {
        match error {
            PayrollArchiveError::Invalid => Self::InvalidPayrollSnapshot,
            PayrollArchiveError::Database(error) => Self::Database(error),
        }
    }
}

impl From<PayrollArchiveError> for StorePayrollSummaryError {
    fn from(error: PayrollArchiveError) -> Self {
        match error {
            PayrollArchiveError::Invalid => Self::InvalidPayrollSnapshot,
            PayrollArchiveError::Database(error) => Self::Database(error),
        }
    }
}

fn add_archive_pay(total: &mut i64, value: i64) -> Result<(), PayrollArchiveError> {
    if !(0..=MAX_SAFE_YEN_AMOUNT).contains(&value) {
        return Err(PayrollArchiveError::Invalid);
    }
    *total = total
        .checked_add(value)
        .filter(|sum| *sum <= MAX_SAFE_YEN_AMOUNT)
        .ok_or(PayrollArchiveError::Invalid)?;
    Ok(())
}

fn is_imported_payroll_attendance(row: &MigrationPayrollAttendanceRow) -> bool {
    row.clock_out_at.is_some()
        && row.payroll_wage_id.is_none()
        && row.payroll_hourly_wage.is_none()
        && row.payroll_settings_snapshot.is_none()
        && row.payroll_base_pay.is_some()
        && row.payroll_night_pay.is_some()
        && row.payroll_overtime_pay.is_some()
        && row.payroll_total_pay.is_some()
}

fn is_empty_payroll_snapshot(row: &MigrationPayrollAttendanceRow) -> bool {
    row.payroll_wage_id.is_none()
        && row.payroll_hourly_wage.is_none()
        && row.payroll_break_minutes.is_none()
        && row.payroll_base_pay.is_none()
        && row.payroll_night_pay.is_none()
        && row.payroll_overtime_pay.is_none()
        && row.payroll_total_pay.is_none()
        && row.payroll_settings_snapshot.is_none()
}

fn is_complete_payroll_snapshot(row: &MigrationPayrollAttendanceRow) -> bool {
    row.payroll_wage_id.is_some()
        && row.payroll_hourly_wage.is_some()
        && row.payroll_break_minutes.is_some()
        && row.payroll_base_pay.is_some()
        && row.payroll_night_pay.is_some()
        && row.payroll_overtime_pay.is_some()
        && row.payroll_total_pay.is_some()
        && row.payroll_settings_snapshot.is_some()
}

fn archived_summary_is_zero(summary: &MigrationPayrollArchiveSummary) -> bool {
    summary.total_worked_minutes == 0
        && summary.total_night_minutes == 0
        && summary.total_overtime_minutes == 0
        && summary.total_base_pay == 0
        && summary.total_night_pay == 0
        && summary.total_overtime_pay == 0
        && summary.total_pay == 0
}

async fn verified_migration_payroll_archive(
    connection: &mut SqliteConnection,
    store_id: &str,
    target_month: &str,
    month_start: &str,
    next_month_start: &str,
) -> Result<Option<BTreeMap<String, MigrationPayrollArchiveSummary>>, PayrollArchiveError> {
    let archive_rows = sqlx::query_as::<_, MigrationPayrollArchiveRow>(
        "SELECT summary.import_run_id, summary.staff_id, summary.total_worked_minutes, summary.total_night_minutes, summary.total_overtime_minutes, summary.total_base_pay, summary.total_night_pay, summary.total_overtime_pay, summary.total_pay, summary.source_locked FROM migration_payroll_summaries AS summary INNER JOIN migration_import_runs AS run ON run.import_run_id = summary.import_run_id WHERE run.outcome = 'succeeded' AND summary.store_id = ? AND summary.target_month = ? ORDER BY summary.staff_id",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_all(&mut *connection)
    .await
    .map_err(PayrollArchiveError::Database)?;
    let attendance_rows = sqlx::query_as::<_, MigrationPayrollAttendanceRow>(
        "SELECT staff_id, clock_out_at, payroll_wage_id, CAST(payroll_hourly_wage AS REAL) AS payroll_hourly_wage, CAST(payroll_break_minutes AS REAL) AS payroll_break_minutes, payroll_base_pay, payroll_night_pay, payroll_overtime_pay, payroll_total_pay, payroll_settings_snapshot FROM attendance WHERE store_id = ? AND local_date >= ? AND local_date < ? ORDER BY staff_id, local_date, attendance_id",
    )
    .bind(store_id)
    .bind(month_start)
    .bind(next_month_start)
    .fetch_all(&mut *connection)
    .await
    .map_err(PayrollArchiveError::Database)?;

    if archive_rows.is_empty() {
        if attendance_rows.iter().any(|row| {
            row.clock_out_at.is_some()
                && !is_empty_payroll_snapshot(row)
                && !is_complete_payroll_snapshot(row)
        }) {
            return Err(PayrollArchiveError::Invalid);
        }
        return Ok(None);
    }

    let successful_run_ids = archive_rows
        .iter()
        .map(|row| row.import_run_id)
        .collect::<BTreeSet<_>>();
    if successful_run_ids.len() != 1 {
        return Err(PayrollArchiveError::Invalid);
    }

    let mut summaries = BTreeMap::new();
    for row in archive_rows {
        if !(0..=1).contains(&row.source_locked)
            || !(0..=MAX_SAFE_YEN_AMOUNT).contains(&row.total_worked_minutes)
            || !(0..=MAX_SAFE_YEN_AMOUNT).contains(&row.total_night_minutes)
            || !(0..=MAX_SAFE_YEN_AMOUNT).contains(&row.total_overtime_minutes)
            || !(0..=MAX_SAFE_YEN_AMOUNT).contains(&row.total_base_pay)
            || !(0..=MAX_SAFE_YEN_AMOUNT).contains(&row.total_night_pay)
            || !(0..=MAX_SAFE_YEN_AMOUNT).contains(&row.total_overtime_pay)
            || !(0..=MAX_SAFE_YEN_AMOUNT).contains(&row.total_pay)
        {
            return Err(PayrollArchiveError::Invalid);
        }
        let summary = MigrationPayrollArchiveSummary {
            total_worked_minutes: row.total_worked_minutes,
            total_night_minutes: row.total_night_minutes,
            total_overtime_minutes: row.total_overtime_minutes,
            total_base_pay: row.total_base_pay,
            total_night_pay: row.total_night_pay,
            total_overtime_pay: row.total_overtime_pay,
            total_pay: row.total_pay,
            source_locked: row.source_locked != 0,
        };
        if summaries.insert(row.staff_id, summary).is_some() {
            return Err(PayrollArchiveError::Invalid);
        }
    }

    let mut attendance_pay = BTreeMap::<String, MigrationPayrollAttendancePay>::new();
    for row in attendance_rows {
        if row.clock_out_at.is_none() && is_empty_payroll_snapshot(&row) {
            continue;
        }
        if row.clock_out_at.is_some() && is_complete_payroll_snapshot(&row) {
            continue;
        }
        if !is_imported_payroll_attendance(&row) {
            return Err(PayrollArchiveError::Invalid);
        }
        let totals = attendance_pay.entry(row.staff_id).or_default();
        add_archive_pay(
            &mut totals.base_pay,
            row.payroll_base_pay.ok_or(PayrollArchiveError::Invalid)?,
        )?;
        add_archive_pay(
            &mut totals.night_pay,
            row.payroll_night_pay.ok_or(PayrollArchiveError::Invalid)?,
        )?;
        add_archive_pay(
            &mut totals.overtime_pay,
            row.payroll_overtime_pay
                .ok_or(PayrollArchiveError::Invalid)?,
        )?;
        add_archive_pay(
            &mut totals.total_pay,
            row.payroll_total_pay.ok_or(PayrollArchiveError::Invalid)?,
        )?;
    }

    for (staff_id, summary) in &summaries {
        match attendance_pay.remove(staff_id) {
            Some(totals)
                if totals.base_pay == summary.total_base_pay
                    && totals.night_pay == summary.total_night_pay
                    && totals.overtime_pay == summary.total_overtime_pay
                    && totals.total_pay == summary.total_pay => {}
            None if archived_summary_is_zero(summary) => {}
            _ => return Err(PayrollArchiveError::Invalid),
        }
    }
    if !attendance_pay.is_empty() {
        return Err(PayrollArchiveError::Invalid);
    }
    Ok(Some(summaries))
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PayrollMonthLockResult {
    pub store_id: String,
    pub target_month: String,
    pub is_locked: bool,
}

#[derive(Debug)]
pub enum PayrollMonthLockError {
    InvalidStoreId,
    InvalidMonth,
    InvalidReason,
    StoreNotFound,
    AlreadyLocked,
    NotLocked,
    PendingPayroll,
    Database(sqlx::Error),
}

impl Display for PayrollMonthLockError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidStoreId => "payroll lock store identifier is invalid",
            Self::InvalidMonth => "payroll lock month is invalid",
            Self::InvalidReason => {
                "payroll unlock reason must be valid nonblank text up to 500 characters"
            }
            Self::StoreNotFound => "payroll lock store was not found",
            Self::AlreadyLocked => "payroll month is already locked",
            Self::NotLocked => "payroll month is not locked",
            Self::PendingPayroll => "payroll month has open or uncalculated attendance",
            Self::Database(_) => "payroll month lock could not be changed",
        })
    }
}

impl Error for PayrollMonthLockError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

pub fn validate_payroll_unlock_reason(reason: &str) -> Result<String, PayrollMonthLockError> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 || reason.chars().any(char::is_control) {
        return Err(PayrollMonthLockError::InvalidReason);
    }
    Ok(reason.to_owned())
}

pub async fn lock_store_payroll_month(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    target_month: &str,
) -> Result<PayrollMonthLockResult, PayrollMonthLockError> {
    validate_store_id(store_id).map_err(|_| PayrollMonthLockError::InvalidStoreId)?;
    let (month_start, next_month_start) =
        attendance_month_range(target_month).ok_or(PayrollMonthLockError::InvalidMonth)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(PayrollMonthLockError::Database)?;
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(store_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(PayrollMonthLockError::Database)?;
    if !store_exists {
        return Err(PayrollMonthLockError::StoreNotFound);
    }
    let is_locked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM payroll_month_locks WHERE store_id = ? AND target_month = ?)",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_one(&mut *transaction)
    .await
    .map_err(PayrollMonthLockError::Database)?;
    if is_locked {
        return Err(PayrollMonthLockError::AlreadyLocked);
    }
    let pending_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM attendance WHERE store_id = ? AND local_date >= ? AND local_date < ? AND (clock_out_at IS NULL OR payroll_wage_id IS NULL OR payroll_hourly_wage IS NULL OR payroll_break_minutes IS NULL OR payroll_base_pay IS NULL OR payroll_night_pay IS NULL OR payroll_overtime_pay IS NULL OR payroll_total_pay IS NULL OR payroll_settings_snapshot IS NULL)",
    )
    .bind(store_id)
    .bind(&month_start)
    .bind(&next_month_start)
    .fetch_one(&mut *transaction)
    .await
    .map_err(PayrollMonthLockError::Database)?;
    if pending_count != 0 {
        return Err(PayrollMonthLockError::PendingPayroll);
    }
    let locked_at: i64 = sqlx::query_scalar(
        "INSERT INTO payroll_month_locks (store_id, target_month, locked_by) VALUES (?, ?, ?) RETURNING locked_at",
    )
    .bind(store_id)
    .bind(target_month)
    .bind(actor_staff_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(PayrollMonthLockError::Database)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'payroll.month_lock', 'payroll_month', ?, ?, ?, '{\"isLocked\":false}', ?)",
    )
    .bind(actor_staff_id)
    .bind(format!("{store_id}/{target_month}"))
    .bind(store_id)
    .bind(target_month)
    .bind(serde_json::json!({ "isLocked": true, "lockedBy": actor_staff_id, "lockedAt": locked_at }).to_string())
    .execute(&mut *transaction)
    .await
    .map_err(PayrollMonthLockError::Database)?;
    transaction
        .commit()
        .await
        .map_err(PayrollMonthLockError::Database)?;
    Ok(PayrollMonthLockResult {
        store_id: store_id.to_owned(),
        target_month: target_month.to_owned(),
        is_locked: true,
    })
}

pub async fn unlock_store_payroll_month(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    target_month: &str,
    reason: &str,
) -> Result<PayrollMonthLockResult, PayrollMonthLockError> {
    validate_store_id(store_id).map_err(|_| PayrollMonthLockError::InvalidStoreId)?;
    attendance_month_range(target_month).ok_or(PayrollMonthLockError::InvalidMonth)?;
    let reason = validate_payroll_unlock_reason(reason)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(PayrollMonthLockError::Database)?;
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(store_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(PayrollMonthLockError::Database)?;
    if !store_exists {
        return Err(PayrollMonthLockError::StoreNotFound);
    }
    let before = sqlx::query_as::<_, (i64, String)>(
        "SELECT locked_at, locked_by FROM payroll_month_locks WHERE store_id = ? AND target_month = ?",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(PayrollMonthLockError::Database)?
    .ok_or(PayrollMonthLockError::NotLocked)?;
    let deleted = sqlx::query(
        "DELETE FROM payroll_month_locks WHERE store_id = ? AND target_month = ? AND locked_at = ? AND locked_by = ?",
    )
    .bind(store_id)
    .bind(target_month)
    .bind(before.0)
    .bind(&before.1)
    .execute(&mut *transaction)
    .await
    .map_err(PayrollMonthLockError::Database)?;
    if deleted.rows_affected() != 1 {
        return Err(PayrollMonthLockError::NotLocked);
    }
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, target_month, before_json, after_json, reason) VALUES ('A' || lower(hex(randomblob(16))), ?, 'payroll.month_unlock', 'payroll_month', ?, ?, ?, ?, '{\"isLocked\":false}', ?)",
    )
    .bind(actor_staff_id)
    .bind(format!("{store_id}/{target_month}"))
    .bind(store_id)
    .bind(target_month)
    .bind(serde_json::json!({ "isLocked": true, "lockedBy": before.1, "lockedAt": before.0 }).to_string())
    .bind(reason)
    .execute(&mut *transaction)
    .await
    .map_err(PayrollMonthLockError::Database)?;
    transaction
        .commit()
        .await
        .map_err(PayrollMonthLockError::Database)?;
    Ok(PayrollMonthLockResult {
        store_id: store_id.to_owned(),
        target_month: target_month.to_owned(),
        is_locked: false,
    })
}

/// Aggregates the visible staff rows using the same optional-value rules as
/// the API: a pending payroll or unknown transport value keeps the total null.
pub fn aggregate_store_payroll_totals(
    staff: &[AdminStorePayrollStaffSummary],
    store_expense_yen: i64,
) -> Result<AdminStorePayrollTotals, StorePayrollSummaryError> {
    if !(0..=MAX_SAFE_YEN_AMOUNT).contains(&store_expense_yen) {
        return Err(StorePayrollSummaryError::InvalidTotal);
    }
    let worked_minutes =
        checked_optional_f64_sum(staff.iter().map(|person| person.worked_minutes))?;
    let night_minutes = checked_optional_f64_sum(staff.iter().map(|person| person.night_minutes))?;
    let overtime_minutes =
        checked_optional_f64_sum(staff.iter().map(|person| person.overtime_minutes))?;
    let payroll_total_yen =
        checked_optional_i64_sum(staff.iter().map(|person| person.payroll_total_yen))?;
    let transport_cost_yen =
        checked_optional_f64_sum(staff.iter().map(|person| person.transport_cost_yen))?;
    let daily_other_expense_yen =
        checked_i64_sum(staff.iter().map(|person| person.daily_other_expense_yen))?;
    let grand_total_yen = match (payroll_total_yen, transport_cost_yen) {
        (Some(payroll), Some(transport)) => Some(checked_f64_sum([
            payroll as f64,
            transport,
            daily_other_expense_yen as f64,
            store_expense_yen as f64,
        ])?),
        _ => None,
    };
    Ok(AdminStorePayrollTotals {
        staff_count: staff.len(),
        worked_minutes,
        night_minutes,
        overtime_minutes,
        payroll_total_yen,
        transport_cost_yen,
        daily_other_expense_yen,
        store_expense_yen,
        grand_total_yen,
    })
}

fn checked_i64_sum(values: impl IntoIterator<Item = i64>) -> Result<i64, StorePayrollSummaryError> {
    values.into_iter().try_fold(0_i64, |total, value| {
        if value < 0 {
            return Err(StorePayrollSummaryError::InvalidTotal);
        }
        total
            .checked_add(value)
            .filter(|sum| *sum <= MAX_SAFE_YEN_AMOUNT)
            .ok_or(StorePayrollSummaryError::InvalidTotal)
    })
}

fn checked_optional_i64_sum(
    values: impl IntoIterator<Item = Option<i64>>,
) -> Result<Option<i64>, StorePayrollSummaryError> {
    let mut total = 0_i64;
    let mut complete = true;
    for value in values {
        match value {
            Some(value) if (0..=MAX_SAFE_YEN_AMOUNT).contains(&value) => {
                total = total
                    .checked_add(value)
                    .filter(|sum| *sum <= MAX_SAFE_YEN_AMOUNT)
                    .ok_or(StorePayrollSummaryError::InvalidTotal)?;
            }
            Some(_) => return Err(StorePayrollSummaryError::InvalidTotal),
            None => complete = false,
        }
    }
    Ok(complete.then_some(total))
}

fn checked_f64_sum(values: impl IntoIterator<Item = f64>) -> Result<f64, StorePayrollSummaryError> {
    values.into_iter().try_fold(0.0_f64, |total, value| {
        if !value.is_finite() || value < 0.0 || value > MAX_SAFE_YEN_AMOUNT as f64 {
            return Err(StorePayrollSummaryError::InvalidTotal);
        }
        let sum = total + value;
        if !sum.is_finite() || sum > MAX_SAFE_YEN_AMOUNT as f64 {
            return Err(StorePayrollSummaryError::InvalidTotal);
        }
        Ok(sum)
    })
}

fn checked_optional_f64_sum(
    values: impl IntoIterator<Item = Option<f64>>,
) -> Result<Option<f64>, StorePayrollSummaryError> {
    let mut total = 0.0_f64;
    let mut complete = true;
    for value in values {
        match value {
            Some(value) => total = checked_f64_sum([total, value])?,
            None => complete = false,
        }
    }
    Ok(complete.then_some(total))
}

#[derive(sqlx::FromRow)]
struct StorePayrollSummaryRow {
    staff_id: String,
    staff_name: String,
    attendance_id: Option<i64>,
    clock_in_at: Option<i64>,
    clock_out_at: Option<i64>,
    overtime_minutes_override: Option<f64>,
    payroll_snapshot_state: Option<i64>,
    hourly_wage: Option<f64>,
    payroll_break_minutes: Option<f64>,
    base_pay: Option<i64>,
    night_pay: Option<i64>,
    overtime_pay: Option<i64>,
    total_pay: Option<i64>,
    payroll_settings_snapshot: Option<String>,
    transport_cost: Option<f64>,
    other_expense_amount: Option<i64>,
}

#[derive(Default)]
struct StorePayrollSummaryAccumulator {
    staff_id: String,
    staff_name: String,
    source_locked: Option<bool>,
    attendance_count: usize,
    pending_count: usize,
    worked_minutes: f64,
    night_minutes: f64,
    overtime_minutes: f64,
    payroll_total_yen: i64,
    has_complete_transport: bool,
    transport_cost_yen: f64,
    daily_other_expense_yen: i64,
}

pub async fn admin_store_month_payroll_summary(
    pool: &SqlitePool,
    store_id: &str,
    target_month: &str,
) -> Result<AdminStorePayrollSummary, StorePayrollSummaryError> {
    validate_store_id(store_id).map_err(|_| StorePayrollSummaryError::InvalidStoreId)?;
    let (month_start, next_month_start) =
        attendance_month_range(target_month).ok_or(StorePayrollSummaryError::InvalidMonth)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(StorePayrollSummaryError::Database)?;
    let (store_name, timezone_name) = sqlx::query_as::<_, (String, String)>(
        "SELECT name, timezone FROM stores WHERE store_id = ?",
    )
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(StorePayrollSummaryError::Database)?
    .ok_or(StorePayrollSummaryError::StoreNotFound)?;
    let timezone =
        Tz::from_str(&timezone_name).map_err(|_| StorePayrollSummaryError::InvalidStoreTimezone)?;
    let is_locked: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM payroll_month_locks WHERE store_id = ? AND target_month = ?)",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StorePayrollSummaryError::Database)?;
    let store_expense_yen: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(amount_yen), 0) FROM store_expenses WHERE store_id = ? AND target_month = ?",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StorePayrollSummaryError::Database)?;
    if !(0..=MAX_SAFE_YEN_AMOUNT).contains(&store_expense_yen) {
        return Err(StorePayrollSummaryError::InvalidTotal);
    }

    let migration_archive = verified_migration_payroll_archive(
        &mut transaction,
        store_id,
        target_month,
        &month_start,
        &next_month_start,
    )
    .await?;

    let rows = sqlx::query_as::<_, StorePayrollSummaryRow>(
        "SELECT staff.staff_id, staff.name AS staff_name, attendance.attendance_id, attendance.clock_in_at, attendance.clock_out_at, CAST(attendance.overtime_minutes_override AS REAL) AS overtime_minutes_override, CASE WHEN attendance.attendance_id IS NULL THEN NULL WHEN attendance.payroll_wage_id IS NULL AND attendance.payroll_hourly_wage IS NULL AND attendance.payroll_break_minutes IS NULL AND attendance.payroll_base_pay IS NULL AND attendance.payroll_night_pay IS NULL AND attendance.payroll_overtime_pay IS NULL AND attendance.payroll_total_pay IS NULL AND attendance.payroll_settings_snapshot IS NULL THEN 0 WHEN attendance.payroll_wage_id IS NOT NULL AND attendance.payroll_hourly_wage IS NOT NULL AND attendance.payroll_break_minutes IS NOT NULL AND attendance.payroll_base_pay IS NOT NULL AND attendance.payroll_night_pay IS NOT NULL AND attendance.payroll_overtime_pay IS NOT NULL AND attendance.payroll_total_pay IS NOT NULL AND attendance.payroll_settings_snapshot IS NOT NULL THEN 2 ELSE 1 END AS payroll_snapshot_state, CAST(attendance.payroll_hourly_wage AS REAL) AS hourly_wage, CAST(attendance.payroll_break_minutes AS REAL) AS payroll_break_minutes, attendance.payroll_base_pay AS base_pay, attendance.payroll_night_pay AS night_pay, attendance.payroll_overtime_pay AS overtime_pay, attendance.payroll_total_pay AS total_pay, attendance.payroll_settings_snapshot, CAST(attendance.transport_cost AS REAL) AS transport_cost, daily_other_expenses.amount_yen AS other_expense_amount FROM stores INNER JOIN staff ON 1 = 1 LEFT JOIN staff_store_memberships AS membership ON membership.store_id = stores.store_id AND membership.staff_id = staff.staff_id LEFT JOIN attendance ON attendance.store_id = stores.store_id AND attendance.staff_id = staff.staff_id AND attendance.local_date >= ? AND attendance.local_date < ? LEFT JOIN daily_other_expenses ON daily_other_expenses.attendance_id = attendance.attendance_id WHERE stores.store_id = ? AND (membership.staff_id IS NOT NULL OR EXISTS (SELECT 1 FROM attendance AS historical WHERE historical.store_id = stores.store_id AND historical.staff_id = staff.staff_id AND historical.local_date >= ? AND historical.local_date < ?) OR EXISTS (SELECT 1 FROM migration_payroll_summaries AS archived INNER JOIN migration_import_runs AS run ON run.import_run_id = archived.import_run_id WHERE archived.store_id = stores.store_id AND archived.staff_id = staff.staff_id AND archived.target_month = ? AND run.outcome = 'succeeded')) ORDER BY staff.name, staff.staff_id, attendance.local_date, attendance.attendance_id",
    )
    .bind(&month_start)
    .bind(&next_month_start)
    .bind(store_id)
    .bind(&month_start)
    .bind(&next_month_start)
    .bind(target_month)
    .fetch_all(&mut *transaction)
    .await
    .map_err(StorePayrollSummaryError::Database)?;

    let mut accumulators = BTreeMap::<String, StorePayrollSummaryAccumulator>::new();
    for row in rows {
        let archived_source = migration_archive
            .as_ref()
            .and_then(|archive| archive.get(&row.staff_id));
        if migration_archive.is_some() && archived_source.is_none() {
            continue;
        }
        let accumulator = accumulators.entry(row.staff_id.clone()).or_insert_with(|| {
            StorePayrollSummaryAccumulator {
                staff_id: row.staff_id.clone(),
                staff_name: row.staff_name.clone(),
                has_complete_transport: true,
                ..StorePayrollSummaryAccumulator::default()
            }
        });
        let Some(_attendance_id) = row.attendance_id else {
            continue;
        };
        let snapshot_state = row
            .payroll_snapshot_state
            .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?;
        if migration_archive.is_some()
            && archived_source.is_some()
            && row.clock_out_at.is_none()
            && snapshot_state == 0
        {
            continue;
        }
        accumulator.attendance_count = accumulator
            .attendance_count
            .checked_add(1)
            .ok_or(StorePayrollSummaryError::InvalidTotal)?;
        if let Some(amount) = row.other_expense_amount {
            accumulator.daily_other_expense_yen =
                checked_i64_sum([accumulator.daily_other_expense_yen, amount])?;
        }

        if archived_source.is_some() && snapshot_state == 1 && row.clock_out_at.is_some() {
            // The verified archive below owns this historical row's saved pay.
        } else if migration_archive.is_some() {
            if snapshot_state != 2 || row.clock_out_at.is_none() {
                return Err(StorePayrollSummaryError::InvalidPayrollSnapshot);
            }
            let clock_out_at = row
                .clock_out_at
                .ok_or(StorePayrollSummaryError::PayrollCalculation)?;
            let clock_in_at = row
                .clock_in_at
                .ok_or(StorePayrollSummaryError::PayrollCalculation)?;
            let hourly_wage = row
                .hourly_wage
                .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?;
            let break_minutes = row
                .payroll_break_minutes
                .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?;
            let settings = serde_json::from_str::<PayrollSettings>(
                row.payroll_settings_snapshot
                    .as_deref()
                    .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?,
            )
            .map_err(|_| StorePayrollSummaryError::InvalidPayrollSnapshot)?;
            let duration_seconds = clock_out_at
                .checked_sub(clock_in_at)
                .filter(|seconds| *seconds > 0)
                .ok_or(StorePayrollSummaryError::PayrollCalculation)?;
            let bound_minutes = duration_seconds as f64 / 60.0;
            let night_minutes =
                attendance_night_minutes(clock_in_at, clock_out_at, timezone, &settings)
                    .map_err(|_| StorePayrollSummaryError::PayrollCalculation)?;
            let calculated = calc_shift_pay_from_minutes(
                bound_minutes,
                night_minutes,
                break_minutes,
                hourly_wage,
                row.overtime_minutes_override,
                &settings,
            )
            .map_err(|_| StorePayrollSummaryError::PayrollCalculation)?;
            if Some(calculated.base_pay) != row.base_pay
                || Some(calculated.night_pay) != row.night_pay
                || Some(calculated.overtime_pay) != row.overtime_pay
                || Some(calculated.total_pay) != row.total_pay
            {
                return Err(StorePayrollSummaryError::InvalidPayrollSnapshot);
            }
            accumulator.worked_minutes =
                checked_f64_sum([accumulator.worked_minutes, calculated.worked_minutes])?;
            accumulator.night_minutes =
                checked_f64_sum([accumulator.night_minutes, calculated.night_minutes])?;
            accumulator.overtime_minutes =
                checked_f64_sum([accumulator.overtime_minutes, calculated.overtime_minutes])?;
            accumulator.payroll_total_yen = checked_i64_sum([
                accumulator.payroll_total_yen,
                row.total_pay
                    .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?,
            ])?;
        } else {
            if snapshot_state == 1 {
                return Err(StorePayrollSummaryError::InvalidPayrollSnapshot);
            }
            let Some(clock_out_at) = row.clock_out_at else {
                if snapshot_state != 0 {
                    return Err(StorePayrollSummaryError::InvalidPayrollSnapshot);
                }
                accumulator.pending_count = accumulator
                    .pending_count
                    .checked_add(1)
                    .ok_or(StorePayrollSummaryError::InvalidTotal)?;
                accumulator.has_complete_transport = false;
                continue;
            };
            let clock_in_at = row
                .clock_in_at
                .ok_or(StorePayrollSummaryError::PayrollCalculation)?;

            match snapshot_state {
                0 => {
                    accumulator.pending_count = accumulator
                        .pending_count
                        .checked_add(1)
                        .ok_or(StorePayrollSummaryError::InvalidTotal)?;
                }
                2 => {
                    let hourly_wage = row
                        .hourly_wage
                        .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?;
                    let break_minutes = row
                        .payroll_break_minutes
                        .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?;
                    let settings = serde_json::from_str::<PayrollSettings>(
                        row.payroll_settings_snapshot
                            .as_deref()
                            .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?,
                    )
                    .map_err(|_| StorePayrollSummaryError::InvalidPayrollSnapshot)?;
                    let duration_seconds = clock_out_at
                        .checked_sub(clock_in_at)
                        .filter(|seconds| *seconds > 0)
                        .ok_or(StorePayrollSummaryError::PayrollCalculation)?;
                    let bound_minutes = duration_seconds as f64 / 60.0;
                    let night_minutes =
                        attendance_night_minutes(clock_in_at, clock_out_at, timezone, &settings)
                            .map_err(|_| StorePayrollSummaryError::PayrollCalculation)?;
                    let calculated = calc_shift_pay_from_minutes(
                        bound_minutes,
                        night_minutes,
                        break_minutes,
                        hourly_wage,
                        row.overtime_minutes_override,
                        &settings,
                    )
                    .map_err(|_| StorePayrollSummaryError::PayrollCalculation)?;
                    if Some(calculated.base_pay) != row.base_pay
                        || Some(calculated.night_pay) != row.night_pay
                        || Some(calculated.overtime_pay) != row.overtime_pay
                        || Some(calculated.total_pay) != row.total_pay
                    {
                        return Err(StorePayrollSummaryError::InvalidPayrollSnapshot);
                    }
                    accumulator.worked_minutes =
                        checked_f64_sum([accumulator.worked_minutes, calculated.worked_minutes])?;
                    accumulator.night_minutes =
                        checked_f64_sum([accumulator.night_minutes, calculated.night_minutes])?;
                    accumulator.overtime_minutes = checked_f64_sum([
                        accumulator.overtime_minutes,
                        calculated.overtime_minutes,
                    ])?;
                    accumulator.payroll_total_yen = checked_i64_sum([
                        accumulator.payroll_total_yen,
                        row.total_pay
                            .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?,
                    ])?;
                }
                _ => return Err(StorePayrollSummaryError::InvalidPayrollSnapshot),
            }
        }

        match row.transport_cost {
            Some(amount) => {
                accumulator.transport_cost_yen =
                    checked_f64_sum([accumulator.transport_cost_yen, amount])?;
            }
            None => accumulator.has_complete_transport = false,
        }
    }

    if let Some(archive) = &migration_archive {
        for (staff_id, summary) in archive {
            let accumulator = accumulators
                .get_mut(staff_id)
                .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?;
            if accumulator.pending_count != 0 {
                return Err(StorePayrollSummaryError::InvalidPayrollSnapshot);
            }
            accumulator.worked_minutes = checked_f64_sum([
                accumulator.worked_minutes,
                summary.total_worked_minutes as f64,
            ])?;
            accumulator.night_minutes = checked_f64_sum([
                accumulator.night_minutes,
                summary.total_night_minutes as f64,
            ])?;
            accumulator.overtime_minutes = checked_f64_sum([
                accumulator.overtime_minutes,
                summary.total_overtime_minutes as f64,
            ])?;
            accumulator.payroll_total_yen =
                checked_i64_sum([accumulator.payroll_total_yen, summary.total_pay])?;
            accumulator.source_locked = Some(summary.source_locked);
        }
    }

    let mut staff = Vec::with_capacity(accumulators.len());
    for accumulator in accumulators.into_values() {
        let calculated = accumulator.pending_count == 0;
        let transport_cost_yen = accumulator
            .has_complete_transport
            .then_some(accumulator.transport_cost_yen);
        let payroll_total_yen = calculated.then_some(accumulator.payroll_total_yen);
        let worked_minutes = calculated.then_some(accumulator.worked_minutes);
        let night_minutes = calculated.then_some(accumulator.night_minutes);
        let overtime_minutes = calculated.then_some(accumulator.overtime_minutes);
        let grand_total_yen = match (payroll_total_yen, transport_cost_yen) {
            (Some(payroll), Some(transport)) => Some(checked_f64_sum([
                payroll as f64,
                transport,
                accumulator.daily_other_expense_yen as f64,
            ])?),
            _ => None,
        };
        staff.push(AdminStorePayrollStaffSummary {
            staff_id: accumulator.staff_id,
            staff_name: accumulator.staff_name,
            payroll_status: if calculated {
                StorePayrollSummaryStatus::Calculated
            } else {
                StorePayrollSummaryStatus::Pending
            },
            source_locked: accumulator.source_locked,
            attendance_count: accumulator.attendance_count,
            pending_count: accumulator.pending_count,
            worked_minutes,
            night_minutes,
            overtime_minutes,
            payroll_total_yen,
            transport_cost_yen,
            daily_other_expense_yen: accumulator.daily_other_expense_yen,
            grand_total_yen,
        });
    }
    staff.sort_by(|left, right| {
        left.staff_name
            .cmp(&right.staff_name)
            .then_with(|| left.staff_id.cmp(&right.staff_id))
    });
    let totals = aggregate_store_payroll_totals(&staff, store_expense_yen)?;
    transaction
        .commit()
        .await
        .map_err(StorePayrollSummaryError::Database)?;
    Ok(AdminStorePayrollSummary {
        store_id: store_id.to_owned(),
        store_name,
        target_month: target_month.to_owned(),
        is_locked: is_locked != 0,
        provenance: if migration_archive.is_some() {
            StorePayrollSummaryProvenance::MigrationArchive
        } else {
            StorePayrollSummaryProvenance::AttendanceSnapshot
        },
        staff,
        totals,
    })
}

#[derive(sqlx::FromRow)]
struct StorePayrollCsvSource {
    staff_id: String,
    staff_name: String,
    local_date: String,
    clock_in_at: i64,
    clock_out_at: Option<i64>,
    overtime_minutes_override: Option<f64>,
    payroll_snapshot_state: i64,
    hourly_wage: Option<f64>,
    break_minutes: Option<f64>,
    base_pay_yen: Option<i64>,
    night_pay_yen: Option<i64>,
    overtime_pay_yen: Option<i64>,
    total_pay_yen: Option<i64>,
    payroll_settings_snapshot: Option<String>,
}

/// Loads validated payroll detail rows for a single store-local month.
/// Payroll amounts are left absent whenever a row has not been calculated.
pub async fn admin_store_month_payroll_csv(
    pool: &SqlitePool,
    store_id: &str,
    target_month: &str,
) -> Result<Vec<AdminStorePayrollCsvRecord>, StorePayrollSummaryError> {
    validate_store_id(store_id).map_err(|_| StorePayrollSummaryError::InvalidStoreId)?;
    let (month_start, next_month_start) =
        attendance_month_range(target_month).ok_or(StorePayrollSummaryError::InvalidMonth)?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(StorePayrollSummaryError::Database)?;
    let (store_name, timezone_name) = sqlx::query_as::<_, (String, String)>(
        "SELECT name, timezone FROM stores WHERE store_id = ?",
    )
    .bind(store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(StorePayrollSummaryError::Database)?
    .ok_or(StorePayrollSummaryError::StoreNotFound)?;
    let timezone =
        Tz::from_str(&timezone_name).map_err(|_| StorePayrollSummaryError::InvalidStoreTimezone)?;
    let is_locked: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM payroll_month_locks WHERE store_id = ? AND target_month = ?)",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StorePayrollSummaryError::Database)?;
    let rows = sqlx::query_as::<_, StorePayrollCsvSource>(
        "SELECT attendance.staff_id, staff.name AS staff_name, attendance.local_date, attendance.clock_in_at, attendance.clock_out_at, CAST(attendance.overtime_minutes_override AS REAL) AS overtime_minutes_override, CASE WHEN attendance.payroll_wage_id IS NULL AND attendance.payroll_hourly_wage IS NULL AND attendance.payroll_break_minutes IS NULL AND attendance.payroll_base_pay IS NULL AND attendance.payroll_night_pay IS NULL AND attendance.payroll_overtime_pay IS NULL AND attendance.payroll_total_pay IS NULL AND attendance.payroll_settings_snapshot IS NULL THEN 0 WHEN attendance.payroll_wage_id IS NOT NULL AND attendance.payroll_hourly_wage IS NOT NULL AND attendance.payroll_break_minutes IS NOT NULL AND attendance.payroll_base_pay IS NOT NULL AND attendance.payroll_night_pay IS NOT NULL AND attendance.payroll_overtime_pay IS NOT NULL AND attendance.payroll_total_pay IS NOT NULL AND attendance.payroll_settings_snapshot IS NOT NULL THEN 2 ELSE 1 END AS payroll_snapshot_state, CAST(attendance.payroll_hourly_wage AS REAL) AS hourly_wage, CAST(attendance.payroll_break_minutes AS REAL) AS break_minutes, attendance.payroll_base_pay AS base_pay_yen, attendance.payroll_night_pay AS night_pay_yen, attendance.payroll_overtime_pay AS overtime_pay_yen, attendance.payroll_total_pay AS total_pay_yen, attendance.payroll_settings_snapshot FROM attendance INNER JOIN staff ON staff.staff_id = attendance.staff_id WHERE attendance.store_id = ? AND attendance.local_date >= ? AND attendance.local_date < ? ORDER BY attendance.local_date, staff.name, attendance.staff_id, attendance.attendance_id",
    )
    .bind(store_id)
    .bind(&month_start)
    .bind(&next_month_start)
    .fetch_all(&mut *transaction)
    .await
    .map_err(StorePayrollSummaryError::Database)?;

    let mut records = Vec::with_capacity(rows.len());
    for row in rows {
        let parsed_date = NaiveDate::parse_from_str(&row.local_date, "%Y-%m-%d")
            .map_err(|_| StorePayrollSummaryError::InvalidLocalDate)?;
        if parsed_date.format("%Y-%m-%d").to_string() != row.local_date
            || parsed_date.format("%Y-%m").to_string() != target_month
        {
            return Err(StorePayrollSummaryError::InvalidLocalDate);
        }
        if row.payroll_snapshot_state == 1 {
            return Err(StorePayrollSummaryError::InvalidPayrollSnapshot);
        }
        let payroll = match row.clock_out_at {
            None if row.payroll_snapshot_state == 0 => None,
            None => return Err(StorePayrollSummaryError::InvalidPayrollSnapshot),
            Some(_) if row.payroll_snapshot_state == 0 => None,
            Some(clock_out_at) if row.payroll_snapshot_state == 2 => {
                let hourly_wage = row
                    .hourly_wage
                    .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?;
                let break_minutes = row
                    .break_minutes
                    .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?;
                let settings = serde_json::from_str::<PayrollSettings>(
                    row.payroll_settings_snapshot
                        .as_deref()
                        .ok_or(StorePayrollSummaryError::InvalidPayrollSnapshot)?,
                )
                .map_err(|_| StorePayrollSummaryError::InvalidPayrollSnapshot)?;
                let duration_seconds = clock_out_at
                    .checked_sub(row.clock_in_at)
                    .filter(|seconds| *seconds > 0)
                    .ok_or(StorePayrollSummaryError::PayrollCalculation)?;
                let duration_minutes = duration_seconds as f64 / 60.0;
                let night_minutes =
                    attendance_night_minutes(row.clock_in_at, clock_out_at, timezone, &settings)
                        .map_err(|_| StorePayrollSummaryError::PayrollCalculation)?;
                let calculated = calc_shift_pay_from_minutes(
                    duration_minutes,
                    night_minutes,
                    break_minutes,
                    hourly_wage,
                    row.overtime_minutes_override,
                    &settings,
                )
                .map_err(|_| StorePayrollSummaryError::PayrollCalculation)?;
                if Some(calculated.base_pay) != row.base_pay_yen
                    || Some(calculated.night_pay) != row.night_pay_yen
                    || Some(calculated.overtime_pay) != row.overtime_pay_yen
                    || Some(calculated.total_pay) != row.total_pay_yen
                {
                    return Err(StorePayrollSummaryError::InvalidPayrollSnapshot);
                }
                Some((calculated, hourly_wage, break_minutes))
            }
            Some(_) => return Err(StorePayrollSummaryError::InvalidPayrollSnapshot),
        };
        let is_calculated = payroll.is_some();
        let (
            worked_minutes,
            night_minutes,
            overtime_minutes,
            hourly_wage,
            break_minutes,
            base_pay_yen,
            night_pay_yen,
            overtime_pay_yen,
            total_pay_yen,
        ) = match payroll {
            Some((calculated, hourly_wage, break_minutes)) => (
                Some(calculated.worked_minutes),
                Some(calculated.night_minutes),
                Some(calculated.overtime_minutes),
                Some(hourly_wage),
                Some(break_minutes),
                row.base_pay_yen,
                row.night_pay_yen,
                row.overtime_pay_yen,
                row.total_pay_yen,
            ),
            None => (None, None, None, None, None, None, None, None, None),
        };
        records.push(AdminStorePayrollCsvRecord {
            store_id: store_id.to_owned(),
            store_name: store_name.clone(),
            target_month: target_month.to_owned(),
            is_locked: is_locked != 0,
            staff_id: row.staff_id,
            staff_name: row.staff_name,
            local_date: row.local_date,
            is_calculated,
            worked_minutes,
            night_minutes,
            overtime_minutes,
            hourly_wage,
            break_minutes,
            base_pay_yen,
            night_pay_yen,
            overtime_pay_yen,
            total_pay_yen,
        });
    }
    transaction
        .commit()
        .await
        .map_err(StorePayrollSummaryError::Database)?;
    Ok(records)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PayrollRecomputeResult {
    pub store_id: String,
    pub target_month: String,
    pub recomputed_count: usize,
}

#[derive(Debug)]
pub enum PayrollRecomputeError {
    InvalidStoreId,
    InvalidMonth,
    StoreUnavailable,
    LockedMonth,
    NoEffectiveWage,
    AmbiguousEffectiveWage,
    InvalidSettingsSnapshot,
    PayrollCalculation,
    Database(sqlx::Error),
}

fn map_clock_out_global_settings_error(error: GlobalSettingsError) -> ClockOutError {
    match error {
        GlobalSettingsError::Database(error) => ClockOutError::Database(error),
        _ => ClockOutError::PayrollCalculation,
    }
}

impl Display for PayrollRecomputeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidStoreId => "payroll store identifier is invalid",
            Self::InvalidMonth => "payroll month is invalid",
            Self::StoreUnavailable => "payroll store is unavailable",
            Self::LockedMonth => "payroll month is locked",
            Self::NoEffectiveWage => "an attendance row has no effective wage",
            Self::AmbiguousEffectiveWage => "an attendance row has multiple effective wages",
            Self::InvalidSettingsSnapshot => "an attendance payroll settings snapshot is invalid",
            Self::PayrollCalculation => "attendance payroll could not be recalculated",
            Self::Database(_) => "monthly payroll could not be recalculated",
        })
    }
}

impl Error for PayrollRecomputeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

pub async fn recompute_store_month_payroll(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    target_month: &str,
) -> Result<PayrollRecomputeResult, PayrollRecomputeError> {
    validate_store_id(store_id).map_err(|_| PayrollRecomputeError::InvalidStoreId)?;
    let (month_start, next_month_start) =
        attendance_month_range(target_month).ok_or(PayrollRecomputeError::InvalidMonth)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(PayrollRecomputeError::Database)?;
    let timezone_name: String =
        sqlx::query_scalar("SELECT timezone FROM stores WHERE store_id = ? AND status = 'active'")
            .bind(store_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(PayrollRecomputeError::Database)?
            .ok_or(PayrollRecomputeError::StoreUnavailable)?;
    let timezone =
        Tz::from_str(&timezone_name).map_err(|_| PayrollRecomputeError::PayrollCalculation)?;
    let month_locked: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM payroll_month_locks WHERE store_id = ? AND target_month = ?)",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_one(&mut *transaction)
    .await
    .map_err(PayrollRecomputeError::Database)?;
    if month_locked != 0 {
        return Err(PayrollRecomputeError::LockedMonth);
    }

    let attendance_rows = sqlx::query_as::<
        _,
        (
            i64,
            String,
            String,
            i64,
            i64,
            Option<i64>,
            Option<f64>,
            Option<String>,
        ),
    >(
        "SELECT attendance.attendance_id, attendance.staff_id, attendance.local_date, attendance.clock_in_at, attendance.clock_out_at, attendance.break_minutes, CAST(attendance.overtime_minutes_override AS REAL), attendance.payroll_settings_snapshot FROM attendance WHERE attendance.store_id = ? AND attendance.local_date >= ? AND attendance.local_date < ? AND attendance.clock_out_at IS NOT NULL ORDER BY attendance.local_date, attendance.staff_id, attendance.attendance_id",
    )
    .bind(store_id)
    .bind(month_start)
    .bind(next_month_start)
    .fetch_all(&mut *transaction)
    .await
    .map_err(PayrollRecomputeError::Database)?;

    let legacy_payroll_settings = if attendance_rows
        .iter()
        .any(|(_, _, _, _, _, _, _, settings_snapshot)| settings_snapshot.is_none())
    {
        Some(
            read_current_payroll_settings_in_transaction(&mut transaction)
                .await
                .map_err(|error| match error {
                    GlobalSettingsError::Database(error) => PayrollRecomputeError::Database(error),
                    _ => PayrollRecomputeError::PayrollCalculation,
                })?,
        )
    } else {
        None
    };

    for (
        attendance_id,
        staff_id,
        local_date,
        clock_in_at,
        clock_out_at,
        break_override,
        overtime_override,
        settings_snapshot,
    ) in &attendance_rows
    {
        let mut wage_revisions = sqlx::query_as::<_, (String, f64)>(
            "SELECT wage_id, CAST(hourly_wage AS REAL) FROM wage_history WHERE staff_id = ? AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY effective_from DESC",
        )
        .bind(staff_id)
        .bind(local_date)
        .bind(local_date)
        .fetch_all(&mut *transaction)
        .await
        .map_err(PayrollRecomputeError::Database)?;
        let (wage_id, hourly_wage) = match wage_revisions.len() {
            0 => return Err(PayrollRecomputeError::NoEffectiveWage),
            1 => wage_revisions.remove(0),
            _ => return Err(PayrollRecomputeError::AmbiguousEffectiveWage),
        };
        let settings = if let Some(snapshot) = settings_snapshot.as_deref() {
            serde_json::from_str::<PayrollSettings>(snapshot)
                .map_err(|_| PayrollRecomputeError::InvalidSettingsSnapshot)?
        } else {
            legacy_payroll_settings
                .as_ref()
                .expect("legacy settings were loaded when required")
                .clone()
        };
        let duration_seconds = clock_out_at
            .checked_sub(*clock_in_at)
            .filter(|seconds| *seconds > 0)
            .ok_or(PayrollRecomputeError::PayrollCalculation)?;
        let bound_minutes = duration_seconds as f64 / 60.0;
        let night_minutes =
            attendance_night_minutes(*clock_in_at, *clock_out_at, timezone, &settings)
                .map_err(|_| PayrollRecomputeError::PayrollCalculation)?;
        let payroll_break_minutes = match break_override {
            Some(minutes) => *minutes as f64,
            None => calc_auto_break_minutes(bound_minutes, &settings)
                .map_err(|_| PayrollRecomputeError::PayrollCalculation)?,
        };
        let payroll = calc_shift_pay_from_minutes(
            bound_minutes,
            night_minutes,
            payroll_break_minutes,
            hourly_wage,
            *overtime_override,
            &settings,
        )
        .map_err(|_| PayrollRecomputeError::PayrollCalculation)?;
        let new_snapshot = serde_json::to_string(&settings)
            .map_err(|_| PayrollRecomputeError::InvalidSettingsSnapshot)?;
        let update = sqlx::query(
            "UPDATE attendance SET payroll_wage_id = ?, payroll_hourly_wage = ?, payroll_break_minutes = ?, payroll_base_pay = ?, payroll_night_pay = ?, payroll_overtime_pay = ?, payroll_total_pay = ?, payroll_settings_snapshot = ? WHERE attendance_id = ? AND store_id = ? AND clock_out_at = ?",
        )
        .bind(wage_id)
        .bind(hourly_wage)
        .bind(payroll_break_minutes)
        .bind(payroll.base_pay)
        .bind(payroll.night_pay)
        .bind(payroll.overtime_pay)
        .bind(payroll.total_pay)
        .bind(new_snapshot)
        .bind(attendance_id)
        .bind(store_id)
        .bind(clock_out_at)
        .execute(&mut *transaction)
        .await
        .map_err(PayrollRecomputeError::Database)?;
        if update.rows_affected() != 1 {
            return Err(PayrollRecomputeError::PayrollCalculation);
        }
    }

    let recomputed_count = attendance_rows.len();
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'payroll.month_recompute', 'payroll_month', ?, ?, ?, '{}', ?)",
    )
    .bind(actor_staff_id)
    .bind(format!("{store_id}/{target_month}"))
    .bind(store_id)
    .bind(target_month)
    .bind(serde_json::json!({ "recomputedCount": recomputed_count }).to_string())
    .execute(&mut *transaction)
    .await
    .map_err(PayrollRecomputeError::Database)?;

    transaction
        .commit()
        .await
        .map_err(PayrollRecomputeError::Database)?;
    Ok(PayrollRecomputeResult {
        store_id: store_id.to_owned(),
        target_month: target_month.to_owned(),
        recomputed_count,
    })
}

fn attendance_month_range(target_month: &str) -> Option<(String, String)> {
    let month_bytes = target_month.as_bytes();
    if month_bytes.len() != 7
        || month_bytes[4] != b'-'
        || !month_bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || byte.is_ascii_digit())
    {
        return None;
    }
    let year = target_month[..4].parse::<i32>().ok()?;
    let month = target_month[5..].parse::<u32>().ok()?;
    let month_start = NaiveDate::from_ymd_opt(year, month, 1)?;
    let next_month_start = month_start.checked_add_months(Months::new(1))?;
    Some((
        month_start.format("%Y-%m-%d").to_string(),
        next_month_start.format("%Y-%m-%d").to_string(),
    ))
}

fn local_time_for_store(timestamp: i64, timezone: Tz) -> Option<String> {
    DateTime::<Utc>::from_timestamp(timestamp, 0).map(|utc_time| {
        utc_time
            .with_timezone(&timezone)
            .format("%H:%M:%S")
            .to_string()
    })
}

fn local_datetime_for_store(timestamp: i64, timezone: Tz) -> Option<String> {
    DateTime::<Utc>::from_timestamp(timestamp, 0).map(|utc_time| {
        utc_time
            .with_timezone(&timezone)
            .format("%Y-%m-%dT%H:%M")
            .to_string()
    })
}
