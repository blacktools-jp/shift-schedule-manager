use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, SqlitePool, Transaction};
use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::payroll::{
    PayrollBreakSettings, PayrollNightSettings, PayrollOvertimeSettings, PayrollSettings,
};

const SHIFT_REQUEST_DEADLINE_KEY: &str = "shiftRequestDeadlineDay";
const PAYROLL_BREAK_SETTINGS_KEY: &str = "payrollBreakSettings";
const PAYROLL_NIGHT_SETTINGS_KEY: &str = "payrollNightSettings";
const PAYROLL_OVERTIME_SETTINGS_KEY: &str = "payrollOvertimeSettings";
const SELF_EDIT_WINDOW_SETTINGS_KEY: &str = "selfEditWindowMinutes";
const PASSCODE_LOGIN_ENABLED_KEY: &str = "passcodeLoginEnabled";
const GOOGLE_LOGIN_ENABLED_KEY: &str = "googleLoginEnabled";
pub const MAX_SELF_EDIT_WINDOW_MINUTES: i64 = 1440;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ShiftRequestDeadlineSetting {
    pub day: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttendanceSelfEditWindowSettings {
    pub self_edit_window_minutes: i64,
}

impl Default for AttendanceSelfEditWindowSettings {
    fn default() -> Self {
        Self {
            self_edit_window_minutes: 60,
        }
    }
}

impl AttendanceSelfEditWindowSettings {
    pub fn is_valid(&self) -> bool {
        (0..=MAX_SELF_EDIT_WINDOW_MINUTES).contains(&self.self_edit_window_minutes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PasscodeLoginSettings {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GoogleLoginSettings {
    pub enabled: bool,
}

#[derive(Debug)]
pub enum GlobalSettingsError {
    InvalidDeadlineDay,
    CorruptDeadlineDay,
    InvalidBreakSettings,
    CorruptBreakSettings,
    InvalidNightSettings,
    CorruptNightSettings,
    InvalidOvertimeSettings,
    CorruptOvertimeSettings,
    InvalidSelfEditWindowSettings,
    CorruptSelfEditWindowSettings,
    InvalidPasscodeLoginSettings,
    CorruptPasscodeLoginSettings,
    InvalidGoogleLoginSettings,
    CorruptGoogleLoginSettings,
    GoogleLoginUnavailable,
    LastLoginMethod,
    Database(sqlx::Error),
}

impl Display for GlobalSettingsError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidDeadlineDay => "shift request deadline day must be between 1 and 31",
            Self::CorruptDeadlineDay => "stored shift request deadline day is invalid",
            Self::InvalidBreakSettings => "payroll break settings are invalid",
            Self::CorruptBreakSettings => "stored payroll break settings are invalid",
            Self::InvalidNightSettings => "payroll night settings are invalid",
            Self::CorruptNightSettings => "stored payroll night settings are invalid",
            Self::InvalidOvertimeSettings => "payroll overtime settings are invalid",
            Self::CorruptOvertimeSettings => "stored payroll overtime settings are invalid",
            Self::InvalidSelfEditWindowSettings => "attendance self-edit window is invalid",
            Self::CorruptSelfEditWindowSettings => "stored attendance self-edit window is invalid",
            Self::InvalidPasscodeLoginSettings => "passcode login settings are invalid",
            Self::CorruptPasscodeLoginSettings => "stored passcode login settings are invalid",
            Self::InvalidGoogleLoginSettings => "Google login settings are invalid",
            Self::CorruptGoogleLoginSettings => "stored Google login settings are invalid",
            Self::GoogleLoginUnavailable => "Google OIDC is not configured",
            Self::LastLoginMethod => "at least one login method must remain enabled",
            Self::Database(_) => "global setting could not be read or saved",
        })
    }
}

impl Error for GlobalSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::InvalidDeadlineDay
            | Self::CorruptDeadlineDay
            | Self::InvalidBreakSettings
            | Self::CorruptBreakSettings
            | Self::InvalidNightSettings
            | Self::CorruptNightSettings
            | Self::InvalidOvertimeSettings
            | Self::CorruptOvertimeSettings
            | Self::InvalidSelfEditWindowSettings
            | Self::CorruptSelfEditWindowSettings
            | Self::InvalidPasscodeLoginSettings
            | Self::CorruptPasscodeLoginSettings
            | Self::InvalidGoogleLoginSettings
            | Self::CorruptGoogleLoginSettings
            | Self::GoogleLoginUnavailable
            | Self::LastLoginMethod => None,
        }
    }
}

fn parse_break_settings(
    value: Option<String>,
) -> Result<PayrollBreakSettings, GlobalSettingsError> {
    let Some(value) = value else {
        return Ok(PayrollBreakSettings::default());
    };
    let settings: PayrollBreakSettings =
        serde_json::from_str(&value).map_err(|_| GlobalSettingsError::CorruptBreakSettings)?;
    if !settings.is_valid() {
        return Err(GlobalSettingsError::CorruptBreakSettings);
    }
    Ok(settings)
}

fn parse_night_settings(
    value: Option<String>,
) -> Result<PayrollNightSettings, GlobalSettingsError> {
    let Some(value) = value else {
        return Ok(PayrollNightSettings::default());
    };
    let settings: PayrollNightSettings =
        serde_json::from_str(&value).map_err(|_| GlobalSettingsError::CorruptNightSettings)?;
    if !settings.is_valid() {
        return Err(GlobalSettingsError::CorruptNightSettings);
    }
    Ok(settings)
}

fn parse_overtime_settings(
    value: Option<String>,
) -> Result<PayrollOvertimeSettings, GlobalSettingsError> {
    let Some(value) = value else {
        return Ok(PayrollOvertimeSettings::default());
    };
    let settings: PayrollOvertimeSettings =
        serde_json::from_str(&value).map_err(|_| GlobalSettingsError::CorruptOvertimeSettings)?;
    if !settings.is_valid() {
        return Err(GlobalSettingsError::CorruptOvertimeSettings);
    }
    Ok(settings)
}

fn parse_self_edit_window_settings(
    value: Option<String>,
) -> Result<AttendanceSelfEditWindowSettings, GlobalSettingsError> {
    let Some(value) = value else {
        return Ok(AttendanceSelfEditWindowSettings::default());
    };
    let settings: AttendanceSelfEditWindowSettings = serde_json::from_str(&value)
        .map_err(|_| GlobalSettingsError::CorruptSelfEditWindowSettings)?;
    if !settings.is_valid() {
        return Err(GlobalSettingsError::CorruptSelfEditWindowSettings);
    }
    Ok(settings)
}

fn parse_passcode_login_settings(
    value: Option<String>,
    default_enabled: bool,
) -> Result<PasscodeLoginSettings, GlobalSettingsError> {
    let Some(value) = value else {
        return Ok(PasscodeLoginSettings {
            enabled: default_enabled,
        });
    };
    serde_json::from_str(&value).map_err(|_| GlobalSettingsError::CorruptPasscodeLoginSettings)
}

fn parse_google_login_settings(
    value: Option<String>,
    default_enabled: bool,
) -> Result<GoogleLoginSettings, GlobalSettingsError> {
    let Some(value) = value else {
        return Ok(GoogleLoginSettings {
            enabled: default_enabled,
        });
    };
    serde_json::from_str(&value).map_err(|_| GlobalSettingsError::CorruptGoogleLoginSettings)
}

pub async fn read_payroll_break_settings(
    pool: &SqlitePool,
) -> Result<PayrollBreakSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PAYROLL_BREAK_SETTINGS_KEY)
            .fetch_optional(pool)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_break_settings(value)
}

pub async fn read_payroll_break_settings_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
) -> Result<PayrollBreakSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PAYROLL_BREAK_SETTINGS_KEY)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_break_settings(value)
}

pub async fn read_payroll_night_settings(
    pool: &SqlitePool,
) -> Result<PayrollNightSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PAYROLL_NIGHT_SETTINGS_KEY)
            .fetch_optional(pool)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_night_settings(value)
}

pub async fn read_payroll_night_settings_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
) -> Result<PayrollNightSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PAYROLL_NIGHT_SETTINGS_KEY)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_night_settings(value)
}

pub async fn read_payroll_overtime_settings(
    pool: &SqlitePool,
) -> Result<PayrollOvertimeSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PAYROLL_OVERTIME_SETTINGS_KEY)
            .fetch_optional(pool)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_overtime_settings(value)
}

pub async fn read_payroll_overtime_settings_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
) -> Result<PayrollOvertimeSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PAYROLL_OVERTIME_SETTINGS_KEY)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_overtime_settings(value)
}

pub async fn read_attendance_self_edit_window_settings(
    pool: &SqlitePool,
) -> Result<AttendanceSelfEditWindowSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(SELF_EDIT_WINDOW_SETTINGS_KEY)
            .fetch_optional(pool)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_self_edit_window_settings(value)
}

pub async fn read_attendance_self_edit_window_settings_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
) -> Result<AttendanceSelfEditWindowSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(SELF_EDIT_WINDOW_SETTINGS_KEY)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_self_edit_window_settings(value)
}

pub async fn read_passcode_login_settings(
    pool: &SqlitePool,
    default_enabled: bool,
) -> Result<PasscodeLoginSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PASSCODE_LOGIN_ENABLED_KEY)
            .fetch_optional(pool)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_passcode_login_settings(value, default_enabled)
}

pub async fn read_google_login_settings(
    pool: &SqlitePool,
    default_enabled: bool,
) -> Result<GoogleLoginSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(GOOGLE_LOGIN_ENABLED_KEY)
            .fetch_optional(pool)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_google_login_settings(value, default_enabled)
}

pub(crate) async fn read_google_login_settings_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    default_enabled: bool,
) -> Result<GoogleLoginSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(GOOGLE_LOGIN_ENABLED_KEY)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_google_login_settings(value, default_enabled)
}

pub(crate) async fn read_passcode_login_settings_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
    default_enabled: bool,
) -> Result<PasscodeLoginSettings, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PASSCODE_LOGIN_ENABLED_KEY)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    parse_passcode_login_settings(value, default_enabled)
}

/// Reads the currently configured global payroll inputs into the calculation model.
pub async fn read_current_payroll_settings_in_transaction(
    transaction: &mut Transaction<'_, Sqlite>,
) -> Result<PayrollSettings, GlobalSettingsError> {
    let mut settings = PayrollSettings::default();
    read_payroll_break_settings_in_transaction(transaction)
        .await?
        .apply_to(&mut settings);
    read_payroll_night_settings_in_transaction(transaction)
        .await?
        .apply_to(&mut settings);
    read_payroll_overtime_settings_in_transaction(transaction)
        .await?
        .apply_to(&mut settings);
    Ok(settings)
}

pub async fn save_payroll_break_settings(
    pool: &SqlitePool,
    actor_staff_id: &str,
    settings: &PayrollBreakSettings,
) -> Result<PayrollBreakSettings, GlobalSettingsError> {
    if !settings.is_valid() {
        return Err(GlobalSettingsError::InvalidBreakSettings);
    }
    let after_value =
        serde_json::to_string(settings).map_err(|_| GlobalSettingsError::InvalidBreakSettings)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(GlobalSettingsError::Database)?;
    let before_value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PAYROLL_BREAK_SETTINGS_KEY)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    let before = before_value
        .map(|value| serde_json::from_str::<PayrollBreakSettings>(&value))
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptBreakSettings)?;
    if before.as_ref().is_some_and(|settings| !settings.is_valid()) {
        return Err(GlobalSettingsError::CorruptBreakSettings);
    }
    let before_json = before
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptBreakSettings)?
        .unwrap_or_else(|| "null".to_owned());

    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(PAYROLL_BREAK_SETTINGS_KEY)
    .bind(after_value.clone())
    .bind(actor_staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'global_setting.update', 'global_setting', ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(PAYROLL_BREAK_SETTINGS_KEY)
    .bind(before_json)
    .bind(after_value)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    transaction
        .commit()
        .await
        .map_err(GlobalSettingsError::Database)?;
    Ok(settings.clone())
}

pub async fn save_payroll_night_settings(
    pool: &SqlitePool,
    actor_staff_id: &str,
    settings: &PayrollNightSettings,
) -> Result<PayrollNightSettings, GlobalSettingsError> {
    if !settings.is_valid() {
        return Err(GlobalSettingsError::InvalidNightSettings);
    }
    let after_value =
        serde_json::to_string(settings).map_err(|_| GlobalSettingsError::InvalidNightSettings)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(GlobalSettingsError::Database)?;
    let before_value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PAYROLL_NIGHT_SETTINGS_KEY)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    let before = before_value
        .map(|value| serde_json::from_str::<PayrollNightSettings>(&value))
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptNightSettings)?;
    if before.as_ref().is_some_and(|settings| !settings.is_valid()) {
        return Err(GlobalSettingsError::CorruptNightSettings);
    }
    let before_json = before
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptNightSettings)?
        .unwrap_or_else(|| "null".to_owned());

    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(PAYROLL_NIGHT_SETTINGS_KEY)
    .bind(after_value.clone())
    .bind(actor_staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'global_setting.update', 'global_setting', ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(PAYROLL_NIGHT_SETTINGS_KEY)
    .bind(before_json)
    .bind(after_value)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    transaction
        .commit()
        .await
        .map_err(GlobalSettingsError::Database)?;
    Ok(settings.clone())
}

pub async fn save_payroll_overtime_settings(
    pool: &SqlitePool,
    actor_staff_id: &str,
    settings: &PayrollOvertimeSettings,
) -> Result<PayrollOvertimeSettings, GlobalSettingsError> {
    if !settings.is_valid() {
        return Err(GlobalSettingsError::InvalidOvertimeSettings);
    }
    let after_value = serde_json::to_string(settings)
        .map_err(|_| GlobalSettingsError::InvalidOvertimeSettings)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(GlobalSettingsError::Database)?;
    let before_value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PAYROLL_OVERTIME_SETTINGS_KEY)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    let before = before_value
        .map(|value| serde_json::from_str::<PayrollOvertimeSettings>(&value))
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptOvertimeSettings)?;
    if before.as_ref().is_some_and(|settings| !settings.is_valid()) {
        return Err(GlobalSettingsError::CorruptOvertimeSettings);
    }
    let before_json = before
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptOvertimeSettings)?
        .unwrap_or_else(|| "null".to_owned());

    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(PAYROLL_OVERTIME_SETTINGS_KEY)
    .bind(after_value.clone())
    .bind(actor_staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'global_setting.update', 'global_setting', ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(PAYROLL_OVERTIME_SETTINGS_KEY)
    .bind(before_json)
    .bind(after_value)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    transaction
        .commit()
        .await
        .map_err(GlobalSettingsError::Database)?;
    Ok(settings.clone())
}

pub async fn save_attendance_self_edit_window_settings(
    pool: &SqlitePool,
    actor_staff_id: &str,
    settings: &AttendanceSelfEditWindowSettings,
) -> Result<AttendanceSelfEditWindowSettings, GlobalSettingsError> {
    if !settings.is_valid() {
        return Err(GlobalSettingsError::InvalidSelfEditWindowSettings);
    }
    let after_value = serde_json::to_string(settings)
        .map_err(|_| GlobalSettingsError::InvalidSelfEditWindowSettings)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(GlobalSettingsError::Database)?;
    let before_value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(SELF_EDIT_WINDOW_SETTINGS_KEY)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    let before = before_value
        .map(|value| serde_json::from_str::<AttendanceSelfEditWindowSettings>(&value))
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptSelfEditWindowSettings)?;
    if before.as_ref().is_some_and(|settings| !settings.is_valid()) {
        return Err(GlobalSettingsError::CorruptSelfEditWindowSettings);
    }
    let before_json = before
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptSelfEditWindowSettings)?
        .unwrap_or_else(|| "null".to_owned());

    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(SELF_EDIT_WINDOW_SETTINGS_KEY)
    .bind(after_value.clone())
    .bind(actor_staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'global_setting.update', 'global_setting', ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(SELF_EDIT_WINDOW_SETTINGS_KEY)
    .bind(before_json)
    .bind(after_value)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    transaction
        .commit()
        .await
        .map_err(GlobalSettingsError::Database)?;
    Ok(settings.clone())
}

pub async fn save_passcode_login_settings(
    pool: &SqlitePool,
    actor_staff_id: &str,
    settings: &PasscodeLoginSettings,
    default_enabled: bool,
    google_configured: bool,
) -> Result<PasscodeLoginSettings, GlobalSettingsError> {
    let after_value = serde_json::to_string(settings)
        .map_err(|_| GlobalSettingsError::InvalidPasscodeLoginSettings)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(GlobalSettingsError::Database)?;
    let google_settings =
        read_google_login_settings_in_transaction(&mut transaction, google_configured).await?;
    if !settings.enabled && !(google_configured && google_settings.enabled) {
        return Err(GlobalSettingsError::LastLoginMethod);
    }
    let before_value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(PASSCODE_LOGIN_ENABLED_KEY)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    let before = parse_passcode_login_settings(before_value.clone(), default_enabled)?;
    let before_json = if before_value.is_some() {
        serde_json::to_string(&before)
            .map_err(|_| GlobalSettingsError::CorruptPasscodeLoginSettings)?
    } else {
        "null".to_owned()
    };

    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(PASSCODE_LOGIN_ENABLED_KEY)
    .bind(after_value.clone())
    .bind(actor_staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'global_setting.update', 'global_setting', ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(PASSCODE_LOGIN_ENABLED_KEY)
    .bind(before_json)
    .bind(after_value)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    transaction
        .commit()
        .await
        .map_err(GlobalSettingsError::Database)?;
    Ok(settings.clone())
}

pub async fn save_google_login_settings(
    pool: &SqlitePool,
    actor_staff_id: &str,
    settings: &GoogleLoginSettings,
    default_passcode_enabled: bool,
    google_configured: bool,
) -> Result<GoogleLoginSettings, GlobalSettingsError> {
    if settings.enabled && !google_configured {
        return Err(GlobalSettingsError::GoogleLoginUnavailable);
    }
    let after_value = serde_json::to_string(settings)
        .map_err(|_| GlobalSettingsError::InvalidGoogleLoginSettings)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(GlobalSettingsError::Database)?;
    let passcode_settings =
        read_passcode_login_settings_in_transaction(&mut transaction, default_passcode_enabled)
            .await?;
    if !settings.enabled && !passcode_settings.enabled {
        return Err(GlobalSettingsError::LastLoginMethod);
    }
    let before_value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(GOOGLE_LOGIN_ENABLED_KEY)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    let before = parse_google_login_settings(before_value.clone(), google_configured)?;
    let before_json = if before_value.is_some() {
        serde_json::to_string(&before)
            .map_err(|_| GlobalSettingsError::CorruptGoogleLoginSettings)?
    } else {
        "null".to_owned()
    };

    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(GOOGLE_LOGIN_ENABLED_KEY)
    .bind(after_value.clone())
    .bind(actor_staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'global_setting.update', 'global_setting', ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(GOOGLE_LOGIN_ENABLED_KEY)
    .bind(before_json)
    .bind(after_value)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    transaction
        .commit()
        .await
        .map_err(GlobalSettingsError::Database)?;
    Ok(settings.clone())
}

pub async fn read_shift_request_deadline(
    pool: &SqlitePool,
) -> Result<ShiftRequestDeadlineSetting, GlobalSettingsError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(SHIFT_REQUEST_DEADLINE_KEY)
            .fetch_optional(pool)
            .await
            .map_err(GlobalSettingsError::Database)?;
    let day = value
        .map(|value| value.parse::<i64>())
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptDeadlineDay)?;
    if day.is_some_and(|day| !(1..=31).contains(&day)) {
        return Err(GlobalSettingsError::CorruptDeadlineDay);
    }
    Ok(ShiftRequestDeadlineSetting { day })
}

pub async fn save_shift_request_deadline(
    pool: &SqlitePool,
    actor_staff_id: &str,
    day: i64,
) -> Result<ShiftRequestDeadlineSetting, GlobalSettingsError> {
    if !(1..=31).contains(&day) {
        return Err(GlobalSettingsError::InvalidDeadlineDay);
    }
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(GlobalSettingsError::Database)?;
    let before: Option<String> =
        sqlx::query_scalar("SELECT setting_value FROM global_settings WHERE setting_key = ?")
            .bind(SHIFT_REQUEST_DEADLINE_KEY)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(GlobalSettingsError::Database)?;
    let before = before
        .map(|value| value.parse::<i64>())
        .transpose()
        .map_err(|_| GlobalSettingsError::CorruptDeadlineDay)?;
    if before.is_some_and(|value| !(1..=31).contains(&value)) {
        return Err(GlobalSettingsError::CorruptDeadlineDay);
    }

    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(SHIFT_REQUEST_DEADLINE_KEY)
    .bind(day.to_string())
    .bind(actor_staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'global_setting.update', 'global_setting', ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(SHIFT_REQUEST_DEADLINE_KEY)
    .bind(serde_json::json!({ "day": before }).to_string())
    .bind(serde_json::json!({ "day": day }).to_string())
    .execute(&mut *transaction)
    .await
    .map_err(GlobalSettingsError::Database)?;
    transaction
        .commit()
        .await
        .map_err(GlobalSettingsError::Database)?;
    Ok(ShiftRequestDeadlineSetting { day: Some(day) })
}
