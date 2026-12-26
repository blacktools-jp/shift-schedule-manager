use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Datelike, Months, NaiveDate, TimeZone, Utc};
use chrono_tz::Asia::Tokyo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::env;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SMTP_SETTINGS_KEY: &str = "smtpSettings";
const SMTP_PASSWORD_ENV: &str = "PALLOG_SMTP_PASSWORD";

/// Runtime-only SMTP authentication. Its secret is never serialized or printed.
#[derive(Clone)]
pub struct SmtpAuth {
    password: Option<Arc<str>>,
}

impl SmtpAuth {
    pub fn from_env() -> Self {
        Self::from_password(env::var(SMTP_PASSWORD_ENV).ok())
    }

    /// Builds an authentication value from configuration. The argument is never persisted.
    pub fn from_password(password: Option<String>) -> Self {
        Self {
            password: password
                .filter(|password| !password.is_empty())
                .map(Arc::<str>::from),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.password.is_some()
    }
}

impl Debug for SmtpAuth {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SmtpAuth")
            .field("password_configured", &self.is_configured())
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub sender: String,
}

impl SmtpSettings {
    pub fn validate(&self) -> Result<(), SmtpSettingsError> {
        if !valid_smtp_host(&self.host) {
            return Err(SmtpSettingsError::InvalidHost);
        }
        if self.port == 0 {
            return Err(SmtpSettingsError::InvalidPort);
        }
        if !valid_mailbox(&self.sender) {
            return Err(SmtpSettingsError::InvalidSender);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum SmtpSettingsError {
    InvalidRequest,
    InvalidHost,
    InvalidPort,
    InvalidSender,
    CorruptSettings,
    Database(sqlx::Error),
}

impl Display for SmtpSettingsError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRequest => "SMTP settings must contain only host, port, and sender",
            Self::InvalidHost => "SMTP host must be a valid DNS name or IP address",
            Self::InvalidPort => "SMTP port must be between 1 and 65535",
            Self::InvalidSender => "SMTP sender must be a single valid email address",
            Self::CorruptSettings => "stored SMTP settings are invalid",
            Self::Database(_) => "SMTP settings database operation failed",
        })
    }
}

impl Error for SmtpSettingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

pub async fn read_smtp_settings(
    pool: &SqlitePool,
) -> Result<Option<SmtpSettings>, SmtpSettingsError> {
    let value = sqlx::query_scalar::<_, String>(
        "SELECT setting_value FROM global_settings WHERE setting_key = ?",
    )
    .bind(SMTP_SETTINGS_KEY)
    .fetch_optional(pool)
    .await
    .map_err(SmtpSettingsError::Database)?;

    value
        .map(|value| {
            let settings: SmtpSettings =
                serde_json::from_str(&value).map_err(|_| SmtpSettingsError::CorruptSettings)?;
            settings
                .validate()
                .map_err(|_| SmtpSettingsError::CorruptSettings)?;
            Ok(settings)
        })
        .transpose()
}

pub async fn save_smtp_settings(
    pool: &SqlitePool,
    actor_staff_id: &str,
    settings: &SmtpSettings,
) -> Result<(), SmtpSettingsError> {
    settings.validate()?;
    let serialized =
        serde_json::to_string(settings).map_err(|_| SmtpSettingsError::CorruptSettings)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(SmtpSettingsError::Database)?;
    let previous = sqlx::query_scalar::<_, String>(
        "SELECT setting_value FROM global_settings WHERE setting_key = ?",
    )
    .bind(SMTP_SETTINGS_KEY)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(SmtpSettingsError::Database)?;
    let before = previous
        .as_deref()
        .map(|value| {
            let settings: SmtpSettings =
                serde_json::from_str(value).map_err(|_| SmtpSettingsError::CorruptSettings)?;
            settings
                .validate()
                .map_err(|_| SmtpSettingsError::CorruptSettings)?;
            Ok(serde_json::to_value(settings).expect("SMTP settings serialize to JSON"))
        })
        .transpose()?
        .unwrap_or_else(|| serde_json::json!({}));
    let after = serde_json::to_value(settings).expect("validated SMTP settings serialize to JSON");

    if previous.as_deref() == Some(serialized.as_str()) {
        transaction
            .commit()
            .await
            .map_err(SmtpSettingsError::Database)?;
        return Ok(());
    }

    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(SMTP_SETTINGS_KEY)
    .bind(serialized)
    .bind(actor_staff_id)
    .execute(&mut *transaction)
    .await
    .map_err(SmtpSettingsError::Database)?;

    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'global_setting.update', 'global_setting', ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(SMTP_SETTINGS_KEY)
    .bind(before.to_string())
    .bind(after.to_string())
    .execute(&mut *transaction)
    .await
    .map_err(SmtpSettingsError::Database)?;

    transaction
        .commit()
        .await
        .map_err(SmtpSettingsError::Database)
}

fn valid_smtp_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.trim() != host
        || !host.is_ascii()
        || host.chars().any(char::is_control)
    {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }

    let domain = host.strip_suffix('.').unwrap_or(host);
    !domain.is_empty()
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_mailbox(address: &str) -> bool {
    if address.is_empty()
        || address.len() > 254
        || !address.is_ascii()
        || address.chars().any(char::is_whitespace)
        || address.chars().any(char::is_control)
    {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || address.matches('@').count() != 1
    {
        return false;
    }
    local.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'.' | b'!'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            )
    }) && valid_smtp_host(domain)
}

#[derive(Clone, PartialEq, Eq)]
pub struct NotificationDraft {
    pub deduplication_key: String,
    pub kind: String,
    pub target_staff_id: String,
    pub target_month: String,
    pub recipient: String,
    pub subject: String,
    pub body_text: String,
}

#[derive(Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct NotificationRecord {
    pub notification_id: String,
    pub deduplication_key: String,
    pub kind: String,
    pub target_staff_id: String,
    pub target_month: String,
    pub recipient: String,
    pub subject: String,
    pub body_text: String,
    pub status: String,
    pub attempt_count: i64,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub sent_at: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafeDeliveryError {
    TemporarySmtpFailure,
    PermanentSmtpFailure,
    DeliveryOutcomeUnknown,
}

impl SafeDeliveryError {
    fn code(self) -> &'static str {
        match self {
            Self::TemporarySmtpFailure => "temporary_smtp_failure",
            Self::PermanentSmtpFailure => "permanent_smtp_failure",
            Self::DeliveryOutcomeUnknown => "delivery_outcome_unknown",
        }
    }
}

#[derive(Debug)]
pub enum NotificationOutboxError {
    InvalidInput,
    NotFound,
    InvalidTransition,
    Database(sqlx::Error),
}

impl Display for NotificationOutboxError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "notification draft is invalid",
            Self::NotFound => "notification was not found",
            Self::InvalidTransition => "notification state transition is invalid",
            Self::Database(_) => "notification outbox database operation failed",
        })
    }
}

impl Error for NotificationOutboxError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum NotificationJobError {
    DeadlineSettings(crate::global_settings::GlobalSettingsError),
    SmtpSettings(SmtpSettingsError),
    Outbox(NotificationOutboxError),
    Clock,
    Worker,
}

impl Display for NotificationJobError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::DeadlineSettings(_) => "shift reminder deadline settings are unavailable",
            Self::SmtpSettings(_) => "shift reminder SMTP settings are unavailable",
            Self::Outbox(_) => "shift reminder outbox operation failed",
            Self::Clock => "shift reminder system clock is unavailable",
            Self::Worker => "shift reminder SMTP worker failed",
        })
    }
}

impl Error for NotificationJobError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeadlineSettings(error) => Some(error),
            Self::SmtpSettings(error) => Some(error),
            Self::Outbox(error) => Some(error),
            Self::Clock | Self::Worker => None,
        }
    }
}

impl From<crate::global_settings::GlobalSettingsError> for NotificationJobError {
    fn from(error: crate::global_settings::GlobalSettingsError) -> Self {
        Self::DeadlineSettings(error)
    }
}

impl From<SmtpSettingsError> for NotificationJobError {
    fn from(error: SmtpSettingsError) -> Self {
        Self::SmtpSettings(error)
    }
}

impl From<NotificationOutboxError> for NotificationJobError {
    fn from(error: NotificationOutboxError) -> Self {
        Self::Outbox(error)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotificationDeliveryReport {
    pub attempted: usize,
    pub sent: usize,
    pub failed: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShiftReminderJobReport {
    pub target_month: Option<String>,
    pub eligible: usize,
    pub attempted: usize,
    pub sent: usize,
    pub failed: usize,
    pub pending: usize,
    pub stalled: usize,
    pub smtp_ready: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShiftReminderEnqueueReport {
    pub target_month: String,
    pub eligible: usize,
}

pub async fn enqueue_notification(
    pool: &SqlitePool,
    draft: &NotificationDraft,
) -> Result<NotificationRecord, NotificationOutboxError> {
    validate_notification_draft(draft)?;

    sqlx::query(
        "INSERT INTO notification_outbox (notification_id, deduplication_key, kind, target_staff_id, target_month, recipient, subject, body_text) VALUES ('N' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(deduplication_key) DO NOTHING",
    )
    .bind(&draft.deduplication_key)
    .bind(&draft.kind)
    .bind(&draft.target_staff_id)
    .bind(&draft.target_month)
    .bind(&draft.recipient)
    .bind(&draft.subject)
    .bind(&draft.body_text)
    .execute(pool)
    .await
    .map_err(NotificationOutboxError::Database)?;

    get_notification_by_deduplication_key(pool, &draft.deduplication_key)
        .await?
        .ok_or(NotificationOutboxError::NotFound)
}

pub async fn enqueue_due_shift_reminders(
    pool: &SqlitePool,
    today: NaiveDate,
) -> Result<Option<ShiftReminderEnqueueReport>, NotificationJobError> {
    let deadline_setting = crate::global_settings::read_shift_request_deadline(pool).await?;
    let Some(deadline_day) = deadline_setting.day else {
        return Ok(None);
    };
    let Some((target_month, deadline_date)) = reminder_target_month(today, deadline_day) else {
        return Ok(None);
    };

    let recipients = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT staff.staff_id, staff.email FROM staff WHERE staff.role = 'staff' AND staff.status = 'active' AND NOT EXISTS (SELECT 1 FROM shift_requests WHERE shift_requests.staff_id = staff.staff_id AND shift_requests.target_month = ?) ORDER BY staff.staff_id",
    )
    .bind(&target_month)
    .fetch_all(pool)
    .await
    .map_err(NotificationOutboxError::Database)?;

    let mut eligible = 0;
    for (staff_id, email) in &recipients {
        let Some(recipient) = email.as_deref().filter(|email| valid_mailbox(email)) else {
            continue;
        };
        eligible += 1;
        let draft = NotificationDraft {
            deduplication_key: format!("shift-deadline:{staff_id}:{target_month}"),
            kind: "shift_deadline".to_owned(),
            target_staff_id: staff_id.clone(),
            target_month: target_month.clone(),
            recipient: recipient.to_owned(),
            subject: format!("{target_month}分の希望シフト提出期限が近づいています"),
            body_text: format!(
                "{target_month}分の希望シフト提出期限は{}です。\n\nPalLogにログインして、希望シフトを提出してください。",
                deadline_date.format("%Y年%-m月%-d日")
            ),
        };
        enqueue_notification(pool, &draft).await?;
    }

    Ok(Some(ShiftReminderEnqueueReport {
        target_month,
        eligible,
    }))
}

pub async fn process_notification_outbox_with_sender<F, Fut>(
    pool: &SqlitePool,
    today: NaiveDate,
    mut sender: F,
) -> Result<NotificationDeliveryReport, NotificationOutboxError>
where
    F: FnMut(NotificationRecord) -> Fut,
    Fut: Future<Output = Result<(), SafeDeliveryError>>,
{
    let retry_cutoff = tokyo_day_start_utc(today);
    let candidates = sqlx::query_scalar::<_, String>(
        "SELECT notification_id FROM notification_outbox WHERE status = 'pending' OR (status = 'failed' AND last_error = 'temporary_smtp_failure' AND updated_at < ?) ORDER BY created_at, notification_id LIMIT 100",
    )
    .bind(retry_cutoff)
    .fetch_all(pool)
    .await
    .map_err(NotificationOutboxError::Database)?;
    let mut report = NotificationDeliveryReport::default();

    for notification_id in candidates {
        let notification = match begin_notification_attempt(pool, &notification_id).await {
            Ok(notification) => notification,
            Err(NotificationOutboxError::InvalidTransition | NotificationOutboxError::NotFound) => {
                continue;
            }
            Err(error) => return Err(error),
        };
        report.attempted += 1;

        match sender(notification.clone()).await {
            Ok(()) => {
                mark_notification_sent(pool, &notification_id).await?;
                report.sent += 1;
            }
            Err(error) => {
                mark_notification_failed(pool, &notification_id, error).await?;
                report.failed += 1;
            }
        }
    }

    Ok(report)
}

pub async fn run_shift_reminder_job(
    pool: &SqlitePool,
    smtp_auth: &SmtpAuth,
) -> Result<ShiftReminderJobReport, NotificationJobError> {
    run_shift_reminder_job_at(pool, smtp_auth, system_utc_now()?).await
}

pub async fn run_shift_reminder_job_at(
    pool: &SqlitePool,
    smtp_auth: &SmtpAuth,
    now_utc: DateTime<Utc>,
) -> Result<ShiftReminderJobReport, NotificationJobError> {
    let today = now_utc.with_timezone(&Tokyo).date_naive();
    let enqueue_report = enqueue_due_shift_reminders(pool, today).await?;
    let smtp_settings = read_smtp_settings(pool).await?;
    let smtp_ready = smtp_settings.is_some() && smtp_auth.is_configured();
    let mut report = ShiftReminderJobReport {
        target_month: enqueue_report
            .as_ref()
            .map(|enqueue| enqueue.target_month.clone()),
        eligible: enqueue_report.map_or(0, |enqueue| enqueue.eligible),
        smtp_ready,
        ..ShiftReminderJobReport::default()
    };

    if let Some(settings) = smtp_settings.filter(|_| smtp_auth.is_configured()) {
        let settings_for_send = settings.clone();
        let auth_for_send = smtp_auth.clone();
        let delivery = process_notification_outbox_with_sender(pool, today, move |record| {
            let settings = settings_for_send.clone();
            let auth = auth_for_send.clone();
            async move {
                tokio::task::spawn_blocking(move || {
                    send_smtp_notification(&settings, &auth, &record)
                })
                .await
                .unwrap_or(Err(SafeDeliveryError::TemporarySmtpFailure))
            }
        })
        .await?;
        report.attempted = delivery.attempted;
        report.sent = delivery.sent;
        report.failed = delivery.failed;
    }

    let pending: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_outbox WHERE status = 'pending'")
            .fetch_one(pool)
            .await
            .map_err(NotificationOutboxError::Database)?;
    report.pending = usize::try_from(pending).map_err(|_| NotificationJobError::Worker)?;
    let stalled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_outbox WHERE status = 'sending' AND updated_at < ?",
    )
    .bind(tokyo_day_start_utc(today))
    .fetch_one(pool)
    .await
    .map_err(NotificationOutboxError::Database)?;
    report.stalled = usize::try_from(stalled).map_err(|_| NotificationJobError::Worker)?;
    Ok(report)
}

fn reminder_target_month(today: NaiveDate, deadline_day: i64) -> Option<(String, NaiveDate)> {
    let first_this_month = today.with_day(1)?;
    for month_offset in 0..=1 {
        let first_of_month = first_this_month.checked_add_months(Months::new(month_offset))?;
        let first_of_next_month = first_of_month.checked_add_months(Months::new(1))?;
        let last_day = first_of_next_month.pred_opt()?.day();
        let day = deadline_day.clamp(1, i64::from(last_day)) as u32;
        let deadline = first_of_month.with_day(day)?;
        if deadline.signed_duration_since(today).num_days() == 3 {
            return Some((first_of_month.format("%Y-%m").to_string(), deadline));
        }
    }
    None
}

fn tokyo_day_start_utc(today: NaiveDate) -> String {
    Tokyo
        .from_local_datetime(&today.and_hms_opt(0, 0, 0).expect("midnight is valid"))
        .single()
        .expect("Tokyo midnight is unambiguous")
        .with_timezone(&Utc)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

fn system_utc_now() -> Result<DateTime<Utc>, NotificationJobError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| NotificationJobError::Clock)?;
    let seconds = i64::try_from(duration.as_secs()).map_err(|_| NotificationJobError::Clock)?;
    DateTime::from_timestamp(seconds, duration.subsec_nanos()).ok_or(NotificationJobError::Clock)
}

fn send_smtp_notification(
    settings: &SmtpSettings,
    auth: &SmtpAuth,
    notification: &NotificationRecord,
) -> Result<(), SafeDeliveryError> {
    settings
        .validate()
        .map_err(|_| SafeDeliveryError::PermanentSmtpFailure)?;
    let draft = NotificationDraft {
        deduplication_key: notification.deduplication_key.clone(),
        kind: notification.kind.clone(),
        target_staff_id: notification.target_staff_id.clone(),
        target_month: notification.target_month.clone(),
        recipient: notification.recipient.clone(),
        subject: notification.subject.clone(),
        body_text: notification.body_text.clone(),
    };
    validate_notification_draft(&draft).map_err(|_| SafeDeliveryError::PermanentSmtpFailure)?;
    let Some(password) = auth.password.as_deref() else {
        return Err(SafeDeliveryError::PermanentSmtpFailure);
    };
    if password.is_empty() || password.len() > 1024 || password.chars().any(char::is_control) {
        return Err(SafeDeliveryError::PermanentSmtpFailure);
    }

    send_smtp_over_stream(settings, password, notification, connect_smtp(settings)?)
}

fn send_smtp_over_stream(
    settings: &SmtpSettings,
    password: &str,
    notification: &NotificationRecord,
    mut stream: SmtpStream,
) -> Result<(), SafeDeliveryError> {
    if settings.port == 465 && !stream.is_tls() {
        return Err(SafeDeliveryError::PermanentSmtpFailure);
    }
    expect_smtp_code(&mut stream, 220)?;
    smtp_command(&mut stream, "EHLO pallog.local")?;
    let ehlo = read_smtp_response(&mut stream)?;
    if ehlo.code != 250 {
        return Err(smtp_error_for_code(ehlo.code));
    }

    if settings.port != 465 {
        if !response_advertises(&ehlo, "STARTTLS") {
            return Err(SafeDeliveryError::PermanentSmtpFailure);
        }
        smtp_command(&mut stream, "STARTTLS")?;
        expect_smtp_code(&mut stream, 220)?;
        stream = stream.upgrade_tls(&settings.host)?;
        if !stream.is_tls() {
            return Err(SafeDeliveryError::PermanentSmtpFailure);
        }
        smtp_command(&mut stream, "EHLO pallog.local")?;
        let secure_ehlo = read_smtp_response(&mut stream)?;
        if secure_ehlo.code != 250 {
            return Err(smtp_error_for_code(secure_ehlo.code));
        }
        if !response_advertises(&secure_ehlo, "AUTH PLAIN") {
            return Err(SafeDeliveryError::PermanentSmtpFailure);
        }
    } else if !response_advertises(&ehlo, "AUTH PLAIN") {
        return Err(SafeDeliveryError::PermanentSmtpFailure);
    }

    let credentials = BASE64_STANDARD.encode(format!("\0{}\0{}", settings.sender, password));
    let auth_command = format!("AUTH PLAIN {credentials}");
    if auth_command.len() > 500 {
        return Err(SafeDeliveryError::PermanentSmtpFailure);
    }
    smtp_command(&mut stream, &auth_command)?;
    let auth_response = read_smtp_response(&mut stream)?;
    if auth_response.code == 334 {
        smtp_command(&mut stream, &credentials)?;
        expect_smtp_code(&mut stream, 235)?;
    } else if auth_response.code != 235 {
        return Err(smtp_error_for_code(auth_response.code));
    }

    smtp_command(&mut stream, &format!("MAIL FROM:<{}>", settings.sender))?;
    expect_smtp_code(&mut stream, 250)?;
    smtp_command(
        &mut stream,
        &format!("RCPT TO:<{}>", notification.recipient),
    )?;
    let recipient_response = read_smtp_response(&mut stream)?;
    if !matches!(recipient_response.code, 250 | 251) {
        return Err(smtp_error_for_code(recipient_response.code));
    }
    smtp_command(&mut stream, "DATA")?;
    expect_smtp_code(&mut stream, 354)?;

    let sent_at = system_utc_now().map_err(|_| SafeDeliveryError::TemporarySmtpFailure)?;
    let message = smtp_message(settings, notification, sent_at);
    let dot_stuffed = dot_stuff_message(&message);
    stream
        .write_all(dot_stuffed.as_bytes())
        .map_err(|_| SafeDeliveryError::TemporarySmtpFailure)?;
    if stream.write_all(b".\r\n").is_err() || stream.flush().is_err() {
        return Err(SafeDeliveryError::DeliveryOutcomeUnknown);
    }
    let accepted =
        read_smtp_response(&mut stream).map_err(|_| SafeDeliveryError::DeliveryOutcomeUnknown)?;
    if accepted.code != 250 {
        return Err(smtp_error_for_code(accepted.code));
    }

    let _ = smtp_command(&mut stream, "QUIT");
    Ok(())
}

fn connect_smtp(settings: &SmtpSettings) -> Result<SmtpStream, SafeDeliveryError> {
    let addresses = (settings.host.as_str(), settings.port)
        .to_socket_addrs()
        .map_err(|_| SafeDeliveryError::TemporarySmtpFailure)?;
    let mut connected = None;
    let connect_deadline = Instant::now() + Duration::from_secs(15);
    for address in addresses.take(8) {
        let timeout = connect_deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(_) => continue,
        }
    }
    let stream = connected.ok_or(SafeDeliveryError::TemporarySmtpFailure)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|_| SafeDeliveryError::TemporarySmtpFailure)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .map_err(|_| SafeDeliveryError::TemporarySmtpFailure)?;
    if settings.port == 465 {
        SmtpStream::Plain(stream).upgrade_tls(&settings.host)
    } else {
        Ok(SmtpStream::Plain(stream))
    }
}

fn smtp_client_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS 1.2 and TLS 1.3 are supported")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

enum SmtpStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
    #[cfg(test)]
    Test {
        io: Box<dyn SmtpIo>,
        tls_established: bool,
    },
}

#[cfg(test)]
trait SmtpIo: Read + Write {}

#[cfg(test)]
impl<T: Read + Write> SmtpIo for T {}

impl SmtpStream {
    fn is_tls(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Tls(_) => true,
            #[cfg(test)]
            Self::Test {
                tls_established, ..
            } => *tls_established,
        }
    }

    fn upgrade_tls(self, host: &str) -> Result<Self, SafeDeliveryError> {
        match self {
            Self::Plain(stream) => {
                let server_name = ServerName::try_from(host.to_owned())
                    .map_err(|_| SafeDeliveryError::PermanentSmtpFailure)?;
                let connection = ClientConnection::new(smtp_client_config(), server_name)
                    .map_err(|_| SafeDeliveryError::PermanentSmtpFailure)?;
                Ok(Self::Tls(Box::new(StreamOwned::new(connection, stream))))
            }
            #[cfg(test)]
            Self::Test {
                io,
                tls_established,
            } if !tls_established => Ok(Self::Test {
                io,
                tls_established: true,
            }),
            Self::Tls(_) => Err(SafeDeliveryError::PermanentSmtpFailure),
            #[cfg(test)]
            Self::Test { .. } => Err(SafeDeliveryError::PermanentSmtpFailure),
        }
    }
}

impl Read for SmtpStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buffer),
            Self::Tls(stream) => stream.read(buffer),
            #[cfg(test)]
            Self::Test { io, .. } => io.read(buffer),
        }
    }
}

impl Write for SmtpStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buffer),
            Self::Tls(stream) => stream.write(buffer),
            #[cfg(test)]
            Self::Test { io, .. } => io.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
            #[cfg(test)]
            Self::Test { io, .. } => io.flush(),
        }
    }
}

struct SmtpResponse {
    code: u16,
    lines: Vec<String>,
}

fn response_advertises(response: &SmtpResponse, capability: &str) -> bool {
    let expected = capability.to_ascii_uppercase();
    response.lines.iter().any(|line| {
        let Some(extension) = line.get(4..) else {
            return false;
        };
        let mut parts = extension.split_ascii_whitespace();
        let Some(name) = parts.next() else {
            return false;
        };
        let name = name.to_ascii_uppercase();
        if expected == "STARTTLS" {
            return name == "STARTTLS";
        }
        if expected == "AUTH PLAIN" {
            let mechanisms = if name == "AUTH" {
                parts.collect::<Vec<_>>()
            } else if let Some(first_mechanism) = name.strip_prefix("AUTH=") {
                std::iter::once(first_mechanism)
                    .chain(parts)
                    .collect::<Vec<_>>()
            } else {
                return false;
            };
            return mechanisms
                .iter()
                .any(|mechanism| mechanism.eq_ignore_ascii_case("PLAIN"));
        }
        name == expected
    })
}

fn smtp_command(stream: &mut SmtpStream, command: &str) -> Result<(), SafeDeliveryError> {
    if command.is_empty() || command.len() > 500 || command.chars().any(char::is_control) {
        return Err(SafeDeliveryError::PermanentSmtpFailure);
    }
    stream
        .write_all(command.as_bytes())
        .and_then(|()| stream.write_all(b"\r\n"))
        .and_then(|()| stream.flush())
        .map_err(|_| SafeDeliveryError::TemporarySmtpFailure)
}

fn expect_smtp_code(stream: &mut SmtpStream, expected: u16) -> Result<(), SafeDeliveryError> {
    let response = read_smtp_response(stream)?;
    if response.code == expected {
        Ok(())
    } else {
        Err(smtp_error_for_code(response.code))
    }
}

fn read_smtp_response(stream: &mut SmtpStream) -> Result<SmtpResponse, SafeDeliveryError> {
    let mut lines = Vec::new();
    let mut expected_code = None;
    loop {
        if lines.len() >= 100 {
            return Err(SafeDeliveryError::PermanentSmtpFailure);
        }
        let line = read_smtp_line(stream)?;
        if line.len() < 4 || !line.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
            return Err(SafeDeliveryError::PermanentSmtpFailure);
        }
        let code = line[..3]
            .parse::<u16>()
            .map_err(|_| SafeDeliveryError::PermanentSmtpFailure)?;
        let separator = line.as_bytes()[3];
        if !matches!(separator, b' ' | b'-') || expected_code.is_some_and(|value| value != code) {
            return Err(SafeDeliveryError::PermanentSmtpFailure);
        }
        expected_code = Some(code);
        lines.push(line);
        if separator == b' ' {
            return Ok(SmtpResponse { code, lines });
        }
    }
}

fn read_smtp_line(stream: &mut SmtpStream) -> Result<String, SafeDeliveryError> {
    let mut bytes = Vec::with_capacity(128);
    loop {
        let mut byte = [0_u8; 1];
        stream
            .read_exact(&mut byte)
            .map_err(|_| SafeDeliveryError::TemporarySmtpFailure)?;
        if byte[0] == b'\n' {
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            return String::from_utf8(bytes).map_err(|_| SafeDeliveryError::PermanentSmtpFailure);
        }
        if bytes.len() >= 1000 || byte[0] == b'\0' {
            return Err(SafeDeliveryError::PermanentSmtpFailure);
        }
        bytes.push(byte[0]);
    }
}

fn smtp_error_for_code(code: u16) -> SafeDeliveryError {
    match code {
        400..=499 => SafeDeliveryError::TemporarySmtpFailure,
        500..=599 => SafeDeliveryError::PermanentSmtpFailure,
        _ => SafeDeliveryError::PermanentSmtpFailure,
    }
}

fn smtp_message(
    settings: &SmtpSettings,
    notification: &NotificationRecord,
    sent_at: DateTime<Utc>,
) -> String {
    let encoded_subject = encode_rfc2047_subject(&notification.subject);
    let encoded_body = BASE64_STANDARD.encode(notification.body_text.as_bytes());
    let date_header = sent_at
        .with_timezone(&Tokyo)
        .format("%a, %d %b %Y %H:%M:%S %z");
    let wrapped_body = encoded_body
        .as_bytes()
        .chunks(76)
        .map(|line| std::str::from_utf8(line).expect("base64 output is ASCII"))
        .collect::<Vec<_>>()
        .join("\r\n");
    format!(
        "Date: {}\r\nFrom: <{}>\r\nTo: <{}>\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        date_header, settings.sender, notification.recipient, encoded_subject, wrapped_body
    )
}

fn encode_rfc2047_subject(subject: &str) -> String {
    let mut words = Vec::new();
    let mut chunk = String::new();
    let mut chunk_bytes = 0;
    for character in subject.chars() {
        if chunk_bytes + character.len_utf8() > 39 {
            words.push(format!(
                "=?UTF-8?B?{}?=",
                BASE64_STANDARD.encode(chunk.as_bytes())
            ));
            chunk.clear();
            chunk_bytes = 0;
        }
        chunk.push(character);
        chunk_bytes += character.len_utf8();
    }
    if !chunk.is_empty() {
        words.push(format!(
            "=?UTF-8?B?{}?=",
            BASE64_STANDARD.encode(chunk.as_bytes())
        ));
    }

    let mut header = String::new();
    let mut line_length = "Subject: ".len();
    for (index, word) in words.iter().enumerate() {
        if line_length + usize::from(index > 0) + word.len() > 76 {
            header.push_str("\r\n ");
            line_length = 1;
        } else if index > 0 {
            header.push(' ');
            line_length += 1;
        }
        line_length += word.len();
        header.push_str(word);
    }
    header
}

fn dot_stuff_message(message: &str) -> String {
    let mut stuffed = String::with_capacity(message.len() + 16);
    for line in message.split("\r\n") {
        if line.starts_with('.') {
            stuffed.push('.');
        }
        stuffed.push_str(line);
        stuffed.push_str("\r\n");
    }
    stuffed
}

pub async fn get_notification(
    pool: &SqlitePool,
    notification_id: &str,
) -> Result<Option<NotificationRecord>, NotificationOutboxError> {
    sqlx::query_as::<_, NotificationRecord>(
        "SELECT notification_id, deduplication_key, kind, target_staff_id, target_month, recipient, subject, body_text, status, attempt_count, last_error, created_at, updated_at, sent_at FROM notification_outbox WHERE notification_id = ?",
    )
    .bind(notification_id)
    .fetch_optional(pool)
    .await
    .map_err(NotificationOutboxError::Database)
}

pub async fn begin_notification_attempt(
    pool: &SqlitePool,
    notification_id: &str,
) -> Result<NotificationRecord, NotificationOutboxError> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(NotificationOutboxError::Database)?;
    let result = sqlx::query(
        "UPDATE notification_outbox SET status = 'sending', attempt_count = attempt_count + 1, last_error = NULL, updated_at = CURRENT_TIMESTAMP, sent_at = NULL WHERE notification_id = ? AND status IN ('pending', 'failed')",
    )
    .bind(notification_id)
    .execute(&mut *transaction)
    .await
    .map_err(NotificationOutboxError::Database)?;

    if result.rows_affected() != 1 {
        let exists = get_notification_in_transaction(&mut transaction, notification_id)
            .await
            .map_err(NotificationOutboxError::Database)?
            .is_some();
        transaction
            .commit()
            .await
            .map_err(NotificationOutboxError::Database)?;
        return Err(if exists {
            NotificationOutboxError::InvalidTransition
        } else {
            NotificationOutboxError::NotFound
        });
    }

    let notification = get_notification_in_transaction(&mut transaction, notification_id)
        .await
        .map_err(NotificationOutboxError::Database)?
        .ok_or(NotificationOutboxError::NotFound)?;
    transaction
        .commit()
        .await
        .map_err(NotificationOutboxError::Database)?;
    Ok(notification)
}

pub async fn mark_notification_sent(
    pool: &SqlitePool,
    notification_id: &str,
) -> Result<NotificationRecord, NotificationOutboxError> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(NotificationOutboxError::Database)?;
    let result = sqlx::query(
        "UPDATE notification_outbox SET status = 'sent', sent_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP, last_error = NULL WHERE notification_id = ? AND status = 'sending'",
    )
    .bind(notification_id)
    .execute(&mut *transaction)
    .await
    .map_err(NotificationOutboxError::Database)?;

    if result.rows_affected() != 1 {
        let exists = get_notification_in_transaction(&mut transaction, notification_id)
            .await
            .map_err(NotificationOutboxError::Database)?
            .is_some();
        transaction
            .commit()
            .await
            .map_err(NotificationOutboxError::Database)?;
        return Err(if exists {
            NotificationOutboxError::InvalidTransition
        } else {
            NotificationOutboxError::NotFound
        });
    }

    let notification = get_notification_in_transaction(&mut transaction, notification_id)
        .await
        .map_err(NotificationOutboxError::Database)?
        .ok_or(NotificationOutboxError::NotFound)?;
    transaction
        .commit()
        .await
        .map_err(NotificationOutboxError::Database)?;
    Ok(notification)
}

pub async fn mark_notification_failed(
    pool: &SqlitePool,
    notification_id: &str,
    error: SafeDeliveryError,
) -> Result<NotificationRecord, NotificationOutboxError> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(NotificationOutboxError::Database)?;
    let result = sqlx::query(
        "UPDATE notification_outbox SET status = 'failed', last_error = ?, updated_at = CURRENT_TIMESTAMP, sent_at = NULL WHERE notification_id = ? AND status = 'sending'",
    )
    .bind(error.code())
    .bind(notification_id)
    .execute(&mut *transaction)
    .await
    .map_err(NotificationOutboxError::Database)?;

    if result.rows_affected() != 1 {
        let exists = get_notification_in_transaction(&mut transaction, notification_id)
            .await
            .map_err(NotificationOutboxError::Database)?
            .is_some();
        transaction
            .commit()
            .await
            .map_err(NotificationOutboxError::Database)?;
        return Err(if exists {
            NotificationOutboxError::InvalidTransition
        } else {
            NotificationOutboxError::NotFound
        });
    }

    let notification = get_notification_in_transaction(&mut transaction, notification_id)
        .await
        .map_err(NotificationOutboxError::Database)?
        .ok_or(NotificationOutboxError::NotFound)?;
    transaction
        .commit()
        .await
        .map_err(NotificationOutboxError::Database)?;
    Ok(notification)
}

async fn get_notification_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    notification_id: &str,
) -> Result<Option<NotificationRecord>, sqlx::Error> {
    sqlx::query_as::<_, NotificationRecord>(
        "SELECT notification_id, deduplication_key, kind, target_staff_id, target_month, recipient, subject, body_text, status, attempt_count, last_error, created_at, updated_at, sent_at FROM notification_outbox WHERE notification_id = ?",
    )
    .bind(notification_id)
    .fetch_optional(&mut **transaction)
    .await
}

async fn get_notification_by_deduplication_key(
    pool: &SqlitePool,
    deduplication_key: &str,
) -> Result<Option<NotificationRecord>, NotificationOutboxError> {
    sqlx::query_as::<_, NotificationRecord>(
        "SELECT notification_id, deduplication_key, kind, target_staff_id, target_month, recipient, subject, body_text, status, attempt_count, last_error, created_at, updated_at, sent_at FROM notification_outbox WHERE deduplication_key = ?",
    )
    .bind(deduplication_key)
    .fetch_optional(pool)
    .await
    .map_err(NotificationOutboxError::Database)
}

fn validate_notification_draft(draft: &NotificationDraft) -> Result<(), NotificationOutboxError> {
    let bounded_text = |value: &str, max_chars: usize| {
        !value.trim().is_empty()
            && value.trim() == value
            && value.chars().count() <= max_chars
            && !value.chars().any(char::is_control)
    };
    if !bounded_text(&draft.deduplication_key, 256)
        || !bounded_text(&draft.kind, 100)
        || !bounded_text(&draft.target_staff_id, 128)
        || draft.target_month.len() != 7
        || NaiveDate::parse_from_str(&format!("{}-01", draft.target_month), "%Y-%m-%d").is_err()
        || !valid_mailbox(&draft.recipient)
        || draft.subject.trim().is_empty()
        || draft.subject.chars().count() > 500
        || draft
            .subject
            .chars()
            .any(|character| character.is_control())
        || draft.body_text.trim().is_empty()
        || draft.body_text.chars().count() > 20_000
        || draft
            .body_text
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(NotificationOutboxError::InvalidInput);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logged_notification_errors_do_not_render_database_details() {
        let sentinel = "SESSION-SENTINEL QR-SENTINEL EMAIL-SENTINEL PAYROLL-SENTINEL";
        let database_error = sqlx::Error::Protocol(sentinel.to_owned());
        let error = NotificationJobError::Outbox(NotificationOutboxError::Database(database_error));

        let display = error.to_string();
        assert_eq!(display, "shift reminder outbox operation failed");
        assert!(!display.contains(sentinel));
    }

    #[test]
    fn reminder_date_selection_handles_first_day_month_end_and_leap_year() {
        assert_eq!(
            reminder_target_month(NaiveDate::from_ymd_opt(2026, 1, 29).unwrap(), 1),
            Some((
                "2026-02".to_owned(),
                NaiveDate::from_ymd_opt(2026, 2, 1).unwrap()
            ))
        );
        assert_eq!(
            reminder_target_month(NaiveDate::from_ymd_opt(2026, 2, 25).unwrap(), 31),
            Some((
                "2026-02".to_owned(),
                NaiveDate::from_ymd_opt(2026, 2, 28).unwrap()
            ))
        );
        assert_eq!(
            reminder_target_month(NaiveDate::from_ymd_opt(2028, 2, 26).unwrap(), 31),
            Some((
                "2028-02".to_owned(),
                NaiveDate::from_ymd_opt(2028, 2, 29).unwrap()
            ))
        );
        assert_eq!(
            reminder_target_month(NaiveDate::from_ymd_opt(2026, 2, 24).unwrap(), 28),
            None
        );
    }

    #[test]
    fn smtp_message_encodes_japanese_headers_and_dot_stuffs_data() {
        let settings = SmtpSettings {
            host: "smtp.example.test".to_owned(),
            port: 587,
            sender: "from@example.test".to_owned(),
        };
        let notification = NotificationRecord {
            notification_id: "N1".to_owned(),
            deduplication_key: "shift-deadline:U1:2026-11".to_owned(),
            kind: "shift_deadline".to_owned(),
            target_staff_id: "U1".to_owned(),
            target_month: "2026-11".to_owned(),
            recipient: "to@example.test".to_owned(),
            subject: "希望シフトの締切".to_owned(),
            body_text: "11月の締切です。".to_owned(),
            status: "sending".to_owned(),
            attempt_count: 1,
            last_error: None,
            created_at: "2026-10-20 00:00:00".to_owned(),
            updated_at: "2026-10-20 00:00:00".to_owned(),
            sent_at: None,
        };
        let message = smtp_message(
            &settings,
            &notification,
            DateTime::<Utc>::from_timestamp(0, 0).unwrap(),
        );
        assert!(message.contains("Date: Thu, 01 Jan 1970 09:00:00 +0900"));
        assert!(message.contains("Subject: =?UTF-8?B?"));
        assert!(!message.contains("希望シフト"));
        assert!(message.contains("Content-Transfer-Encoding: base64"));
        let long_subject = encode_rfc2047_subject(&"希望シフト".repeat(100));
        assert!(long_subject.contains("\r\n "));
        assert!(long_subject.split_whitespace().all(|word| word.len() <= 75));
        assert_eq!(
            dot_stuff_message("first\r\n.leading\r\n"),
            "first\r\n..leading\r\n\r\n"
        );
    }

    #[test]
    fn smtp_tls_client_configuration_uses_a_concrete_crypto_provider() {
        let server_name = ServerName::try_from("smtp.example.test".to_owned()).unwrap();
        let connection = ClientConnection::new(smtp_client_config(), server_name);
        assert!(connection.is_ok());
    }

    #[test]
    fn smtp_auth_is_never_sent_before_starttls() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let settings = SmtpSettings {
            host: "smtp.example.test".to_owned(),
            port: 587,
            sender: "from@example.test".to_owned(),
        };
        let notification = NotificationRecord {
            notification_id: "N1".to_owned(),
            deduplication_key: "tls-check:U1:2026-11".to_owned(),
            kind: "shift_deadline".to_owned(),
            target_staff_id: "U1".to_owned(),
            target_month: "2026-11".to_owned(),
            recipient: "to@example.test".to_owned(),
            subject: "Reminder".to_owned(),
            body_text: "Reminder body".to_owned(),
            status: "sending".to_owned(),
            attempt_count: 1,
            last_error: None,
            created_at: "2026-10-20 00:00:00".to_owned(),
            updated_at: "2026-10-20 00:00:00".to_owned(),
            sent_at: None,
        };

        assert_eq!(
            send_smtp_over_stream(
                &settings,
                "never-send-in-cleartext",
                &notification,
                SmtpStream::Test {
                    io: Box::new(TestSmtpIo {
                        input: io::Cursor::new(
                            b"220 smtp.example.test ready\r\n250-smtp.example.test\r\n250 PIPELINING\r\n"
                                .to_vec(),
                        ),
                        output: output.clone(),
                    }),
                    tls_established: false,
                }
            ),
            Err(SafeDeliveryError::PermanentSmtpFailure)
        );
        let commands = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert_eq!(commands, "EHLO pallog.local\r\n");
        assert!(!commands.to_ascii_uppercase().contains("AUTH"));
        assert!(!commands.contains("never-send-in-cleartext"));
    }

    #[test]
    fn smtp_starttls_flow_authenticates_and_submits_data_after_tls_only() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let settings = SmtpSettings {
            host: "smtp.example.test".to_owned(),
            port: 587,
            sender: "from@example.test".to_owned(),
        };
        let notification = NotificationRecord {
            notification_id: "N1".to_owned(),
            deduplication_key: "tls-success:U1:2026-11".to_owned(),
            kind: "shift_deadline".to_owned(),
            target_staff_id: "U1".to_owned(),
            target_month: "2026-11".to_owned(),
            recipient: "to@example.test".to_owned(),
            subject: "Reminder".to_owned(),
            body_text: "Reminder body".to_owned(),
            status: "sending".to_owned(),
            attempt_count: 1,
            last_error: None,
            created_at: "2026-10-20 00:00:00".to_owned(),
            updated_at: "2026-10-20 00:00:00".to_owned(),
            sent_at: None,
        };
        let replies = concat!(
            "220 smtp.example.test ready\r\n",
            "250-smtp.example.test\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n",
            "220 begin TLS\r\n",
            "250-smtp.example.test\r\n250 AUTH PLAIN\r\n",
            "235 authenticated\r\n",
            "250 sender accepted\r\n",
            "250 recipient accepted\r\n",
            "354 send message\r\n",
            "250 message accepted\r\n",
            "221 goodbye\r\n"
        );

        assert_eq!(
            send_smtp_over_stream(
                &settings,
                "smtp-secret",
                &notification,
                SmtpStream::Test {
                    io: Box::new(TestSmtpIo {
                        input: io::Cursor::new(replies.as_bytes().to_vec()),
                        output: output.clone(),
                    }),
                    tls_established: false,
                }
            ),
            Ok(())
        );
        let commands = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let starttls_position = commands.find("STARTTLS\r\n").unwrap();
        let auth_position = commands.find("AUTH PLAIN ").unwrap();
        let data_position = commands.find("DATA\r\n").unwrap();
        assert!(starttls_position < auth_position);
        assert!(auth_position < data_position);
        assert!(commands.ends_with(".\r\nQUIT\r\n"));
        assert!(!commands.contains("smtp-secret"));
    }

    #[test]
    fn smtp_auth_is_not_sent_when_plain_is_not_advertised_after_starttls() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let settings = SmtpSettings {
            host: "smtp.example.test".to_owned(),
            port: 587,
            sender: "from@example.test".to_owned(),
        };
        let notification = test_notification();
        let replies = concat!(
            "220 smtp.example.test ready\r\n",
            "250-smtp.example.test\r\n250 STARTTLS\r\n",
            "220 begin TLS\r\n",
            "250-smtp.example.test\r\n250 HELP\r\n"
        );

        assert_eq!(
            send_smtp_over_stream(
                &settings,
                "never-send-unsupported-auth",
                &notification,
                test_smtp_stream(replies, output.clone(), false),
            ),
            Err(SafeDeliveryError::PermanentSmtpFailure)
        );
        let commands = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(commands.contains("STARTTLS\r\n"));
        assert!(!commands.to_ascii_uppercase().contains("AUTH"));
        assert!(!commands.contains("never-send-unsupported-auth"));
    }

    #[test]
    fn smtp_implicit_tls_requires_a_tls_stream_before_any_command() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let settings = SmtpSettings {
            host: "smtp.example.test".to_owned(),
            port: 465,
            sender: "from@example.test".to_owned(),
        };

        assert_eq!(
            send_smtp_over_stream(
                &settings,
                "never-send-in-cleartext",
                &test_notification(),
                test_smtp_stream("220 smtp.example.test ready\r\n", output.clone(), false),
            ),
            Err(SafeDeliveryError::PermanentSmtpFailure)
        );
        assert!(output.lock().unwrap().is_empty());
    }

    #[test]
    fn smtp_implicit_tls_skips_starttls_and_uses_advertised_auth_plain() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let settings = SmtpSettings {
            host: "smtp.example.test".to_owned(),
            port: 465,
            sender: "from@example.test".to_owned(),
        };
        let replies = concat!(
            "220 smtp.example.test ready\r\n",
            "250-smtp.example.test\r\n250-AUTH=PLAIN LOGIN\r\n250 PIPELINING\r\n",
            "235 authenticated\r\n",
            "250 sender accepted\r\n",
            "250 recipient accepted\r\n",
            "354 send message\r\n",
            "250 message accepted\r\n",
            "221 goodbye\r\n"
        );

        assert_eq!(
            send_smtp_over_stream(
                &settings,
                "smtp-secret",
                &test_notification(),
                test_smtp_stream(replies, output.clone(), true),
            ),
            Ok(())
        );
        let commands = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(!commands.contains("STARTTLS"));
        assert!(
            commands.find("EHLO pallog.local").unwrap() < commands.find("AUTH PLAIN ").unwrap()
        );
    }

    #[test]
    fn smtp_capability_parsing_rejects_substrings_and_accepts_auth_syntax() {
        let response = SmtpResponse {
            code: 250,
            lines: vec![
                "250-NOSTARTTLS".to_owned(),
                "250-AUTH=LOGIN PLAIN".to_owned(),
                "250 HELP".to_owned(),
            ],
        };
        assert!(!response_advertises(&response, "STARTTLS"));
        assert!(response_advertises(&response, "AUTH PLAIN"));
        assert_eq!(
            smtp_error_for_code(421),
            SafeDeliveryError::TemporarySmtpFailure
        );
        assert_eq!(
            smtp_error_for_code(550),
            SafeDeliveryError::PermanentSmtpFailure
        );
    }

    fn test_smtp_stream(
        replies: &str,
        output: Arc<std::sync::Mutex<Vec<u8>>>,
        tls_established: bool,
    ) -> SmtpStream {
        SmtpStream::Test {
            io: Box::new(TestSmtpIo {
                input: io::Cursor::new(replies.as_bytes().to_vec()),
                output,
            }),
            tls_established,
        }
    }

    fn test_notification() -> NotificationRecord {
        NotificationRecord {
            notification_id: "N1".to_owned(),
            deduplication_key: "tls-check:U1:2026-11".to_owned(),
            kind: "shift_deadline".to_owned(),
            target_staff_id: "U1".to_owned(),
            target_month: "2026-11".to_owned(),
            recipient: "to@example.test".to_owned(),
            subject: "Reminder".to_owned(),
            body_text: "Reminder body".to_owned(),
            status: "sending".to_owned(),
            attempt_count: 1,
            last_error: None,
            created_at: "2026-10-20 00:00:00".to_owned(),
            updated_at: "2026-10-20 00:00:00".to_owned(),
            sent_at: None,
        }
    }

    struct TestSmtpIo {
        input: io::Cursor<Vec<u8>>,
        output: Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl Read for TestSmtpIo {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for TestSmtpIo {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.output.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
