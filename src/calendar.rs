use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand_core::{OsRng, RngCore};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use url::Url;

const GOOGLE_AUTHORIZATION_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_CALENDAR_API_ENDPOINT: &str =
    "https://www.googleapis.com/calendar/v3/calendars/primary/events";
const GOOGLE_CALENDAR_SCOPE: &str = "https://www.googleapis.com/auth/calendar.events";
const LINK_TRANSACTION_TTL_SECONDS: i64 = 5 * 60;
const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
const HTTP_CONCURRENCY: usize = 4;
const TOKEN_NONCE_BYTES: usize = 12;
const TOKEN_FORMAT_VERSION: u8 = 1;

static HTTP_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub type CalendarHttpFuture<'a> =
    Pin<Box<dyn Future<Output = Result<CalendarHttpResponse, CalendarHttpError>> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalendarHttpMethod {
    Get,
    PostForm,
    Put,
    Delete,
}

/// HTTP request is limited to fixed Google OAuth and Calendar HTTPS endpoints.
#[derive(Clone)]
pub struct CalendarHttpRequest {
    pub method: CalendarHttpMethod,
    pub url: String,
    pub body: Option<Vec<u8>>,
    headers: Vec<(String, String)>,
}

impl CalendarHttpRequest {
    fn get(url: String, access_token: &str) -> Self {
        let mut request = Self::new(CalendarHttpMethod::Get, url, None);
        request.add_bearer(access_token);
        request
    }

    fn post_form(body: Vec<u8>) -> Self {
        Self::new(
            CalendarHttpMethod::PostForm,
            GOOGLE_TOKEN_ENDPOINT.to_owned(),
            Some(body),
        )
    }

    fn put_json(url: String, access_token: &str, body: Vec<u8>) -> Self {
        let mut request = Self::new(CalendarHttpMethod::Put, url, Some(body));
        request.add_bearer(access_token);
        request
            .headers
            .push(("content-type".to_owned(), "application/json".to_owned()));
        request
    }

    fn delete(url: String, access_token: &str) -> Self {
        let mut request = Self::new(CalendarHttpMethod::Delete, url, None);
        request.add_bearer(access_token);
        request
    }

    fn new(method: CalendarHttpMethod, url: String, body: Option<Vec<u8>>) -> Self {
        Self {
            method,
            url,
            body,
            headers: Vec::new(),
        }
    }

    fn add_bearer(&mut self, access_token: &str) {
        self.headers
            .push(("authorization".to_owned(), format!("Bearer {access_token}")));
    }
}

#[derive(Clone)]
pub struct CalendarHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalendarHttpError;

impl Display for CalendarHttpError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Google Calendar provider request failed")
    }
}

impl Error for CalendarHttpError {}

pub trait CalendarHttpClient: Send + Sync {
    fn send<'a>(&'a self, request: CalendarHttpRequest) -> CalendarHttpFuture<'a>;
}

/// OAuth settings for linking a staff member's Google Calendar account.
#[derive(Clone)]
pub struct GoogleCalendarConfig {
    client_id: String,
    client_secret: String,
    redirect_uri: Url,
    token_encryption_key: [u8; 32],
}

impl GoogleCalendarConfig {
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: &str,
        token_encryption_key: [u8; 32],
    ) -> Result<Self, GoogleCalendarError> {
        let client_id = client_id.into();
        let client_secret = client_secret.into();
        if !valid_config_string(&client_id) || !valid_config_string(&client_secret) {
            return Err(GoogleCalendarError::InvalidConfiguration);
        }
        let redirect_uri =
            Url::parse(redirect_uri).map_err(|_| GoogleCalendarError::InvalidConfiguration)?;
        let loopback_http = redirect_uri.scheme() == "http"
            && redirect_uri
                .host_str()
                .is_some_and(|host| matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1"));
        if (redirect_uri.scheme() != "https" && !loopback_http)
            || redirect_uri.host_str().is_none()
            || !redirect_uri.username().is_empty()
            || redirect_uri.password().is_some()
            || redirect_uri.path() != "/api/auth/google-calendar/callback"
            || redirect_uri.query().is_some()
            || redirect_uri.fragment().is_some()
        {
            return Err(GoogleCalendarError::InvalidConfiguration);
        }
        Ok(Self {
            client_id,
            client_secret,
            redirect_uri,
            token_encryption_key,
        })
    }

    pub fn from_env() -> Option<Self> {
        let encoded_key = std::env::var("PALLOG_GOOGLE_CALENDAR_TOKEN_KEY").ok()?;
        let decoded_key = STANDARD.decode(encoded_key).ok()?;
        let token_encryption_key: [u8; 32] = decoded_key.try_into().ok()?;
        Self::new(
            std::env::var("PALLOG_GOOGLE_CLIENT_ID").ok()?,
            std::env::var("PALLOG_GOOGLE_CLIENT_SECRET").ok()?,
            &std::env::var("PALLOG_GOOGLE_CALENDAR_REDIRECT_URI").ok()?,
            token_encryption_key,
        )
        .ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoogleCalendarError {
    InvalidConfiguration,
    InvalidRequest,
    Database,
    Provider,
    NotLinked,
    NotAdmin,
    StoreCalendarNotConfigured,
    InvalidCalendarId,
    CalendarAccessDenied,
    Encryption,
    Clock,
}

impl Display for GoogleCalendarError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfiguration => "Google Calendar configuration is invalid",
            Self::InvalidRequest => "Google Calendar request is invalid",
            Self::Database => "Google Calendar operation failed",
            Self::Provider => "Google Calendar provider request failed",
            Self::NotLinked => "Google Calendar is not linked",
            Self::NotAdmin => "Google Calendar store sync requires an administrator",
            Self::StoreCalendarNotConfigured => "store Google Calendar is not configured",
            Self::InvalidCalendarId => "Google Calendar ID was not found",
            Self::CalendarAccessDenied => "Google Calendar access is not permitted",
            Self::Encryption => "Google Calendar token encryption failed",
            Self::Clock => "system clock is unavailable",
        })
    }
}

impl Error for GoogleCalendarError {}

#[derive(Clone)]
pub struct CalendarLinkStart {
    pub authorization_url: String,
    pub state_cookie: String,
    pub verifier_cookie: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalendarSyncSummary {
    pub upserted: usize,
    pub deleted: usize,
}

pub struct GoogleCalendarService {
    config: GoogleCalendarConfig,
    http: Arc<dyn CalendarHttpClient>,
}

#[derive(Clone, Default)]
pub struct CalendarMethods {
    service: Option<Arc<GoogleCalendarService>>,
}

impl CalendarMethods {
    pub fn new(service: Option<Arc<GoogleCalendarService>>) -> Self {
        Self { service }
    }

    pub fn from_env() -> Self {
        let service = if CurlCalendarHttpClient::is_available() {
            GoogleCalendarConfig::from_env().map(|config| {
                Arc::new(GoogleCalendarService::new(
                    config,
                    Arc::new(CurlCalendarHttpClient),
                ))
            })
        } else {
            None
        };
        Self { service }
    }

    pub(crate) fn service(&self) -> Option<Arc<GoogleCalendarService>> {
        self.service.clone()
    }
}

impl GoogleCalendarService {
    pub fn new(config: GoogleCalendarConfig, http: Arc<dyn CalendarHttpClient>) -> Self {
        Self { config, http }
    }

    pub async fn begin_link(
        &self,
        pool: &SqlitePool,
        staff_id: &str,
    ) -> Result<CalendarLinkStart, GoogleCalendarError> {
        if !valid_staff_id(staff_id) {
            return Err(GoogleCalendarError::InvalidRequest);
        }
        let now = unix_now()?;
        sqlx::query("DELETE FROM google_calendar_link_transactions WHERE expires_at <= ?")
            .bind(now)
            .execute(pool)
            .await
            .map_err(|_| GoogleCalendarError::Database)?;

        let state = random_url_token()?;
        let verifier = random_url_token()?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let inserted = sqlx::query(
            "INSERT INTO google_calendar_link_transactions (state_hash, staff_id, expires_at) SELECT ?, staff_id, ? FROM staff WHERE staff_id = ? AND status = 'active'",
        )
        .bind(Sha256::digest(state.as_bytes()).as_slice())
        .bind(now.saturating_add(LINK_TRANSACTION_TTL_SECONDS))
        .bind(staff_id)
        .execute(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?;
        if inserted.rows_affected() != 1 {
            return Err(GoogleCalendarError::InvalidRequest);
        }

        let mut authorization_url =
            Url::parse(GOOGLE_AUTHORIZATION_ENDPOINT).map_err(|_| GoogleCalendarError::Provider)?;
        authorization_url.query_pairs_mut().extend_pairs([
            ("client_id", self.config.client_id.as_str()),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("response_type", "code"),
            ("scope", GOOGLE_CALENDAR_SCOPE),
            ("state", state.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("access_type", "offline"),
            ("prompt", "consent"),
        ]);
        Ok(CalendarLinkStart {
            authorization_url: authorization_url.into(),
            state_cookie: state,
            verifier_cookie: verifier,
        })
    }

    pub async fn complete_link(
        &self,
        pool: &SqlitePool,
        state: &str,
        state_cookie: &str,
        verifier_cookie: &str,
        code: &str,
    ) -> Result<bool, GoogleCalendarError> {
        if !state_cookie_matches(state, state_cookie)
            || !valid_code_verifier(verifier_cookie)
            || code.is_empty()
            || code.len() > 4096
        {
            return Ok(false);
        }
        let Some(staff_id) = consume_link_transaction(pool, state).await? else {
            return Ok(false);
        };

        let body = form_body([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
            ("code_verifier", verifier_cookie),
        ]);
        let response = self
            .http
            .send(CalendarHttpRequest::post_form(body))
            .await
            .map_err(|_| GoogleCalendarError::Provider)?;
        if response.status != 200 || response.body.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(GoogleCalendarError::Provider);
        }
        let tokens: GoogleTokenResponse =
            serde_json::from_slice(&response.body).map_err(|_| GoogleCalendarError::Provider)?;
        if !tokens.valid_access_token()
            || !tokens.token_type.eq_ignore_ascii_case("bearer")
            || !tokens
                .scope
                .split_ascii_whitespace()
                .any(|scope| scope == GOOGLE_CALENDAR_SCOPE)
        {
            return Err(GoogleCalendarError::Provider);
        }
        let refresh_token = if let Some(refresh_token) =
            tokens.refresh_token.filter(|token| valid_secret(token))
        {
            refresh_token
        } else {
            let existing = sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT encrypted_refresh_token FROM google_calendar_connections WHERE staff_id = ?",
            )
            .bind(&staff_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| GoogleCalendarError::Database)?;
            let Some(encrypted) = existing else {
                return Err(GoogleCalendarError::Provider);
            };
            self.decrypt_refresh_token(&staff_id, &encrypted)?
        };
        let encrypted = self.encrypt_refresh_token(&staff_id, &refresh_token)?;
        let saved = sqlx::query(
            "INSERT INTO google_calendar_connections (staff_id, encrypted_refresh_token) SELECT staff_id, ? FROM staff WHERE staff_id = ? AND status = 'active' ON CONFLICT(staff_id) DO UPDATE SET encrypted_refresh_token = excluded.encrypted_refresh_token, linked_at = CURRENT_TIMESTAMP",
        )
        .bind(encrypted)
        .bind(&staff_id)
        .execute(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?;
        Ok(saved.rows_affected() == 1)
    }

    pub async fn is_linked(
        &self,
        pool: &SqlitePool,
        staff_id: &str,
    ) -> Result<bool, GoogleCalendarError> {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM google_calendar_connections WHERE staff_id = ?)",
        )
        .bind(staff_id)
        .fetch_one(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)
    }

    pub async fn sync_store_calendar(
        &self,
        pool: &SqlitePool,
        actor_staff_id: &str,
        store_id: &str,
        month: &str,
    ) -> Result<CalendarSyncSummary, GoogleCalendarError> {
        let Some((month_start, next_month_start)) = month_bounds(month) else {
            return Err(GoogleCalendarError::InvalidRequest);
        };
        if !valid_staff_id(actor_staff_id) || !valid_staff_id(store_id) {
            return Err(GoogleCalendarError::InvalidRequest);
        }
        let is_admin: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND role = 'admin' AND status = 'active')",
        )
        .bind(actor_staff_id)
        .fetch_one(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?;
        if !is_admin {
            return Err(GoogleCalendarError::NotAdmin);
        }

        let calendar_id = sqlx::query_scalar::<_, String>(
            "SELECT settings.setting_value FROM store_settings AS settings INNER JOIN stores ON stores.store_id = settings.store_id WHERE settings.store_id = ? AND settings.setting_key = 'calendarId' AND stores.status = 'active'",
        )
        .bind(store_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?
        .ok_or(GoogleCalendarError::StoreCalendarNotConfigured)?;
        if !valid_config_string(&calendar_id) || calendar_id.len() > 256 {
            return Err(GoogleCalendarError::InvalidRequest);
        }

        let encrypted = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT encrypted_refresh_token FROM google_calendar_connections WHERE staff_id = ?",
        )
        .bind(actor_staff_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?
        .ok_or(GoogleCalendarError::NotLinked)?;
        let refresh_token = self.decrypt_refresh_token(actor_staff_id, &encrypted)?;
        let access_token = self.refresh_access_token(&refresh_token).await?;

        let shifts = sqlx::query_as::<_, CalendarShift>(
            "SELECT shift.shift_id, shift.store_id, stores.name AS store_name, staff.name AS staff_name, stores.timezone, shift.shift_date, shift.start_time, shift.end_time FROM confirmed_shifts AS shift INNER JOIN stores ON stores.store_id = shift.store_id INNER JOIN staff ON staff.staff_id = shift.staff_id WHERE shift.store_id = ? AND shift.status = 'confirmed' AND shift.shift_date >= ? AND shift.shift_date < ? ORDER BY shift.shift_date, shift.start_time, staff.name",
        )
        .bind(store_id)
        .bind(&month_start)
        .bind(&next_month_start)
        .fetch_all(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?;

        let prior_mappings = sqlx::query_as::<_, StoreCalendarMapping>(
            "SELECT shift_id, event_id, calendar_id FROM google_calendar_store_sync_events WHERE store_id = ?",
        )
        .bind(store_id)
        .fetch_all(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?;

        let mut desired_ids = Vec::with_capacity(shifts.len());
        let mut upserted = 0;
        let mut deleted = 0;
        for shift in shifts {
            let event_id = event_id_for_shift(&shift.shift_id);
            if let Some(prior) = prior_mappings
                .iter()
                .find(|mapping| mapping.shift_id == shift.shift_id)
                && prior.calendar_id != calendar_id
            {
                self.delete_calendar_event(&prior.calendar_id, &prior.event_id, &access_token)
                    .await?;
                deleted += 1;
            }
            let payload = store_calendar_event_payload(&shift, &event_id)?;
            let response = self
                .http
                .send(CalendarHttpRequest::put_json(
                    calendar_event_url(&calendar_id, &event_id)?,
                    &access_token,
                    payload,
                ))
                .await
                .map_err(|_| GoogleCalendarError::Provider)?;
            if !matches!(response.status, 200 | 201)
                || response.body.len() > MAX_HTTP_RESPONSE_BYTES
            {
                return Err(GoogleCalendarError::Provider);
            }
            sqlx::query(
                "INSERT INTO google_calendar_store_sync_events (store_id, shift_id, event_id, calendar_id, shift_date) VALUES (?, ?, ?, ?, ?) ON CONFLICT(store_id, shift_id) DO UPDATE SET event_id = excluded.event_id, calendar_id = excluded.calendar_id, shift_date = excluded.shift_date, synced_at = CURRENT_TIMESTAMP",
            )
            .bind(store_id)
            .bind(&shift.shift_id)
            .bind(&event_id)
            .bind(&calendar_id)
            .bind(&shift.shift_date)
            .execute(pool)
            .await
            .map_err(|_| GoogleCalendarError::Database)?;
            desired_ids.push(shift.shift_id);
            upserted += 1;
        }

        let current_mappings = sqlx::query_as::<_, StoreCalendarStaleMapping>(
            "SELECT mapping.shift_id, mapping.event_id, mapping.calendar_id, mapping.shift_date, shift.store_id AS current_store_id, shift.shift_date AS current_shift_date, shift.status AS current_status FROM google_calendar_store_sync_events AS mapping INNER JOIN confirmed_shifts AS shift ON shift.shift_id = mapping.shift_id WHERE mapping.store_id = ?",
        )
        .bind(store_id)
        .fetch_all(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?;
        for mapping in current_mappings {
            if desired_ids
                .iter()
                .any(|desired| desired == &mapping.shift_id)
            {
                continue;
            }
            let in_target_month =
                mapping.shift_date >= month_start && mapping.shift_date < next_month_start;
            let stale = in_target_month
                || mapping.current_store_id != store_id
                || mapping.current_status != "confirmed"
                || mapping.current_shift_date != mapping.shift_date;
            if !stale {
                continue;
            }
            self.delete_calendar_event(&mapping.calendar_id, &mapping.event_id, &access_token)
                .await?;
            sqlx::query(
                "DELETE FROM google_calendar_store_sync_events WHERE store_id = ? AND shift_id = ?",
            )
            .bind(store_id)
            .bind(&mapping.shift_id)
            .execute(pool)
            .await
            .map_err(|_| GoogleCalendarError::Database)?;
            deleted += 1;
        }
        Ok(CalendarSyncSummary { upserted, deleted })
    }

    pub async fn verify_store_calendar_access(
        &self,
        pool: &SqlitePool,
        actor_staff_id: &str,
        calendar_id: &str,
    ) -> Result<(), GoogleCalendarError> {
        if !valid_staff_id(actor_staff_id) || !valid_calendar_id(calendar_id) {
            return Err(GoogleCalendarError::InvalidRequest);
        }
        let is_admin: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ? AND role = 'admin' AND status = 'active')",
        )
        .bind(actor_staff_id)
        .fetch_one(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?;
        if !is_admin {
            return Err(GoogleCalendarError::NotAdmin);
        }

        let encrypted = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT encrypted_refresh_token FROM google_calendar_connections WHERE staff_id = ?",
        )
        .bind(actor_staff_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?
        .ok_or(GoogleCalendarError::NotLinked)?;
        let refresh_token = self.decrypt_refresh_token(actor_staff_id, &encrypted)?;
        let access_token = self.refresh_access_token(&refresh_token).await?;

        let response = self
            .http
            .send(CalendarHttpRequest::get(
                calendar_events_list_url(calendar_id)?,
                &access_token,
            ))
            .await
            .map_err(|_| GoogleCalendarError::Provider)?;
        match response.status {
            404 => Err(GoogleCalendarError::InvalidCalendarId),
            403 => Err(GoogleCalendarError::CalendarAccessDenied),
            200 if response.body.len() <= MAX_HTTP_RESPONSE_BYTES
                && serde_json::from_slice::<serde_json::Value>(&response.body)
                    .is_ok_and(|body| body.is_object()) =>
            {
                Ok(())
            }
            _ => Err(GoogleCalendarError::Provider),
        }
    }

    pub async fn sync_personal_calendar(
        &self,
        pool: &SqlitePool,
        staff_id: &str,
        month: &str,
    ) -> Result<CalendarSyncSummary, GoogleCalendarError> {
        let Some((month_start, next_month_start)) = month_bounds(month) else {
            return Err(GoogleCalendarError::InvalidRequest);
        };
        let encrypted = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT encrypted_refresh_token FROM google_calendar_connections WHERE staff_id = ?",
        )
        .bind(staff_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?
        .ok_or(GoogleCalendarError::NotLinked)?;
        let refresh_token = self.decrypt_refresh_token(staff_id, &encrypted)?;
        let access_token = self.refresh_access_token(&refresh_token).await?;

        let shifts = sqlx::query_as::<_, CalendarShift>(
            "SELECT shift.shift_id, shift.store_id, stores.name AS store_name, staff.name AS staff_name, stores.timezone, shift.shift_date, shift.start_time, shift.end_time FROM confirmed_shifts AS shift INNER JOIN stores ON stores.store_id = shift.store_id INNER JOIN staff ON staff.staff_id = shift.staff_id WHERE shift.staff_id = ? AND shift.status = 'confirmed' AND shift.shift_date >= ? AND shift.shift_date < ? ORDER BY shift.shift_date, shift.start_time, shift.store_id",
        )
        .bind(staff_id)
        .bind(&month_start)
        .bind(&next_month_start)
        .fetch_all(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?;

        let mut desired_ids = Vec::with_capacity(shifts.len());
        let mut upserted = 0;
        for shift in shifts {
            let event_id = event_id_for_shift(&shift.shift_id);
            let payload = calendar_event_payload(&shift, &event_id)?;
            let request = CalendarHttpRequest::put_json(
                format!("{GOOGLE_CALENDAR_API_ENDPOINT}/{event_id}"),
                &access_token,
                payload,
            );
            let response = self
                .http
                .send(request)
                .await
                .map_err(|_| GoogleCalendarError::Provider)?;
            if !matches!(response.status, 200 | 201)
                || response.body.len() > MAX_HTTP_RESPONSE_BYTES
            {
                return Err(GoogleCalendarError::Provider);
            }
            sqlx::query(
                "INSERT INTO google_calendar_sync_events (staff_id, shift_id, event_id, store_id, shift_date) VALUES (?, ?, ?, ?, ?) ON CONFLICT(staff_id, shift_id) DO UPDATE SET event_id = excluded.event_id, store_id = excluded.store_id, shift_date = excluded.shift_date, synced_at = CURRENT_TIMESTAMP",
            )
            .bind(staff_id)
            .bind(&shift.shift_id)
            .bind(&event_id)
            .bind(&shift.store_id)
            .bind(&shift.shift_date)
            .execute(pool)
            .await
            .map_err(|_| GoogleCalendarError::Database)?;
            desired_ids.push(shift.shift_id);
            upserted += 1;
        }

        let prior_ids = sqlx::query_scalar::<_, String>(
            "SELECT shift_id FROM google_calendar_sync_events WHERE staff_id = ? AND shift_date >= ? AND shift_date < ?",
        )
        .bind(staff_id)
        .bind(&month_start)
        .bind(&next_month_start)
        .fetch_all(pool)
        .await
        .map_err(|_| GoogleCalendarError::Database)?;
        let mut deleted = 0;
        for shift_id in prior_ids {
            if desired_ids.iter().any(|desired| desired == &shift_id) {
                continue;
            }
            let event_id = event_id_for_shift(&shift_id);
            let response = self
                .http
                .send(CalendarHttpRequest::delete(
                    format!("{GOOGLE_CALENDAR_API_ENDPOINT}/{event_id}"),
                    &access_token,
                ))
                .await
                .map_err(|_| GoogleCalendarError::Provider)?;
            if !matches!(response.status, 204 | 404) {
                return Err(GoogleCalendarError::Provider);
            }
            sqlx::query(
                "DELETE FROM google_calendar_sync_events WHERE staff_id = ? AND shift_id = ?",
            )
            .bind(staff_id)
            .bind(&shift_id)
            .execute(pool)
            .await
            .map_err(|_| GoogleCalendarError::Database)?;
            deleted += 1;
        }
        Ok(CalendarSyncSummary { upserted, deleted })
    }

    async fn delete_calendar_event(
        &self,
        calendar_id: &str,
        event_id: &str,
        access_token: &str,
    ) -> Result<(), GoogleCalendarError> {
        let response = self
            .http
            .send(CalendarHttpRequest::delete(
                calendar_event_url(calendar_id, event_id)?,
                access_token,
            ))
            .await
            .map_err(|_| GoogleCalendarError::Provider)?;
        if matches!(response.status, 204 | 404) {
            Ok(())
        } else {
            Err(GoogleCalendarError::Provider)
        }
    }

    async fn refresh_access_token(
        &self,
        refresh_token: &str,
    ) -> Result<String, GoogleCalendarError> {
        let body = form_body([
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
        ]);
        let response = self
            .http
            .send(CalendarHttpRequest::post_form(body))
            .await
            .map_err(|_| GoogleCalendarError::Provider)?;
        if response.status != 200 || response.body.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(GoogleCalendarError::Provider);
        }
        let tokens: GoogleTokenResponse =
            serde_json::from_slice(&response.body).map_err(|_| GoogleCalendarError::Provider)?;
        if !tokens.valid_access_token() || !tokens.token_type.eq_ignore_ascii_case("bearer") {
            return Err(GoogleCalendarError::Provider);
        }
        Ok(tokens.access_token)
    }

    fn encrypt_refresh_token(
        &self,
        staff_id: &str,
        refresh_token: &str,
    ) -> Result<Vec<u8>, GoogleCalendarError> {
        let unbound = UnboundKey::new(&aead::AES_256_GCM, &self.config.token_encryption_key)
            .map_err(|_| GoogleCalendarError::Encryption)?;
        let key = LessSafeKey::new(unbound);
        let mut nonce_bytes = [0; TOKEN_NONCE_BYTES];
        OsRng
            .try_fill_bytes(&mut nonce_bytes)
            .map_err(|_| GoogleCalendarError::Encryption)?;
        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| GoogleCalendarError::Encryption)?;
        let mut ciphertext = refresh_token.as_bytes().to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(staff_id.as_bytes()), &mut ciphertext)
            .map_err(|_| GoogleCalendarError::Encryption)?;
        let mut stored = Vec::with_capacity(1 + TOKEN_NONCE_BYTES + ciphertext.len());
        stored.push(TOKEN_FORMAT_VERSION);
        stored.extend_from_slice(&nonce_bytes);
        stored.extend_from_slice(&ciphertext);
        Ok(stored)
    }

    fn decrypt_refresh_token(
        &self,
        staff_id: &str,
        stored: &[u8],
    ) -> Result<String, GoogleCalendarError> {
        if stored.len() < 1 + TOKEN_NONCE_BYTES + 16 || stored[0] != TOKEN_FORMAT_VERSION {
            return Err(GoogleCalendarError::Encryption);
        }
        let nonce_bytes: [u8; TOKEN_NONCE_BYTES] = stored[1..1 + TOKEN_NONCE_BYTES]
            .try_into()
            .map_err(|_| GoogleCalendarError::Encryption)?;
        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| GoogleCalendarError::Encryption)?;
        let unbound = UnboundKey::new(&aead::AES_256_GCM, &self.config.token_encryption_key)
            .map_err(|_| GoogleCalendarError::Encryption)?;
        let key = LessSafeKey::new(unbound);
        let mut ciphertext = stored[1 + TOKEN_NONCE_BYTES..].to_vec();
        let plaintext = key
            .open_in_place(nonce, Aad::from(staff_id.as_bytes()), &mut ciphertext)
            .map_err(|_| GoogleCalendarError::Encryption)?;
        let token = std::str::from_utf8(plaintext).map_err(|_| GoogleCalendarError::Encryption)?;
        if !valid_secret(token) {
            return Err(GoogleCalendarError::Encryption);
        }
        Ok(token.to_owned())
    }
}

#[derive(sqlx::FromRow)]
struct CalendarShift {
    shift_id: String,
    store_id: String,
    store_name: String,
    staff_name: String,
    timezone: String,
    shift_date: String,
    start_time: String,
    end_time: String,
}

#[derive(sqlx::FromRow)]
struct StoreCalendarMapping {
    shift_id: String,
    event_id: String,
    calendar_id: String,
}

#[derive(sqlx::FromRow)]
struct StoreCalendarStaleMapping {
    shift_id: String,
    event_id: String,
    calendar_id: String,
    shift_date: String,
    current_store_id: String,
    current_shift_date: String,
    current_status: String,
}

#[derive(Deserialize)]
struct GoogleTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    token_type: String,
    #[serde(default)]
    scope: String,
}

impl GoogleTokenResponse {
    fn valid_access_token(&self) -> bool {
        valid_secret(&self.access_token)
    }
}

pub struct CurlCalendarHttpClient;

impl CurlCalendarHttpClient {
    pub fn is_available() -> bool {
        Command::new("curl")
            .args(["-q", "--version"])
            .output()
            .is_ok_and(|output| output.status.success())
    }
}

impl CalendarHttpClient for CurlCalendarHttpClient {
    fn send<'a>(&'a self, request: CalendarHttpRequest) -> CalendarHttpFuture<'a> {
        Box::pin(async move {
            let slots = HTTP_SLOTS.get_or_init(|| Arc::new(Semaphore::new(HTTP_CONCURRENCY)));
            let permit = slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| CalendarHttpError)?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                curl_request(request)
            })
            .await
            .map_err(|_| CalendarHttpError)?
        })
    }
}

fn curl_request(request: CalendarHttpRequest) -> Result<CalendarHttpResponse, CalendarHttpError> {
    let mut command = Command::new("curl");
    command.args([
        "-q",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "5",
        "--max-time",
        "12",
        "--max-filesize",
        "1048576",
        "--proto",
        "=https",
        "--tlsv1.2",
        "--write-out",
        "\n%{http_code}",
        "--config",
        "-",
    ]);
    match request.method {
        CalendarHttpMethod::Get => {
            command.args(["--request", "GET"]);
        }
        CalendarHttpMethod::PostForm => {
            command.args(["--request", "POST"]);
        }
        CalendarHttpMethod::Put => {
            command.args(["--request", "PUT"]);
        }
        CalendarHttpMethod::Delete => {
            command.args(["--request", "DELETE"]);
        }
    };
    command
        .arg("--url")
        .arg(&request.url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| CalendarHttpError)?;
    let mut curl_config = String::new();
    for (name, value) in &request.headers {
        curl_config.push_str("header = ");
        curl_config.push_str(&curl_config_quote(&format!("{name}: {value}")));
        curl_config.push('\n');
    }
    if request.method == CalendarHttpMethod::PostForm {
        curl_config.push_str("header = ");
        curl_config.push_str(&curl_config_quote(
            "content-type: application/x-www-form-urlencoded",
        ));
        curl_config.push('\n');
    }
    if let Some(body) = request.body.as_deref() {
        let body = std::str::from_utf8(body).map_err(|_| CalendarHttpError)?;
        curl_config.push_str("data-binary = ");
        curl_config.push_str(&curl_config_quote(body));
        curl_config.push('\n');
    }
    if let Some(mut input) = child.stdin.take() {
        input
            .write_all(curl_config.as_bytes())
            .map_err(|_| CalendarHttpError)?;
    }
    let output = child.wait_with_output().map_err(|_| CalendarHttpError)?;
    if !output.status.success() || output.stdout.len() > MAX_HTTP_RESPONSE_BYTES + 8 {
        return Err(CalendarHttpError);
    }
    let Some(status_separator) = output.stdout.iter().rposition(|byte| *byte == b'\n') else {
        return Err(CalendarHttpError);
    };
    let status = std::str::from_utf8(&output.stdout[status_separator + 1..])
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or(CalendarHttpError)?;
    let body = output.stdout[..status_separator].to_vec();
    if body.len() > MAX_HTTP_RESPONSE_BYTES {
        return Err(CalendarHttpError);
    }
    Ok(CalendarHttpResponse { status, body })
}

fn curl_config_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        if matches!(character, '\\' | '"') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

async fn consume_link_transaction(
    pool: &SqlitePool,
    state: &str,
) -> Result<Option<String>, GoogleCalendarError> {
    if !valid_url_token(state) {
        return Ok(None);
    }
    let now = unix_now()?;
    sqlx::query_scalar::<_, String>(
        "DELETE FROM google_calendar_link_transactions WHERE state_hash = ? AND expires_at > ? RETURNING staff_id",
    )
    .bind(Sha256::digest(state.as_bytes()).as_slice())
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|_| GoogleCalendarError::Database)
}

fn calendar_event_payload(
    shift: &CalendarShift,
    event_id: &str,
) -> Result<Vec<u8>, GoogleCalendarError> {
    calendar_event_payload_with_summary(
        shift,
        event_id,
        format!("{} シフト", shift.store_name),
        format!("PalLogの確定シフト（{}）", shift.store_id),
    )
}

fn store_calendar_event_payload(
    shift: &CalendarShift,
    event_id: &str,
) -> Result<Vec<u8>, GoogleCalendarError> {
    calendar_event_payload_with_summary(
        shift,
        event_id,
        format!("{} シフト（{}）", shift.staff_name, shift.store_name),
        format!(
            "PalLogの確定シフト（店舗: {}、スタッフ: {}）",
            shift.store_id, shift.staff_name
        ),
    )
}

fn calendar_event_payload_with_summary(
    shift: &CalendarShift,
    event_id: &str,
    summary: String,
    description: String,
) -> Result<Vec<u8>, GoogleCalendarError> {
    if !valid_timezone(&shift.timezone)
        || !valid_date(&shift.shift_date)
        || !valid_time(&shift.start_time)
        || !valid_time(&shift.end_time)
    {
        return Err(GoogleCalendarError::Database);
    }
    let end_date = if shift.end_time <= shift.start_time {
        add_day(&shift.shift_date).ok_or(GoogleCalendarError::Database)?
    } else {
        shift.shift_date.clone()
    };
    serde_json::to_vec(&json!({
        "id": event_id,
        "summary": summary,
        "description": description,
        "start": {
            "dateTime": format!("{}T{}:00", shift.shift_date, shift.start_time),
            "timeZone": shift.timezone,
        },
        "end": {
            "dateTime": format!("{}T{}:00", end_date, shift.end_time),
            "timeZone": shift.timezone,
        },
        "extendedProperties": {
            "private": {
                "pallogShiftId": shift.shift_id,
                "pallogStoreId": shift.store_id,
            }
        }
    }))
    .map_err(|_| GoogleCalendarError::Provider)
}

fn calendar_event_url(calendar_id: &str, event_id: &str) -> Result<String, GoogleCalendarError> {
    let mut url = Url::parse("https://www.googleapis.com/calendar/v3/calendars/")
        .map_err(|_| GoogleCalendarError::Provider)?;
    url.path_segments_mut()
        .map_err(|_| GoogleCalendarError::Provider)?
        .pop_if_empty()
        .push(calendar_id)
        .push("events")
        .push(event_id);
    Ok(url.into())
}

fn calendar_events_list_url(calendar_id: &str) -> Result<String, GoogleCalendarError> {
    let mut url = Url::parse("https://www.googleapis.com/calendar/v3/calendars/")
        .map_err(|_| GoogleCalendarError::Provider)?;
    url.path_segments_mut()
        .map_err(|_| GoogleCalendarError::Provider)?
        .pop_if_empty()
        .push(calendar_id)
        .push("events");
    url.query_pairs_mut()
        .append_pair("maxResults", "1")
        .append_pair("fields", "items(id)");
    Ok(url.into())
}

fn event_id_for_shift(shift_id: &str) -> String {
    let hash = Sha256::digest(shift_id.as_bytes());
    format!(
        "pallog{}",
        hash.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

fn month_bounds(month: &str) -> Option<(String, String)> {
    if month.len() != 7 || month.as_bytes().get(4) != Some(&b'-') {
        return None;
    }
    let year = month.get(0..4)?.parse::<i32>().ok()?;
    let number = month.get(5..7)?.parse::<u32>().ok()?;
    if !(1..=12).contains(&number) || !(1..=9999).contains(&year) {
        return None;
    }
    let next = if number == 12 {
        format!("{:04}-01-01", year + 1)
    } else {
        format!("{year:04}-{:02}-01", number + 1)
    };
    Some((format!("{month}-01"), next))
}

fn valid_date(value: &str) -> bool {
    if value.len() != 10
        || value.as_bytes().get(4) != Some(&b'-')
        || value.as_bytes().get(7) != Some(&b'-')
    {
        return false;
    }
    let Some(year) = value.get(0..4).and_then(|value| value.parse::<i32>().ok()) else {
        return false;
    };
    let Some(month) = value.get(5..7).and_then(|value| value.parse::<u32>().ok()) else {
        return false;
    };
    let Some(day) = value.get(8..10).and_then(|value| value.parse::<u32>().ok()) else {
        return false;
    };
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    day <= days_in_month(year, month)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) => 29,
        2 => 28,
        _ => 0,
    }
}

fn add_day(date: &str) -> Option<String> {
    let year = date.get(0..4)?.parse::<i32>().ok()?;
    let month = date.get(5..7)?.parse::<u32>().ok()?;
    let day = date.get(8..10)?.parse::<u32>().ok()?;
    if !valid_date(date) {
        return None;
    }
    if day < days_in_month(year, month) {
        Some(format!("{year:04}-{month:02}-{:02}", day + 1))
    } else if month < 12 {
        Some(format!("{year:04}-{:02}-01", month + 1))
    } else {
        Some(format!("{:04}-01-01", year + 1))
    }
}

fn valid_time(value: &str) -> bool {
    if value.len() != 5 || value.as_bytes().get(2) != Some(&b':') {
        return false;
    }
    let Some(hour) = value.get(0..2).and_then(|value| value.parse::<u32>().ok()) else {
        return false;
    };
    let Some(minute) = value.get(3..5).and_then(|value| value.parse::<u32>().ok()) else {
        return false;
    };
    hour <= 23 && minute <= 59
}

fn valid_timezone(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'+'))
        })
}

fn valid_config_string(value: &str) -> bool {
    !value.trim().is_empty()
        && value == value.trim()
        && value.len() <= 512
        && !value.chars().any(char::is_control)
}

fn valid_calendar_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value == value.trim()
        && !value.chars().any(char::is_control)
}

fn valid_staff_id(value: &str) -> bool {
    !value.trim().is_empty() && value == value.trim() && value.len() <= 128
}

fn valid_secret(value: &str) -> bool {
    !value.is_empty() && value.len() <= 16 * 1024 && !value.chars().any(char::is_control)
}

fn valid_url_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn valid_code_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

fn state_cookie_matches(state: &str, cookie: &str) -> bool {
    valid_url_token(state)
        && valid_url_token(cookie)
        && bool::from(state.as_bytes().ct_eq(cookie.as_bytes()))
}

fn random_url_token() -> Result<String, GoogleCalendarError> {
    let mut bytes = [0; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| GoogleCalendarError::Encryption)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn form_body<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<u8> {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
        .into_bytes()
}

fn unix_now() -> Result<i64, GoogleCalendarError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| GoogleCalendarError::Clock)?
        .as_secs()
        .try_into()
        .map_err(|_| GoogleCalendarError::Clock)
}
