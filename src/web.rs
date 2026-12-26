use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Json, Path, Query, Request, State};
use axum::http::HeaderMap;
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, patch, post, put};
use axum::{Router, http::StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, SqlitePool, Transaction};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

use crate::attachments::{
    AttachmentError, AttachmentStore, MAX_UPLOAD_REQUEST_SIZE, parse_store_expense_multipart,
};
use crate::attendance::{
    AdminAttendanceAuditEntry, AdminAttendanceBreakIntervalsCorrectionInput,
    AdminAttendanceCorrectionError, AdminAttendanceHistoryError, AdminAttendanceMonth,
    AdminAttendanceProxyError, AdminAttendanceProxyInput, AdminAttendanceProxyResult,
    AdminAttendanceRecordCorrectionInput, AdminStorePayrollSummary, AttendanceBreakInterval,
    AttendanceBreakIntervalInput, AttendanceHistoryError, AttendanceHistoryRecord,
    AttendanceTimeCorrectionError, ClockInError, ClockInRecord, ClockOutError, ClockOutRecord,
    DailyOtherExpenseError, PayrollMonthLockError, PayrollMonthLockResult, PayrollRecomputeError,
    PayrollRecomputeResult, StaffPayrollMonth, StorePayrollSummaryError, StoreQrTokenError,
    StoreQrTokenService, TodayAttendanceError, TodayAttendanceRecord, TodayAttendanceState,
    admin_attendance_audit_for_store, admin_attendance_csv_for_store,
    admin_correct_attendance_break_intervals as save_admin_attendance_break_intervals,
    admin_correct_attendance_overrides, admin_correct_attendance_record,
    admin_monthly_attendance_for_store, admin_proxy_create_attendance,
    admin_store_month_payroll_csv, admin_store_month_payroll_summary, clock_in_at,
    clock_out_at_with_qr, correct_attendance_break_intervals, correct_attendance_break_minutes,
    correct_attendance_memo, correct_attendance_times, correct_attendance_transport_cost,
    delete_daily_other_expense, lock_store_payroll_month, monthly_attendance_for_staff,
    monthly_payroll_for_staff, recompute_store_month_payroll, record_missed_clock_in,
    save_daily_other_expense, save_daily_other_expense_memo, today_attendance_for_staff,
    unlock_store_payroll_month,
};
use crate::auth::{
    AuthIdentityError, AuthenticatedSession, NewSession, PasscodeCredentialError,
    PasscodeLoginError, SessionError, admin_issue_or_reset_passcode,
    admin_read_google_identity_status, admin_unlink_google_identity, change_staff_passcode,
    clear_google_email_bootstrap_block, csrf_token_valid, passcode_login, resolve_session,
    unlink_google_identity_for_session,
};
use crate::calendar::{CalendarMethods, GoogleCalendarError};
use crate::config::RuntimeEnvironment;
use crate::db::{diagnose_sqlite, migrations_are_current};
use crate::domain::StoreTimezone;
use crate::global_settings::{
    AttendanceSelfEditWindowSettings, GlobalSettingsError, GoogleLoginSettings,
    PasscodeLoginSettings, ShiftRequestDeadlineSetting, read_attendance_self_edit_window_settings,
    read_current_payroll_settings_in_transaction, read_google_login_settings,
    read_passcode_login_settings, read_payroll_break_settings, read_payroll_night_settings,
    read_payroll_overtime_settings, read_shift_request_deadline,
    save_attendance_self_edit_window_settings, save_google_login_settings,
    save_passcode_login_settings, save_payroll_break_settings, save_payroll_night_settings,
    save_payroll_overtime_settings, save_shift_request_deadline,
};
use crate::google_oidc::{GoogleLoginOutcome, GoogleOidcError, LoginMethods, state_cookie_matches};
use crate::google_sheets::{
    GoogleSheetsApplyRequest, GoogleSheetsDryRunRequest, GoogleSheetsError,
    GoogleSheetsMigrationService, GoogleSheetsStartRequest,
};
use crate::mcp_oauth::revoke_staff_grants;
use crate::migration_import::{
    MigrationApplyOutcome, MigrationCsvBundle, MigrationImportError, apply_migration_bundle,
    dry_run_migration_bundle,
};
use crate::network::{ProxyConfigError, TrustedProxyConfig};
use crate::notifications::{
    SmtpAuth, SmtpSettings, SmtpSettingsError, read_smtp_settings, save_smtp_settings,
};
use crate::payroll::{
    AutoBreakSetting, PayrollBreakSettings, PayrollNightSettings, PayrollOvertimeSettings,
    PayrollSettings, ShiftPayInput, calc_shift_pay,
};
use crate::scheduling::{
    AppliedHeadcountTemplate, CandidateRequestInterval, CreateHeadcountTemplate, EffectiveWageSpan,
    HeadcountEstimationConfig, HeadcountRule, HeadcountRuleError, HeadcountTemplate,
    HistoricalSourceKind, MonthlyHeadcountRule, MultiStoreShiftPlanInput, SaveShiftPlanDraftInput,
    ShiftAdjustmentCandidate, ShiftAdjustmentError, ShiftDeviationStaff, ShiftPlanDraft,
    ShiftPlanPreset, ShiftTimeBand, StaffingShift, StoreOptimizationSpec, UpsertHeadcountRule,
    apply_store_headcount_template_audited, create_store_headcount_template_audited,
    delete_store_headcount_rule_audited, delete_store_headcount_template_audited,
    discover_shift_time_bands, estimate_headcount_rules_from_history,
    generate_multi_store_shift_plans, get_shift_plan_draft, list_shift_plan_drafts,
    list_store_headcount_rules, list_store_headcount_templates, list_store_monthly_headcount_rules,
    list_store_shift_adjustment_candidates, load_store_historical_work_spans,
    save_shift_plan_draft, upsert_store_headcount_rule_audited,
};
use crate::shift_conflicts::{
    ActiveConfirmedShift, load_active_confirmed_shifts, load_active_confirmed_shifts_for_staff_ids,
};
use crate::shift_interval::{ParsedShiftInterval, ShiftIntervalError, parse_shift_interval};
use crate::store_expenses::{
    NewStoreExpense, StoreExpenseError, authorize_store_expense_attachment_download,
    create_store_expense, create_store_expense_with_attachment, delete_store_expense,
    list_store_expenses_for_month,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

mod mcp;

pub fn create_router(pool: SqlitePool) -> Router {
    create_router_with_proxy_config(
        pool,
        TrustedProxyConfig::default(),
        LoginMethods::default(),
        CalendarMethods::from_env(),
        StoreQrTokenService::from_env(),
        SmtpAuth::from_env(),
    )
}

pub fn create_router_with_smtp_auth(pool: SqlitePool, smtp_auth: SmtpAuth) -> Router {
    create_router_with_proxy_config(
        pool,
        TrustedProxyConfig::default(),
        LoginMethods::default(),
        CalendarMethods::from_env(),
        StoreQrTokenService::from_env(),
        smtp_auth,
    )
}

pub fn create_router_with_clock_qr_service(
    pool: SqlitePool,
    qr_service: StoreQrTokenService,
) -> Router {
    create_router_with_proxy_config(
        pool,
        TrustedProxyConfig::default(),
        LoginMethods::default(),
        CalendarMethods::from_env(),
        Ok(qr_service),
        SmtpAuth::from_env(),
    )
}

pub fn create_router_with_trusted_proxy_cidrs(
    pool: SqlitePool,
    cidrs: &str,
) -> Result<Router, ProxyConfigError> {
    create_router_with_login_methods(pool, cidrs, LoginMethods::from_env())
}

pub fn create_router_with_trusted_proxy_cidrs_and_smtp_auth(
    pool: SqlitePool,
    cidrs: &str,
    smtp_auth: SmtpAuth,
) -> Result<Router, ProxyConfigError> {
    Ok(create_router_with_proxy_config(
        pool,
        TrustedProxyConfig::parse(cidrs)?,
        LoginMethods::from_env(),
        CalendarMethods::from_env(),
        StoreQrTokenService::from_env(),
        smtp_auth,
    ))
}

pub fn create_router_with_login_methods(
    pool: SqlitePool,
    cidrs: &str,
    login_methods: LoginMethods,
) -> Result<Router, ProxyConfigError> {
    create_router_with_calendar_methods(pool, cidrs, login_methods, CalendarMethods::from_env())
}

pub fn create_router_with_login_methods_and_qr_service(
    pool: SqlitePool,
    cidrs: &str,
    login_methods: LoginMethods,
    qr_service: Result<StoreQrTokenService, StoreQrTokenError>,
) -> Result<Router, ProxyConfigError> {
    Ok(create_router_with_proxy_config(
        pool,
        TrustedProxyConfig::parse(cidrs)?,
        login_methods,
        CalendarMethods::from_env(),
        qr_service,
        SmtpAuth::from_env(),
    ))
}

pub fn create_router_with_calendar_methods(
    pool: SqlitePool,
    cidrs: &str,
    login_methods: LoginMethods,
    calendar_methods: CalendarMethods,
) -> Result<Router, ProxyConfigError> {
    Ok(create_router_with_proxy_config(
        pool,
        TrustedProxyConfig::parse(cidrs)?,
        login_methods,
        calendar_methods,
        StoreQrTokenService::from_env(),
        SmtpAuth::from_env(),
    ))
}

struct RouterConfig {
    proxy_config: TrustedProxyConfig,
    login_methods: LoginMethods,
    calendar_methods: CalendarMethods,
    qr_tokens: Result<StoreQrTokenService, StoreQrTokenError>,
    smtp_auth: SmtpAuth,
    runtime_environment: RuntimeEnvironment,
    attachment_store: AttachmentStore,
    google_sheets: GoogleSheetsMigrationService,
    mcp: Option<crate::mcp_oauth::McpConfig>,
}

pub fn create_router_with_attachment_store(
    pool: SqlitePool,
    attachment_store: AttachmentStore,
) -> Router {
    create_router_with_proxy_config_for_environment(
        pool,
        RouterConfig {
            proxy_config: TrustedProxyConfig::default(),
            login_methods: LoginMethods::default(),
            calendar_methods: CalendarMethods::from_env(),
            qr_tokens: StoreQrTokenService::from_env(),
            smtp_auth: SmtpAuth::from_env(),
            runtime_environment: RuntimeEnvironment::from_env(),
            attachment_store,
            google_sheets: GoogleSheetsMigrationService::from_env(),
            mcp: mcp_config_from_env(),
        },
    )
}

fn create_router_with_proxy_config(
    pool: SqlitePool,
    proxy_config: TrustedProxyConfig,
    login_methods: LoginMethods,
    calendar_methods: CalendarMethods,
    qr_tokens: Result<StoreQrTokenService, StoreQrTokenError>,
    smtp_auth: SmtpAuth,
) -> Router {
    create_router_with_proxy_config_for_environment(
        pool,
        RouterConfig {
            proxy_config,
            login_methods,
            calendar_methods,
            qr_tokens,
            smtp_auth,
            runtime_environment: RuntimeEnvironment::from_env(),
            attachment_store: AttachmentStore::from_env(),
            google_sheets: GoogleSheetsMigrationService::from_env(),
            mcp: mcp_config_from_env(),
        },
    )
}

fn create_router_with_proxy_config_for_environment(
    pool: SqlitePool,
    config: RouterConfig,
) -> Router {
    let RouterConfig {
        proxy_config,
        login_methods,
        calendar_methods,
        qr_tokens,
        smtp_auth,
        runtime_environment,
        attachment_store,
        google_sheets,
        mcp,
    } = config;
    let mcp_pool = pool.clone();
    let qr_tokens = Arc::new(qr_tokens);
    let public_routes = Router::new()
        .route("/", get(index))
        .route("/clock", get(clock_page))
        .route("/clock/kiosk", get(clock_kiosk_page))
        .route("/api/clock-kiosk/device", get(clock_kiosk_device))
        .route("/api/clock-kiosk/stores/{store_id}/qr", get(clock_kiosk_qr))
        .route("/qr-code.js", get(qr_code_js))
        .route("/migration-sheets.js", get(migration_sheets_js))
        .route("/login", get(login_page))
        .route("/help", get(help_page))
        .route("/help/google-sheets", get(google_sheets_help_page))
        .route(
            "/help/google-sheets/screenshots/admin-migration-mobile-01.png",
            get(admin_migration_mobile_screenshot_01),
        )
        .route(
            "/help/google-sheets/screenshots/admin-migration-mobile-02.png",
            get(admin_migration_mobile_screenshot_02),
        )
        .route(
            "/help/google-sheets/screenshots/admin-migration-mobile-03.png",
            get(admin_migration_mobile_screenshot_03),
        )
        .route("/api/auth/options", get(login_options))
        .route("/api/auth/passcode", post(login_passcode))
        .route("/api/auth/google", get(begin_google_login))
        .route("/api/auth/google/callback", get(complete_google_login))
        .route(
            "/api/auth/google-calendar/callback",
            get(complete_google_calendar_link),
        )
        .route(
            "/api/admin/migration/google/callback",
            get(complete_google_sheets_migration),
        )
        .route("/healthz", get(health))
        .route("/readyz", get(readiness))
        .with_state(pool.clone())
        .layer(DefaultBodyLimit::max(1024))
        .layer(Extension(proxy_config.clone()))
        .layer(Extension(login_methods.clone()))
        .layer(Extension(calendar_methods.clone()))
        .layer(Extension(qr_tokens.clone()))
        .layer(Extension(google_sheets.clone()));
    let admin_routes = Router::new()
        .route("/admin", get(admin_index))
        .route("/admin/shifts", get(admin_shifts_page))
        .route("/admin/migration", get(admin_migration_page))
        .route("/admin/help", get(admin_help_page))
        .route("/admin/audit", get(admin_audit_page))
        .route("/admin/attendance", get(admin_attendance_page))
        .route("/admin/payroll", get(admin_payroll_page))
        .route("/admin/shift-builder", get(admin_shift_builder_page))
        .route("/admin/settings/staff", get(admin_staff_settings))
        .route("/admin/settings", get(admin_settings_page))
        .route("/admin-shell.css", get(admin_shell_css))
        .route("/admin-shell.js", get(admin_shell_js))
        .route_layer(middleware::from_fn_with_state(
            pool.clone(),
            require_admin_page,
        ))
        .with_state(pool.clone());
    let mut protected_api = Router::new()
        .route("/api/auth/me", get(current_user))
        .route("/api/auth/logout", post(logout))
        .route(
            "/api/admin/diagnostics/sqlite",
            get(admin_sqlite_diagnostic),
        )
        .route(
            "/api/clock-kiosk/stores/{store_id}/enroll",
            post(admin_enroll_clock_qr_device),
        )
        .route(
            "/api/admin/stores/{store_id}/clock-qr-devices",
            get(admin_list_clock_qr_devices),
        )
        .route(
            "/api/admin/stores/{store_id}/clock-qr-devices/{device_id}",
            axum::routing::delete(admin_revoke_clock_qr_device),
        )
        .route(
            "/api/admin/migration/dry-run",
            post(admin_migration_dry_run).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/api/admin/migration/apply",
            post(admin_migration_apply).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/api/admin/migration/google/start",
            post(admin_google_sheets_start).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/admin/migration/google/dry-run",
            post(admin_google_sheets_dry_run).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/admin/migration/google/apply",
            post(admin_google_sheets_apply).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/admin/migration/google/state",
            get(admin_google_sheets_state),
        )
        .route(
            "/api/admin/migration/google/cancel",
            post(admin_google_sheets_cancel),
        )
        .route("/api/staff/me/passcode", put(staff_change_passcode))
        .route(
            "/api/staff/me/mcp-connections",
            axum::routing::delete(revoke_my_mcp_connections),
        )
        .route(
            "/api/admin/staff/{staff_id}/mcp-connections",
            axum::routing::delete(admin_revoke_staff_mcp_connections),
        )
        .route(
            "/api/staff/me/google-identity",
            get(google_identity_status).delete(unlink_my_google_identity),
        )
        .route(
            "/api/staff/me/google-identity/connect",
            post(begin_google_identity_link),
        )
        .route("/api/attendance/clock-in/stores", get(list_clock_in_stores))
        .route("/api/attendance/clock-in", post(clock_in))
        .route("/api/attendance/clock-out", post(clock_out))
        .route("/api/staff/me/calendar", get(calendar_link_status))
        .route(
            "/api/staff/me/calendar/connect",
            post(begin_google_calendar_link),
        )
        .route(
            "/api/staff/me/calendar/sync/{target_month}",
            post(sync_personal_google_calendar),
        )
        .route(
            "/api/staff/me/attendance/today",
            get(staff_today_attendance),
        )
        .route("/api/staff/me/attendance", get(staff_monthly_attendance))
        .route("/api/staff/me/payroll", get(staff_monthly_payroll))
        .route(
            "/api/staff/me/attendance/missed-clock-in",
            post(staff_missed_clock_in),
        )
        .route(
            "/api/staff/me/attendance/{attendance_id}/times",
            put(staff_correct_attendance_times),
        )
        .route(
            "/api/staff/me/attendance/{attendance_id}/break",
            put(staff_correct_attendance_break),
        )
        .route(
            "/api/staff/me/attendance/{attendance_id}/break-intervals",
            put(staff_correct_attendance_break_intervals).layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/api/staff/me/attendance/{attendance_id}/memo",
            put(staff_correct_attendance_memo),
        )
        .route(
            "/api/staff/me/attendance/{attendance_id}/transport-cost",
            put(staff_correct_attendance_transport_cost),
        )
        .route(
            "/api/admin/stores/{store_id}/calendar/sync/{target_month}",
            post(sync_store_google_calendar),
        )
        .route(
            "/api/admin/stores/{store_id}/attendance",
            get(admin_monthly_attendance).post(admin_proxy_create_attendance_handler),
        )
        .route(
            "/api/admin/stores/{store_id}/payroll/recompute/{target_month}",
            post(admin_recompute_store_month_payroll),
        )
        .route(
            "/api/admin/stores/{store_id}/payroll/{target_month}/lock",
            post(admin_lock_store_payroll_month),
        )
        .route(
            "/api/admin/stores/{store_id}/payroll/{target_month}/unlock",
            post(admin_unlock_store_payroll_month),
        )
        .route(
            "/api/admin/stores/{store_id}/payroll-summary",
            get(admin_store_payroll_summary),
        )
        .route(
            "/api/admin/settings/shift-request-deadline",
            get(admin_read_shift_request_deadline).put(admin_save_shift_request_deadline),
        )
        .route(
            "/api/admin/settings/payroll-breaks",
            get(admin_read_payroll_break_settings).put(admin_save_payroll_break_settings),
        )
        .route(
            "/api/admin/settings/payroll-night",
            get(admin_read_payroll_night_settings).put(admin_save_payroll_night_settings),
        )
        .route(
            "/api/admin/settings/payroll-overtime",
            get(admin_read_payroll_overtime_settings).put(admin_save_payroll_overtime_settings),
        )
        .route(
            "/api/admin/settings/attendance-edit-window",
            get(admin_read_attendance_self_edit_window).put(admin_save_attendance_self_edit_window),
        )
        .route(
            "/api/admin/settings/auth-methods/passcode",
            get(admin_read_passcode_login_settings).put(admin_save_passcode_login_settings),
        )
        .route(
            "/api/admin/settings/auth-methods/google",
            get(admin_read_google_login_settings).put(admin_save_google_login_settings),
        )
        .route(
            "/api/admin/settings/audit",
            get(admin_settings_audit_history),
        )
        .route("/api/admin/audit", get(admin_audit_history))
        .route(
            "/api/admin/settings/smtp",
            get(admin_read_smtp_settings).put(admin_save_smtp_settings),
        )
        .route(
            "/api/admin/staff/{staff_id}/passcode",
            post(admin_issue_staff_passcode),
        )
        .route(
            "/api/admin/staff/{staff_id}/google-identity",
            get(admin_google_identity_status).delete(admin_unlink_staff_google_identity),
        )
        .route(
            "/api/admin/staff/bulk-status",
            patch(change_staff_status_bulk),
        )
        .route("/api/admin/staff/bulk-role", patch(change_staff_role_bulk))
        .route(
            "/api/admin/stores/{store_id}/attendance/{attendance_id}",
            put(admin_correct_attendance),
        )
        .route(
            "/api/admin/stores/{store_id}/attendance/{attendance_id}/break-intervals",
            put(admin_correct_attendance_break_intervals).layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/api/admin/stores/{store_id}/attendance/{attendance_id}/record",
            put(admin_correct_attendance_record_handler),
        )
        .route(
            "/api/admin/stores/{store_id}/attendance/{attendance_id}/other-expense",
            put(admin_save_daily_other_expense).delete(admin_delete_daily_other_expense),
        )
        .route(
            "/api/admin/stores/{store_id}/attendance/{attendance_id}/other-expense/memo",
            put(admin_save_daily_other_expense_memo),
        )
        .route(
            "/api/admin/stores/{store_id}/expenses",
            get(admin_list_store_expenses)
                .post(admin_create_store_expense)
                .layer(DefaultBodyLimit::max(MAX_UPLOAD_REQUEST_SIZE)),
        )
        .route(
            "/api/admin/stores/{store_id}/expenses/{expense_id}",
            axum::routing::delete(admin_delete_store_expense),
        )
        .route(
            "/api/admin/stores/{store_id}/expense-attachments/{attachment_id}",
            get(admin_download_store_expense_attachment),
        )
        .route(
            "/api/admin/stores/{store_id}/attendance/{attendance_id}/audit",
            get(admin_attendance_audit),
        )
        .route("/api/payroll/calculate", post(calculate_payroll))
        .route("/api/stores", get(list_stores).post(create_store))
        .route("/api/stores/{store_id}", put(update_store))
        .route("/api/stores/{store_id}/name", patch(rename_store))
        .route(
            "/api/stores/{store_id}/timezone",
            patch(update_store_timezone),
        )
        .route("/api/stores/{store_id}/status", patch(change_store_status))
        .route(
            "/api/stores/{store_id}/calendar",
            get(get_store_calendar_setting).put(update_store_calendar_setting),
        )
        .route("/api/staff", get(list_staff).post(create_staff))
        .route("/api/admin/exports/staff.csv", get(export_staff_csv))
        .route("/api/admin/exports/stores.csv", get(export_stores_csv))
        .route(
            "/api/admin/exports/shift-requests.csv",
            get(export_shift_requests_csv),
        )
        .route("/api/staff/me/shifts", get(list_my_confirmed_shifts))
        .route("/api/staff/{staff_id}", put(update_staff))
        .route("/api/staff/{staff_id}/status", patch(change_staff_status))
        .route(
            "/api/staff/{staff_id}/wages",
            get(list_wages).post(create_wage_revision),
        )
        .route(
            "/api/staff/{staff_id}/wages/for-date/{date}",
            get(get_wage_for_date),
        )
        .route(
            "/api/staff/{staff_id}/shift-requests/{target_month}",
            get(list_shift_requests).put(replace_shift_requests),
        )
        .route(
            "/api/staff/{staff_id}/shift-requests/{target_month}/intervals",
            get(list_shift_request_intervals).put(replace_shift_request_intervals),
        )
        .route(
            "/api/staff/{staff_id}/shift-requests/{target_month}/preference",
            get(get_staff_shift_request_month_preference)
                .put(put_staff_shift_request_month_preference),
        )
        .route(
            "/api/admin/staff/{staff_id}/shift-requests/{target_month}",
            put(proxy_replace_shift_requests),
        )
        .route(
            "/api/shift-requests/{target_month}",
            get(list_visible_shift_requests),
        )
        .route(
            "/api/admin/shift-requests/{target_month}/submissions",
            get(list_shift_request_submissions),
        )
        .route(
            "/api/admin/shift-requests/{target_month}",
            get(list_admin_shift_requests),
        )
        .route(
            "/api/admin/shift-requests/{target_month}/preferences",
            get(list_admin_shift_request_month_preferences),
        )
        .route(
            "/api/admin/stores/{store_id}/shift-request-summary/{target_month}",
            get(list_shift_request_summary),
        )
        .route(
            "/api/admin/stores/{store_id}/shift-wages/for-date/{date}",
            get(list_store_shift_wages),
        )
        .route(
            "/api/admin/stores/{store_id}/shifts/{target_month}",
            put(save_monthly_confirmed_shifts),
        )
        .route(
            "/api/admin/stores/{store_id}/headcount-rules",
            get(list_headcount_rules),
        )
        .route(
            "/api/admin/stores/{store_id}/headcount-rules/{weekday}/{start_time}",
            put(save_headcount_rule).delete(remove_headcount_rule),
        )
        .route(
            "/api/admin/stores/{store_id}/headcount-templates",
            get(list_headcount_templates).post(create_headcount_template),
        )
        .route(
            "/api/admin/stores/{store_id}/headcount-templates/{template_id}",
            axum::routing::delete(remove_headcount_template),
        )
        .route(
            "/api/admin/stores/{store_id}/headcount-templates/{template_id}/apply/{target_month}",
            put(apply_headcount_template),
        )
        .route(
            "/api/admin/stores/{store_id}/headcount-months/{target_month}",
            get(list_monthly_headcount_rules),
        )
        .route(
            "/api/admin/stores/{store_id}/shift-adjustment-candidates/{target_month}",
            get(list_shift_adjustment_candidates),
        )
        .route(
            "/api/admin/stores/{store_id}/shift-plan-drafts/{target_month}",
            get(list_store_shift_plan_drafts).post(save_store_shift_plan_draft),
        )
        .route(
            "/api/admin/stores/{store_id}/shift-plan-drafts/{target_month}/generate",
            post(generate_and_save_shift_plan_drafts),
        )
        .route(
            "/api/admin/stores/{store_id}/shift-plan-drafts/{target_month}/{preset_key}",
            get(get_store_shift_plan_draft),
        )
        .route("/api/stores/{store_id}/staff", get(list_store_staff))
        .route("/api/stores/{store_id}/shift-staff", get(list_shift_staff))
        .route(
            "/api/admin/stores/{store_id}/staff-memberships",
            put(add_store_staff_bulk),
        )
        .route(
            "/api/stores/{store_id}/staff/{staff_id}",
            put(add_store_staff).delete(remove_store_staff),
        )
        .route(
            "/api/stores/{store_id}/shifts",
            get(list_confirmed_shifts).post(create_confirmed_shift),
        )
        .route(
            "/api/stores/{store_id}/shifts/{shift_id}",
            put(update_confirmed_shift).delete(cancel_confirmed_shift),
        )
        .route(
            "/api/admin/stores/{store_id}/exports/confirmed-shifts.csv",
            get(export_confirmed_shifts_csv),
        )
        .route(
            "/api/admin/stores/{store_id}/exports/attendance.csv",
            get(export_attendance_csv),
        )
        .route(
            "/api/admin/stores/{store_id}/exports/payroll.csv",
            get(export_store_payroll_csv),
        )
        .route(
            "/api/admin/stores/{store_id}/exports/store-expenses.csv",
            get(export_store_expenses_csv),
        );
    if runtime_environment.is_development() {
        protected_api = protected_api.route(
            "/api/admin/development/seed-dummy-data",
            post(admin_seed_development_dummy_data),
        );
    }
    let access_log_proxy = proxy_config.clone();
    let protected_api = protected_api
        .route("/api/admin/access-logs", get(list_access_logs))
        .route_layer(middleware::from_fn_with_state(
            pool.clone(),
            authenticate_and_authorize_api,
        ))
        .layer(Extension(qr_tokens))
        .layer(Extension(proxy_config))
        .layer(Extension(smtp_auth))
        .layer(Extension(calendar_methods))
        .layer(Extension(login_methods))
        .layer(Extension(attachment_store))
        .layer(Extension(google_sheets))
        .with_state(pool);

    let router = Router::new()
        .merge(public_routes)
        .merge(admin_routes)
        .merge(protected_api);
    let access_log_state = (
        mcp_pool.clone(),
        access_log_proxy,
        AccessLogQueue::default(),
    );
    let router = match mcp {
        Some(config) => router.merge(mcp::mcp_routes(mcp_pool, config)),
        None => router,
    };
    router
        .layer(middleware::from_fn(content_security_policy_middleware))
        .layer(middleware::from_fn_with_state(
            access_log_state,
            access_log_middleware,
        ))
}

fn mcp_config_from_env() -> Option<crate::mcp_oauth::McpConfig> {
    match crate::mcp_oauth::McpConfig::from_env() {
        Ok(value) => value,
        Err(message) => {
            eprintln!("pallog: MCP連携を無効にしました: {message}");
            None
        }
    }
}

pub fn create_router_with_mcp_config(pool: SqlitePool, mcp: crate::mcp_oauth::McpConfig) -> Router {
    create_router_with_proxy_config_for_environment(
        pool,
        RouterConfig {
            proxy_config: TrustedProxyConfig::default(),
            login_methods: LoginMethods::default(),
            calendar_methods: CalendarMethods::from_env(),
            qr_tokens: StoreQrTokenService::from_env(),
            smtp_auth: SmtpAuth::from_env(),
            runtime_environment: RuntimeEnvironment::from_env(),
            attachment_store: AttachmentStore::from_env(),
            google_sheets: GoogleSheetsMigrationService::from_env(),
            mcp: Some(mcp),
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasscodeLoginBody {
    #[serde(rename = "staffId")]
    staff_id: String,
    passcode: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StaffPasscodeChangeBody {
    current_passcode: String,
    new_passcode: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClockInBody {
    store_id: String,
    qr_date: Option<String>,
    qr_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClockOutBody {
    store_id: String,
    qr_date: Option<String>,
    qr_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttendanceTimeCorrectionBody {
    clock_in_local_time: Option<String>,
    clock_out_local_time: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttendanceBreakCorrectionBody {
    break_minutes: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttendanceBreakIntervalBody {
    start_local_time: String,
    end_local_time: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttendanceBreakIntervalsCorrectionBody {
    expected_break_revision: i64,
    break_minutes: i64,
    break_intervals: Vec<AttendanceBreakIntervalBody>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminAttendanceBreakIntervalsCorrectionBody {
    expected_break_revision: i64,
    break_minutes: i64,
    break_intervals: Vec<AttendanceBreakIntervalBody>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttendanceMemoCorrectionBody {
    memo: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttendanceTransportCostCorrectionBody {
    transport_cost: f64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MissedClockInBody {
    store_id: String,
    clock_in_local_time: String,
    clock_out_local_time: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClockInResponse {
    attendance_id: i64,
    staff_id: String,
    store_id: String,
    local_date: String,
    clock_in_at: i64,
    clock_in_local_time: String,
    qr_used: bool,
    clock_out_at: Option<i64>,
    clock_out_local_time: Option<String>,
    already_recorded: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClockOutResponse {
    attendance_id: i64,
    staff_id: String,
    store_id: String,
    local_date: String,
    clock_in_at: i64,
    clock_out_at: i64,
    clock_out_local_time: String,
    clock_out_qr_used: bool,
    transport_cost: f64,
    payroll_break_minutes: f64,
    base_pay: i64,
    night_pay: i64,
    overtime_pay: i64,
    total_pay: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TodayAttendanceResponse {
    attendance_id: Option<i64>,
    store_id: String,
    store_name: String,
    local_date: String,
    status: TodayAttendanceState,
    clock_in_at: Option<i64>,
    clock_in_local_time: Option<String>,
    clock_out_at: Option<i64>,
    clock_out_local_time: Option<String>,
    qr_used: Option<bool>,
    clock_out_qr_used: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttendanceHistoryQuery {
    month: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminAttendanceHistoryQuery {
    month: String,
    staff_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettingsAuditQuery {
    target_store_id: Option<String>,
    limit: Option<i64>,
    before_created_at: Option<String>,
    before_audit_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminAuditQuery {
    target_store_id: Option<String>,
    target_staff_id: Option<String>,
    entity_type: Option<String>,
    limit: Option<i64>,
    before_created_at: Option<String>,
    before_audit_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct RequiredNullable<T>(Option<T>);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminAttendanceOverrideBody {
    break_minutes: RequiredNullable<i64>,
    overtime_minutes_override: RequiredNullable<f64>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminAttendanceRecordCorrectionBody {
    clock_in_local_time: String,
    clock_out_local_time: RequiredNullable<String>,
    memo: RequiredNullable<String>,
    transport_cost: RequiredNullable<f64>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminDailyOtherExpenseBody {
    amount_yen: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminDailyOtherExpenseMemoBody {
    memo: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminStoreExpenseQuery {
    month: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShiftRequestCsvQuery {
    month: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmedShiftExportQuery {
    month: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminAttendanceExportQuery {
    month: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminStoreExpenseCreateBody {
    target_month: String,
    label: String,
    amount_yen: i64,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PayrollMonthUnlockBody {
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShiftRequestDeadlineBody {
    day: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AdminAttendanceProxyBody {
    staff_id: String,
    local_date: String,
    clock_in_local_time: String,
    clock_out_local_time: Option<String>,
    break_minutes: RequiredNullable<i64>,
    overtime_minutes_override: RequiredNullable<f64>,
    reason: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AttendanceHistoryResponse {
    attendance_id: i64,
    store_id: String,
    store_name: String,
    local_date: String,
    clock_in_at: i64,
    clock_in_local_time: String,
    clock_out_at: Option<i64>,
    clock_out_local_time: Option<String>,
    break_minutes: Option<i64>,
    break_revision: i64,
    break_intervals: Vec<AttendanceBreakInterval>,
    memo: Option<String>,
    transport_cost: Option<f64>,
    qr_used: bool,
}

impl From<AttendanceHistoryRecord> for AttendanceHistoryResponse {
    fn from(record: AttendanceHistoryRecord) -> Self {
        Self {
            attendance_id: record.attendance_id,
            store_id: record.store_id,
            store_name: record.store_name,
            local_date: record.local_date,
            clock_in_at: record.clock_in_at,
            clock_in_local_time: record.clock_in_local_time,
            clock_out_at: record.clock_out_at,
            clock_out_local_time: record.clock_out_local_time,
            break_minutes: record.break_minutes,
            break_revision: record.break_revision,
            break_intervals: record.break_intervals,
            memo: record.memo,
            transport_cost: record.transport_cost,
            qr_used: record.qr_used,
        }
    }
}

impl From<ClockInRecord> for ClockInResponse {
    fn from(record: ClockInRecord) -> Self {
        Self {
            attendance_id: record.attendance_id,
            staff_id: record.staff_id,
            store_id: record.store_id,
            local_date: record.local_date,
            clock_in_at: record.clock_in_at,
            clock_in_local_time: record.clock_in_local_time,
            qr_used: record.qr_used,
            clock_out_at: record.clock_out_at,
            clock_out_local_time: record.clock_out_local_time,
            already_recorded: record.already_recorded,
        }
    }
}

impl From<ClockOutRecord> for ClockOutResponse {
    fn from(record: ClockOutRecord) -> Self {
        Self {
            attendance_id: record.attendance_id,
            staff_id: record.staff_id,
            store_id: record.store_id,
            local_date: record.local_date,
            clock_in_at: record.clock_in_at,
            clock_out_at: record.clock_out_at,
            clock_out_local_time: record.clock_out_local_time,
            clock_out_qr_used: record.clock_out_qr_used,
            transport_cost: record.transport_cost,
            payroll_break_minutes: record.payroll_break_minutes,
            base_pay: record.base_pay,
            night_pay: record.night_pay,
            overtime_pay: record.overtime_pay,
            total_pay: record.total_pay,
        }
    }
}

impl From<TodayAttendanceRecord> for TodayAttendanceResponse {
    fn from(record: TodayAttendanceRecord) -> Self {
        Self {
            attendance_id: record.attendance_id,
            store_id: record.store_id,
            store_name: record.store_name,
            local_date: record.local_date,
            status: record.status,
            clock_in_at: record.clock_in_at,
            clock_in_local_time: record.clock_in_local_time,
            clock_out_at: record.clock_out_at,
            clock_out_local_time: record.clock_out_local_time,
            qr_used: record.qr_used,
            clock_out_qr_used: record.clock_out_qr_used,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginOptionsResponse {
    passcode_enabled: bool,
    google_enabled: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GoogleLoginSettingsResponse {
    enabled: bool,
    configured: bool,
    effective: bool,
}

#[derive(Deserialize)]
struct GoogleCallbackQuery {
    state: String,
    code: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct GoogleLoginStartQuery {
    return_to: Option<String>,
}

#[derive(Deserialize)]
struct GoogleCalendarCallbackQuery {
    state: String,
    code: Option<String>,
    error: Option<String>,
}

async fn login_options(
    State(pool): State<SqlitePool>,
    Extension(methods): Extension<LoginMethods>,
) -> Response {
    let passcode_settings =
        match read_passcode_login_settings(&pool, methods.passcode_enabled()).await {
            Ok(settings) => settings,
            Err(error) => return global_settings_error_response(error),
        };
    let google_settings = match read_google_login_settings(&pool, methods.google_enabled()).await {
        Ok(settings) => settings,
        Err(error) => return global_settings_error_response(error),
    };
    no_store_response(
        Json(LoginOptionsResponse {
            passcode_enabled: passcode_settings.enabled,
            google_enabled: google_settings.enabled && methods.google_enabled(),
        })
        .into_response(),
    )
}

async fn login_page() -> Response {
    no_store_response(Html(include_str!("../static/login.html")).into_response())
}

async fn clock_page() -> Response {
    no_store_response(Html(include_str!("../static/clock.html")).into_response())
}

async fn clock_kiosk_page() -> Response {
    no_store_response(Html(include_str!("../static/clock-kiosk.html")).into_response())
}

async fn qr_code_js() -> Response {
    let mut response = include_str!("../static/qr-code.js").into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    no_store_response(response)
}

async fn migration_sheets_js() -> Response {
    let mut response = include_str!("../static/migration-sheets.js").into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    no_store_response(response)
}

async fn help_page() -> Response {
    no_store_response(Html(include_str!("../static/help.html")).into_response())
}

async fn google_sheets_help_page() -> Response {
    no_store_response(Html(include_str!("../static/google-sheets-help.html")).into_response())
}

async fn admin_migration_mobile_screenshot_01() -> Response {
    migration_screenshot_response(include_bytes!(
        "../docs/manual/assets/admin-migration-mobile-01.png"
    ))
}

async fn admin_migration_mobile_screenshot_02() -> Response {
    migration_screenshot_response(include_bytes!(
        "../docs/manual/assets/admin-migration-mobile-02.png"
    ))
}

async fn admin_migration_mobile_screenshot_03() -> Response {
    migration_screenshot_response(include_bytes!(
        "../docs/manual/assets/admin-migration-mobile-03.png"
    ))
}

fn migration_screenshot_response(image: &'static [u8]) -> Response {
    let mut response = Bytes::from_static(image).into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("image/png"),
    );
    no_store_response(response)
}

async fn login_passcode(
    State(pool): State<SqlitePool>,
    Extension(proxy_config): Extension<TrustedProxyConfig>,
    Extension(login_methods): Extension<LoginMethods>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    payload: Result<Json<PasscodeLoginBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let passcode_settings =
        match read_passcode_login_settings(&pool, login_methods.passcode_enabled()).await {
            Ok(settings) => settings,
            Err(error) => return global_settings_error_response(error),
        };
    if !passcode_settings.enabled {
        return auth_error_response(StatusCode::NOT_FOUND);
    }
    if !same_origin_headers(&headers) {
        return auth_error_response(StatusCode::FORBIDDEN);
    }
    let Ok(Json(payload)) = payload else {
        return auth_error_response(StatusCode::UNAUTHORIZED);
    };
    let client_ip = proxy_config.client_ip(peer, &headers);
    match passcode_login(&pool, &payload.staff_id, &payload.passcode, client_ip).await {
        Ok(Some(session)) => {
            let mut response = Json(serde_json::json!({
                "staffId": session.staff_id,
                "role": session.role
            }))
            .into_response();
            for cookie in session_cookie_values(&session) {
                let Ok(value) = axum::http::HeaderValue::from_str(&cookie) else {
                    return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR);
                };
                response
                    .headers_mut()
                    .append(axum::http::header::SET_COOKIE, value);
            }
            no_store_response(response)
        }
        Ok(None) => auth_error_response(StatusCode::UNAUTHORIZED),
        Err(PasscodeLoginError::Internal) => auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
        Err(PasscodeLoginError::Credential) => auth_error_response(StatusCode::UNAUTHORIZED),
    }
}

async fn begin_google_login(
    State(pool): State<SqlitePool>,
    Extension(methods): Extension<LoginMethods>,
    query: Result<Query<GoogleLoginStartQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let google_settings = match read_google_login_settings(&pool, methods.google_enabled()).await {
        Ok(settings) => settings,
        Err(error) => return global_settings_error_response(error),
    };
    if !google_settings.enabled {
        return auth_error_response(StatusCode::NOT_FOUND);
    }
    let Some(service) = methods.google_service() else {
        return auth_error_response(StatusCode::NOT_FOUND);
    };
    let Ok(Query(query)) = query else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let return_to = query.return_to.as_deref().and_then(safe_login_return_to);
    let start = match service.begin_login(&pool).await {
        Ok(start) => start,
        Err(_) => return Redirect::to("/login?error=google").into_response(),
    };
    let mut response = Redirect::to(&start.authorization_url).into_response();
    for cookie in [
        format!(
            "pallog_oidc_state={}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=300",
            start.state_cookie
        ),
        format!(
            "pallog_oidc_verifier={}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=300",
            start.verifier_cookie
        ),
    ] {
        let Ok(value) = axum::http::HeaderValue::from_str(&cookie) else {
            return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR);
        };
        response
            .headers_mut()
            .append(axum::http::header::SET_COOKIE, value);
    }
    if let Some(return_to) = return_to {
        let cookie_value = URL_SAFE_NO_PAD.encode(return_to.as_bytes());
        let cookie = format!(
            "pallog_clock_return={cookie_value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=300"
        );
        let Ok(value) = axum::http::HeaderValue::from_str(&cookie) else {
            return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR);
        };
        response
            .headers_mut()
            .append(axum::http::header::SET_COOKIE, value);
    }
    no_store_response(response)
}

async fn complete_google_login(
    State(pool): State<SqlitePool>,
    Extension(methods): Extension<LoginMethods>,
    headers: HeaderMap,
    query: Result<Query<GoogleCallbackQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let identity_link_cookie_present = cookie_value(&headers, "pallog_google_link_state").is_some();
    let Ok(Query(query)) = query else {
        let response = if identity_link_cookie_present {
            Redirect::to("/?googleLink=error").into_response()
        } else {
            Redirect::to("/login?error=google").into_response()
        };
        return if identity_link_cookie_present {
            finish_google_identity_callback(response)
        } else {
            finish_google_callback(with_access_log_note(
                response,
                "Googleログイン失敗: コールバックの形式が不正です",
            ))
        };
    };
    if let Some(link_state_cookie) = cookie_value(&headers, "pallog_google_link_state") {
        if state_cookie_matches(&query.state, link_state_cookie) {
            return complete_google_identity_link_callback(pool, methods, headers, query).await;
        }
        let regular_login_state_matches = cookie_value(&headers, "pallog_oidc_state")
            .is_some_and(|cookie| state_cookie_matches(&query.state, cookie));
        if !regular_login_state_matches {
            return finish_google_identity_callback(
                Redirect::to("/?googleLink=error").into_response(),
            );
        }
    }
    let google_settings = match read_google_login_settings(&pool, methods.google_enabled()).await {
        Ok(settings) => settings,
        Err(error) => return finish_google_callback(global_settings_error_response(error)),
    };
    if !google_settings.enabled {
        return finish_google_callback(with_access_log_note(
            Redirect::to("/login?error=google").into_response(),
            "Googleログイン失敗: Googleログインは無効になっています",
        ));
    }
    let Some(service) = methods.google_service() else {
        return finish_google_callback(auth_error_response(StatusCode::NOT_FOUND));
    };
    let state_cookie = cookie_value(&headers, "pallog_oidc_state").unwrap_or_default();
    let verifier_cookie = cookie_value(&headers, "pallog_oidc_verifier").unwrap_or_default();
    let requested_destination = clock_return_from_cookie(&headers);
    let mut destination = "/login?error=google";
    let login = if query.error.is_some() {
        Err("Googleログイン失敗: Google側でキャンセルまたは拒否されました")
    } else if let Some(code) = query.code.as_deref() {
        match service
            .complete_login(&pool, &query.state, state_cookie, verifier_cookie, code)
            .await
        {
            Ok(GoogleLoginOutcome::SignedIn(session)) => Ok(session),
            Ok(GoogleLoginOutcome::InvalidTransaction) => {
                Err("Googleログイン失敗: ログイン手続きが無効または期限切れです")
            }
            Ok(GoogleLoginOutcome::NoStaffForAccount) => {
                Err("Googleログイン失敗: 利用できるスタッフに紐付いていないGoogleアカウントです")
            }
            Err(error) => Err(google_login_error_note(error)),
        }
    } else {
        Err("Googleログイン失敗: 認可コードがありません")
    };
    let response = match login {
        Ok(session) => {
            destination = requested_destination
                .as_deref()
                .unwrap_or(if session.role == "admin" {
                    "/admin"
                } else {
                    "/"
                });
            let mut response = Redirect::to(destination).into_response();
            for cookie in session_cookie_values(&session) {
                let Ok(value) = axum::http::HeaderValue::from_str(&cookie) else {
                    return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR);
                };
                response
                    .headers_mut()
                    .append(axum::http::header::SET_COOKIE, value);
            }
            response
        }
        Err(note) => {
            let error_destination = requested_destination.as_deref().map(|return_to| {
                let encoded =
                    url::form_urlencoded::byte_serialize(return_to.as_bytes()).collect::<String>();
                format!("/login?error=google&return_to={encoded}")
            });
            with_access_log_note(
                Redirect::to(error_destination.as_deref().unwrap_or(destination)).into_response(),
                note,
            )
        }
    };
    if identity_link_cookie_present {
        finish_google_identity_callback(response)
    } else {
        finish_google_callback(response)
    }
}

fn google_login_error_note(error: GoogleOidcError) -> &'static str {
    match error {
        GoogleOidcError::InvalidRequest => "Googleログイン失敗: リクエストが不正です",
        GoogleOidcError::Database => "Googleログイン失敗: データベースエラーです",
        GoogleOidcError::Provider => {
            "Googleログイン失敗: Googleとの通信または応答の検証に失敗しました"
        }
        GoogleOidcError::Session => "Googleログイン失敗: セッションを作成できませんでした",
        GoogleOidcError::Clock => "Googleログイン失敗: サーバー時刻を取得できませんでした",
    }
}

async fn complete_google_identity_link_callback(
    pool: SqlitePool,
    methods: LoginMethods,
    headers: HeaderMap,
    query: GoogleCallbackQuery,
) -> Response {
    let mut linked = false;
    let enabled = read_google_login_settings(&pool, methods.google_enabled())
        .await
        .is_ok_and(|settings| settings.enabled);
    if enabled
        && let Some(service) = methods.google_service()
        && let Some(session_token) = cookie_value(&headers, "pallog_session")
        && let Ok(session) = authenticated_session(&pool, session_token).await
    {
        let state_cookie = cookie_value(&headers, "pallog_google_link_state").unwrap_or_default();
        let verifier_cookie =
            cookie_value(&headers, "pallog_google_link_verifier").unwrap_or_default();
        let code = if query.error.is_none() {
            query.code.as_deref().unwrap_or_default()
        } else {
            ""
        };
        linked = service
            .complete_identity_link(
                &pool,
                &session,
                &query.state,
                state_cookie,
                verifier_cookie,
                code,
            )
            .await
            .unwrap_or(false);
    }
    let destination = if linked {
        "/?googleLink=success"
    } else {
        "/?googleLink=error"
    };
    finish_google_identity_callback(Redirect::to(destination).into_response())
}

async fn calendar_link_status(
    State(pool): State<SqlitePool>,
    Extension(session): Extension<AuthenticatedSession>,
    Extension(methods): Extension<CalendarMethods>,
) -> Response {
    let Some(service) = methods.service() else {
        return no_store_response(
            Json(serde_json::json!({"configured": false, "linked": false})).into_response(),
        );
    };
    let linked = match service.is_linked(&pool, session.staff_id()).await {
        Ok(linked) => linked,
        Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    no_store_response(
        Json(serde_json::json!({"configured": true, "linked": linked})).into_response(),
    )
}

async fn begin_google_calendar_link(
    State(pool): State<SqlitePool>,
    Extension(session): Extension<AuthenticatedSession>,
    Extension(methods): Extension<CalendarMethods>,
) -> Response {
    let Some(service) = methods.service() else {
        return auth_error_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    let start = match service.begin_link(&pool, session.staff_id()).await {
        Ok(start) => start,
        Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let mut response = Json(serde_json::json!({
        "authorizationUrl": start.authorization_url
    }))
    .into_response();
    for cookie in [
        format!(
            "pallog_calendar_state={}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=300",
            start.state_cookie
        ),
        format!(
            "pallog_calendar_verifier={}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=300",
            start.verifier_cookie
        ),
    ] {
        let Ok(value) = axum::http::HeaderValue::from_str(&cookie) else {
            return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR);
        };
        response
            .headers_mut()
            .append(axum::http::header::SET_COOKIE, value);
    }
    no_store_response(response)
}

async fn complete_google_calendar_link(
    State(pool): State<SqlitePool>,
    Extension(methods): Extension<CalendarMethods>,
    headers: HeaderMap,
    query: Result<Query<GoogleCalendarCallbackQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return finish_google_calendar_callback(Redirect::to("/?calendar=error").into_response());
    };
    let mut success = false;
    if query.error.is_none()
        && let Some(code) = query.code.as_deref()
        && let Some(service) = methods.service()
    {
        let state_cookie = cookie_value(&headers, "pallog_calendar_state").unwrap_or_default();
        let verifier_cookie =
            cookie_value(&headers, "pallog_calendar_verifier").unwrap_or_default();
        success = service
            .complete_link(&pool, &query.state, state_cookie, verifier_cookie, code)
            .await
            .unwrap_or(false);
    }
    let destination = if success {
        "/?calendar=linked"
    } else {
        "/?calendar=error"
    };
    finish_google_calendar_callback(Redirect::to(destination).into_response())
}

fn finish_google_calendar_callback(mut response: Response) -> Response {
    for value in [
        "pallog_calendar_state=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        "pallog_calendar_verifier=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
    ] {
        response.headers_mut().append(
            axum::http::header::SET_COOKIE,
            axum::http::HeaderValue::from_static(value),
        );
    }
    no_store_response(response)
}

async fn sync_personal_google_calendar(
    State(pool): State<SqlitePool>,
    Path(target_month): Path<String>,
    Extension(session): Extension<AuthenticatedSession>,
    Extension(methods): Extension<CalendarMethods>,
) -> Response {
    let Some(service) = methods.service() else {
        return auth_error_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    match service
        .sync_personal_calendar(&pool, session.staff_id(), &target_month)
        .await
    {
        Ok(summary) => no_store_response(
            Json(serde_json::json!({
                "upserted": summary.upserted,
                "deleted": summary.deleted
            }))
            .into_response(),
        ),
        Err(GoogleCalendarError::NotLinked) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "calendar is not linked"})),
        )
            .into_response(),
        Err(GoogleCalendarError::InvalidRequest) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid calendar sync request"})),
        )
            .into_response(),
        Err(GoogleCalendarError::Provider) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "Google Calendar sync failed"})),
        )
            .into_response(),
        Err(_) => auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn sync_store_google_calendar(
    State(pool): State<SqlitePool>,
    Path((store_id, target_month)): Path<(String, String)>,
    Extension(session): Extension<AuthenticatedSession>,
    Extension(methods): Extension<CalendarMethods>,
) -> Response {
    let Some(service) = methods.service() else {
        return auth_error_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    match service
        .sync_store_calendar(&pool, session.staff_id(), &store_id, &target_month)
        .await
    {
        Ok(summary) => no_store_response(
            Json(serde_json::json!({
                "upserted": summary.upserted,
                "deleted": summary.deleted
            }))
            .into_response(),
        ),
        Err(GoogleCalendarError::NotAdmin) => auth_error_response(StatusCode::FORBIDDEN),
        Err(GoogleCalendarError::NotLinked) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "Google Calendar account is not linked"})),
        )
            .into_response(),
        Err(GoogleCalendarError::StoreCalendarNotConfigured) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "store Google Calendar is not configured"})),
        )
            .into_response(),
        Err(GoogleCalendarError::InvalidRequest) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid store calendar sync request"})),
        )
            .into_response(),
        Err(GoogleCalendarError::Provider) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "Google Calendar sync failed"})),
        )
            .into_response(),
        Err(_) => auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn get_store_calendar_setting(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
) -> Response {
    match store_exists(&pool, &store_id).await {
        Ok(true) => {}
        Ok(false) => return auth_error_response(StatusCode::NOT_FOUND),
        Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
    let calendar_id = match sqlx::query_scalar::<_, String>(
        "SELECT setting_value FROM store_settings WHERE store_id = ? AND setting_key = 'calendarId'",
    )
    .bind(&store_id)
    .fetch_optional(&pool)
    .await
    {
        Ok(value) => value,
        Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    no_store_response(
        Json(serde_json::json!({"storeId":store_id,"calendarId":calendar_id})).into_response(),
    )
}

async fn update_store_calendar_setting(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(methods): Extension<CalendarMethods>,
    Json(request): Json<UpdateStoreCalendarSettingRequest>,
) -> Response {
    if !valid_store_calendar_id(&request.calendar_id) {
        return calendar_setting_error(StatusCode::BAD_REQUEST, "Google Calendar ID is invalid");
    }
    match store_exists(&pool, &store_id).await {
        Ok(true) => {}
        Ok(false) => return auth_error_response(StatusCode::NOT_FOUND),
        Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
    let Some(service) = methods.service() else {
        return calendar_setting_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Google Calendar validation is not configured",
        );
    };
    match service
        .verify_store_calendar_access(&pool, actor.staff_id(), &request.calendar_id)
        .await
    {
        Ok(()) => {}
        Err(GoogleCalendarError::NotAdmin) => {
            return auth_error_response(StatusCode::FORBIDDEN);
        }
        Err(GoogleCalendarError::NotLinked) => {
            return calendar_setting_error(
                StatusCode::CONFLICT,
                "Google Calendar account is not linked",
            );
        }
        Err(GoogleCalendarError::InvalidRequest | GoogleCalendarError::InvalidCalendarId) => {
            return calendar_setting_error(
                StatusCode::BAD_REQUEST,
                "Google Calendar ID is invalid",
            );
        }
        Err(GoogleCalendarError::CalendarAccessDenied) => {
            return calendar_setting_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Google Calendar access is not permitted",
            );
        }
        Err(GoogleCalendarError::Provider) => {
            return calendar_setting_error(
                StatusCode::BAD_GATEWAY,
                "Google Calendar validation failed",
            );
        }
        Err(GoogleCalendarError::InvalidConfiguration) => {
            return calendar_setting_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Google Calendar validation is not configured",
            );
        }
        Err(
            GoogleCalendarError::Database
            | GoogleCalendarError::Encryption
            | GoogleCalendarError::Clock,
        ) => {
            return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
        Err(GoogleCalendarError::StoreCalendarNotConfigured) => {
            return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    match save_store_calendar_id(&pool, &store_id, actor.staff_id(), &request.calendar_id).await {
        Ok(Some(calendar_id)) => no_store_response(
            Json(serde_json::json!({"storeId":store_id,"calendarId":calendar_id})).into_response(),
        ),
        Ok(None) => auth_error_response(StatusCode::NOT_FOUND),
        Err(()) => auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn save_store_calendar_id(
    pool: &SqlitePool,
    store_id: &str,
    actor_staff_id: &str,
    calendar_id: &str,
) -> Result<Option<String>, ()> {
    let mut transaction = pool.begin_with("BEGIN IMMEDIATE").await.map_err(|_| ())?;
    let result: Result<Option<String>, ()> = async {
        let store_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)",
        )
        .bind(store_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| ())?;
        if !store_exists {
            return Ok(None);
        }
        let current = sqlx::query_scalar::<_, String>(
            "SELECT setting_value FROM store_settings WHERE store_id = ? AND setting_key = 'calendarId'",
        )
        .bind(store_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| ())?;
        if current.as_deref() == Some(calendar_id) {
            return Ok(Some(calendar_id.to_owned()));
        }

        let updated = sqlx::query(
            "INSERT INTO store_settings (store_id, setting_key, setting_value) VALUES (?, 'calendarId', ?) ON CONFLICT(store_id, setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = CURRENT_TIMESTAMP",
        )
        .bind(store_id)
        .bind(calendar_id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| ())?;
        if updated.rows_affected() != 1 {
            return Err(());
        }
        let before_json = serde_json::json!({"calendarId":current.as_deref()}).to_string();
        let after_json = serde_json::json!({"calendarId":calendar_id}).to_string();
        sqlx::query(
            "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'store_setting.update', 'store_setting', ?, ?, ?, ?)",
        )
        .bind(actor_staff_id)
        .bind(store_id)
        .bind(store_id)
        .bind(before_json)
        .bind(after_json)
        .execute(&mut *transaction)
        .await
        .map_err(|_| ())?;
        Ok(Some(calendar_id.to_owned()))
    }
    .await;

    match result {
        Ok(Some(saved)) => {
            transaction.commit().await.map_err(|_| ())?;
            Ok(Some(saved))
        }
        Ok(None) => {
            transaction.rollback().await.map_err(|_| ())?;
            Ok(None)
        }
        Err(()) => {
            let _ = transaction.rollback().await;
            Err(())
        }
    }
}

fn valid_store_calendar_id(calendar_id: &str) -> bool {
    !calendar_id.is_empty()
        && calendar_id.len() <= 256
        && calendar_id == calendar_id.trim()
        && !calendar_id.chars().any(char::is_control)
}

fn calendar_setting_error(status: StatusCode, message: &'static str) -> Response {
    no_store_response((status, Json(serde_json::json!({"error":message}))).into_response())
}

fn finish_google_callback(mut response: Response) -> Response {
    clear_google_login_cookies(&mut response);
    no_store_response(response)
}

fn finish_google_identity_callback(mut response: Response) -> Response {
    clear_google_login_cookies(&mut response);
    for value in [
        "pallog_google_link_state=; Path=/api/auth/google/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        "pallog_google_link_verifier=; Path=/api/auth/google/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
    ] {
        response.headers_mut().append(
            axum::http::header::SET_COOKIE,
            axum::http::HeaderValue::from_static(value),
        );
    }
    no_store_response(response)
}

fn safe_clock_return_to(candidate: &str) -> Option<String> {
    if !candidate.starts_with("/clock") || candidate.starts_with("//") {
        return None;
    }
    let base = Url::parse("https://pallog.invalid").ok()?;
    let destination = base.join(candidate).ok()?;
    if destination.origin() != base.origin()
        || destination.path() != "/clock"
        || destination.fragment().is_some()
    {
        return None;
    }
    if let Some(query) = destination.query() {
        let pairs = url::form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>();
        if pairs.len() != 3
            || ["store_id", "date", "token"].iter().any(|expected| {
                pairs
                    .iter()
                    .filter(|(key, value)| key == expected && !value.is_empty())
                    .count()
                    != 1
            })
        {
            return None;
        }
    }
    Some(match destination.query() {
        Some(query) => format!("/clock?{query}"),
        None => "/clock".to_owned(),
    })
}

fn clock_return_from_cookie(headers: &HeaderMap) -> Option<String> {
    let encoded = cookie_value(headers, "pallog_clock_return")?;
    let destination = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let destination = String::from_utf8(destination).ok()?;
    safe_login_return_to(&destination)
}

/// Accepts only the MCP authorization screen as a post-login destination.
fn safe_oauth_return_to(candidate: &str) -> Option<String> {
    if candidate.len() > 4096
        || !candidate.starts_with("/oauth/authorize?")
        || candidate.starts_with("//")
    {
        return None;
    }
    let base = Url::parse("https://pallog.invalid").ok()?;
    let destination = base.join(candidate).ok()?;
    if destination.origin() != base.origin()
        || destination.path() != "/oauth/authorize"
        || destination.fragment().is_some()
    {
        return None;
    }
    Some(format!("/oauth/authorize?{}", destination.query()?))
}

/// Login return targets: the existing clock destinations or the MCP authorization screen.
fn safe_login_return_to(candidate: &str) -> Option<String> {
    safe_clock_return_to(candidate).or_else(|| safe_oauth_return_to(candidate))
}

#[cfg(test)]
mod return_to_tests {
    use super::{safe_login_return_to, safe_oauth_return_to};

    #[test]
    fn oauth_return_to_accepts_only_the_authorize_screen() {
        assert_eq!(
            safe_oauth_return_to("/oauth/authorize?client_id=MC1&state=s1").as_deref(),
            Some("/oauth/authorize?client_id=MC1&state=s1")
        );
        for bad in [
            "https://evil.example/oauth/authorize?x=1",
            "//evil.example/oauth/authorize?x=1",
            "/oauth/authorizex?y=1",
            "/oauth/authorize?a=1#frag",
            "/oauth/token?a=1",
            "/oauth/authorize",
        ] {
            assert_eq!(safe_oauth_return_to(bad), None, "{bad}");
        }
        let long = format!("/oauth/authorize?{}", "a".repeat(4100));
        assert_eq!(safe_oauth_return_to(&long), None);
    }

    #[test]
    fn login_return_to_keeps_clock_destinations() {
        assert_eq!(safe_login_return_to("/clock").as_deref(), Some("/clock"));
        assert_eq!(
            safe_login_return_to("/oauth/authorize?a=1").as_deref(),
            Some("/oauth/authorize?a=1")
        );
        assert_eq!(safe_login_return_to("https://evil.example/clock"), None);
    }
}

fn clear_google_login_cookies(response: &mut Response) {
    for value in [
        "pallog_oidc_state=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        "pallog_oidc_verifier=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        "pallog_clock_return=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
    ] {
        response.headers_mut().append(
            axum::http::header::SET_COOKIE,
            axum::http::HeaderValue::from_static(value),
        );
    }
}

async fn require_admin_page(
    State(pool): State<SqlitePool>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(token) = cookie_value(request.headers(), "pallog_session").map(str::to_owned) else {
        return Redirect::to("/login").into_response();
    };
    let actor = match authenticated_session(&pool, &token).await {
        Ok(actor) => actor,
        Err(StatusCode::UNAUTHORIZED) => return Redirect::to("/login").into_response(),
        Err(status) => return auth_error_response(status),
    };
    if !actor.is_admin() {
        return auth_error_response(StatusCode::FORBIDDEN);
    }
    request.extensions_mut().insert(actor);
    no_store_response(next.run(request).await)
}

async fn current_user(
    State(pool): State<SqlitePool>,
    Extension(session): Extension<AuthenticatedSession>,
) -> Response {
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM staff WHERE staff_id = ?")
        .bind(session.staff_id())
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten();
    let Some(name) = name else {
        return auth_error_response(StatusCode::UNAUTHORIZED);
    };
    no_store_response(
        Json(serde_json::json!({
            "staffId": session.staff_id(),
            "name": name,
            "isAdmin": session.is_admin()
        }))
        .into_response(),
    )
}

async fn revoke_my_mcp_connections(
    State(pool): State<SqlitePool>,
    Extension(session): Extension<AuthenticatedSession>,
) -> Response {
    revoke_mcp_connections_response(&pool, session.staff_id(), session.staff_id()).await
}

async fn admin_revoke_staff_mcp_connections(
    State(pool): State<SqlitePool>,
    Path(staff_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Response {
    if !actor.is_admin() {
        return auth_error_response(StatusCode::FORBIDDEN);
    }
    revoke_mcp_connections_response(&pool, actor.staff_id(), &staff_id).await
}

async fn revoke_mcp_connections_response(
    pool: &SqlitePool,
    actor_staff_id: &str,
    target_staff_id: &str,
) -> Response {
    let result: Result<Option<u64>, sqlx::Error> = async {
        let mut transaction = pool.begin_with("BEGIN IMMEDIATE").await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ?)")
                .bind(target_staff_id)
                .fetch_one(&mut *transaction)
                .await?;
        if !exists {
            return Ok(None);
        }
        let revoked = revoke_staff_grants(&mut transaction, target_staff_id).await?;
        insert_audit_event(
            &mut transaction,
            actor_staff_id,
            "mcp.connections.revoke",
            "staff",
            target_staff_id,
            Some(target_staff_id),
            None,
            &serde_json::json!({}),
            &serde_json::json!({ "revoked": revoked }),
        )
        .await?;
        transaction.commit().await?;
        Ok(Some(revoked))
    }
    .await;
    match result {
        Ok(Some(revoked)) => {
            no_store_response(Json(serde_json::json!({ "revoked": revoked })).into_response())
        }
        Ok(None) => no_store_response(StatusCode::NOT_FOUND.into_response()),
        Err(error) => {
            eprintln!("MCP connection revocation failed: {error}");
            no_store_response(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

const DEFAULT_CONTENT_SECURITY_POLICY: &str =
    "object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// Adds a baseline CSP. Handlers that set their own policy keep it.
async fn content_security_policy_middleware(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .entry(axum::http::header::CONTENT_SECURITY_POLICY)
        .or_insert(axum::http::HeaderValue::from_static(
            DEFAULT_CONTENT_SECURITY_POLICY,
        ));
    response
}

async fn staff_change_passcode(
    State(pool): State<SqlitePool>,
    Extension(session): Extension<AuthenticatedSession>,
    payload: Result<Json<StaffPasscodeChangeBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return passcode_credential_error_response(PasscodeCredentialError::InvalidInput);
    };
    match change_staff_passcode(
        &pool,
        session.staff_id(),
        &payload.current_passcode,
        &payload.new_passcode,
    )
    .await
    {
        Ok(()) => no_store_response(Json(serde_json::json!({"changed": true})).into_response()),
        Err(error) => passcode_credential_error_response(error),
    }
}

async fn google_identity_status(
    State(pool): State<SqlitePool>,
    Extension(session): Extension<AuthenticatedSession>,
    Extension(methods): Extension<LoginMethods>,
) -> Response {
    let settings = match read_google_login_settings(&pool, methods.google_enabled()).await {
        Ok(settings) => settings,
        Err(error) => return global_settings_error_response(error),
    };
    let linked = match sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM auth_identities WHERE provider = 'google' AND staff_id = ?)",
    )
    .bind(session.staff_id())
    .fetch_one(&pool)
    .await
    {
        Ok(linked) => linked,
        Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    no_store_response(
        Json(serde_json::json!({
            "configured": methods.google_enabled(),
            "enabled": settings.enabled && methods.google_enabled(),
            "linked": linked
        }))
        .into_response(),
    )
}

async fn begin_google_identity_link(
    State(pool): State<SqlitePool>,
    Extension(session): Extension<AuthenticatedSession>,
    Extension(methods): Extension<LoginMethods>,
) -> Response {
    let settings = match read_google_login_settings(&pool, methods.google_enabled()).await {
        Ok(settings) => settings,
        Err(error) => return global_settings_error_response(error),
    };
    if !settings.enabled {
        return auth_error_response(StatusCode::SERVICE_UNAVAILABLE);
    }
    let Some(service) = methods.google_service() else {
        return auth_error_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    let start = match service.begin_identity_link(&pool, &session).await {
        Ok(start) => start,
        Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let mut response = Json(serde_json::json!({
        "authorizationUrl": start.authorization_url
    }))
    .into_response();
    for cookie in [
        format!(
            "pallog_google_link_state={}; Path=/api/auth/google/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=300",
            start.state_cookie
        ),
        format!(
            "pallog_google_link_verifier={}; Path=/api/auth/google/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=300",
            start.verifier_cookie
        ),
    ] {
        let Ok(value) = axum::http::HeaderValue::from_str(&cookie) else {
            return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR);
        };
        response
            .headers_mut()
            .append(axum::http::header::SET_COOKIE, value);
    }
    no_store_response(response)
}

async fn unlink_my_google_identity(
    State(pool): State<SqlitePool>,
    Extension(session): Extension<AuthenticatedSession>,
    Extension(methods): Extension<LoginMethods>,
) -> Response {
    match unlink_google_identity_for_session(&pool, &session, methods.passcode_enabled()).await {
        Ok(()) => no_store_response(Json(serde_json::json!({"linked": false})).into_response()),
        Err(error) => auth_identity_error_response(error),
    }
}

async fn admin_google_identity_status(
    State(pool): State<SqlitePool>,
    Path(staff_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Response {
    if !actor.is_admin() {
        return auth_error_response(StatusCode::FORBIDDEN);
    }
    match admin_read_google_identity_status(&pool, actor.staff_id(), &staff_id).await {
        Ok(status) => no_store_response(Json(status).into_response()),
        Err(error) => auth_identity_error_response(error),
    }
}

async fn admin_unlink_staff_google_identity(
    State(pool): State<SqlitePool>,
    Path(staff_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(methods): Extension<LoginMethods>,
) -> Response {
    if !actor.is_admin() {
        return auth_error_response(StatusCode::FORBIDDEN);
    }
    match admin_unlink_google_identity(
        &pool,
        actor.staff_id(),
        &staff_id,
        methods.passcode_enabled(),
        methods.google_enabled(),
    )
    .await
    {
        Ok(()) => no_store_response(Json(serde_json::json!({"linked": false})).into_response()),
        Err(error) => auth_identity_error_response(error),
    }
}

fn auth_identity_error_response(error: AuthIdentityError) -> Response {
    let (status, message) = match error {
        AuthIdentityError::InvalidInput => (
            StatusCode::BAD_REQUEST,
            "スタッフIDの形式が正しくありません。",
        ),
        AuthIdentityError::StaffNotFound => (StatusCode::NOT_FOUND, "スタッフを確認できません。"),
        AuthIdentityError::NotLinked => (
            StatusCode::NOT_FOUND,
            "Googleアカウントは連携されていません。",
        ),
        AuthIdentityError::Conflict => (
            StatusCode::CONFLICT,
            "Googleアカウントはすでに連携されています。",
        ),
        AuthIdentityError::NotAuthorized => (StatusCode::FORBIDDEN, "管理者権限を確認できません。"),
        AuthIdentityError::LastAuthenticationMethod => (
            StatusCode::CONFLICT,
            "他に有効なログイン手段がないため、Google連携を解除できません。",
        ),
        AuthIdentityError::SessionInvalid => {
            (StatusCode::UNAUTHORIZED, "ログイン状態を確認できません。")
        }
        AuthIdentityError::ClockUnavailable | AuthIdentityError::Database => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Google連携を更新できませんでした。時間をおいて再度お試しください。",
        ),
    };
    no_store_response((status, Json(serde_json::json!({"error": message}))).into_response())
}

async fn admin_issue_staff_passcode(
    State(pool): State<SqlitePool>,
    Path(staff_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Response {
    if !actor.is_admin() {
        return auth_error_response(StatusCode::FORBIDDEN);
    }
    match admin_issue_or_reset_passcode(&pool, actor.staff_id(), &staff_id).await {
        Ok(issued) => no_store_response(
            Json(serde_json::json!({
                "passcode": issued.passcode(),
                "reset": issued.reset()
            }))
            .into_response(),
        ),
        Err(error) => passcode_credential_error_response(error),
    }
}

fn passcode_credential_error_response(error: PasscodeCredentialError) -> Response {
    let (status, message) = match error {
        PasscodeCredentialError::InvalidInput => (
            StatusCode::BAD_REQUEST,
            "パスコードは8桁の半角数字で入力してください。",
        ),
        PasscodeCredentialError::NotFound => {
            (StatusCode::NOT_FOUND, "有効なスタッフを確認できません。")
        }
        PasscodeCredentialError::AlreadyConfigured => {
            (StatusCode::CONFLICT, "パスコードはすでに設定されています。")
        }
        PasscodeCredentialError::NotAuthorized => {
            (StatusCode::FORBIDDEN, "管理者権限を確認できません。")
        }
        PasscodeCredentialError::InvalidCredentials => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "現在のパスコードを確認できません。入力内容を確認してください。",
        ),
        PasscodeCredentialError::RandomnessUnavailable
        | PasscodeCredentialError::HashOperationFailed
        | PasscodeCredentialError::ClockUnavailable
        | PasscodeCredentialError::Database => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "パスコードを変更できませんでした。時間をおいて再度お試しください。",
        ),
    };
    no_store_response((status, Json(serde_json::json!({"error": message}))).into_response())
}

async fn authenticate_and_authorize_api(
    State(pool): State<SqlitePool>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(token) = cookie_value(request.headers(), "pallog_session").map(str::to_owned) else {
        return auth_error_response(StatusCode::UNAUTHORIZED);
    };
    let actor = match authenticated_session(&pool, &token).await {
        Ok(actor) => actor,
        Err(status) => return auth_error_response(status),
    };
    if request_requires_csrf(&request)
        && (!same_origin(&request) || !csrf_headers_valid(&actor, request.headers()))
    {
        return auth_error_response(StatusCode::FORBIDDEN);
    }
    let Some(segments) = decoded_path_segments(request.uri().path()) else {
        return auth_error_response(StatusCode::FORBIDDEN);
    };
    let method = request.method().clone();
    match authorize_api_request(&pool, &method, &segments, &actor).await {
        Ok(true) => {}
        Ok(false) => return auth_error_response(StatusCode::FORBIDDEN),
        Err(()) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
    request.extensions_mut().insert(actor);
    no_store_response(next.run(request).await)
}

async fn authenticated_session(
    pool: &SqlitePool,
    token: &str,
) -> Result<AuthenticatedSession, StatusCode> {
    match resolve_session(pool, token).await {
        Ok(Some(session)) => Ok(session),
        Ok(None) => Err(StatusCode::UNAUTHORIZED),
        Err(SessionError::Database | SessionError::ClockUnavailable) => {
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
        Err(SessionError::StaffUnavailable | SessionError::RandomnessUnavailable) => {
            Err(StatusCode::UNAUTHORIZED)
        }
    }
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut matching = headers
        .get(axum::http::header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|cookie| cookie.trim().split_once('='))
        .filter_map(|(cookie_name, value)| (cookie_name == name).then_some(value));
    let value = matching.next()?;
    matching.next().is_none().then_some(value)
}

fn no_store_response(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// Returns Secure, SameSite=Lax browser cookie values for a newly created session.
pub fn session_cookie_values(session: &NewSession) -> [String; 2] {
    [
        format!(
            "pallog_session={}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200",
            session.session_token
        ),
        format!(
            "pallog_csrf={}; Path=/; Secure; SameSite=Lax; Max-Age=43200",
            session.csrf_token
        ),
    ]
}

fn request_requires_csrf(request: &Request) -> bool {
    matches!(
        *request.method(),
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE
    )
}

fn same_origin(request: &Request) -> bool {
    same_origin_headers(request.headers())
}

fn same_origin_headers(headers: &HeaderMap) -> bool {
    let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(host) = headers
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Ok(origin_uri) = origin.parse::<axum::http::Uri>() else {
        return false;
    };
    matches!(origin_uri.scheme_str(), Some("http" | "https"))
        && origin_uri
            .authority()
            .is_some_and(|authority| authority.as_str().eq_ignore_ascii_case(host))
        && origin_uri
            .path_and_query()
            .is_none_or(|path| path.as_str().is_empty() || path.as_str() == "/")
}

fn csrf_headers_valid(session: &AuthenticatedSession, headers: &HeaderMap) -> bool {
    let cookie_token = cookie_value(headers, "pallog_csrf");
    let header_token = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    cookie_token
        .zip(header_token)
        .is_some_and(|(cookie, header)| {
            csrf_token_valid(session, cookie) && csrf_token_valid(session, header)
        })
}

async fn authorize_api_request(
    pool: &SqlitePool,
    method: &axum::http::Method,
    segments: &[String],
    actor: &AuthenticatedSession,
) -> Result<bool, ()> {
    let path_segments = segments.iter().map(String::as_str).collect::<Vec<_>>();
    let admin = actor.is_admin();
    let owner_or_admin = |staff_id: &str| admin || actor.staff_id() == staff_id;

    match path_segments.as_slice() {
        ["api", "auth", "me"] => Ok(method == axum::http::Method::GET),
        ["api", "auth", "logout"] => Ok(method == axum::http::Method::POST),
        ["api", "attendance", "clock-in", "stores"] if method == axum::http::Method::GET => {
            Ok(true)
        }
        ["api", "attendance", "clock-in"] if method == axum::http::Method::POST => Ok(true),
        ["api", "attendance", "clock-out"] if method == axum::http::Method::POST => Ok(true),
        ["api", "staff", "me", "attendance", "today"] if method == axum::http::Method::GET => {
            Ok(true)
        }
        ["api", "staff", "me", "attendance"] if method == axum::http::Method::GET => Ok(true),
        ["api", "staff", "me", "payroll"] if method == axum::http::Method::GET => Ok(true),
        ["api", "staff", "me", "passcode"] if method == axum::http::Method::PUT => Ok(true),
        ["api", "staff", "me", "mcp-connections"] if method == axum::http::Method::DELETE => {
            Ok(true)
        }
        ["api", "staff", "me", "google-identity"]
            if matches!(
                *method,
                axum::http::Method::GET | axum::http::Method::DELETE
            ) =>
        {
            Ok(true)
        }
        ["api", "staff", "me", "google-identity", "connect"]
            if method == axum::http::Method::POST =>
        {
            Ok(true)
        }
        ["api", "staff", "me", "attendance", "missed-clock-in"]
            if method == axum::http::Method::POST =>
        {
            Ok(true)
        }
        ["api", "staff", "me", "attendance", _attendance_id, "times"]
            if method == axum::http::Method::PUT =>
        {
            Ok(true)
        }
        ["api", "staff", "me", "attendance", _attendance_id, "break"]
            if method == axum::http::Method::PUT =>
        {
            Ok(true)
        }
        [
            "api",
            "staff",
            "me",
            "attendance",
            _attendance_id,
            "break-intervals",
        ] if method == axum::http::Method::PUT => Ok(true),
        ["api", "staff", "me", "attendance", _attendance_id, "memo"]
            if method == axum::http::Method::PUT =>
        {
            Ok(true)
        }
        [
            "api",
            "staff",
            "me",
            "attendance",
            _attendance_id,
            "transport-cost",
        ] if method == axum::http::Method::PUT => Ok(true),
        ["api", "staff", "me", "calendar"] if method == axum::http::Method::GET => Ok(true),
        ["api", "staff", "me", "calendar", "connect"] if method == axum::http::Method::POST => {
            Ok(true)
        }
        ["api", "staff", "me", "calendar", "sync", _month]
            if method == axum::http::Method::POST =>
        {
            Ok(true)
        }
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "calendar",
            "sync",
            _month,
        ] if method == axum::http::Method::POST => Ok(admin),
        ["api", "admin", "stores", _store_id, "attendance"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::POST) =>
        {
            Ok(admin)
        }
        ["api", "admin", "stores", _store_id, "payroll-summary"]
            if method == axum::http::Method::GET =>
        {
            Ok(admin)
        }
        ["api", "clock-kiosk", "stores", _store_id, "enroll"]
            if method == axum::http::Method::POST =>
        {
            Ok(admin)
        }
        ["api", "admin", "stores", _store_id, "clock-qr-devices"]
            if method == axum::http::Method::GET =>
        {
            Ok(admin)
        }
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "clock-qr-devices",
            _device_id,
        ] if method == axum::http::Method::DELETE => Ok(admin),
        ["api", "admin", "settings", "shift-request-deadline"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(admin)
        }
        ["api", "admin", "settings", "payroll-breaks"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(admin)
        }
        ["api", "admin", "settings", "payroll-night"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(admin)
        }
        ["api", "admin", "settings", "payroll-overtime"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(admin)
        }
        ["api", "admin", "settings", "attendance-edit-window"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(admin)
        }
        ["api", "admin", "settings", "auth-methods", "passcode"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(admin)
        }
        ["api", "admin", "settings", "auth-methods", "google"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(admin)
        }
        ["api", "admin", "settings", "audit"] if method == axum::http::Method::GET => Ok(admin),
        ["api", "admin", "audit"] if method == axum::http::Method::GET => Ok(admin),
        ["api", "admin", "development", "seed-dummy-data"]
            if method == axum::http::Method::POST =>
        {
            Ok(admin)
        }
        ["api", "admin", "diagnostics", "sqlite"] if method == axum::http::Method::GET => Ok(admin),
        ["api", "admin", "migration", "dry-run"] if method == axum::http::Method::POST => Ok(admin),
        ["api", "admin", "migration", "apply"] if method == axum::http::Method::POST => Ok(admin),
        ["api", "admin", "migration", "google", "start"] if method == axum::http::Method::POST => {
            Ok(admin)
        }
        ["api", "admin", "migration", "google", "state"] if method == axum::http::Method::GET => {
            Ok(admin)
        }
        ["api", "admin", "migration", "google", "cancel"] if method == axum::http::Method::POST => {
            Ok(admin)
        }
        ["api", "admin", "migration", "google", "dry-run" | "apply"]
            if method == axum::http::Method::POST =>
        {
            Ok(admin)
        }
        ["api", "admin", "exports", "staff.csv"] if method == axum::http::Method::GET => Ok(admin),
        ["api", "admin", "exports", "stores.csv"] if method == axum::http::Method::GET => Ok(admin),
        ["api", "admin", "exports", "shift-requests.csv"] if method == axum::http::Method::GET => {
            Ok(admin)
        }
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "exports",
            "confirmed-shifts.csv",
        ] if method == axum::http::Method::GET => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "exports",
            "attendance.csv",
        ] if method == axum::http::Method::GET => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "exports",
            "payroll.csv",
        ] if method == axum::http::Method::GET => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "exports",
            "store-expenses.csv",
        ] if method == axum::http::Method::GET => Ok(admin),
        ["api", "admin", "settings", "smtp"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(admin)
        }
        ["api", "admin", "staff", _staff_id, "mcp-connections"]
            if method == axum::http::Method::DELETE =>
        {
            Ok(admin)
        }
        ["api", "admin", "staff", _staff_id, "passcode"] if method == axum::http::Method::POST => {
            Ok(admin)
        }
        ["api", "admin", "staff", _staff_id, "google-identity"]
            if matches!(
                *method,
                axum::http::Method::GET | axum::http::Method::DELETE
            ) =>
        {
            Ok(admin)
        }
        ["api", "admin", "staff", "bulk-status"] if method == axum::http::Method::PATCH => {
            Ok(admin)
        }
        ["api", "admin", "access-logs"] if method == axum::http::Method::GET => Ok(admin),
        ["api", "admin", "staff", "bulk-role"] if method == axum::http::Method::PATCH => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "payroll",
            _month,
            "lock",
        ] if method == axum::http::Method::POST => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "payroll",
            _month,
            "unlock",
        ] if method == axum::http::Method::POST => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "attendance",
            _attendance_id,
            "other-expense",
            "memo",
        ] if method == axum::http::Method::PUT => Ok(admin),
        ["api", "admin", "stores", _store_id, "expenses"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::POST) =>
        {
            Ok(admin)
        }
        ["api", "admin", "stores", _store_id, "expenses", _expense_id]
            if method == axum::http::Method::DELETE =>
        {
            Ok(admin)
        }
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "expense-attachments",
            _attachment_id,
        ] if method == axum::http::Method::GET => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "payroll",
            "recompute",
            _month,
        ] if method == axum::http::Method::POST => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "attendance",
            _attendance_id,
            "other-expense",
        ] if matches!(
            *method,
            axum::http::Method::PUT | axum::http::Method::DELETE
        ) =>
        {
            Ok(admin)
        }
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "attendance",
            _attendance_id,
        ] if method == axum::http::Method::PUT => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "attendance",
            _attendance_id,
            "break-intervals",
        ] if method == axum::http::Method::PUT => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "attendance",
            _attendance_id,
            "record",
        ] if method == axum::http::Method::PUT => Ok(admin),
        ["api", "admin", "stores", _store_id, "staff-memberships"]
            if method == axum::http::Method::PUT =>
        {
            Ok(admin)
        }
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "attendance",
            _attendance_id,
            "audit",
        ] if method == axum::http::Method::GET => Ok(admin),
        ["api", "payroll", "calculate"] => Ok(method == axum::http::Method::POST),
        ["api", "stores"] if method == axum::http::Method::GET => Ok(true),
        ["api", "stores"] if method == axum::http::Method::POST => Ok(admin),
        ["api", "stores", _store_id] if method == axum::http::Method::PUT => Ok(admin),
        ["api", "stores", _store_id, "name"] if method == axum::http::Method::PATCH => Ok(admin),
        ["api", "stores", _store_id, "timezone"] if method == axum::http::Method::PATCH => {
            Ok(admin)
        }
        ["api", "stores", _store_id, "status"] if method == axum::http::Method::PATCH => Ok(admin),
        ["api", "stores", _store_id, "calendar"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(admin)
        }
        ["api", "staff"] if method == axum::http::Method::GET => Ok(admin),
        ["api", "staff", "me", "shifts"] if method == axum::http::Method::GET => Ok(true),
        ["api", "staff"] if method == axum::http::Method::POST => Ok(admin),
        ["api", "staff", _staff_id] if method == axum::http::Method::PUT => Ok(admin),
        ["api", "staff", _staff_id, "status"] if method == axum::http::Method::PATCH => Ok(admin),
        ["api", "staff", staff_id, "wages"] if method == axum::http::Method::GET => {
            Ok(owner_or_admin(staff_id))
        }
        ["api", "staff", _staff_id, "wages"] if method == axum::http::Method::POST => Ok(admin),
        ["api", "staff", staff_id, "wages", "for-date", _date]
            if method == axum::http::Method::GET =>
        {
            Ok(owner_or_admin(staff_id))
        }
        ["api", "staff", staff_id, "shift-requests", _month]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) =>
        {
            Ok(owner_or_admin(staff_id))
        }
        [
            "api",
            "staff",
            staff_id,
            "shift-requests",
            _month,
            "intervals",
        ] if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) => {
            Ok(owner_or_admin(staff_id))
        }
        [
            "api",
            "staff",
            staff_id,
            "shift-requests",
            _month,
            "preference",
        ] if matches!(*method, axum::http::Method::GET | axum::http::Method::PUT) => {
            Ok(owner_or_admin(staff_id))
        }
        ["api", "admin", "staff", _staff_id, "shift-requests", _month]
            if method == axum::http::Method::PUT =>
        {
            Ok(admin)
        }
        ["api", "shift-requests", _month] if method == axum::http::Method::GET => Ok(true),
        ["api", "admin", "shift-requests", _month, "submissions"]
            if method == axum::http::Method::GET =>
        {
            Ok(admin)
        }
        ["api", "admin", "shift-requests", _month, "preferences"]
            if method == axum::http::Method::GET =>
        {
            Ok(admin)
        }
        ["api", "admin", "shift-requests", _month] if method == axum::http::Method::GET => {
            Ok(admin)
        }
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "shift-request-summary",
            _month,
        ] if method == axum::http::Method::GET => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "shift-wages",
            "for-date",
            _date,
        ] if method == axum::http::Method::GET => Ok(admin),
        ["api", "admin", "stores", _store_id, "headcount-rules"]
            if method == axum::http::Method::GET =>
        {
            Ok(admin)
        }
        ["api", "admin", "stores", _store_id, "headcount-templates"]
            if matches!(*method, axum::http::Method::GET | axum::http::Method::POST) =>
        {
            Ok(admin)
        }
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "headcount-templates",
            _template_id,
        ] if method == axum::http::Method::DELETE => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "headcount-templates",
            _template_id,
            "apply",
            _target_month,
        ] if method == axum::http::Method::PUT => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "headcount-months",
            _target_month,
        ] if method == axum::http::Method::GET => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "shift-adjustment-candidates",
            _target_month,
        ] if method == axum::http::Method::GET => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "shift-plan-drafts",
            _target_month,
        ] if matches!(*method, axum::http::Method::GET | axum::http::Method::POST) => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "shift-plan-drafts",
            _target_month,
            "generate",
        ] if method == axum::http::Method::POST => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "shift-plan-drafts",
            _target_month,
            _preset_key,
        ] if method == axum::http::Method::GET => Ok(admin),
        [
            "api",
            "admin",
            "stores",
            _store_id,
            "headcount-rules",
            _weekday,
            _start_time,
        ] if matches!(
            *method,
            axum::http::Method::PUT | axum::http::Method::DELETE
        ) =>
        {
            Ok(admin)
        }
        ["api", "admin", "stores", _store_id, "shifts", _month]
            if method == axum::http::Method::PUT =>
        {
            Ok(admin)
        }
        ["api", "stores", _store_id, "staff"] if method == axum::http::Method::GET => Ok(admin),
        ["api", "stores", _store_id, "staff", _staff_id]
            if matches!(
                *method,
                axum::http::Method::PUT | axum::http::Method::DELETE
            ) =>
        {
            Ok(admin)
        }
        ["api", "stores", store_id, "shift-staff"] if method == axum::http::Method::GET => {
            Ok(admin || is_active_store_member(pool, actor.staff_id(), store_id).await?)
        }
        ["api", "stores", store_id, "shifts"] if method == axum::http::Method::GET => {
            Ok(admin || is_active_store_member(pool, actor.staff_id(), store_id).await?)
        }
        ["api", "stores", _store_id, "shifts"] if method == axum::http::Method::POST => Ok(admin),
        ["api", "stores", _store_id, "shifts", _shift_id]
            if matches!(
                *method,
                axum::http::Method::PUT | axum::http::Method::DELETE
            ) =>
        {
            Ok(admin)
        }
        _ => Ok(false),
    }
}

fn decoded_path_segments(path: &str) -> Option<Vec<String>> {
    path.split('/')
        .skip(1)
        .map(|segment| {
            percent_decode_str(segment)
                .decode_utf8()
                .map(|decoded| decoded.into_owned())
                .ok()
        })
        .collect()
}

async fn is_active_store_member(
    pool: &SqlitePool,
    staff_id: &str,
    store_id: &str,
) -> Result<bool, ()> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff_store_memberships AS membership INNER JOIN stores ON stores.store_id = membership.store_id WHERE membership.staff_id = ? AND membership.store_id = ? AND stores.status = 'active')",
    )
    .bind(staff_id)
    .bind(store_id)
    .fetch_one(pool)
    .await
    .map_err(|_| ())
}

fn auth_error_response(status: StatusCode) -> Response {
    let message = match status {
        StatusCode::UNAUTHORIZED => "authentication required",
        StatusCode::FORBIDDEN => "request is not authorized",
        _ => "authentication service failed",
    };
    let mut response = (status, message).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

async fn index(State(pool): State<SqlitePool>, headers: HeaderMap) -> Response {
    let Some(token) = cookie_value(&headers, "pallog_session") else {
        return Redirect::to("/login").into_response();
    };
    match resolve_session(&pool, token).await {
        Ok(Some(_)) => {
            no_store_response(Html(include_str!("../static/index.html")).into_response())
        }
        Ok(None) => Redirect::to("/login").into_response(),
        Err(_) => auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn admin_index() -> Response {
    no_store_response(Html(include_str!("../static/admin-shift-builder.html")).into_response())
}

async fn admin_shifts_page() -> Response {
    no_store_response(Html(include_str!("../static/admin-shifts.html")).into_response())
}

async fn admin_migration_page() -> Response {
    no_store_response(Html(include_str!("../static/admin.html")).into_response())
}

async fn admin_help_page() -> Html<&'static str> {
    Html(include_str!("../static/admin-help.html"))
}

async fn admin_audit_page() -> Response {
    no_store_response(Html(include_str!("../static/admin-audit.html")).into_response())
}

async fn admin_attendance_page() -> Response {
    no_store_response(Html(include_str!("../static/admin-attendance.html")).into_response())
}

async fn admin_payroll_page() -> Response {
    no_store_response(Html(include_str!("../static/admin-payroll.html")).into_response())
}

async fn admin_shift_builder_page() -> Html<&'static str> {
    Html(include_str!("../static/admin-shift-builder.html"))
}

async fn admin_shell_css() -> Response {
    let mut response = include_str!("../static/admin-shell.css").into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/css; charset=utf-8"),
    );
    no_store_response(response)
}

async fn admin_shell_js() -> Response {
    let mut response = include_str!("../static/admin-shell.js").into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    no_store_response(response)
}

async fn admin_staff_settings() -> Response {
    no_store_response(Html(include_str!("../static/admin-staff.html")).into_response())
}

async fn admin_settings_page() -> Response {
    no_store_response(Html(include_str!("../static/admin-settings.html")).into_response())
}

async fn logout(
    State(pool): State<SqlitePool>,
    Extension(session): Extension<AuthenticatedSession>,
    Extension(google_sheets): Extension<GoogleSheetsMigrationService>,
) -> Response {
    google_sheets.cancel(&session).await;
    if sqlx::query("DELETE FROM sessions WHERE session_hash = ?")
        .bind(session.session_hash().as_slice())
        .execute(&pool)
        .await
        .is_err()
    {
        return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR);
    }

    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().append(
        axum::http::header::SET_COOKIE,
        axum::http::HeaderValue::from_static(
            "pallog_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        ),
    );
    response.headers_mut().append(
        axum::http::header::SET_COOKIE,
        axum::http::HeaderValue::from_static(
            "pallog_csrf=; Path=/; Secure; SameSite=Lax; Max-Age=0",
        ),
    );
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

async fn health() -> (StatusCode, Json<HealthResponse>) {
    (StatusCode::OK, Json(HealthResponse { status: "ok" }))
}

async fn readiness(
    State(pool): State<SqlitePool>,
    Extension(login_methods): Extension<LoginMethods>,
    Extension(qr_tokens): Extension<Arc<Result<StoreQrTokenService, StoreQrTokenError>>>,
) -> Response {
    if qr_tokens.is_err() {
        return readiness_response(false);
    }
    if !matches!(migrations_are_current(&pool).await, Ok(true)) {
        return readiness_response(false);
    }

    let passcode_settings =
        match read_passcode_login_settings(&pool, login_methods.passcode_enabled()).await {
            Ok(settings) => settings,
            Err(_) => return readiness_response(false),
        };
    let google_settings =
        match read_google_login_settings(&pool, login_methods.google_enabled()).await {
            Ok(settings) => settings,
            Err(_) => return readiness_response(false),
        };
    let passcode_enabled = login_methods.passcode_enabled() && passcode_settings.enabled;
    let google_enabled = login_methods.google_enabled() && google_settings.enabled;
    if !passcode_enabled && !google_enabled {
        return readiness_response(false);
    }

    let admin_can_login = sqlx::query_scalar::<_, bool>(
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
    .fetch_one(&pool)
    .await;

    readiness_response(matches!(admin_can_login, Ok(true)))
}

fn readiness_response(ready: bool) -> Response {
    no_store_response(
        (
            if ready {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            Json(HealthResponse {
                status: if ready { "ready" } else { "not_ready" },
            }),
        )
            .into_response(),
    )
}

const DEVELOPMENT_DEMO_STORE_ID: &str = "DEV-DEMO-STORE-01";
const DEVELOPMENT_DEMO_STAFF_IDS: [&str; 2] = ["DEV-DEMO-STAFF-01", "DEV-DEMO-STAFF-02"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DevelopmentSeedError {
    Conflict,
    Database,
}

async fn admin_seed_development_dummy_data(State(pool): State<SqlitePool>) -> Response {
    match seed_development_dummy_data(&pool).await {
        Ok(outcome) => {
            no_store_response(Json(serde_json::json!({"outcome": outcome})).into_response())
        }
        Err(DevelopmentSeedError::Conflict) => {
            development_seed_error(StatusCode::CONFLICT, "development_seed_conflict")
        }
        Err(DevelopmentSeedError::Database) => development_seed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "development_seed_unavailable",
        ),
    }
}

fn development_seed_error(status: StatusCode, code: &'static str) -> Response {
    no_store_response((status, Json(serde_json::json!({"error": code}))).into_response())
}

async fn seed_development_dummy_data(
    pool: &SqlitePool,
) -> Result<&'static str, DevelopmentSeedError> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| DevelopmentSeedError::Database)?;

    let store = sqlx::query_as::<_, (String, String, String)>(
        "SELECT name, timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(DEVELOPMENT_DEMO_STORE_ID)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| DevelopmentSeedError::Database)?;
    let staff = sqlx::query_as::<_, (String, String, Option<String>, String, String, String)>(
        "SELECT staff_id, name, email, role, status, join_date FROM staff WHERE staff_id IN (?, ?) ORDER BY staff_id",
    )
    .bind(DEVELOPMENT_DEMO_STAFF_IDS[0])
    .bind(DEVELOPMENT_DEMO_STAFF_IDS[1])
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| DevelopmentSeedError::Database)?;
    let memberships = sqlx::query_as::<_, (String, String)>(
        "SELECT staff_id, store_id FROM staff_store_memberships WHERE store_id = ? OR staff_id IN (?, ?) ORDER BY staff_id, store_id",
    )
    .bind(DEVELOPMENT_DEMO_STORE_ID)
    .bind(DEVELOPMENT_DEMO_STAFF_IDS[0])
    .bind(DEVELOPMENT_DEMO_STAFF_IDS[1])
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| DevelopmentSeedError::Database)?;

    let expected_store = Some((
        "Demo Development Store".to_owned(),
        "Asia/Tokyo".to_owned(),
        "active".to_owned(),
    ));
    let expected_staff = vec![
        (
            DEVELOPMENT_DEMO_STAFF_IDS[0].to_owned(),
            "Demo Staff One".to_owned(),
            None,
            "staff".to_owned(),
            "active".to_owned(),
            "2024-01-01".to_owned(),
        ),
        (
            DEVELOPMENT_DEMO_STAFF_IDS[1].to_owned(),
            "Demo Staff Two".to_owned(),
            None,
            "staff".to_owned(),
            "active".to_owned(),
            "2024-01-01".to_owned(),
        ),
    ];
    let expected_memberships = DEVELOPMENT_DEMO_STAFF_IDS
        .map(|staff_id| (staff_id.to_owned(), DEVELOPMENT_DEMO_STORE_ID.to_owned()));

    if store == expected_store && staff == expected_staff && memberships == expected_memberships {
        transaction
            .commit()
            .await
            .map_err(|_| DevelopmentSeedError::Database)?;
        return Ok("already_present");
    }

    let has_reserved_data = store.is_some() || !staff.is_empty() || !memberships.is_empty();
    if has_reserved_data {
        transaction
            .rollback()
            .await
            .map_err(|_| DevelopmentSeedError::Database)?;
        return Err(DevelopmentSeedError::Conflict);
    }

    sqlx::query("INSERT INTO stores (store_id, name, timezone, status) VALUES (?, ?, ?, 'active')")
        .bind(DEVELOPMENT_DEMO_STORE_ID)
        .bind("Demo Development Store")
        .bind("Asia/Tokyo")
        .execute(&mut *transaction)
        .await
        .map_err(|_| DevelopmentSeedError::Database)?;

    for (staff_id, name) in DEVELOPMENT_DEMO_STAFF_IDS
        .into_iter()
        .zip(["Demo Staff One", "Demo Staff Two"])
    {
        sqlx::query(
            "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, ?, 'staff', 'active', '2024-01-01')",
        )
        .bind(staff_id)
        .bind(name)
        .execute(&mut *transaction)
        .await
        .map_err(|_| DevelopmentSeedError::Database)?;
        sqlx::query("INSERT INTO staff_store_memberships (staff_id, store_id) VALUES (?, ?)")
            .bind(staff_id)
            .bind(DEVELOPMENT_DEMO_STORE_ID)
            .execute(&mut *transaction)
            .await
            .map_err(|_| DevelopmentSeedError::Database)?;
    }

    transaction
        .commit()
        .await
        .map_err(|_| DevelopmentSeedError::Database)?;
    Ok("created")
}

async fn admin_sqlite_diagnostic(State(pool): State<SqlitePool>) -> Response {
    match diagnose_sqlite(&pool).await {
        Ok(report) => no_store_response(Json(report).into_response()),
        Err(_) => no_store_response(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "status": "failed",
                    "error": "diagnostic_unavailable"
                })),
            )
                .into_response(),
        ),
    }
}

async fn admin_migration_dry_run(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    payload: Result<Json<MigrationCsvBundle>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(bundle)) = payload else {
        return no_store_response(
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error":"invalid_migration_package"})),
            )
                .into_response(),
        );
    };
    match dry_run_migration_bundle(&pool, actor.staff_id(), &bundle).await {
        Ok(report) => no_store_response(Json(report).into_response()),
        Err(error) => migration_import_error_response(error),
    }
}

async fn admin_migration_apply(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    payload: Result<Json<MigrationCsvBundle>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(bundle)) = payload else {
        return no_store_response(
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error":"invalid_migration_package"})),
            )
                .into_response(),
        );
    };
    match apply_migration_bundle(&pool, actor.staff_id(), &bundle).await {
        Ok(result) => {
            let status = match result.outcome {
                MigrationApplyOutcome::Imported => StatusCode::CREATED,
                MigrationApplyOutcome::AlreadyImported => StatusCode::OK,
                MigrationApplyOutcome::Rejected => StatusCode::OK,
            };
            no_store_response((status, Json(result)).into_response())
        }
        Err(error) => migration_import_error_response(error),
    }
}

#[derive(Deserialize)]
struct GoogleSheetsCallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

async fn admin_google_sheets_start(
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(service): Extension<GoogleSheetsMigrationService>,
    payload: Result<Json<GoogleSheetsStartRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return google_sheets_error_response(GoogleSheetsError::InvalidInput);
    };
    match service.begin(&actor, payload).await {
        Ok(start) => {
            let mut response = Json(serde_json::json!({
                "authorizationUrl": start.authorization_url
            }))
            .into_response();
            if let Ok(value) = axum::http::HeaderValue::from_str(&format!(
                "pallog_sheets_state={}; Path=/api/admin/migration/google/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=300",
                start.state_cookie
            )) {
                response
                    .headers_mut()
                    .append(axum::http::header::SET_COOKIE, value);
            }
            if let Ok(value) = axum::http::HeaderValue::from_str(&format!(
                "pallog_sheets_verifier={}; Path=/api/admin/migration/google/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=300",
                start.verifier_cookie
            )) {
                response
                    .headers_mut()
                    .append(axum::http::header::SET_COOKIE, value);
            }
            no_store_response(response)
        }
        Err(error) => google_sheets_error_response(error),
    }
}

async fn admin_google_sheets_state(
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(service): Extension<GoogleSheetsMigrationService>,
) -> Response {
    match service.safe_state(&actor).await {
        Ok(state) => no_store_response(Json(state).into_response()),
        Err(error) => google_sheets_error_response(error),
    }
}

async fn admin_google_sheets_dry_run(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(service): Extension<GoogleSheetsMigrationService>,
    payload: Result<Json<GoogleSheetsDryRunRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return google_sheets_error_response(GoogleSheetsError::InvalidInput);
    };
    match service.dry_run(&pool, &actor, payload).await {
        Ok(state) => no_store_response(Json(state).into_response()),
        Err(error) => google_sheets_error_response(error),
    }
}

async fn admin_google_sheets_apply(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(service): Extension<GoogleSheetsMigrationService>,
    payload: Result<Json<GoogleSheetsApplyRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return google_sheets_error_response(GoogleSheetsError::InvalidInput);
    };
    match service.apply(&pool, &actor, payload).await {
        Ok(result) => no_store_response(Json(result).into_response()),
        Err(error) => google_sheets_error_response(error),
    }
}

async fn admin_google_sheets_cancel(
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(service): Extension<GoogleSheetsMigrationService>,
) -> Response {
    service.cancel(&actor).await;
    no_store_response(StatusCode::NO_CONTENT.into_response())
}

async fn complete_google_sheets_migration(
    State(pool): State<SqlitePool>,
    Extension(service): Extension<GoogleSheetsMigrationService>,
    Query(query): Query<GoogleSheetsCallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(session_token) = cookie_value(&headers, "pallog_session") else {
        return google_sheets_callback_redirect("failed");
    };
    let actor = match authenticated_session(&pool, session_token).await {
        Ok(actor) if actor.is_admin() => actor,
        _ => return google_sheets_callback_redirect("failed"),
    };
    if query.error.is_some() {
        service.cancel(&actor).await;
        return clear_google_sheets_oauth_cookies(google_sheets_callback_redirect("cancelled"));
    }
    let (Some(state), Some(code), Some(state_cookie), Some(verifier_cookie)) = (
        query.state.as_deref(),
        query.code.as_deref(),
        cookie_value(&headers, "pallog_sheets_state"),
        cookie_value(&headers, "pallog_sheets_verifier"),
    ) else {
        return clear_google_sheets_oauth_cookies(google_sheets_callback_redirect("failed"));
    };
    match service
        .complete_callback(&actor, state, state_cookie, verifier_cookie, code)
        .await
    {
        Ok(state) => {
            let marker = if state.phase == "inspected" {
                "inspected"
            } else {
                "failed"
            };
            clear_google_sheets_oauth_cookies(google_sheets_callback_redirect(marker))
        }
        Err(error) => {
            let marker = if error == GoogleSheetsError::SourceChanged {
                service.cancel(&actor).await;
                "source-changed"
            } else {
                "failed"
            };
            clear_google_sheets_oauth_cookies(google_sheets_callback_redirect(marker))
        }
    }
}

fn google_sheets_error_response(error: GoogleSheetsError) -> Response {
    let (status, code) = match error {
        GoogleSheetsError::Unavailable => {
            (StatusCode::SERVICE_UNAVAILABLE, "google_sheets_unavailable")
        }
        GoogleSheetsError::InvalidInput | GoogleSheetsError::InvalidSource => {
            (StatusCode::BAD_REQUEST, "google_sheets_invalid_source")
        }
        GoogleSheetsError::Unauthorized => (StatusCode::FORBIDDEN, "google_sheets_not_authorized"),
        GoogleSheetsError::Expired => (StatusCode::CONFLICT, "google_sheets_session_expired"),
        GoogleSheetsError::Provider => (StatusCode::BAD_GATEWAY, "google_sheets_unavailable"),
        GoogleSheetsError::SourceChanged => (StatusCode::CONFLICT, "google_sheets_source_changed"),
        GoogleSheetsError::InvalidMigration => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "google_sheets_migration_invalid",
        ),
        GoogleSheetsError::Database => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "google_sheets_migration_unavailable",
        ),
    };
    no_store_response((status, Json(serde_json::json!({ "error": code }))).into_response())
}

fn google_sheets_callback_redirect(result: &str) -> Response {
    let mut response = Redirect::to(&format!("/admin?googleMigration={result}")).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

fn clear_google_sheets_oauth_cookies(mut response: Response) -> Response {
    for name in ["pallog_sheets_state", "pallog_sheets_verifier"] {
        if let Ok(value) = axum::http::HeaderValue::from_str(&format!(
            "{name}=; Path=/api/admin/migration/google/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
        )) {
            response
                .headers_mut()
                .append(axum::http::header::SET_COOKIE, value);
        }
    }
    response
}

fn migration_import_error_response(error: MigrationImportError) -> Response {
    let (status, code) = match error {
        MigrationImportError::InvalidInput => (StatusCode::CONFLICT, "invalid_migration_package"),
        MigrationImportError::TargetNotEmpty => (StatusCode::CONFLICT, "target_database_not_empty"),
        MigrationImportError::Database => {
            (StatusCode::INTERNAL_SERVER_ERROR, "migration_unavailable")
        }
        MigrationImportError::StagingDatabase => {
            (StatusCode::SERVICE_UNAVAILABLE, "migration_unavailable")
        }
    };
    no_store_response((status, Json(serde_json::json!({"error":code}))).into_response())
}

async fn calculate_payroll(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<CalculatePayrollRequest>,
) -> Response {
    if !actor.is_admin() && actor.staff_id() != request.shift.staff_id {
        return StatusCode::FORBIDDEN.into_response();
    }
    let wage = match resolve_wage_for_date(&pool, &request.shift.staff_id, &request.shift.work_date)
        .await
    {
        Ok(wage) => wage,
        Err(error) => return error.into_response(),
    };
    let settings = PayrollSettings {
        auto_break_enabled: request.settings.auto_break_enabled.into(),
        break_rule_1_threshold_hours: request.settings.break_rule_1_threshold_hours,
        break_rule_1_minutes: request.settings.break_rule_1_minutes,
        break_rule_2_threshold_hours: request.settings.break_rule_2_threshold_hours,
        break_rule_2_minutes: request.settings.break_rule_2_minutes,
        night_shift_start_minute: request.settings.night_shift_start_minute,
        night_shift_end_minute: request.settings.night_shift_end_minute,
        night_shift_rate: request.settings.night_shift_rate,
        overtime_rate: request.settings.overtime_rate,
    };
    let input = ShiftPayInput {
        start_minute: request.shift.start_minute,
        end_minute: request.shift.end_minute,
        break_minutes: request.shift.break_minutes,
        hourly_wage: wage.hourly_wage,
        overtime_minutes_override: request.shift.overtime_minutes_override,
    };
    match calc_shift_pay(&input, &settings) {
        Ok(result) => Json(PayrollResponse {
            worked_minutes: result.worked_minutes,
            night_minutes: result.night_minutes,
            overtime_minutes: result.overtime_minutes,
            base_pay: result.base_pay,
            night_pay: result.night_pay,
            overtime_pay: result.overtime_pay,
            total_pay: result.total_pay,
        })
        .into_response(),
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "payroll input is invalid"})),
        )
            .into_response(),
    }
}

async fn list_stores(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Result<Json<Vec<StoreResponse>>, StoreApiError> {
    let stores = if actor.is_admin() {
        sqlx::query_as::<_, StoreResponse>(
            "SELECT store_id, name, timezone, status FROM stores ORDER BY store_id",
        )
        .fetch_all(&pool)
        .await
    } else {
        sqlx::query_as::<_, StoreResponse>(
            "SELECT stores.store_id, stores.name, stores.timezone, stores.status FROM stores INNER JOIN staff_store_memberships AS membership ON membership.store_id = stores.store_id WHERE membership.staff_id = ? AND stores.status = 'active' ORDER BY stores.store_id",
        )
        .bind(actor.staff_id())
        .fetch_all(&pool)
        .await
    }
    .map_err(StoreApiError::Database)?;

    Ok(Json(stores))
}

async fn list_clock_in_stores(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Result<Json<Vec<StoreResponse>>, StoreApiError> {
    let stores = sqlx::query_as::<_, StoreResponse>(
        "SELECT stores.store_id, stores.name, stores.timezone, stores.status FROM stores INNER JOIN staff_store_memberships AS membership ON membership.store_id = stores.store_id WHERE membership.staff_id = ? AND stores.status = 'active' ORDER BY stores.store_id",
    )
    .bind(actor.staff_id())
    .fetch_all(&pool)
    .await
    .map_err(StoreApiError::Database)?;

    Ok(Json(stores))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisterClockQrDeviceRequest {
    device_name: String,
}

fn clock_kiosk_cookie_hash(headers: &HeaderMap) -> Option<String> {
    let token = cookie_value(headers, "pallog_clock_kiosk")?;
    let decoded = URL_SAFE_NO_PAD.decode(token).ok()?;
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(&decoded) != token {
        return None;
    }
    Some(format!("{:x}", Sha256::digest(token.as_bytes())))
}

fn clock_kiosk_error(status: StatusCode, message: &'static str) -> Response {
    no_store_response((status, Json(serde_json::json!({"error":message}))).into_response())
}

async fn clock_kiosk_device(State(pool): State<SqlitePool>, headers: HeaderMap) -> Response {
    let Some(token_hash) = clock_kiosk_cookie_hash(&headers) else {
        return clock_kiosk_error(
            StatusCode::UNAUTHORIZED,
            "clock QR device is not registered",
        );
    };
    let device = sqlx::query_as::<_, (String, String, String, String, String)>(
        "SELECT device.device_id, device.store_id, device.device_name, store.name, store.status FROM store_clock_qr_devices AS device INNER JOIN stores AS store ON store.store_id = device.store_id WHERE device.token_hash = ? AND device.revoked_at IS NULL AND device.created_at > datetime('now', '-365 days')",
    )
    .bind(token_hash)
    .fetch_optional(&pool)
    .await;
    let (device_id, store_id, device_name, store_name, store_status) = match device {
        Ok(Some(device)) => device,
        Ok(None) => {
            return clock_kiosk_error(
                StatusCode::UNAUTHORIZED,
                "clock QR device is not registered",
            );
        }
        Err(_) => {
            return clock_kiosk_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock QR device status is unavailable",
            );
        }
    };
    if store_status != "active" {
        return clock_kiosk_error(StatusCode::FORBIDDEN, "store is not active");
    }
    no_store_response(
        Json(serde_json::json!({
            "deviceId": device_id,
            "deviceName": device_name,
            "storeId": store_id,
            "storeName": store_name
        }))
        .into_response(),
    )
}

async fn clock_kiosk_qr(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(qr_tokens): Extension<Arc<Result<StoreQrTokenService, StoreQrTokenError>>>,
    headers: HeaderMap,
) -> Response {
    let Some(token_hash) = clock_kiosk_cookie_hash(&headers) else {
        return clock_kiosk_error(
            StatusCode::UNAUTHORIZED,
            "clock QR device is not registered",
        );
    };
    let device_store = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT device.store_id, store.name, store.timezone, store.status FROM store_clock_qr_devices AS device INNER JOIN stores AS store ON store.store_id = device.store_id WHERE device.token_hash = ? AND device.revoked_at IS NULL AND device.created_at > datetime('now', '-365 days')",
    )
    .bind(token_hash)
    .fetch_optional(&pool)
    .await;
    let (registered_store_id, store_name, timezone_name, store_status) = match device_store {
        Ok(Some(device)) => device,
        Ok(None) => {
            return clock_kiosk_error(
                StatusCode::UNAUTHORIZED,
                "clock QR device is not registered",
            );
        }
        Err(_) => {
            return clock_kiosk_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock QR could not be issued",
            );
        }
    };
    if registered_store_id != store_id {
        return clock_kiosk_error(
            StatusCode::FORBIDDEN,
            "device is registered to another store",
        );
    }
    if store_status != "active" {
        return clock_kiosk_error(StatusCode::FORBIDDEN, "store is not active");
    }
    let Ok(timezone) = timezone_name.parse::<Tz>() else {
        return clock_kiosk_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store timezone is invalid",
        );
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return clock_kiosk_error(StatusCode::INTERNAL_SERVER_ERROR, "clock could not be read");
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return clock_kiosk_error(StatusCode::INTERNAL_SERVER_ERROR, "clock could not be read");
    };
    let Some(utc_now) = DateTime::<Utc>::from_timestamp(now, 0) else {
        return clock_kiosk_error(StatusCode::INTERNAL_SERVER_ERROR, "clock could not be read");
    };
    let local_date = utc_now
        .with_timezone(&timezone)
        .format("%Y-%m-%d")
        .to_string();
    let Ok(qr_service) = qr_tokens.as_ref() else {
        return clock_kiosk_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "store QR signing is not configured",
        );
    };
    let Ok(clock_url) = qr_service.create_clock_url(&store_id, &local_date) else {
        return clock_kiosk_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "store QR could not be issued",
        );
    };
    no_store_response(
        Json(AdminStoreClockQrResponse {
            store_id,
            store_name,
            local_date,
            clock_url,
        })
        .into_response(),
    )
}

async fn admin_enroll_clock_qr_device(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    headers: HeaderMap,
    payload: Result<Json<RegisterClockQrDeviceRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return clock_kiosk_error(StatusCode::BAD_REQUEST, "device name is invalid");
    };
    let device_name = payload.device_name.trim();
    if device_name.is_empty()
        || device_name.chars().count() > 80
        || device_name.chars().any(char::is_control)
    {
        return clock_kiosk_error(StatusCode::BAD_REQUEST, "device name is invalid");
    }
    let token_hash = clock_kiosk_cookie_hash(&headers);
    let mut transaction = match pool.begin_with("BEGIN IMMEDIATE").await {
        Ok(transaction) => transaction,
        Err(_) => {
            return clock_kiosk_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock QR device could not be registered",
            );
        }
    };
    let active_store = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ? AND status = 'active')",
    )
    .bind(&store_id)
    .fetch_one(&mut *transaction)
    .await;
    match active_store {
        Ok(true) => {}
        Ok(false) => {
            let _ = transaction.rollback().await;
            return clock_kiosk_error(StatusCode::NOT_FOUND, "active store not found");
        }
        Err(_) => {
            let _ = transaction.rollback().await;
            return clock_kiosk_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock QR device could not be registered",
            );
        }
    }
    if let Some(token_hash) = token_hash.as_deref() {
        let existing = sqlx::query_as::<_, (String, String, String, Option<String>)>(
            "SELECT device_id, store_id, device_name, revoked_at FROM store_clock_qr_devices WHERE token_hash = ? AND created_at > datetime('now', '-365 days')",
        )
        .bind(token_hash)
        .fetch_optional(&mut *transaction)
        .await;
        match existing {
            Ok(Some((device_id, existing_store_id, existing_name, None))) => {
                let _ = transaction.commit().await;
                if existing_store_id != store_id {
                    return clock_kiosk_error(
                        StatusCode::CONFLICT,
                        "browser is already registered to another store",
                    );
                }
                return no_store_response(
                    Json(serde_json::json!({
                        "deviceId": device_id,
                        "storeId": store_id,
                        "deviceName": existing_name,
                        "status": "registered"
                    }))
                    .into_response(),
                );
            }
            Ok(_) => {}
            Err(_) => {
                let _ = transaction.rollback().await;
                return clock_kiosk_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "clock QR device could not be registered",
                );
            }
        }
    }

    let mut token_bytes = [0u8; 32];
    if OsRng.try_fill_bytes(&mut token_bytes).is_err() {
        let _ = transaction.rollback().await;
        return clock_kiosk_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock QR device could not be registered",
        );
    }
    let token = URL_SAFE_NO_PAD.encode(token_bytes);
    let token_hash = format!("{:x}", Sha256::digest(token.as_bytes()));
    let device_id =
        match sqlx::query_scalar::<_, String>("SELECT 'D' || lower(hex(randomblob(16)))")
            .fetch_one(&mut *transaction)
            .await
        {
            Ok(device_id) => device_id,
            Err(_) => {
                let _ = transaction.rollback().await;
                return clock_kiosk_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "clock QR device could not be registered",
                );
            }
        };
    if sqlx::query(
        "INSERT INTO store_clock_qr_devices (device_id, store_id, token_hash, device_name, created_by_staff_id) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&device_id)
    .bind(&store_id)
    .bind(token_hash)
    .bind(device_name)
    .bind(actor.staff_id())
    .execute(&mut *transaction)
    .await
    .is_err()
    {
        let _ = transaction.rollback().await;
        return clock_kiosk_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock QR device could not be registered",
        );
    }
    let after_json = serde_json::json!({"deviceName": device_name}).to_string();
    if sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'store.clock_qr_device.register', 'store_clock_qr_device', ?, ?, ?)",
    )
    .bind(actor.staff_id())
    .bind(&device_id)
    .bind(&store_id)
    .bind(after_json)
    .execute(&mut *transaction)
    .await
    .is_err()
    {
        let _ = transaction.rollback().await;
        return clock_kiosk_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock QR device could not be registered",
        );
    }
    if transaction.commit().await.is_err() {
        return clock_kiosk_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock QR device could not be registered",
        );
    }
    let mut response = (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "deviceId": device_id,
            "storeId": store_id,
            "deviceName": device_name,
            "status": "registered"
        })),
    )
        .into_response();
    let cookie = format!(
        "pallog_clock_kiosk={token}; Path=/api/clock-kiosk; HttpOnly; Secure; SameSite=Strict; Max-Age=31536000"
    );
    let Ok(cookie) = axum::http::HeaderValue::from_bytes(cookie.as_bytes()) else {
        return clock_kiosk_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock QR device could not be registered",
        );
    };
    response
        .headers_mut()
        .insert(axum::http::header::SET_COOKIE, cookie);
    no_store_response(response)
}

async fn admin_list_clock_qr_devices(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
) -> Response {
    match store_exists(&pool, &store_id).await {
        Ok(true) => {}
        Ok(false) => return clock_kiosk_error(StatusCode::NOT_FOUND, "store not found"),
        Err(_) => {
            return clock_kiosk_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock QR devices are unavailable",
            );
        }
    }
    let devices = sqlx::query_as::<_, (String, String, String, String, Option<String>, bool)>(
        "SELECT device_id, store_id, device_name, created_at, revoked_at, CASE WHEN created_at > datetime('now', '-365 days') THEN 1 ELSE 0 END FROM store_clock_qr_devices WHERE store_id = ? ORDER BY created_at DESC, device_id",
    )
    .bind(&store_id)
    .fetch_all(&pool)
    .await;
    match devices {
        Ok(devices) => no_store_response(
            Json(
                devices
                    .into_iter()
                    .map(
                        |(device_id, store_id, device_name, created_at, revoked_at, unexpired)| {
                            serde_json::json!({
                                "deviceId": device_id,
                                "storeId": store_id,
                                "deviceName": device_name,
                                "createdAt": created_at,
                                "revokedAt": revoked_at,
                                "status": if revoked_at.is_some() { "revoked" } else if unexpired { "active" } else { "expired" }
                            })
                        },
                    )
                    .collect::<Vec<_>>(),
            )
            .into_response(),
        ),
        Err(_) => clock_kiosk_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock QR devices are unavailable",
        ),
    }
}

async fn admin_revoke_clock_qr_device(
    State(pool): State<SqlitePool>,
    Path((store_id, device_id)): Path<(String, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Response {
    let mut transaction = match pool.begin_with("BEGIN IMMEDIATE").await {
        Ok(transaction) => transaction,
        Err(_) => {
            return clock_kiosk_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock QR device could not be revoked",
            );
        }
    };
    let device = sqlx::query_as::<_, (String, Option<String>)>(
        "SELECT device_name, revoked_at FROM store_clock_qr_devices WHERE device_id = ? AND store_id = ?",
    )
    .bind(&device_id)
    .bind(&store_id)
    .fetch_optional(&mut *transaction)
    .await;
    let (device_name, revoked_at) = match device {
        Ok(Some(device)) => device,
        Ok(None) => {
            let _ = transaction.rollback().await;
            return clock_kiosk_error(StatusCode::NOT_FOUND, "clock QR device not found");
        }
        Err(_) => {
            let _ = transaction.rollback().await;
            return clock_kiosk_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock QR device could not be revoked",
            );
        }
    };
    if revoked_at.is_none() {
        if sqlx::query(
            "UPDATE store_clock_qr_devices SET revoked_at = CURRENT_TIMESTAMP WHERE device_id = ? AND store_id = ? AND revoked_at IS NULL",
        )
        .bind(&device_id)
        .bind(&store_id)
        .execute(&mut *transaction)
        .await
        .is_err()
        {
            let _ = transaction.rollback().await;
            return clock_kiosk_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock QR device could not be revoked",
            );
        }
        let before_json = serde_json::json!({"deviceName": device_name}).to_string();
        if sqlx::query(
            "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, before_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'store.clock_qr_device.revoke', 'store_clock_qr_device', ?, ?, ?)",
        )
        .bind(actor.staff_id())
        .bind(&device_id)
        .bind(&store_id)
        .bind(before_json)
        .execute(&mut *transaction)
        .await
        .is_err()
        {
            let _ = transaction.rollback().await;
            return clock_kiosk_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock QR device could not be revoked",
            );
        }
    }
    if transaction.commit().await.is_err() {
        return clock_kiosk_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "clock QR device could not be revoked",
        );
    }
    no_store_response(StatusCode::NO_CONTENT.into_response())
}

async fn clock_in(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(qr_tokens): Extension<Arc<Result<StoreQrTokenService, StoreQrTokenError>>>,
    payload: Result<Json<ClockInBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return clock_in_error_response(ClockInError::InvalidRequest);
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return clock_in_error_response(ClockInError::InvalidTimestamp);
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return clock_in_error_response(ClockInError::InvalidTimestamp);
    };
    match clock_in_at(
        &pool,
        actor.staff_id(),
        &payload.store_id,
        payload.qr_date.as_deref(),
        payload.qr_token.as_deref(),
        now,
        qr_tokens.as_ref().as_ref().map_err(|error| *error),
    )
    .await
    {
        Ok(record) => {
            let status = if record.already_recorded {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (status, Json(ClockInResponse::from(record))).into_response()
        }
        Err(error) => clock_in_error_response(error),
    }
}

fn clock_in_error_response(error: ClockInError) -> Response {
    let (status, message) = match &error {
        ClockInError::InvalidRequest
        | ClockInError::InvalidStoreId
        | ClockInError::IncompleteQrContext => (StatusCode::BAD_REQUEST, error.to_string()),
        ClockInError::StoreUnavailable | ClockInError::InvalidQrToken => {
            (StatusCode::FORBIDDEN, error.to_string())
        }
        ClockInError::QrConfiguration(_) => (StatusCode::SERVICE_UNAVAILABLE, error.to_string()),
        ClockInError::PreviousShiftOpen => (StatusCode::CONFLICT, error.to_string()),
        ClockInError::Database(database_error)
            if is_locked_payroll_database_error(database_error) =>
        {
            (StatusCode::CONFLICT, error.to_string())
        }
        ClockInError::InvalidStoreTimezone
        | ClockInError::InvalidTimestamp
        | ClockInError::Database(_) => (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    no_store_response((status, Json(serde_json::json!({"error": message}))).into_response())
}

async fn clock_out(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(qr_tokens): Extension<Arc<Result<StoreQrTokenService, StoreQrTokenError>>>,
    payload: Result<Json<ClockOutBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return clock_out_error_response(ClockOutError::InvalidRequest);
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return clock_out_error_response(ClockOutError::InvalidTimestamp);
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return clock_out_error_response(ClockOutError::InvalidTimestamp);
    };

    match clock_out_at_with_qr(
        &pool,
        actor.staff_id(),
        &payload.store_id,
        payload.qr_date.as_deref(),
        payload.qr_token.as_deref(),
        now,
        qr_tokens
            .as_ref()
            .as_ref()
            .map(Some)
            .map_err(|error| *error),
    )
    .await
    {
        Ok(record) => (StatusCode::OK, Json(ClockOutResponse::from(record))).into_response(),
        Err(error) => clock_out_error_response(error),
    }
}

fn clock_out_error_response(error: ClockOutError) -> Response {
    let (status, message) = match &error {
        ClockOutError::InvalidRequest
        | ClockOutError::InvalidStoreId
        | ClockOutError::IncompleteQrContext => (StatusCode::BAD_REQUEST, error.to_string()),
        ClockOutError::StoreUnavailable | ClockOutError::InvalidQrToken => {
            (StatusCode::FORBIDDEN, error.to_string())
        }
        ClockOutError::QrConfiguration(_) => (StatusCode::SERVICE_UNAVAILABLE, error.to_string()),
        ClockOutError::NoOpenAttendance
        | ClockOutError::MultipleOpenAttendances
        | ClockOutError::StaleOpenAttendance => (StatusCode::CONFLICT, error.to_string()),
        ClockOutError::NoEffectiveWage | ClockOutError::AmbiguousEffectiveWage => {
            (StatusCode::CONFLICT, error.to_string())
        }
        ClockOutError::TransportCostNotConfigured => {
            (StatusCode::UNPROCESSABLE_ENTITY, error.to_string())
        }
        ClockOutError::InvalidStoreTimezone
        | ClockOutError::InvalidTimestamp
        | ClockOutError::InvalidTransportCost
        | ClockOutError::PayrollCalculation => {
            (StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
        }
        ClockOutError::Database(database_error)
            if is_locked_payroll_database_error(database_error) =>
        {
            (StatusCode::CONFLICT, error.to_string())
        }
        ClockOutError::Database(_) => (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    no_store_response((status, Json(serde_json::json!({"error": message}))).into_response())
}

async fn staff_missed_clock_in(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    payload: Result<Json<MissedClockInBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidRequest,
        );
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };

    match record_missed_clock_in(
        &pool,
        actor.staff_id(),
        &payload.store_id,
        &payload.clock_in_local_time,
        payload.clock_out_local_time.as_deref(),
        now,
    )
    .await
    {
        Ok(record) => no_store_response(
            (StatusCode::CREATED, Json(ClockInResponse::from(record))).into_response(),
        ),
        Err(error) => attendance_time_correction_error_response(error),
    }
}

async fn staff_correct_attendance_times(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path(attendance_id): Path<i64>,
    payload: Result<Json<AttendanceTimeCorrectionBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidRequest,
        );
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };

    match correct_attendance_times(
        &pool,
        actor.staff_id(),
        attendance_id,
        payload.clock_in_local_time.as_deref(),
        payload.clock_out_local_time.as_deref(),
        now,
    )
    .await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => attendance_time_correction_error_response(error),
    }
}

async fn staff_correct_attendance_break(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path(attendance_id): Path<i64>,
    payload: Result<Json<AttendanceBreakCorrectionBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidRequest,
        );
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };

    match correct_attendance_break_minutes(
        &pool,
        actor.staff_id(),
        attendance_id,
        payload.break_minutes,
        now,
    )
    .await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => attendance_time_correction_error_response(error),
    }
}

async fn staff_correct_attendance_break_intervals(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path(attendance_id): Path<i64>,
    payload: Result<
        Json<AttendanceBreakIntervalsCorrectionBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidRequest,
        );
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };
    let intervals = payload
        .break_intervals
        .into_iter()
        .map(|interval| AttendanceBreakIntervalInput {
            start_local_time: interval.start_local_time,
            end_local_time: interval.end_local_time,
        })
        .collect::<Vec<_>>();
    match correct_attendance_break_intervals(
        &pool,
        actor.staff_id(),
        attendance_id,
        payload.expected_break_revision,
        payload.break_minutes,
        &intervals,
        now,
    )
    .await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => attendance_time_correction_error_response(error),
    }
}

async fn staff_correct_attendance_memo(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path(attendance_id): Path<i64>,
    payload: Result<Json<AttendanceMemoCorrectionBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidRequest,
        );
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };

    match correct_attendance_memo(&pool, actor.staff_id(), attendance_id, &payload.memo, now).await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => attendance_time_correction_error_response(error),
    }
}

async fn staff_correct_attendance_transport_cost(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path(attendance_id): Path<i64>,
    payload: Result<
        Json<AttendanceTransportCostCorrectionBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidRequest,
        );
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return attendance_time_correction_error_response(
            AttendanceTimeCorrectionError::InvalidTimestamp,
        );
    };

    match correct_attendance_transport_cost(
        &pool,
        actor.staff_id(),
        attendance_id,
        payload.transport_cost,
        now,
    )
    .await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => attendance_time_correction_error_response(error),
    }
}

fn attendance_time_correction_error_response(error: AttendanceTimeCorrectionError) -> Response {
    let status = match &error {
        AttendanceTimeCorrectionError::InvalidRequest
        | AttendanceTimeCorrectionError::InvalidStoreId
        | AttendanceTimeCorrectionError::InvalidLocalTime
        | AttendanceTimeCorrectionError::FutureLocalTime
        | AttendanceTimeCorrectionError::InvalidTimeRange
        | AttendanceTimeCorrectionError::InvalidBreakMinutes
        | AttendanceTimeCorrectionError::InvalidBreakIntervals
        | AttendanceTimeCorrectionError::BreakExceedsWorkedMinutes
        | AttendanceTimeCorrectionError::InvalidMemo => StatusCode::BAD_REQUEST,
        AttendanceTimeCorrectionError::StoreUnavailable
        | AttendanceTimeCorrectionError::AttendanceForbidden => StatusCode::FORBIDDEN,
        AttendanceTimeCorrectionError::AttendanceNotFound => StatusCode::NOT_FOUND,
        AttendanceTimeCorrectionError::AttendanceAlreadyExists
        | AttendanceTimeCorrectionError::OpenAttendanceExists
        | AttendanceTimeCorrectionError::AttendanceNotCompleted
        | AttendanceTimeCorrectionError::ClockOutUnavailable
        | AttendanceTimeCorrectionError::CorrectionWindowExpired
        | AttendanceTimeCorrectionError::ConcurrentUpdate => StatusCode::CONFLICT,
        AttendanceTimeCorrectionError::InvalidAttendanceTransportCost => StatusCode::BAD_REQUEST,
        AttendanceTimeCorrectionError::TransportCostNotConfigured => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        AttendanceTimeCorrectionError::Database(database_error)
            if is_locked_payroll_database_error(database_error) =>
        {
            StatusCode::CONFLICT
        }
        AttendanceTimeCorrectionError::InvalidStoreTimezone
        | AttendanceTimeCorrectionError::InvalidTimestamp
        | AttendanceTimeCorrectionError::InvalidTransportCost
        | AttendanceTimeCorrectionError::PayrollRecalculation
        | AttendanceTimeCorrectionError::SelfEditWindowUnavailable
        | AttendanceTimeCorrectionError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

async fn staff_today_attendance(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Response {
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return today_attendance_error_response(TodayAttendanceError::InvalidTimestamp);
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return today_attendance_error_response(TodayAttendanceError::InvalidTimestamp);
    };

    match today_attendance_for_staff(&pool, actor.staff_id(), now).await {
        Ok(records) => no_store_response(
            Json(
                records
                    .into_iter()
                    .map(TodayAttendanceResponse::from)
                    .collect::<Vec<_>>(),
            )
            .into_response(),
        ),
        Err(error) => today_attendance_error_response(error),
    }
}

async fn staff_monthly_attendance(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Query(query): Query<AttendanceHistoryQuery>,
) -> Response {
    match monthly_attendance_for_staff(&pool, actor.staff_id(), &query.month).await {
        Ok(records) => no_store_response(
            Json(
                records
                    .into_iter()
                    .map(AttendanceHistoryResponse::from)
                    .collect::<Vec<_>>(),
            )
            .into_response(),
        ),
        Err(error) => attendance_history_error_response(error),
    }
}

async fn staff_monthly_payroll(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Query(query): Query<AttendanceHistoryQuery>,
) -> Response {
    match monthly_payroll_for_staff(&pool, actor.staff_id(), &query.month).await {
        Ok(month) => no_store_response(Json::<StaffPayrollMonth>(month).into_response()),
        Err(error) => attendance_history_error_response(error),
    }
}

async fn admin_monthly_attendance(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Query(query): Query<AdminAttendanceHistoryQuery>,
) -> Response {
    match admin_monthly_attendance_for_store(
        &pool,
        &store_id,
        &query.month,
        query.staff_id.as_deref(),
    )
    .await
    {
        Ok(month) => no_store_response(Json::<AdminAttendanceMonth>(month).into_response()),
        Err(error) => admin_attendance_history_error_response(error),
    }
}

async fn admin_recompute_store_month_payroll(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, target_month)): Path<(String, String)>,
) -> Response {
    match recompute_store_month_payroll(&pool, actor.staff_id(), &store_id, &target_month).await {
        Ok(result) => no_store_response(Json::<PayrollRecomputeResult>(result).into_response()),
        Err(error) => payroll_recompute_error_response(error),
    }
}

async fn admin_lock_store_payroll_month(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, target_month)): Path<(String, String)>,
) -> Response {
    match lock_store_payroll_month(&pool, actor.staff_id(), &store_id, &target_month).await {
        Ok(result) => no_store_response(Json::<PayrollMonthLockResult>(result).into_response()),
        Err(error) => payroll_month_lock_error_response(error),
    }
}

async fn admin_unlock_store_payroll_month(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, target_month)): Path<(String, String)>,
    payload: Result<Json<PayrollMonthUnlockBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return payroll_month_lock_error_response(PayrollMonthLockError::InvalidReason);
    };
    match unlock_store_payroll_month(
        &pool,
        actor.staff_id(),
        &store_id,
        &target_month,
        &payload.reason,
    )
    .await
    {
        Ok(result) => no_store_response(Json::<PayrollMonthLockResult>(result).into_response()),
        Err(error) => payroll_month_lock_error_response(error),
    }
}

async fn admin_store_payroll_summary(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    query: Result<Query<AdminStoreExpenseQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return store_payroll_summary_error_response(StorePayrollSummaryError::InvalidMonth);
    };
    match admin_store_month_payroll_summary(&pool, &store_id, &query.month).await {
        Ok(summary) => no_store_response(Json::<AdminStorePayrollSummary>(summary).into_response()),
        Err(error) => store_payroll_summary_error_response(error),
    }
}

async fn admin_read_shift_request_deadline(State(pool): State<SqlitePool>) -> Response {
    match read_shift_request_deadline(&pool).await {
        Ok(setting) => {
            no_store_response(Json::<ShiftRequestDeadlineSetting>(setting).into_response())
        }
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_save_shift_request_deadline(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    payload: Result<Json<ShiftRequestDeadlineBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return global_settings_error_response(GlobalSettingsError::InvalidDeadlineDay);
    };
    match save_shift_request_deadline(&pool, actor.staff_id(), payload.day).await {
        Ok(setting) => {
            no_store_response(Json::<ShiftRequestDeadlineSetting>(setting).into_response())
        }
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_read_smtp_settings(
    State(pool): State<SqlitePool>,
    Extension(smtp_auth): Extension<SmtpAuth>,
) -> Response {
    match read_smtp_settings(&pool).await {
        Ok(settings) => no_store_response(
            Json(SmtpSettingsResponse::new(
                settings,
                smtp_auth.is_configured(),
            ))
            .into_response(),
        ),
        Err(error) => smtp_settings_error_response(error),
    }
}

async fn admin_save_smtp_settings(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(smtp_auth): Extension<SmtpAuth>,
    payload: Result<Json<SmtpSettings>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(settings)) = payload else {
        return smtp_settings_error_response(SmtpSettingsError::InvalidRequest);
    };
    if let Err(error) = settings.validate() {
        return smtp_settings_error_response(error);
    }
    if !smtp_auth.is_configured() {
        return no_store_response(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error":"SMTP password is not configured on the server"})),
            )
                .into_response(),
        );
    }
    match save_smtp_settings(&pool, actor.staff_id(), &settings).await {
        Ok(()) => no_store_response(
            Json(SmtpSettingsResponse::new(
                Some(settings),
                smtp_auth.is_configured(),
            ))
            .into_response(),
        ),
        Err(error) => smtp_settings_error_response(error),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SmtpSettingsResponse {
    host: Option<String>,
    port: Option<u16>,
    sender: Option<String>,
    password_configured: bool,
}

impl SmtpSettingsResponse {
    fn new(settings: Option<SmtpSettings>, password_configured: bool) -> Self {
        Self {
            host: settings.as_ref().map(|value| value.host.clone()),
            port: settings.as_ref().map(|value| value.port),
            sender: settings.map(|value| value.sender),
            password_configured,
        }
    }
}

fn smtp_settings_error_response(error: SmtpSettingsError) -> Response {
    let status = match error {
        SmtpSettingsError::InvalidRequest
        | SmtpSettingsError::InvalidHost
        | SmtpSettingsError::InvalidPort
        | SmtpSettingsError::InvalidSender => StatusCode::BAD_REQUEST,
        SmtpSettingsError::CorruptSettings | SmtpSettingsError::Database(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    no_store_response(
        (status, Json(serde_json::json!({"error":error.to_string()}))).into_response(),
    )
}

async fn admin_read_payroll_break_settings(State(pool): State<SqlitePool>) -> Response {
    match read_payroll_break_settings(&pool).await {
        Ok(settings) => no_store_response(Json::<PayrollBreakSettings>(settings).into_response()),
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_save_payroll_break_settings(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    payload: Result<Json<PayrollBreakSettings>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(settings)) = payload else {
        return global_settings_error_response(GlobalSettingsError::InvalidBreakSettings);
    };
    match save_payroll_break_settings(&pool, actor.staff_id(), &settings).await {
        Ok(settings) => no_store_response(Json::<PayrollBreakSettings>(settings).into_response()),
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_read_payroll_night_settings(State(pool): State<SqlitePool>) -> Response {
    match read_payroll_night_settings(&pool).await {
        Ok(settings) => no_store_response(Json::<PayrollNightSettings>(settings).into_response()),
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_save_payroll_night_settings(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    payload: Result<Json<PayrollNightSettings>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(settings)) = payload else {
        return global_settings_error_response(GlobalSettingsError::InvalidNightSettings);
    };
    match save_payroll_night_settings(&pool, actor.staff_id(), &settings).await {
        Ok(settings) => no_store_response(Json::<PayrollNightSettings>(settings).into_response()),
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_read_payroll_overtime_settings(State(pool): State<SqlitePool>) -> Response {
    match read_payroll_overtime_settings(&pool).await {
        Ok(settings) => {
            no_store_response(Json::<PayrollOvertimeSettings>(settings).into_response())
        }
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_save_payroll_overtime_settings(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    payload: Result<Json<PayrollOvertimeSettings>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(settings)) = payload else {
        return global_settings_error_response(GlobalSettingsError::InvalidOvertimeSettings);
    };
    match save_payroll_overtime_settings(&pool, actor.staff_id(), &settings).await {
        Ok(settings) => {
            no_store_response(Json::<PayrollOvertimeSettings>(settings).into_response())
        }
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_read_attendance_self_edit_window(State(pool): State<SqlitePool>) -> Response {
    match read_attendance_self_edit_window_settings(&pool).await {
        Ok(settings) => {
            no_store_response(Json::<AttendanceSelfEditWindowSettings>(settings).into_response())
        }
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_save_attendance_self_edit_window(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    payload: Result<
        Json<AttendanceSelfEditWindowSettings>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    let Ok(Json(settings)) = payload else {
        return global_settings_error_response(GlobalSettingsError::InvalidSelfEditWindowSettings);
    };
    match save_attendance_self_edit_window_settings(&pool, actor.staff_id(), &settings).await {
        Ok(settings) => {
            no_store_response(Json::<AttendanceSelfEditWindowSettings>(settings).into_response())
        }
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_read_passcode_login_settings(
    State(pool): State<SqlitePool>,
    Extension(methods): Extension<LoginMethods>,
) -> Response {
    match read_passcode_login_settings(&pool, methods.passcode_enabled()).await {
        Ok(settings) => no_store_response(Json::<PasscodeLoginSettings>(settings).into_response()),
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_save_passcode_login_settings(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(methods): Extension<LoginMethods>,
    payload: Result<Json<PasscodeLoginSettings>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(settings)) = payload else {
        return global_settings_error_response(GlobalSettingsError::InvalidPasscodeLoginSettings);
    };
    match save_passcode_login_settings(
        &pool,
        actor.staff_id(),
        &settings,
        methods.passcode_enabled(),
        methods.google_enabled(),
    )
    .await
    {
        Ok(settings) => no_store_response(Json::<PasscodeLoginSettings>(settings).into_response()),
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_read_google_login_settings(
    State(pool): State<SqlitePool>,
    Extension(methods): Extension<LoginMethods>,
) -> Response {
    match read_google_login_settings(&pool, methods.google_enabled()).await {
        Ok(settings) => no_store_response(
            Json(GoogleLoginSettingsResponse {
                enabled: settings.enabled,
                configured: methods.google_enabled(),
                effective: settings.enabled && methods.google_enabled(),
            })
            .into_response(),
        ),
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_save_google_login_settings(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(methods): Extension<LoginMethods>,
    payload: Result<Json<GoogleLoginSettings>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(settings)) = payload else {
        return global_settings_error_response(GlobalSettingsError::InvalidGoogleLoginSettings);
    };
    match save_google_login_settings(
        &pool,
        actor.staff_id(),
        &settings,
        methods.passcode_enabled(),
        methods.google_enabled(),
    )
    .await
    {
        Ok(settings) => no_store_response(
            Json(GoogleLoginSettingsResponse {
                enabled: settings.enabled,
                configured: methods.google_enabled(),
                effective: settings.enabled && methods.google_enabled(),
            })
            .into_response(),
        ),
        Err(error) => global_settings_error_response(error),
    }
}

async fn admin_proxy_create_attendance_handler(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path(store_id): Path<String>,
    payload: Result<Json<AdminAttendanceProxyBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return admin_attendance_proxy_error_response(AdminAttendanceProxyError::InvalidInput);
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return admin_attendance_proxy_error_response(AdminAttendanceProxyError::InvalidInput);
    };
    let Ok(now) = i64::try_from(now.as_secs()) else {
        return admin_attendance_proxy_error_response(AdminAttendanceProxyError::InvalidInput);
    };

    match admin_proxy_create_attendance(
        &pool,
        AdminAttendanceProxyInput {
            actor_staff_id: actor.staff_id(),
            store_id: &store_id,
            staff_id: &payload.staff_id,
            local_date: &payload.local_date,
            clock_in_local_time: &payload.clock_in_local_time,
            clock_out_local_time: payload.clock_out_local_time.as_deref(),
            break_minutes: payload.break_minutes.0,
            overtime_minutes_override: payload.overtime_minutes_override.0,
            reason: &payload.reason,
            now_unix_seconds: now,
        },
    )
    .await
    {
        Ok(result) => {
            let status = if result.created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            no_store_response((status, Json::<AdminAttendanceProxyResult>(result)).into_response())
        }
        Err(error) => admin_attendance_proxy_error_response(error),
    }
}

fn admin_attendance_proxy_error_response(error: AdminAttendanceProxyError) -> Response {
    let status = match &error {
        AdminAttendanceProxyError::InvalidInput => StatusCode::BAD_REQUEST,
        AdminAttendanceProxyError::StoreNotFound | AdminAttendanceProxyError::StaffNotFound => {
            StatusCode::NOT_FOUND
        }
        AdminAttendanceProxyError::StoreUnavailable
        | AdminAttendanceProxyError::StaffOutsideStore => StatusCode::FORBIDDEN,
        AdminAttendanceProxyError::OpenAttendanceExists => StatusCode::CONFLICT,
        AdminAttendanceProxyError::Database(database_error)
            if is_locked_payroll_database_error(database_error) =>
        {
            StatusCode::CONFLICT
        }
        AdminAttendanceProxyError::InvalidStoreTimezone
        | AdminAttendanceProxyError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

async fn admin_correct_attendance(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, attendance_id)): Path<(String, i64)>,
    Json(payload): Json<AdminAttendanceOverrideBody>,
) -> Response {
    match admin_correct_attendance_overrides(
        &pool,
        actor.staff_id(),
        &store_id,
        attendance_id,
        payload.break_minutes.0,
        payload.overtime_minutes_override.0,
        &payload.reason,
    )
    .await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => admin_attendance_correction_error_response(error),
    }
}

async fn admin_correct_attendance_break_intervals(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, attendance_id)): Path<(String, i64)>,
    payload: Result<
        Json<AdminAttendanceBreakIntervalsCorrectionBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return admin_attendance_correction_error_response(
            AdminAttendanceCorrectionError::InvalidInput,
        );
    };
    let intervals = payload
        .break_intervals
        .into_iter()
        .map(|interval| AttendanceBreakIntervalInput {
            start_local_time: interval.start_local_time,
            end_local_time: interval.end_local_time,
        })
        .collect::<Vec<_>>();
    match save_admin_attendance_break_intervals(
        &pool,
        AdminAttendanceBreakIntervalsCorrectionInput {
            actor_staff_id: actor.staff_id(),
            store_id: &store_id,
            attendance_id,
            expected_break_revision: payload.expected_break_revision,
            break_minutes: payload.break_minutes,
            intervals: &intervals,
            reason: &payload.reason,
        },
    )
    .await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => admin_attendance_correction_error_response(error),
    }
}

async fn admin_correct_attendance_record_handler(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, attendance_id)): Path<(String, i64)>,
    payload: Result<
        Json<AdminAttendanceRecordCorrectionBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return admin_attendance_correction_error_response(
            AdminAttendanceCorrectionError::InvalidInput,
        );
    };
    match admin_correct_attendance_record(
        &pool,
        AdminAttendanceRecordCorrectionInput {
            actor_staff_id: actor.staff_id(),
            store_id: &store_id,
            attendance_id,
            clock_in_local_time: &payload.clock_in_local_time,
            clock_out_local_time: payload.clock_out_local_time.0.as_deref(),
            memo: payload.memo.0.as_deref(),
            transport_cost: payload.transport_cost.0,
            reason: &payload.reason,
        },
    )
    .await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => admin_attendance_correction_error_response(error),
    }
}

async fn admin_save_daily_other_expense(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, attendance_id)): Path<(String, i64)>,
    payload: Result<Json<AdminDailyOtherExpenseBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return daily_other_expense_error_response(DailyOtherExpenseError::InvalidInput);
    };
    match save_daily_other_expense(
        &pool,
        actor.staff_id(),
        &store_id,
        attendance_id,
        payload.amount_yen,
    )
    .await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => daily_other_expense_error_response(error),
    }
}

async fn admin_delete_daily_other_expense(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, attendance_id)): Path<(String, i64)>,
) -> Response {
    match delete_daily_other_expense(&pool, actor.staff_id(), &store_id, attendance_id).await {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => daily_other_expense_error_response(error),
    }
}

async fn admin_save_daily_other_expense_memo(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, attendance_id)): Path<(String, i64)>,
    payload: Result<Json<AdminDailyOtherExpenseMemoBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let Ok(Json(payload)) = payload else {
        return daily_other_expense_error_response(DailyOtherExpenseError::InvalidInput);
    };
    match save_daily_other_expense_memo(
        &pool,
        actor.staff_id(),
        &store_id,
        attendance_id,
        &payload.memo,
    )
    .await
    {
        Ok(()) => no_store_response(StatusCode::NO_CONTENT.into_response()),
        Err(error) => daily_other_expense_error_response(error),
    }
}

async fn admin_list_store_expenses(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    query: Result<Query<AdminStoreExpenseQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return store_expense_error_response(StoreExpenseError::InvalidInput);
    };
    match list_store_expenses_for_month(&pool, &store_id, &query.month).await {
        Ok(report) => no_store_response(Json(report).into_response()),
        Err(error) => store_expense_error_response(error),
    }
}

async fn admin_create_store_expense(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(attachment_store): Extension<AttachmentStore>,
    Path(store_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let bytes = match payload {
        Ok(bytes) => bytes,
        Err(error) => return no_store_response(error.into_response()),
    };

    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let (payload, file_range) = if content_type
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
    {
        if bytes.len() > 16 * 1024 {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
        let Ok(payload) = serde_json::from_slice::<AdminStoreExpenseCreateBody>(&bytes) else {
            return store_expense_error_response(StoreExpenseError::InvalidInput);
        };
        (payload, None)
    } else {
        match parse_store_expense_multipart(content_type, &bytes) {
            Ok(form) => (
                AdminStoreExpenseCreateBody {
                    target_month: form.target_month,
                    label: form.label,
                    amount_yen: form.amount_yen,
                    note: form.note,
                },
                form.file_range,
            ),
            Err(error) => return attachment_error_response(error),
        }
    };

    if file_range.is_some() {
        match store_attachment_admin_membership(&pool, actor.staff_id(), &store_id).await {
            Ok(true) => {}
            Ok(false) => return auth_error_response(StatusCode::FORBIDDEN),
            Err(_) => return no_store_response(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        }
    }

    let stored = if let Some(file_range) = file_range {
        let file = bytes.slice(file_range);
        drop(bytes);
        let store = attachment_store.clone();
        match tokio::task::spawn_blocking(move || store.store(&file)).await {
            Ok(Ok(stored)) => Some(stored),
            Ok(Err(error)) => return attachment_error_response(error),
            Err(_) => return no_store_response(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        }
    } else {
        None
    };
    let created = if let Some(stored) = stored.as_ref() {
        create_store_expense_with_attachment(
            &pool,
            NewStoreExpense {
                actor_staff_id: actor.staff_id(),
                store_id: &store_id,
                target_month: &payload.target_month,
                label: &payload.label,
                amount_yen: payload.amount_yen,
                note: &payload.note,
                attachment: Some(stored),
            },
        )
        .await
    } else {
        create_store_expense(
            &pool,
            actor.staff_id(),
            &store_id,
            &payload.target_month,
            &payload.label,
            payload.amount_yen,
            &payload.note,
        )
        .await
    };
    match created {
        Ok(expense) => no_store_response((StatusCode::CREATED, Json(expense)).into_response()),
        Err(error) => {
            if let Some(stored) = stored {
                let store = attachment_store.clone();
                let storage_key = stored.storage_key;
                if !matches!(
                    tokio::task::spawn_blocking(move || store.remove(&storage_key)).await,
                    Ok(Ok(()))
                ) {
                    eprintln!("Store expense attachment cleanup failed after create error");
                }
            }
            store_expense_error_response(error)
        }
    }
}

async fn admin_delete_store_expense(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(attachment_store): Extension<AttachmentStore>,
    Path((store_id, expense_id)): Path<(String, String)>,
) -> Response {
    match delete_store_expense(&pool, actor.staff_id(), &store_id, &expense_id).await {
        Ok(storage_key) => {
            if let Some(storage_key) = storage_key {
                let store = attachment_store.clone();
                if !matches!(
                    tokio::task::spawn_blocking(move || store.remove(&storage_key)).await,
                    Ok(Ok(()))
                ) {
                    eprintln!("Store expense attachment cleanup failed");
                }
            }
            no_store_response(StatusCode::NO_CONTENT.into_response())
        }
        Err(error) => store_expense_error_response(error),
    }
}

async fn admin_download_store_expense_attachment(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Extension(attachment_store): Extension<AttachmentStore>,
    Path((store_id, attachment_id)): Path<(String, String)>,
) -> Response {
    let attachment = match authorize_store_expense_attachment_download(
        &pool,
        actor.staff_id(),
        &store_id,
        &attachment_id,
    )
    .await
    {
        Ok(attachment) => attachment,
        Err(error) => return store_expense_error_response(error),
    };
    let store = attachment_store.clone();
    let storage_key = attachment.storage_key.clone();
    let expected_content_type = attachment.content_type.clone();
    let expected_sha256 = attachment.sha256.clone();
    let bytes = match tokio::task::spawn_blocking(move || {
        store.read_verified(&storage_key, &expected_content_type, &expected_sha256)
    })
    .await
    {
        Ok(Ok(bytes)) => bytes,
        _ => return attachment_error_response(AttachmentError::Storage),
    };
    let filename = match attachment.content_type.as_str() {
        "application/pdf" => "receipt.pdf",
        "image/jpeg" => "receipt.jpg",
        "image/png" => "receipt.png",
        _ => return attachment_error_response(AttachmentError::Storage),
    };
    let mut response = bytes.into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_str(&attachment.content_type)
            .expect("validated attachment MIME should be a header value"),
    );
    response.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        axum::http::HeaderValue::from_static(match filename {
            "receipt.pdf" => "attachment; filename=\"receipt.pdf\"",
            "receipt.jpg" => "attachment; filename=\"receipt.jpg\"",
            _ => "attachment; filename=\"receipt.png\"",
        }),
    );
    response.headers_mut().insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    no_store_response(response)
}

async fn store_attachment_admin_membership(
    pool: &SqlitePool,
    staff_id: &str,
    store_id: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff INNER JOIN staff_store_memberships USING (staff_id) INNER JOIN stores USING (store_id) WHERE staff.staff_id = ? AND staff.role = 'admin' AND staff.status = 'active' AND stores.store_id = ? AND stores.status = 'active')",
    )
    .bind(staff_id)
    .bind(store_id)
    .fetch_one(pool)
    .await
}

fn attachment_error_response(error: AttachmentError) -> Response {
    let status = match error {
        AttachmentError::InvalidInput => StatusCode::BAD_REQUEST,
        AttachmentError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        AttachmentError::Storage => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(status.into_response())
}

fn store_expense_error_response(error: StoreExpenseError) -> Response {
    let status = match &error {
        StoreExpenseError::InvalidInput => StatusCode::BAD_REQUEST,
        StoreExpenseError::AccessDenied => StatusCode::FORBIDDEN,
        StoreExpenseError::StoreNotFound | StoreExpenseError::ExpenseNotFound => {
            StatusCode::NOT_FOUND
        }
        StoreExpenseError::LockedMonth => StatusCode::CONFLICT,
        StoreExpenseError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

async fn admin_attendance_audit(
    State(pool): State<SqlitePool>,
    Path((store_id, attendance_id)): Path<(String, i64)>,
) -> Response {
    match admin_attendance_audit_for_store(&pool, &store_id, attendance_id).await {
        Ok(entries) => {
            no_store_response(Json::<Vec<AdminAttendanceAuditEntry>>(entries).into_response())
        }
        Err(error) => admin_attendance_correction_error_response(error),
    }
}

async fn admin_settings_audit_history(
    State(pool): State<SqlitePool>,
    Query(query): Query<SettingsAuditQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return settings_audit_error(StatusCode::BAD_REQUEST, "invalid audit history query");
    }
    let cursor_is_complete = query.before_created_at.is_some() == query.before_audit_id.is_some();
    if !cursor_is_complete
        || query
            .before_created_at
            .as_deref()
            .is_some_and(|value| !valid_audit_timestamp_cursor(value))
        || query
            .before_audit_id
            .as_deref()
            .is_some_and(|value| !valid_audit_id_cursor(value))
    {
        return settings_audit_error(StatusCode::BAD_REQUEST, "invalid audit history cursor");
    }
    if let Some(store_id) = query.target_store_id.as_deref() {
        match store_exists(&pool, store_id).await {
            Ok(true) => {}
            Ok(false) => return auth_error_response(StatusCode::NOT_FOUND),
            Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    let rows = sqlx::query_as::<_, SettingsAuditRow>(
        "SELECT audit.audit_id, audit.actor_staff_id, actor.name AS actor_name, audit.action, audit.entity_type, audit.entity_id, audit.target_store_id, audit.before_json, audit.after_json, audit.created_at FROM audit_log AS audit INNER JOIN staff AS actor ON actor.staff_id = audit.actor_staff_id WHERE audit.entity_type IN ('global_setting', 'store_setting') AND (? IS NULL OR audit.target_store_id = ?) AND (? IS NULL OR audit.created_at < ? OR (audit.created_at = ? AND audit.audit_id < ?)) ORDER BY audit.created_at DESC, audit.audit_id DESC LIMIT ?",
    )
    .bind(query.target_store_id.as_deref())
    .bind(query.target_store_id.as_deref())
    .bind(query.before_created_at.as_deref())
    .bind(query.before_created_at.as_deref())
    .bind(query.before_created_at.as_deref())
    .bind(query.before_audit_id.as_deref())
    .bind(limit + 1)
    .fetch_all(&pool)
    .await;
    let mut rows = match rows {
        Ok(rows) => rows,
        Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        rows.last().map(|row| SettingsAuditCursor {
            before_created_at: row.created_at.clone(),
            before_audit_id: row.audit_id.clone(),
        })
    } else {
        None
    };
    let records = match rows
        .into_iter()
        .map(|row| {
            let before = serde_json::from_str(&row.before_json).map_err(|_| ())?;
            let after = serde_json::from_str(&row.after_json).map_err(|_| ())?;
            Ok(SettingsAuditRecord {
                audit_id: row.audit_id,
                actor_staff_id: row.actor_staff_id,
                actor_name: row.actor_name,
                action: row.action,
                entity_type: row.entity_type,
                entity_id: row.entity_id,
                target_store_id: row.target_store_id,
                before,
                after,
                created_at: row.created_at,
            })
        })
        .collect::<Result<Vec<_>, ()>>()
    {
        Ok(records) => records,
        Err(()) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    no_store_response(
        Json(SettingsAuditPage {
            records,
            next_cursor,
        })
        .into_response(),
    )
}

async fn admin_audit_history(
    State(pool): State<SqlitePool>,
    Query(query): Query<AdminAuditQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit)
        || query
            .entity_type
            .as_deref()
            .is_some_and(|value| value.is_empty() || value.len() > 64)
    {
        return settings_audit_error(StatusCode::BAD_REQUEST, "invalid audit history query");
    }
    let cursor_is_complete = query.before_created_at.is_some() == query.before_audit_id.is_some();
    if !cursor_is_complete
        || query
            .before_created_at
            .as_deref()
            .is_some_and(|value| !valid_audit_timestamp_cursor(value))
        || query
            .before_audit_id
            .as_deref()
            .is_some_and(|value| !valid_audit_id_cursor(value))
    {
        return settings_audit_error(StatusCode::BAD_REQUEST, "invalid audit history cursor");
    }
    if let Some(store_id) = query.target_store_id.as_deref() {
        match store_exists(&pool, store_id).await {
            Ok(true) => {}
            Ok(false) => return auth_error_response(StatusCode::NOT_FOUND),
            Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
    let rows = sqlx::query_as::<_, AdminAuditRow>(
        "SELECT audit.audit_id, audit.actor_staff_id, actor.name AS actor_name, audit.action, audit.entity_type, audit.entity_id, audit.target_staff_id, target.name AS target_staff_name, audit.target_store_id, store.name AS store_name, audit.target_month, audit.before_json, audit.after_json, audit.reason, audit.created_at FROM audit_log AS audit INNER JOIN staff AS actor ON actor.staff_id = audit.actor_staff_id LEFT JOIN staff AS target ON target.staff_id = audit.target_staff_id LEFT JOIN stores AS store ON store.store_id = audit.target_store_id WHERE (? IS NULL OR audit.target_store_id = ?) AND (? IS NULL OR audit.target_staff_id = ?) AND (? IS NULL OR audit.entity_type = ?) AND (? IS NULL OR audit.created_at < ? OR (audit.created_at = ? AND audit.audit_id < ?)) ORDER BY audit.created_at DESC, audit.audit_id DESC LIMIT ?",
    )
    .bind(query.target_store_id.as_deref()).bind(query.target_store_id.as_deref())
    .bind(query.target_staff_id.as_deref()).bind(query.target_staff_id.as_deref())
    .bind(query.entity_type.as_deref()).bind(query.entity_type.as_deref())
    .bind(query.before_created_at.as_deref()).bind(query.before_created_at.as_deref())
    .bind(query.before_created_at.as_deref()).bind(query.before_audit_id.as_deref())
    .bind(limit + 1)
    .fetch_all(&pool).await;
    let mut rows = match rows {
        Ok(rows) => rows,
        Err(_) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        rows.last().map(|row| SettingsAuditCursor {
            before_created_at: row.created_at.clone(),
            before_audit_id: row.audit_id.clone(),
        })
    } else {
        None
    };
    let records = match rows
        .into_iter()
        .map(|row| {
            Ok(AdminAuditRecord {
                audit_id: row.audit_id,
                actor_staff_id: row.actor_staff_id,
                actor_name: row.actor_name,
                action: row.action,
                entity_type: row.entity_type,
                entity_id: row.entity_id,
                target_staff_id: row.target_staff_id,
                target_staff_name: row.target_staff_name,
                target_store_id: row.target_store_id,
                store_name: row.store_name,
                target_month: row.target_month,
                before: serde_json::from_str(&row.before_json).map_err(|_| ())?,
                after: serde_json::from_str(&row.after_json).map_err(|_| ())?,
                reason: row.reason,
                created_at: row.created_at,
            })
        })
        .collect::<Result<Vec<_>, ()>>()
    {
        Ok(records) => records,
        Err(()) => return auth_error_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    no_store_response(
        Json(AdminAuditPage {
            records,
            next_cursor,
        })
        .into_response(),
    )
}

#[allow(clippy::too_many_arguments)]
async fn insert_audit_event(
    transaction: &mut Transaction<'_, Sqlite>,
    actor_staff_id: &str,
    action: &str,
    entity_type: &str,
    entity_id: &str,
    target_staff_id: Option<&str>,
    target_store_id: Option<&str>,
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_store_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(actor_staff_id).bind(action).bind(entity_type).bind(entity_id)
        .bind(target_staff_id).bind(target_store_id).bind(before.to_string()).bind(after.to_string())
        .execute(&mut **transaction).await?;
    Ok(())
}

fn valid_audit_timestamp_cursor(value: &str) -> bool {
    chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S").is_ok()
}

fn valid_audit_id_cursor(value: &str) -> bool {
    !value.is_empty()
        && value == value.trim()
        && value.len() <= 128
        && !value.chars().any(char::is_control)
}

fn settings_audit_error(status: StatusCode, message: &'static str) -> Response {
    no_store_response((status, Json(serde_json::json!({"error":message}))).into_response())
}

fn admin_attendance_correction_error_response(error: AdminAttendanceCorrectionError) -> Response {
    let status = match &error {
        AdminAttendanceCorrectionError::InvalidInput => StatusCode::BAD_REQUEST,
        AdminAttendanceCorrectionError::AttendanceNotFound => StatusCode::NOT_FOUND,
        AdminAttendanceCorrectionError::ConcurrentUpdate => StatusCode::CONFLICT,
        AdminAttendanceCorrectionError::Database(database_error)
            if is_locked_payroll_database_error(database_error) =>
        {
            StatusCode::CONFLICT
        }
        AdminAttendanceCorrectionError::PayrollRecalculation
        | AdminAttendanceCorrectionError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

fn is_locked_payroll_database_error(error: &sqlx::Error) -> bool {
    error.to_string().contains("payroll month is locked")
}

fn daily_other_expense_error_response(error: DailyOtherExpenseError) -> Response {
    let status =
        match error {
            DailyOtherExpenseError::InvalidInput => StatusCode::BAD_REQUEST,
            DailyOtherExpenseError::AttendanceNotFound
            | DailyOtherExpenseError::ExpenseNotFound => StatusCode::NOT_FOUND,
            DailyOtherExpenseError::AttendanceNotCompleted
            | DailyOtherExpenseError::LockedMonth => StatusCode::CONFLICT,
            DailyOtherExpenseError::InvalidAttendanceDate | DailyOtherExpenseError::Database(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

fn admin_attendance_history_error_response(error: AdminAttendanceHistoryError) -> Response {
    let status = match error {
        AdminAttendanceHistoryError::InvalidMonth
        | AdminAttendanceHistoryError::InvalidStaffFilter => StatusCode::BAD_REQUEST,
        AdminAttendanceHistoryError::StoreNotFound | AdminAttendanceHistoryError::StaffNotFound => {
            StatusCode::NOT_FOUND
        }
        AdminAttendanceHistoryError::StaffOutsideStore => StatusCode::FORBIDDEN,
        AdminAttendanceHistoryError::InvalidStoreTimezone
        | AdminAttendanceHistoryError::InvalidLocalDate
        | AdminAttendanceHistoryError::InvalidStaffJoinDate
        | AdminAttendanceHistoryError::InvalidTimestamp
        | AdminAttendanceHistoryError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

fn attendance_history_error_response(error: AttendanceHistoryError) -> Response {
    let status = match error {
        AttendanceHistoryError::InvalidMonth => StatusCode::BAD_REQUEST,
        AttendanceHistoryError::InvalidStoreTimezone
        | AttendanceHistoryError::InvalidTimestamp
        | AttendanceHistoryError::InvalidPayrollSnapshot
        | AttendanceHistoryError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

fn payroll_recompute_error_response(error: PayrollRecomputeError) -> Response {
    let status = match error {
        PayrollRecomputeError::InvalidStoreId | PayrollRecomputeError::InvalidMonth => {
            StatusCode::BAD_REQUEST
        }
        PayrollRecomputeError::StoreUnavailable => StatusCode::NOT_FOUND,
        PayrollRecomputeError::LockedMonth
        | PayrollRecomputeError::NoEffectiveWage
        | PayrollRecomputeError::AmbiguousEffectiveWage => StatusCode::CONFLICT,
        PayrollRecomputeError::InvalidSettingsSnapshot
        | PayrollRecomputeError::PayrollCalculation
        | PayrollRecomputeError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

fn payroll_month_lock_error_response(error: PayrollMonthLockError) -> Response {
    let status = match error {
        PayrollMonthLockError::InvalidStoreId
        | PayrollMonthLockError::InvalidMonth
        | PayrollMonthLockError::InvalidReason => StatusCode::BAD_REQUEST,
        PayrollMonthLockError::StoreNotFound => StatusCode::NOT_FOUND,
        PayrollMonthLockError::AlreadyLocked
        | PayrollMonthLockError::NotLocked
        | PayrollMonthLockError::PendingPayroll => StatusCode::CONFLICT,
        PayrollMonthLockError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

fn global_settings_error_response(error: GlobalSettingsError) -> Response {
    let status = match error {
        GlobalSettingsError::InvalidDeadlineDay
        | GlobalSettingsError::InvalidBreakSettings
        | GlobalSettingsError::InvalidNightSettings
        | GlobalSettingsError::InvalidOvertimeSettings
        | GlobalSettingsError::InvalidSelfEditWindowSettings
        | GlobalSettingsError::InvalidPasscodeLoginSettings
        | GlobalSettingsError::InvalidGoogleLoginSettings => StatusCode::BAD_REQUEST,
        GlobalSettingsError::GoogleLoginUnavailable | GlobalSettingsError::LastLoginMethod => {
            StatusCode::CONFLICT
        }
        GlobalSettingsError::CorruptDeadlineDay
        | GlobalSettingsError::CorruptBreakSettings
        | GlobalSettingsError::CorruptNightSettings
        | GlobalSettingsError::CorruptOvertimeSettings
        | GlobalSettingsError::CorruptSelfEditWindowSettings
        | GlobalSettingsError::CorruptPasscodeLoginSettings
        | GlobalSettingsError::CorruptGoogleLoginSettings
        | GlobalSettingsError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

fn store_payroll_summary_error_response(error: StorePayrollSummaryError) -> Response {
    let status = match error {
        StorePayrollSummaryError::InvalidStoreId | StorePayrollSummaryError::InvalidMonth => {
            StatusCode::BAD_REQUEST
        }
        StorePayrollSummaryError::StoreNotFound => StatusCode::NOT_FOUND,
        StorePayrollSummaryError::InvalidStoreTimezone
        | StorePayrollSummaryError::InvalidLocalDate
        | StorePayrollSummaryError::InvalidPayrollSnapshot
        | StorePayrollSummaryError::PayrollCalculation
        | StorePayrollSummaryError::InvalidTotal
        | StorePayrollSummaryError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    no_store_response(
        (
            status,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

fn today_attendance_error_response(error: TodayAttendanceError) -> Response {
    no_store_response(
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": error.to_string()})),
        )
            .into_response(),
    )
}

async fn create_store(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<CreateStoreRequest>,
) -> Result<(StatusCode, Json<StoreResponse>), StoreApiError> {
    if request.store_id.trim().is_empty()
        || request.store_id != request.store_id.trim()
        || request.store_id.len() > 64
        || !valid_store_name(&request.name)
        || StoreTimezone::parse(&request.timezone).is_err()
    {
        return Err(StoreApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StoreApiError::Database)?;
    let result = sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) SELECT ?, ?, ?, 'active' WHERE NOT EXISTS (SELECT 1 FROM stores WHERE lower(trim(name)) = lower(trim(?)))",
    )
        .bind(&request.store_id)
        .bind(&request.name)
        .bind(&request.timezone)
        .bind(&request.name)
        .execute(&mut *transaction)
        .await
        .map_err(StoreApiError::Database)?;
    if result.rows_affected() == 0 {
        transaction
            .rollback()
            .await
            .map_err(StoreApiError::Database)?;
        return Err(StoreApiError::Conflict);
    }

    insert_audit_event(
        &mut transaction,
        actor.staff_id(),
        "store.create",
        "store",
        &request.store_id,
        None,
        Some(&request.store_id),
        &serde_json::json!({}),
        &serde_json::json!({"name":request.name,"timezone":request.timezone,"status":"active"}),
    )
    .await
    .map_err(StoreApiError::Database)?;
    transaction
        .commit()
        .await
        .map_err(StoreApiError::Database)?;

    Ok((
        StatusCode::CREATED,
        Json(StoreResponse {
            store_id: request.store_id,
            name: request.name,
            timezone: request.timezone,
            status: "active".to_owned(),
        }),
    ))
}

async fn update_store(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<UpdateStoreRequest>,
) -> Result<Json<StoreResponse>, StoreApiError> {
    if !valid_store_name(&request.name) {
        return Err(StoreApiError::InvalidInput);
    }
    let timezone =
        StoreTimezone::parse(&request.timezone).map_err(|_| StoreApiError::InvalidInput)?;

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StoreApiError::Database)?;
    let before = sqlx::query_as::<_, StoreResponse>(
        "SELECT store_id, name, timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(&store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;
    let Some(before) = before else {
        transaction
            .rollback()
            .await
            .map_err(StoreApiError::Database)?;
        return Err(StoreApiError::NotFound);
    };
    let result = sqlx::query(
        "UPDATE stores SET name = ?, timezone = ? WHERE store_id = ? AND NOT EXISTS (SELECT 1 FROM stores WHERE lower(trim(name)) = lower(trim(?)) AND store_id <> ?)",
    )
        .bind(&request.name)
        .bind(timezone.as_str())
        .bind(&store_id)
        .bind(&request.name)
        .bind(&store_id)
        .execute(&mut *transaction)
        .await
        .map_err(StoreApiError::Database)?;

    if result.rows_affected() == 0 {
        transaction
            .rollback()
            .await
            .map_err(StoreApiError::Database)?;
        return Err(StoreApiError::Conflict);
    }
    let after = sqlx::query_as::<_, StoreResponse>(
        "SELECT store_id, name, timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(&store_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;
    if before.name != after.name || before.timezone != after.timezone {
        insert_audit_event(
            &mut transaction,
            actor.staff_id(),
            "store.update",
            "store",
            &store_id,
            None,
            Some(&store_id),
            &serde_json::json!({"name":before.name,"timezone":before.timezone}),
            &serde_json::json!({"name":after.name,"timezone":after.timezone}),
        )
        .await
        .map_err(StoreApiError::Database)?;
    }
    transaction
        .commit()
        .await
        .map_err(StoreApiError::Database)?;
    Ok(Json(after))
}

async fn update_store_timezone(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<UpdateStoreTimezoneRequest>,
) -> Result<Json<StoreResponse>, StoreApiError> {
    let timezone =
        StoreTimezone::parse(&request.timezone).map_err(|_| StoreApiError::InvalidInput)?;
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StoreApiError::Database)?;
    let before = sqlx::query_as::<_, StoreResponse>(
        "SELECT store_id, name, timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(&store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;
    let Some(before) = before else {
        transaction
            .rollback()
            .await
            .map_err(StoreApiError::Database)?;
        return Err(StoreApiError::NotFound);
    };
    let result = sqlx::query("UPDATE stores SET timezone = ? WHERE store_id = ?")
        .bind(timezone.as_str())
        .bind(&store_id)
        .execute(&mut *transaction)
        .await
        .map_err(StoreApiError::Database)?;

    if result.rows_affected() == 0 {
        transaction
            .rollback()
            .await
            .map_err(StoreApiError::Database)?;
        return Err(StoreApiError::NotFound);
    }
    let after = sqlx::query_as::<_, StoreResponse>(
        "SELECT store_id, name, timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(&store_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;
    if before.timezone != after.timezone {
        insert_audit_event(
            &mut transaction,
            actor.staff_id(),
            "store.timezone.update",
            "store",
            &store_id,
            None,
            Some(&store_id),
            &serde_json::json!({"timezone":before.timezone}),
            &serde_json::json!({"timezone":after.timezone}),
        )
        .await
        .map_err(StoreApiError::Database)?;
    }
    transaction
        .commit()
        .await
        .map_err(StoreApiError::Database)?;
    Ok(Json(after))
}

async fn rename_store(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<UpdateStoreNameRequest>,
) -> Result<Json<StoreResponse>, StoreApiError> {
    if !valid_store_name(&request.name) {
        return Err(StoreApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StoreApiError::Database)?;
    let before = sqlx::query_as::<_, StoreResponse>(
        "SELECT store_id, name, timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(&store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;
    let Some(before) = before else {
        transaction
            .rollback()
            .await
            .map_err(StoreApiError::Database)?;
        return Err(StoreApiError::NotFound);
    };
    let result = sqlx::query(
        "UPDATE stores SET name = ? WHERE store_id = ? AND NOT EXISTS (SELECT 1 FROM stores WHERE lower(trim(name)) = lower(trim(?)) AND store_id <> ?)",
    )
    .bind(&request.name)
    .bind(&store_id)
    .bind(&request.name)
    .bind(&store_id)
    .execute(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;

    if result.rows_affected() == 0 {
        transaction
            .rollback()
            .await
            .map_err(StoreApiError::Database)?;
        return Err(StoreApiError::Conflict);
    }
    let after = sqlx::query_as::<_, StoreResponse>(
        "SELECT store_id, name, timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(&store_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;
    if before.name != after.name {
        insert_audit_event(
            &mut transaction,
            actor.staff_id(),
            "store.rename",
            "store",
            &store_id,
            None,
            Some(&store_id),
            &serde_json::json!({"name":before.name}),
            &serde_json::json!({"name":after.name}),
        )
        .await
        .map_err(StoreApiError::Database)?;
    }
    transaction
        .commit()
        .await
        .map_err(StoreApiError::Database)?;
    Ok(Json(after))
}

fn valid_store_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name == name.trim()
        && name.len() <= 120
        && !name.chars().any(char::is_control)
}

async fn store_exists(pool: &SqlitePool, store_id: &str) -> Result<bool, StoreApiError> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
        .bind(store_id)
        .fetch_one(pool)
        .await
        .map_err(StoreApiError::Database)
}

async fn change_store_status(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<ChangeStoreStatusRequest>,
) -> Result<Json<StoreResponse>, StoreApiError> {
    if request.status != "active" && request.status != "inactive" {
        return Err(StoreApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StoreApiError::Database)?;
    let current = sqlx::query_as::<_, StoreResponse>(
        "SELECT store_id, name, timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(&store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;
    let Some(current) = current else {
        transaction
            .rollback()
            .await
            .map_err(StoreApiError::Database)?;
        return Err(StoreApiError::NotFound);
    };

    if current.status == request.status {
        transaction
            .commit()
            .await
            .map_err(StoreApiError::Database)?;
        return Ok(Json(current));
    }

    if current.status == "active" && request.status == "inactive" {
        let active_store_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM stores WHERE status = 'active'")
                .fetch_one(&mut *transaction)
                .await
                .map_err(StoreApiError::Database)?;
        if active_store_count <= 1 {
            transaction
                .rollback()
                .await
                .map_err(StoreApiError::Database)?;
            return Err(StoreApiError::LastActiveStore);
        }
    }

    let before_status = current.status;
    let before_json = serde_json::json!({"status": before_status}).to_string();
    let after_json = serde_json::json!({"status": request.status}).to_string();
    let result = sqlx::query("UPDATE stores SET status = ? WHERE store_id = ? AND status = ?")
        .bind(&request.status)
        .bind(&store_id)
        .bind(&before_status)
        .execute(&mut *transaction)
        .await
        .map_err(StoreApiError::Database)?;
    if result.rows_affected() != 1 {
        transaction
            .rollback()
            .await
            .map_err(StoreApiError::Database)?;
        return Err(StoreApiError::MutationFailed);
    }
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'store.status.update', 'store', ?, ?, ?, ?)",
    )
    .bind(actor.staff_id())
    .bind(&store_id)
    .bind(&store_id)
    .bind(before_json)
    .bind(after_json)
    .execute(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;
    let updated = sqlx::query_as::<_, StoreResponse>(
        "SELECT store_id, name, timezone, status FROM stores WHERE store_id = ?",
    )
    .bind(&store_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StoreApiError::Database)?;
    transaction
        .commit()
        .await
        .map_err(StoreApiError::Database)?;

    Ok(Json(updated))
}

async fn list_staff(
    State(pool): State<SqlitePool>,
) -> Result<Json<Vec<StaffResponse>>, StaffApiError> {
    let staff = sqlx::query_as::<_, StaffResponse>(
        "SELECT staff_id, name, email, role, phone, status, join_date, note, CAST(transport_cost AS REAL) AS transport_cost, transport_cost_configured = 1 AS transport_cost_configured, shift_visibility FROM staff ORDER BY staff_id",
    )
    .fetch_all(&pool)
    .await
    .map_err(StaffApiError::Database)?;

    Ok(Json(staff))
}

async fn export_staff_csv(State(pool): State<SqlitePool>) -> Result<Response, StaffApiError> {
    let staff = sqlx::query_as::<_, StaffResponse>(
        "SELECT staff_id, name, email, role, phone, status, join_date, note, CAST(transport_cost AS REAL) AS transport_cost, transport_cost_configured = 1 AS transport_cost_configured, shift_visibility FROM staff ORDER BY staff_id",
    )
    .fetch_all(&pool)
    .await
    .map_err(StaffApiError::Database)?;

    let mut csv = String::from("\u{feff}");
    csv.push_str(&csv_record(
        [
            "スタッフID",
            "氏名",
            "メールアドレス",
            "権限",
            "電話番号",
            "状態",
            "入社日",
            "管理メモ",
            "交通費",
            "交通費設定済み",
            "シフト表示",
        ]
        .map(str::to_owned),
    ));
    for person in staff {
        csv.push_str(&csv_record([
            person.staff_id,
            person.name,
            person.email.unwrap_or_default(),
            person.role,
            person.phone,
            person.status,
            person.join_date,
            person.note,
            person.transport_cost.to_string(),
            person.transport_cost_configured.to_string(),
            person.shift_visibility,
        ]));
    }

    Ok(csv_attachment_response("pallog-staff.csv", csv))
}

async fn export_stores_csv(State(pool): State<SqlitePool>) -> Result<Response, StoreApiError> {
    let stores = sqlx::query_as::<_, StoreResponse>(
        "SELECT store_id, name, timezone, status FROM stores ORDER BY store_id",
    )
    .fetch_all(&pool)
    .await
    .map_err(StoreApiError::Database)?;

    let mut csv = String::from("\u{feff}");
    csv.push_str(&csv_record(
        ["店舗ID", "店舗名", "タイムゾーン", "状態"].map(str::to_owned),
    ));
    for store in stores {
        csv.push_str(&csv_record([
            store.store_id,
            store.name,
            store.timezone,
            store.status,
        ]));
    }

    Ok(csv_attachment_response("pallog-stores.csv", csv))
}

async fn export_shift_requests_csv(
    State(pool): State<SqlitePool>,
    query: Result<Query<ShiftRequestCsvQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return (StatusCode::BAD_REQUEST, "invalid month").into_response();
    };
    if !is_valid_month(&query.month) {
        return (StatusCode::BAD_REQUEST, "invalid month").into_response();
    }
    let requests = match sqlx::query_as::<_, ShiftRequestCsvRow>(
        "SELECT request.request_id, request.staff_id, staff.name AS staff_name, request.target_month, request.request_date, request.preferred_start, request.preferred_end, request.note, request.submitted_at FROM shift_requests AS request INNER JOIN staff ON staff.staff_id = request.staff_id WHERE request.target_month = ? ORDER BY request.request_date, staff.staff_id, request.request_id",
    )
    .bind(&query.month)
    .fetch_all(&pool)
    .await
    {
        Ok(requests) => requests,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "shift request export failed").into_response(),
    };

    let mut csv = String::from("\u{feff}");
    csv.push_str(&csv_record(
        [
            "申請ID",
            "スタッフID",
            "氏名",
            "対象月",
            "希望日",
            "希望開始",
            "希望終了",
            "メモ",
            "提出日時",
        ]
        .map(str::to_owned),
    ));
    for request in requests {
        csv.push_str(&csv_record([
            request.request_id,
            request.staff_id,
            request.staff_name,
            request.target_month,
            request.request_date,
            request.preferred_start,
            request.preferred_end,
            request.note,
            request.submitted_at,
        ]));
    }

    csv_attachment_response(&format!("pallog-shift-requests-{}.csv", query.month), csv)
}

async fn export_confirmed_shifts_csv(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    query: Result<Query<ConfirmedShiftExportQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return ConfirmedShiftApiError::InvalidInput.into_response();
    };
    if store_id.trim().is_empty() {
        return ConfirmedShiftApiError::InvalidInput.into_response();
    }
    let bounds = ConfirmedShiftFilter {
        date: None,
        month: Some(query.month.clone()),
        start_date: None,
        end_date: None,
    }
    .date_bounds();
    let (start_date, end_date) = match bounds {
        Ok(bounds) => bounds,
        Err(error) => return error.into_response(),
    };
    let store_exists = match sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)",
    )
    .bind(&store_id)
    .fetch_one(&pool)
    .await
    {
        Ok(exists) => exists,
        Err(_) => return ConfirmedShiftApiError::Database.into_response(),
    };
    if !store_exists {
        return ConfirmedShiftApiError::NotFound.into_response();
    }
    let shifts = match sqlx::query_as::<_, ConfirmedShiftCsvRow>(
        "SELECT shift.shift_id, shift.store_id, stores.name AS store_name, shift.staff_id, staff.name AS staff_name, shift.shift_date, shift.start_time, shift.end_time, shift.status FROM confirmed_shifts AS shift INNER JOIN staff ON staff.staff_id = shift.staff_id INNER JOIN stores ON stores.store_id = shift.store_id WHERE shift.store_id = ? AND shift.status = 'confirmed' AND shift.shift_date >= ? AND shift.shift_date <= ? ORDER BY shift.shift_date, shift.start_time, staff.name, shift.shift_id",
    )
    .bind(&store_id)
    .bind(start_date)
    .bind(end_date)
    .fetch_all(&pool)
    .await
    {
        Ok(shifts) => shifts,
        Err(_) => return ConfirmedShiftApiError::Database.into_response(),
    };

    let mut csv = String::from("\u{feff}");
    csv.push_str(&csv_record(
        [
            "シフトID",
            "店舗ID",
            "店舗名",
            "スタッフID",
            "氏名",
            "日付",
            "開始",
            "終了",
            "状態",
        ]
        .map(str::to_owned),
    ));
    for shift in shifts {
        csv.push_str(&csv_record([
            shift.shift_id,
            shift.store_id,
            shift.store_name,
            shift.staff_id,
            shift.staff_name,
            shift.shift_date,
            shift.start_time,
            shift.end_time,
            shift.status,
        ]));
    }

    csv_attachment_response(&format!("pallog-confirmed-shifts-{}.csv", query.month), csv)
}

async fn export_attendance_csv(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    query: Result<Query<AdminAttendanceExportQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return (StatusCode::BAD_REQUEST, "invalid month").into_response();
    };
    if store_id.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "invalid store").into_response();
    }
    let records = match admin_attendance_csv_for_store(&pool, &store_id, &query.month).await {
        Ok(records) => records,
        Err(error) => return admin_attendance_history_error_response(error),
    };

    let mut csv = String::from("\u{feff}");
    csv.push_str(&csv_record(
        [
            "勤怠ID",
            "店舗ID",
            "店舗名",
            "スタッフID",
            "氏名",
            "勤務日",
            "出勤",
            "退勤",
            "休憩分",
            "QR打刻",
            "勤怠メモ",
        ]
        .map(str::to_owned),
    ));
    for record in records {
        csv.push_str(&csv_record([
            record.attendance_id.to_string(),
            record.store_id,
            record.store_name,
            record.staff_id,
            record.staff_name,
            record.local_date,
            record.clock_in_local_time,
            record.clock_out_local_time.unwrap_or_default(),
            record
                .break_minutes
                .map(|minutes| minutes.to_string())
                .unwrap_or_default(),
            record.qr_used.to_string(),
            record.memo.unwrap_or_default(),
        ]));
    }

    csv_attachment_response(&format!("pallog-attendance-{}.csv", query.month), csv)
}

async fn export_store_payroll_csv(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    query: Result<Query<AdminStoreExpenseQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return store_payroll_summary_error_response(StorePayrollSummaryError::InvalidMonth);
    };
    let records = match admin_store_month_payroll_csv(&pool, &store_id, &query.month).await {
        Ok(records) => records,
        Err(error) => return store_payroll_summary_error_response(error),
    };

    let mut csv = String::from("\u{feff}");
    csv.push_str(&csv_record(
        [
            "店舗ID",
            "店舗名",
            "対象月",
            "締め状態",
            "スタッフID",
            "氏名",
            "勤務日",
            "給与状態",
            "実働分",
            "深夜分",
            "残業分",
            "時給",
            "休憩分",
            "基本給",
            "深夜手当",
            "残業手当",
            "給与合計",
        ]
        .map(str::to_owned),
    ));
    for record in records {
        csv.push_str(&csv_record([
            record.store_id,
            record.store_name,
            record.target_month,
            if record.is_locked {
                "締め済"
            } else {
                "未締め"
            }
            .to_owned(),
            record.staff_id,
            record.staff_name,
            record.local_date,
            if record.is_calculated {
                "計算済"
            } else {
                "未計算"
            }
            .to_owned(),
            record
                .worked_minutes
                .map(|value| value.to_string())
                .unwrap_or_default(),
            record
                .night_minutes
                .map(|value| value.to_string())
                .unwrap_or_default(),
            record
                .overtime_minutes
                .map(|value| value.to_string())
                .unwrap_or_default(),
            record
                .hourly_wage
                .map(|value| value.to_string())
                .unwrap_or_default(),
            record
                .break_minutes
                .map(|value| value.to_string())
                .unwrap_or_default(),
            record
                .base_pay_yen
                .map(|value| value.to_string())
                .unwrap_or_default(),
            record
                .night_pay_yen
                .map(|value| value.to_string())
                .unwrap_or_default(),
            record
                .overtime_pay_yen
                .map(|value| value.to_string())
                .unwrap_or_default(),
            record
                .total_pay_yen
                .map(|value| value.to_string())
                .unwrap_or_default(),
        ]));
    }
    csv_attachment_response(&format!("pallog-payroll-{}.csv", query.month), csv)
}

async fn export_store_expenses_csv(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    query: Result<Query<AdminStoreExpenseQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return store_expense_error_response(StoreExpenseError::InvalidInput);
    };
    let report = match list_store_expenses_for_month(&pool, &store_id, &query.month).await {
        Ok(report) => report,
        Err(error) => return store_expense_error_response(error),
    };

    let mut csv = String::from("\u{feff}");
    csv.push_str(&csv_record(
        [
            "経費ID",
            "店舗ID",
            "対象月",
            "項目名",
            "金額（円）",
            "メモ",
            "登録者ID",
            "登録日時",
        ]
        .map(str::to_owned),
    ));
    for expense in report.expenses {
        csv.push_str(&csv_record([
            expense.expense_id,
            expense.store_id,
            expense.target_month,
            expense.label,
            expense.amount_yen.to_string(),
            expense.note,
            expense.created_by,
            expense.created_at,
        ]));
    }
    csv_attachment_response(&format!("pallog-store-expenses-{}.csv", query.month), csv)
}

fn csv_attachment_response(filename: &str, csv: String) -> Response {
    let mut response = (StatusCode::OK, csv).into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    response.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        axum::http::HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .expect("static CSV filename should be a valid header value"),
    );
    response.headers_mut().insert(
        axum::http::header::HeaderName::from_static("x-content-type-options"),
        axum::http::HeaderValue::from_static("nosniff"),
    );
    no_store_response(response)
}

fn csv_record(cells: impl IntoIterator<Item = String>) -> String {
    let mut record = cells
        .into_iter()
        .map(|cell| csv_cell(&cell))
        .collect::<Vec<_>>()
        .join(",");
    record.push_str("\r\n");
    record
}

fn csv_cell(value: &str) -> String {
    let starts_with_formula = value
        .chars()
        .find(|character| !character.is_whitespace() && *character != '\u{feff}')
        .is_some_and(|character| matches!(character, '=' | '+' | '-' | '@'));
    let safe_value = if starts_with_formula {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    format!("\"{}\"", safe_value.replace('"', "\"\""))
}

async fn list_wages(
    State(pool): State<SqlitePool>,
    Path(staff_id): Path<String>,
) -> Result<Json<Vec<WageHistoryResponse>>, WageApiError> {
    ensure_staff_exists(&pool, &staff_id).await?;
    let wages = sqlx::query_as::<_, WageHistoryResponse>(
        "SELECT wage_id, staff_id, hourly_wage, effective_from, effective_to, created_by, created_at FROM wage_history WHERE staff_id = ? ORDER BY effective_from DESC",
    )
    .bind(staff_id)
    .fetch_all(&pool)
    .await
    .map_err(WageApiError::from_database)?;

    Ok(Json(wages))
}

async fn get_wage_for_date(
    State(pool): State<SqlitePool>,
    Path((staff_id, date)): Path<(String, String)>,
) -> Result<Json<WageHistoryResponse>, WageApiError> {
    Ok(Json(resolve_wage_for_date(&pool, &staff_id, &date).await?))
}

async fn resolve_wage_for_date(
    pool: &SqlitePool,
    staff_id: &str,
    date: &str,
) -> Result<WageHistoryResponse, WageApiError> {
    if !is_valid_date(date) {
        return Err(WageApiError::InvalidInput);
    }
    ensure_staff_exists(pool, staff_id).await?;

    let mut matches = sqlx::query_as::<_, WageHistoryResponse>(
        "SELECT wage_id, staff_id, hourly_wage, effective_from, effective_to, created_by, created_at FROM wage_history WHERE staff_id = ? AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY effective_from DESC",
    )
    .bind(staff_id)
    .bind(date)
    .bind(date)
    .fetch_all(pool)
    .await
    .map_err(WageApiError::from_database)?;

    match matches.len() {
        0 => Err(WageApiError::NoEffectiveWage),
        1 => Ok(matches.remove(0)),
        _ => Err(WageApiError::AmbiguousEffectiveWage),
    }
}

async fn list_shift_requests(
    State(pool): State<SqlitePool>,
    Path((staff_id, target_month)): Path<(String, String)>,
) -> Result<Json<Vec<ShiftRequestResponse>>, ShiftRequestApiError> {
    if !is_valid_month(&target_month) {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    ensure_shift_request_staff_exists(&pool, &staff_id).await?;
    let requests = sqlx::query_as::<_, ShiftRequestResponse>(
        "SELECT request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at, preferred_store_id FROM shift_requests WHERE staff_id = ? AND target_month = ? ORDER BY request_date",
    )
    .bind(staff_id)
    .bind(target_month)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;

    Ok(Json(requests))
}

async fn list_shift_request_intervals(
    State(pool): State<SqlitePool>,
    Path((staff_id, target_month)): Path<(String, String)>,
) -> Result<Json<Vec<ShiftRequestIntervalsResponse>>, ShiftRequestApiError> {
    if !is_valid_month(&target_month) {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    ensure_shift_request_staff_exists(&pool, &staff_id).await?;
    let requests = sqlx::query_as::<_, ShiftRequestIntervalsBaseRow>(
        "SELECT request.request_id, request.staff_id, request.target_month, request.request_date, request.preferred_start, request.preferred_end, request.note, request.priority, request.submitted_at, request.preferred_store_id, store.name AS preferred_store_name FROM shift_requests AS request LEFT JOIN stores AS store ON store.store_id = request.preferred_store_id WHERE request.staff_id = ? AND request.target_month = ? ORDER BY request.request_date",
    )
    .bind(&staff_id)
    .bind(&target_month)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    let intervals = sqlx::query_as::<_, ShiftRequestIntervalDetailRow>(
        "SELECT interval.request_id, interval.ordinal, interval.preferred_start, interval.preferred_end, interval.preferred_store_id, store.name AS preferred_store_name FROM shift_request_intervals AS interval LEFT JOIN stores AS store ON store.store_id = interval.preferred_store_id INNER JOIN shift_requests AS request ON request.request_id = interval.request_id WHERE request.staff_id = ? AND request.target_month = ? ORDER BY request.request_date, interval.ordinal",
    )
    .bind(&staff_id)
    .bind(&target_month)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    let mut intervals_by_request =
        std::collections::HashMap::<String, Vec<ShiftRequestAdditionalIntervalResponse>>::new();
    for interval in intervals {
        intervals_by_request
            .entry(interval.request_id)
            .or_default()
            .push(ShiftRequestAdditionalIntervalResponse {
                ordinal: interval.ordinal,
                preferred_start: interval.preferred_start,
                preferred_end: interval.preferred_end,
                preferred_store_id: interval.preferred_store_id,
                preferred_store_name: interval.preferred_store_name,
            });
    }
    Ok(Json(
        requests
            .into_iter()
            .map(|request| ShiftRequestIntervalsResponse {
                additional_intervals: intervals_by_request
                    .remove(&request.request_id)
                    .unwrap_or_default(),
                request_id: request.request_id,
                staff_id: request.staff_id,
                target_month: request.target_month,
                request_date: request.request_date,
                preferred_start: request.preferred_start,
                preferred_end: request.preferred_end,
                note: request.note,
                priority: request.priority,
                submitted_at: request.submitted_at,
                preferred_store_id: request.preferred_store_id,
                preferred_store_name: request.preferred_store_name,
            })
            .collect(),
    ))
}

async fn list_visible_shift_requests(
    State(pool): State<SqlitePool>,
    Path(target_month): Path<String>,
    Extension(session): Extension<AuthenticatedSession>,
) -> Result<Json<Vec<VisibleShiftRequestResponse>>, ShiftRequestApiError> {
    if !is_valid_month(&target_month) {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    let requests = sqlx::query_as::<_, VisibleShiftRequestResponse>(
        "SELECT request.request_id, request.staff_id, staff.name AS staff_name, request.target_month, request.request_date, request.preferred_start, request.preferred_end, CASE WHEN staff.shift_visibility = '' THEN 'public' ELSE staff.shift_visibility END AS visibility, request.submitted_at FROM shift_requests AS request INNER JOIN staff ON staff.staff_id = request.staff_id WHERE request.target_month = ? AND staff.status = 'active' AND (staff.shift_visibility = '' OR (? = 1 AND staff.shift_visibility = 'admin_only')) AND request.preferred_start <> '' AND request.preferred_end <> '' ORDER BY request.request_date, staff.name",
    )
    .bind(&target_month)
    .bind(if session.is_admin() { 1_i64 } else { 0_i64 })
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    let intervals = sqlx::query_as::<_, (String, String, String)>(
        "SELECT interval.request_id, interval.preferred_start, interval.preferred_end FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id WHERE request.target_month = ? ORDER BY interval.request_id, interval.ordinal",
    )
    .bind(&target_month)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    // Intervals are attached only to requests that passed the visibility filter above.
    let mut requests = requests;
    for (request_id, preferred_start, preferred_end) in intervals {
        if let Some(request) = requests
            .iter_mut()
            .find(|request| request.request_id == request_id)
        {
            request
                .additional_intervals
                .push(VisibleShiftRequestInterval {
                    preferred_start,
                    preferred_end,
                });
        }
    }

    Ok(Json(requests))
}

async fn list_shift_request_submissions(
    State(pool): State<SqlitePool>,
    Path(target_month): Path<String>,
) -> Result<Json<Vec<ShiftRequestSubmissionResponse>>, ShiftRequestApiError> {
    if !is_valid_month(&target_month) {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    let submissions = sqlx::query_as::<_, ShiftRequestSubmissionResponse>(
        "SELECT staff.staff_id, staff.name AS staff_name, EXISTS (SELECT 1 FROM shift_requests AS request WHERE request.staff_id = staff.staff_id AND request.target_month = ?) AS submitted FROM staff WHERE staff.role = 'staff' AND staff.status = 'active' ORDER BY staff.name, staff.staff_id",
    )
    .bind(target_month)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;

    Ok(Json(submissions))
}

async fn list_admin_shift_requests(
    State(pool): State<SqlitePool>,
    Path(target_month): Path<String>,
) -> Result<Json<Vec<AdminShiftRequestResponse>>, ShiftRequestApiError> {
    if !is_valid_month(&target_month) {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
    let requests = sqlx::query_as::<_, AdminShiftRequestBaseRow>(
        "SELECT request.request_id, request.staff_id, staff.name AS staff_name, request.target_month, request.request_date, request.preferred_start, request.preferred_end, request.note, request.priority, request.preferred_store_id, CASE WHEN staff.shift_visibility = '' THEN 'public' ELSE staff.shift_visibility END AS visibility, request.submitted_at FROM shift_requests AS request INNER JOIN staff ON staff.staff_id = request.staff_id WHERE request.target_month = ? AND staff.status = 'active' AND staff.role = 'staff' ORDER BY request.request_date, staff.name, request.request_id",
    )
    .bind(&target_month)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;

    let intervals = sqlx::query_as::<_, AdminShiftRequestIntervalRow>(
        "SELECT interval.request_id, interval.ordinal, interval.preferred_start, interval.preferred_end, interval.preferred_store_id FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id INNER JOIN staff ON staff.staff_id = request.staff_id WHERE request.target_month = ? AND staff.status = 'active' AND staff.role = 'staff' ORDER BY request.request_date, staff.name, request.request_id, interval.ordinal",
    )
    .bind(&target_month)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    let mut intervals_by_request =
        std::collections::HashMap::<String, Vec<AdminShiftRequestIntervalResponse>>::new();
    for interval in intervals {
        intervals_by_request
            .entry(interval.request_id)
            .or_default()
            .push(AdminShiftRequestIntervalResponse {
                ordinal: interval.ordinal,
                preferred_start: interval.preferred_start,
                preferred_end: interval.preferred_end,
                preferred_store_id: interval.preferred_store_id,
            });
    }

    let response = requests
        .into_iter()
        .map(|request| AdminShiftRequestResponse {
            additional_intervals: intervals_by_request
                .remove(&request.request_id)
                .unwrap_or_default(),
            request_id: request.request_id,
            staff_id: request.staff_id,
            staff_name: request.staff_name,
            target_month: request.target_month,
            request_date: request.request_date,
            preferred_start: request.preferred_start,
            preferred_end: request.preferred_end,
            note: request.note,
            priority: request.priority,
            preferred_store_id: request.preferred_store_id,
            visibility: request.visibility,
            submitted_at: request.submitted_at,
        })
        .collect();
    transaction
        .commit()
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;

    Ok(Json(response))
}

async fn list_shift_request_summary(
    State(pool): State<SqlitePool>,
    Path((store_id, target_month)): Path<(String, String)>,
) -> Result<Json<Vec<ShiftRequestVsConfirmedResponse>>, ShiftSummaryApiError> {
    if store_id.trim().is_empty() || !is_valid_month(&target_month) {
        return Err(ShiftSummaryApiError::InvalidInput);
    }
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(&store_id)
            .fetch_one(&pool)
            .await
            .map_err(|_| ShiftSummaryApiError::Database)?;
    if !store_exists {
        return Err(ShiftSummaryApiError::NotFound);
    }
    let year = target_month[..4]
        .parse::<u32>()
        .map_err(|_| ShiftSummaryApiError::InvalidInput)?;
    let month = target_month[5..7]
        .parse::<u32>()
        .map_err(|_| ShiftSummaryApiError::InvalidInput)?;
    let start_date = format!("{target_month}-01");
    let end_date = format!("{year:04}-{month:02}-{:02}", days_in_month(year, month));

    let aggregates = sqlx::query_as::<_, ShiftRequestVsConfirmedAggregate>(
        r#"
            SELECT staff.staff_id, staff.name AS staff_name,
                COALESCE(requested.requested_days, 0) AS requested_days,
                COALESCE(requested.requested_hours, 0.0) AS requested_hours,
                COALESCE(confirmed.confirmed_days, 0) AS confirmed_days,
                COALESCE(confirmed.confirmed_hours, 0.0) AS confirmed_hours
            FROM staff_store_memberships AS membership
            INNER JOIN staff ON staff.staff_id = membership.staff_id
            LEFT JOIN (
                SELECT staff_id, COUNT(DISTINCT request_id) AS requested_days,
                    ROUND(SUM(
                        ((CAST(substr(preferred_end, 1, 2) AS INTEGER) * 60 + CAST(substr(preferred_end, 4, 2) AS INTEGER)) -
                        (CAST(substr(preferred_start, 1, 2) AS INTEGER) * 60 + CAST(substr(preferred_start, 4, 2) AS INTEGER))
                        + 1440) % 1440
                    ) / 60.0, 1) AS requested_hours
                FROM (
                    SELECT staff_id, target_month, request_id, preferred_start, preferred_end
                    FROM shift_requests
                    UNION ALL
                    SELECT request.staff_id, request.target_month, request.request_id,
                        extra.preferred_start, extra.preferred_end
                    FROM shift_request_intervals AS extra
                    INNER JOIN shift_requests AS request ON request.request_id = extra.request_id
                )
                WHERE target_month = ? AND preferred_start <> '' AND preferred_end <> ''
                    AND preferred_start <> preferred_end
                GROUP BY staff_id
            ) AS requested ON requested.staff_id = staff.staff_id
            LEFT JOIN (
                SELECT staff_id, COUNT(*) AS confirmed_days,
                    ROUND(SUM(
                        ((CAST(substr(end_time, 1, 2) AS INTEGER) * 60 + CAST(substr(end_time, 4, 2) AS INTEGER)) -
                        (CAST(substr(start_time, 1, 2) AS INTEGER) * 60 + CAST(substr(start_time, 4, 2) AS INTEGER))
                        + 1440) % 1440
                    ) / 60.0, 1) AS confirmed_hours
                FROM confirmed_shifts
                WHERE store_id = ? AND shift_date >= ? AND shift_date <= ? AND status = 'confirmed'
                GROUP BY staff_id
            ) AS confirmed ON confirmed.staff_id = staff.staff_id
            WHERE membership.store_id = ? AND staff.status = 'active' AND staff.shift_visibility <> 'none'
            ORDER BY staff.name, staff.staff_id
        "#,
    )
    .bind(&target_month)
    .bind(&store_id)
    .bind(&start_date)
    .bind(&end_date)
    .bind(&store_id)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftSummaryApiError::Database)?;

    let report = aggregates
        .into_iter()
        .map(|row| {
            let day_difference = row.confirmed_days - row.requested_days;
            let hour_difference = row.confirmed_hours - row.requested_hours;
            ShiftRequestVsConfirmedResponse {
                staff_id: row.staff_id,
                staff_name: row.staff_name,
                requested_days: row.requested_days,
                requested_hours: row.requested_hours,
                confirmed_days: row.confirmed_days,
                confirmed_hours: row.confirmed_hours,
                day_difference,
                hour_difference,
                day_difference_rate: rate_difference(
                    day_difference as f64,
                    row.requested_days as f64,
                ),
                hour_difference_rate: rate_difference(hour_difference, row.requested_hours),
            }
        })
        .collect();
    Ok(Json(report))
}

fn rate_difference(difference: f64, requested: f64) -> Option<f64> {
    if requested > 0.0 {
        Some(difference / requested * 100.0)
    } else {
        None
    }
}

async fn replace_shift_requests(
    State(pool): State<SqlitePool>,
    Path((staff_id, target_month)): Path<(String, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<ReplaceShiftRequestsRequest>,
) -> Result<Json<ShiftRequestSubmitResponse>, ShiftRequestApiError> {
    replace_shift_request_month(&pool, &staff_id, &target_month, request, &actor, false).await
}

async fn proxy_replace_shift_requests(
    State(pool): State<SqlitePool>,
    Path((staff_id, target_month)): Path<(String, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<ReplaceShiftRequestsRequest>,
) -> Result<Json<ShiftRequestSubmitResponse>, ShiftRequestApiError> {
    replace_shift_request_month(&pool, &staff_id, &target_month, request, &actor, true).await
}

async fn replace_shift_request_intervals(
    State(pool): State<SqlitePool>,
    Path((staff_id, target_month)): Path<(String, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<ReplaceShiftRequestIntervalsRequest>,
) -> Result<Json<ShiftRequestSubmitResponse>, ShiftRequestApiError> {
    if !is_valid_month(&target_month) || request.entries.len() > 31 {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    let mut dates = std::collections::HashSet::with_capacity(request.entries.len());
    for entry in &request.entries {
        if !is_valid_date(&entry.date)
            || !entry.date.starts_with(&target_month)
            || entry.note.as_deref().unwrap_or("").chars().count() > 2000
            || !matches!(
                entry.priority.as_deref().unwrap_or("normal"),
                "must" | "normal" | "backup"
            )
            || !dates.insert(entry.date.as_str())
        {
            return Err(ShiftRequestApiError::InvalidInput);
        }
        let primary_start = entry.preferred_start.as_deref().unwrap_or("");
        let primary_end = entry.preferred_end.as_deref().unwrap_or("");
        if !valid_optional_time(primary_start)
            || !valid_optional_time(primary_end)
            || primary_start.is_empty() != primary_end.is_empty()
        {
            return Err(ShiftRequestApiError::InvalidInput);
        }
        let mut ranges = Vec::with_capacity(1 + entry.additional_intervals.len());
        if !primary_start.is_empty()
            && !is_day_off_request(
                primary_start,
                primary_end,
                !entry.additional_intervals.is_empty(),
            )
        {
            ranges.push(
                required_interval_minutes(primary_start, primary_end)
                    .ok_or(ShiftRequestApiError::InvalidInput)?,
            );
        }
        for interval in &entry.additional_intervals {
            ranges.push(
                required_interval_minutes(&interval.preferred_start, &interval.preferred_end)
                    .ok_or(ShiftRequestApiError::InvalidInput)?,
            );
        }
        if shift_request_intervals_overlap(&mut ranges) {
            return Err(ShiftRequestApiError::InvalidInput);
        }
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
    let target =
        sqlx::query_as::<_, (String, String)>("SELECT role, status FROM staff WHERE staff_id = ?")
            .bind(&staff_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| ShiftRequestApiError::Database)?
            .ok_or(ShiftRequestApiError::NotFound)?;
    let should_audit = actor.is_admin() && actor.staff_id() != staff_id;
    if should_audit && (target.0 != "staff" || target.1 != "active") {
        return Err(ShiftRequestApiError::NotFound);
    }

    let active_store_ids: Vec<String> = sqlx::query_scalar(
        "SELECT membership.store_id FROM staff_store_memberships AS membership INNER JOIN stores ON stores.store_id = membership.store_id WHERE membership.staff_id = ? AND stores.status = 'active' ORDER BY membership.store_id",
    )
    .bind(&staff_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    for entry in &request.entries {
        for preferred_store_id in std::iter::once(entry.preferred_store_id.as_ref())
            .chain(
                entry
                    .additional_intervals
                    .iter()
                    .map(|interval| interval.preferred_store_id.as_ref()),
            )
            .flatten()
        {
            if !active_store_ids
                .iter()
                .any(|store_id| store_id == preferred_store_id)
            {
                return Err(ShiftRequestApiError::InvalidInput);
            }
        }
    }

    let before = if should_audit {
        Some(
            shift_request_interval_audit_snapshot(&mut transaction, &staff_id, &target_month)
                .await?,
        )
    } else {
        None
    };
    sqlx::query("DELETE FROM shift_requests WHERE staff_id = ? AND target_month = ?")
        .bind(&staff_id)
        .bind(&target_month)
        .execute(&mut *transaction)
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;

    for entry in &request.entries {
        let request_id: String = sqlx::query_scalar("SELECT 'R' || lower(hex(randomblob(16)))")
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| ShiftRequestApiError::Database)?;
        let priority = entry.priority.as_deref().unwrap_or("normal");
        sqlx::query(
            "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, priority, preferred_store_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&request_id)
        .bind(&staff_id)
        .bind(&target_month)
        .bind(&entry.date)
        .bind(entry.preferred_start.as_deref().unwrap_or(""))
        .bind(entry.preferred_end.as_deref().unwrap_or(""))
        .bind(entry.note.as_deref().unwrap_or(""))
        .bind(priority)
        .bind(entry.preferred_store_id.as_deref())
        .execute(&mut *transaction)
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
        for (index, interval) in entry.additional_intervals.iter().enumerate() {
            let ordinal =
                i64::try_from(index + 1).map_err(|_| ShiftRequestApiError::InvalidInput)?;
            sqlx::query(
                "INSERT INTO shift_request_intervals (request_id, ordinal, preferred_start, preferred_end, preferred_store_id) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(&request_id)
            .bind(ordinal)
            .bind(&interval.preferred_start)
            .bind(&interval.preferred_end)
            .bind(interval.preferred_store_id.as_deref())
            .execute(&mut *transaction)
            .await
            .map_err(|_| ShiftRequestApiError::Database)?;
        }
    }

    if let Some(before) = before {
        let after =
            shift_request_interval_audit_snapshot(&mut transaction, &staff_id, &target_month)
                .await?;
        let before_json =
            serde_json::to_string(&before).map_err(|_| ShiftRequestApiError::Database)?;
        let after_json =
            serde_json::to_string(&after).map_err(|_| ShiftRequestApiError::Database)?;
        sqlx::query(
            "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'shift_request.proxy_replace', 'shift_request_month', ?, ?, ?, ?, ?)",
        )
        .bind(actor.staff_id())
        .bind(format!("{staff_id}:{target_month}"))
        .bind(&staff_id)
        .bind(&target_month)
        .bind(before_json)
        .bind(after_json)
        .execute(&mut *transaction)
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
    }

    transaction
        .commit()
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
    Ok(Json(ShiftRequestSubmitResponse {
        ok: true,
        count: request.entries.len(),
    }))
}

async fn get_staff_shift_request_month_preference(
    State(pool): State<SqlitePool>,
    Path((staff_id, target_month)): Path<(String, String)>,
) -> Result<Json<ShiftRequestMonthPreferenceResponse>, ShiftRequestApiError> {
    if !is_valid_month(&target_month) {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    ensure_shift_request_staff_exists(&pool, &staff_id).await?;
    let row = sqlx::query_as::<_, (String, String, String)>(
        "SELECT volume_preference, message, updated_at FROM shift_request_month_preferences WHERE staff_id = ? AND target_month = ?",
    )
    .bind(&staff_id)
    .bind(&target_month)
    .fetch_optional(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    let (volume_preference, message, updated_at) =
        row.unwrap_or_else(|| ("normal".to_owned(), String::new(), String::new()));
    Ok(Json(ShiftRequestMonthPreferenceResponse {
        staff_id,
        target_month,
        volume_preference,
        message,
        updated_at,
    }))
}

async fn put_staff_shift_request_month_preference(
    State(pool): State<SqlitePool>,
    Path((staff_id, target_month)): Path<(String, String)>,
    Json(request): Json<PutShiftRequestMonthPreferenceRequest>,
) -> Result<Json<ShiftRequestMonthPreferenceResponse>, ShiftRequestApiError> {
    if !is_valid_month(&target_month)
        || !matches!(
            request.volume_preference.as_str(),
            "more" | "normal" | "less"
        )
        || request.message.chars().count() > 500
    {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    ensure_shift_request_staff_exists(&pool, &staff_id).await?;
    sqlx::query(
        "INSERT INTO shift_request_month_preferences (staff_id, target_month, volume_preference, message, updated_at) VALUES (?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) ON CONFLICT(staff_id, target_month) DO UPDATE SET volume_preference = excluded.volume_preference, message = excluded.message, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')",
    )
    .bind(&staff_id)
    .bind(&target_month)
    .bind(&request.volume_preference)
    .bind(&request.message)
    .execute(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;

    let (volume_preference, message, updated_at) = sqlx::query_as::<_, (String, String, String)>(
        "SELECT volume_preference, message, updated_at FROM shift_request_month_preferences WHERE staff_id = ? AND target_month = ?",
    )
    .bind(&staff_id)
    .bind(&target_month)
    .fetch_one(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;

    Ok(Json(ShiftRequestMonthPreferenceResponse {
        staff_id,
        target_month,
        volume_preference,
        message,
        updated_at,
    }))
}

async fn list_admin_shift_request_month_preferences(
    State(pool): State<SqlitePool>,
    Path(target_month): Path<String>,
) -> Result<Json<Vec<AdminShiftRequestMonthPreferenceResponse>>, ShiftRequestApiError> {
    if !is_valid_month(&target_month) {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    let rows = sqlx::query_as::<_, AdminShiftRequestMonthPreferenceResponse>(
        "SELECT pref.staff_id, staff.name AS staff_name, pref.target_month, pref.volume_preference, pref.message, pref.updated_at FROM shift_request_month_preferences AS pref INNER JOIN staff ON staff.staff_id = pref.staff_id WHERE pref.target_month = ? AND staff.status = 'active' AND staff.role = 'staff' ORDER BY staff.name, pref.staff_id",
    )
    .bind(&target_month)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    Ok(Json(rows))
}

async fn shift_request_interval_audit_snapshot(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    staff_id: &str,
    target_month: &str,
) -> Result<Vec<serde_json::Value>, ShiftRequestApiError> {
    let requests = sqlx::query_as::<_, ShiftRequestAuditSnapshot>(
        "SELECT request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, submitted_at, preferred_store_id FROM shift_requests WHERE staff_id = ? AND target_month = ? ORDER BY request_date",
    )
    .bind(staff_id)
    .bind(target_month)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    let mut snapshot = Vec::with_capacity(requests.len());
    for request in requests {
        let intervals = sqlx::query_as::<_, ShiftRequestIntervalAuditSnapshot>(
            "SELECT ordinal, preferred_start, preferred_end, preferred_store_id FROM shift_request_intervals WHERE request_id = ? ORDER BY ordinal",
        )
        .bind(&request.request_id)
        .fetch_all(&mut **transaction)
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
        let mut request =
            serde_json::to_value(request).map_err(|_| ShiftRequestApiError::Database)?;
        request
            .as_object_mut()
            .ok_or(ShiftRequestApiError::Database)?
            .insert(
                "additionalIntervals".to_owned(),
                serde_json::json!(intervals),
            );
        snapshot.push(request);
    }
    Ok(snapshot)
}

async fn replace_shift_request_month(
    pool: &SqlitePool,
    staff_id: &str,
    target_month: &str,
    mut request: ReplaceShiftRequestsRequest,
    actor: &AuthenticatedSession,
    force_audit: bool,
) -> Result<Json<ShiftRequestSubmitResponse>, ShiftRequestApiError> {
    if !is_valid_month(target_month)
        || request.entries.len() > 31
        || request.entries.iter().any(|entry| {
            !is_valid_date(&entry.date)
                || !entry.date.starts_with(target_month)
                || !valid_optional_time(entry.preferred_start.as_deref().unwrap_or(""))
                || !valid_optional_time(entry.preferred_end.as_deref().unwrap_or(""))
                || !valid_optional_interval_duration(
                    entry.preferred_start.as_deref().unwrap_or(""),
                    entry.preferred_end.as_deref().unwrap_or(""),
                )
                || entry.note.as_deref().unwrap_or("").chars().count() > 2000
        })
    {
        return Err(ShiftRequestApiError::InvalidInput);
    }
    let mut dates = std::collections::HashSet::with_capacity(request.entries.len());
    if request
        .entries
        .iter()
        .any(|entry| !dates.insert(entry.date.clone()))
    {
        return Err(ShiftRequestApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
    let target =
        sqlx::query_as::<_, (String, String)>("SELECT role, status FROM staff WHERE staff_id = ?")
            .bind(staff_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| ShiftRequestApiError::Database)?
            .ok_or(ShiftRequestApiError::NotFound)?;
    let should_audit = force_audit || (actor.is_admin() && actor.staff_id() != staff_id);
    if should_audit && (target.0 != "staff" || target.1 != "active") {
        return Err(ShiftRequestApiError::NotFound);
    }

    let active_store_ids: Vec<String> = sqlx::query_scalar(
        "SELECT membership.store_id FROM staff_store_memberships AS membership INNER JOIN stores ON stores.store_id = membership.store_id WHERE membership.staff_id = ? AND stores.status = 'active' ORDER BY membership.store_id",
    )
    .bind(staff_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    for entry in &mut request.entries {
        if let Some(preferred_store_id) = entry.preferred_store_id.as_deref() {
            if !active_store_ids
                .iter()
                .any(|store_id| store_id == preferred_store_id)
            {
                return Err(ShiftRequestApiError::InvalidInput);
            }
        } else if active_store_ids.len() == 1 {
            entry.preferred_store_id = active_store_ids.first().cloned();
        }
    }

    let existing_requests = sqlx::query_as::<_, (String, String)>(
        "SELECT request_id, request_date FROM shift_requests WHERE staff_id = ? AND target_month = ? ORDER BY request_date",
    )
    .bind(staff_id)
    .bind(target_month)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| ShiftRequestApiError::Database)?;
    let existing_by_date = existing_requests
        .iter()
        .map(|(request_id, date)| (date.clone(), request_id.clone()))
        .collect::<std::collections::HashMap<_, _>>();

    for entry in &request.entries {
        if let Some(request_id) = existing_by_date.get(&entry.date) {
            let stored_intervals = sqlx::query_as::<_, (String, String)>(
                "SELECT preferred_start, preferred_end FROM shift_request_intervals WHERE request_id = ? ORDER BY ordinal",
            )
            .bind(request_id)
            .fetch_all(&mut *transaction)
            .await
            .map_err(|_| ShiftRequestApiError::Database)?;
            let start = entry.preferred_start.as_deref().unwrap_or("");
            let end = entry.preferred_end.as_deref().unwrap_or("");
            let mut ranges = Vec::with_capacity(stored_intervals.len() + 1);
            if !start.is_empty()
                && !end.is_empty()
                && !is_day_off_request(start, end, !stored_intervals.is_empty())
            {
                ranges.push(
                    required_interval_minutes(start, end)
                        .ok_or(ShiftRequestApiError::InvalidInput)?,
                );
            }
            for (stored_start, stored_end) in stored_intervals {
                ranges.push(
                    required_interval_minutes(&stored_start, &stored_end)
                        .ok_or(ShiftRequestApiError::InvalidInput)?,
                );
            }
            if shift_request_intervals_overlap(&mut ranges) {
                return Err(ShiftRequestApiError::InvalidInput);
            }
        }
    }

    let before = if should_audit {
        Some(shift_request_interval_audit_snapshot(&mut transaction, staff_id, target_month).await?)
    } else {
        None
    };

    for (request_id, date) in &existing_requests {
        if !dates.contains(date) {
            sqlx::query("DELETE FROM shift_requests WHERE request_id = ?")
                .bind(request_id)
                .execute(&mut *transaction)
                .await
                .map_err(|_| ShiftRequestApiError::Database)?;
        }
    }

    for entry in &request.entries {
        if let Some(request_id) = existing_by_date.get(&entry.date) {
            sqlx::query(
                "UPDATE shift_requests SET preferred_start = ?, preferred_end = ?, note = ?, preferred_store_id = ?, submitted_at = CURRENT_TIMESTAMP WHERE request_id = ?",
            )
            .bind(entry.preferred_start.as_deref().unwrap_or(""))
            .bind(entry.preferred_end.as_deref().unwrap_or(""))
            .bind(entry.note.as_deref().unwrap_or(""))
            .bind(entry.preferred_store_id.as_deref())
            .bind(request_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| ShiftRequestApiError::Database)?;
        } else {
            sqlx::query(
                "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end, note, preferred_store_id) VALUES ('R' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(staff_id)
            .bind(target_month)
            .bind(&entry.date)
            .bind(entry.preferred_start.as_deref().unwrap_or(""))
            .bind(entry.preferred_end.as_deref().unwrap_or(""))
            .bind(entry.note.as_deref().unwrap_or(""))
            .bind(entry.preferred_store_id.as_deref())
            .execute(&mut *transaction)
            .await
            .map_err(|_| ShiftRequestApiError::Database)?;
        }
    }

    if let Some(before) = before {
        let after =
            shift_request_interval_audit_snapshot(&mut transaction, staff_id, target_month).await?;
        let before_json =
            serde_json::to_string(&before).map_err(|_| ShiftRequestApiError::Database)?;
        let after_json =
            serde_json::to_string(&after).map_err(|_| ShiftRequestApiError::Database)?;
        sqlx::query(
            "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'shift_request.proxy_replace', 'shift_request_month', ?, ?, ?, ?, ?)",
        )
        .bind(actor.staff_id())
        .bind(format!("{staff_id}:{target_month}"))
        .bind(staff_id)
        .bind(target_month)
        .bind(before_json)
        .bind(after_json)
        .execute(&mut *transaction)
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
    }

    transaction
        .commit()
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
    Ok(Json(ShiftRequestSubmitResponse {
        ok: true,
        count: request.entries.len(),
    }))
}

async fn list_headcount_rules(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
) -> Result<Json<Vec<HeadcountRule>>, HeadcountRuleApiError> {
    list_store_headcount_rules(&pool, &store_id)
        .await
        .map(Json)
        .map_err(Into::into)
}

async fn save_headcount_rule(
    State(pool): State<SqlitePool>,
    Path((store_id, weekday, start_time)): Path<(String, i64, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<UpsertHeadcountRule>,
) -> Result<Json<HeadcountRule>, HeadcountRuleApiError> {
    upsert_store_headcount_rule_audited(
        &pool,
        &store_id,
        weekday,
        &start_time,
        &request,
        actor.staff_id(),
    )
    .await
    .map(Json)
    .map_err(Into::into)
}

async fn remove_headcount_rule(
    State(pool): State<SqlitePool>,
    Path((store_id, weekday, start_time)): Path<(String, i64, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Result<StatusCode, HeadcountRuleApiError> {
    delete_store_headcount_rule_audited(&pool, &store_id, weekday, &start_time, actor.staff_id())
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(Into::into)
}

async fn list_headcount_templates(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
) -> Result<Json<Vec<HeadcountTemplate>>, HeadcountRuleApiError> {
    list_store_headcount_templates(&pool, &store_id)
        .await
        .map(Json)
        .map_err(Into::into)
}

async fn create_headcount_template(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<CreateHeadcountTemplate>,
) -> Result<(StatusCode, Json<HeadcountTemplate>), HeadcountRuleApiError> {
    create_store_headcount_template_audited(&pool, &store_id, &request, actor.staff_id())
        .await
        .map(|template| (StatusCode::CREATED, Json(template)))
        .map_err(Into::into)
}

async fn remove_headcount_template(
    State(pool): State<SqlitePool>,
    Path((store_id, template_id)): Path<(String, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Result<StatusCode, HeadcountRuleApiError> {
    delete_store_headcount_template_audited(&pool, &store_id, &template_id, actor.staff_id())
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(Into::into)
}

async fn apply_headcount_template(
    State(pool): State<SqlitePool>,
    Path((store_id, template_id, target_month)): Path<(String, String, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Result<Json<AppliedHeadcountTemplate>, HeadcountRuleApiError> {
    apply_store_headcount_template_audited(
        &pool,
        &store_id,
        &template_id,
        &target_month,
        actor.staff_id(),
    )
    .await
    .map(Json)
    .map_err(Into::into)
}

async fn list_monthly_headcount_rules(
    State(pool): State<SqlitePool>,
    Path((store_id, target_month)): Path<(String, String)>,
) -> Result<Json<Vec<MonthlyHeadcountRule>>, HeadcountRuleApiError> {
    list_store_monthly_headcount_rules(&pool, &store_id, &target_month)
        .await
        .map(Json)
        .map_err(Into::into)
}

async fn list_shift_adjustment_candidates(
    State(pool): State<SqlitePool>,
    Path((store_id, target_month)): Path<(String, String)>,
) -> Result<Json<Vec<ShiftAdjustmentCandidate>>, ShiftSummaryApiError> {
    list_store_shift_adjustment_candidates(&pool, &store_id, &target_month)
        .await
        .map(Json)
        .map_err(|error| match error {
            ShiftAdjustmentError::InvalidInput => ShiftSummaryApiError::InvalidInput,
            ShiftAdjustmentError::NotFound => ShiftSummaryApiError::NotFound,
            ShiftAdjustmentError::Database(_) => ShiftSummaryApiError::Database,
        })
}

async fn list_store_shift_plan_drafts(
    State(pool): State<SqlitePool>,
    Path((store_id, target_month)): Path<(String, String)>,
) -> Result<Json<Vec<ShiftPlanDraft>>, ShiftSummaryApiError> {
    if store_id.trim().is_empty() || target_month.trim().len() != 7 {
        return Err(ShiftSummaryApiError::InvalidInput);
    }
    list_shift_plan_drafts(&pool, &store_id, &target_month)
        .await
        .map(Json)
        .map_err(|_| ShiftSummaryApiError::Database)
}

async fn get_store_shift_plan_draft(
    State(pool): State<SqlitePool>,
    Path((store_id, target_month, preset_key)): Path<(String, String, String)>,
) -> Result<Json<ShiftPlanDraft>, ShiftSummaryApiError> {
    if store_id.trim().is_empty() || target_month.trim().len() != 7 || preset_key.trim().is_empty()
    {
        return Err(ShiftSummaryApiError::InvalidInput);
    }
    let draft = get_shift_plan_draft(&pool, &store_id, &target_month, &preset_key)
        .await
        .map_err(|_| ShiftSummaryApiError::Database)?;
    match draft {
        Some(d) => Ok(Json(d)),
        None => Err(ShiftSummaryApiError::NotFound),
    }
}

async fn save_store_shift_plan_draft(
    State(pool): State<SqlitePool>,
    Path((store_id, target_month)): Path<(String, String)>,
    Json(request): Json<SaveShiftPlanDraftApiRequest>,
) -> Result<Json<ShiftPlanDraft>, ShiftSummaryApiError> {
    if store_id.trim().is_empty() || target_month.trim().len() != 7 {
        return Err(ShiftSummaryApiError::InvalidInput);
    }
    let input = SaveShiftPlanDraftInput {
        store_id: &store_id,
        target_month: &target_month,
        preset_key: &request.preset_key,
        plan_name: &request.plan_name,
        coverage_rate_percent: request.coverage_rate_percent,
        unfilled_slot_count: request.unfilled_slot_count,
        satisfaction_score: request.satisfaction_score,
        short_interval_count: request.short_interval_count,
        reason_tags: &request.reason_tags,
        summary_badge: &request.summary_badge,
        shifts: &request.shifts,
    };
    save_shift_plan_draft(&pool, &input)
        .await
        .map(Json)
        .map_err(|_| ShiftSummaryApiError::Database)
}

async fn generate_and_save_shift_plan_drafts(
    State(pool): State<SqlitePool>,
    Path((store_id, target_month)): Path<(String, String)>,
) -> Result<Json<Vec<ShiftPlanDraft>>, ShiftSummaryApiError> {
    if store_id.trim().is_empty() || !is_valid_month(&target_month) {
        return Err(ShiftSummaryApiError::InvalidInput);
    }

    let year = target_month[..4]
        .parse::<i32>()
        .map_err(|_| ShiftSummaryApiError::InvalidInput)?;
    let month = target_month[5..]
        .parse::<u32>()
        .map_err(|_| ShiftSummaryApiError::InvalidInput)?;
    let month_start = chrono::NaiveDate::from_ymd_opt(year, month, 1)
        .ok_or(ShiftSummaryApiError::InvalidInput)?;
    let next_month_start = if month == 12 {
        chrono::NaiveDate::from_ymd_opt(year + 1, 1, 1)
    } else {
        chrono::NaiveDate::from_ymd_opt(year, month + 1, 1)
    }
    .ok_or(ShiftSummaryApiError::InvalidInput)?;
    let hist_start = month_start - chrono::Duration::days(120);
    let hist_end = month_start - chrono::Duration::days(1);
    let hist_start_str = hist_start.format("%Y-%m-%d").to_string();
    let hist_end_str = hist_end.format("%Y-%m-%d").to_string();

    // 1. Load all stores for simultaneous multi-store optimization
    let store_rows = sqlx::query_as::<_, (String, String)>(
        "SELECT store_id, timezone FROM stores ORDER BY store_id",
    )
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftSummaryApiError::Database)?;

    if store_rows.is_empty() {
        return Ok(Json(Vec::new()));
    }

    // 2. Load all active staff
    let staff_rows = sqlx::query_as::<_, (String, String)>(
        "SELECT staff_id, name FROM staff WHERE status = 'active' AND shift_visibility <> 'none' ORDER BY name, staff_id",
    )
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftSummaryApiError::Database)?;

    let staff: Vec<ShiftDeviationStaff> = staff_rows
        .into_iter()
        .map(|(id, name)| ShiftDeviationStaff {
            staff_id: id,
            staff_name: name,
        })
        .collect();

    if staff.is_empty() {
        return Ok(Json(Vec::new()));
    }

    // 3. Build StoreOptimizationSpec for each store
    let mut store_specs = Vec::with_capacity(store_rows.len());
    for (s_id, s_tz) in store_rows {
        let member_staff_ids: Vec<String> =
            sqlx::query_scalar("SELECT staff_id FROM staff_store_memberships WHERE store_id = ?")
                .bind(&s_id)
                .fetch_all(&pool)
                .await
                .map_err(|_| ShiftSummaryApiError::Database)?;

        let hist_spans = load_store_historical_work_spans(
            &pool,
            &s_id,
            &hist_start_str,
            &hist_end_str,
            HistoricalSourceKind::ConfirmedShifts,
        )
        .await
        .map_err(|_| ShiftSummaryApiError::Database)?;

        let mut bands = discover_shift_time_bands(&hist_spans, 3).unwrap_or_default();
        if bands.is_empty() {
            bands = vec![
                ShiftTimeBand {
                    band_id: "early".to_string(),
                    label: "早番".to_string(),
                    start_time: "08:00".to_string(),
                    end_time: "14:00".to_string(),
                },
                ShiftTimeBand {
                    band_id: "mid".to_string(),
                    label: "中番".to_string(),
                    start_time: "10:00".to_string(),
                    end_time: "16:00".to_string(),
                },
                ShiftTimeBand {
                    band_id: "late".to_string(),
                    label: "遅番".to_string(),
                    start_time: "14:00".to_string(),
                    end_time: "20:00".to_string(),
                },
            ];
        }

        let mut requirements = list_store_monthly_headcount_rules(&pool, &s_id, &target_month)
            .await
            .map_err(|_| ShiftSummaryApiError::Database)?;

        if requirements.is_empty() {
            let mut weekday_rules = list_store_headcount_rules(&pool, &s_id)
                .await
                .map_err(|_| ShiftSummaryApiError::Database)?;
            if weekday_rules.is_empty() && !hist_spans.is_empty() {
                weekday_rules = estimate_headcount_rules_from_history(
                    &s_id,
                    &hist_spans,
                    &HeadcountEstimationConfig {
                        slot_minutes: 30,
                        percentile: 50,
                        trim_outliers_iqr: true,
                    },
                )
                .unwrap_or_default();
            }
            if !weekday_rules.is_empty() {
                use chrono::Datelike;
                let mut cur = month_start;
                while cur < next_month_start {
                    let wd = cur.weekday().num_days_from_sunday() as i64;
                    let date_str = cur.format("%Y-%m-%d").to_string();
                    for r in weekday_rules.iter().filter(|r| r.weekday == wd) {
                        requirements.push(MonthlyHeadcountRule {
                            store_id: s_id.clone(),
                            shift_date: date_str.clone(),
                            start_time: r.start_time.clone(),
                            end_time: r.end_time.clone(),
                            required_count: r.required_count,
                            source_template_id: None,
                        });
                    }
                    cur += chrono::Duration::days(1);
                }
            } else {
                // Fallback for new stores with no headcount rules and no historical shifts yet:
                // Ensure 08:00-20:00 has at least 1-2 staff (weekend 2, weekday 1) so multi-store optimizer allocates fairly
                use chrono::Datelike;
                let mut cur = month_start;
                while cur < next_month_start {
                    let wd = cur.weekday().num_days_from_sunday();
                    let req_cnt = if wd == 0 || wd == 6 { 2 } else { 1 };
                    requirements.push(MonthlyHeadcountRule {
                        store_id: s_id.clone(),
                        shift_date: cur.format("%Y-%m-%d").to_string(),
                        start_time: "08:00".to_string(),
                        end_time: "20:00".to_string(),
                        required_count: req_cnt,
                        source_template_id: None,
                    });
                    cur += chrono::Duration::days(1);
                }
            }
        }

        store_specs.push(StoreOptimizationSpec {
            store_id: s_id,
            store_timezone: if s_tz.trim().is_empty() {
                "Asia/Tokyo".to_string()
            } else {
                s_tz
            },
            time_bands: bands,
            requirements,
            member_staff_ids,
        });
    }

    // 4. Load all shift requests + split intervals across all stores
    let request_rows = sqlx::query_as::<_, (String, String, String, String, String, Option<String>, String)>(
        "SELECT request.request_id, request.staff_id, request.request_date, request.preferred_start, request.preferred_end, request.preferred_store_id, request.priority FROM shift_requests AS request INNER JOIN staff ON staff.staff_id = request.staff_id WHERE request.target_month = ? AND staff.status = 'active' ORDER BY request.request_date",
    )
    .bind(&target_month)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftSummaryApiError::Database)?;

    let interval_rows = sqlx::query_as::<_, (String, String, String, Option<String>)>(
        "SELECT interval.request_id, interval.preferred_start, interval.preferred_end, interval.preferred_store_id FROM shift_request_intervals AS interval INNER JOIN shift_requests AS request ON request.request_id = interval.request_id WHERE request.target_month = ? ORDER BY interval.request_id, interval.ordinal",
    )
    .bind(&target_month)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftSummaryApiError::Database)?;

    let mut intervals_by_req: std::collections::HashMap<
        String,
        Vec<(String, String, Option<String>)>,
    > = std::collections::HashMap::new();
    for (req_id, s, e, p_store) in interval_rows {
        intervals_by_req
            .entry(req_id)
            .or_default()
            .push((s, e, p_store));
    }

    let mut requests = Vec::new();
    let mut request_priorities = std::collections::BTreeMap::new();
    for (req_id, staff_id, request_date, p_start, p_end, p_store, priority) in request_rows {
        crate::scheduling::merge_request_priority(
            &mut request_priorities,
            (staff_id.clone(), request_date.clone()),
            &priority,
        );
        if let Some(ivs) = intervals_by_req.get(&req_id) {
            for (s, e, iv_store) in ivs {
                if s.len() != 5 || e.len() != 5 || e <= s {
                    continue;
                }
                requests.push(CandidateRequestInterval {
                    staff_id: staff_id.clone(),
                    request_date: request_date.clone(),
                    start_time: s.clone(),
                    end_time: e.clone(),
                    preferred_store_id: iv_store.as_ref().or(p_store.as_ref()).cloned(),
                });
            }
        } else if p_start.len() == 5 && p_end.len() == 5 && p_end > p_start {
            requests.push(CandidateRequestInterval {
                staff_id,
                request_date,
                start_time: p_start,
                end_time: p_end,
                preferred_store_id: p_store,
            });
        }
    }

    // 5. Load effective wage spans
    let wage_rows = sqlx::query_as::<_, (String, f64, String, Option<String>)>(
        "SELECT staff_id, CAST(hourly_wage AS REAL), effective_from, effective_to FROM wage_history ORDER BY effective_from",
    )
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftSummaryApiError::Database)?;

    let wage_spans: Vec<EffectiveWageSpan> = wage_rows
        .into_iter()
        .map(
            |(staff_id, hourly_wage, effective_from, effective_to)| EffectiveWageSpan {
                staff_id,
                hourly_wage,
                effective_from,
                effective_to,
            },
        )
        .collect();

    let pref_rows = sqlx::query_as::<_, (String, String)>(
        "SELECT staff_id, volume_preference FROM shift_request_month_preferences WHERE target_month = ?",
    )
    .bind(&target_month)
    .fetch_all(&pool)
    .await
    .map_err(|_| ShiftSummaryApiError::Database)?;
    let volume_preferences: std::collections::BTreeMap<String, String> =
        pref_rows.into_iter().collect();

    let mut settings_transaction = pool
        .begin()
        .await
        .map_err(|_| ShiftSummaryApiError::Database)?;
    let payroll_settings = read_current_payroll_settings_in_transaction(&mut settings_transaction)
        .await
        .map_err(|_| ShiftSummaryApiError::Database)?;
    settings_transaction
        .commit()
        .await
        .map_err(|_| ShiftSummaryApiError::Database)?;

    // 6. Run simultaneous multi-store optimization
    let multi_input = MultiStoreShiftPlanInput {
        target_month: target_month.clone(),
        stores: store_specs,
        staff,
        requests,
        wage_spans,
        payroll_settings,
        presets: ShiftPlanPreset::all().to_vec(),
        seed: 42,
        max_iterations_per_plan: 400,
        request_priorities,
        volume_preferences,
    };

    let generated_plans = generate_multi_store_shift_plans(&multi_input).map_err(|e| {
        eprintln!("generate_multi_store_shift_plans error: {e:?}");
        ShiftSummaryApiError::Database
    })?;

    // 7. Save drafts for ALL stores simultaneously so multi-store state stays consistent
    let mut target_store_drafts = Vec::with_capacity(generated_plans.len());
    for plan in generated_plans {
        for (s_id, draft_shifts) in &plan.shifts_by_store {
            let shifts: Vec<StaffingShift> = draft_shifts
                .iter()
                .map(|s| StaffingShift {
                    store_id: s.store_id.clone(),
                    staff_id: s.staff_id.clone(),
                    shift_date: s.shift_date.clone(),
                    start_time: s.start_time.clone(),
                    end_time: s.end_time.clone(),
                })
                .collect();

            let snap = plan.snapshots_by_store.get(s_id);
            let save_input = SaveShiftPlanDraftInput {
                store_id: s_id,
                target_month: &target_month,
                preset_key: plan.preset.id_str(),
                plan_name: &plan.plan_name,
                coverage_rate_percent: snap.and_then(|s| s.coverage_rate_percent).unwrap_or(0)
                    as i64,
                unfilled_slot_count: snap.map(|s| s.unfilled_slot_count).unwrap_or(0) as i64,
                satisfaction_score: snap.map(|s| s.satisfaction_score).unwrap_or(0) as i64,
                short_interval_count: snap.map(|s| s.short_interval_count).unwrap_or(0) as i64,
                reason_tags: snap.map(|s| s.reason_tags.as_slice()).unwrap_or(&[]),
                summary_badge: snap.map(|s| s.summary_badge.as_str()).unwrap_or(""),
                shifts: &shifts,
            };

            let saved = save_shift_plan_draft(&pool, &save_input)
                .await
                .map_err(|_| ShiftSummaryApiError::Database)?;
            if s_id == &store_id {
                target_store_drafts.push(saved);
            }
        }
    }

    Ok(Json(target_store_drafts))
}

async fn create_confirmed_shift(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path(store_id): Path<String>,
    Json(request): Json<ConfirmedShiftRequest>,
) -> Result<(StatusCode, Json<ConfirmedShiftResponse>), ConfirmedShiftApiError> {
    if store_id.trim().is_empty() || !request.is_valid() {
        return Err(ConfirmedShiftApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
    ensure_shift_membership(&mut transaction, &store_id, &request.staff_id).await?;

    let store_timezone = load_store_timezone(&mut transaction, &store_id).await?;
    let requested_interval = parse_requested_shift_interval(
        &request.date,
        &request.start_time,
        &request.end_time,
        &store_timezone,
    )?;

    let existing_shifts = load_active_confirmed_shifts(&mut transaction, &request.staff_id)
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
    for existing_shift in existing_shifts {
        let existing_interval = parse_active_shift_interval(&existing_shift)?;
        if requested_interval.overlaps(&existing_interval) {
            return Err(ConfirmedShiftApiError::Conflict);
        }
    }

    let shift = sqlx::query_as::<_, ConfirmedShiftResponse>(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SH' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?, 'confirmed', ?) RETURNING shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at",
    )
    .bind(&store_id)
    .bind(&request.staff_id)
    .bind(&request.date)
    .bind(&request.start_time)
    .bind(&request.end_time)
    .bind(actor.staff_id())
    .fetch_one(&mut *transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?;

    audit_confirmed_shift_change(
        &mut transaction,
        actor.staff_id(),
        "shift.create",
        None,
        &shift,
    )
    .await?;

    transaction
        .commit()
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
    Ok((StatusCode::CREATED, Json(shift)))
}

async fn save_monthly_confirmed_shifts(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, target_month)): Path<(String, String)>,
    Json(request): Json<SaveMonthlyConfirmedShiftsRequest>,
) -> Result<Json<Vec<ConfirmedShiftResponse>>, ConfirmedShiftApiError> {
    if store_id.trim().is_empty()
        || !is_valid_month(&target_month)
        || request.shifts.len() > 5_000
        || request.staff_ids.len() > 5_000
    {
        return Err(ConfirmedShiftApiError::InvalidInput);
    }
    let (start_date, end_date) = ConfirmedShiftFilter {
        date: None,
        month: Some(target_month.clone()),
        start_date: None,
        end_date: None,
    }
    .date_bounds()?;

    let mut slots = std::collections::HashSet::with_capacity(request.shifts.len());
    let mut shift_ids = std::collections::HashSet::with_capacity(request.shifts.len());
    let mut staff_ids = std::collections::HashSet::with_capacity(request.staff_ids.len());
    if request
        .staff_ids
        .iter()
        .any(|staff_id| staff_id.trim().is_empty() || !staff_ids.insert(staff_id.as_str()))
    {
        return Err(ConfirmedShiftApiError::InvalidInput);
    }
    for shift in &request.shifts {
        let confirmed = ConfirmedShiftRequest {
            staff_id: shift.staff_id.clone(),
            date: shift.date.clone(),
            start_time: shift.start_time.clone(),
            end_time: shift.end_time.clone(),
        };
        if !confirmed.is_valid()
            || shift.date < start_date
            || shift.date > end_date
            || !staff_ids.contains(shift.staff_id.as_str())
            || !slots.insert((shift.staff_id.as_str(), shift.date.as_str()))
            || shift
                .shift_id
                .as_deref()
                .is_some_and(|shift_id| shift_id.trim().is_empty() || !shift_ids.insert(shift_id))
        {
            return Err(ConfirmedShiftApiError::InvalidInput);
        }
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
    let store_timezone = load_store_timezone(&mut transaction, &store_id).await?;

    if let Some(base_shifts) = &request.base_shifts {
        let stored = sqlx::query_as::<_, (String, String, String, String, String)>(
            "SELECT shift_id, staff_id, shift_date, start_time, end_time FROM confirmed_shifts WHERE store_id = ? AND shift_date >= ? AND shift_date <= ? AND status = 'confirmed'",
        )
        .bind(&store_id)
        .bind(&start_date)
        .bind(&end_date)
        .fetch_all(&mut *transaction)
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
        let mut stored: Vec<_> = stored
            .into_iter()
            .filter(|shift| staff_ids.contains(shift.1.as_str()))
            .collect();
        let mut base: Vec<_> = base_shifts
            .iter()
            .map(|shift| {
                (
                    shift.shift_id.clone(),
                    shift.staff_id.clone(),
                    shift.date.clone(),
                    shift.start_time.clone(),
                    shift.end_time.clone(),
                )
            })
            .collect();
        stored.sort();
        base.sort();
        if stored != base {
            return Err(ConfirmedShiftApiError::OverlapConflict(
                "読み込み後に確定シフトが更新されています。画面を再読み込みしてから保存し直してください。"
                    .to_owned(),
            ));
        }
    }

    for staff_id in &request.staff_ids {
        ensure_shift_membership(&mut transaction, &store_id, staff_id).await?;
    }
    for shift in &request.shifts {
        if let Some(shift_id) = shift.shift_id.as_deref() {
            let belongs_to_month: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM confirmed_shifts WHERE shift_id = ? AND store_id = ? AND shift_date >= ? AND shift_date <= ?)",
            )
            .bind(shift_id)
            .bind(&store_id)
            .bind(&start_date)
            .bind(&end_date)
            .fetch_one(&mut *transaction)
            .await
            .map_err(ConfirmedShiftApiError::from_database)?;
            if !belongs_to_month {
                return Err(ConfirmedShiftApiError::NotFound);
            }
        }
    }

    let mut requested_intervals_by_staff = std::collections::HashMap::<
        &str,
        Vec<(&MonthlyConfirmedShiftEntry, ParsedShiftInterval)>,
    >::new();
    for requested_shift in &request.shifts {
        let interval = parse_requested_shift_interval(
            &requested_shift.date,
            &requested_shift.start_time,
            &requested_shift.end_time,
            &store_timezone,
        )?;
        requested_intervals_by_staff
            .entry(requested_shift.staff_id.as_str())
            .or_default()
            .push((requested_shift, interval));
    }

    let current_shifts =
        load_active_confirmed_shifts_for_staff_ids(&mut transaction, &request.staff_ids)
            .await
            .map_err(ConfirmedShiftApiError::from_database)?;
    let mut current_intervals_by_staff =
        std::collections::HashMap::<&str, Vec<(&ActiveConfirmedShift, ParsedShiftInterval)>>::new();
    for current_shift in &current_shifts {
        let replaced_by_month_save = shift_ids.contains(current_shift.shift_id.as_str())
            || (current_shift.store_id == store_id
                && current_shift.shift_date.as_str() >= start_date.as_str()
                && current_shift.shift_date.as_str() <= end_date.as_str()
                && staff_ids.contains(current_shift.staff_id.as_str()));
        if replaced_by_month_save {
            continue;
        }

        let interval = parse_active_shift_interval(current_shift)?;
        current_intervals_by_staff
            .entry(current_shift.staff_id.as_str())
            .or_default()
            .push((current_shift, interval));
    }

    for (staff_id, requested_intervals) in &requested_intervals_by_staff {
        if let Some(current_intervals) = current_intervals_by_staff.get(staff_id) {
            for (req_shift, requested_interval) in requested_intervals {
                if let Some((cur_shift, _)) = current_intervals
                    .iter()
                    .find(|(_, current_interval)| requested_interval.overlaps(current_interval))
                {
                    let staff_name: Option<String> =
                        sqlx::query_scalar("SELECT name FROM staff WHERE staff_id = ?")
                            .bind(*staff_id)
                            .fetch_optional(&mut *transaction)
                            .await
                            .unwrap_or(None);
                    let store_name: Option<String> =
                        sqlx::query_scalar("SELECT name FROM stores WHERE store_id = ?")
                            .bind(&cur_shift.store_id)
                            .fetch_optional(&mut *transaction)
                            .await
                            .unwrap_or(None);
                    let s_label = staff_name.unwrap_or_else(|| (*staff_id).to_string());
                    let st_label = store_name.unwrap_or_else(|| cur_shift.store_id.clone());
                    return Err(ConfirmedShiftApiError::OverlapConflict(format!(
                        "他店舗と勤務時間が重複しています: {} ({}) / {} {}〜{} が {} ({}) の {} {}〜{} と重複",
                        s_label,
                        staff_id,
                        req_shift.date,
                        req_shift.start_time,
                        req_shift.end_time,
                        st_label,
                        cur_shift.store_id,
                        cur_shift.shift_date,
                        cur_shift.start_time,
                        cur_shift.end_time,
                    )));
                }
            }
        }

        for (index, (req_shift, requested_interval)) in requested_intervals.iter().enumerate() {
            if let Some((other_shift, _)) = requested_intervals
                .iter()
                .skip(index + 1)
                .find(|(_, other_interval)| requested_interval.overlaps(other_interval))
            {
                let staff_name: Option<String> =
                    sqlx::query_scalar("SELECT name FROM staff WHERE staff_id = ?")
                        .bind(*staff_id)
                        .fetch_optional(&mut *transaction)
                        .await
                        .unwrap_or(None);
                let s_label = staff_name.unwrap_or_else(|| (*staff_id).to_string());
                return Err(ConfirmedShiftApiError::OverlapConflict(format!(
                    "同一スタッフの勤務時間が重複しています: {} ({}) / {} {}〜{} と {} {}〜{}",
                    s_label,
                    staff_id,
                    req_shift.date,
                    req_shift.start_time,
                    req_shift.end_time,
                    other_shift.date,
                    other_shift.start_time,
                    other_shift.end_time,
                )));
            }
        }
    }

    let active_shifts = sqlx::query_as::<_, ConfirmedShiftResponse>(
        "SELECT shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at FROM confirmed_shifts WHERE store_id = ? AND shift_date >= ? AND shift_date <= ? AND status = 'confirmed'",
    )
    .bind(&store_id)
    .bind(&start_date)
    .bind(&end_date)
    .fetch_all(&mut *transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?;
    for before in active_shifts {
        if staff_ids.contains(before.staff_id.as_str())
            && !shift_ids.contains(before.shift_id.as_str())
        {
            let after = sqlx::query_as::<_, ConfirmedShiftResponse>(
                "UPDATE confirmed_shifts SET status = 'cancelled', updated_at = CURRENT_TIMESTAMP WHERE shift_id = ? AND store_id = ? AND status = 'confirmed' RETURNING shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at",
            )
            .bind(&before.shift_id)
            .bind(&store_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(ConfirmedShiftApiError::from_database)?
            .ok_or(ConfirmedShiftApiError::NotFound)?;
            audit_confirmed_shift_change(
                &mut transaction,
                actor.staff_id(),
                "shift.cancel",
                Some(&before),
                &after,
            )
            .await?;
        }
    }

    for shift in &request.shifts {
        if let Some(shift_id) = shift.shift_id.as_deref() {
            let before = sqlx::query_as::<_, ConfirmedShiftResponse>(
                "SELECT shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at FROM confirmed_shifts WHERE shift_id = ? AND store_id = ? AND shift_date >= ? AND shift_date <= ?",
            )
            .bind(shift_id)
            .bind(&store_id)
            .bind(&start_date)
            .bind(&end_date)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(ConfirmedShiftApiError::from_database)?
            .ok_or(ConfirmedShiftApiError::NotFound)?;
            let after = sqlx::query_as::<_, ConfirmedShiftResponse>(
                "UPDATE confirmed_shifts SET staff_id = ?, shift_date = ?, start_time = ?, end_time = ?, status = 'confirmed', updated_at = CURRENT_TIMESTAMP WHERE shift_id = ? AND store_id = ? AND shift_date >= ? AND shift_date <= ? RETURNING shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at",
            )
            .bind(&shift.staff_id)
            .bind(&shift.date)
            .bind(&shift.start_time)
            .bind(&shift.end_time)
            .bind(shift_id)
            .bind(&store_id)
            .bind(&start_date)
            .bind(&end_date)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(ConfirmedShiftApiError::from_database)?
            .ok_or(ConfirmedShiftApiError::NotFound)?;
            if confirmed_shift_state_changed(&before, &after) {
                let action = if before.status == "cancelled" {
                    "shift.restore"
                } else {
                    "shift.update"
                };
                audit_confirmed_shift_change(
                    &mut transaction,
                    actor.staff_id(),
                    action,
                    Some(&before),
                    &after,
                )
                .await?;
            }
        } else {
            let before = sqlx::query_as::<_, ConfirmedShiftResponse>(
                "SELECT shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at FROM confirmed_shifts WHERE store_id = ? AND staff_id = ? AND shift_date = ?",
            )
            .bind(&store_id)
            .bind(&shift.staff_id)
            .bind(&shift.date)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(ConfirmedShiftApiError::from_database)?;
            if let Some(before) = before {
                let after = sqlx::query_as::<_, ConfirmedShiftResponse>(
                    "UPDATE confirmed_shifts SET start_time = ?, end_time = ?, status = 'confirmed', updated_at = CURRENT_TIMESTAMP WHERE shift_id = ? AND store_id = ? RETURNING shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at",
                )
                .bind(&shift.start_time)
                .bind(&shift.end_time)
                .bind(&before.shift_id)
                .bind(&store_id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(ConfirmedShiftApiError::from_database)?
                .ok_or(ConfirmedShiftApiError::NotFound)?;
                if confirmed_shift_state_changed(&before, &after) {
                    let action = if before.status == "cancelled" {
                        "shift.restore"
                    } else {
                        "shift.update"
                    };
                    audit_confirmed_shift_change(
                        &mut transaction,
                        actor.staff_id(),
                        action,
                        Some(&before),
                        &after,
                    )
                    .await?;
                }
            } else {
                let after = sqlx::query_as::<_, ConfirmedShiftResponse>(
                    "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by) VALUES ('SH' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?, 'confirmed', ?) RETURNING shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at",
                )
                .bind(&store_id)
                .bind(&shift.staff_id)
                .bind(&shift.date)
                .bind(&shift.start_time)
                .bind(&shift.end_time)
                .bind(actor.staff_id())
                .fetch_one(&mut *transaction)
                .await
                .map_err(ConfirmedShiftApiError::from_database)?;
                audit_confirmed_shift_change(
                    &mut transaction,
                    actor.staff_id(),
                    "shift.create",
                    None,
                    &after,
                )
                .await?;
            }
        }
    }

    let saved = sqlx::query_as::<_, ConfirmedShiftResponse>(
        "SELECT shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at FROM confirmed_shifts WHERE store_id = ? AND shift_date >= ? AND shift_date <= ? AND status = 'confirmed' ORDER BY shift_date, start_time, staff_id",
    )
    .bind(&store_id)
    .bind(&start_date)
    .bind(&end_date)
    .fetch_all(&mut *transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?;

    transaction
        .commit()
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
    Ok(Json(saved))
}

async fn list_confirmed_shifts(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Query(filter): Query<ConfirmedShiftFilter>,
) -> Result<Json<Vec<ConfirmedShiftListResponse>>, ConfirmedShiftApiError> {
    if store_id.trim().is_empty() {
        return Err(ConfirmedShiftApiError::InvalidInput);
    }
    let (start_date, end_date) = filter.date_bounds()?;

    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(&store_id)
            .fetch_one(&pool)
            .await
            .map_err(ConfirmedShiftApiError::from_database)?;
    if !store_exists {
        return Err(ConfirmedShiftApiError::NotFound);
    }

    if !actor.is_admin() {
        let can_view_store: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM staff_store_memberships AS membership INNER JOIN stores ON stores.store_id = membership.store_id WHERE membership.staff_id = ? AND membership.store_id = ? AND stores.status = 'active')",
        )
        .bind(actor.staff_id())
        .bind(&store_id)
        .fetch_one(&pool)
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
        if !can_view_store {
            return Err(ConfirmedShiftApiError::NotFound);
        }
    }

    let shifts = sqlx::query_as::<_, ConfirmedShiftListResponse>(
        "SELECT shift.shift_id, shift.store_id, stores.name AS store_name, shift.staff_id, staff.name AS staff_name, shift.shift_date, shift.start_time, shift.end_time, shift.status FROM confirmed_shifts AS shift INNER JOIN staff ON staff.staff_id = shift.staff_id INNER JOIN stores ON stores.store_id = shift.store_id WHERE shift.store_id = ? AND shift.status = 'confirmed' AND shift.shift_date >= ? AND shift.shift_date <= ? AND (? = 1 OR (staff.status = 'active' AND staff.shift_visibility NOT IN ('admin_only', 'none') AND EXISTS(SELECT 1 FROM staff_store_memberships AS membership WHERE membership.staff_id = shift.staff_id AND membership.store_id = shift.store_id))) ORDER BY shift.shift_date, shift.start_time, staff.name",
    )
    .bind(&store_id)
    .bind(start_date)
    .bind(end_date)
    .bind(actor.is_admin())
    .fetch_all(&pool)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?;

    Ok(Json(shifts))
}

async fn list_my_confirmed_shifts(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Query(filter): Query<MyConfirmedShiftFilter>,
) -> Result<Json<Vec<ConfirmedShiftListResponse>>, ConfirmedShiftApiError> {
    if !is_valid_month(&filter.month) {
        return Err(ConfirmedShiftApiError::InvalidInput);
    }
    let (start_date, end_date) = ConfirmedShiftFilter {
        date: None,
        month: Some(filter.month),
        start_date: None,
        end_date: None,
    }
    .date_bounds()?;
    let shifts = sqlx::query_as::<_, ConfirmedShiftListResponse>(
        "SELECT shift.shift_id, shift.store_id, stores.name AS store_name, shift.staff_id, staff.name AS staff_name, shift.shift_date, shift.start_time, shift.end_time, shift.status FROM confirmed_shifts AS shift INNER JOIN staff ON staff.staff_id = shift.staff_id INNER JOIN stores ON stores.store_id = shift.store_id WHERE shift.staff_id = ? AND shift.status = 'confirmed' AND shift.shift_date >= ? AND shift.shift_date <= ? ORDER BY shift.shift_date, shift.start_time, stores.name",
    )
    .bind(actor.staff_id())
    .bind(start_date)
    .bind(end_date)
    .fetch_all(&pool)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?;
    Ok(Json(shifts))
}

async fn update_confirmed_shift(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, shift_id)): Path<(String, String)>,
    Json(request): Json<ConfirmedShiftRequest>,
) -> Result<Json<ConfirmedShiftResponse>, ConfirmedShiftApiError> {
    if store_id.trim().is_empty() || shift_id.trim().is_empty() || !request.is_valid() {
        return Err(ConfirmedShiftApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
    ensure_shift_membership(&mut transaction, &store_id, &request.staff_id).await?;

    let before = sqlx::query_as::<_, ConfirmedShiftResponse>(
        "SELECT shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at FROM confirmed_shifts WHERE shift_id = ? AND store_id = ?",
    )
    .bind(&shift_id)
    .bind(&store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?
    .ok_or(ConfirmedShiftApiError::NotFound)?;

    let store_timezone = load_store_timezone(&mut transaction, &store_id).await?;
    let requested_interval = parse_requested_shift_interval(
        &request.date,
        &request.start_time,
        &request.end_time,
        &store_timezone,
    )?;

    let existing_shifts = load_active_confirmed_shifts(&mut transaction, &request.staff_id)
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
    for existing_shift in existing_shifts {
        if existing_shift.shift_id == shift_id {
            continue;
        }

        let existing_interval = parse_active_shift_interval(&existing_shift)?;
        if requested_interval.overlaps(&existing_interval) {
            return Err(ConfirmedShiftApiError::Conflict);
        }
    }

    let shift = sqlx::query_as::<_, ConfirmedShiftResponse>(
        "UPDATE confirmed_shifts SET staff_id = ?, shift_date = ?, start_time = ?, end_time = ?, status = 'confirmed', updated_at = CURRENT_TIMESTAMP WHERE shift_id = ? AND store_id = ? RETURNING shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at",
    )
    .bind(&request.staff_id)
    .bind(&request.date)
    .bind(&request.start_time)
    .bind(&request.end_time)
    .bind(&shift_id)
    .bind(&store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?
    .ok_or(ConfirmedShiftApiError::NotFound)?;

    if confirmed_shift_state_changed(&before, &shift) {
        let action = if before.status == "cancelled" {
            "shift.restore"
        } else {
            "shift.update"
        };
        audit_confirmed_shift_change(
            &mut transaction,
            actor.staff_id(),
            action,
            Some(&before),
            &shift,
        )
        .await?;
    }

    transaction
        .commit()
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
    Ok(Json(shift))
}

async fn cancel_confirmed_shift(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Path((store_id, shift_id)): Path<(String, String)>,
) -> Result<Json<ConfirmedShiftResponse>, ConfirmedShiftApiError> {
    if store_id.trim().is_empty() || shift_id.trim().is_empty() {
        return Err(ConfirmedShiftApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;
    let before = sqlx::query_as::<_, ConfirmedShiftResponse>(
        "SELECT shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at FROM confirmed_shifts WHERE shift_id = ? AND store_id = ?",
    )
    .bind(&shift_id)
    .bind(&store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?
    .ok_or(ConfirmedShiftApiError::NotFound)?;

    let shift = sqlx::query_as::<_, ConfirmedShiftResponse>(
        "UPDATE confirmed_shifts SET status = 'cancelled', updated_at = CURRENT_TIMESTAMP WHERE shift_id = ? AND store_id = ? RETURNING shift_id, store_id, staff_id, shift_date, start_time, end_time, status, created_by, updated_at",
    )
    .bind(&shift_id)
    .bind(&store_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?
    .ok_or(ConfirmedShiftApiError::NotFound)?;
    if confirmed_shift_state_changed(&before, &shift) {
        audit_confirmed_shift_change(
            &mut transaction,
            actor.staff_id(),
            "shift.cancel",
            Some(&before),
            &shift,
        )
        .await?;
    }

    transaction
        .commit()
        .await
        .map_err(ConfirmedShiftApiError::from_database)?;

    Ok(Json(shift))
}

async fn ensure_shift_membership(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    store_id: &str,
    staff_id: &str,
) -> Result<(), ConfirmedShiftApiError> {
    let is_member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff_store_memberships AS membership INNER JOIN stores ON stores.store_id = membership.store_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE membership.store_id = ? AND membership.staff_id = ? AND stores.status = 'active' AND staff.status = 'active')",
    )
    .bind(store_id)
    .bind(staff_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?;
    if is_member {
        Ok(())
    } else {
        Err(ConfirmedShiftApiError::NotFound)
    }
}

async fn load_store_timezone(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    store_id: &str,
) -> Result<String, ConfirmedShiftApiError> {
    sqlx::query_scalar::<_, String>(
        "SELECT timezone FROM stores WHERE store_id = ? AND status = 'active'",
    )
    .bind(store_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?
    .ok_or(ConfirmedShiftApiError::NotFound)
}

fn parse_requested_shift_interval(
    date: &str,
    start_time: &str,
    end_time: &str,
    timezone: &str,
) -> Result<ParsedShiftInterval, ConfirmedShiftApiError> {
    parse_shift_interval(date, start_time, end_time, timezone).map_err(|error| match error {
        ShiftIntervalError::InvalidTimezone => ConfirmedShiftApiError::Database,
        _ => ConfirmedShiftApiError::InvalidInput,
    })
}

fn parse_active_shift_interval(
    shift: &ActiveConfirmedShift,
) -> Result<ParsedShiftInterval, ConfirmedShiftApiError> {
    let timezone = shift
        .timezone
        .as_deref()
        .ok_or(ConfirmedShiftApiError::Database)?;
    parse_shift_interval(
        &shift.shift_date,
        &shift.start_time,
        &shift.end_time,
        timezone,
    )
    .map_err(|_| ConfirmedShiftApiError::Database)
}

#[allow(dead_code)]
async fn ensure_preferred_store_compatible(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    destination_store_id: &str,
    staff_id: &str,
    shift_date: &str,
) -> Result<(), ConfirmedShiftApiError> {
    let preferred_store_id: Option<String> = sqlx::query_scalar(
        "SELECT preferred_store_id FROM shift_requests WHERE staff_id = ? AND request_date = ? AND preferred_store_id IS NOT NULL",
    )
    .bind(staff_id)
    .bind(shift_date)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?;
    let Some(preferred_store_id) = preferred_store_id else {
        return Ok(());
    };

    let preferred_store_is_active_affiliation: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM staff_store_memberships AS membership INNER JOIN stores ON stores.store_id = membership.store_id INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE membership.staff_id = ? AND membership.store_id = ? AND stores.status = 'active' AND staff.status = 'active')",
    )
    .bind(staff_id)
    .bind(&preferred_store_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?;
    if !preferred_store_is_active_affiliation {
        return Err(ConfirmedShiftApiError::PreferredStoreUnavailable);
    }
    if preferred_store_id != destination_store_id {
        return Err(ConfirmedShiftApiError::PreferredStoreMismatch);
    }
    Ok(())
}

async fn audit_confirmed_shift_change(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    actor_staff_id: &str,
    action: &str,
    before: Option<&ConfirmedShiftResponse>,
    after: &ConfirmedShiftResponse,
) -> Result<(), ConfirmedShiftApiError> {
    let before_json = match before {
        Some(shift) => serde_json::to_string(shift),
        None => Ok("{}".to_owned()),
    }
    .map_err(|_| ConfirmedShiftApiError::Database)?;
    let after_json = serde_json::to_string(after).map_err(|_| ConfirmedShiftApiError::Database)?;
    let target_month = after
        .shift_date
        .get(..7)
        .ok_or(ConfirmedShiftApiError::Database)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_staff_id, target_store_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, ?, 'confirmed_shift', ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_staff_id)
    .bind(action)
    .bind(&after.shift_id)
    .bind(&after.staff_id)
    .bind(&after.store_id)
    .bind(target_month)
    .bind(before_json)
    .bind(after_json)
    .execute(&mut **transaction)
    .await
    .map_err(ConfirmedShiftApiError::from_database)?;
    Ok(())
}

fn confirmed_shift_state_changed(
    before: &ConfirmedShiftResponse,
    after: &ConfirmedShiftResponse,
) -> bool {
    before.store_id != after.store_id
        || before.staff_id != after.staff_id
        || before.shift_date != after.shift_date
        || before.start_time != after.start_time
        || before.end_time != after.end_time
        || before.status != after.status
}

async fn ensure_shift_request_staff_exists(
    pool: &SqlitePool,
    staff_id: &str,
) -> Result<(), ShiftRequestApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ?)")
        .bind(staff_id)
        .fetch_one(pool)
        .await
        .map_err(|_| ShiftRequestApiError::Database)?;
    if exists {
        Ok(())
    } else {
        Err(ShiftRequestApiError::NotFound)
    }
}

fn is_valid_month(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 7
        || bytes[4] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || byte.is_ascii_digit())
    {
        return false;
    }
    let year = value[..4].parse::<u32>().ok();
    let month = value[5..7].parse::<u32>().ok();
    matches!((year, month), (Some(year), Some(month)) if year > 0 && (1..=12).contains(&month))
}

fn valid_optional_time(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let bytes = value.as_bytes();
    if bytes.len() != 5
        || bytes[2] != b':'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 2 || byte.is_ascii_digit())
    {
        return false;
    }
    let hour = value[..2].parse::<u32>().ok();
    let minute = value[3..].parse::<u32>().ok();
    matches!((hour, minute), (Some(hour), Some(minute)) if hour < 24 && minute < 60)
}

fn valid_required_time(value: &str) -> bool {
    !value.is_empty() && valid_optional_time(value)
}

fn required_interval_minutes(start: &str, end: &str) -> Option<(i32, i32)> {
    if !valid_required_time(start) || !valid_required_time(end) {
        return None;
    }
    let start_minutes = start[..2].parse::<i32>().ok()? * 60 + start[3..].parse::<i32>().ok()?;
    let end_minutes = end[..2].parse::<i32>().ok()? * 60 + end[3..].parse::<i32>().ok()?;
    (start_minutes < end_minutes).then_some((start_minutes, end_minutes))
}

/// A primary range of 00:00-00:00 with no other interval records a requested day off.
fn is_day_off_request(start: &str, end: &str, has_additional_intervals: bool) -> bool {
    start == "00:00" && end == "00:00" && !has_additional_intervals
}

fn shift_request_intervals_overlap(ranges: &mut [(i32, i32)]) -> bool {
    ranges.sort_unstable_by_key(|range| range.0);
    ranges.windows(2).any(|pair| pair[0].1 > pair[1].0)
}

fn valid_optional_interval_duration(start: &str, end: &str) -> bool {
    start.is_empty() || end.is_empty() || required_interval_minutes(start, end).is_some()
}

async fn create_wage_revision(
    State(pool): State<SqlitePool>,
    Path(staff_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<CreateWageRevisionRequest>,
) -> Result<(StatusCode, Json<WageHistoryResponse>), WageApiError> {
    if !request.hourly_wage.is_finite()
        || request.hourly_wage < 0.0
        || !is_valid_date(&request.effective_from)
    {
        return Err(WageApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(WageApiError::from_database)?;
    let staff_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ?)")
            .bind(&staff_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(WageApiError::from_database)?;
    if !staff_exists {
        return Err(WageApiError::NotFound);
    }

    let same_day: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM wage_history WHERE staff_id = ? AND effective_from = ?")
            .bind(&staff_id)
            .bind(&request.effective_from)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(WageApiError::from_database)?;
    if same_day.is_some() {
        return Err(WageApiError::Conflict);
    }

    let previous_start: Option<String> = sqlx::query_scalar(
        "SELECT effective_from FROM wage_history WHERE staff_id = ? AND effective_from < ? ORDER BY effective_from DESC LIMIT 1",
    )
    .bind(&staff_id)
    .bind(&request.effective_from)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(WageApiError::from_database)?;
    let next_start: Option<String> = sqlx::query_scalar(
        "SELECT effective_from FROM wage_history WHERE staff_id = ? AND effective_from > ? ORDER BY effective_from ASC LIMIT 1",
    )
    .bind(&staff_id)
    .bind(&request.effective_from)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(WageApiError::from_database)?;

    if let Some(previous_start) = previous_start.as_deref() {
        let previous_end = day_before(&request.effective_from).ok_or(WageApiError::InvalidInput)?;
        sqlx::query(
            "UPDATE wage_history SET effective_to = ? WHERE staff_id = ? AND effective_from = ?",
        )
        .bind(previous_end)
        .bind(&staff_id)
        .bind(previous_start)
        .execute(&mut *transaction)
        .await
        .map_err(WageApiError::from_database)?;
    }
    let effective_to = match next_start {
        Some(next_start) => Some(day_before(&next_start).ok_or(WageApiError::InvalidInput)?),
        None => None,
    };

    let wage = sqlx::query_as::<_, WageHistoryResponse>(
        "INSERT INTO wage_history (wage_id, staff_id, hourly_wage, effective_from, effective_to) VALUES ('W' || lower(hex(randomblob(16))), ?, ?, ?, ?) RETURNING wage_id, staff_id, hourly_wage, effective_from, effective_to, created_by, created_at",
    )
    .bind(&staff_id)
    .bind(request.hourly_wage)
    .bind(&request.effective_from)
    .bind(effective_to)
    .fetch_one(&mut *transaction)
    .await
    .map_err(WageApiError::from_database)?;

    let mut after = serde_json::to_value(&wage).map_err(|_| WageApiError::Database)?;
    if let Some(object) = after.as_object_mut() {
        object.insert(
            "closedPreviousEffectiveFrom".to_owned(),
            previous_start.map_or(serde_json::Value::Null, serde_json::Value::String),
        );
    }
    insert_audit_event(
        &mut transaction,
        actor.staff_id(),
        "staff.wage.create",
        "wage_history",
        &wage.wage_id,
        Some(&staff_id),
        None,
        &serde_json::json!({}),
        &after,
    )
    .await
    .map_err(WageApiError::from_database)?;

    transaction
        .commit()
        .await
        .map_err(WageApiError::from_database)?;
    Ok((StatusCode::CREATED, Json(wage)))
}

async fn ensure_staff_exists(pool: &SqlitePool, staff_id: &str) -> Result<(), WageApiError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ?)")
        .bind(staff_id)
        .fetch_one(pool)
        .await
        .map_err(WageApiError::from_database)?;
    if exists {
        Ok(())
    } else {
        Err(WageApiError::NotFound)
    }
}

fn day_before(value: &str) -> Option<String> {
    if !is_valid_date(value) {
        return None;
    }
    let mut year = value[..4].parse::<u32>().ok()?;
    let mut month = value[5..7].parse::<u32>().ok()?;
    let mut day = value[8..10].parse::<u32>().ok()?;
    if day > 1 {
        day -= 1;
    } else if month > 1 {
        month -= 1;
        day = days_in_month(year, month);
    } else if year > 1 {
        year -= 1;
        month = 12;
        day = 31;
    } else {
        return None;
    }

    Some(format!("{year:04}-{month:02}-{day:02}"))
}

async fn create_staff(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<CreateStaffRequest>,
) -> Result<(StatusCode, Json<StaffResponse>), StaffApiError> {
    let shift_visibility = request.shift_visibility.as_deref().unwrap_or("");
    let transport_cost = request.transport_cost.unwrap_or(0.0);
    let transport_cost_configured = request.transport_cost.is_some();
    if request.staff_id.trim().is_empty()
        || !valid_staff_profile(
            &request.name,
            &request.role,
            &request.join_date,
            transport_cost,
            shift_visibility,
        )
    {
        return Err(StaffApiError::InvalidInput);
    }

    let email = request.email.filter(|email| !email.trim().is_empty());
    let phone = request.phone.unwrap_or_default();
    let note = request.note.unwrap_or_default();

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StaffApiError::Database)?;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, phone, status, join_date, note, transport_cost, transport_cost_configured, shift_visibility) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)",
    )
    .bind(&request.staff_id)
    .bind(&request.name)
    .bind(&email)
    .bind(&request.role)
    .bind(&phone)
    .bind(&request.join_date)
    .bind(&note)
    .bind(transport_cost)
    .bind(transport_cost_configured)
    .bind(shift_visibility)
    .execute(&mut *transaction)
    .await
    .map_err(StaffApiError::Database)?;

    let response = StaffResponse {
        staff_id: request.staff_id,
        name: request.name,
        email,
        role: request.role,
        phone,
        status: "active".to_owned(),
        join_date: request.join_date,
        note,
        transport_cost,
        transport_cost_configured,
        shift_visibility: shift_visibility.to_owned(),
    };
    let after = serde_json::to_value(&response)
        .map_err(|error| StaffApiError::Database(sqlx::Error::Protocol(error.to_string())))?;
    insert_audit_event(
        &mut transaction,
        actor.staff_id(),
        "staff.create",
        "staff",
        &response.staff_id,
        Some(&response.staff_id),
        None,
        &serde_json::json!({}),
        &after,
    )
    .await
    .map_err(StaffApiError::Database)?;
    transaction
        .commit()
        .await
        .map_err(StaffApiError::Database)?;

    Ok((StatusCode::CREATED, Json(response)))
}

async fn update_staff(
    State(pool): State<SqlitePool>,
    Path(staff_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<UpdateStaffRequest>,
) -> Result<Json<StaffResponse>, StaffApiError> {
    let shift_visibility = request.shift_visibility.as_deref().unwrap_or("");
    let transport_cost = request.transport_cost.unwrap_or(0.0);
    let transport_cost_configured = request.transport_cost.is_some();
    if !valid_staff_profile(
        &request.name,
        &request.role,
        &request.join_date,
        transport_cost,
        shift_visibility,
    ) {
        return Err(StaffApiError::InvalidInput);
    }

    let email = request.email.filter(|email| !email.trim().is_empty());
    let phone = request.phone.unwrap_or_default();
    let note = request.note.unwrap_or_default();
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StaffApiError::Database)?;
    let before = sqlx::query_as::<_, StaffResponse>(
        "SELECT staff_id, name, email, role, phone, status, join_date, note, CAST(transport_cost AS REAL) AS transport_cost, transport_cost_configured = 1 AS transport_cost_configured, shift_visibility FROM staff WHERE staff_id = ?",
    )
    .bind(&staff_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(StaffApiError::Database)?
    .ok_or(StaffApiError::NotFound)?;
    let result = sqlx::query(
        "UPDATE staff SET name = ?, email = ?, role = ?, phone = ?, join_date = ?, note = ?, transport_cost = ?, transport_cost_configured = ?, shift_visibility = ? WHERE staff_id = ? AND NOT (role = 'admin' AND status = 'active' AND ? <> 'admin' AND (SELECT count(*) FROM staff WHERE role = 'admin' AND status = 'active') <= 1)",
    )
    .bind(&request.name)
    .bind(email)
    .bind(&request.role)
    .bind(&phone)
    .bind(&request.join_date)
    .bind(&note)
    .bind(transport_cost)
    .bind(transport_cost_configured)
    .bind(shift_visibility)
    .bind(&staff_id)
    .bind(&request.role)
    .execute(&mut *transaction)
    .await
    .map_err(StaffApiError::Database)?;

    if result.rows_affected() == 0 {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ?)")
                .bind(&staff_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(StaffApiError::Database)?;
        return Err(if exists {
            StaffApiError::Conflict
        } else {
            StaffApiError::NotFound
        });
    }

    let after = sqlx::query_as::<_, StaffResponse>(
        "SELECT staff_id, name, email, role, phone, status, join_date, note, CAST(transport_cost AS REAL) AS transport_cost, transport_cost_configured = 1 AS transport_cost_configured, shift_visibility FROM staff WHERE staff_id = ?",
    )
    .bind(&staff_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StaffApiError::Database)?;
    if serde_json::to_value(&before).ok() != serde_json::to_value(&after).ok() {
        let before_json = serde_json::to_value(&before)
            .map_err(|error| StaffApiError::Database(sqlx::Error::Protocol(error.to_string())))?;
        let after_json = serde_json::to_value(&after)
            .map_err(|error| StaffApiError::Database(sqlx::Error::Protocol(error.to_string())))?;
        insert_audit_event(
            &mut transaction,
            actor.staff_id(),
            "staff.update",
            "staff",
            &staff_id,
            Some(&staff_id),
            None,
            &before_json,
            &after_json,
        )
        .await
        .map_err(StaffApiError::Database)?;

        if before.email != after.email {
            clear_google_email_bootstrap_block(&mut transaction, &staff_id)
                .await
                .map_err(|_| StaffApiError::Database(sqlx::Error::RowNotFound))?;
        }
    }
    transaction
        .commit()
        .await
        .map_err(StaffApiError::Database)?;
    Ok(Json(after))
}

async fn change_staff_status(
    State(pool): State<SqlitePool>,
    Path(staff_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<ChangeStaffStatusRequest>,
) -> Result<Json<StaffResponse>, StaffApiError> {
    if request.status != "active" && request.status != "inactive" {
        return Err(StaffApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StaffApiError::Database)?;
    let previous: Option<String> =
        sqlx::query_scalar("SELECT status FROM staff WHERE staff_id = ?")
            .bind(&staff_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(StaffApiError::Database)?;
    let previous = previous.ok_or(StaffApiError::NotFound)?;
    let result = sqlx::query(
        "UPDATE staff SET status = ? WHERE staff_id = ? AND NOT (role = 'admin' AND status = 'active' AND ? = 'inactive' AND (SELECT count(*) FROM staff WHERE role = 'admin' AND status = 'active') <= 1)",
    )
    .bind(&request.status)
    .bind(&staff_id)
    .bind(&request.status)
    .execute(&mut *transaction)
    .await
    .map_err(StaffApiError::Database)?;
    if result.rows_affected() == 0 {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM staff WHERE staff_id = ?)")
                .bind(&staff_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(StaffApiError::Database)?;
        return Err(if exists {
            StaffApiError::Conflict
        } else {
            StaffApiError::NotFound
        });
    }
    if request.status == "inactive" {
        sqlx::query("DELETE FROM sessions WHERE staff_id = ?")
            .bind(&staff_id)
            .execute(&mut *transaction)
            .await
            .map_err(StaffApiError::Database)?;
        revoke_staff_grants(&mut transaction, &staff_id)
            .await
            .map_err(StaffApiError::Database)?;
    }
    if previous != request.status {
        insert_audit_event(
            &mut transaction,
            actor.staff_id(),
            "staff.status.update",
            "staff",
            &staff_id,
            Some(&staff_id),
            None,
            &serde_json::json!({"status": previous}),
            &serde_json::json!({"status": request.status}),
        )
        .await
        .map_err(StaffApiError::Database)?;
    }
    transaction
        .commit()
        .await
        .map_err(StaffApiError::Database)?;

    fetch_staff(&pool, &staff_id).await.map(Json)
}

async fn change_staff_status_bulk(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<BulkChangeStaffStatusRequest>,
) -> Result<Json<Vec<StaffResponse>>, StaffApiError> {
    if request.staff_ids.is_empty()
        || request.staff_ids.len() > 100
        || (request.status != "active" && request.status != "inactive")
    {
        return Err(StaffApiError::InvalidInput);
    }
    let mut seen_staff_ids = std::collections::HashSet::with_capacity(request.staff_ids.len());
    if request.staff_ids.iter().any(|staff_id| {
        staff_id.trim().is_empty()
            || staff_id.chars().count() > 255
            || !seen_staff_ids.insert(staff_id.as_str())
    }) {
        return Err(StaffApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StaffApiError::Database)?;
    let mut selected_active_admin_count = 0_i64;
    let mut previous_statuses = Vec::with_capacity(request.staff_ids.len());
    for staff_id in &request.staff_ids {
        let existing = sqlx::query_as::<_, (String, String)>(
            "SELECT role, status FROM staff WHERE staff_id = ?",
        )
        .bind(staff_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(StaffApiError::Database)?
        .ok_or(StaffApiError::NotFound)?;
        if existing.0 == "admin" && existing.1 == "active" {
            selected_active_admin_count += 1;
        }
        previous_statuses.push((staff_id.clone(), existing.1));
    }

    if request.status == "inactive" {
        let active_admin_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM staff WHERE role = 'admin' AND status = 'active'",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(StaffApiError::Database)?;
        if selected_active_admin_count >= active_admin_count {
            return Err(StaffApiError::Conflict);
        }
    }

    for (staff_id, old_status) in &previous_statuses {
        sqlx::query("UPDATE staff SET status = ? WHERE staff_id = ?")
            .bind(&request.status)
            .bind(staff_id)
            .execute(&mut *transaction)
            .await
            .map_err(StaffApiError::Database)?;
        if old_status != &request.status {
            insert_audit_event(
                &mut transaction,
                actor.staff_id(),
                "staff.status.update",
                "staff",
                staff_id,
                Some(staff_id),
                None,
                &serde_json::json!({"status": old_status}),
                &serde_json::json!({"status": request.status}),
            )
            .await
            .map_err(StaffApiError::Database)?;
        }
    }
    if request.status == "inactive" {
        for staff_id in &request.staff_ids {
            sqlx::query("DELETE FROM sessions WHERE staff_id = ?")
                .bind(staff_id)
                .execute(&mut *transaction)
                .await
                .map_err(StaffApiError::Database)?;
            revoke_staff_grants(&mut transaction, staff_id)
                .await
                .map_err(StaffApiError::Database)?;
        }
    }

    let mut results = Vec::with_capacity(request.staff_ids.len());
    for staff_id in &request.staff_ids {
        results.push(
            sqlx::query_as::<_, StaffResponse>(
                "SELECT staff_id, name, email, role, phone, status, join_date, note, CAST(transport_cost AS REAL) AS transport_cost, transport_cost_configured = 1 AS transport_cost_configured, shift_visibility FROM staff WHERE staff_id = ?",
            )
            .bind(staff_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(StaffApiError::Database)?,
        );
    }
    transaction
        .commit()
        .await
        .map_err(StaffApiError::Database)?;

    Ok(Json(results))
}

async fn change_staff_role_bulk(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<BulkChangeStaffRoleRequest>,
) -> Result<Json<Vec<StaffResponse>>, StaffApiError> {
    if request.staff_ids.is_empty()
        || request.staff_ids.len() > 100
        || (request.role != "admin" && request.role != "staff")
    {
        return Err(StaffApiError::InvalidInput);
    }
    let mut seen_staff_ids = std::collections::HashSet::with_capacity(request.staff_ids.len());
    if request.staff_ids.iter().any(|staff_id| {
        staff_id.trim().is_empty()
            || staff_id.chars().count() > 255
            || !seen_staff_ids.insert(staff_id.as_str())
    }) {
        return Err(StaffApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StaffApiError::Database)?;
    let mut selected_active_admin_count = 0_i64;
    let mut previous_roles = Vec::with_capacity(request.staff_ids.len());
    for staff_id in &request.staff_ids {
        let existing = sqlx::query_as::<_, (String, String)>(
            "SELECT role, status FROM staff WHERE staff_id = ?",
        )
        .bind(staff_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(StaffApiError::Database)?
        .ok_or(StaffApiError::NotFound)?;
        if existing.1 != "active" {
            return Err(StaffApiError::InvalidInput);
        }
        if existing.0 == "admin" {
            selected_active_admin_count += 1;
        }
        previous_roles.push((staff_id.clone(), existing.0));
    }

    if request.role == "staff" {
        let active_admin_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM staff WHERE role = 'admin' AND status = 'active'",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(StaffApiError::Database)?;
        if selected_active_admin_count >= active_admin_count {
            return Err(StaffApiError::Conflict);
        }
    }

    for (staff_id, old_role) in &previous_roles {
        sqlx::query("UPDATE staff SET role = ? WHERE staff_id = ?")
            .bind(&request.role)
            .bind(staff_id)
            .execute(&mut *transaction)
            .await
            .map_err(StaffApiError::Database)?;
        if old_role != &request.role {
            insert_audit_event(
                &mut transaction,
                actor.staff_id(),
                "staff.role.update",
                "staff",
                staff_id,
                Some(staff_id),
                None,
                &serde_json::json!({"role": old_role}),
                &serde_json::json!({"role": request.role}),
            )
            .await
            .map_err(StaffApiError::Database)?;
        }
    }

    let mut results = Vec::with_capacity(request.staff_ids.len());
    for staff_id in &request.staff_ids {
        results.push(
            sqlx::query_as::<_, StaffResponse>(
                "SELECT staff_id, name, email, role, phone, status, join_date, note, CAST(transport_cost AS REAL) AS transport_cost, transport_cost_configured = 1 AS transport_cost_configured, shift_visibility FROM staff WHERE staff_id = ?",
            )
            .bind(staff_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(StaffApiError::Database)?,
        );
    }
    transaction
        .commit()
        .await
        .map_err(StaffApiError::Database)?;

    Ok(Json(results))
}

async fn fetch_staff(pool: &SqlitePool, staff_id: &str) -> Result<StaffResponse, StaffApiError> {
    sqlx::query_as::<_, StaffResponse>(
        "SELECT staff_id, name, email, role, phone, status, join_date, note, CAST(transport_cost AS REAL) AS transport_cost, transport_cost_configured = 1 AS transport_cost_configured, shift_visibility FROM staff WHERE staff_id = ?",
    )
    .bind(staff_id)
    .fetch_optional(pool)
    .await
    .map_err(StaffApiError::Database)?
    .ok_or(StaffApiError::NotFound)
}

async fn list_store_staff(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
) -> Result<Json<Vec<StaffResponse>>, MembershipApiError> {
    let store_exists: i64 = sqlx::query_scalar("SELECT count(*) FROM stores WHERE store_id = ?")
        .bind(&store_id)
        .fetch_one(&pool)
        .await
        .map_err(MembershipApiError::from_database)?;
    if store_exists == 0 {
        return Err(MembershipApiError::NotFound);
    }

    let staff = sqlx::query_as::<_, StaffResponse>(
        "SELECT staff.staff_id, staff.name, staff.email, staff.role, staff.phone, staff.status, staff.join_date, staff.note, CAST(staff.transport_cost AS REAL) AS transport_cost, staff.transport_cost_configured = 1 AS transport_cost_configured, staff.shift_visibility FROM staff_store_memberships AS membership INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE membership.store_id = ? ORDER BY staff.staff_id",
    )
    .bind(&store_id)
    .fetch_all(&pool)
    .await
    .map_err(MembershipApiError::from_database)?;

    Ok(Json(staff))
}

async fn list_shift_staff(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
) -> Result<Json<Vec<ShiftStaffResponse>>, MembershipApiError> {
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(&store_id)
            .fetch_one(&pool)
            .await
            .map_err(MembershipApiError::from_database)?;
    if !store_exists {
        return Err(MembershipApiError::NotFound);
    }

    let staff = sqlx::query_as::<_, ShiftStaffResponse>(
        "SELECT staff.staff_id, staff.name FROM staff_store_memberships AS membership INNER JOIN staff ON staff.staff_id = membership.staff_id WHERE membership.store_id = ? AND staff.status = 'active' AND staff.shift_visibility <> 'none' ORDER BY staff.name, staff.staff_id",
    )
    .bind(&store_id)
    .fetch_all(&pool)
    .await
    .map_err(MembershipApiError::from_database)?;

    Ok(Json(staff))
}

async fn list_store_shift_wages(
    State(pool): State<SqlitePool>,
    Path((store_id, date)): Path<(String, String)>,
) -> Result<Json<Vec<StoreShiftHourlyWageResponse>>, MembershipApiError> {
    if store_id.trim().is_empty() || !is_valid_date(&date) {
        return Err(MembershipApiError::InvalidInput);
    }
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(&store_id)
            .fetch_one(&pool)
            .await
            .map_err(MembershipApiError::from_database)?;
    if !store_exists {
        return Err(MembershipApiError::NotFound);
    }

    let wages = sqlx::query_as::<_, StoreShiftHourlyWageResponse>(
        r#"
            SELECT membership.store_id, staff.staff_id,
                (
                    SELECT CAST(wage.hourly_wage AS REAL)
                    FROM wage_history AS wage
                    WHERE wage.staff_id = staff.staff_id
                        AND wage.effective_from <= ?
                        AND (wage.effective_to IS NULL OR wage.effective_to >= ?)
                    ORDER BY wage.effective_from DESC
                    LIMIT 1
                ) AS hourly_wage
            FROM staff_store_memberships AS membership
            INNER JOIN staff ON staff.staff_id = membership.staff_id
            WHERE membership.store_id = ?
                AND staff.status = 'active'
                AND staff.shift_visibility <> 'none'
            ORDER BY staff.name, staff.staff_id
        "#,
    )
    .bind(&date)
    .bind(&date)
    .bind(&store_id)
    .fetch_all(&pool)
    .await
    .map_err(MembershipApiError::from_database)?;
    Ok(Json(wages))
}

async fn add_store_staff(
    State(pool): State<SqlitePool>,
    Path((store_id, staff_id)): Path<(String, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Result<StatusCode, MembershipApiError> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(MembershipApiError::from_database)?;
    let inserted = sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES (?, ?) ON CONFLICT (staff_id, store_id) DO NOTHING",
    )
    .bind(&staff_id)
    .bind(&store_id)
    .execute(&mut *transaction)
    .await
    .map_err(MembershipApiError::from_database)?
    .rows_affected() > 0;
    if inserted {
        insert_audit_event(
            &mut transaction,
            actor.staff_id(),
            "staff.membership.add",
            "staff_membership",
            &staff_id,
            Some(&staff_id),
            Some(&store_id),
            &serde_json::json!({"member": false}),
            &serde_json::json!({"member": true}),
        )
        .await
        .map_err(MembershipApiError::from_database)?;
    }
    transaction
        .commit()
        .await
        .map_err(MembershipApiError::from_database)?;

    Ok(StatusCode::NO_CONTENT)
}

async fn add_store_staff_bulk(
    State(pool): State<SqlitePool>,
    Path(store_id): Path<String>,
    Extension(actor): Extension<AuthenticatedSession>,
    Json(request): Json<BulkAddStoreStaffRequest>,
) -> Result<Json<Vec<BulkStoreMembershipResult>>, MembershipApiError> {
    if store_id.trim().is_empty()
        || store_id.chars().count() > 255
        || request.staff_ids.is_empty()
        || request.staff_ids.len() > 100
    {
        return Err(MembershipApiError::InvalidInput);
    }
    let mut seen_staff_ids = std::collections::HashSet::with_capacity(request.staff_ids.len());
    if request.staff_ids.iter().any(|staff_id| {
        staff_id.trim().is_empty()
            || staff_id.chars().count() > 255
            || !seen_staff_ids.insert(staff_id.as_str())
    }) {
        return Err(MembershipApiError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(MembershipApiError::from_database)?;
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(&store_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(MembershipApiError::from_database)?;
    if !store_exists {
        return Err(MembershipApiError::NotFound);
    }

    let mut staff_names = Vec::with_capacity(request.staff_ids.len());
    for staff_id in &request.staff_ids {
        let name = sqlx::query_scalar::<_, String>("SELECT name FROM staff WHERE staff_id = ?")
            .bind(staff_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(MembershipApiError::from_database)?
            .ok_or(MembershipApiError::NotFound)?;
        staff_names.push(name);
    }

    let mut results = Vec::with_capacity(request.staff_ids.len());
    for (staff_id, name) in request.staff_ids.iter().zip(staff_names) {
        let inserted = sqlx::query(
            "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES (?, ?) ON CONFLICT (staff_id, store_id) DO NOTHING",
        )
        .bind(staff_id)
        .bind(&store_id)
        .execute(&mut *transaction)
        .await
        .map_err(MembershipApiError::from_database)?
        .rows_affected()
            > 0;
        results.push(BulkStoreMembershipResult {
            staff_id: staff_id.clone(),
            name,
            store_id: store_id.clone(),
            already_member: !inserted,
        });
        if inserted {
            insert_audit_event(
                &mut transaction,
                actor.staff_id(),
                "staff.membership.add",
                "staff_membership",
                staff_id,
                Some(staff_id),
                Some(&store_id),
                &serde_json::json!({"member": false}),
                &serde_json::json!({"member": true}),
            )
            .await
            .map_err(MembershipApiError::from_database)?;
        }
    }
    transaction
        .commit()
        .await
        .map_err(MembershipApiError::from_database)?;

    Ok(Json(results))
}

async fn remove_store_staff(
    State(pool): State<SqlitePool>,
    Path((store_id, staff_id)): Path<(String, String)>,
    Extension(actor): Extension<AuthenticatedSession>,
) -> Result<StatusCode, MembershipApiError> {
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(MembershipApiError::from_database)?;
    let result =
        sqlx::query("DELETE FROM staff_store_memberships WHERE staff_id = ? AND store_id = ?")
            .bind(&staff_id)
            .bind(&store_id)
            .execute(&mut *transaction)
            .await
            .map_err(MembershipApiError::from_database)?;
    if result.rows_affected() == 0 {
        return Err(MembershipApiError::NotFound);
    }
    insert_audit_event(
        &mut transaction,
        actor.staff_id(),
        "staff.membership.remove",
        "staff_membership",
        &staff_id,
        Some(&staff_id),
        Some(&store_id),
        &serde_json::json!({"member": true}),
        &serde_json::json!({"member": false}),
    )
    .await
    .map_err(MembershipApiError::from_database)?;
    transaction
        .commit()
        .await
        .map_err(MembershipApiError::from_database)?;

    Ok(StatusCode::NO_CONTENT)
}

fn valid_staff_profile(
    name: &str,
    role: &str,
    join_date: &str,
    transport_cost: f64,
    shift_visibility: &str,
) -> bool {
    !name.trim().is_empty()
        && is_valid_date(join_date)
        && (role == "admin" || role == "staff")
        && transport_cost.is_finite()
        && transport_cost >= 0.0
        && matches!(shift_visibility, "" | "admin_only" | "none")
}

#[derive(Debug)]
enum MembershipApiError {
    InvalidInput,
    NotFound,
    Database,
}

impl MembershipApiError {
    fn from_database(error: sqlx::Error) -> Self {
        if error
            .as_database_error()
            .is_some_and(|database_error| database_error.is_foreign_key_violation())
        {
            Self::NotFound
        } else {
            Self::Database
        }
    }
}

impl IntoResponse for MembershipApiError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::InvalidInput => {
                (StatusCode::BAD_REQUEST, "invalid membership input").into_response()
            }
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "store, staff, or membership not found",
            )
                .into_response(),
            Self::Database => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "membership operation failed",
            )
                .into_response(),
        }
    }
}

#[derive(Debug)]
enum WageApiError {
    InvalidInput,
    NotFound,
    NoEffectiveWage,
    Conflict,
    LockedMonth,
    AmbiguousEffectiveWage,
    Database,
}

impl WageApiError {
    fn from_database(error: sqlx::Error) -> Self {
        if is_locked_payroll_database_error(&error) {
            return Self::LockedMonth;
        }
        if let Some(database_error) = error.as_database_error() {
            if database_error.is_unique_violation() {
                return Self::Conflict;
            }
            if database_error.is_foreign_key_violation() {
                return Self::NotFound;
            }
        }
        Self::Database
    }
}

impl IntoResponse for WageApiError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::InvalidInput => {
                (StatusCode::BAD_REQUEST, "invalid wage revision").into_response()
            }
            Self::NotFound => (StatusCode::NOT_FOUND, "staff not found").into_response(),
            Self::NoEffectiveWage => {
                (StatusCode::NOT_FOUND, "no wage is effective on this date").into_response()
            }
            Self::Conflict => {
                (StatusCode::CONFLICT, "wage revision already exists").into_response()
            }
            Self::LockedMonth => (StatusCode::CONFLICT, "payroll month is locked").into_response(),
            Self::AmbiguousEffectiveWage => (
                StatusCode::CONFLICT,
                "multiple wages are effective on this date",
            )
                .into_response(),
            Self::Database => {
                (StatusCode::INTERNAL_SERVER_ERROR, "wage operation failed").into_response()
            }
        }
    }
}

#[derive(Debug)]
enum ShiftRequestApiError {
    InvalidInput,
    NotFound,
    Database,
}

#[derive(Debug)]
enum ShiftSummaryApiError {
    InvalidInput,
    NotFound,
    Database,
}

#[derive(Debug)]
enum HeadcountRuleApiError {
    InvalidInput,
    NotFound,
    Overlap,
    Conflict,
    EmptyTemplate,
    Database,
}

impl From<HeadcountRuleError> for HeadcountRuleApiError {
    fn from(error: HeadcountRuleError) -> Self {
        match error {
            HeadcountRuleError::InvalidInput => Self::InvalidInput,
            HeadcountRuleError::NotFound => Self::NotFound,
            HeadcountRuleError::Overlap => Self::Overlap,
            HeadcountRuleError::Conflict => Self::Conflict,
            HeadcountRuleError::EmptyTemplate => Self::EmptyTemplate,
            HeadcountRuleError::Database(_) => Self::Database,
        }
    }
}

impl IntoResponse for HeadcountRuleApiError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::InvalidInput => {
                (StatusCode::BAD_REQUEST, "invalid headcount rule").into_response()
            }
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "store or headcount setting not found",
            )
                .into_response(),
            Self::Overlap => (
                StatusCode::CONFLICT,
                "headcount rule overlaps an existing band",
            )
                .into_response(),
            Self::Conflict => (
                StatusCode::CONFLICT,
                "headcount template name already exists for this store",
            )
                .into_response(),
            Self::EmptyTemplate => (
                StatusCode::CONFLICT,
                "no weekly headcount rules are available for this template",
            )
                .into_response(),
            Self::Database => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "headcount rule operation failed",
            )
                .into_response(),
        }
    }
}

#[derive(Debug)]
enum ConfirmedShiftApiError {
    InvalidInput,
    NotFound,
    Conflict,
    OverlapConflict(String),
    PreferredStoreMismatch,
    PreferredStoreUnavailable,
    Database,
}

impl ConfirmedShiftApiError {
    fn from_database(error: sqlx::Error) -> Self {
        if let Some(database_error) = error.as_database_error() {
            if database_error.is_unique_violation() {
                return Self::Conflict;
            }
            if database_error.is_foreign_key_violation() {
                return Self::NotFound;
            }
        }
        Self::Database
    }
}

impl IntoResponse for ConfirmedShiftApiError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::InvalidInput => {
                (StatusCode::BAD_REQUEST, "invalid confirmed shift").into_response()
            }
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "store, active staff membership, or shift not found",
            )
                .into_response(),
            Self::Conflict => (
                StatusCode::CONFLICT,
                "shift already exists for store, staff, and date",
            )
                .into_response(),
            Self::OverlapConflict(message) => (StatusCode::CONFLICT, message).into_response(),
            Self::PreferredStoreMismatch => (
                StatusCode::CONFLICT,
                "shift store does not match preferred store",
            )
                .into_response(),
            Self::PreferredStoreUnavailable => (
                StatusCode::CONFLICT,
                "preferred store is no longer an active staff affiliation",
            )
                .into_response(),
            Self::Database => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "confirmed shift operation failed",
            )
                .into_response(),
        }
    }
}

impl IntoResponse for ShiftRequestApiError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::InvalidInput => {
                (StatusCode::BAD_REQUEST, "invalid shift request").into_response()
            }
            Self::NotFound => (StatusCode::NOT_FOUND, "staff not found").into_response(),
            Self::Database => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "shift request operation failed",
            )
                .into_response(),
        }
    }
}

impl IntoResponse for ShiftSummaryApiError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::InvalidInput => {
                (StatusCode::BAD_REQUEST, "invalid shift summary scope").into_response()
            }
            Self::NotFound => (StatusCode::NOT_FOUND, "store not found").into_response(),
            Self::Database => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "shift summary unavailable",
            )
                .into_response(),
        }
    }
}

fn is_valid_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return false;
    }

    let year = value[..4].parse::<u32>().ok();
    let month = value[5..7].parse::<u32>().ok();
    let day = value[8..10].parse::<u32>().ok();
    let (Some(year), Some(month), Some(day)) = (year, month, day) else {
        return false;
    };
    if year == 0 || !(1..=12).contains(&month) {
        return false;
    }

    (1..=days_in_month(year, month)).contains(&day)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    let leap_year =
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        2 if leap_year => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[derive(Debug)]
enum StoreApiError {
    InvalidInput,
    Conflict,
    LastActiveStore,
    MutationFailed,
    NotFound,
    Database(sqlx::Error),
}

impl IntoResponse for StoreApiError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::InvalidInput => {
                (StatusCode::BAD_REQUEST, "store input is invalid").into_response()
            }
            Self::Conflict => {
                (StatusCode::CONFLICT, "storeId or store name already exists").into_response()
            }
            Self::LastActiveStore => (
                StatusCode::CONFLICT,
                "at least one store must remain active",
            )
                .into_response(),
            Self::MutationFailed => {
                (StatusCode::INTERNAL_SERVER_ERROR, "store operation failed").into_response()
            }
            Self::NotFound => (StatusCode::NOT_FOUND, "store not found").into_response(),
            Self::Database(error)
                if error
                    .as_database_error()
                    .is_some_and(|database_error| database_error.is_unique_violation()) =>
            {
                (StatusCode::CONFLICT, "storeId already exists").into_response()
            }
            Self::Database(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "store operation failed").into_response()
            }
        }
    }
}

#[derive(Debug)]
enum StaffApiError {
    InvalidInput,
    NotFound,
    Conflict,
    Database(sqlx::Error),
}

impl IntoResponse for StaffApiError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::InvalidInput => (StatusCode::BAD_REQUEST, "invalid staff fields").into_response(),
            Self::NotFound => (StatusCode::NOT_FOUND, "staff not found").into_response(),
            Self::Conflict => (
                StatusCode::CONFLICT,
                "at least one active administrator must remain",
            )
                .into_response(),
            Self::Database(error)
                if error
                    .as_database_error()
                    .is_some_and(|database_error| database_error.is_unique_violation()) =>
            {
                (StatusCode::CONFLICT, "staffId or email already exists").into_response()
            }
            Self::Database(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "staff operation failed").into_response()
            }
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SettingsAuditRecord {
    audit_id: String,
    actor_staff_id: String,
    actor_name: String,
    action: String,
    entity_type: String,
    entity_id: String,
    target_store_id: Option<String>,
    before: serde_json::Value,
    after: serde_json::Value,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SettingsAuditCursor {
    before_created_at: String,
    before_audit_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SettingsAuditPage {
    records: Vec<SettingsAuditRecord>,
    next_cursor: Option<SettingsAuditCursor>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminAuditRecord {
    audit_id: String,
    actor_staff_id: String,
    actor_name: String,
    action: String,
    entity_type: String,
    entity_id: String,
    target_staff_id: Option<String>,
    target_staff_name: Option<String>,
    target_store_id: Option<String>,
    store_name: Option<String>,
    target_month: Option<String>,
    before: serde_json::Value,
    after: serde_json::Value,
    reason: Option<String>,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminAuditPage {
    records: Vec<AdminAuditRecord>,
    next_cursor: Option<SettingsAuditCursor>,
}

#[derive(sqlx::FromRow)]
struct AdminAuditRow {
    audit_id: String,
    actor_staff_id: String,
    actor_name: String,
    action: String,
    entity_type: String,
    entity_id: String,
    target_staff_id: Option<String>,
    target_staff_name: Option<String>,
    target_store_id: Option<String>,
    store_name: Option<String>,
    target_month: Option<String>,
    before_json: String,
    after_json: String,
    reason: Option<String>,
    created_at: String,
}

#[derive(sqlx::FromRow)]
struct SettingsAuditRow {
    audit_id: String,
    actor_staff_id: String,
    actor_name: String,
    action: String,
    entity_type: String,
    entity_id: String,
    target_store_id: Option<String>,
    before_json: String,
    after_json: String,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthResponse {
    status: &'static str,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct StoreResponse {
    store_id: String,
    name: String,
    timezone: String,
    status: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminStoreClockQrResponse {
    store_id: String,
    store_name: String,
    local_date: String,
    clock_url: String,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct StaffResponse {
    staff_id: String,
    name: String,
    email: Option<String>,
    role: String,
    phone: String,
    status: String,
    join_date: String,
    note: String,
    transport_cost: f64,
    transport_cost_configured: bool,
    shift_visibility: String,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ShiftStaffResponse {
    staff_id: String,
    name: String,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct StoreShiftHourlyWageResponse {
    store_id: String,
    staff_id: String,
    hourly_wage: Option<f64>,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct WageHistoryResponse {
    wage_id: String,
    staff_id: String,
    hourly_wage: f64,
    effective_from: String,
    effective_to: Option<String>,
    created_by: String,
    created_at: String,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestResponse {
    request_id: String,
    staff_id: String,
    target_month: String,
    #[serde(rename = "date")]
    request_date: String,
    preferred_start: String,
    preferred_end: String,
    note: String,
    submitted_at: String,
    preferred_store_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ShiftRequestIntervalsBaseRow {
    request_id: String,
    staff_id: String,
    target_month: String,
    request_date: String,
    preferred_start: String,
    preferred_end: String,
    note: String,
    priority: String,
    submitted_at: String,
    preferred_store_id: Option<String>,
    preferred_store_name: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ShiftRequestIntervalDetailRow {
    request_id: String,
    ordinal: i64,
    preferred_start: String,
    preferred_end: String,
    preferred_store_id: Option<String>,
    preferred_store_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestAdditionalIntervalResponse {
    ordinal: i64,
    preferred_start: String,
    preferred_end: String,
    preferred_store_id: Option<String>,
    preferred_store_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestIntervalsResponse {
    request_id: String,
    staff_id: String,
    target_month: String,
    #[serde(rename = "date")]
    request_date: String,
    preferred_start: String,
    preferred_end: String,
    note: String,
    priority: String,
    submitted_at: String,
    preferred_store_id: Option<String>,
    preferred_store_name: Option<String>,
    additional_intervals: Vec<ShiftRequestAdditionalIntervalResponse>,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestAuditSnapshot {
    request_id: String,
    staff_id: String,
    target_month: String,
    #[serde(rename = "date")]
    request_date: String,
    preferred_start: String,
    preferred_end: String,
    note: String,
    submitted_at: String,
    preferred_store_id: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestIntervalAuditSnapshot {
    ordinal: i64,
    preferred_start: String,
    preferred_end: String,
    preferred_store_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ShiftRequestCsvRow {
    request_id: String,
    staff_id: String,
    staff_name: String,
    target_month: String,
    request_date: String,
    preferred_start: String,
    preferred_end: String,
    note: String,
    submitted_at: String,
}

#[derive(sqlx::FromRow)]
struct ConfirmedShiftCsvRow {
    shift_id: String,
    store_id: String,
    store_name: String,
    staff_id: String,
    staff_name: String,
    shift_date: String,
    start_time: String,
    end_time: String,
    status: String,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct VisibleShiftRequestResponse {
    request_id: String,
    staff_id: String,
    staff_name: String,
    target_month: String,
    #[serde(rename = "date")]
    request_date: String,
    preferred_start: String,
    preferred_end: String,
    visibility: String,
    submitted_at: String,
    #[sqlx(skip)]
    additional_intervals: Vec<VisibleShiftRequestInterval>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VisibleShiftRequestInterval {
    preferred_start: String,
    preferred_end: String,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestSubmissionResponse {
    staff_id: String,
    staff_name: String,
    submitted: bool,
}

#[derive(sqlx::FromRow)]
struct AdminShiftRequestBaseRow {
    request_id: String,
    staff_id: String,
    staff_name: String,
    target_month: String,
    request_date: String,
    preferred_start: String,
    preferred_end: String,
    note: String,
    priority: String,
    preferred_store_id: Option<String>,
    visibility: String,
    submitted_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminShiftRequestResponse {
    request_id: String,
    staff_id: String,
    staff_name: String,
    target_month: String,
    #[serde(rename = "date")]
    request_date: String,
    preferred_start: String,
    preferred_end: String,
    note: String,
    priority: String,
    preferred_store_id: Option<String>,
    visibility: String,
    submitted_at: String,
    additional_intervals: Vec<AdminShiftRequestIntervalResponse>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AdminShiftRequestIntervalResponse {
    ordinal: i64,
    preferred_start: String,
    preferred_end: String,
    preferred_store_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct AdminShiftRequestIntervalRow {
    request_id: String,
    ordinal: i64,
    preferred_start: String,
    preferred_end: String,
    preferred_store_id: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ShiftRequestVsConfirmedAggregate {
    staff_id: String,
    staff_name: String,
    requested_days: i64,
    requested_hours: f64,
    confirmed_days: i64,
    confirmed_hours: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestVsConfirmedResponse {
    staff_id: String,
    staff_name: String,
    requested_days: i64,
    requested_hours: f64,
    confirmed_days: i64,
    confirmed_hours: f64,
    day_difference: i64,
    hour_difference: f64,
    day_difference_rate: Option<f64>,
    hour_difference_rate: Option<f64>,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ConfirmedShiftResponse {
    shift_id: String,
    store_id: String,
    staff_id: String,
    #[serde(rename = "date")]
    shift_date: String,
    start_time: String,
    end_time: String,
    status: String,
    created_by: String,
    updated_at: String,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ConfirmedShiftListResponse {
    shift_id: String,
    store_id: String,
    store_name: String,
    staff_id: String,
    staff_name: String,
    #[serde(rename = "date")]
    shift_date: String,
    start_time: String,
    end_time: String,
    status: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MyConfirmedShiftFilter {
    month: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReplaceShiftRequestsRequest {
    entries: Vec<ShiftRequestEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReplaceShiftRequestIntervalsRequest {
    entries: Vec<ShiftRequestIntervalsEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestIntervalsEntry {
    date: String,
    preferred_start: Option<String>,
    preferred_end: Option<String>,
    note: Option<String>,
    #[serde(default)]
    priority: Option<String>,
    #[serde(default)]
    preferred_store_id: Option<String>,
    #[serde(default)]
    additional_intervals: Vec<ShiftRequestAdditionalIntervalInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutShiftRequestMonthPreferenceRequest {
    volume_preference: String,
    #[serde(default)]
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestMonthPreferenceResponse {
    staff_id: String,
    target_month: String,
    volume_preference: String,
    message: String,
    updated_at: String,
}

#[derive(Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct AdminShiftRequestMonthPreferenceResponse {
    staff_id: String,
    staff_name: String,
    target_month: String,
    volume_preference: String,
    message: String,
    updated_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestAdditionalIntervalInput {
    preferred_start: String,
    preferred_end: String,
    #[serde(default)]
    preferred_store_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestEntry {
    date: String,
    preferred_start: Option<String>,
    preferred_end: Option<String>,
    note: Option<String>,
    #[serde(default)]
    preferred_store_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmedShiftRequest {
    staff_id: String,
    date: String,
    start_time: String,
    end_time: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveShiftPlanDraftApiRequest {
    preset_key: String,
    plan_name: String,
    coverage_rate_percent: i64,
    unfilled_slot_count: i64,
    satisfaction_score: i64,
    short_interval_count: i64,
    reason_tags: Vec<String>,
    summary_badge: String,
    shifts: Vec<crate::scheduling::StaffingShift>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SaveMonthlyConfirmedShiftsRequest {
    staff_ids: Vec<String>,
    /// Confirmed shifts the editor loaded for `staff_ids`. When present, the save
    /// is rejected if the stored month no longer matches.
    base_shifts: Option<Vec<MonthlyConfirmedShiftBase>>,
    shifts: Vec<MonthlyConfirmedShiftEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MonthlyConfirmedShiftBase {
    shift_id: String,
    staff_id: String,
    date: String,
    start_time: String,
    end_time: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MonthlyConfirmedShiftEntry {
    shift_id: Option<String>,
    staff_id: String,
    date: String,
    start_time: String,
    end_time: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmedShiftFilter {
    date: Option<String>,
    month: Option<String>,
    start_date: Option<String>,
    end_date: Option<String>,
}

impl ConfirmedShiftFilter {
    fn date_bounds(&self) -> Result<(String, String), ConfirmedShiftApiError> {
        match (
            self.date.as_deref(),
            self.month.as_deref(),
            self.start_date.as_deref(),
            self.end_date.as_deref(),
        ) {
            (Some(date), None, None, None) if is_valid_date(date) => {
                Ok((date.to_owned(), date.to_owned()))
            }
            (None, Some(month), None, None) if is_valid_month(month) => {
                let year = month[..4]
                    .parse::<u32>()
                    .map_err(|_| ConfirmedShiftApiError::InvalidInput)?;
                let month_number = month[5..7]
                    .parse::<u32>()
                    .map_err(|_| ConfirmedShiftApiError::InvalidInput)?;
                Ok((
                    format!("{month}-01"),
                    format!(
                        "{year:04}-{month_number:02}-{:02}",
                        days_in_month(year, month_number)
                    ),
                ))
            }
            (None, None, Some(start), Some(end))
                if is_valid_date(start) && is_valid_date(end) && start <= end =>
            {
                Ok((start.to_owned(), end.to_owned()))
            }
            _ => Err(ConfirmedShiftApiError::InvalidInput),
        }
    }
}

impl ConfirmedShiftRequest {
    fn is_valid(&self) -> bool {
        !self.staff_id.trim().is_empty()
            && is_valid_date(&self.date)
            && valid_required_time(&self.start_time)
            && valid_required_time(&self.end_time)
            && self.start_time != self.end_time
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShiftRequestSubmitResponse {
    ok: bool,
    count: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateStoreRequest {
    store_id: String,
    name: String,
    timezone: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateStoreRequest {
    name: String,
    timezone: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateStoreNameRequest {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateStoreTimezoneRequest {
    timezone: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateStoreCalendarSettingRequest {
    calendar_id: String,
}

#[derive(Deserialize)]
struct ChangeStoreStatusRequest {
    status: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateStaffRequest {
    staff_id: String,
    name: String,
    email: Option<String>,
    role: String,
    join_date: String,
    phone: Option<String>,
    note: Option<String>,
    transport_cost: Option<f64>,
    shift_visibility: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateStaffRequest {
    name: String,
    email: Option<String>,
    role: String,
    join_date: String,
    phone: Option<String>,
    note: Option<String>,
    transport_cost: Option<f64>,
    shift_visibility: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BulkChangeStaffStatusRequest {
    staff_ids: Vec<String>,
    status: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BulkChangeStaffRoleRequest {
    staff_ids: Vec<String>,
    role: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BulkAddStoreStaffRequest {
    staff_ids: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BulkStoreMembershipResult {
    staff_id: String,
    name: String,
    store_id: String,
    already_member: bool,
}

#[derive(Deserialize)]
struct ChangeStaffStatusRequest {
    status: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateWageRevisionRequest {
    hourly_wage: f64,
    effective_from: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CalculatePayrollRequest {
    settings: PayrollSettingsRequest,
    shift: ShiftPayRequest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PayrollSettingsRequest {
    auto_break_enabled: AutoBreakSettingRequest,
    break_rule_1_threshold_hours: f64,
    break_rule_1_minutes: f64,
    break_rule_2_threshold_hours: f64,
    break_rule_2_minutes: f64,
    night_shift_start_minute: i64,
    night_shift_end_minute: i64,
    night_shift_rate: f64,
    overtime_rate: f64,
}

#[derive(Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
enum AutoBreakSettingRequest {
    Missing,
    Boolean(bool),
    Text(String),
}

impl From<AutoBreakSettingRequest> for AutoBreakSetting {
    fn from(value: AutoBreakSettingRequest) -> Self {
        match value {
            AutoBreakSettingRequest::Missing => Self::Missing,
            AutoBreakSettingRequest::Boolean(enabled) => Self::Boolean(enabled),
            AutoBreakSettingRequest::Text(text) => Self::Text(text),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShiftPayRequest {
    staff_id: String,
    work_date: String,
    start_minute: i64,
    end_minute: i64,
    break_minutes: f64,
    overtime_minutes_override: Option<f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PayrollResponse {
    worked_minutes: f64,
    night_minutes: f64,
    overtime_minutes: f64,
    base_pay: i64,
    night_pay: i64,
    overtime_pay: i64,
    total_pay: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccessLogEntry {
    id: i64,
    created_at: String,
    client_ip: String,
    staff_id: Option<String>,
    staff_name: Option<String>,
    method: String,
    path: String,
    status_code: i64,
    duration_ms: i64,
    error_summary: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccessLogsQuery {
    before_id: Option<i64>,
    errors_only: Option<bool>,
    login_only: Option<bool>,
    staff_id: Option<String>,
    path: Option<String>,
    date_from: Option<String>,
    date_to: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccessLogsResponse {
    entries: Vec<AccessLogEntry>,
    has_more: bool,
}

async fn list_access_logs(
    State(pool): State<SqlitePool>,
    Extension(actor): Extension<AuthenticatedSession>,
    axum::extract::Query(query): axum::extract::Query<AccessLogsQuery>,
) -> Result<Json<AccessLogsResponse>, StatusCode> {
    if !actor.is_admin() {
        return Err(StatusCode::FORBIDDEN);
    }

    let mut qb: sqlx::QueryBuilder<sqlx::Sqlite> = sqlx::QueryBuilder::new(
        "SELECT a.id, a.created_at, a.client_ip, a.staff_id, s.name, a.method, a.path, a.status_code, a.duration_ms, a.error_summary \
         FROM access_logs AS a LEFT JOIN staff AS s ON s.staff_id = a.staff_id WHERE 1=1",
    );

    if let Some(before_id) = query.before_id.filter(|&id| id > 0) {
        qb.push(" AND a.id < ");
        qb.push_bind(before_id);
    }
    if query.errors_only.unwrap_or(false) {
        qb.push(" AND (a.status_code >= 400 OR a.error_summary IS NOT NULL)");
    }
    if query.login_only.unwrap_or(false) {
        qb.push(" AND a.path IN ('/api/auth/passcode/login', '/api/auth/google/callback')");
    }
    if let Some(staff_id) = query
        .staff_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        qb.push(" AND a.staff_id = ");
        qb.push_bind(staff_id.to_owned());
    }
    if let Some(path) = query
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        qb.push(" AND instr(a.path, ");
        qb.push_bind(path.to_owned());
        qb.push(") > 0");
    }
    if let Some(date_from) = query
        .date_from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        qb.push(" AND datetime(a.created_at, '+9 hours') >= ");
        qb.push_bind(format!("{date_from} 00:00:00"));
    }
    if let Some(date_to) = query
        .date_to
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        qb.push(" AND datetime(a.created_at, '+9 hours') <= ");
        qb.push_bind(format!("{date_to} 23:59:59"));
    }

    qb.push(" ORDER BY a.id DESC LIMIT 201");

    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        i64,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        String,
        i64,
        i64,
        Option<String>,
    )> = qb
        .build_query_as()
        .fetch_all(&pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let has_more = rows.len() > 200;
    let entries = rows
        .into_iter()
        .take(200)
        .map(
            |(
                id,
                created_at,
                client_ip,
                staff_id,
                staff_name,
                method,
                path,
                status_code,
                duration_ms,
                error_summary,
            )| {
                AccessLogEntry {
                    id,
                    created_at,
                    client_ip,
                    staff_id,
                    staff_name,
                    method,
                    path,
                    status_code,
                    duration_ms,
                    error_summary,
                }
            },
        )
        .collect();
    Ok(Json(AccessLogsResponse { entries, has_more }))
}

const MAX_PENDING_ACCESS_LOGS: usize = 256;

/// Failure reason for a response whose status alone does not show that it failed.
/// Only fixed text is accepted, so request data and credentials cannot reach the log.
#[derive(Clone, Copy)]
struct AccessLogNote(&'static str);

fn with_access_log_note(mut response: Response, note: &'static str) -> Response {
    response.extensions_mut().insert(AccessLogNote(note));
    response
}

/// Serialises access log writes so they never occupy more than one pooled connection.
#[derive(Clone)]
struct AccessLogQueue {
    pending: Arc<tokio::sync::Semaphore>,
    writer: Arc<tokio::sync::Semaphore>,
}

impl Default for AccessLogQueue {
    fn default() -> Self {
        Self {
            pending: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_ACCESS_LOGS)),
            writer: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}

static LAST_ACCESS_LOG_PURGE_EPOCH: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(0);

fn session_token_from_set_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| {
            let pair = raw.split(';').next()?.trim();
            let (name, val) = pair.split_once('=')?;
            (name == "pallog_session" && !val.is_empty()).then(|| val.to_owned())
        })
}

async fn access_log_middleware(
    State((pool, proxy_config, access_log_queue)): State<(
        SqlitePool,
        crate::network::TrustedProxyConfig,
        AccessLogQueue,
    )>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    if matches!(
        path.as_str(),
        "/readyz"
            | "/healthz"
            | "/admin-shell.css"
            | "/admin-shell.js"
            | "/qr-code.js"
            | "/migration-sheets.js"
            | "/favicon.ico"
    ) {
        return next.run(request).await;
    }

    let method = request.method().as_str().to_owned();
    let peer = request
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0);
    let client_ip = peer
        .map(|p| proxy_config.client_ip(p, request.headers()).to_string())
        .unwrap_or_else(|| "unknown".to_owned());

    let session_token = cookie_value(request.headers(), "pallog_session").map(str::to_owned);
    let mut staff_id = if let Some(token) = session_token {
        authenticated_session(&pool, &token)
            .await
            .ok()
            .map(|s| s.staff_id().to_owned())
    } else {
        None
    };

    let started = std::time::Instant::now();
    let mut response = next.run(request).await;
    let status = response.status();
    let status_code = i64::from(status.as_u16());
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);

    let mut error_summary: Option<String> = None;
    if status.is_client_error() || status.is_server_error() {
        let is_text_or_json = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/plain") || ct.starts_with("application/json"));
        if is_text_or_json {
            let (parts, body) = response.into_parts();
            match axum::body::to_bytes(body, 16 * 1024).await {
                Ok(bytes) => {
                    let raw = String::from_utf8_lossy(&bytes);
                    let sanitized: String = raw
                        .chars()
                        .map(|c| if c.is_control() { ' ' } else { c })
                        .collect::<String>()
                        .trim()
                        .chars()
                        .take(200)
                        .collect();
                    if !sanitized.is_empty() {
                        error_summary = Some(sanitized);
                    }
                    response = Response::from_parts(parts, axum::body::Body::from(bytes));
                }
                Err(_) => {
                    response = Response::from_parts(parts, axum::body::Body::empty());
                }
            }
        }
    }

    if let Some(AccessLogNote(note)) = response.extensions().get::<AccessLogNote>() {
        error_summary = Some((*note).to_owned());
    }

    let set_cookie_token = if staff_id.is_none() {
        session_token_from_set_cookie(response.headers())
    } else {
        None
    };
    let safe_path: String = path.chars().take(512).collect();

    tokio::spawn(async move {
        // Waiting writers hold no database connection; only the permit holder does.
        let Ok(_slot) = access_log_queue.pending.try_acquire() else {
            eprintln!("pallog: access log queue is full; dropping one entry");
            return;
        };
        let Ok(_writer) = access_log_queue.writer.acquire().await else {
            return;
        };
        if staff_id.is_none()
            && let Some(token) = set_cookie_token
        {
            staff_id = authenticated_session(&pool, &token)
                .await
                .ok()
                .map(|s| s.staff_id().to_owned());
        }

        let _ = sqlx::query(
            "INSERT INTO access_logs (client_ip, staff_id, method, path, status_code, duration_ms, error_summary) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&client_ip)
        .bind(staff_id.as_deref())
        .bind(&method)
        .bind(&safe_path)
        .bind(status_code)
        .bind(duration_ms)
        .bind(error_summary.as_deref())
        .execute(&pool)
        .await;

        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let last_purge = LAST_ACCESS_LOG_PURGE_EPOCH.load(std::sync::atomic::Ordering::Relaxed);
        if now_epoch - last_purge >= 3600
            && LAST_ACCESS_LOG_PURGE_EPOCH
                .compare_exchange(
                    last_purge,
                    now_epoch,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
        {
            let _ = sqlx::query(
                "DELETE FROM access_logs WHERE created_at < datetime('now', '-180 days')",
            )
            .execute(&pool)
            .await;
        }
    });

    response
}

#[cfg(test)]
mod authentication_cookie_tests {
    use super::{NewSession, session_cookie_values};

    #[test]
    fn session_cookies_use_secure_http_only_and_same_site_attributes() {
        let session = NewSession {
            staff_id: "U1".to_owned(),
            role: "staff".to_owned(),
            session_token: "a".repeat(64),
            csrf_token: "b".repeat(64),
        };
        let [session_cookie, csrf_cookie] = session_cookie_values(&session);

        assert!(session_cookie.starts_with("pallog_session="));
        assert!(session_cookie.contains("HttpOnly; Secure; SameSite=Lax"));
        assert!(session_cookie.contains("Max-Age=43200"));
        assert!(csrf_cookie.starts_with("pallog_csrf="));
        assert!(csrf_cookie.contains("Secure; SameSite=Lax"));
        assert!(!csrf_cookie.contains("HttpOnly"));
        assert!(csrf_cookie.contains("Max-Age=43200"));
    }
}
