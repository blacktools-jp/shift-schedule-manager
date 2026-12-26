use std::collections::{HashMap, HashSet};

use chrono::{DateTime, FixedOffset, NaiveDate};
use chrono_tz::Tz;
use csv::{ReaderBuilder, StringRecord};
use serde::Serialize;
use sqlx::SqlitePool;

use crate::global_settings::{
    AttendanceSelfEditWindowSettings, GoogleLoginSettings, PasscodeLoginSettings,
};
use crate::payroll::{PayrollBreakSettings, PayrollNightSettings, PayrollOvertimeSettings};
use crate::shift_interval::{ShiftIntervalError, parse_shift_interval};

const LEGACY_STAFF_HEADERS: [&str; 8] = [
    "StaffId", "Name", "Email", "Role", "Phone", "Status", "JoinDate", "Note",
];
const EXTENDED_STAFF_HEADERS: [&str; 10] = [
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
];
const STORE_HEADERS: [&str; 4] = ["店舗ID", "店舗名", "タイムゾーン", "状態"];
const STORE_SETTINGS_HEADERS: [&str; 3] = ["StoreId", "Key", "Value"];
const GLOBAL_SETTINGS_HEADERS: [&str; 2] = ["Key", "Value"];
const SHIFT_REQUEST_HEADERS: [&str; 8] = [
    "RequestId",
    "StaffId",
    "TargetMonth",
    "Date",
    "PreferredStart",
    "PreferredEnd",
    "Note",
    "SubmittedAt",
];
const CONFIRMED_SHIFT_HEADERS: [&str; 6] = [
    "StoreId",
    "StaffId",
    "Date",
    "StartTime",
    "EndTime",
    "Status",
];
const ATTENDANCE_HEADERS: [&str; 27] = [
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
];
const PAYROLL_SUMMARY_HEADERS: [&str; 11] = [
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
];
const STORE_EXPENSE_HEADERS: [&str; 8] = [
    "SourceExpenseId",
    "StoreId",
    "TargetMonth",
    "Label",
    "Amount",
    "Note",
    "CreatedByEmail",
    "CreatedAt",
];
const WAGE_HISTORY_HEADERS: [&str; 7] = [
    "WageId",
    "StaffId",
    "HourlyWage",
    "EffectiveFrom",
    "EffectiveTo",
    "CreatedBy",
    "CreatedAt",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StaffCsvSchema {
    Legacy,
    Extended,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StaffCsvRowStatus {
    Valid,
    Duplicate,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StaffCsvRowErrorCode {
    EmptyRow,
    InvalidColumnCount,
    BlankStaffId,
    BlankName,
    InvalidRole,
    InvalidStatus,
    InvalidJoinDate,
    InvalidTransportCost,
    InvalidShiftVisibility,
    DuplicateStaffId,
    DuplicateEmail,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StaffCsvRowReport {
    pub line_number: u64,
    pub status: StaffCsvRowStatus,
    pub errors: Vec<StaffCsvRowErrorCode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StaffCsvDryRunReport {
    pub schema: StaffCsvSchema,
    pub total_rows: usize,
    pub valid_count: usize,
    pub duplicate_count: usize,
    pub invalid_count: usize,
    pub rows: Vec<StaffCsvRowReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StaffCsvHeaderError {
    UnknownColumn(String),
    DuplicateColumn(String),
    MissingColumn(String),
    UnsupportedOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StaffCsvDryRunError {
    EmptyFile,
    Header {
        line_number: u64,
        error: StaffCsvHeaderError,
    },
    MalformedCsv {
        line_number: u64,
    },
    Database,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreCsvRowStatus {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreCsvRowErrorCode {
    EmptyRow,
    InvalidColumnCount,
    BlankStoreId,
    InvalidStoreId,
    BlankStoreName,
    InvalidStoreName,
    InvalidStoreTimezone,
    InvalidStoreStatus,
    DuplicateStoreId,
    DuplicateStoreName,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreCsvRowReport {
    pub line_number: u64,
    pub status: StoreCsvRowStatus,
    pub errors: Vec<StoreCsvRowErrorCode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreCsvDryRunReport {
    pub total_rows: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub rows: Vec<StoreCsvRowReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreCsvHeaderError {
    UnknownColumn(String),
    DuplicateColumn(String),
    MissingColumn(String),
    UnsupportedOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreCsvDryRunError {
    EmptyFile,
    Header {
        line_number: u64,
        error: StoreCsvHeaderError,
    },
    MalformedCsv {
        line_number: u64,
    },
    Database,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsCsvScope {
    Store,
    Global,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsCsvRowStatus {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsCsvRowErrorCode {
    EmptyRow,
    InvalidColumnCount,
    BlankStoreId,
    InvalidStoreId,
    UnknownStore,
    BlankSettingKey,
    UnknownSettingKey,
    BlankSettingValue,
    InvalidTimezone,
    InvalidSettingValue,
    DuplicateSettingKey,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsCsvRowReport {
    pub line_number: u64,
    pub status: SettingsCsvRowStatus,
    pub errors: Vec<SettingsCsvRowErrorCode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsCsvDryRunReport {
    pub scope: SettingsCsvScope,
    pub total_rows: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub rows: Vec<SettingsCsvRowReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SettingsCsvHeaderError {
    UnknownColumn(String),
    DuplicateColumn(String),
    MissingColumn(String),
    UnsupportedOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SettingsCsvDryRunError {
    EmptyFile,
    Header {
        line_number: u64,
        error: SettingsCsvHeaderError,
    },
    MalformedCsv {
        line_number: u64,
    },
    Database,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShiftRequestCsvRowStatus {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShiftRequestCsvRowErrorCode {
    EmptyRow,
    InvalidColumnCount,
    BlankRequestId,
    UnknownStaff,
    InvalidTargetMonth,
    InvalidRequestDate,
    RequestDateOutsideTargetMonth,
    InvalidPreferredStart,
    InvalidPreferredEnd,
    BlankSubmittedAt,
    DuplicateRequestId,
    DuplicateStaffDate,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShiftRequestCsvRowReport {
    pub line_number: u64,
    pub status: ShiftRequestCsvRowStatus,
    pub errors: Vec<ShiftRequestCsvRowErrorCode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShiftRequestCsvDryRunReport {
    pub total_rows: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub rows: Vec<ShiftRequestCsvRowReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShiftRequestCsvHeaderError {
    UnknownColumn(String),
    DuplicateColumn(String),
    MissingColumn(String),
    UnsupportedOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ShiftRequestCsvDryRunError {
    EmptyFile,
    Header {
        line_number: u64,
        error: ShiftRequestCsvHeaderError,
    },
    MalformedCsv {
        line_number: u64,
    },
    Database,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmedShiftCsvRowStatus {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmedShiftCsvRowErrorCode {
    EmptyRow,
    InvalidColumnCount,
    BlankStoreId,
    UnknownStore,
    BlankStaffId,
    UnknownStaff,
    MissingMembership,
    InvalidDate,
    InvalidStartTime,
    InvalidEndTime,
    InvalidStatus,
    DuplicateStoreStaffDate,
    ZeroLengthShift,
    InvalidLocalInterval,
    OverlappingStaffShift,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmedShiftCsvRowReport {
    pub line_number: u64,
    pub status: ConfirmedShiftCsvRowStatus,
    pub errors: Vec<ConfirmedShiftCsvRowErrorCode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmedShiftCsvDryRunReport {
    pub total_rows: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub rows: Vec<ConfirmedShiftCsvRowReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfirmedShiftCsvHeaderError {
    UnknownColumn(String),
    DuplicateColumn(String),
    MissingColumn(String),
    UnsupportedOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfirmedShiftCsvDryRunError {
    EmptyFile,
    Header {
        line_number: u64,
        error: ConfirmedShiftCsvHeaderError,
    },
    MalformedCsv {
        line_number: u64,
    },
    Database,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttendanceCsvRowStatus {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttendanceCsvRowErrorCode {
    EmptyRow,
    InvalidColumnCount,
    BlankSourceLogId,
    DuplicateSourceLogId,
    BlankStoreId,
    UnknownStore,
    InvalidStoreTimezone,
    BlankStaffId,
    UnknownStaff,
    InvalidLocalDate,
    InvalidTargetMonth,
    TargetMonthMismatch,
    InvalidClockInAt,
    ClockInDateMismatch,
    InvalidClockOutAt,
    ClockOutBeforeClockIn,
    InvalidBreakMinutesAuto,
    InvalidBreakMinutesOverride,
    InvalidStatus,
    StatusClockOutMismatch,
    InvalidEditor,
    InvalidLastEditedAt,
    InvalidEditableUntil,
    InvalidNote,
    InvalidWorkedMinutes,
    InvalidNightMinutes,
    InvalidOvertimeMinutes,
    InvalidBasePay,
    InvalidNightPay,
    InvalidOvertimePay,
    InvalidTotalPay,
    InvalidClockInQr,
    InvalidClockOutQr,
    InvalidOvertimeOverride,
    InvalidTransportCost,
    InvalidOtherCost,
    InvalidExpenseMemo,
    BreakExceedsWorkedMinutes,
    DuplicateStoreStaffDate,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttendanceCsvRowReport {
    pub line_number: u64,
    pub status: AttendanceCsvRowStatus,
    pub errors: Vec<AttendanceCsvRowErrorCode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttendanceCsvDryRunReport {
    pub total_rows: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub rows: Vec<AttendanceCsvRowReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttendanceCsvHeaderError {
    UnknownColumn(String),
    DuplicateColumn(String),
    MissingColumn(String),
    UnsupportedOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttendanceCsvDryRunError {
    EmptyFile,
    Header {
        line_number: u64,
        error: AttendanceCsvHeaderError,
    },
    MalformedCsv {
        line_number: u64,
    },
    Database,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PayrollSummaryCsvRowStatus {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PayrollSummaryCsvRowErrorCode {
    EmptyRow,
    InvalidColumnCount,
    BlankStoreId,
    UnknownStore,
    BlankStaffId,
    UnknownStaff,
    InvalidTargetMonth,
    InvalidTotalWorkedMinutes,
    InvalidTotalNightMinutes,
    InvalidTotalOvertimeMinutes,
    InvalidTotalBasePay,
    InvalidTotalNightPay,
    InvalidTotalOvertimePay,
    InvalidTotalPay,
    InvalidLocked,
    DuplicateStoreStaffMonth,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayrollSummaryCsvRowReport {
    pub line_number: u64,
    pub status: PayrollSummaryCsvRowStatus,
    pub errors: Vec<PayrollSummaryCsvRowErrorCode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayrollSummaryCsvDryRunReport {
    pub total_rows: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub rows: Vec<PayrollSummaryCsvRowReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PayrollSummaryCsvHeaderError {
    UnknownColumn(String),
    DuplicateColumn(String),
    MissingColumn(String),
    UnsupportedOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PayrollSummaryCsvDryRunError {
    EmptyFile,
    Header {
        line_number: u64,
        error: PayrollSummaryCsvHeaderError,
    },
    MalformedCsv {
        line_number: u64,
    },
    Database,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreExpenseCsvRowStatus {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreExpenseCsvRowErrorCode {
    EmptyRow,
    InvalidColumnCount,
    BlankSourceExpenseId,
    InvalidSourceExpenseId,
    DuplicateSourceExpenseId,
    BlankStoreId,
    UnknownStore,
    InvalidTargetMonth,
    BlankLabel,
    InvalidLabel,
    InvalidAmount,
    InvalidNote,
    BlankCreatorEmail,
    InvalidCreatorEmail,
    UnknownCreatorEmail,
    InvalidCreatedAt,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreExpenseCsvRowReport {
    pub line_number: u64,
    pub status: StoreExpenseCsvRowStatus,
    pub errors: Vec<StoreExpenseCsvRowErrorCode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreExpenseCsvDryRunReport {
    pub total_rows: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub rows: Vec<StoreExpenseCsvRowReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreExpenseCsvHeaderError {
    UnknownColumn(String),
    DuplicateColumn(String),
    MissingColumn(String),
    UnsupportedOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreExpenseCsvDryRunError {
    EmptyFile,
    Header {
        line_number: u64,
        error: StoreExpenseCsvHeaderError,
    },
    MalformedCsv {
        line_number: u64,
    },
    Database,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WageHistoryCsvRowStatus {
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WageHistoryCsvRowErrorCode {
    EmptyRow,
    InvalidColumnCount,
    BlankWageId,
    InvalidWageId,
    DuplicateWageId,
    UnknownStaff,
    InvalidHourlyWage,
    InvalidEffectiveFrom,
    InvalidEffectiveTo,
    ReversedEffectiveRange,
    DuplicateStaffEffectiveFrom,
    MultipleOpenWages,
    BlankCreatedBy,
    InvalidCreatedBy,
    BlankCreatedAt,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WageHistoryCsvRowReport {
    pub line_number: u64,
    pub status: WageHistoryCsvRowStatus,
    pub errors: Vec<WageHistoryCsvRowErrorCode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WageHistoryCsvDryRunReport {
    pub total_rows: usize,
    pub valid_count: usize,
    pub invalid_count: usize,
    pub rows: Vec<WageHistoryCsvRowReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WageHistoryCsvHeaderError {
    UnknownColumn(String),
    DuplicateColumn(String),
    MissingColumn(String),
    UnsupportedOrder,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WageHistoryCsvDryRunError {
    EmptyFile,
    Header {
        line_number: u64,
        error: WageHistoryCsvHeaderError,
    },
    MalformedCsv {
        line_number: u64,
    },
    Database,
}

/// Validates a normalized store-scoped confirmed-shift CSV without writing data.
pub async fn dry_run_confirmed_shift_csv(
    pool: &SqlitePool,
    input: &[u8],
) -> Result<ConfirmedShiftCsvDryRunReport, ConfirmedShiftCsvDryRunError> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let line_starts = physical_line_starts(input);
    let mut raw_headers = StringRecord::new();
    let header_line_number = physical_line_number(&line_starts, reader.position().byte());
    match reader.read_record(&mut raw_headers) {
        Ok(false) => return Err(ConfirmedShiftCsvDryRunError::EmptyFile),
        Ok(true) => {}
        Err(_) => {
            return Err(ConfirmedShiftCsvDryRunError::MalformedCsv {
                line_number: header_line_number,
            });
        }
    }

    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect::<Vec<_>>();
    validate_confirmed_shift_headers(&headers).map_err(|error| {
        ConfirmedShiftCsvDryRunError::Header {
            line_number: header_line_number,
            error,
        }
    })?;

    let mut raw_rows = Vec::new();
    loop {
        let line_number = physical_line_number(&line_starts, reader.position().byte());
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => raw_rows.push((line_number, record)),
            Err(_) => return Err(ConfirmedShiftCsvDryRunError::MalformedCsv { line_number }),
        }
    }

    let store_timezones =
        sqlx::query_as::<_, (String, String)>("SELECT store_id, timezone FROM stores")
            .fetch_all(pool)
            .await
            .map_err(|_| ConfirmedShiftCsvDryRunError::Database)?
            .into_iter()
            .collect::<HashMap<_, _>>();
    let existing_store_ids = store_timezones.keys().cloned().collect::<HashSet<_>>();
    let existing_staff_ids = sqlx::query_scalar::<_, String>("SELECT staff_id FROM staff")
        .fetch_all(pool)
        .await
        .map_err(|_| ConfirmedShiftCsvDryRunError::Database)?
        .into_iter()
        .collect::<HashSet<_>>();
    let existing_memberships = sqlx::query_as::<_, (String, String)>(
        "SELECT store_id, staff_id FROM staff_store_memberships",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| ConfirmedShiftCsvDryRunError::Database)?
    .into_iter()
    .collect::<HashSet<_>>();
    let requested_staff_ids = raw_rows
        .iter()
        .filter_map(|(_, record)| record.get(1))
        .map(str::to_owned)
        .collect::<HashSet<_>>();
    let existing_shifts = sqlx::query_as::<_, (String, String, String, String, String, String)>(
        "SELECT store_id, staff_id, shift_date, start_time, end_time, status FROM confirmed_shifts",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| ConfirmedShiftCsvDryRunError::Database)?;
    let mut known_store_staff_dates = HashSet::with_capacity(existing_shifts.len());
    let mut existing_intervals_by_staff = HashMap::<String, Vec<(i64, i64)>>::new();
    for (store_id, staff_id, date, start_time, end_time, status) in existing_shifts {
        known_store_staff_dates.insert((store_id.clone(), staff_id.clone(), date.clone()));
        if status != "confirmed" || !requested_staff_ids.contains(&staff_id) {
            continue;
        }
        let timezone = store_timezones
            .get(&store_id)
            .ok_or(ConfirmedShiftCsvDryRunError::Database)?;
        let interval = parse_shift_interval(&date, &start_time, &end_time, timezone)
            .map_err(|_| ConfirmedShiftCsvDryRunError::Database)?;
        existing_intervals_by_staff
            .entry(staff_id)
            .or_default()
            .push((interval.start_timestamp(), interval.end_timestamp()));
    }
    let existing_intervals_by_staff = existing_intervals_by_staff
        .into_iter()
        .map(|(staff_id, mut intervals)| {
            intervals.sort_unstable_by_key(|(start, _)| *start);
            let mut starts_at = Vec::with_capacity(intervals.len());
            let mut prefix_max_ends_at = Vec::with_capacity(intervals.len());
            let mut max_end = i64::MIN;
            for (start, end) in intervals {
                starts_at.push(start);
                max_end = max_end.max(end);
                prefix_max_ends_at.push(max_end);
            }
            (staff_id, (starts_at, prefix_max_ends_at))
        })
        .collect::<HashMap<_, _>>();

    let mut candidates = Vec::<(String, usize, i64, i64)>::new();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for (line_number, record) in raw_rows {
        if record.is_empty() {
            rows.push(ConfirmedShiftCsvRowReport {
                line_number,
                status: ConfirmedShiftCsvRowStatus::Invalid,
                errors: vec![ConfirmedShiftCsvRowErrorCode::EmptyRow],
            });
            continue;
        }
        if record.len() != CONFIRMED_SHIFT_HEADERS.len() {
            rows.push(ConfirmedShiftCsvRowReport {
                line_number,
                status: ConfirmedShiftCsvRowStatus::Invalid,
                errors: vec![ConfirmedShiftCsvRowErrorCode::InvalidColumnCount],
            });
            continue;
        }
        if record.iter().all(|value| value.trim().is_empty()) {
            rows.push(ConfirmedShiftCsvRowReport {
                line_number,
                status: ConfirmedShiftCsvRowStatus::Invalid,
                errors: vec![ConfirmedShiftCsvRowErrorCode::EmptyRow],
            });
            continue;
        }

        let store_id = record.get(0).unwrap_or_default();
        let staff_id = record.get(1).unwrap_or_default();
        let shift_date = record.get(2).unwrap_or_default();
        let start_time = record.get(3).unwrap_or_default();
        let end_time = record.get(4).unwrap_or_default();
        let status = record.get(5).unwrap_or_default();
        let mut errors = Vec::new();

        let store_exists = if store_id.trim().is_empty() {
            errors.push(ConfirmedShiftCsvRowErrorCode::BlankStoreId);
            false
        } else if !existing_store_ids.contains(store_id) {
            errors.push(ConfirmedShiftCsvRowErrorCode::UnknownStore);
            false
        } else {
            true
        };
        let staff_exists = if staff_id.trim().is_empty() {
            errors.push(ConfirmedShiftCsvRowErrorCode::BlankStaffId);
            false
        } else if !existing_staff_ids.contains(staff_id) {
            errors.push(ConfirmedShiftCsvRowErrorCode::UnknownStaff);
            false
        } else {
            true
        };
        if store_exists
            && staff_exists
            && !existing_memberships.contains(&(store_id.to_owned(), staff_id.to_owned()))
        {
            errors.push(ConfirmedShiftCsvRowErrorCode::MissingMembership);
        }
        if !valid_date(shift_date) {
            errors.push(ConfirmedShiftCsvRowErrorCode::InvalidDate);
        }
        if start_time.is_empty() || !start_time.is_ascii() || !valid_clock_time(start_time) {
            errors.push(ConfirmedShiftCsvRowErrorCode::InvalidStartTime);
        }
        if end_time.is_empty() || !end_time.is_ascii() || !valid_clock_time(end_time) {
            errors.push(ConfirmedShiftCsvRowErrorCode::InvalidEndTime);
        }
        if !matches!(status, "confirmed" | "cancelled") {
            errors.push(ConfirmedShiftCsvRowErrorCode::InvalidStatus);
        }

        if errors.is_empty() {
            let identity = (
                store_id.to_owned(),
                staff_id.to_owned(),
                shift_date.to_owned(),
            );
            if !known_store_staff_dates.insert(identity) {
                errors.push(ConfirmedShiftCsvRowErrorCode::DuplicateStoreStaffDate);
            }
        }

        let interval = if errors.is_empty() {
            let timezone = store_timezones
                .get(store_id)
                .ok_or(ConfirmedShiftCsvDryRunError::Database)?;
            match parse_shift_interval(shift_date, start_time, end_time, timezone) {
                Ok(interval) => Some(interval),
                Err(ShiftIntervalError::ZeroLength) => {
                    errors.push(ConfirmedShiftCsvRowErrorCode::ZeroLengthShift);
                    None
                }
                Err(ShiftIntervalError::InvalidTimezone) => {
                    return Err(ConfirmedShiftCsvDryRunError::Database);
                }
                Err(ShiftIntervalError::InvalidDate) => {
                    errors.push(ConfirmedShiftCsvRowErrorCode::InvalidDate);
                    None
                }
                Err(
                    ShiftIntervalError::InvalidTime
                    | ShiftIntervalError::DateOverflow
                    | ShiftIntervalError::AmbiguousLocalTime
                    | ShiftIntervalError::NonexistentLocalTime
                    | ShiftIntervalError::NonPositiveInstantRange,
                ) => {
                    errors.push(ConfirmedShiftCsvRowErrorCode::InvalidLocalInterval);
                    None
                }
            }
        } else {
            None
        };

        let row_index = rows.len();
        rows.push(ConfirmedShiftCsvRowReport {
            line_number,
            status: if errors.is_empty() {
                ConfirmedShiftCsvRowStatus::Valid
            } else {
                ConfirmedShiftCsvRowStatus::Invalid
            },
            errors,
        });
        if status == "confirmed"
            && let Some(interval) = interval
        {
            candidates.push((
                staff_id.to_owned(),
                row_index,
                interval.start_timestamp(),
                interval.end_timestamp(),
            ));
        }
    }

    candidates.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.2.cmp(&right.2))
            .then_with(|| left.1.cmp(&right.1))
    });
    let mut index = 0;
    while index < candidates.len() {
        let staff_id = candidates[index].0.clone();
        let mut staff_end = index + 1;
        while staff_end < candidates.len() && candidates[staff_end].0 == staff_id {
            staff_end += 1;
        }

        if let Some((starts_at, prefix_max_ends_at)) = existing_intervals_by_staff.get(&staff_id) {
            for (_, row_index, start_at, end_at) in &candidates[index..staff_end] {
                let prior_count =
                    starts_at.partition_point(|existing_start| *existing_start < *end_at);
                if prior_count > 0 && prefix_max_ends_at[prior_count - 1] > *start_at {
                    rows[*row_index]
                        .errors
                        .push(ConfirmedShiftCsvRowErrorCode::OverlappingStaffShift);
                    rows[*row_index].status = ConfirmedShiftCsvRowStatus::Invalid;
                }
            }
        }

        let mut cluster_start = index;
        while cluster_start < staff_end {
            let mut cluster_end = cluster_start + 1;
            let mut max_end_at = candidates[cluster_start].3;
            while cluster_end < staff_end && candidates[cluster_end].2 < max_end_at {
                max_end_at = max_end_at.max(candidates[cluster_end].3);
                cluster_end += 1;
            }
            if cluster_end - cluster_start > 1 {
                for (_, row_index, _, _) in &candidates[cluster_start..cluster_end] {
                    rows[*row_index]
                        .errors
                        .push(ConfirmedShiftCsvRowErrorCode::OverlappingStaffShift);
                    rows[*row_index].status = ConfirmedShiftCsvRowStatus::Invalid;
                }
            }
            cluster_start = cluster_end;
        }
        index = staff_end;
    }

    let valid_count = rows
        .iter()
        .filter(|row| row.status == ConfirmedShiftCsvRowStatus::Valid)
        .count();
    let invalid_count = rows
        .iter()
        .filter(|row| row.status == ConfirmedShiftCsvRowStatus::Invalid)
        .count();

    Ok(ConfirmedShiftCsvDryRunReport {
        total_rows: rows.len(),
        valid_count,
        invalid_count,
        rows,
    })
}

/// Validates a normalized GAS attendance CSV without writing data or returning source values.
pub async fn dry_run_attendance_csv(
    pool: &SqlitePool,
    input: &[u8],
) -> Result<AttendanceCsvDryRunReport, AttendanceCsvDryRunError> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let line_starts = physical_line_starts(input);
    let mut raw_headers = StringRecord::new();
    let header_line_number = physical_line_number(&line_starts, reader.position().byte());
    match reader.read_record(&mut raw_headers) {
        Ok(false) => return Err(AttendanceCsvDryRunError::EmptyFile),
        Ok(true) => {}
        Err(_) => {
            return Err(AttendanceCsvDryRunError::MalformedCsv {
                line_number: header_line_number,
            });
        }
    }

    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect::<Vec<_>>();
    validate_attendance_headers(&headers).map_err(|error| AttendanceCsvDryRunError::Header {
        line_number: header_line_number,
        error,
    })?;

    let mut raw_rows = Vec::new();
    loop {
        let line_number = physical_line_number(&line_starts, reader.position().byte());
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => raw_rows.push((line_number, record)),
            Err(_) => return Err(AttendanceCsvDryRunError::MalformedCsv { line_number }),
        }
    }

    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| AttendanceCsvDryRunError::Database)?;
    let store_rows = sqlx::query_as::<_, (String, String)>("SELECT store_id, timezone FROM stores")
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| AttendanceCsvDryRunError::Database)?;
    let store_timezones = store_rows
        .into_iter()
        .map(|(store_id, timezone)| (store_id, timezone.parse::<Tz>().ok()))
        .collect::<HashMap<_, _>>();
    let existing_staff_ids = sqlx::query_scalar::<_, String>("SELECT staff_id FROM staff")
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| AttendanceCsvDryRunError::Database)?
        .into_iter()
        .collect::<HashSet<_>>();
    let existing_attendance = sqlx::query_as::<_, (String, String, String)>(
        "SELECT store_id, staff_id, local_date FROM attendance",
    )
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| AttendanceCsvDryRunError::Database)?
    .into_iter()
    .collect::<HashSet<_>>();
    transaction
        .commit()
        .await
        .map_err(|_| AttendanceCsvDryRunError::Database)?;
    let mut known_store_staff_dates = existing_attendance;
    let mut known_source_log_ids = HashSet::new();

    let mut rows = Vec::with_capacity(raw_rows.len());
    for (line_number, record) in raw_rows {
        if record.is_empty() || record.iter().all(|value| value.trim().is_empty()) {
            rows.push(AttendanceCsvRowReport {
                line_number,
                status: AttendanceCsvRowStatus::Invalid,
                errors: vec![AttendanceCsvRowErrorCode::EmptyRow],
            });
            continue;
        }
        if record.len() != ATTENDANCE_HEADERS.len() {
            rows.push(AttendanceCsvRowReport {
                line_number,
                status: AttendanceCsvRowStatus::Invalid,
                errors: vec![AttendanceCsvRowErrorCode::InvalidColumnCount],
            });
            continue;
        }

        let source_log_id = record.get(0).unwrap_or_default();
        let store_id = record.get(1).unwrap_or_default();
        let staff_id = record.get(2).unwrap_or_default();
        let local_date = record.get(3).unwrap_or_default();
        let target_month = record.get(4).unwrap_or_default();
        let clock_in_value = record.get(5).unwrap_or_default();
        let clock_out_value = record.get(6).unwrap_or_default();
        let break_auto_value = record.get(7).unwrap_or_default();
        let break_override_value = record.get(8).unwrap_or_default();
        let status = record.get(9).unwrap_or_default();
        let editor = record.get(10).unwrap_or_default();
        let last_edited_at_value = record.get(11).unwrap_or_default();
        let editable_until_value = record.get(12).unwrap_or_default();
        let note = record.get(13).unwrap_or_default();
        let worked_minutes_value = record.get(14).unwrap_or_default();
        let night_minutes_value = record.get(15).unwrap_or_default();
        let overtime_minutes_value = record.get(16).unwrap_or_default();
        let base_pay_value = record.get(17).unwrap_or_default();
        let night_pay_value = record.get(18).unwrap_or_default();
        let overtime_pay_value = record.get(19).unwrap_or_default();
        let total_pay_value = record.get(20).unwrap_or_default();
        let clock_in_qr_value = record.get(21).unwrap_or_default();
        let clock_out_qr_value = record.get(22).unwrap_or_default();
        let overtime_override_value = record.get(23).unwrap_or_default();
        let transport_cost_value = record.get(24).unwrap_or_default();
        let other_cost_value = record.get(25).unwrap_or_default();
        let expense_memo = record.get(26).unwrap_or_default();
        let mut errors = Vec::new();

        if source_log_id.trim().is_empty() {
            errors.push(AttendanceCsvRowErrorCode::BlankSourceLogId);
        }
        let store_timezone = if store_id.trim().is_empty() {
            errors.push(AttendanceCsvRowErrorCode::BlankStoreId);
            None
        } else if let Some(timezone) = store_timezones.get(store_id) {
            match timezone {
                Some(timezone) => Some(*timezone),
                None => {
                    errors.push(AttendanceCsvRowErrorCode::InvalidStoreTimezone);
                    None
                }
            }
        } else {
            errors.push(AttendanceCsvRowErrorCode::UnknownStore);
            None
        };
        if staff_id.trim().is_empty() {
            errors.push(AttendanceCsvRowErrorCode::BlankStaffId);
        } else if !existing_staff_ids.contains(staff_id) {
            errors.push(AttendanceCsvRowErrorCode::UnknownStaff);
        }

        let parsed_local_date = if valid_date(local_date) {
            NaiveDate::parse_from_str(local_date, "%Y-%m-%d").ok()
        } else {
            errors.push(AttendanceCsvRowErrorCode::InvalidLocalDate);
            None
        };
        let target_month_valid = valid_month(target_month);
        if !target_month_valid {
            errors.push(AttendanceCsvRowErrorCode::InvalidTargetMonth);
        } else if parsed_local_date
            .is_some_and(|date| date.format("%Y-%m").to_string() != target_month)
        {
            errors.push(AttendanceCsvRowErrorCode::TargetMonthMismatch);
        }

        let clock_in = parse_attendance_timestamp(clock_in_value);
        if clock_in.is_none() {
            errors.push(AttendanceCsvRowErrorCode::InvalidClockInAt);
        } else if let (Some(date), Some(timezone)) = (parsed_local_date, store_timezone)
            && clock_in
                .as_ref()
                .is_some_and(|timestamp| timestamp.with_timezone(&timezone).date_naive() != date)
        {
            errors.push(AttendanceCsvRowErrorCode::ClockInDateMismatch);
        }
        let clock_out = if clock_out_value.is_empty() {
            None
        } else {
            let parsed = parse_attendance_timestamp(clock_out_value);
            if parsed.is_none() {
                errors.push(AttendanceCsvRowErrorCode::InvalidClockOutAt);
            }
            parsed
        };
        if let (Some(clock_in), Some(clock_out)) = (&clock_in, &clock_out)
            && clock_out <= clock_in
        {
            errors.push(AttendanceCsvRowErrorCode::ClockOutBeforeClockIn);
        }

        let break_auto = parse_optional_attendance_integer(break_auto_value, 1440);
        if break_auto.is_none() {
            errors.push(AttendanceCsvRowErrorCode::InvalidBreakMinutesAuto);
        }
        let break_override = parse_optional_attendance_integer(break_override_value, 1440);
        if break_override.is_none() {
            errors.push(AttendanceCsvRowErrorCode::InvalidBreakMinutesOverride);
        }
        let overtime_override = parse_optional_attendance_integer(overtime_override_value, 1440);
        if overtime_override.is_none() {
            errors.push(AttendanceCsvRowErrorCode::InvalidOvertimeOverride);
        }
        if !matches!(status, "working" | "closed" | "needs_review") {
            errors.push(AttendanceCsvRowErrorCode::InvalidStatus);
        } else if (status == "working" && !clock_out_value.is_empty())
            || (status == "closed" && clock_out_value.is_empty())
        {
            errors.push(AttendanceCsvRowErrorCode::StatusClockOutMismatch);
        }
        if editor.chars().any(char::is_control) {
            errors.push(AttendanceCsvRowErrorCode::InvalidEditor);
        }
        if !optional_attendance_timestamp_is_valid(last_edited_at_value) {
            errors.push(AttendanceCsvRowErrorCode::InvalidLastEditedAt);
        }
        if !optional_attendance_timestamp_is_valid(editable_until_value) {
            errors.push(AttendanceCsvRowErrorCode::InvalidEditableUntil);
        }
        if note.chars().count() > 500 {
            errors.push(AttendanceCsvRowErrorCode::InvalidNote);
        }
        if !valid_optional_attendance_integer(worked_minutes_value, 9_007_199_254_740_991) {
            errors.push(AttendanceCsvRowErrorCode::InvalidWorkedMinutes);
        }
        if !valid_optional_attendance_integer(night_minutes_value, 9_007_199_254_740_991) {
            errors.push(AttendanceCsvRowErrorCode::InvalidNightMinutes);
        }
        if !valid_optional_attendance_integer(overtime_minutes_value, 9_007_199_254_740_991) {
            errors.push(AttendanceCsvRowErrorCode::InvalidOvertimeMinutes);
        }
        if !valid_optional_attendance_integer(base_pay_value, 9_007_199_254_740_991) {
            errors.push(AttendanceCsvRowErrorCode::InvalidBasePay);
        }
        if !valid_optional_attendance_integer(night_pay_value, 9_007_199_254_740_991) {
            errors.push(AttendanceCsvRowErrorCode::InvalidNightPay);
        }
        if !valid_optional_attendance_integer(overtime_pay_value, 9_007_199_254_740_991) {
            errors.push(AttendanceCsvRowErrorCode::InvalidOvertimePay);
        }
        if !valid_optional_attendance_integer(total_pay_value, 9_007_199_254_740_991) {
            errors.push(AttendanceCsvRowErrorCode::InvalidTotalPay);
        }
        if !matches!(clock_in_qr_value, "" | "yes" | "no") {
            errors.push(AttendanceCsvRowErrorCode::InvalidClockInQr);
        }
        if !matches!(clock_out_qr_value, "" | "yes" | "no") {
            errors.push(AttendanceCsvRowErrorCode::InvalidClockOutQr);
        }
        if !valid_attendance_transport_cost(transport_cost_value) {
            errors.push(AttendanceCsvRowErrorCode::InvalidTransportCost);
        }
        if !valid_optional_attendance_integer(other_cost_value, 9_007_199_254_740_991) {
            errors.push(AttendanceCsvRowErrorCode::InvalidOtherCost);
        }
        if expense_memo.chars().count() > 500 {
            errors.push(AttendanceCsvRowErrorCode::InvalidExpenseMemo);
        }

        if let (Some(clock_in), Some(clock_out)) = (&clock_in, &clock_out)
            && clock_out > clock_in
            && status == "closed"
        {
            let applied_break = break_override
                .flatten()
                .or(break_auto.flatten())
                .unwrap_or(0);
            let worked_minutes = clock_out.timestamp().saturating_sub(clock_in.timestamp()) / 60;
            if i64::try_from(applied_break)
                .is_ok_and(|break_minutes| break_minutes > worked_minutes)
            {
                errors.push(AttendanceCsvRowErrorCode::BreakExceedsWorkedMinutes);
            }
        }

        if !source_log_id.trim().is_empty()
            && !known_source_log_ids.insert(source_log_id.to_owned())
        {
            errors.push(AttendanceCsvRowErrorCode::DuplicateSourceLogId);
        }

        if errors.is_empty() {
            let store_day_is_duplicate = known_store_staff_dates.contains(&(
                store_id.to_owned(),
                staff_id.to_owned(),
                local_date.to_owned(),
            ));
            if store_day_is_duplicate {
                errors.push(AttendanceCsvRowErrorCode::DuplicateStoreStaffDate);
            }
            if errors.is_empty() {
                known_source_log_ids.insert(source_log_id.to_owned());
                known_store_staff_dates.insert((
                    store_id.to_owned(),
                    staff_id.to_owned(),
                    local_date.to_owned(),
                ));
            }
        }

        rows.push(AttendanceCsvRowReport {
            line_number,
            status: if errors.is_empty() {
                AttendanceCsvRowStatus::Valid
            } else {
                AttendanceCsvRowStatus::Invalid
            },
            errors,
        });
    }

    let valid_count = rows
        .iter()
        .filter(|row| row.status == AttendanceCsvRowStatus::Valid)
        .count();
    let invalid_count = rows
        .iter()
        .filter(|row| row.status == AttendanceCsvRowStatus::Invalid)
        .count();
    Ok(AttendanceCsvDryRunReport {
        total_rows: rows.len(),
        valid_count,
        invalid_count,
        rows,
    })
}

/// Validates the normalized GAS PayrollSummary without applying or returning source values.
pub async fn dry_run_payroll_summary_csv(
    pool: &SqlitePool,
    input: &[u8],
) -> Result<PayrollSummaryCsvDryRunReport, PayrollSummaryCsvDryRunError> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let line_starts = physical_line_starts(input);
    let mut raw_headers = StringRecord::new();
    let header_line_number = physical_line_number(&line_starts, reader.position().byte());
    match reader.read_record(&mut raw_headers) {
        Ok(false) => return Err(PayrollSummaryCsvDryRunError::EmptyFile),
        Ok(true) => {}
        Err(_) => {
            return Err(PayrollSummaryCsvDryRunError::MalformedCsv {
                line_number: header_line_number,
            });
        }
    }

    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect::<Vec<_>>();
    validate_payroll_summary_headers(&headers).map_err(|error| {
        PayrollSummaryCsvDryRunError::Header {
            line_number: header_line_number,
            error,
        }
    })?;

    let mut raw_rows = Vec::new();
    loop {
        let line_number = physical_line_number(&line_starts, reader.position().byte());
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => raw_rows.push((line_number, record)),
            Err(_) => return Err(PayrollSummaryCsvDryRunError::MalformedCsv { line_number }),
        }
    }

    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| PayrollSummaryCsvDryRunError::Database)?;
    let existing_store_ids = sqlx::query_scalar::<_, String>("SELECT store_id FROM stores")
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| PayrollSummaryCsvDryRunError::Database)?
        .into_iter()
        .collect::<HashSet<_>>();
    let existing_staff_ids = sqlx::query_scalar::<_, String>("SELECT staff_id FROM staff")
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| PayrollSummaryCsvDryRunError::Database)?
        .into_iter()
        .collect::<HashSet<_>>();
    transaction
        .commit()
        .await
        .map_err(|_| PayrollSummaryCsvDryRunError::Database)?;

    let mut seen_store_staff_month = HashSet::new();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for (line_number, record) in raw_rows {
        if record.is_empty() || record.iter().all(|value| value.trim().is_empty()) {
            rows.push(PayrollSummaryCsvRowReport {
                line_number,
                status: PayrollSummaryCsvRowStatus::Invalid,
                errors: vec![PayrollSummaryCsvRowErrorCode::EmptyRow],
            });
            continue;
        }
        if record.len() != PAYROLL_SUMMARY_HEADERS.len() {
            rows.push(PayrollSummaryCsvRowReport {
                line_number,
                status: PayrollSummaryCsvRowStatus::Invalid,
                errors: vec![PayrollSummaryCsvRowErrorCode::InvalidColumnCount],
            });
            continue;
        }

        let store_id = record.get(0).unwrap_or_default();
        let staff_id = record.get(1).unwrap_or_default();
        let target_month = record.get(2).unwrap_or_default();
        let worked_minutes = record.get(3).unwrap_or_default();
        let night_minutes = record.get(4).unwrap_or_default();
        let overtime_minutes = record.get(5).unwrap_or_default();
        let base_pay = record.get(6).unwrap_or_default();
        let night_pay = record.get(7).unwrap_or_default();
        let overtime_pay = record.get(8).unwrap_or_default();
        let total_pay = record.get(9).unwrap_or_default();
        let locked = record.get(10).unwrap_or_default();
        let mut errors = Vec::new();

        if store_id.trim().is_empty() {
            errors.push(PayrollSummaryCsvRowErrorCode::BlankStoreId);
        } else if !existing_store_ids.contains(store_id) {
            errors.push(PayrollSummaryCsvRowErrorCode::UnknownStore);
        }
        if staff_id.trim().is_empty() {
            errors.push(PayrollSummaryCsvRowErrorCode::BlankStaffId);
        } else if !existing_staff_ids.contains(staff_id) {
            errors.push(PayrollSummaryCsvRowErrorCode::UnknownStaff);
        }
        if !valid_month(target_month) {
            errors.push(PayrollSummaryCsvRowErrorCode::InvalidTargetMonth);
        }
        if !valid_required_payroll_integer(worked_minutes) {
            errors.push(PayrollSummaryCsvRowErrorCode::InvalidTotalWorkedMinutes);
        }
        if !valid_required_payroll_integer(night_minutes) {
            errors.push(PayrollSummaryCsvRowErrorCode::InvalidTotalNightMinutes);
        }
        if !valid_required_payroll_integer(overtime_minutes) {
            errors.push(PayrollSummaryCsvRowErrorCode::InvalidTotalOvertimeMinutes);
        }
        if !valid_required_payroll_integer(base_pay) {
            errors.push(PayrollSummaryCsvRowErrorCode::InvalidTotalBasePay);
        }
        if !valid_required_payroll_integer(night_pay) {
            errors.push(PayrollSummaryCsvRowErrorCode::InvalidTotalNightPay);
        }
        if !valid_required_payroll_integer(overtime_pay) {
            errors.push(PayrollSummaryCsvRowErrorCode::InvalidTotalOvertimePay);
        }
        if !valid_required_payroll_integer(total_pay) {
            errors.push(PayrollSummaryCsvRowErrorCode::InvalidTotalPay);
        }
        if !matches!(locked, "TRUE" | "FALSE") {
            errors.push(PayrollSummaryCsvRowErrorCode::InvalidLocked);
        }

        if errors.is_empty() {
            let key = (
                store_id.to_owned(),
                staff_id.to_owned(),
                target_month.to_owned(),
            );
            if !seen_store_staff_month.insert(key) {
                errors.push(PayrollSummaryCsvRowErrorCode::DuplicateStoreStaffMonth);
            }
        }

        rows.push(PayrollSummaryCsvRowReport {
            line_number,
            status: if errors.is_empty() {
                PayrollSummaryCsvRowStatus::Valid
            } else {
                PayrollSummaryCsvRowStatus::Invalid
            },
            errors,
        });
    }

    let valid_count = rows
        .iter()
        .filter(|row| row.status == PayrollSummaryCsvRowStatus::Valid)
        .count();
    let invalid_count = rows
        .iter()
        .filter(|row| row.status == PayrollSummaryCsvRowStatus::Invalid)
        .count();
    Ok(PayrollSummaryCsvDryRunReport {
        total_rows: rows.len(),
        valid_count,
        invalid_count,
        rows,
    })
}

/// Validates normalized GAS standalone store expenses without writing or exposing source values.
pub async fn dry_run_store_expense_csv(
    pool: &SqlitePool,
    input: &[u8],
) -> Result<StoreExpenseCsvDryRunReport, StoreExpenseCsvDryRunError> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let line_starts = physical_line_starts(input);
    let mut raw_headers = StringRecord::new();
    let header_line_number = physical_line_number(&line_starts, reader.position().byte());
    match reader.read_record(&mut raw_headers) {
        Ok(false) => return Err(StoreExpenseCsvDryRunError::EmptyFile),
        Ok(true) => {}
        Err(_) => {
            return Err(StoreExpenseCsvDryRunError::MalformedCsv {
                line_number: header_line_number,
            });
        }
    }

    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect::<Vec<_>>();
    validate_store_expense_headers(&headers).map_err(|error| {
        StoreExpenseCsvDryRunError::Header {
            line_number: header_line_number,
            error,
        }
    })?;

    let mut raw_rows = Vec::new();
    loop {
        let line_number = physical_line_number(&line_starts, reader.position().byte());
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => raw_rows.push((line_number, record)),
            Err(_) => return Err(StoreExpenseCsvDryRunError::MalformedCsv { line_number }),
        }
    }

    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| StoreExpenseCsvDryRunError::Database)?;
    let existing_store_ids = sqlx::query_scalar::<_, String>("SELECT store_id FROM stores")
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| StoreExpenseCsvDryRunError::Database)?
        .into_iter()
        .collect::<HashSet<_>>();
    let existing_creator_emails =
        sqlx::query_scalar::<_, String>("SELECT email FROM staff WHERE email IS NOT NULL")
            .fetch_all(&mut *transaction)
            .await
            .map_err(|_| StoreExpenseCsvDryRunError::Database)?
            .into_iter()
            .map(|email| email.to_ascii_lowercase())
            .collect::<HashSet<_>>();
    transaction
        .commit()
        .await
        .map_err(|_| StoreExpenseCsvDryRunError::Database)?;

    let mut seen_source_expense_ids = HashSet::new();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for (line_number, record) in raw_rows {
        if record.is_empty() || record.iter().all(|value| value.trim().is_empty()) {
            rows.push(StoreExpenseCsvRowReport {
                line_number,
                status: StoreExpenseCsvRowStatus::Invalid,
                errors: vec![StoreExpenseCsvRowErrorCode::EmptyRow],
            });
            continue;
        }
        if record.len() != STORE_EXPENSE_HEADERS.len() {
            rows.push(StoreExpenseCsvRowReport {
                line_number,
                status: StoreExpenseCsvRowStatus::Invalid,
                errors: vec![StoreExpenseCsvRowErrorCode::InvalidColumnCount],
            });
            continue;
        }

        let source_expense_id = record.get(0).unwrap_or_default();
        let store_id = record.get(1).unwrap_or_default();
        let target_month = record.get(2).unwrap_or_default();
        let label = record.get(3).unwrap_or_default();
        let amount = record.get(4).unwrap_or_default();
        let note = record.get(5).unwrap_or_default();
        let creator_email = record.get(6).unwrap_or_default();
        let created_at = record.get(7).unwrap_or_default();
        let mut errors = Vec::new();

        if source_expense_id.trim().is_empty() {
            errors.push(StoreExpenseCsvRowErrorCode::BlankSourceExpenseId);
        } else if source_expense_id.len() > 100
            || source_expense_id.trim() != source_expense_id
            || source_expense_id.chars().any(char::is_control)
        {
            errors.push(StoreExpenseCsvRowErrorCode::InvalidSourceExpenseId);
        }
        if store_id.trim().is_empty() {
            errors.push(StoreExpenseCsvRowErrorCode::BlankStoreId);
        } else if !existing_store_ids.contains(store_id) {
            errors.push(StoreExpenseCsvRowErrorCode::UnknownStore);
        }
        if !valid_month(target_month) {
            errors.push(StoreExpenseCsvRowErrorCode::InvalidTargetMonth);
        }
        if label.trim().is_empty() {
            errors.push(StoreExpenseCsvRowErrorCode::BlankLabel);
        } else if label.trim() != label
            || label.chars().count() > 200
            || label.chars().any(char::is_control)
        {
            errors.push(StoreExpenseCsvRowErrorCode::InvalidLabel);
        }
        if !valid_store_expense_amount(amount) {
            errors.push(StoreExpenseCsvRowErrorCode::InvalidAmount);
        }
        if note.chars().count() > 500 || note.chars().any(char::is_control) {
            errors.push(StoreExpenseCsvRowErrorCode::InvalidNote);
        }
        if creator_email.trim().is_empty() {
            errors.push(StoreExpenseCsvRowErrorCode::BlankCreatorEmail);
        } else if creator_email.len() > 254
            || creator_email.trim() != creator_email
            || creator_email.chars().any(char::is_control)
        {
            errors.push(StoreExpenseCsvRowErrorCode::InvalidCreatorEmail);
        } else if !existing_creator_emails.contains(&creator_email.to_ascii_lowercase()) {
            errors.push(StoreExpenseCsvRowErrorCode::UnknownCreatorEmail);
        }
        if parse_attendance_timestamp(created_at).is_none() {
            errors.push(StoreExpenseCsvRowErrorCode::InvalidCreatedAt);
        }

        if !source_expense_id.trim().is_empty()
            && !seen_source_expense_ids.insert(source_expense_id.to_owned())
        {
            errors.push(StoreExpenseCsvRowErrorCode::DuplicateSourceExpenseId);
        }

        rows.push(StoreExpenseCsvRowReport {
            line_number,
            status: if errors.is_empty() {
                StoreExpenseCsvRowStatus::Valid
            } else {
                StoreExpenseCsvRowStatus::Invalid
            },
            errors,
        });
    }

    let valid_count = rows
        .iter()
        .filter(|row| row.status == StoreExpenseCsvRowStatus::Valid)
        .count();
    let invalid_count = rows
        .iter()
        .filter(|row| row.status == StoreExpenseCsvRowStatus::Invalid)
        .count();
    Ok(StoreExpenseCsvDryRunReport {
        total_rows: rows.len(),
        valid_count,
        invalid_count,
        rows,
    })
}

/// Validates the GAS `WageHistory` sheet without writing data.
pub async fn dry_run_wage_history_csv(
    pool: &SqlitePool,
    input: &[u8],
) -> Result<WageHistoryCsvDryRunReport, WageHistoryCsvDryRunError> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let line_starts = physical_line_starts(input);
    let header_line_number = physical_line_number(&line_starts, reader.position().byte());
    let mut raw_headers = StringRecord::new();
    match reader.read_record(&mut raw_headers) {
        Ok(false) => return Err(WageHistoryCsvDryRunError::EmptyFile),
        Ok(true) => {}
        Err(_) => {
            return Err(WageHistoryCsvDryRunError::MalformedCsv {
                line_number: header_line_number,
            });
        }
    }
    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect::<Vec<_>>();
    validate_wage_history_headers(&headers).map_err(|error| WageHistoryCsvDryRunError::Header {
        line_number: header_line_number,
        error,
    })?;

    let mut raw_rows = Vec::new();
    loop {
        let line_number = physical_line_number(&line_starts, reader.position().byte());
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => raw_rows.push((line_number, record)),
            Err(_) => return Err(WageHistoryCsvDryRunError::MalformedCsv { line_number }),
        }
    }

    let staff_ids = sqlx::query_scalar::<_, String>("SELECT staff_id FROM staff")
        .fetch_all(pool)
        .await
        .map_err(|_| WageHistoryCsvDryRunError::Database)?
        .into_iter()
        .collect::<HashSet<_>>();
    let existing_wages = sqlx::query_as::<_, (String, String, String, Option<String>)>(
        "SELECT wage_id, staff_id, effective_from, effective_to FROM wage_history",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| WageHistoryCsvDryRunError::Database)?;
    let mut known_wage_ids = existing_wages
        .iter()
        .map(|(wage_id, _, _, _)| wage_id.clone())
        .collect::<HashSet<_>>();
    let mut known_staff_dates = existing_wages
        .iter()
        .map(|(_, staff_id, effective_from, _)| (staff_id.clone(), effective_from.clone()))
        .collect::<HashSet<_>>();
    let mut open_wages = existing_wages
        .iter()
        .filter(|(_, _, _, effective_to)| effective_to.is_none())
        .map(|(_, staff_id, _, _)| staff_id.clone())
        .collect::<HashSet<_>>();

    let mut rows = Vec::with_capacity(raw_rows.len());
    for (line_number, record) in raw_rows {
        if record.is_empty() || record.iter().all(|value| value.trim().is_empty()) {
            rows.push(WageHistoryCsvRowReport {
                line_number,
                status: WageHistoryCsvRowStatus::Invalid,
                errors: vec![WageHistoryCsvRowErrorCode::EmptyRow],
            });
            continue;
        }
        if record.len() != WAGE_HISTORY_HEADERS.len() {
            rows.push(WageHistoryCsvRowReport {
                line_number,
                status: WageHistoryCsvRowStatus::Invalid,
                errors: vec![WageHistoryCsvRowErrorCode::InvalidColumnCount],
            });
            continue;
        }

        let wage_id = record.get(0).unwrap_or_default();
        let staff_id = record.get(1).unwrap_or_default();
        let hourly_wage = record.get(2).unwrap_or_default();
        let effective_from = record.get(3).unwrap_or_default();
        let effective_to = record.get(4).unwrap_or_default();
        let created_by = record.get(5).unwrap_or_default();
        let created_at = record.get(6).unwrap_or_default();
        let mut errors = Vec::new();

        if wage_id.trim().is_empty() {
            errors.push(WageHistoryCsvRowErrorCode::BlankWageId);
        } else if wage_id.trim() != wage_id
            || wage_id.len() > 100
            || wage_id.chars().any(char::is_control)
        {
            errors.push(WageHistoryCsvRowErrorCode::InvalidWageId);
        }
        if !staff_ids.contains(staff_id) {
            errors.push(WageHistoryCsvRowErrorCode::UnknownStaff);
        }
        if !hourly_wage
            .parse::<f64>()
            .is_ok_and(|value| value.is_finite() && value >= 0.0)
        {
            errors.push(WageHistoryCsvRowErrorCode::InvalidHourlyWage);
        }
        let effective_from_is_valid = valid_date(effective_from);
        if !effective_from_is_valid {
            errors.push(WageHistoryCsvRowErrorCode::InvalidEffectiveFrom);
        }
        let effective_to_is_valid = effective_to.is_empty() || valid_date(effective_to);
        if !effective_to_is_valid {
            errors.push(WageHistoryCsvRowErrorCode::InvalidEffectiveTo);
        } else if effective_from_is_valid
            && !effective_to.is_empty()
            && effective_to < effective_from
        {
            errors.push(WageHistoryCsvRowErrorCode::ReversedEffectiveRange);
        }
        if created_by.trim().is_empty() {
            errors.push(WageHistoryCsvRowErrorCode::BlankCreatedBy);
        } else if created_by.trim() != created_by
            || created_by.len() > 254
            || created_by.chars().any(char::is_control)
        {
            errors.push(WageHistoryCsvRowErrorCode::InvalidCreatedBy);
        }
        if created_at.trim().is_empty() || created_at.chars().any(char::is_control) {
            errors.push(WageHistoryCsvRowErrorCode::BlankCreatedAt);
        }

        if errors.is_empty() {
            if !known_wage_ids.insert(wage_id.to_owned()) {
                errors.push(WageHistoryCsvRowErrorCode::DuplicateWageId);
            }
            if !known_staff_dates.insert((staff_id.to_owned(), effective_from.to_owned())) {
                errors.push(WageHistoryCsvRowErrorCode::DuplicateStaffEffectiveFrom);
            }
            if effective_to.is_empty() && !open_wages.insert(staff_id.to_owned()) {
                errors.push(WageHistoryCsvRowErrorCode::MultipleOpenWages);
            }
        }

        rows.push(WageHistoryCsvRowReport {
            line_number,
            status: if errors.is_empty() {
                WageHistoryCsvRowStatus::Valid
            } else {
                WageHistoryCsvRowStatus::Invalid
            },
            errors,
        });
    }

    let valid_count = rows
        .iter()
        .filter(|row| row.status == WageHistoryCsvRowStatus::Valid)
        .count();
    let invalid_count = rows.len() - valid_count;
    Ok(WageHistoryCsvDryRunReport {
        total_rows: rows.len(),
        valid_count,
        invalid_count,
        rows,
    })
}

fn validate_wage_history_headers(headers: &[String]) -> Result<(), WageHistoryCsvHeaderError> {
    let mut seen = HashSet::new();
    for header in headers {
        if !WAGE_HISTORY_HEADERS.contains(&header.as_str()) {
            return Err(WageHistoryCsvHeaderError::UnknownColumn(header.clone()));
        }
        if !seen.insert(header.as_str()) {
            return Err(WageHistoryCsvHeaderError::DuplicateColumn(header.clone()));
        }
    }
    for required in WAGE_HISTORY_HEADERS {
        if !seen.contains(required) {
            return Err(WageHistoryCsvHeaderError::MissingColumn(
                required.to_owned(),
            ));
        }
    }
    if headers.iter().map(String::as_str).ne(WAGE_HISTORY_HEADERS) {
        return Err(WageHistoryCsvHeaderError::UnsupportedOrder);
    }
    Ok(())
}

fn parse_attendance_timestamp(value: &str) -> Option<DateTime<FixedOffset>> {
    let timestamp = DateTime::parse_from_rfc3339(value).ok()?;
    if timestamp.timestamp() < 0 || !valid_attendance_fractional_precision(value) {
        return None;
    }
    Some(timestamp)
}

fn valid_required_payroll_integer(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value
            .parse::<u64>()
            .is_ok_and(|number| number <= 9_007_199_254_740_991)
}

fn valid_store_expense_amount(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value
            .parse::<u64>()
            .is_ok_and(|number| number <= 9_007_199_254_740_991)
}

fn validate_payroll_summary_headers(
    headers: &[String],
) -> Result<(), PayrollSummaryCsvHeaderError> {
    let mut seen = HashSet::new();
    for header in headers {
        if !PAYROLL_SUMMARY_HEADERS.contains(&header.as_str()) {
            return Err(PayrollSummaryCsvHeaderError::UnknownColumn(
                header.to_owned(),
            ));
        }
        if !seen.insert(header.as_str()) {
            return Err(PayrollSummaryCsvHeaderError::DuplicateColumn(
                header.to_owned(),
            ));
        }
    }
    for required in PAYROLL_SUMMARY_HEADERS {
        if !seen.contains(required) {
            return Err(PayrollSummaryCsvHeaderError::MissingColumn(
                required.to_owned(),
            ));
        }
    }
    if headers
        .iter()
        .map(String::as_str)
        .ne(PAYROLL_SUMMARY_HEADERS)
    {
        return Err(PayrollSummaryCsvHeaderError::UnsupportedOrder);
    }
    Ok(())
}

fn validate_store_expense_headers(headers: &[String]) -> Result<(), StoreExpenseCsvHeaderError> {
    let mut seen = HashSet::new();
    for header in headers {
        if !STORE_EXPENSE_HEADERS.contains(&header.as_str()) {
            return Err(StoreExpenseCsvHeaderError::UnknownColumn(header.to_owned()));
        }
        if !seen.insert(header.as_str()) {
            return Err(StoreExpenseCsvHeaderError::DuplicateColumn(
                header.to_owned(),
            ));
        }
    }
    for required in STORE_EXPENSE_HEADERS {
        if !seen.contains(required) {
            return Err(StoreExpenseCsvHeaderError::MissingColumn(
                required.to_owned(),
            ));
        }
    }
    if headers.iter().map(String::as_str).ne(STORE_EXPENSE_HEADERS) {
        return Err(StoreExpenseCsvHeaderError::UnsupportedOrder);
    }
    Ok(())
}

fn valid_attendance_fractional_precision(value: &str) -> bool {
    let Some((_, time)) = value.split_once('T').or_else(|| value.split_once('t')) else {
        return false;
    };
    let Some((_, fraction)) = time.split_once('.') else {
        return true;
    };
    let precision = fraction.bytes().take_while(u8::is_ascii_digit).count();
    (1..=3).contains(&precision)
}

fn optional_attendance_timestamp_is_valid(value: &str) -> bool {
    value.is_empty() || parse_attendance_timestamp(value).is_some()
}

fn parse_optional_attendance_integer(value: &str, max: u64) -> Option<Option<u64>> {
    if value.is_empty() {
        return Some(None);
    }
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|number| *number <= max)
        .map(Some)
}

fn valid_optional_attendance_integer(value: &str, max: u64) -> bool {
    parse_optional_attendance_integer(value, max).is_some()
}

fn valid_attendance_transport_cost(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let Some((integer, fraction)) = value.split_once('.') else {
        return value.bytes().all(|byte| byte.is_ascii_digit())
            && value
                .parse::<u64>()
                .is_ok_and(|number| number <= 9_999_999_999);
    };
    if integer.is_empty()
        || fraction.is_empty()
        || fraction.len() > 2
        || !integer.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    integer
        .parse::<u64>()
        .is_ok_and(|number| number <= 9_999_999_999)
}

/// Validates a GAS global shift-request CSV without writing data.
pub async fn dry_run_shift_request_csv(
    pool: &SqlitePool,
    input: &[u8],
) -> Result<ShiftRequestCsvDryRunReport, ShiftRequestCsvDryRunError> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let line_starts = physical_line_starts(input);
    let mut raw_headers = StringRecord::new();
    let header_line_number = physical_line_number(&line_starts, reader.position().byte());
    match reader.read_record(&mut raw_headers) {
        Ok(false) => return Err(ShiftRequestCsvDryRunError::EmptyFile),
        Ok(true) => {}
        Err(_) => {
            return Err(ShiftRequestCsvDryRunError::MalformedCsv {
                line_number: header_line_number,
            });
        }
    }

    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect::<Vec<_>>();
    validate_shift_request_headers(&headers).map_err(|error| {
        ShiftRequestCsvDryRunError::Header {
            line_number: header_line_number,
            error,
        }
    })?;

    let mut raw_rows = Vec::new();
    loop {
        let line_number = physical_line_number(&line_starts, reader.position().byte());
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => raw_rows.push((line_number, record)),
            Err(_) => return Err(ShiftRequestCsvDryRunError::MalformedCsv { line_number }),
        }
    }

    let existing_staff_ids = sqlx::query_scalar::<_, String>("SELECT staff_id FROM staff")
        .fetch_all(pool)
        .await
        .map_err(|_| ShiftRequestCsvDryRunError::Database)?
        .into_iter()
        .collect::<HashSet<_>>();
    let existing_requests = sqlx::query_as::<_, (String, String, String)>(
        "SELECT request_id, staff_id, request_date FROM shift_requests",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| ShiftRequestCsvDryRunError::Database)?;
    let mut known_request_ids = existing_requests
        .iter()
        .map(|(request_id, _, _)| request_id.clone())
        .collect::<HashSet<_>>();
    let mut known_staff_dates = existing_requests
        .into_iter()
        .map(|(_, staff_id, request_date)| (staff_id, request_date))
        .collect::<HashSet<_>>();

    let mut rows = Vec::with_capacity(raw_rows.len());
    for (line_number, record) in raw_rows {
        if record.is_empty() {
            rows.push(ShiftRequestCsvRowReport {
                line_number,
                status: ShiftRequestCsvRowStatus::Invalid,
                errors: vec![ShiftRequestCsvRowErrorCode::EmptyRow],
            });
            continue;
        }
        if record.len() != SHIFT_REQUEST_HEADERS.len() {
            rows.push(ShiftRequestCsvRowReport {
                line_number,
                status: ShiftRequestCsvRowStatus::Invalid,
                errors: vec![ShiftRequestCsvRowErrorCode::InvalidColumnCount],
            });
            continue;
        }
        if record.iter().all(|value| value.trim().is_empty()) {
            rows.push(ShiftRequestCsvRowReport {
                line_number,
                status: ShiftRequestCsvRowStatus::Invalid,
                errors: vec![ShiftRequestCsvRowErrorCode::EmptyRow],
            });
            continue;
        }

        let request_id = record.get(0).unwrap_or_default();
        let staff_id = record.get(1).unwrap_or_default();
        let target_month = record.get(2).unwrap_or_default();
        let request_date = record.get(3).unwrap_or_default();
        let preferred_start = record.get(4).unwrap_or_default();
        let preferred_end = record.get(5).unwrap_or_default();
        let submitted_at = record.get(7).unwrap_or_default();
        let mut errors = Vec::new();

        if request_id.trim().is_empty() {
            errors.push(ShiftRequestCsvRowErrorCode::BlankRequestId);
        }
        if !existing_staff_ids.contains(staff_id) {
            errors.push(ShiftRequestCsvRowErrorCode::UnknownStaff);
        }
        let month_is_valid = valid_month(target_month);
        if !month_is_valid {
            errors.push(ShiftRequestCsvRowErrorCode::InvalidTargetMonth);
        }
        let date_is_valid = valid_date(request_date);
        if !date_is_valid {
            errors.push(ShiftRequestCsvRowErrorCode::InvalidRequestDate);
        } else if month_is_valid && request_date.get(..7) != Some(target_month) {
            errors.push(ShiftRequestCsvRowErrorCode::RequestDateOutsideTargetMonth);
        }
        if !preferred_start.is_empty()
            && (!preferred_start.is_ascii() || !valid_clock_time(preferred_start))
        {
            errors.push(ShiftRequestCsvRowErrorCode::InvalidPreferredStart);
        }
        if !preferred_end.is_empty()
            && (!preferred_end.is_ascii() || !valid_clock_time(preferred_end))
        {
            errors.push(ShiftRequestCsvRowErrorCode::InvalidPreferredEnd);
        }
        if submitted_at.trim().is_empty() {
            errors.push(ShiftRequestCsvRowErrorCode::BlankSubmittedAt);
        }

        if errors.is_empty() {
            let staff_date = (staff_id.to_owned(), request_date.to_owned());
            if known_request_ids.contains(request_id) {
                errors.push(ShiftRequestCsvRowErrorCode::DuplicateRequestId);
            }
            if known_staff_dates.contains(&staff_date) {
                errors.push(ShiftRequestCsvRowErrorCode::DuplicateStaffDate);
            }
            if errors.is_empty() {
                known_request_ids.insert(request_id.to_owned());
                known_staff_dates.insert(staff_date);
            }
        }

        rows.push(ShiftRequestCsvRowReport {
            line_number,
            status: if errors.is_empty() {
                ShiftRequestCsvRowStatus::Valid
            } else {
                ShiftRequestCsvRowStatus::Invalid
            },
            errors,
        });
    }

    let valid_count = rows
        .iter()
        .filter(|row| row.status == ShiftRequestCsvRowStatus::Valid)
        .count();
    let invalid_count = rows
        .iter()
        .filter(|row| row.status == ShiftRequestCsvRowStatus::Invalid)
        .count();

    Ok(ShiftRequestCsvDryRunReport {
        total_rows: rows.len(),
        valid_count,
        invalid_count,
        rows,
    })
}

/// Validates a GAS staff CSV and checks duplicate IDs/emails without writing data.
pub async fn dry_run_staff_csv(
    pool: &SqlitePool,
    input: &[u8],
) -> Result<StaffCsvDryRunReport, StaffCsvDryRunError> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let line_starts = physical_line_starts(input);
    let mut raw_headers = StringRecord::new();
    let header_line_number = physical_line_number(&line_starts, reader.position().byte());
    match reader.read_record(&mut raw_headers) {
        Ok(false) => return Err(StaffCsvDryRunError::EmptyFile),
        Ok(true) => {}
        Err(_) => {
            return Err(StaffCsvDryRunError::MalformedCsv {
                line_number: header_line_number,
            });
        }
    }

    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect::<Vec<_>>();
    let schema = staff_schema(&headers).map_err(|error| StaffCsvDryRunError::Header {
        line_number: header_line_number,
        error,
    })?;
    let expected_columns = match schema {
        StaffCsvSchema::Legacy => LEGACY_STAFF_HEADERS.len(),
        StaffCsvSchema::Extended => EXTENDED_STAFF_HEADERS.len(),
    };

    let mut raw_rows = Vec::new();
    loop {
        let line_number = physical_line_number(&line_starts, reader.position().byte());
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => raw_rows.push((line_number, record)),
            Err(_) => {
                return Err(StaffCsvDryRunError::MalformedCsv { line_number });
            }
        }
    }

    let existing_staff =
        sqlx::query_as::<_, (String, Option<String>)>("SELECT staff_id, lower(email) FROM staff")
            .fetch_all(pool)
            .await
            .map_err(|_| StaffCsvDryRunError::Database)?;
    let mut known_staff_ids = existing_staff
        .iter()
        .map(|(staff_id, _)| staff_id.clone())
        .collect::<HashSet<_>>();
    let mut known_emails = existing_staff
        .into_iter()
        .filter_map(|(_, email)| email)
        .collect::<HashSet<_>>();

    let mut rows = Vec::with_capacity(raw_rows.len());
    for (line_number, record) in raw_rows {
        if record.is_empty() {
            rows.push(StaffCsvRowReport {
                line_number,
                status: StaffCsvRowStatus::Invalid,
                errors: vec![StaffCsvRowErrorCode::EmptyRow],
            });
            continue;
        }
        if record.len() != expected_columns {
            rows.push(StaffCsvRowReport {
                line_number,
                status: StaffCsvRowStatus::Invalid,
                errors: vec![StaffCsvRowErrorCode::InvalidColumnCount],
            });
            continue;
        }

        let staff_id = record.get(0).unwrap_or_default();
        let name = record.get(1).unwrap_or_default();
        let email = record.get(2).unwrap_or_default();
        let role = record.get(3).unwrap_or_default();
        let status = record.get(5).unwrap_or_default();
        let join_date = record.get(6).unwrap_or_default();
        let mut errors = Vec::new();

        if staff_id.trim().is_empty() {
            errors.push(StaffCsvRowErrorCode::BlankStaffId);
        }
        if name.trim().is_empty() {
            errors.push(StaffCsvRowErrorCode::BlankName);
        }
        if !matches!(role, "admin" | "staff") {
            errors.push(StaffCsvRowErrorCode::InvalidRole);
        }
        if !matches!(status, "active" | "inactive") {
            errors.push(StaffCsvRowErrorCode::InvalidStatus);
        }
        if !valid_date(join_date) {
            errors.push(StaffCsvRowErrorCode::InvalidJoinDate);
        }

        if schema == StaffCsvSchema::Extended {
            let transport_cost = record.get(8).unwrap_or_default();
            if !transport_cost.is_empty()
                && !transport_cost
                    .parse::<f64>()
                    .is_ok_and(|value| value.is_finite() && value >= 0.0)
            {
                errors.push(StaffCsvRowErrorCode::InvalidTransportCost);
            }
            let shift_visibility = record.get(9).unwrap_or_default();
            if !matches!(shift_visibility, "" | "admin_only" | "none") {
                errors.push(StaffCsvRowErrorCode::InvalidShiftVisibility);
            }
        }

        if !errors.is_empty() {
            rows.push(StaffCsvRowReport {
                line_number,
                status: StaffCsvRowStatus::Invalid,
                errors,
            });
            continue;
        }

        let mut duplicate_errors = Vec::new();
        if !known_staff_ids.insert(staff_id.to_owned()) {
            duplicate_errors.push(StaffCsvRowErrorCode::DuplicateStaffId);
        }
        if !email.trim().is_empty() && !known_emails.insert(email.to_ascii_lowercase()) {
            duplicate_errors.push(StaffCsvRowErrorCode::DuplicateEmail);
        }
        let row_status = if duplicate_errors.is_empty() {
            StaffCsvRowStatus::Valid
        } else {
            StaffCsvRowStatus::Duplicate
        };
        rows.push(StaffCsvRowReport {
            line_number,
            status: row_status,
            errors: duplicate_errors,
        });
    }

    let valid_count = rows
        .iter()
        .filter(|row| row.status == StaffCsvRowStatus::Valid)
        .count();
    let duplicate_count = rows
        .iter()
        .filter(|row| row.status == StaffCsvRowStatus::Duplicate)
        .count();
    let invalid_count = rows
        .iter()
        .filter(|row| row.status == StaffCsvRowStatus::Invalid)
        .count();

    Ok(StaffCsvDryRunReport {
        schema,
        total_rows: rows.len(),
        valid_count,
        duplicate_count,
        invalid_count,
        rows,
    })
}

/// Validates the Rust store export format and checks duplicate IDs/names without writing data.
pub async fn dry_run_store_csv(
    pool: &SqlitePool,
    input: &[u8],
) -> Result<StoreCsvDryRunReport, StoreCsvDryRunError> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let line_starts = physical_line_starts(input);
    let mut raw_headers = StringRecord::new();
    let header_line_number = physical_line_number(&line_starts, reader.position().byte());
    match reader.read_record(&mut raw_headers) {
        Ok(false) => return Err(StoreCsvDryRunError::EmptyFile),
        Ok(true) => {}
        Err(_) => {
            return Err(StoreCsvDryRunError::MalformedCsv {
                line_number: header_line_number,
            });
        }
    }

    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect::<Vec<_>>();
    validate_store_headers(&headers).map_err(|error| StoreCsvDryRunError::Header {
        line_number: header_line_number,
        error,
    })?;

    let mut raw_rows = Vec::new();
    loop {
        let line_number = physical_line_number(&line_starts, reader.position().byte());
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => raw_rows.push((line_number, record)),
            Err(_) => return Err(StoreCsvDryRunError::MalformedCsv { line_number }),
        }
    }

    let existing_stores =
        sqlx::query_as::<_, (String, String)>("SELECT store_id, lower(trim(name)) FROM stores")
            .fetch_all(pool)
            .await
            .map_err(|_| StoreCsvDryRunError::Database)?;
    let mut known_store_ids = existing_stores
        .iter()
        .map(|(store_id, _)| store_id.clone())
        .collect::<HashSet<_>>();
    let mut known_store_names = existing_stores
        .into_iter()
        .map(|(_, normalized_name)| normalized_name)
        .collect::<HashSet<_>>();

    let mut rows = Vec::with_capacity(raw_rows.len());
    for (line_number, record) in raw_rows {
        if record.is_empty() {
            rows.push(StoreCsvRowReport {
                line_number,
                status: StoreCsvRowStatus::Invalid,
                errors: vec![StoreCsvRowErrorCode::EmptyRow],
            });
            continue;
        }
        if record.len() != STORE_HEADERS.len() {
            rows.push(StoreCsvRowReport {
                line_number,
                status: StoreCsvRowStatus::Invalid,
                errors: vec![StoreCsvRowErrorCode::InvalidColumnCount],
            });
            continue;
        }

        let store_id = record.get(0).unwrap_or_default();
        let name = record.get(1).unwrap_or_default();
        let timezone = record.get(2).unwrap_or_default();
        let status = record.get(3).unwrap_or_default();
        let mut errors = Vec::new();

        if store_id.trim().is_empty() {
            errors.push(StoreCsvRowErrorCode::BlankStoreId);
        } else if store_id.trim() != store_id || store_id.len() > 64 {
            errors.push(StoreCsvRowErrorCode::InvalidStoreId);
        }
        if name.trim().is_empty() {
            errors.push(StoreCsvRowErrorCode::BlankStoreName);
        } else if name.trim() != name || name.len() > 120 || name.chars().any(char::is_control) {
            errors.push(StoreCsvRowErrorCode::InvalidStoreName);
        }
        if crate::domain::StoreTimezone::parse(timezone).is_err() {
            errors.push(StoreCsvRowErrorCode::InvalidStoreTimezone);
        }
        if !matches!(status, "active" | "inactive") {
            errors.push(StoreCsvRowErrorCode::InvalidStoreStatus);
        }

        if !errors.is_empty() {
            rows.push(StoreCsvRowReport {
                line_number,
                status: StoreCsvRowStatus::Invalid,
                errors,
            });
            continue;
        }

        if !known_store_ids.insert(store_id.to_owned()) {
            errors.push(StoreCsvRowErrorCode::DuplicateStoreId);
        }
        if !known_store_names.insert(name.to_ascii_lowercase()) {
            errors.push(StoreCsvRowErrorCode::DuplicateStoreName);
        }
        rows.push(StoreCsvRowReport {
            line_number,
            status: if errors.is_empty() {
                StoreCsvRowStatus::Valid
            } else {
                StoreCsvRowStatus::Invalid
            },
            errors,
        });
    }

    let valid_count = rows
        .iter()
        .filter(|row| row.status == StoreCsvRowStatus::Valid)
        .count();
    let invalid_count = rows
        .iter()
        .filter(|row| row.status == StoreCsvRowStatus::Invalid)
        .count();

    Ok(StoreCsvDryRunReport {
        total_rows: rows.len(),
        valid_count,
        invalid_count,
        rows,
    })
}

/// Validates supported store/global settings without applying any setting values.
pub async fn dry_run_settings_csv(
    pool: &SqlitePool,
    input: &[u8],
) -> Result<SettingsCsvDryRunReport, SettingsCsvDryRunError> {
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input);
    let line_starts = physical_line_starts(input);
    let mut raw_headers = StringRecord::new();
    let header_line_number = physical_line_number(&line_starts, reader.position().byte());
    match reader.read_record(&mut raw_headers) {
        Ok(false) => return Err(SettingsCsvDryRunError::EmptyFile),
        Ok(true) => {}
        Err(_) => {
            return Err(SettingsCsvDryRunError::MalformedCsv {
                line_number: header_line_number,
            });
        }
    }

    let headers = raw_headers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            if index == 0 {
                value.strip_prefix('\u{feff}').unwrap_or(value).to_owned()
            } else {
                value.to_owned()
            }
        })
        .collect::<Vec<_>>();
    let scope = settings_scope(&headers).map_err(|error| SettingsCsvDryRunError::Header {
        line_number: header_line_number,
        error,
    })?;
    let expected_columns = match scope {
        SettingsCsvScope::Store => STORE_SETTINGS_HEADERS.len(),
        SettingsCsvScope::Global => GLOBAL_SETTINGS_HEADERS.len(),
    };

    let mut raw_rows = Vec::new();
    loop {
        let line_number = physical_line_number(&line_starts, reader.position().byte());
        let mut record = StringRecord::new();
        match reader.read_record(&mut record) {
            Ok(false) => break,
            Ok(true) => raw_rows.push((line_number, record)),
            Err(_) => return Err(SettingsCsvDryRunError::MalformedCsv { line_number }),
        }
    }

    let existing_store_ids = sqlx::query_scalar::<_, String>("SELECT store_id FROM stores")
        .fetch_all(pool)
        .await
        .map_err(|_| SettingsCsvDryRunError::Database)?
        .into_iter()
        .collect::<HashSet<_>>();

    let mut seen_settings = HashSet::new();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for (line_number, record) in raw_rows {
        if record.is_empty() {
            rows.push(SettingsCsvRowReport {
                line_number,
                status: SettingsCsvRowStatus::Invalid,
                errors: vec![SettingsCsvRowErrorCode::EmptyRow],
            });
            continue;
        }
        if record.len() != expected_columns {
            rows.push(SettingsCsvRowReport {
                line_number,
                status: SettingsCsvRowStatus::Invalid,
                errors: vec![SettingsCsvRowErrorCode::InvalidColumnCount],
            });
            continue;
        }

        let (store_id, key, value) = match scope {
            SettingsCsvScope::Store => (
                Some(record.get(0).unwrap_or_default()),
                record.get(1).unwrap_or_default(),
                record.get(2).unwrap_or_default(),
            ),
            SettingsCsvScope::Global => (
                None,
                record.get(0).unwrap_or_default(),
                record.get(1).unwrap_or_default(),
            ),
        };
        let mut errors = Vec::new();

        if let Some(store_id) = store_id {
            if store_id.trim().is_empty() {
                errors.push(SettingsCsvRowErrorCode::BlankStoreId);
            } else if store_id.trim() != store_id || store_id.len() > 64 {
                errors.push(SettingsCsvRowErrorCode::InvalidStoreId);
            } else if !existing_store_ids.contains(store_id) {
                errors.push(SettingsCsvRowErrorCode::UnknownStore);
            }
        }
        if key.trim().is_empty() {
            errors.push(SettingsCsvRowErrorCode::BlankSettingKey);
        }
        if value.trim().is_empty() {
            errors.push(SettingsCsvRowErrorCode::BlankSettingValue);
        }

        if !key.trim().is_empty() && !value.trim().is_empty() {
            match validate_setting_value(scope, key, value) {
                Ok(()) => {}
                Err(error) => errors.push(error),
            }
        }

        if errors.is_empty() {
            let identity = (store_id.unwrap_or_default().to_owned(), key.to_owned());
            if !seen_settings.insert(identity) {
                errors.push(SettingsCsvRowErrorCode::DuplicateSettingKey);
            }
        }

        rows.push(SettingsCsvRowReport {
            line_number,
            status: if errors.is_empty() {
                SettingsCsvRowStatus::Valid
            } else {
                SettingsCsvRowStatus::Invalid
            },
            errors,
        });
    }

    let valid_count = rows
        .iter()
        .filter(|row| row.status == SettingsCsvRowStatus::Valid)
        .count();
    let invalid_count = rows
        .iter()
        .filter(|row| row.status == SettingsCsvRowStatus::Invalid)
        .count();

    Ok(SettingsCsvDryRunReport {
        scope,
        total_rows: rows.len(),
        valid_count,
        invalid_count,
        rows,
    })
}

fn staff_schema(headers: &[String]) -> Result<StaffCsvSchema, StaffCsvHeaderError> {
    if headers.iter().any(|header| {
        !LEGACY_STAFF_HEADERS.contains(&header.as_str())
            && !EXTENDED_STAFF_HEADERS.contains(&header.as_str())
    }) {
        let unknown = headers
            .iter()
            .find(|header| {
                !LEGACY_STAFF_HEADERS.contains(&header.as_str())
                    && !EXTENDED_STAFF_HEADERS.contains(&header.as_str())
            })
            .expect("unknown header should be present");
        return Err(StaffCsvHeaderError::UnknownColumn(unknown.clone()));
    }

    let mut seen = HashSet::new();
    if let Some(duplicate) = headers.iter().find(|header| !seen.insert(header.as_str())) {
        return Err(StaffCsvHeaderError::DuplicateColumn(duplicate.clone()));
    }

    for required in LEGACY_STAFF_HEADERS {
        if !headers.iter().any(|header| header == required) {
            return Err(StaffCsvHeaderError::MissingColumn(required.to_owned()));
        }
    }
    let has_transport_cost = headers.iter().any(|header| header == "TransportCost");
    let has_shift_visibility = headers.iter().any(|header| header == "ShiftVisibility");
    if has_transport_cost != has_shift_visibility {
        let missing = if has_transport_cost {
            "ShiftVisibility"
        } else {
            "TransportCost"
        };
        return Err(StaffCsvHeaderError::MissingColumn(missing.to_owned()));
    }

    if headers.iter().map(String::as_str).eq(LEGACY_STAFF_HEADERS) {
        Ok(StaffCsvSchema::Legacy)
    } else if headers
        .iter()
        .map(String::as_str)
        .eq(EXTENDED_STAFF_HEADERS)
    {
        Ok(StaffCsvSchema::Extended)
    } else {
        Err(StaffCsvHeaderError::UnsupportedOrder)
    }
}

fn validate_store_headers(headers: &[String]) -> Result<(), StoreCsvHeaderError> {
    if let Some(unknown) = headers
        .iter()
        .find(|header| !STORE_HEADERS.contains(&header.as_str()))
    {
        return Err(StoreCsvHeaderError::UnknownColumn(unknown.clone()));
    }

    let mut seen = HashSet::new();
    if let Some(duplicate) = headers.iter().find(|header| !seen.insert(header.as_str())) {
        return Err(StoreCsvHeaderError::DuplicateColumn(duplicate.clone()));
    }

    for required in STORE_HEADERS {
        if !headers.iter().any(|header| header == required) {
            return Err(StoreCsvHeaderError::MissingColumn(required.to_owned()));
        }
    }
    if !headers.iter().map(String::as_str).eq(STORE_HEADERS) {
        return Err(StoreCsvHeaderError::UnsupportedOrder);
    }

    Ok(())
}

fn validate_shift_request_headers(headers: &[String]) -> Result<(), ShiftRequestCsvHeaderError> {
    if let Some(unknown) = headers
        .iter()
        .find(|header| !SHIFT_REQUEST_HEADERS.contains(&header.as_str()))
    {
        return Err(ShiftRequestCsvHeaderError::UnknownColumn(unknown.clone()));
    }

    let mut seen = HashSet::new();
    if let Some(duplicate) = headers.iter().find(|header| !seen.insert(header.as_str())) {
        return Err(ShiftRequestCsvHeaderError::DuplicateColumn(
            duplicate.clone(),
        ));
    }

    for required in SHIFT_REQUEST_HEADERS {
        if !headers.iter().any(|header| header == required) {
            return Err(ShiftRequestCsvHeaderError::MissingColumn(
                required.to_owned(),
            ));
        }
    }
    if !headers.iter().map(String::as_str).eq(SHIFT_REQUEST_HEADERS) {
        return Err(ShiftRequestCsvHeaderError::UnsupportedOrder);
    }

    Ok(())
}

fn validate_confirmed_shift_headers(
    headers: &[String],
) -> Result<(), ConfirmedShiftCsvHeaderError> {
    if let Some(unknown) = headers
        .iter()
        .find(|header| !CONFIRMED_SHIFT_HEADERS.contains(&header.as_str()))
    {
        return Err(ConfirmedShiftCsvHeaderError::UnknownColumn(unknown.clone()));
    }

    let mut seen = HashSet::new();
    if let Some(duplicate) = headers.iter().find(|header| !seen.insert(header.as_str())) {
        return Err(ConfirmedShiftCsvHeaderError::DuplicateColumn(
            duplicate.clone(),
        ));
    }

    for required in CONFIRMED_SHIFT_HEADERS {
        if !headers.iter().any(|header| header == required) {
            return Err(ConfirmedShiftCsvHeaderError::MissingColumn(
                required.to_owned(),
            ));
        }
    }
    if !headers
        .iter()
        .map(String::as_str)
        .eq(CONFIRMED_SHIFT_HEADERS)
    {
        return Err(ConfirmedShiftCsvHeaderError::UnsupportedOrder);
    }

    Ok(())
}

fn validate_attendance_headers(headers: &[String]) -> Result<(), AttendanceCsvHeaderError> {
    if let Some(unknown) = headers
        .iter()
        .find(|header| !ATTENDANCE_HEADERS.contains(&header.as_str()))
    {
        return Err(AttendanceCsvHeaderError::UnknownColumn(unknown.clone()));
    }

    let mut seen = HashSet::new();
    if let Some(duplicate) = headers.iter().find(|header| !seen.insert(header.as_str())) {
        return Err(AttendanceCsvHeaderError::DuplicateColumn(duplicate.clone()));
    }

    for required in ATTENDANCE_HEADERS {
        if !headers.iter().any(|header| header == required) {
            return Err(AttendanceCsvHeaderError::MissingColumn(required.to_owned()));
        }
    }
    if !headers.iter().map(String::as_str).eq(ATTENDANCE_HEADERS) {
        return Err(AttendanceCsvHeaderError::UnsupportedOrder);
    }

    Ok(())
}

fn settings_scope(headers: &[String]) -> Result<SettingsCsvScope, SettingsCsvHeaderError> {
    let mut seen = HashSet::new();
    if let Some(duplicate) = headers.iter().find(|header| !seen.insert(header.as_str())) {
        return Err(SettingsCsvHeaderError::DuplicateColumn(duplicate.clone()));
    }

    if headers
        .iter()
        .any(|header| header.as_str() != "StoreId" && header != "Key" && header != "Value")
    {
        let unknown = headers
            .iter()
            .find(|header| {
                header.as_str() != "StoreId"
                    && header.as_str() != "Key"
                    && header.as_str() != "Value"
            })
            .expect("unknown settings column should be present");
        return Err(SettingsCsvHeaderError::UnknownColumn(unknown.clone()));
    }

    let scope = if headers.iter().any(|header| header == "StoreId") {
        SettingsCsvScope::Store
    } else {
        SettingsCsvScope::Global
    };
    let expected = match scope {
        SettingsCsvScope::Store => &STORE_SETTINGS_HEADERS[..],
        SettingsCsvScope::Global => &GLOBAL_SETTINGS_HEADERS[..],
    };
    for required in expected {
        if !headers.iter().any(|header| header == required) {
            return Err(SettingsCsvHeaderError::MissingColumn(
                (*required).to_owned(),
            ));
        }
    }
    if !headers
        .iter()
        .map(String::as_str)
        .eq(expected.iter().copied())
    {
        return Err(SettingsCsvHeaderError::UnsupportedOrder);
    }

    Ok(scope)
}

fn validate_setting_value(
    scope: SettingsCsvScope,
    key: &str,
    value: &str,
) -> Result<(), SettingsCsvRowErrorCode> {
    let max_value_length = match scope {
        SettingsCsvScope::Store => 256,
        SettingsCsvScope::Global => 2048,
    };
    if value.len() > max_value_length {
        return Err(SettingsCsvRowErrorCode::InvalidSettingValue);
    }

    match scope {
        SettingsCsvScope::Store => match key {
            "timezone" => crate::domain::StoreTimezone::parse(value)
                .map(|_| ())
                .map_err(|_| SettingsCsvRowErrorCode::InvalidTimezone),
            "calendarId"
                if value.len() <= 256
                    && value == value.trim()
                    && !value.chars().any(char::is_control) =>
            {
                Ok(())
            }
            "defaultShiftStart" | "defaultShiftEnd" | "serviceHoursStart" | "serviceHoursEnd"
                if valid_clock_time(value) =>
            {
                Ok(())
            }
            "calendarId" | "defaultShiftStart" | "defaultShiftEnd" | "serviceHoursStart"
            | "serviceHoursEnd" => Err(SettingsCsvRowErrorCode::InvalidSettingValue),
            _ => Err(SettingsCsvRowErrorCode::UnknownSettingKey),
        },
        SettingsCsvScope::Global => match key {
            "shiftRequestDeadlineDay" => value
                .parse::<u8>()
                .is_ok_and(|day| (1..=31).contains(&day) && day.to_string() == value)
                .then_some(())
                .ok_or(SettingsCsvRowErrorCode::InvalidSettingValue),
            "payrollBreakSettings" => serde_json::from_str::<PayrollBreakSettings>(value)
                .is_ok_and(|settings| settings.is_valid())
                .then_some(())
                .ok_or(SettingsCsvRowErrorCode::InvalidSettingValue),
            "payrollNightSettings" => serde_json::from_str::<PayrollNightSettings>(value)
                .is_ok_and(|settings| settings.is_valid())
                .then_some(())
                .ok_or(SettingsCsvRowErrorCode::InvalidSettingValue),
            "payrollOvertimeSettings" => serde_json::from_str::<PayrollOvertimeSettings>(value)
                .is_ok_and(|settings| settings.is_valid())
                .then_some(())
                .ok_or(SettingsCsvRowErrorCode::InvalidSettingValue),
            "selfEditWindowMinutes" => {
                serde_json::from_str::<AttendanceSelfEditWindowSettings>(value)
                    .is_ok_and(|settings| settings.is_valid())
                    .then_some(())
                    .ok_or(SettingsCsvRowErrorCode::InvalidSettingValue)
            }
            "passcodeLoginEnabled" => serde_json::from_str::<PasscodeLoginSettings>(value)
                .is_ok()
                .then_some(())
                .ok_or(SettingsCsvRowErrorCode::InvalidSettingValue),
            "googleLoginEnabled" => serde_json::from_str::<GoogleLoginSettings>(value)
                .is_ok()
                .then_some(())
                .ok_or(SettingsCsvRowErrorCode::InvalidSettingValue),
            _ => Err(SettingsCsvRowErrorCode::UnknownSettingKey),
        },
    }
}

fn valid_clock_time(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 5
        && bytes[2] == b':'
        && bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[3].is_ascii_digit()
        && bytes[4].is_ascii_digit()
        && value[..2].parse::<u8>().is_ok_and(|hour| hour <= 23)
        && value[3..].parse::<u8>().is_ok_and(|minute| minute <= 59)
}

fn valid_date(value: &str) -> bool {
    value.len() == 10
        && NaiveDate::parse_from_str(value, "%Y-%m-%d")
            .is_ok_and(|date| date.format("%Y-%m-%d").to_string() == value)
}

fn valid_month(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 7
        && bytes[4] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..].iter().all(u8::is_ascii_digit)
        && value[..4].parse::<i32>().is_ok_and(|year| {
            value[5..]
                .parse::<u32>()
                .is_ok_and(|month| NaiveDate::from_ymd_opt(year, month, 1).is_some())
        })
}

fn physical_line_starts(input: &[u8]) -> Vec<usize> {
    let mut starts = vec![0];
    let mut index = 0;
    while index < input.len() {
        match input[index] {
            b'\r' if input.get(index + 1) == Some(&b'\n') => {
                index += 2;
                starts.push(index);
            }
            b'\r' | b'\n' => {
                index += 1;
                starts.push(index);
            }
            _ => index += 1,
        }
    }
    starts
}

fn physical_line_number(line_starts: &[usize], byte_offset: u64) -> u64 {
    // csv's CRLF cursor is one byte before the next record's actual first
    // character, so include the following byte when locating its line.
    let byte_offset = usize::try_from(byte_offset)
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    line_starts
        .partition_point(|line_start| *line_start <= byte_offset)
        .max(1) as u64
}
