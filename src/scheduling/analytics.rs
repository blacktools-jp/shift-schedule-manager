use crate::payroll::{PayrollSettings, ShiftPayInput, calc_auto_break_minutes, calc_shift_pay};
use crate::scheduling::{
    DraftLaborShift, HeadcountRule, MonthlyHeadcountRule, ShiftDeviationStaff, StaffingShift,
    analyze_staffing_coverage, format_minutes, is_valid_iso_date, is_valid_time, month_day_count,
    time_range_to_minutes,
};
use crate::shift_interval::parse_shift_interval;
use chrono::{DateTime, Datelike, Duration, NaiveDate, Timelike, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, QueryBuilder, Sqlite, SqlitePool};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};

const BATCH_QUERY_LIMIT: usize = 500;
pub(super) const MINUTES_PER_DAY: i64 = 1440;
const MAX_HINTS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HistoricalSourceKind {
    ConfirmedShifts,
    Attendance,
    Blended,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShiftTimeBand {
    pub band_id: String,
    pub label: String,
    pub start_time: String,
    pub end_time: String,
}

/// 店舗ローカル日付に正規化された実在席区間（0 <= start_minute < end_minute <= 1440）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoricalWorkSpan {
    pub store_id: String,
    pub staff_id: String,
    pub work_date: String,
    pub weekday: i64,
    pub start_minute: i64,
    pub end_minute: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadcountEstimationConfig {
    pub slot_minutes: i64,
    pub percentile: u8,
    pub trim_outliers_iqr: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateRequestInterval {
    pub staff_id: String,
    pub request_date: String,
    pub start_time: String,
    pub end_time: String,
    pub preferred_store_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveWageSpan {
    pub staff_id: String,
    pub effective_from: String,
    pub effective_to: Option<String>,
    pub hourly_wage: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StaffTimeBandFairness {
    pub staff_id: String,
    pub staff_name: String,
    pub total_shifts: usize,
    pub weekend_shifts: usize,
    pub band_counts: BTreeMap<String, usize>,
    pub discretionary_days: usize,
    pub discretionary_skew_ratio: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpreadStats {
    pub min: f64,
    pub max: f64,
    pub spread: f64,
    pub mean: f64,
    pub std_dev: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StaffSnapshotMetrics {
    pub staff_id: String,
    pub staff_name: String,
    pub assigned_days: usize,
    pub assigned_bound_hours: f64,
    pub assigned_worked_hours: f64,
    pub requested_days: usize,
    pub requested_hours: f64,
    pub matched_request_hours: f64,
    pub unrequested_assigned_days: usize,
    pub day_fulfillment_rate: Option<f64>,
    pub hour_fulfillment_rate: Option<f64>,
    pub weekend_days: usize,
    pub max_consecutive_work_days: usize,
    pub short_interval_count: usize,
    pub band_counts: BTreeMap<String, usize>,
    pub discretionary_skew_ratio: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortageHotspotHint {
    pub shift_date: String,
    pub start_time: String,
    pub end_time: String,
    pub shortage_count: i64,
    pub available_requesting_staff_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FairnessSwapHint {
    pub shift_date: String,
    pub staff_a_id: String,
    pub staff_a_band_id: String,
    pub staff_b_id: String,
    pub staff_b_band_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShiftPlanSnapshotReport {
    pub store_id: String,
    pub target_month: String,
    pub total_shifts: usize,
    pub total_bound_hours: f64,
    pub total_worked_hours: f64,
    pub estimated_labor_cost_yen: Option<i64>,
    pub missing_wage_staff_ids: Vec<String>,
    pub overall_day_fulfillment_rate: Option<f64>,
    pub overall_hour_fulfillment_rate: Option<f64>,
    pub coverage_shortage_intervals: usize,
    pub coverage_shortage_hours: f64,
    pub coverage_excess_intervals: usize,
    pub coverage_rate_percent: Option<u8>,
    pub unfilled_slot_count: usize,
    pub satisfaction_score: u8,
    pub short_interval_count: usize,
    pub reason_tags: Vec<String>,
    pub summary_badge: String,
    pub assigned_hours_spread: SpreadStats,
    pub fulfillment_rate_spread: Option<SpreadStats>,
    pub weekend_days_spread: SpreadStats,
    pub staff_metrics: Vec<StaffSnapshotMetrics>,
    pub shortage_hints: Vec<ShortageHotspotHint>,
    pub fairness_swap_hints: Vec<FairnessSwapHint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoricalAnalysisError {
    InvalidInput(&'static str),
}

impl Display for HistoricalAnalysisError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(reason) => write!(f, "invalid historical analysis input: {reason}"),
        }
    }
}

impl Error for HistoricalAnalysisError {}

#[derive(Debug)]
pub enum HistoricalLoadError {
    InvalidInput(&'static str),
    StoreNotFound,
    InvalidStoreTimezone,
    Database(sqlx::Error),
}

impl Display for HistoricalLoadError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(reason) => write!(f, "invalid historical query input: {reason}"),
            Self::StoreNotFound => f.write_str("store not found"),
            Self::InvalidStoreTimezone => f.write_str("store timezone is invalid"),
            Self::Database(_) => f.write_str("failed to load historical work spans"),
        }
    }
}

impl Error for HistoricalLoadError {}

fn round1(value: f64) -> f64 {
    let rounded = (value * 10.0).round() / 10.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

fn round3(value: f64) -> f64 {
    let rounded = (value * 1000.0).round() / 1000.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

pub(super) fn parse_minute_allow_2400(value: &str) -> Option<i64> {
    if value == "24:00" {
        return Some(MINUTES_PER_DAY);
    }
    if !is_valid_time(value) {
        return None;
    }
    let (hours, minutes) = value.split_once(':')?;
    let hours = hours.parse::<i64>().ok()?;
    let minutes = minutes.parse::<i64>().ok()?;
    Some(hours * 60 + minutes)
}

fn parse_iso_weekday(date: &str) -> Option<i64> {
    if !is_valid_iso_date(date) {
        return None;
    }
    NaiveDate::parse_from_str(date, "%Y-%m-%d")
        .ok()
        .map(|parsed| i64::from(parsed.weekday().num_days_from_sunday()))
}

fn compute_spread_stats(values: &[f64]) -> SpreadStats {
    if values.is_empty() {
        return SpreadStats {
            min: 0.0,
            max: 0.0,
            spread: 0.0,
            mean: 0.0,
            std_dev: 0.0,
        };
    }
    let mut min = f64::INFINITY;
    let mut max = f64::NEG_INFINITY;
    let mut sum = 0.0;
    for &value in values {
        if value < min {
            min = value;
        }
        if value > max {
            max = value;
        }
        sum += value;
    }
    let count = values.len() as f64;
    let mean = sum / count;
    let variance = values
        .iter()
        .map(|value| (value - mean).powi(2))
        .sum::<f64>()
        / count;
    let std_dev = variance.max(0.0).sqrt();
    SpreadStats {
        min: round1(min),
        max: round1(max),
        spread: round1(max - min),
        mean: round1(mean),
        std_dev: round1(std_dev),
    }
}

fn merge_minute_intervals(mut intervals: Vec<(i64, i64)>) -> Vec<(i64, i64)> {
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable();
    let mut merged: Vec<(i64, i64)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn nearest_rank(sorted: &[i64], percentile: u8) -> i64 {
    let idx = (usize::from(percentile) * sorted.len())
        .div_ceil(100)
        .saturating_sub(1);
    sorted[idx]
}

fn validate_work_span(
    span: &HistoricalWorkSpan,
    expected_store_id: Option<&str>,
) -> Result<(), HistoricalAnalysisError> {
    if span.store_id.trim().is_empty() {
        return Err(HistoricalAnalysisError::InvalidInput(
            "span store_id must not be blank",
        ));
    }
    if let Some(expected) = expected_store_id
        && span.store_id != expected
    {
        return Err(HistoricalAnalysisError::InvalidInput(
            "span store_id does not match requested store_id",
        ));
    }
    if span.staff_id.trim().is_empty() {
        return Err(HistoricalAnalysisError::InvalidInput(
            "span staff_id must not be blank",
        ));
    }
    if parse_iso_weekday(&span.work_date) != Some(span.weekday) {
        return Err(HistoricalAnalysisError::InvalidInput(
            "span weekday does not match work_date",
        ));
    }
    if span.start_minute < 0
        || span.end_minute > MINUTES_PER_DAY
        || span.end_minute <= span.start_minute
    {
        return Err(HistoricalAnalysisError::InvalidInput(
            "span minute range is invalid",
        ));
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct ParsedTimeBand {
    pub(super) band_id: String,
    pub(super) start: i64,
    pub(super) end: i64,
}

pub(super) fn validate_and_parse_time_bands(
    time_bands: &[ShiftTimeBand],
) -> Result<Vec<ParsedTimeBand>, HistoricalAnalysisError> {
    let mut seen_ids = BTreeSet::new();
    let mut parsed = Vec::with_capacity(time_bands.len());
    for band in time_bands {
        if band.band_id.trim().is_empty() || band.band_id == "other" {
            return Err(HistoricalAnalysisError::InvalidInput(
                "time_band band_id is invalid",
            ));
        }
        if !seen_ids.insert(band.band_id.as_str()) {
            return Err(HistoricalAnalysisError::InvalidInput(
                "duplicate time_band band_id",
            ));
        }
        if band.label.trim().is_empty() {
            return Err(HistoricalAnalysisError::InvalidInput(
                "time_band label must not be blank",
            ));
        }
        let start = parse_minute_allow_2400(&band.start_time)
            .filter(|&minute| minute < MINUTES_PER_DAY)
            .ok_or(HistoricalAnalysisError::InvalidInput(
                "time_band start_time is invalid",
            ))?;
        let end = parse_minute_allow_2400(&band.end_time).ok_or(
            HistoricalAnalysisError::InvalidInput("time_band end_time is invalid"),
        )?;
        if end <= start {
            return Err(HistoricalAnalysisError::InvalidInput(
                "time_band end_time must be after start_time",
            ));
        }
        parsed.push(ParsedTimeBand {
            band_id: band.band_id.clone(),
            start,
            end,
        });
    }
    Ok(parsed)
}

pub(super) fn validate_staff_list(
    staff: &[ShiftDeviationStaff],
) -> Result<BTreeMap<&str, &str>, HistoricalAnalysisError> {
    let mut map = BTreeMap::new();
    for person in staff {
        if person.staff_id.trim().is_empty() || person.staff_name.trim().is_empty() {
            return Err(HistoricalAnalysisError::InvalidInput(
                "staff_id and staff_name must not be blank",
            ));
        }
        if map
            .insert(person.staff_id.as_str(), person.staff_name.as_str())
            .is_some()
        {
            return Err(HistoricalAnalysisError::InvalidInput("duplicate staff_id"));
        }
    }
    Ok(map)
}

pub(super) type RequestIntervalMap = BTreeMap<(String, String), Vec<(i64, i64)>>;

fn lookup_merged_requests<'a>(
    merged_requests: &'a RequestIntervalMap,
    staff_id: &str,
    date: &str,
) -> Option<&'a [(i64, i64)]> {
    merged_requests
        .get(&(staff_id.to_owned(), date.to_owned()))
        .map(Vec::as_slice)
}

pub(super) fn validate_and_index_requests(
    store_id: &str,
    requests: &[CandidateRequestInterval],
    target_month: Option<&str>,
) -> Result<RequestIntervalMap, HistoricalAnalysisError> {
    let mut by_staff_date: BTreeMap<(String, String), Vec<(i64, i64)>> = BTreeMap::new();
    let month_prefix = target_month.map(|month| format!("{month}-"));
    for request in requests {
        if request.staff_id.trim().is_empty() || !is_valid_iso_date(&request.request_date) {
            return Err(HistoricalAnalysisError::InvalidInput(
                "request staff_id or request_date is invalid",
            ));
        }
        if request
            .preferred_store_id
            .as_deref()
            .is_some_and(|preferred| preferred.trim().is_empty())
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "preferred_store_id must not be blank",
            ));
        }
        let start = parse_minute_allow_2400(&request.start_time)
            .filter(|&minute| minute < MINUTES_PER_DAY)
            .ok_or(HistoricalAnalysisError::InvalidInput(
                "request start_time is invalid",
            ))?;
        let end = parse_minute_allow_2400(&request.end_time).ok_or(
            HistoricalAnalysisError::InvalidInput("request end_time is invalid"),
        )?;
        if end <= start {
            return Err(HistoricalAnalysisError::InvalidInput(
                "request end_time must be after start_time",
            ));
        }
        if let Some(prefix) = &month_prefix
            && !request.request_date.starts_with(prefix)
        {
            continue;
        }
        if request
            .preferred_store_id
            .as_deref()
            .is_some_and(|preferred| preferred != store_id)
        {
            continue;
        }
        by_staff_date
            .entry((request.staff_id.clone(), request.request_date.clone()))
            .or_default()
            .push((start, end));
    }
    for intervals in by_staff_date.values_mut() {
        let raw = std::mem::take(intervals);
        *intervals = merge_minute_intervals(raw);
    }
    Ok(by_staff_date)
}

pub(super) fn classify_shift_band<'a>(
    start: i64,
    end: i64,
    bands: &'a [ParsedTimeBand],
) -> &'a str {
    let duration = end - start;
    let mut best: Option<(i64, i64, usize, &'a str)> = None;
    for (index, band) in bands.iter().enumerate() {
        let overlap = (end.min(band.end) - start.max(band.start)).max(0);
        if overlap * 2 < duration {
            continue;
        }
        let start_diff = (start - band.start).abs();
        let better = match best {
            None => true,
            Some((best_overlap, best_diff, best_idx, _)) => {
                overlap > best_overlap
                    || (overlap == best_overlap
                        && (start_diff < best_diff
                            || (start_diff == best_diff && index < best_idx)))
            }
        };
        if better {
            best = Some((overlap, start_diff, index, band.band_id.as_str()));
        }
    }
    best.map_or("other", |(_, _, _, band_id)| band_id)
}

fn interval_overlap_sum(target: (i64, i64), intervals: &[(i64, i64)]) -> i64 {
    intervals
        .iter()
        .map(|&(start, end)| (target.1.min(end) - target.0.max(start)).max(0))
        .sum()
}

fn intervals_contain(intervals: &[(i64, i64)], start: i64, end: i64) -> bool {
    intervals
        .iter()
        .any(|&(req_start, req_end)| req_start <= start && end <= req_end)
}

pub(super) fn is_discretionary_day(
    request_intervals: &[(i64, i64)],
    bands: &[ParsedTimeBand],
) -> bool {
    let eligible_count = bands
        .iter()
        .filter(|band| {
            let threshold = (band.end - band.start).min(240) / 2;
            interval_overlap_sum((band.start, band.end), request_intervals) >= threshold
        })
        .count();
    eligible_count >= 2
}

struct FairnessComputed {
    total_shifts: usize,
    weekend_shifts: usize,
    band_counts: BTreeMap<String, usize>,
    discretionary_days: usize,
    discretionary_skew_ratio: Option<f64>,
}

struct StaffFairnessAcc<'a> {
    total_shifts: usize,
    weekend_shifts: usize,
    band_counts: BTreeMap<String, usize>,
    discretionary_days: usize,
    discretionary_bands: BTreeMap<&'a str, usize>,
}

fn compute_fairness_by_staff<'a>(
    staff_ids: impl Iterator<Item = &'a str>,
    bands: &[ParsedTimeBand],
    shifts: &[(&str, &str, i64, i64, i64)], // (staff_id, date, weekday, start, end)
    merged_requests: &RequestIntervalMap,
) -> BTreeMap<&'a str, FairnessComputed> {
    let mut initial_counts = BTreeMap::new();
    for band in bands {
        initial_counts.insert(band.band_id.clone(), 0usize);
    }
    let mut acc: BTreeMap<&str, StaffFairnessAcc<'_>> = BTreeMap::new();
    for staff_id in staff_ids {
        acc.insert(
            staff_id,
            StaffFairnessAcc {
                total_shifts: 0,
                weekend_shifts: 0,
                band_counts: initial_counts.clone(),
                discretionary_days: 0,
                discretionary_bands: BTreeMap::new(),
            },
        );
    }

    for &(staff_id, date, weekday, start, end) in shifts {
        let Some(entry) = acc.get_mut(staff_id) else {
            continue;
        };
        entry.total_shifts += 1;
        if weekday == 0 || weekday == 6 {
            entry.weekend_shifts += 1;
        }
        let band_id = classify_shift_band(start, end, bands);
        *entry.band_counts.entry(band_id.to_owned()).or_insert(0) += 1;

        if band_id != "other"
            && let Some(req_intervals) = lookup_merged_requests(merged_requests, staff_id, date)
            && is_discretionary_day(req_intervals, bands)
        {
            entry.discretionary_days += 1;
            *entry.discretionary_bands.entry(band_id).or_insert(0) += 1;
        }
    }

    acc.into_iter()
        .map(|(staff_id, entry)| {
            let discretionary_skew_ratio = if entry.discretionary_days >= 2 {
                let max_band = entry
                    .discretionary_bands
                    .values()
                    .copied()
                    .max()
                    .unwrap_or(0);
                Some(round3(max_band as f64 / entry.discretionary_days as f64))
            } else {
                None
            };
            (
                staff_id,
                FairnessComputed {
                    total_shifts: entry.total_shifts,
                    weekend_shifts: entry.weekend_shifts,
                    band_counts: entry.band_counts,
                    discretionary_days: entry.discretionary_days,
                    discretionary_skew_ratio,
                },
            )
        })
        .collect()
}

/// 1. 過去実績から曜日×時間帯ごとの所要人数（非重複 HeadcountRule 列）を推定する
pub fn estimate_headcount_rules_from_history(
    store_id: &str,
    spans: &[HistoricalWorkSpan],
    config: &HeadcountEstimationConfig,
) -> Result<Vec<HeadcountRule>, HistoricalAnalysisError> {
    if store_id.trim().is_empty() {
        return Err(HistoricalAnalysisError::InvalidInput(
            "store_id must not be blank",
        ));
    }
    if !matches!(config.slot_minutes, 15 | 30 | 60) {
        return Err(HistoricalAnalysisError::InvalidInput(
            "slot_minutes must be 15, 30, or 60",
        ));
    }
    if !(1..=100).contains(&config.percentile) {
        return Err(HistoricalAnalysisError::InvalidInput(
            "percentile must be between 1 and 100",
        ));
    }
    for span in spans {
        validate_work_span(span, Some(store_id))?;
    }
    if spans.is_empty() {
        return Ok(Vec::new());
    }

    type StaffDateSpans<'a> = BTreeMap<&'a str, BTreeMap<&'a str, Vec<(i64, i64)>>>;
    // (weekday, work_date, staff_id) -> merged intervals
    let mut grouped: BTreeMap<i64, StaffDateSpans<'_>> = BTreeMap::new();
    for span in spans {
        grouped
            .entry(span.weekday)
            .or_default()
            .entry(span.work_date.as_str())
            .or_default()
            .entry(span.staff_id.as_str())
            .or_default()
            .push((span.start_minute, span.end_minute));
    }
    for dates in grouped.values_mut() {
        for staff_map in dates.values_mut() {
            for ivs in staff_map.values_mut() {
                let raw = std::mem::take(ivs);
                *ivs = merge_minute_intervals(raw);
            }
        }
    }

    let slot_count = MINUTES_PER_DAY / config.slot_minutes;
    let overlap_threshold = (config.slot_minutes + 1) / 2;
    let mut rules = Vec::new();

    for (weekday, dates) in grouped {
        let mut slot_requirements = Vec::with_capacity(slot_count as usize);
        for slot_idx in 0..slot_count {
            let slot_start = slot_idx * config.slot_minutes;
            let slot_end = slot_start + config.slot_minutes;
            let mut counts: Vec<i64> = Vec::with_capacity(dates.len());
            for staff_map in dates.values() {
                let active_staff = staff_map
                    .values()
                    .filter(|ivs| {
                        interval_overlap_sum((slot_start, slot_end), ivs) >= overlap_threshold
                    })
                    .count() as i64;
                counts.push(active_staff);
            }
            counts.sort_unstable();
            let filtered = if config.trim_outliers_iqr && counts.len() >= 4 {
                let q1 = nearest_rank(&counts, 25);
                let q3 = nearest_rank(&counts, 75);
                let iqr = (q3 - q1) as f64;
                let low = q1 as f64 - 1.5 * iqr;
                let high = q3 as f64 + 1.5 * iqr;
                let kept: Vec<i64> = counts
                    .iter()
                    .copied()
                    .filter(|&count| {
                        let val = count as f64;
                        val >= low && val <= high
                    })
                    .collect();
                if kept.is_empty() { counts } else { kept }
            } else {
                counts
            };
            let required = nearest_rank(&filtered, config.percentile).clamp(0, 100);
            if required >= 1 {
                slot_requirements.push((slot_start, slot_end, required));
            }
        }

        let mut merged_slots: Vec<(i64, i64, i64)> = Vec::new();
        for (start, end, req) in slot_requirements {
            if let Some(last) = merged_slots.last_mut()
                && last.1 == start
                && last.2 == req
            {
                last.1 = end;
            } else {
                merged_slots.push((start, end, req));
            }
        }

        for (start, end, required_count) in merged_slots {
            let end_time = if end == MINUTES_PER_DAY {
                "23:59".to_owned()
            } else {
                format_minutes(end)
            };
            rules.push(HeadcountRule {
                store_id: store_id.to_owned(),
                weekday,
                start_time: format_minutes(start),
                end_time,
                required_count,
            });
        }
    }

    Ok(rules)
}

/// 2. 過去実績の開始・終了時刻クラスタから代表的な時間帯区分（最大 max_bands 件）を自動抽出する
pub fn discover_shift_time_bands(
    spans: &[HistoricalWorkSpan],
    max_bands: usize,
) -> Result<Vec<ShiftTimeBand>, HistoricalAnalysisError> {
    if !(1..=8).contains(&max_bands) {
        return Err(HistoricalAnalysisError::InvalidInput(
            "max_bands must be between 1 and 8",
        ));
    }
    for span in spans {
        validate_work_span(span, None)?;
    }
    if spans.is_empty() {
        return Ok(Vec::new());
    }

    // Merge split intervals of same (store_id, work_date, staff_id) into outer shift span
    let mut outer_shifts: BTreeMap<(&str, &str, &str), (i64, i64)> = BTreeMap::new();
    for span in spans {
        let entry = outer_shifts
            .entry((
                span.store_id.as_str(),
                span.work_date.as_str(),
                span.staff_id.as_str(),
            ))
            .or_insert((span.start_minute, span.end_minute));
        entry.0 = entry.0.min(span.start_minute);
        entry.1 = entry.1.max(span.end_minute);
    }

    let mut quantized_counts: BTreeMap<(i64, i64), usize> = BTreeMap::new();
    for (start, end) in outer_shifts.into_values() {
        let q_start = (((start + 15) / 30) * 30).clamp(0, MINUTES_PER_DAY - 30);
        let q_end = (((end + 15) / 30) * 30).clamp(q_start + 30, MINUTES_PER_DAY);
        *quantized_counts.entry((q_start, q_end)).or_insert(0) += 1;
    }

    let mut ranked: Vec<((i64, i64), usize)> = quantized_counts.into_iter().collect();
    ranked.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));

    struct Cluster {
        center: (i64, i64),
        total_count: usize,
    }
    let mut clusters: Vec<Cluster> = Vec::new();
    for ((q_start, q_end), count) in ranked {
        let mut best_match: Option<(usize, i64)> = None;
        for (idx, cluster) in clusters.iter().enumerate() {
            let dist = (q_start - cluster.center.0).abs() + (q_end - cluster.center.1).abs();
            if dist <= 60 && best_match.is_none_or(|(_, best_dist)| dist < best_dist) {
                best_match = Some((idx, dist));
            }
        }
        if let Some((idx, _)) = best_match {
            clusters[idx].total_count += count;
        } else {
            clusters.push(Cluster {
                center: (q_start, q_end),
                total_count: count,
            });
        }
    }

    clusters.sort_by(|left, right| {
        right
            .total_count
            .cmp(&left.total_count)
            .then_with(|| left.center.cmp(&right.center))
    });
    clusters.truncate(max_bands);
    clusters.sort_by_key(|cluster| cluster.center);

    let count = clusters.len();
    let base_labels: Vec<&'static str> = match count {
        1 => vec!["通し"],
        2 => vec!["早番", "遅番"],
        3 => vec!["早番", "中番", "遅番"],
        _ => clusters
            .iter()
            .map(|cluster| {
                let start = cluster.center.0;
                if start < 720 {
                    "早番"
                } else if start < 960 {
                    "中番"
                } else if start < 1200 {
                    "遅番"
                } else {
                    "夜勤"
                }
            })
            .collect(),
    };

    let mut label_totals: BTreeMap<&str, usize> = BTreeMap::new();
    for &label in &base_labels {
        *label_totals.entry(label).or_insert(0) += 1;
    }
    let mut label_seen: BTreeMap<&str, usize> = BTreeMap::new();

    Ok(clusters
        .into_iter()
        .zip(base_labels)
        .enumerate()
        .map(|(idx, (cluster, base))| {
            let total = label_totals.get(base).copied().unwrap_or(1);
            let label = if total > 1 {
                let seq = label_seen.entry(base).or_insert(0);
                *seq += 1;
                format!("{base}{seq}")
            } else {
                base.to_owned()
            };
            let end_time = if cluster.center.1 == MINUTES_PER_DAY {
                "24:00".to_owned()
            } else {
                format_minutes(cluster.center.1)
            };
            ShiftTimeBand {
                band_id: format!("band_{}", idx + 1),
                label,
                start_time: format_minutes(cluster.center.0),
                end_time,
            }
        })
        .collect())
}

/// 3. スタッフ別の時間帯担当回数・土日回数・選択可能時の偏り指標を算出する
pub fn evaluate_staff_time_band_fairness(
    store_id: &str,
    staff: &[ShiftDeviationStaff],
    time_bands: &[ShiftTimeBand],
    spans: &[HistoricalWorkSpan],
    requests: &[CandidateRequestInterval],
) -> Result<Vec<StaffTimeBandFairness>, HistoricalAnalysisError> {
    if store_id.trim().is_empty() {
        return Err(HistoricalAnalysisError::InvalidInput(
            "store_id must not be blank",
        ));
    }
    let staff_map = validate_staff_list(staff)?;
    let parsed_bands = validate_and_parse_time_bands(time_bands)?;
    for span in spans {
        validate_work_span(span, Some(store_id))?;
        if !staff_map.contains_key(span.staff_id.as_str()) {
            return Err(HistoricalAnalysisError::InvalidInput(
                "unknown staff_id in spans",
            ));
        }
    }
    let merged_requests = validate_and_index_requests(store_id, requests, None)?;

    let mut outer_shifts: BTreeMap<(&str, &str), (i64, i64, i64)> = BTreeMap::new();
    for span in spans {
        let entry = outer_shifts
            .entry((span.staff_id.as_str(), span.work_date.as_str()))
            .or_insert((span.weekday, span.start_minute, span.end_minute));
        entry.1 = entry.1.min(span.start_minute);
        entry.2 = entry.2.max(span.end_minute);
    }

    let shift_tuples: Vec<(&str, &str, i64, i64, i64)> = outer_shifts
        .into_iter()
        .map(|((staff_id, date), (weekday, start, end))| (staff_id, date, weekday, start, end))
        .collect();

    let mut computed = compute_fairness_by_staff(
        staff.iter().map(|person| person.staff_id.as_str()),
        &parsed_bands,
        &shift_tuples,
        &merged_requests,
    );

    Ok(staff
        .iter()
        .map(|person| {
            let item = computed
                .remove(person.staff_id.as_str())
                .unwrap_or(FairnessComputed {
                    total_shifts: 0,
                    weekend_shifts: 0,
                    band_counts: BTreeMap::new(),
                    discretionary_days: 0,
                    discretionary_skew_ratio: None,
                });
            StaffTimeBandFairness {
                staff_id: person.staff_id.clone(),
                staff_name: person.staff_name.clone(),
                total_shifts: item.total_shifts,
                weekend_shifts: item.weekend_shifts,
                band_counts: item.band_counts,
                discretionary_days: item.discretionary_days,
                discretionary_skew_ratio: item.discretionary_skew_ratio,
            }
        })
        .collect())
}

fn validate_wage_spans(
    wage_spans: &[EffectiveWageSpan],
) -> Result<BTreeMap<&str, Vec<&EffectiveWageSpan>>, HistoricalAnalysisError> {
    let mut by_staff: BTreeMap<&str, Vec<&EffectiveWageSpan>> = BTreeMap::new();
    for span in wage_spans {
        if span.staff_id.trim().is_empty()
            || !is_valid_iso_date(&span.effective_from)
            || !span.hourly_wage.is_finite()
            || span.hourly_wage < 0.0
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "wage_span staff_id, effective_from, or hourly_wage is invalid",
            ));
        }
        if let Some(effective_to) = span.effective_to.as_deref()
            && (!is_valid_iso_date(effective_to) || effective_to < span.effective_from.as_str())
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "wage_span effective_to is invalid",
            ));
        }
        by_staff
            .entry(span.staff_id.as_str())
            .or_default()
            .push(span);
    }

    for spans in by_staff.values_mut() {
        spans.sort_by(|left, right| left.effective_from.cmp(&right.effective_from));
        for pair in spans.windows(2) {
            let overlaps = match pair[0].effective_to.as_deref() {
                None => true,
                Some(prev_to) => pair[1].effective_from.as_str() <= prev_to,
            };
            if overlaps {
                return Err(HistoricalAnalysisError::InvalidInput(
                    "overlapping wage_spans for staff",
                ));
            }
        }
    }
    Ok(by_staff)
}

fn lookup_effective_wage(
    wages_by_staff: &BTreeMap<&str, Vec<&EffectiveWageSpan>>,
    staff_id: &str,
    date: &str,
) -> Option<f64> {
    wages_by_staff.get(staff_id)?.iter().find_map(|span| {
        let after_start = span.effective_from.as_str() <= date;
        let before_end = span
            .effective_to
            .as_deref()
            .is_none_or(|effective_to| date <= effective_to);
        (after_start && before_end).then_some(span.hourly_wage)
    })
}

fn max_consecutive_days_in_month(all_dates: &BTreeSet<NaiveDate>, month_start: NaiveDate) -> usize {
    let mut best = 0usize;
    let mut prev: Option<NaiveDate> = None;
    let mut run_len = 0usize;
    let mut run_touches_month = false;

    for &date in all_dates {
        let contiguous = prev.is_some_and(|last| date.signed_duration_since(last).num_days() == 1);
        if contiguous {
            run_len += 1;
        } else {
            if run_touches_month {
                best = best.max(run_len);
            }
            run_len = 1;
            run_touches_month = false;
        }
        if date >= month_start {
            run_touches_month = true;
        }
        prev = Some(date);
    }
    if run_touches_month {
        best = best.max(run_len);
    }
    best
}

/// 4. 任意のシフト案（ベースプラン候補・編集中下書き・確定シフト）を即時評価する純粋関数
#[allow(clippy::too_many_arguments)]
pub fn evaluate_shift_plan_snapshot(
    store_id: &str,
    target_month: &str,
    staff: &[ShiftDeviationStaff],
    time_bands: &[ShiftTimeBand],
    requirements: &[MonthlyHeadcountRule],
    requests: &[CandidateRequestInterval],
    previous_tail_shifts: &[StaffingShift],
    proposed_shifts: &[DraftLaborShift],
    wage_spans: &[EffectiveWageSpan],
    payroll_settings: &PayrollSettings,
) -> Result<ShiftPlanSnapshotReport, HistoricalAnalysisError> {
    if store_id.trim().is_empty() || month_day_count(target_month).is_none() {
        return Err(HistoricalAnalysisError::InvalidInput(
            "store_id or target_month is invalid",
        ));
    }
    let staff_map = validate_staff_list(staff)?;
    let parsed_bands = validate_and_parse_time_bands(time_bands)?;
    calc_auto_break_minutes(0.0, payroll_settings)
        .map_err(|_| HistoricalAnalysisError::InvalidInput("payroll_settings is invalid"))?;
    let wages_by_staff = validate_wage_spans(wage_spans)?;
    let merged_requests = validate_and_index_requests(store_id, requests, Some(target_month))?;

    let month_prefix = format!("{target_month}-");
    let month_start_str = format!("{target_month}-01");
    let month_start_date = NaiveDate::parse_from_str(&month_start_str, "%Y-%m-%d")
        .map_err(|_| HistoricalAnalysisError::InvalidInput("target_month is invalid"))?;

    for rule in requirements {
        if rule.store_id != store_id
            || !is_valid_iso_date(&rule.shift_date)
            || !rule.shift_date.starts_with(&month_prefix)
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "requirement store_id or shift_date is invalid",
            ));
        }
    }

    let mut tail_dates_by_staff: BTreeMap<&str, BTreeSet<NaiveDate>> = BTreeMap::new();
    let mut day_end_by_staff: BTreeMap<(&str, NaiveDate), i64> = BTreeMap::new();
    for shift in previous_tail_shifts {
        if shift.store_id.trim().is_empty()
            || shift.staff_id.trim().is_empty()
            || !is_valid_iso_date(&shift.shift_date)
            || shift.shift_date >= month_start_str
            || !is_valid_time(&shift.start_time)
            || !is_valid_time(&shift.end_time)
            || shift.end_time <= shift.start_time
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "previous_tail_shift is invalid",
            ));
        }
        let (_, end) = time_range_to_minutes(&shift.start_time, &shift.end_time).ok_or(
            HistoricalAnalysisError::InvalidInput("previous_tail_shift time is invalid"),
        )?;
        if let Ok(parsed) = NaiveDate::parse_from_str(&shift.shift_date, "%Y-%m-%d") {
            tail_dates_by_staff
                .entry(shift.staff_id.as_str())
                .or_default()
                .insert(parsed);
            let entry = day_end_by_staff
                .entry((shift.staff_id.as_str(), parsed))
                .or_insert(end);
            *entry = (*entry).max(end);
        }
    }

    struct ParsedProposed<'a> {
        staff_id: &'a str,
        shift_date: &'a str,
        weekday: i64,
        start: i64,
        end: i64,
        band_id: &'a str,
    }

    let mut assigned_slots = BTreeSet::new();
    let mut parsed_proposed = Vec::with_capacity(proposed_shifts.len());
    let mut coverage_shifts = Vec::with_capacity(proposed_shifts.len());
    let mut total_bound_minutes = 0i64;
    let mut total_worked_minutes = 0.0f64;
    let mut total_labor_cost_yen = 0i64;
    let mut missing_wage_staff_ids = BTreeSet::new();

    let mut staff_bound_minutes: BTreeMap<&str, i64> = BTreeMap::new();
    let mut staff_worked_minutes: BTreeMap<&str, f64> = BTreeMap::new();
    let mut staff_dates: BTreeMap<&str, BTreeSet<NaiveDate>> = BTreeMap::new();
    let mut staff_matched_days: BTreeMap<&str, usize> = BTreeMap::new();
    let mut staff_matched_minutes: BTreeMap<&str, i64> = BTreeMap::new();
    let mut staff_unrequested_days: BTreeMap<&str, usize> = BTreeMap::new();

    for shift in proposed_shifts {
        if shift.store_id != store_id
            || !staff_map.contains_key(shift.staff_id.as_str())
            || !is_valid_iso_date(&shift.shift_date)
            || !shift.shift_date.starts_with(&month_prefix)
            || !is_valid_time(&shift.start_time)
            || !is_valid_time(&shift.end_time)
            || shift.end_time <= shift.start_time
            || !assigned_slots.insert((shift.staff_id.as_str(), shift.shift_date.as_str()))
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "proposed_shift is invalid or duplicated",
            ));
        }
        let (start, end) = time_range_to_minutes(&shift.start_time, &shift.end_time)
            .ok_or(HistoricalAnalysisError::InvalidInput("invalid shift time"))?;
        let weekday = parse_iso_weekday(&shift.shift_date)
            .ok_or(HistoricalAnalysisError::InvalidInput("invalid shift date"))?;
        let bound_minutes = end - start;
        let break_minutes = calc_auto_break_minutes(bound_minutes as f64, payroll_settings)
            .map_err(|_| HistoricalAnalysisError::InvalidInput("auto break calculation failed"))?;
        let worked_minutes = (bound_minutes as f64 - break_minutes).max(0.0);

        total_bound_minutes += bound_minutes;
        total_worked_minutes += worked_minutes;
        *staff_bound_minutes
            .entry(shift.staff_id.as_str())
            .or_insert(0) += bound_minutes;
        *staff_worked_minutes
            .entry(shift.staff_id.as_str())
            .or_insert(0.0) += worked_minutes;

        if let Ok(parsed_date) = NaiveDate::parse_from_str(&shift.shift_date, "%Y-%m-%d") {
            staff_dates
                .entry(shift.staff_id.as_str())
                .or_default()
                .insert(parsed_date);
            let entry = day_end_by_staff
                .entry((shift.staff_id.as_str(), parsed_date))
                .or_insert(end);
            *entry = (*entry).max(end);
        }

        if let Some(hourly_wage) =
            lookup_effective_wage(&wages_by_staff, &shift.staff_id, &shift.shift_date)
        {
            let pay = calc_shift_pay(
                &ShiftPayInput {
                    start_minute: start,
                    end_minute: end,
                    break_minutes,
                    hourly_wage,
                    overtime_minutes_override: None,
                },
                payroll_settings,
            )
            .map_err(|_| HistoricalAnalysisError::InvalidInput("payroll calculation failed"))?;
            total_labor_cost_yen = total_labor_cost_yen
                .checked_add(pay.total_pay)
                .ok_or(HistoricalAnalysisError::InvalidInput("labor cost overflow"))?;
        } else {
            missing_wage_staff_ids.insert(shift.staff_id.clone());
        }

        if let Some(req_intervals) =
            lookup_merged_requests(&merged_requests, &shift.staff_id, &shift.shift_date)
        {
            *staff_matched_days
                .entry(shift.staff_id.as_str())
                .or_insert(0) += 1;
            let matched = interval_overlap_sum((start, end), req_intervals);
            *staff_matched_minutes
                .entry(shift.staff_id.as_str())
                .or_insert(0) += matched;
        } else {
            *staff_unrequested_days
                .entry(shift.staff_id.as_str())
                .or_insert(0) += 1;
        }

        let band_id = classify_shift_band(start, end, &parsed_bands);
        parsed_proposed.push(ParsedProposed {
            staff_id: shift.staff_id.as_str(),
            shift_date: shift.shift_date.as_str(),
            weekday,
            start,
            end,
            band_id,
        });
        coverage_shifts.push(StaffingShift {
            store_id: shift.store_id.clone(),
            staff_id: shift.staff_id.clone(),
            shift_date: shift.shift_date.clone(),
            start_time: shift.start_time.clone(),
            end_time: shift.end_time.clone(),
        });
    }

    let coverage = analyze_staffing_coverage(requirements, &coverage_shifts)
        .map_err(|_| HistoricalAnalysisError::InvalidInput("staffing coverage analysis failed"))?;

    let shift_tuples: Vec<(&str, &str, i64, i64, i64)> = parsed_proposed
        .iter()
        .map(|s| (s.staff_id, s.shift_date, s.weekday, s.start, s.end))
        .collect();
    let mut fairness_by_staff = compute_fairness_by_staff(
        staff.iter().map(|person| person.staff_id.as_str()),
        &parsed_bands,
        &shift_tuples,
        &merged_requests,
    );

    let mut req_totals_by_staff: BTreeMap<&str, (usize, i64)> = BTreeMap::new();
    for ((req_staff, _), ivs) in &merged_requests {
        if let Some((key, _)) = staff_map.get_key_value(req_staff.as_str()) {
            let entry = req_totals_by_staff.entry(*key).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += ivs.iter().map(|(start, end)| end - start).sum::<i64>();
        }
    }

    let mut staff_metrics = Vec::with_capacity(staff.len());
    let mut worked_hours_values = Vec::with_capacity(staff.len());
    let mut fulfillment_values = Vec::new();
    let mut weekend_values = Vec::with_capacity(staff.len());
    let mut digest_ratios = Vec::new();
    let mut total_requested_days = 0usize;
    let mut total_matched_days = 0usize;
    let mut total_requested_minutes = 0i64;
    let mut total_matched_minutes = 0i64;
    let mut penalty_b = 0i64;
    let mut total_short_interval_count = 0usize;
    let mut total_over_consec = 0usize;

    let latest_band_id = (parsed_bands.len() >= 2)
        .then(|| {
            parsed_bands
                .iter()
                .max_by_key(|band| (band.end, band.start))
                .map(|band| band.band_id.as_str())
        })
        .flatten();

    let mut proposed_by_staff_dates: BTreeMap<&str, Vec<(NaiveDate, i64)>> = BTreeMap::new();
    for s in &parsed_proposed {
        if let Ok(parsed_date) = NaiveDate::parse_from_str(s.shift_date, "%Y-%m-%d") {
            proposed_by_staff_dates
                .entry(s.staff_id)
                .or_default()
                .push((parsed_date, s.start));
        }
    }

    for person in staff {
        let id = person.staff_id.as_str();
        let fairness = fairness_by_staff.remove(id).unwrap_or(FairnessComputed {
            total_shifts: 0,
            weekend_shifts: 0,
            band_counts: BTreeMap::new(),
            discretionary_days: 0,
            discretionary_skew_ratio: None,
        });
        let bound_hours = round1(staff_bound_minutes.get(id).copied().unwrap_or(0) as f64 / 60.0);
        let worked_hours = round1(staff_worked_minutes.get(id).copied().unwrap_or(0.0) / 60.0);
        let (requested_days, requested_minutes) =
            req_totals_by_staff.get(id).copied().unwrap_or((0, 0));
        let matched_days = staff_matched_days.get(id).copied().unwrap_or(0);
        let matched_minutes = staff_matched_minutes.get(id).copied().unwrap_or(0);
        let unrequested_assigned_days = staff_unrequested_days.get(id).copied().unwrap_or(0);

        let day_fulfillment_rate = (requested_days > 0)
            .then(|| round1((matched_days as f64 / requested_days as f64 * 100.0).min(100.0)));
        let hour_fulfillment_rate = (requested_minutes > 0).then(|| {
            round1((matched_minutes as f64 / requested_minutes as f64 * 100.0).min(100.0))
        });
        if requested_days >= 1 {
            digest_ratios.push((matched_days as f64 / requested_days as f64).min(1.0));
        }

        if let Some(late_id) = latest_band_id
            && fairness.discretionary_days >= 5
            && fairness.total_shifts >= 5
        {
            let late_count = fairness.band_counts.get(late_id).copied().unwrap_or(0);
            let late_ratio = late_count as f64 / fairness.total_shifts as f64;
            if late_ratio > 0.75 {
                penalty_b += 8;
            }
        }

        let mut staff_short_intervals = 0usize;
        if let Some(day_starts) = proposed_by_staff_dates.get(id) {
            for &(next_date, next_start) in day_starts {
                if let Some(prev_date) = next_date.pred_opt()
                    && let Some(&prev_end) = day_end_by_staff.get(&(id, prev_date))
                {
                    let rest = (MINUTES_PER_DAY - prev_end) + next_start;
                    if rest < 600 {
                        staff_short_intervals += 1;
                    }
                }
            }
        }
        total_short_interval_count += staff_short_intervals;

        total_requested_days += requested_days;
        total_matched_days += matched_days;
        total_requested_minutes += requested_minutes;
        total_matched_minutes += matched_minutes;

        let mut all_dates = tail_dates_by_staff.get(id).cloned().unwrap_or_default();
        if let Some(current_dates) = staff_dates.get(id) {
            all_dates.extend(current_dates.iter().copied());
        }
        let max_consecutive_work_days = max_consecutive_days_in_month(&all_dates, month_start_date);
        total_over_consec += max_consecutive_work_days.saturating_sub(4);

        worked_hours_values.push(worked_hours);
        if let Some(rate) = hour_fulfillment_rate {
            fulfillment_values.push(rate);
        }
        weekend_values.push(fairness.weekend_shifts as f64);

        staff_metrics.push(StaffSnapshotMetrics {
            staff_id: person.staff_id.clone(),
            staff_name: person.staff_name.clone(),
            assigned_days: fairness.total_shifts,
            assigned_bound_hours: bound_hours,
            assigned_worked_hours: worked_hours,
            requested_days,
            requested_hours: round1(requested_minutes as f64 / 60.0),
            matched_request_hours: round1(matched_minutes as f64 / 60.0),
            unrequested_assigned_days,
            day_fulfillment_rate,
            hour_fulfillment_rate,
            weekend_days: fairness.weekend_shifts,
            max_consecutive_work_days,
            short_interval_count: staff_short_intervals,
            band_counts: fairness.band_counts,
            discretionary_skew_ratio: fairness.discretionary_skew_ratio,
        });
    }

    let mut coverage_shortage_intervals = 0usize;
    let mut coverage_shortage_minutes = 0i64;
    let mut coverage_excess_intervals = 0usize;
    let mut unfilled_slot_count = 0usize;
    let mut required_person_minutes = 0i64;
    let mut covered_person_minutes = 0i64;
    let mut shortage_hints = Vec::new();
    let mut sorted_staff_ids: Vec<&str> = staff.iter().map(|s| s.staff_id.as_str()).collect();
    sorted_staff_ids.sort_unstable();

    for interval in &coverage {
        let (st, et) = time_range_to_minutes(&interval.start_time, &interval.end_time).ok_or(
            HistoricalAnalysisError::InvalidInput("invalid coverage time"),
        )?;
        let duration = et - st;
        if let Some(req) = interval.required_count {
            required_person_minutes += req * duration;
            covered_person_minutes += interval.assigned_count.min(req) * duration;
        }
        if interval.excess_count > 0 {
            coverage_excess_intervals += 1;
        }
        if interval.shortage_count > 0 {
            coverage_shortage_intervals += 1;
            unfilled_slot_count += interval.shortage_count as usize;
            coverage_shortage_minutes += interval.shortage_count * duration;

            if shortage_hints.len() < MAX_HINTS {
                let mut available = Vec::new();
                for &staff_id in &sorted_staff_ids {
                    if assigned_slots.contains(&(staff_id, interval.shift_date.as_str())) {
                        continue;
                    }
                    if let Some(req_ivs) =
                        lookup_merged_requests(&merged_requests, staff_id, &interval.shift_date)
                        && intervals_contain(req_ivs, st, et)
                    {
                        available.push(staff_id.to_owned());
                    }
                }
                shortage_hints.push(ShortageHotspotHint {
                    shift_date: interval.shift_date.clone(),
                    start_time: interval.start_time.clone(),
                    end_time: interval.end_time.clone(),
                    shortage_count: interval.shortage_count,
                    available_requesting_staff_ids: available,
                });
            }
        }
    }

    let mut fairness_swap_hints = Vec::new();
    if !parsed_bands.is_empty() {
        let mut band_counts_by_staff: BTreeMap<&str, &BTreeMap<String, usize>> = BTreeMap::new();
        for metric in &staff_metrics {
            band_counts_by_staff.insert(metric.staff_id.as_str(), &metric.band_counts);
        }
        let mut shifts_by_date: BTreeMap<&str, Vec<&ParsedProposed>> = BTreeMap::new();
        for shift in &parsed_proposed {
            if shift.band_id != "other" {
                shifts_by_date
                    .entry(shift.shift_date)
                    .or_default()
                    .push(shift);
            }
        }
        'outer: for (date, mut day_shifts) in shifts_by_date {
            day_shifts.sort_by(|left, right| left.staff_id.cmp(right.staff_id));
            for i in 0..day_shifts.len() {
                for j in (i + 1)..day_shifts.len() {
                    let a = day_shifts[i];
                    let b = day_shifts[j];
                    if a.band_id == b.band_id {
                        continue;
                    }
                    let (Some(a_counts), Some(b_counts)) = (
                        band_counts_by_staff.get(a.staff_id),
                        band_counts_by_staff.get(b.staff_id),
                    ) else {
                        continue;
                    };
                    let a_in_a = a_counts.get(a.band_id).copied().unwrap_or(0);
                    let b_in_a = b_counts.get(a.band_id).copied().unwrap_or(0);
                    let b_in_b = b_counts.get(b.band_id).copied().unwrap_or(0);
                    let a_in_b = a_counts.get(b.band_id).copied().unwrap_or(0);
                    if a_in_a < b_in_a + 2 || b_in_b < a_in_b + 2 {
                        continue;
                    }
                    let a_req = lookup_merged_requests(&merged_requests, a.staff_id, date);
                    let b_req = lookup_merged_requests(&merged_requests, b.staff_id, date);
                    if let (Some(a_ivs), Some(b_ivs)) = (a_req, b_req)
                        && intervals_contain(a_ivs, b.start, b.end)
                        && intervals_contain(b_ivs, a.start, a.end)
                    {
                        fairness_swap_hints.push(FairnessSwapHint {
                            shift_date: date.to_owned(),
                            staff_a_id: a.staff_id.to_owned(),
                            staff_a_band_id: a.band_id.to_owned(),
                            staff_b_id: b.staff_id.to_owned(),
                            staff_b_band_id: b.band_id.to_owned(),
                        });
                        if fairness_swap_hints.len() >= MAX_HINTS {
                            break 'outer;
                        }
                    }
                }
            }
        }
    }

    let missing_vec: Vec<String> = missing_wage_staff_ids.into_iter().collect();
    let estimated_labor_cost_yen = if missing_vec.is_empty() {
        Some(total_labor_cost_yen)
    } else {
        None
    };

    let overall_day_fulfillment_rate = (total_requested_days > 0).then(|| {
        round1((total_matched_days as f64 / total_requested_days as f64 * 100.0).min(100.0))
    });
    let overall_hour_fulfillment_rate = (total_requested_minutes > 0).then(|| {
        round1((total_matched_minutes as f64 / total_requested_minutes as f64 * 100.0).min(100.0))
    });
    let fulfillment_rate_spread =
        (!fulfillment_values.is_empty()).then(|| compute_spread_stats(&fulfillment_values));

    let coverage_rate_percent = if requirements.is_empty() {
        None
    } else if required_person_minutes > 0 {
        Some(
            ((covered_person_minutes as f64 / required_person_minutes as f64) * 100.0)
                .round()
                .clamp(0.0, 100.0) as u8,
        )
    } else {
        Some(100)
    };

    let penalty_a = if digest_ratios.len() >= 2 {
        let len = digest_ratios.len() as f64;
        let mean = digest_ratios.iter().sum::<f64>() / len;
        let variance = digest_ratios
            .iter()
            .map(|ratio| (ratio - mean).powi(2))
            .sum::<f64>()
            / len;
        (variance.sqrt() * 80.0).round() as i64
    } else {
        0
    };
    let penalty_c = (total_short_interval_count as i64) * 5;
    let penalty_d = (total_over_consec as i64) * 5;
    let satisfaction_score =
        (100 - penalty_a - penalty_b - penalty_c - penalty_d).clamp(0, 100) as u8;

    let mut reason_tags = Vec::new();
    if penalty_b > 0 {
        reason_tags.push("⚠️終日組に遅番が偏っています".to_owned());
    }
    if penalty_a >= 10 {
        reason_tags.push("⚠️希望消化率にばらつきあり".to_owned());
    }
    if penalty_c > 0 {
        reason_tags.push("⚠️遅番→早番の短インターバルあり".to_owned());
    }
    if penalty_d > 0 {
        reason_tags.push("⚠️5連勤以上あり".to_owned());
    }
    if reason_tags.is_empty() {
        if proposed_shifts.is_empty() {
            reason_tags.push("シフト未配置".to_owned());
        } else {
            reason_tags.push("✨消化率・早遅バランス良好".to_owned());
        }
    }

    let coverage_part = match coverage_rate_percent {
        Some(pct) => format!("🏢 店舗充足度: {pct}% (未充足 {unfilled_slot_count}枠)"),
        None => "🏢 店舗充足度: 所要人数未設定".to_owned(),
    };
    let summary_badge = format!(
        "{coverage_part} ｜ 😊 スタッフ納得度: {satisfaction_score}点 ({})",
        reason_tags.join("・")
    );

    Ok(ShiftPlanSnapshotReport {
        store_id: store_id.to_owned(),
        target_month: target_month.to_owned(),
        total_shifts: proposed_shifts.len(),
        total_bound_hours: round1(total_bound_minutes as f64 / 60.0),
        total_worked_hours: round1(total_worked_minutes / 60.0),
        estimated_labor_cost_yen,
        missing_wage_staff_ids: missing_vec,
        overall_day_fulfillment_rate,
        overall_hour_fulfillment_rate,
        coverage_shortage_intervals,
        coverage_shortage_hours: round1(coverage_shortage_minutes as f64 / 60.0),
        coverage_excess_intervals,
        coverage_rate_percent,
        unfilled_slot_count,
        satisfaction_score,
        short_interval_count: total_short_interval_count,
        reason_tags,
        summary_badge,
        assigned_hours_spread: compute_spread_stats(&worked_hours_values),
        fulfillment_rate_spread,
        weekend_days_spread: compute_spread_stats(&weekend_values),
        staff_metrics,
        shortage_hints,
        fairness_swap_hints,
    })
}

#[derive(Debug, FromRow)]
struct ConfirmedShiftRow {
    staff_id: String,
    shift_date: String,
    start_time: String,
    end_time: String,
}

#[derive(Debug, FromRow)]
struct AttendanceRow {
    attendance_id: i64,
    staff_id: String,
    clock_in_at: i64,
    clock_out_at: i64,
    break_minutes: Option<i64>,
}

#[derive(Debug, FromRow)]
struct BreakIntervalRow {
    attendance_id: i64,
    start_at: i64,
    end_at: i64,
}

#[allow(clippy::too_many_arguments)]
fn split_utc_interval_by_local_date(
    store_id: &str,
    staff_id: &str,
    start_ts: i64,
    end_ts: i64,
    tz: Tz,
    range_start: &str,
    range_end: &str,
    out: &mut Vec<HistoricalWorkSpan>,
) {
    if end_ts <= start_ts {
        return;
    }
    let (Some(start_utc), Some(end_utc)) = (
        DateTime::<Utc>::from_timestamp(start_ts, 0),
        DateTime::<Utc>::from_timestamp(end_ts, 0),
    ) else {
        return;
    };
    let start_local = start_utc.with_timezone(&tz);
    let end_local = end_utc.with_timezone(&tz);
    let mut curr_date = start_local.date_naive();
    let last_date = end_local.date_naive();

    while curr_date <= last_date {
        let start_minute = if curr_date == start_local.date_naive() {
            i64::from(start_local.hour() * 60 + start_local.minute())
        } else {
            0
        };
        let end_minute = if curr_date == last_date {
            i64::from(end_local.hour() * 60 + end_local.minute())
        } else {
            MINUTES_PER_DAY
        };
        if end_minute > start_minute {
            let date_str = curr_date.format("%Y-%m-%d").to_string();
            if date_str.as_str() >= range_start && date_str.as_str() <= range_end {
                out.push(HistoricalWorkSpan {
                    store_id: store_id.to_owned(),
                    staff_id: staff_id.to_owned(),
                    work_date: date_str,
                    weekday: i64::from(curr_date.weekday().num_days_from_sunday()),
                    start_minute,
                    end_minute,
                });
            }
        }
        let Some(next_date) = curr_date.succ_opt() else {
            break;
        };
        curr_date = next_date;
    }
}

fn subtract_break_intervals(
    clock_in_at: i64,
    clock_out_at: i64,
    breaks: &[(i64, i64)],
) -> Vec<(i64, i64)> {
    let mut segments = vec![(clock_in_at, clock_out_at)];
    for &(b_start, b_end) in breaks {
        if b_end <= b_start {
            continue;
        }
        let mut next = Vec::with_capacity(segments.len() + 1);
        for (seg_start, seg_end) in segments {
            if b_end <= seg_start || b_start >= seg_end {
                next.push((seg_start, seg_end));
            } else {
                if seg_start < b_start {
                    next.push((seg_start, b_start));
                }
                if b_end < seg_end {
                    next.push((b_end, seg_end));
                }
            }
        }
        segments = next;
    }
    segments
}

async fn load_confirmed_spans(
    pool: &SqlitePool,
    store_id: &str,
    tz_str: &str,
    tz: Tz,
    query_start: &str,
    start_date: &str,
    end_date: &str,
) -> Result<Vec<HistoricalWorkSpan>, HistoricalLoadError> {
    let rows: Vec<ConfirmedShiftRow> = sqlx::query_as(
        "SELECT staff_id, shift_date, start_time, end_time FROM confirmed_shifts WHERE store_id = ? AND status = 'confirmed' AND shift_date >= ? AND shift_date <= ? ORDER BY shift_date, staff_id, start_time",
    )
    .bind(store_id)
    .bind(query_start)
    .bind(end_date)
    .fetch_all(pool)
    .await
    .map_err(HistoricalLoadError::Database)?;

    let mut spans = Vec::new();
    for row in rows {
        let Ok(interval) =
            parse_shift_interval(&row.shift_date, &row.start_time, &row.end_time, tz_str)
        else {
            continue;
        };
        split_utc_interval_by_local_date(
            store_id,
            &row.staff_id,
            interval.start_timestamp(),
            interval.end_timestamp(),
            tz,
            start_date,
            end_date,
            &mut spans,
        );
    }
    Ok(spans)
}

async fn load_attendance_spans(
    pool: &SqlitePool,
    store_id: &str,
    tz: Tz,
    query_start: &str,
    start_date: &str,
    end_date: &str,
) -> Result<Vec<HistoricalWorkSpan>, HistoricalLoadError> {
    let rows: Vec<AttendanceRow> = sqlx::query_as(
        "SELECT attendance_id, staff_id, clock_in_at, clock_out_at, break_minutes FROM attendance WHERE store_id = ? AND local_date >= ? AND local_date <= ? AND clock_out_at IS NOT NULL AND clock_out_at > clock_in_at ORDER BY local_date, staff_id, clock_in_at",
    )
    .bind(store_id)
    .bind(query_start)
    .bind(end_date)
    .fetch_all(pool)
    .await
    .map_err(HistoricalLoadError::Database)?;

    if rows.is_empty() {
        return Ok(Vec::new());
    }

    let attendance_ids: Vec<i64> = rows.iter().map(|row| row.attendance_id).collect();
    let mut breaks_by_attendance: BTreeMap<i64, Vec<(i64, i64)>> = BTreeMap::new();
    for id_batch in attendance_ids.chunks(BATCH_QUERY_LIMIT) {
        let mut query_builder = QueryBuilder::<Sqlite>::new(
            "SELECT attendance_id, start_at, end_at FROM attendance_break_intervals WHERE attendance_id IN (",
        );
        let mut separated = query_builder.separated(", ");
        for attendance_id in id_batch {
            separated.push_bind(attendance_id);
        }
        separated.push_unseparated(") ORDER BY attendance_id, ordinal");
        let break_rows = query_builder
            .build_query_as::<BreakIntervalRow>()
            .fetch_all(pool)
            .await
            .map_err(HistoricalLoadError::Database)?;
        for break_row in break_rows {
            breaks_by_attendance
                .entry(break_row.attendance_id)
                .or_default()
                .push((break_row.start_at, break_row.end_at));
        }
    }

    let mut spans = Vec::new();
    for row in rows {
        let work_segments = if let Some(breaks) = breaks_by_attendance.get(&row.attendance_id) {
            subtract_break_intervals(row.clock_in_at, row.clock_out_at, breaks)
        } else if let Some(break_minutes) = row.break_minutes.filter(|&minutes| minutes > 0) {
            let effective_end = row.clock_out_at - break_minutes * 60;
            if effective_end <= row.clock_in_at {
                Vec::new()
            } else {
                vec![(row.clock_in_at, effective_end)]
            }
        } else {
            vec![(row.clock_in_at, row.clock_out_at)]
        };

        for (seg_start, seg_end) in work_segments {
            split_utc_interval_by_local_date(
                store_id,
                &row.staff_id,
                seg_start,
                seg_end,
                tz,
                start_date,
                end_date,
                &mut spans,
            );
        }
    }
    Ok(spans)
}

/// 5. SQLiteから過去実績を店舗ローカル日付・時刻の正規化済み区間として読み込む
pub async fn load_store_historical_work_spans(
    pool: &SqlitePool,
    store_id: &str,
    start_date: &str,
    end_date: &str,
    source_kind: HistoricalSourceKind,
) -> Result<Vec<HistoricalWorkSpan>, HistoricalLoadError> {
    if store_id.trim().is_empty()
        || !is_valid_iso_date(start_date)
        || !is_valid_iso_date(end_date)
        || start_date > end_date
    {
        return Err(HistoricalLoadError::InvalidInput(
            "store_id or date range is invalid",
        ));
    }

    let tz_str: Option<String> =
        sqlx::query_scalar("SELECT timezone FROM stores WHERE store_id = ?")
            .bind(store_id)
            .fetch_optional(pool)
            .await
            .map_err(HistoricalLoadError::Database)?;
    let Some(tz_str) = tz_str else {
        return Err(HistoricalLoadError::StoreNotFound);
    };
    let tz: Tz = tz_str
        .parse()
        .map_err(|_| HistoricalLoadError::InvalidStoreTimezone)?;

    let query_start = NaiveDate::parse_from_str(start_date, "%Y-%m-%d")
        .map_err(|_| HistoricalLoadError::InvalidInput("start_date is invalid"))?
        .checked_sub_signed(Duration::days(1))
        .map(|date| date.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| start_date.to_owned());

    let mut spans = match source_kind {
        HistoricalSourceKind::ConfirmedShifts => {
            load_confirmed_spans(
                pool,
                store_id,
                &tz_str,
                tz,
                &query_start,
                start_date,
                end_date,
            )
            .await?
        }
        HistoricalSourceKind::Attendance => {
            load_attendance_spans(pool, store_id, tz, &query_start, start_date, end_date).await?
        }
        HistoricalSourceKind::Blended => {
            let attendance_spans =
                load_attendance_spans(pool, store_id, tz, &query_start, start_date, end_date)
                    .await?;
            let confirmed_spans = load_confirmed_spans(
                pool,
                store_id,
                &tz_str,
                tz,
                &query_start,
                start_date,
                end_date,
            )
            .await?;

            let attendance_days: BTreeSet<(String, String)> = attendance_spans
                .iter()
                .map(|span| (span.staff_id.clone(), span.work_date.clone()))
                .collect();
            let mut blended = attendance_spans;
            for span in confirmed_spans {
                if !attendance_days.contains(&(span.staff_id.clone(), span.work_date.clone())) {
                    blended.push(span);
                }
            }
            blended
        }
    };

    spans.sort_by(|left, right| {
        left.work_date
            .cmp(&right.work_date)
            .then_with(|| left.staff_id.cmp(&right.staff_id))
            .then_with(|| left.start_minute.cmp(&right.start_minute))
            .then_with(|| left.end_minute.cmp(&right.end_minute))
    });

    Ok(spans)
}
