mod analytics;
mod drafts;
mod optimizer;
pub use analytics::*;
pub use drafts::*;
pub use optimizer::*;

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Sqlite, SqlitePool, Transaction};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpsertHeadcountRule {
    pub end_time: String,
    pub required_count: i64,
}

#[derive(Debug, PartialEq, Eq, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct HeadcountRule {
    pub store_id: String,
    pub weekday: i64,
    pub start_time: String,
    pub end_time: String,
    pub required_count: i64,
}

async fn insert_headcount_audit(
    transaction: &mut Transaction<'_, Sqlite>,
    actor_staff_id: &str,
    action: &str,
    entity_id: &str,
    store_id: &str,
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, ?, 'headcount', ?, ?, ?, ?)")
        .bind(actor_staff_id).bind(action).bind(entity_id).bind(store_id)
        .bind(before.to_string()).bind(after.to_string())
        .execute(&mut **transaction).await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateHeadcountTemplate {
    pub name: String,
}

#[derive(Debug, PartialEq, Eq, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct HeadcountTemplate {
    pub template_id: String,
    pub store_id: String,
    pub name: String,
    pub rule_count: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct MonthlyHeadcountRule {
    pub store_id: String,
    pub shift_date: String,
    pub start_time: String,
    pub end_time: String,
    pub required_count: i64,
    pub source_template_id: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedHeadcountTemplate {
    pub store_id: String,
    pub target_month: String,
    pub count: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShiftAdjustmentCandidate {
    pub store_id: String,
    pub target_month: String,
    pub staff_id: String,
    pub staff_name: String,
    pub requested_days: i64,
    pub confirmed_days: i64,
    pub difference_days: i64,
    pub recommended_for_adjustment: bool,
    pub reason: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StaffingCoverageInterval {
    pub store_id: String,
    pub shift_date: String,
    pub start_time: String,
    pub end_time: String,
    pub required_count: Option<i64>,
    pub assigned_count: i64,
    pub shortage_count: i64,
    pub excess_count: i64,
    pub has_overlap: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaffingShift {
    pub store_id: String,
    pub staff_id: String,
    pub shift_date: String,
    pub start_time: String,
    pub end_time: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StaffingCoverageError {
    InvalidInput,
    OverlappingRequirements,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DraftLaborShift {
    pub store_id: String,
    pub staff_id: String,
    pub shift_date: String,
    pub start_time: String,
    pub end_time: String,
}

#[derive(Debug, PartialEq)]
pub struct ShiftHourlyWage {
    pub staff_id: String,
    pub hourly_wage: Option<f64>,
}

#[derive(Debug, PartialEq)]
pub struct DailyLaborCost {
    pub shift_date: String,
    pub shift_count: usize,
    pub hours: f64,
    pub estimated_cost: f64,
}

#[derive(Debug, PartialEq)]
pub struct DraftLaborCostEstimate {
    pub store_id: String,
    pub target_month: String,
    pub shift_count: usize,
    pub total_hours: f64,
    pub total_estimated_cost: f64,
    pub days: Vec<DailyLaborCost>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LaborCostError {
    InvalidInput,
    MissingHourlyWage(String),
}

pub fn estimate_draft_labor_cost(
    store_id: &str,
    target_month: &str,
    shifts: &[DraftLaborShift],
    hourly_wages: &[ShiftHourlyWage],
) -> Result<DraftLaborCostEstimate, LaborCostError> {
    if store_id.trim().is_empty() || month_day_count(target_month).is_none() {
        return Err(LaborCostError::InvalidInput);
    }
    let mut wages_by_staff = BTreeMap::new();
    for wage in hourly_wages {
        if wage.staff_id.trim().is_empty()
            || wage
                .hourly_wage
                .is_some_and(|amount| !amount.is_finite() || amount < 0.0)
            || wages_by_staff
                .insert(wage.staff_id.as_str(), wage.hourly_wage)
                .is_some()
        {
            return Err(LaborCostError::InvalidInput);
        }
    }

    let mut staff_dates = BTreeSet::new();
    let mut days: BTreeMap<String, (usize, f64, f64)> = BTreeMap::new();
    for shift in shifts {
        if shift.store_id != store_id
            || shift.staff_id.trim().is_empty()
            || !is_valid_iso_date(&shift.shift_date)
            || !shift.shift_date.starts_with(&format!("{target_month}-"))
            || !is_valid_time(&shift.start_time)
            || !is_valid_time(&shift.end_time)
            || shift.end_time <= shift.start_time
            || !staff_dates.insert((shift.staff_id.as_str(), shift.shift_date.as_str()))
        {
            return Err(LaborCostError::InvalidInput);
        }
        let hourly_wage = wages_by_staff
            .get(shift.staff_id.as_str())
            .copied()
            .flatten()
            .ok_or_else(|| LaborCostError::MissingHourlyWage(shift.staff_id.clone()))?;
        let (start, end) = time_range_to_minutes(&shift.start_time, &shift.end_time)
            .ok_or(LaborCostError::InvalidInput)?;
        let hours = (end - start) as f64 / 60.0;
        let cost = hours * hourly_wage;
        if !cost.is_finite() {
            return Err(LaborCostError::InvalidInput);
        }
        let entry = days.entry(shift.shift_date.clone()).or_default();
        entry.0 += 1;
        entry.1 += hours;
        entry.2 += cost;
    }

    let days = days
        .into_iter()
        .map(
            |(shift_date, (shift_count, hours, estimated_cost))| DailyLaborCost {
                shift_date,
                shift_count,
                hours,
                estimated_cost,
            },
        )
        .collect::<Vec<_>>();
    let total_hours = days.iter().map(|day| day.hours).sum::<f64>();
    let total_estimated_cost = days.iter().map(|day| day.estimated_cost).sum::<f64>();
    if !total_hours.is_finite() || !total_estimated_cost.is_finite() {
        return Err(LaborCostError::InvalidInput);
    }
    Ok(DraftLaborCostEstimate {
        store_id: store_id.to_owned(),
        target_month: target_month.to_owned(),
        shift_count: days.iter().map(|day| day.shift_count).sum(),
        total_hours,
        total_estimated_cost,
        days,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftDeviationStaff {
    pub staff_id: String,
    pub staff_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftRequestForDeviation {
    pub staff_id: String,
    pub target_month: String,
    pub request_date: String,
    pub preferred_start: String,
    pub preferred_end: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ShiftOptimizationInput {
    pub target_month: String,
    pub staff: Vec<ShiftDeviationStaff>,
    pub requests: Vec<ShiftRequestForDeviation>,
    pub staffing_requirements: Vec<MonthlyHeadcountRule>,
    pub existing_shifts: Vec<StaffingShift>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ShiftOptimizationOutput {
    pub proposed_shifts: Vec<DraftLaborShift>,
}

#[derive(Debug, PartialEq)]
pub struct DraftShiftDeviation {
    pub store_id: String,
    pub target_month: String,
    pub staff_id: String,
    pub staff_name: String,
    pub requested_days: usize,
    pub requested_hours: f64,
    pub draft_days: usize,
    pub draft_hours: f64,
    pub day_difference: i64,
    pub hour_difference: f64,
    pub day_difference_rate: Option<f64>,
    pub hour_difference_rate: Option<f64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ShiftDeviationError {
    InvalidInput,
}

pub fn calculate_draft_shift_deviations(
    store_id: &str,
    target_month: &str,
    staff: &[ShiftDeviationStaff],
    requests: &[ShiftRequestForDeviation],
    draft_shifts: &[DraftLaborShift],
) -> Result<Vec<DraftShiftDeviation>, ShiftDeviationError> {
    if store_id.trim().is_empty() || month_day_count(target_month).is_none() {
        return Err(ShiftDeviationError::InvalidInput);
    }

    let mut staff_indices = BTreeMap::new();
    let mut totals = Vec::with_capacity(staff.len());
    for person in staff {
        if person.staff_id.trim().is_empty()
            || person.staff_name.trim().is_empty()
            || staff_indices
                .insert(person.staff_id.as_str(), totals.len())
                .is_some()
        {
            return Err(ShiftDeviationError::InvalidInput);
        }
        totals.push(ShiftDeviationTotals::default());
    }

    let mut request_slots = BTreeSet::new();
    for request in requests {
        if request.staff_id.trim().is_empty()
            || request.target_month != target_month
            || !is_valid_iso_date(&request.request_date)
            || !request
                .request_date
                .starts_with(&format!("{target_month}-"))
        {
            return Err(ShiftDeviationError::InvalidInput);
        }
        let Some(index) = staff_indices.get(request.staff_id.as_str()).copied() else {
            continue;
        };
        if !request_slots.insert((request.staff_id.as_str(), request.request_date.as_str())) {
            return Err(ShiftDeviationError::InvalidInput);
        }
        if request.preferred_start.is_empty() || request.preferred_end.is_empty() {
            continue;
        }
        if !is_valid_time(&request.preferred_start)
            || !is_valid_time(&request.preferred_end)
            || request.preferred_end <= request.preferred_start
        {
            return Err(ShiftDeviationError::InvalidInput);
        }
        let (start, end) = time_range_to_minutes(&request.preferred_start, &request.preferred_end)
            .ok_or(ShiftDeviationError::InvalidInput)?;
        totals[index].requested_days += 1;
        totals[index].requested_minutes += end - start;
    }

    let mut draft_slots = BTreeSet::new();
    for shift in draft_shifts {
        if shift.store_id != store_id
            || !is_valid_iso_date(&shift.shift_date)
            || !shift.shift_date.starts_with(&format!("{target_month}-"))
            || !is_valid_time(&shift.start_time)
            || !is_valid_time(&shift.end_time)
            || shift.end_time <= shift.start_time
            || !draft_slots.insert((shift.staff_id.as_str(), shift.shift_date.as_str()))
        {
            return Err(ShiftDeviationError::InvalidInput);
        }
        let index = staff_indices
            .get(shift.staff_id.as_str())
            .copied()
            .ok_or(ShiftDeviationError::InvalidInput)?;
        let (start, end) = time_range_to_minutes(&shift.start_time, &shift.end_time)
            .ok_or(ShiftDeviationError::InvalidInput)?;
        totals[index].draft_days += 1;
        totals[index].draft_minutes += end - start;
    }

    staff
        .iter()
        .zip(totals)
        .map(|(person, total)| {
            let requested_hours = (total.requested_minutes as f64 / 60.0 * 10.0).round() / 10.0;
            let draft_hours = (total.draft_minutes as f64 / 60.0 * 10.0).round() / 10.0;
            let day_difference = i64::try_from(total.draft_days)
                .ok()
                .and_then(|draft| {
                    i64::try_from(total.requested_days)
                        .ok()
                        .map(|requested| draft - requested)
                })
                .ok_or(ShiftDeviationError::InvalidInput)?;
            let hour_difference = draft_hours - requested_hours;
            let day_difference_rate = (total.requested_days > 0)
                .then(|| day_difference as f64 / total.requested_days as f64 * 100.0);
            let hour_difference_rate =
                (requested_hours > 0.0).then(|| hour_difference / requested_hours * 100.0);
            if !requested_hours.is_finite()
                || !draft_hours.is_finite()
                || !hour_difference.is_finite()
                || day_difference_rate.is_some_and(|rate| !rate.is_finite())
                || hour_difference_rate.is_some_and(|rate| !rate.is_finite())
            {
                return Err(ShiftDeviationError::InvalidInput);
            }
            Ok(DraftShiftDeviation {
                store_id: store_id.to_owned(),
                target_month: target_month.to_owned(),
                staff_id: person.staff_id.clone(),
                staff_name: person.staff_name.clone(),
                requested_days: total.requested_days,
                requested_hours,
                draft_days: total.draft_days,
                draft_hours,
                day_difference,
                hour_difference,
                day_difference_rate,
                hour_difference_rate,
            })
        })
        .collect()
}

#[derive(Default)]
struct ShiftDeviationTotals {
    requested_days: usize,
    requested_minutes: i64,
    draft_days: usize,
    draft_minutes: i64,
}

pub fn analyze_staffing_coverage(
    requirements: &[MonthlyHeadcountRule],
    shifts: &[StaffingShift],
) -> Result<Vec<StaffingCoverageInterval>, StaffingCoverageError> {
    let mut store_scope: Option<String> = None;
    let mut by_date: BTreeMap<String, (Vec<CoverageRuleSpan>, Vec<CoverageShiftSpan>)> =
        BTreeMap::new();
    let mut staff_dates = BTreeSet::new();

    for rule in requirements {
        if rule.store_id.trim().is_empty()
            || !is_valid_iso_date(&rule.shift_date)
            || !is_valid_time(&rule.start_time)
            || !is_valid_time(&rule.end_time)
            || rule.end_time <= rule.start_time
            || !(1..=100).contains(&rule.required_count)
            || !coverage_store_matches(&mut store_scope, &rule.store_id)
        {
            return Err(StaffingCoverageError::InvalidInput);
        }
        let (start, end) = time_range_to_minutes(&rule.start_time, &rule.end_time)
            .ok_or(StaffingCoverageError::InvalidInput)?;
        by_date
            .entry(rule.shift_date.clone())
            .or_default()
            .0
            .push(CoverageRuleSpan {
                start,
                end,
                required_count: rule.required_count,
            });
    }

    for shift in shifts {
        if shift.store_id.trim().is_empty()
            || shift.staff_id.trim().is_empty()
            || !is_valid_iso_date(&shift.shift_date)
            || !is_valid_time(&shift.start_time)
            || !is_valid_time(&shift.end_time)
            || shift.end_time <= shift.start_time
            || !coverage_store_matches(&mut store_scope, &shift.store_id)
            || !staff_dates.insert((shift.staff_id.clone(), shift.shift_date.clone()))
        {
            return Err(StaffingCoverageError::InvalidInput);
        }
        let (start, end) = time_range_to_minutes(&shift.start_time, &shift.end_time)
            .ok_or(StaffingCoverageError::InvalidInput)?;
        by_date
            .entry(shift.shift_date.clone())
            .or_default()
            .1
            .push(CoverageShiftSpan { start, end });
    }

    let mut coverage = Vec::new();
    for (shift_date, (mut rules, shifts)) in by_date {
        rules.sort_by_key(|rule| (rule.start, rule.end));
        let mut previous_end = None;
        for rule in &rules {
            if previous_end.is_some_and(|end| rule.start < end) {
                return Err(StaffingCoverageError::OverlappingRequirements);
            }
            previous_end = Some(rule.end);
        }

        let mut boundaries = BTreeSet::new();
        for rule in &rules {
            boundaries.insert(rule.start);
            boundaries.insert(rule.end);
        }
        for shift in &shifts {
            boundaries.insert(shift.start);
            boundaries.insert(shift.end);
        }
        let boundaries = boundaries.into_iter().collect::<Vec<_>>();
        for interval in boundaries.windows(2) {
            let start = interval[0];
            let end = interval[1];
            if start >= end {
                continue;
            }
            let assigned_count = shifts
                .iter()
                .filter(|shift| shift.start <= start && shift.end >= end)
                .count() as i64;
            let applicable_rules = rules
                .iter()
                .filter(|rule| rule.start <= start && rule.end >= end)
                .collect::<Vec<_>>();
            if applicable_rules.len() > 1 {
                return Err(StaffingCoverageError::OverlappingRequirements);
            }
            let required_count = applicable_rules.first().map(|rule| rule.required_count);
            if required_count.is_none() && assigned_count == 0 {
                continue;
            }
            let shortage_count = required_count
                .map(|required| (required - assigned_count).max(0))
                .unwrap_or(0);
            let excess_count = required_count
                .map(|required| (assigned_count - required).max(0))
                .unwrap_or(0);
            coverage.push(StaffingCoverageInterval {
                store_id: store_scope
                    .clone()
                    .ok_or(StaffingCoverageError::InvalidInput)?,
                shift_date: shift_date.clone(),
                start_time: format_minutes(start),
                end_time: format_minutes(end),
                required_count,
                assigned_count,
                shortage_count,
                excess_count,
                has_overlap: assigned_count > 1,
            });
        }
    }
    Ok(coverage)
}

#[derive(Clone, Copy)]
struct CoverageRuleSpan {
    start: i64,
    end: i64,
    required_count: i64,
}

#[derive(Clone, Copy)]
struct CoverageShiftSpan {
    start: i64,
    end: i64,
}

fn coverage_store_matches(scope: &mut Option<String>, store_id: &str) -> bool {
    match scope {
        Some(existing) => existing == store_id,
        None => {
            *scope = Some(store_id.to_owned());
            true
        }
    }
}

pub(crate) fn is_valid_iso_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || !bytes.iter().all(u8::is_ascii)
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let Some(days) = month_day_count(&value[..7]) else {
        return false;
    };
    value[8..]
        .parse::<u32>()
        .is_ok_and(|day| (1..=days).contains(&day))
}

pub(crate) fn time_range_to_minutes(start: &str, end: &str) -> Option<(i64, i64)> {
    let to_minutes = |value: &str| {
        let (hours, minutes) = value.split_once(':')?;
        Some(hours.parse::<i64>().ok()? * 60 + minutes.parse::<i64>().ok()?)
    };
    Some((to_minutes(start)?, to_minutes(end)?))
}

pub(crate) fn format_minutes(minutes: i64) -> String {
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

#[derive(Debug)]
pub enum HeadcountRuleError {
    InvalidInput,
    NotFound,
    Overlap,
    Conflict,
    EmptyTemplate,
    Database(sqlx::Error),
}

#[derive(Debug)]
pub enum ShiftAdjustmentError {
    InvalidInput,
    NotFound,
    Database(sqlx::Error),
}

pub async fn list_store_shift_adjustment_candidates(
    pool: &SqlitePool,
    store_id: &str,
    target_month: &str,
) -> Result<Vec<ShiftAdjustmentCandidate>, ShiftAdjustmentError> {
    if store_id.trim().is_empty() {
        return Err(ShiftAdjustmentError::InvalidInput);
    }
    let (_, end_date) = month_dates(target_month).ok_or(ShiftAdjustmentError::InvalidInput)?;
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(store_id)
            .fetch_one(pool)
            .await
            .map_err(ShiftAdjustmentError::Database)?;
    if !store_exists {
        return Err(ShiftAdjustmentError::NotFound);
    }

    let rows: Vec<ShiftAdjustmentAggregate> = sqlx::query_as(
        r#"
            SELECT staff.staff_id, staff.name AS staff_name,
                requested.requested_days,
                COALESCE(confirmed.confirmed_days, 0) AS confirmed_days
            FROM staff_store_memberships AS membership
            INNER JOIN staff ON staff.staff_id = membership.staff_id
            LEFT JOIN (
                SELECT staff_id, COUNT(*) AS requested_days
                FROM shift_requests
                WHERE target_month = ? AND preferred_start <> '' AND preferred_end <> '' AND NOT (preferred_start = '00:00' AND preferred_end = '00:00')
                GROUP BY staff_id
            ) AS requested ON requested.staff_id = staff.staff_id
            LEFT JOIN (
                SELECT staff_id, COUNT(*) AS confirmed_days
                FROM confirmed_shifts
                WHERE store_id = ? AND shift_date >= ? AND shift_date <= ? AND status = 'confirmed'
                GROUP BY staff_id
            ) AS confirmed ON confirmed.staff_id = staff.staff_id
            WHERE membership.store_id = ? AND staff.status = 'active' AND staff.shift_visibility <> 'none'
            ORDER BY staff.name, staff.staff_id
        "#,
    )
    .bind(target_month)
    .bind(store_id)
    .bind(format!("{target_month}-01"))
    .bind(end_date)
    .bind(store_id)
    .fetch_all(pool)
    .await
    .map_err(ShiftAdjustmentError::Database)?;

    let mut candidates = rows
        .into_iter()
        .filter_map(|row| {
            let requested_days = row.requested_days?;
            let difference_days = row.confirmed_days - requested_days;
            let recommended_for_adjustment = difference_days > 0;
            Some(ShiftAdjustmentCandidate {
                store_id: store_id.to_owned(),
                target_month: target_month.to_owned(),
                staff_id: row.staff_id,
                staff_name: row.staff_name,
                requested_days,
                confirmed_days: row.confirmed_days,
                difference_days,
                recommended_for_adjustment,
                reason: if recommended_for_adjustment {
                    "confirmed_days_exceed_requested_days"
                } else {
                    "confirmed_days_not_above_requested_days"
                }
                .to_owned(),
            })
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        right
            .difference_days
            .cmp(&left.difference_days)
            .then_with(|| left.staff_name.cmp(&right.staff_name))
            .then_with(|| left.staff_id.cmp(&right.staff_id))
    });
    Ok(candidates)
}

#[derive(Debug, FromRow)]
struct ShiftAdjustmentAggregate {
    staff_id: String,
    staff_name: String,
    requested_days: Option<i64>,
    confirmed_days: i64,
}

pub fn is_valid_time(value: &str) -> bool {
    let Some((hours, minutes)) = value.split_once(':') else {
        return false;
    };
    if hours.len() != 2 || minutes.len() != 2 {
        return false;
    }
    let Ok(hours) = hours.parse::<u8>() else {
        return false;
    };
    let Ok(minutes) = minutes.parse::<u8>() else {
        return false;
    };
    hours <= 23 && minutes <= 59
}

pub fn is_valid_headcount_rule(
    weekday: i64,
    start_time: &str,
    end_time: &str,
    required_count: i64,
) -> bool {
    (0..=6).contains(&weekday)
        && is_valid_time(start_time)
        && is_valid_time(end_time)
        && end_time > start_time
        && (1..=100).contains(&required_count)
}

pub async fn list_store_headcount_rules(
    pool: &SqlitePool,
    store_id: &str,
) -> Result<Vec<HeadcountRule>, HeadcountRuleError> {
    if store_id.trim().is_empty() {
        return Err(HeadcountRuleError::InvalidInput);
    }
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(store_id)
            .fetch_one(pool)
            .await
            .map_err(map_database_error)?;
    if !store_exists {
        return Err(HeadcountRuleError::NotFound);
    }
    sqlx::query_as::<_, HeadcountRule>(
        "SELECT store_id, weekday, start_time, end_time, required_count FROM headcount_rules WHERE store_id = ? ORDER BY weekday, start_time",
    )
    .bind(store_id)
    .fetch_all(pool)
    .await
    .map_err(map_database_error)
}

pub async fn upsert_store_headcount_rule(
    pool: &SqlitePool,
    store_id: &str,
    weekday: i64,
    start_time: &str,
    request: &UpsertHeadcountRule,
) -> Result<HeadcountRule, HeadcountRuleError> {
    upsert_store_headcount_rule_inner(pool, store_id, weekday, start_time, request, None).await
}

pub async fn upsert_store_headcount_rule_audited(
    pool: &SqlitePool,
    store_id: &str,
    weekday: i64,
    start_time: &str,
    request: &UpsertHeadcountRule,
    actor_staff_id: &str,
) -> Result<HeadcountRule, HeadcountRuleError> {
    upsert_store_headcount_rule_inner(
        pool,
        store_id,
        weekday,
        start_time,
        request,
        Some(actor_staff_id),
    )
    .await
}

async fn upsert_store_headcount_rule_inner(
    pool: &SqlitePool,
    store_id: &str,
    weekday: i64,
    start_time: &str,
    request: &UpsertHeadcountRule,
    actor_staff_id: Option<&str>,
) -> Result<HeadcountRule, HeadcountRuleError> {
    if store_id.trim().is_empty()
        || !is_valid_headcount_rule(
            weekday,
            start_time,
            &request.end_time,
            request.required_count,
        )
    {
        return Err(HeadcountRuleError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(map_database_error)?;
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(store_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(map_database_error)?;
    if !store_exists {
        return Err(HeadcountRuleError::NotFound);
    }
    let overlaps: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM headcount_rules WHERE store_id = ? AND weekday = ? AND start_time <> ? AND start_time < ? AND end_time > ?)",
    )
    .bind(store_id)
    .bind(weekday)
    .bind(start_time)
    .bind(&request.end_time)
    .bind(start_time)
    .fetch_one(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    if overlaps {
        return Err(HeadcountRuleError::Overlap);
    }

    let before = sqlx::query_as::<_, HeadcountRule>(
        "SELECT store_id, weekday, start_time, end_time, required_count FROM headcount_rules WHERE store_id = ? AND weekday = ? AND start_time = ?",
    )
    .bind(store_id)
    .bind(weekday)
    .bind(start_time)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(map_database_error)?;

    let rule = sqlx::query_as::<_, HeadcountRule>(
        "INSERT INTO headcount_rules (store_id, weekday, start_time, end_time, required_count) VALUES (?, ?, ?, ?, ?) ON CONFLICT(store_id, weekday, start_time) DO UPDATE SET end_time = excluded.end_time, required_count = excluded.required_count, updated_at = CURRENT_TIMESTAMP RETURNING store_id, weekday, start_time, end_time, required_count",
    )
    .bind(store_id)
    .bind(weekday)
    .bind(start_time)
    .bind(&request.end_time)
    .bind(request.required_count)
    .fetch_one(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    if let Some(actor_staff_id) = actor_staff_id
        && before.as_ref() != Some(&rule)
    {
        let before_json = before.as_ref().map_or_else(
            || serde_json::json!({}),
            |rule| serde_json::json!({"weekday":rule.weekday,"startTime":rule.start_time,"endTime":rule.end_time,"requiredCount":rule.required_count}),
        );
        insert_headcount_audit(
            &mut transaction,
            actor_staff_id,
            if before.is_some() { "headcount.rule.update" } else { "headcount.rule.create" },
            &format!("{store_id}:{weekday}:{start_time}"),
            store_id,
            &before_json,
            &serde_json::json!({"weekday":rule.weekday,"startTime":rule.start_time,"endTime":rule.end_time,"requiredCount":rule.required_count}),
        )
        .await
        .map_err(map_database_error)?;
    }
    transaction.commit().await.map_err(map_database_error)?;
    Ok(rule)
}

pub async fn delete_store_headcount_rule(
    pool: &SqlitePool,
    store_id: &str,
    weekday: i64,
    start_time: &str,
) -> Result<(), HeadcountRuleError> {
    delete_store_headcount_rule_inner(pool, store_id, weekday, start_time, None).await
}

pub async fn delete_store_headcount_rule_audited(
    pool: &SqlitePool,
    store_id: &str,
    weekday: i64,
    start_time: &str,
    actor_staff_id: &str,
) -> Result<(), HeadcountRuleError> {
    delete_store_headcount_rule_inner(pool, store_id, weekday, start_time, Some(actor_staff_id))
        .await
}

async fn delete_store_headcount_rule_inner(
    pool: &SqlitePool,
    store_id: &str,
    weekday: i64,
    start_time: &str,
    actor_staff_id: Option<&str>,
) -> Result<(), HeadcountRuleError> {
    if store_id.trim().is_empty() || !(0..=6).contains(&weekday) || !is_valid_time(start_time) {
        return Err(HeadcountRuleError::InvalidInput);
    }
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(map_database_error)?;
    let before = sqlx::query_as::<_, HeadcountRule>(
        "SELECT store_id, weekday, start_time, end_time, required_count FROM headcount_rules WHERE store_id = ? AND weekday = ? AND start_time = ?",
    )
    .bind(store_id)
    .bind(weekday)
    .bind(start_time)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    let Some(before) = before else {
        return Err(HeadcountRuleError::NotFound);
    };
    let result = sqlx::query(
        "DELETE FROM headcount_rules WHERE store_id = ? AND weekday = ? AND start_time = ?",
    )
    .bind(store_id)
    .bind(weekday)
    .bind(start_time)
    .execute(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    if result.rows_affected() == 0 {
        return Err(HeadcountRuleError::NotFound);
    }
    if let Some(actor_staff_id) = actor_staff_id {
        insert_headcount_audit(
            &mut transaction,
            actor_staff_id,
            "headcount.rule.delete",
            &format!("{store_id}:{weekday}:{start_time}"),
            store_id,
            &serde_json::json!({"weekday":before.weekday,"startTime":before.start_time,"endTime":before.end_time,"requiredCount":before.required_count}),
            &serde_json::json!({}),
        )
        .await
        .map_err(map_database_error)?;
    }
    transaction.commit().await.map_err(map_database_error)?;
    Ok(())
}

pub async fn create_store_headcount_template(
    pool: &SqlitePool,
    store_id: &str,
    request: &CreateHeadcountTemplate,
) -> Result<HeadcountTemplate, HeadcountRuleError> {
    create_store_headcount_template_inner(pool, store_id, request, None).await
}

pub async fn create_store_headcount_template_audited(
    pool: &SqlitePool,
    store_id: &str,
    request: &CreateHeadcountTemplate,
    actor_staff_id: &str,
) -> Result<HeadcountTemplate, HeadcountRuleError> {
    create_store_headcount_template_inner(pool, store_id, request, Some(actor_staff_id)).await
}

async fn create_store_headcount_template_inner(
    pool: &SqlitePool,
    store_id: &str,
    request: &CreateHeadcountTemplate,
    actor_staff_id: Option<&str>,
) -> Result<HeadcountTemplate, HeadcountRuleError> {
    let name = request.name.trim();
    if store_id.trim().is_empty() || name.is_empty() || name.chars().count() > 120 {
        return Err(HeadcountRuleError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(map_database_error)?;
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(store_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(map_database_error)?;
    if !store_exists {
        return Err(HeadcountRuleError::NotFound);
    }

    let rule_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM headcount_rules WHERE store_id = ?")
            .bind(store_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(map_database_error)?;
    if rule_count == 0 {
        return Err(HeadcountRuleError::EmptyTemplate);
    }

    let template_id: String = sqlx::query_scalar(
        "INSERT INTO headcount_templates (template_id, store_id, name) VALUES ('HC' || lower(hex(randomblob(16))), ?, ?) RETURNING template_id",
    )
    .bind(store_id)
    .bind(name)
    .fetch_one(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    let copied_rules = sqlx::query(
        "INSERT INTO headcount_template_rules (template_id, weekday, start_time, end_time, required_count) SELECT ?, weekday, start_time, end_time, required_count FROM headcount_rules WHERE store_id = ?",
    )
    .bind(&template_id)
    .bind(store_id)
    .execute(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    if copied_rules.rows_affected() != rule_count as u64 {
        return Err(HeadcountRuleError::EmptyTemplate);
    }
    let template = sqlx::query_as::<_, HeadcountTemplate>(
        "SELECT template_id, store_id, name, (SELECT count(*) FROM headcount_template_rules WHERE template_id = headcount_templates.template_id) AS rule_count, created_at FROM headcount_templates WHERE template_id = ?",
    )
    .bind(&template_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    if let Some(actor_staff_id) = actor_staff_id {
        insert_headcount_audit(
            &mut transaction,
            actor_staff_id,
            "headcount.template.create",
            &template_id,
            store_id,
            &serde_json::json!({}),
            &serde_json::json!({"name":template.name,"ruleCount":template.rule_count}),
        )
        .await
        .map_err(map_database_error)?;
    }
    transaction.commit().await.map_err(map_database_error)?;
    Ok(template)
}

pub async fn list_store_headcount_templates(
    pool: &SqlitePool,
    store_id: &str,
) -> Result<Vec<HeadcountTemplate>, HeadcountRuleError> {
    ensure_store_exists(pool, store_id).await?;
    sqlx::query_as::<_, HeadcountTemplate>(
        "SELECT template_id, store_id, name, (SELECT count(*) FROM headcount_template_rules WHERE template_id = headcount_templates.template_id) AS rule_count, created_at FROM headcount_templates WHERE store_id = ? ORDER BY name COLLATE NOCASE, created_at, template_id",
    )
    .bind(store_id)
    .fetch_all(pool)
    .await
    .map_err(map_database_error)
}

pub async fn delete_store_headcount_template(
    pool: &SqlitePool,
    store_id: &str,
    template_id: &str,
) -> Result<(), HeadcountRuleError> {
    delete_store_headcount_template_inner(pool, store_id, template_id, None).await
}

pub async fn delete_store_headcount_template_audited(
    pool: &SqlitePool,
    store_id: &str,
    template_id: &str,
    actor_staff_id: &str,
) -> Result<(), HeadcountRuleError> {
    delete_store_headcount_template_inner(pool, store_id, template_id, Some(actor_staff_id)).await
}

async fn delete_store_headcount_template_inner(
    pool: &SqlitePool,
    store_id: &str,
    template_id: &str,
    actor_staff_id: Option<&str>,
) -> Result<(), HeadcountRuleError> {
    if store_id.trim().is_empty() || template_id.trim().is_empty() {
        return Err(HeadcountRuleError::InvalidInput);
    }
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(map_database_error)?;
    let before: Option<(String, i64)> = sqlx::query_as(
        "SELECT name, (SELECT count(*) FROM headcount_template_rules WHERE template_id = headcount_templates.template_id) FROM headcount_templates WHERE store_id = ? AND template_id = ?",
    )
    .bind(store_id)
    .bind(template_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    let Some((name, rule_count)) = before else {
        return Err(HeadcountRuleError::NotFound);
    };
    let result =
        sqlx::query("DELETE FROM headcount_templates WHERE store_id = ? AND template_id = ?")
            .bind(store_id)
            .bind(template_id)
            .execute(&mut *transaction)
            .await
            .map_err(map_database_error)?;
    if result.rows_affected() == 0 {
        return Err(HeadcountRuleError::NotFound);
    }
    if let Some(actor_staff_id) = actor_staff_id {
        insert_headcount_audit(
            &mut transaction,
            actor_staff_id,
            "headcount.template.delete",
            template_id,
            store_id,
            &serde_json::json!({"name":name,"ruleCount":rule_count}),
            &serde_json::json!({}),
        )
        .await
        .map_err(map_database_error)?;
    }
    transaction.commit().await.map_err(map_database_error)?;
    Ok(())
}

pub async fn apply_store_headcount_template(
    pool: &SqlitePool,
    store_id: &str,
    template_id: &str,
    target_month: &str,
) -> Result<AppliedHeadcountTemplate, HeadcountRuleError> {
    apply_store_headcount_template_inner(pool, store_id, template_id, target_month, None).await
}

pub async fn apply_store_headcount_template_audited(
    pool: &SqlitePool,
    store_id: &str,
    template_id: &str,
    target_month: &str,
    actor_staff_id: &str,
) -> Result<AppliedHeadcountTemplate, HeadcountRuleError> {
    apply_store_headcount_template_inner(
        pool,
        store_id,
        template_id,
        target_month,
        Some(actor_staff_id),
    )
    .await
}

async fn apply_store_headcount_template_inner(
    pool: &SqlitePool,
    store_id: &str,
    template_id: &str,
    target_month: &str,
    actor_staff_id: Option<&str>,
) -> Result<AppliedHeadcountTemplate, HeadcountRuleError> {
    if store_id.trim().is_empty()
        || template_id.trim().is_empty()
        || month_day_count(target_month).is_none()
    {
        return Err(HeadcountRuleError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(map_database_error)?;
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(store_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(map_database_error)?;
    if !store_exists {
        return Err(HeadcountRuleError::NotFound);
    }
    let template_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM headcount_templates WHERE store_id = ? AND template_id = ?)",
    )
    .bind(store_id)
    .bind(template_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    if !template_exists {
        return Err(HeadcountRuleError::NotFound);
    }
    let template_rules: Vec<TemplateRule> = sqlx::query_as(
        "SELECT weekday, start_time, end_time, required_count FROM headcount_template_rules WHERE template_id = ? ORDER BY weekday, start_time",
    )
    .bind(template_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(map_database_error)?;
    if template_rules.is_empty() {
        return Err(HeadcountRuleError::EmptyTemplate);
    }

    let (dates, last_date) = month_dates(target_month).ok_or(HeadcountRuleError::InvalidInput)?;
    sqlx::query(
        "DELETE FROM monthly_headcount_rules WHERE store_id = ? AND shift_date >= ? AND shift_date <= ?",
    )
    .bind(store_id)
    .bind(format!("{target_month}-01"))
    .bind(last_date)
    .execute(&mut *transaction)
    .await
    .map_err(map_database_error)?;

    let mut inserted = 0usize;
    for (shift_date, weekday) in dates {
        for rule in template_rules.iter().filter(|rule| rule.weekday == weekday) {
            sqlx::query(
                "INSERT INTO monthly_headcount_rules (store_id, shift_date, start_time, end_time, required_count, source_template_id) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(store_id)
            .bind(&shift_date)
            .bind(&rule.start_time)
            .bind(&rule.end_time)
            .bind(rule.required_count)
            .bind(template_id)
            .execute(&mut *transaction)
            .await
            .map_err(map_database_error)?;
            inserted += 1;
        }
    }
    if let Some(actor_staff_id) = actor_staff_id {
        insert_headcount_audit(
            &mut transaction,
            actor_staff_id,
            "headcount.template.apply",
            &format!("{store_id}:{target_month}"),
            store_id,
            &serde_json::json!({"targetMonth":target_month}),
            &serde_json::json!({"templateId":template_id,"targetMonth":target_month,"ruleCount":inserted}),
        )
        .await
        .map_err(map_database_error)?;
    }
    transaction.commit().await.map_err(map_database_error)?;
    Ok(AppliedHeadcountTemplate {
        store_id: store_id.to_owned(),
        target_month: target_month.to_owned(),
        count: inserted,
    })
}

pub async fn list_store_monthly_headcount_rules(
    pool: &SqlitePool,
    store_id: &str,
    target_month: &str,
) -> Result<Vec<MonthlyHeadcountRule>, HeadcountRuleError> {
    if store_id.trim().is_empty() || month_day_count(target_month).is_none() {
        return Err(HeadcountRuleError::InvalidInput);
    }
    ensure_store_exists(pool, store_id).await?;
    let (_, last_date) = month_dates(target_month).ok_or(HeadcountRuleError::InvalidInput)?;
    sqlx::query_as::<_, MonthlyHeadcountRule>(
        "SELECT store_id, shift_date, start_time, end_time, required_count, source_template_id FROM monthly_headcount_rules WHERE store_id = ? AND shift_date >= ? AND shift_date <= ? ORDER BY shift_date, start_time",
    )
    .bind(store_id)
    .bind(format!("{target_month}-01"))
    .bind(last_date)
    .fetch_all(pool)
    .await
    .map_err(map_database_error)
}

#[derive(Debug, FromRow)]
struct TemplateRule {
    weekday: i64,
    start_time: String,
    end_time: String,
    required_count: i64,
}

async fn ensure_store_exists(pool: &SqlitePool, store_id: &str) -> Result<(), HeadcountRuleError> {
    if store_id.trim().is_empty() {
        return Err(HeadcountRuleError::InvalidInput);
    }
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(store_id)
            .fetch_one(pool)
            .await
            .map_err(map_database_error)?;
    if store_exists {
        Ok(())
    } else {
        Err(HeadcountRuleError::NotFound)
    }
}

pub(crate) fn month_day_count(month: &str) -> Option<u32> {
    let bytes = month.as_bytes();
    if bytes.len() != 7
        || !bytes.iter().all(u8::is_ascii)
        || bytes[4] != b'-'
        || !bytes[..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let year = month[..4].parse::<i32>().ok()?;
    let month_number = month[5..].parse::<u32>().ok()?;
    if year < 1 || !(1..=12).contains(&month_number) {
        return None;
    }
    Some(match month_number {
        2 if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    })
}

pub(crate) fn month_dates(month: &str) -> Option<(Vec<(String, i64)>, String)> {
    let day_count = month_day_count(month)?;
    let year = month[..4].parse::<i64>().ok()?;
    let month_number = month[5..].parse::<i64>().ok()?;
    let mut dates = Vec::with_capacity(day_count as usize);
    for day in 1..=day_count {
        // Gregorian Sakamoto weekday calculation with Sunday represented as zero.
        let adjusted_year = if month_number < 3 { year - 1 } else { year };
        let offsets = [0i64, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
        let weekday = (adjusted_year + adjusted_year / 4 - adjusted_year / 100
            + adjusted_year / 400
            + offsets[(month_number - 1) as usize]
            + i64::from(day))
            % 7;
        dates.push((format!("{month}-{day:02}"), weekday));
    }
    Some((dates, format!("{month}-{day_count:02}")))
}

fn map_database_error(error: sqlx::Error) -> HeadcountRuleError {
    if let sqlx::Error::Database(database_error) = &error {
        match database_error.message() {
            "headcount_rule_overlap"
            | "headcount_template_rule_overlap"
            | "monthly_headcount_rule_overlap" => return HeadcountRuleError::Overlap,
            _ => {}
        }
    }
    if let sqlx::Error::Database(database_error) = &error
        && database_error
            .message()
            .contains("UNIQUE constraint failed: headcount_templates")
    {
        return HeadcountRuleError::Conflict;
    }
    HeadcountRuleError::Database(error)
}
