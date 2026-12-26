// Slot indices address several parallel grids, so range loops stay explicit.
#![allow(clippy::needless_range_loop)]

use crate::payroll::{PayrollSettings, calc_auto_break_minutes};
use crate::scheduling::analytics::{
    CandidateRequestInterval, EffectiveWageSpan, HistoricalAnalysisError, MINUTES_PER_DAY,
    ParsedTimeBand, ShiftPlanSnapshotReport, ShiftTimeBand, classify_shift_band,
    evaluate_shift_plan_snapshot, is_discretionary_day, validate_and_index_requests,
    validate_and_parse_time_bands, validate_staff_list,
};
use crate::scheduling::{
    DraftLaborShift, MonthlyHeadcountRule, ShiftDeviationStaff, StaffingShift, format_minutes,
    is_valid_iso_date, is_valid_time, month_day_count, time_range_to_minutes,
};
use crate::shift_interval::{ParsedShiftInterval, parse_shift_interval};
use chrono::{Datelike, NaiveDate};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

const MAX_OPTIMIZER_STAFF: usize = 200;
const SLOTS_PER_DAY: usize = 96;
const SLOT_MINUTES: i64 = 15;
const MAX_CANDIDATES_PER_SLOT: usize = 6;
const SHORT_INTERVAL_MINUTES: i64 = 600;
const MAX_SHIFT_MINUTE: i64 = MINUTES_PER_DAY - 1; // 1439 ("23:59")

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ShiftPlanPreset {
    BalancedStandard,
    CoverageMax,
    HoursFlat,
    RestAndRotation,
    FulfillmentEqual,
    FullDayShield,
    WeekendPeak,
    HomeStoreFixed,
}

impl ShiftPlanPreset {
    pub const fn curated_four() -> [Self; 4] {
        [
            Self::BalancedStandard,
            Self::CoverageMax,
            Self::HoursFlat,
            Self::RestAndRotation,
        ]
    }

    pub const fn all() -> [Self; 8] {
        [
            Self::BalancedStandard,
            Self::CoverageMax,
            Self::HoursFlat,
            Self::RestAndRotation,
            Self::FulfillmentEqual,
            Self::FullDayShield,
            Self::WeekendPeak,
            Self::HomeStoreFixed,
        ]
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::BalancedStandard => "バランス標準",
            Self::CoverageMax => "店舗穴埋め最優先",
            Self::HoursFlat => "労働時間フラット",
            Self::RestAndRotation => "ホワイト休息重視",
            Self::FulfillmentEqual => "希望実現度 平準型",
            Self::FullDayShield => "終日スタッフ保護型",
            Self::WeekendPeak => "週末・ピーク集中型",
            Self::HomeStoreFixed => "ホーム店舗固定型",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::BalancedStandard => "希望平準＋終日スタッフ保護の標準バランス型",
            Self::CoverageMax => "欠員ゼロ重視・午前限定組フル活用型",
            Self::HoursFlat => "主力メンバー間の時間・月収均等化型",
            Self::RestAndRotation => "早遅1:1均等＋連勤・短インターバル防止型",
            Self::FulfillmentEqual => "全員の希望消化率を均一に揃える公平配分型",
            Self::FullDayShield => "終日OK組への早番還元・しわ寄せ防止型",
            Self::WeekendPeak => "土日祝の充足を最優先にする繁忙対応型",
            Self::HomeStoreFixed => "週単位で店舗移動を抑える掛け持ち配慮型",
        }
    }

    pub const fn id_str(self) -> &'static str {
        match self {
            Self::BalancedStandard => "balancedStandard",
            Self::CoverageMax => "coverageMax",
            Self::HoursFlat => "hoursFlat",
            Self::RestAndRotation => "restAndRotation",
            Self::FulfillmentEqual => "fulfillmentEqual",
            Self::FullDayShield => "fullDayShield",
            Self::WeekendPeak => "weekendPeak",
            Self::HomeStoreFixed => "homeStoreFixed",
        }
    }

    pub fn from_id_str(value: &str) -> Option<Self> {
        match value {
            "balancedStandard" => Some(Self::BalancedStandard),
            "coverageMax" => Some(Self::CoverageMax),
            "hoursFlat" => Some(Self::HoursFlat),
            "restAndRotation" => Some(Self::RestAndRotation),
            "fulfillmentEqual" => Some(Self::FulfillmentEqual),
            "fullDayShield" => Some(Self::FullDayShield),
            "weekendPeak" => Some(Self::WeekendPeak),
            "homeStoreFixed" => Some(Self::HomeStoreFixed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AvoidStaffPair {
    pub staff_a_id: String,
    pub staff_b_id: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ShiftPlanGenerationInput {
    pub store_id: String,
    pub store_timezone: String,
    pub target_month: String,
    pub staff: Vec<ShiftDeviationStaff>,
    pub time_bands: Vec<ShiftTimeBand>,
    pub requirements: Vec<MonthlyHeadcountRule>,
    pub requests: Vec<CandidateRequestInterval>,
    pub previous_tail_shifts: Vec<StaffingShift>,
    pub other_store_confirmed_shifts: Vec<StaffingShift>,
    pub target_monthly_hours: BTreeMap<String, f64>,
    pub avoid_pairs: Vec<AvoidStaffPair>,
    pub wage_spans: Vec<EffectiveWageSpan>,
    pub payroll_settings: PayrollSettings,
    pub presets: Vec<ShiftPlanPreset>,
    pub seed: u64,
    pub max_iterations_per_plan: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedShiftPlan {
    pub preset: ShiftPlanPreset,
    pub plan_name: String,
    pub plan_description: String,
    pub seed: u64,
    pub is_optimal_guaranteed: bool,
    pub elapsed_ms: u64,
    pub proposed_shifts: Vec<DraftLaborShift>,
    pub snapshot: ShiftPlanSnapshotReport,
}

#[derive(Clone, Copy)]
struct PresetWeights {
    shortage: f64,
    weekend_shortage: f64,
    excess: f64,
    ratio_var: f64,
    late_skew: f64,
    band_diff: f64,
    hours_var: f64,
    target_hours: f64,
    consec3: f64,
    consec4: f64,
    short_interval: f64,
    home_week: f64,
    avoid_per_min: f64,
    request_reward: f64,
}

impl PresetWeights {
    fn for_preset(preset: ShiftPlanPreset, has_requirements: bool) -> Self {
        let excess = if has_requirements { 12.0 } else { 0.0 };
        let request_reward = if has_requirements { 0.0 } else { 100.0 };
        let base = Self {
            shortage: 50.0,
            weekend_shortage: 50.0,
            excess,
            ratio_var: 350.0,
            late_skew: 250.0,
            band_diff: 30.0,
            hours_var: 150.0,
            target_hours: 200.0,
            consec3: 30.0,
            consec4: 200.0,
            short_interval: 200.0,
            home_week: 0.0,
            avoid_per_min: 150.0 / 60.0,
            request_reward,
        };
        match preset {
            ShiftPlanPreset::BalancedStandard => Self {
                shortage: 55.0,
                weekend_shortage: 55.0,
                ratio_var: 700.0,
                late_skew: 600.0,
                band_diff: 60.0,
                consec3: 40.0,
                consec4: 250.0,
                short_interval: 250.0,
                ..base
            },
            ShiftPlanPreset::CoverageMax => Self {
                shortage: 100.0,
                weekend_shortage: 100.0,
                ratio_var: 150.0,
                late_skew: 20.0,
                band_diff: 5.0,
                consec3: 5.0,
                consec4: 80.0,
                short_interval: 60.0,
                ..base
            },
            ShiftPlanPreset::HoursFlat => Self {
                shortage: 45.0,
                weekend_shortage: 45.0,
                hours_var: 800.0,
                ..base
            },
            ShiftPlanPreset::RestAndRotation => Self {
                shortage: 38.0,
                weekend_shortage: 38.0,
                late_skew: 500.0,
                band_diff: 120.0,
                consec3: 400.0,
                consec4: 900.0,
                short_interval: 800.0,
                ..base
            },
            ShiftPlanPreset::FulfillmentEqual => Self {
                shortage: 50.0,
                weekend_shortage: 50.0,
                ratio_var: 900.0,
                ..base
            },
            ShiftPlanPreset::FullDayShield => Self {
                shortage: 48.0,
                weekend_shortage: 48.0,
                ratio_var: 550.0,
                late_skew: 800.0,
                band_diff: 80.0,
                ..base
            },
            ShiftPlanPreset::WeekendPeak => Self {
                shortage: 60.0,
                weekend_shortage: 150.0,
                ..base
            },
            ShiftPlanPreset::HomeStoreFixed => Self {
                shortage: 45.0,
                weekend_shortage: 45.0,
                home_week: 300.0,
                ..base
            },
        }
    }
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ShiftBandRole {
    Early,
    Mid,
    Late,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BandRole {
    Early,
    Mid,
    Late,
    Other,
}

#[derive(Clone)]
struct ShiftCandidate {
    start: i64,
    end: i64,
    slot_start: usize,
    slot_end: usize,
    worked_minutes: f64,
    band_role: BandRole,
}

struct TailProfile {
    streak: usize,
    last_day_end: Option<i64>,
}

struct ProblemContext {
    num_staff: usize,
    num_days: usize,
    day_dates: Vec<String>,
    is_weekend: Vec<bool>,
    req_grid: Vec<[i64; SLOTS_PER_DAY]>,
    has_requirements: bool,
    candidates: Vec<Vec<Vec<ShiftCandidate>>>,
    discretionary: Vec<Vec<bool>>,
    requested_days: Vec<usize>,
    tail_profiles: Vec<TailProfile>,
    target_hours: Vec<Option<f64>>,
    avoid_pairs: Vec<(usize, usize)>,
    heavy_other_week: Vec<Vec<bool>>,
    total_candidates_per_staff: Vec<usize>,
}

type IsoWeekDateSet = BTreeMap<(i32, u32), BTreeSet<NaiveDate>>;

struct OtherStoreShiftIndex {
    intervals_by_staff: BTreeMap<String, Vec<ParsedShiftInterval>>,
    weeks_by_staff: BTreeMap<String, IsoWeekDateSet>,
}

fn validate_other_store_shifts(
    shifts: &[StaffingShift],
    timezone: &str,
) -> Result<OtherStoreShiftIndex, HistoricalAnalysisError> {
    let mut intervals_by_staff: BTreeMap<String, Vec<ParsedShiftInterval>> = BTreeMap::new();
    let mut weeks_by_staff: BTreeMap<String, IsoWeekDateSet> = BTreeMap::new();
    for shift in shifts {
        if shift.store_id.trim().is_empty()
            || shift.staff_id.trim().is_empty()
            || !is_valid_iso_date(&shift.shift_date)
            || !is_valid_time(&shift.start_time)
            || !is_valid_time(&shift.end_time)
            || shift.start_time == shift.end_time
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "other_store_confirmed_shift is invalid",
            ));
        }
        let parsed = parse_shift_interval(
            &shift.shift_date,
            &shift.start_time,
            &shift.end_time,
            timezone,
        )
        .map_err(|_| HistoricalAnalysisError::InvalidInput("other_store shift interval invalid"))?;
        intervals_by_staff
            .entry(shift.staff_id.clone())
            .or_default()
            .push(parsed);
        if let Ok(date) = NaiveDate::parse_from_str(&shift.shift_date, "%Y-%m-%d") {
            let iso = date.iso_week();
            weeks_by_staff
                .entry(shift.staff_id.clone())
                .or_default()
                .entry((iso.year(), iso.week()))
                .or_default()
                .insert(date);
        }
    }
    Ok(OtherStoreShiftIndex {
        intervals_by_staff,
        weeks_by_staff,
    })
}

fn build_tail_profiles(
    staff: &[ShiftDeviationStaff],
    previous_tail_shifts: &[StaffingShift],
    month_start: NaiveDate,
    month_start_str: &str,
) -> Result<Vec<TailProfile>, HistoricalAnalysisError> {
    let mut day_ends_by_staff: BTreeMap<&str, BTreeMap<NaiveDate, i64>> = BTreeMap::new();
    for shift in previous_tail_shifts {
        if shift.store_id.trim().is_empty()
            || shift.staff_id.trim().is_empty()
            || !is_valid_iso_date(&shift.shift_date)
            || shift.shift_date.as_str() >= month_start_str
            || !is_valid_time(&shift.start_time)
            || !is_valid_time(&shift.end_time)
            || shift.end_time <= shift.start_time
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "previous_tail_shift is invalid",
            ));
        }
        let (_, end) = time_range_to_minutes(&shift.start_time, &shift.end_time).ok_or(
            HistoricalAnalysisError::InvalidInput("previous_tail_shift time invalid"),
        )?;
        if let Ok(date) = NaiveDate::parse_from_str(&shift.shift_date, "%Y-%m-%d") {
            let entry = day_ends_by_staff
                .entry(shift.staff_id.as_str())
                .or_default()
                .entry(date)
                .or_insert(end);
            *entry = (*entry).max(end);
        }
    }

    let mut profiles = Vec::with_capacity(staff.len());
    for person in staff {
        let Some(day_ends) = day_ends_by_staff.get(person.staff_id.as_str()) else {
            profiles.push(TailProfile {
                streak: 0,
                last_day_end: None,
            });
            continue;
        };
        let Some(mut cursor) = month_start.pred_opt() else {
            profiles.push(TailProfile {
                streak: 0,
                last_day_end: None,
            });
            continue;
        };
        let last_day_end = day_ends.get(&cursor).copied();
        let mut streak = 0usize;
        while day_ends.contains_key(&cursor) {
            streak += 1;
            let Some(prev) = cursor.pred_opt() else {
                break;
            };
            cursor = prev;
        }
        profiles.push(TailProfile {
            streak,
            last_day_end,
        });
    }
    Ok(profiles)
}

fn build_problem_context(
    input: &ShiftPlanGenerationInput,
    parsed_bands: &[ParsedTimeBand],
) -> Result<ProblemContext, HistoricalAnalysisError> {
    let days_in_month = month_day_count(&input.target_month).ok_or(
        HistoricalAnalysisError::InvalidInput("target_month is invalid"),
    )?;
    let num_days = days_in_month as usize;
    let num_staff = input.staff.len();
    let month_prefix = format!("{}-", input.target_month);
    let month_start_str = format!("{}-01", input.target_month);
    let month_start = NaiveDate::parse_from_str(&month_start_str, "%Y-%m-%d")
        .map_err(|_| HistoricalAnalysisError::InvalidInput("target_month is invalid"))?;

    let staff_idx_map: BTreeMap<&str, usize> = input
        .staff
        .iter()
        .enumerate()
        .map(|(idx, person)| (person.staff_id.as_str(), idx))
        .collect();

    let mut day_dates = Vec::with_capacity(num_days);
    let mut is_weekend = Vec::with_capacity(num_days);
    let mut date_to_idx = BTreeMap::new();
    let mut day_iso_weeks = Vec::with_capacity(num_days);
    for day in 1..=days_in_month {
        let date_str = format!("{}-{day:02}", input.target_month);
        let parsed = NaiveDate::parse_from_str(&date_str, "%Y-%m-%d")
            .map_err(|_| HistoricalAnalysisError::InvalidInput("invalid date in month"))?;
        let wd = parsed.weekday().num_days_from_sunday();
        is_weekend.push(wd == 0 || wd == 6);
        let iso = parsed.iso_week();
        day_iso_weeks.push((iso.year(), iso.week()));
        date_to_idx.insert(date_str.clone(), (day - 1) as usize);
        day_dates.push(date_str);
    }

    let mut req_grid = vec![[0i64; SLOTS_PER_DAY]; num_days];
    let mut rules_by_day: Vec<Vec<(i64, i64)>> = vec![Vec::new(); num_days];
    for rule in &input.requirements {
        if rule.store_id != input.store_id
            || !is_valid_iso_date(&rule.shift_date)
            || !rule.shift_date.starts_with(&month_prefix)
            || !is_valid_time(&rule.start_time)
            || !is_valid_time(&rule.end_time)
            || rule.end_time <= rule.start_time
            || !(1..=100).contains(&rule.required_count)
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "requirement is invalid",
            ));
        }
        let (qs, qe) = time_range_to_minutes(&rule.start_time, &rule.end_time).ok_or(
            HistoricalAnalysisError::InvalidInput("requirement time is invalid"),
        )?;
        let Some(&d_idx) = date_to_idx.get(&rule.shift_date) else {
            return Err(HistoricalAnalysisError::InvalidInput(
                "requirement date outside month",
            ));
        };
        for &(prev_s, prev_e) in &rules_by_day[d_idx] {
            if qs < prev_e && prev_s < qe {
                return Err(HistoricalAnalysisError::InvalidInput(
                    "overlapping requirements on same date",
                ));
            }
        }
        rules_by_day[d_idx].push((qs, qe));
        let slot_start = (qs + SLOT_MINUTES - 1) / SLOT_MINUTES;
        let slot_end = qe / SLOT_MINUTES;
        for q in slot_start..slot_end {
            req_grid[d_idx][q as usize] = rule.required_count;
        }
    }

    let merged_requests =
        validate_and_index_requests(&input.store_id, &input.requests, Some(&input.target_month))?;
    let OtherStoreShiftIndex {
        intervals_by_staff: other_intervals,
        weeks_by_staff: other_weeks,
    } = validate_other_store_shifts(&input.other_store_confirmed_shifts, &input.store_timezone)?;
    let tail_profiles = build_tail_profiles(
        &input.staff,
        &input.previous_tail_shifts,
        month_start,
        &month_start_str,
    )?;

    let mut target_hours = vec![None; num_staff];
    for (staff_id, &hours) in &input.target_monthly_hours {
        if staff_id.trim().is_empty() || !hours.is_finite() || hours < 0.0 {
            return Err(HistoricalAnalysisError::InvalidInput(
                "target_monthly_hours entry is invalid",
            ));
        }
        if let Some(&idx) = staff_idx_map.get(staff_id.as_str()) {
            target_hours[idx] = Some(hours);
        }
    }

    let mut avoid_pairs = Vec::with_capacity(input.avoid_pairs.len());
    for pair in &input.avoid_pairs {
        if pair.staff_a_id.trim().is_empty()
            || pair.staff_b_id.trim().is_empty()
            || pair.staff_a_id == pair.staff_b_id
        {
            return Err(HistoricalAnalysisError::InvalidInput(
                "avoid_pair is invalid",
            ));
        }
        let Some(&a_idx) = staff_idx_map.get(pair.staff_a_id.as_str()) else {
            return Err(HistoricalAnalysisError::InvalidInput(
                "unknown staff_a_id in avoid_pair",
            ));
        };
        let Some(&b_idx) = staff_idx_map.get(pair.staff_b_id.as_str()) else {
            return Err(HistoricalAnalysisError::InvalidInput(
                "unknown staff_b_id in avoid_pair",
            ));
        };
        avoid_pairs.push((a_idx, b_idx));
    }

    let fallback_bands = [
        ParsedTimeBand {
            band_id: "__fallback_early".to_owned(),
            start: 480, // 08:00
            end: 840,   // 14:00
        },
        ParsedTimeBand {
            band_id: "__fallback_mid".to_owned(),
            start: 600, // 10:00
            end: 960,   // 16:00
        },
        ParsedTimeBand {
            band_id: "__fallback_late".to_owned(),
            start: 840, // 14:00
            end: 1200,  // 20:00
        },
    ];
    let internal_bands: &[ParsedTimeBand] = if parsed_bands.is_empty() {
        &fallback_bands
    } else {
        parsed_bands
    };
    let early_band_id = internal_bands
        .iter()
        .find(|b| b.band_id.contains("early") || b.band_id.contains("早"))
        .or_else(|| internal_bands.iter().min_by_key(|b| b.start))
        .map(|b| b.band_id.as_str());
    let mid_band_id = internal_bands
        .iter()
        .find(|b| b.band_id.contains("mid") || b.band_id.contains("中"))
        .or_else(|| {
            if internal_bands.len() >= 3 {
                let mut sorted = internal_bands.to_vec();
                sorted.sort_by_key(|b| b.start);
                Some(&internal_bands[sorted.len() / 2])
            } else {
                None
            }
        })
        .map(|b| b.band_id.as_str());
    let late_band_id = internal_bands
        .iter()
        .find(|b| b.band_id.contains("late") || b.band_id.contains("遅"))
        .or_else(|| internal_bands.iter().max_by_key(|b| b.end))
        .map(|b| b.band_id.as_str());

    let mut candidates = vec![vec![Vec::new(); num_days]; num_staff];
    let mut discretionary = vec![vec![false; num_days]; num_staff];
    let mut requested_days = vec![0usize; num_staff];
    let mut heavy_other_week = vec![vec![false; num_days]; num_staff];
    let mut total_candidates_per_staff = vec![0usize; num_staff];

    for (s_idx, person) in input.staff.iter().enumerate() {
        let staff_other_ivs = other_intervals.get(person.staff_id.as_str());
        let staff_other_weeks = other_weeks.get(person.staff_id.as_str());

        for (d_idx, date_str) in day_dates.iter().enumerate() {
            if let Some(week_map) = staff_other_weeks
                && week_map
                    .get(&day_iso_weeks[d_idx])
                    .is_some_and(|dates| dates.len() >= 2)
            {
                heavy_other_week[s_idx][d_idx] = true;
            }

            let Some(req_ivs) = merged_requests.get(&(person.staff_id.clone(), date_str.clone()))
            else {
                continue;
            };
            requested_days[s_idx] += 1;
            discretionary[s_idx][d_idx] =
                parsed_bands.len() >= 2 && is_discretionary_day(req_ivs, parsed_bands);

            let mut raw_pairs: BTreeSet<(i64, i64)> = BTreeSet::new();
            for &(rs_raw, re_raw) in req_ivs {
                let rs = rs_raw.max(0);
                let re = re_raw.min(MAX_SHIFT_MINUTE);
                if re <= rs {
                    continue;
                }
                let mut added_band_match = false;
                for band in internal_bands {
                    let bs = band.start;
                    let be = band.end.min(MAX_SHIFT_MINUTE);
                    if be <= bs {
                        continue;
                    }
                    if rs <= bs && be <= re {
                        raw_pairs.insert((bs, be));
                        added_band_match = true;
                    }
                    let cs = rs.max(bs);
                    let ce = re.min(be);
                    if ce - cs >= 180 {
                        raw_pairs.insert((cs, ce));
                        added_band_match = true;
                    }
                }
                for &(qs, qe) in &rules_by_day[d_idx] {
                    let cs = rs.max(qs);
                    let ce = re.min(qe.min(MAX_SHIFT_MINUTE));
                    if ce - cs >= 120 {
                        raw_pairs.insert((cs, ce));
                    }
                }
                if re - rs <= 540 {
                    raw_pairs.insert((rs, re));
                } else if !added_band_match {
                    raw_pairs.insert((rs, (rs + 480).min(re)));
                    raw_pairs.insert(((re - 480).max(rs), re));
                }
            }

            let mut day_cands = Vec::new();
            for (cs_raw, ce_raw) in raw_pairs {
                let cs = cs_raw.max(0);
                let ce = ce_raw.min(MAX_SHIFT_MINUTE);
                if ce - cs < 60 {
                    continue;
                }
                let Ok(cand_utc) = parse_shift_interval(
                    date_str,
                    &format_minutes(cs),
                    &format_minutes(ce),
                    &input.store_timezone,
                ) else {
                    continue;
                };
                if staff_other_ivs
                    .is_some_and(|ivs| ivs.iter().any(|other| cand_utc.overlaps(other)))
                {
                    continue;
                }
                let bound = (ce - cs) as f64;
                let break_minutes = calc_auto_break_minutes(bound, &input.payroll_settings)
                    .map_err(|_| {
                        HistoricalAnalysisError::InvalidInput("payroll_settings is invalid")
                    })?;
                let worked_minutes = (bound - break_minutes).max(0.0);
                // Strict legal constraint: exclude shifts exceeding 8.0 hours of actual work
                if worked_minutes > 480.0 {
                    continue;
                }
                let band_id = classify_shift_band(cs, ce, internal_bands);
                let band_role = if late_band_id == Some(band_id) {
                    BandRole::Late
                } else if mid_band_id == Some(band_id) {
                    BandRole::Mid
                } else if early_band_id == Some(band_id) {
                    BandRole::Early
                } else {
                    BandRole::Other
                };
                day_cands.push(ShiftCandidate {
                    start: cs,
                    end: ce,
                    slot_start: ((cs + SLOT_MINUTES - 1) / SLOT_MINUTES) as usize,
                    slot_end: (ce / SLOT_MINUTES) as usize,
                    worked_minutes,
                    band_role,
                });
                if day_cands.len() >= MAX_CANDIDATES_PER_SLOT {
                    break;
                }
            }

            total_candidates_per_staff[s_idx] += day_cands.len();
            candidates[s_idx][d_idx] = day_cands;
        }
    }

    Ok(ProblemContext {
        num_staff,
        num_days,
        day_dates,
        is_weekend,
        req_grid,
        has_requirements: !input.requirements.is_empty(),
        candidates,
        discretionary,
        requested_days,
        tail_profiles,
        target_hours,
        avoid_pairs,
        heavy_other_week,
        total_candidates_per_staff,
    })
}

struct SearchState<'a> {
    ctx: &'a ProblemContext,
    w: PresetWeights,
    assign: Vec<Vec<Option<usize>>>,
    asg_grid: Vec<[i64; SLOTS_PER_DAY]>,
    day_costs: Vec<f64>,
    staff_costs: Vec<f64>,
    staff_assigned_days: Vec<usize>,
    staff_worked_minutes: Vec<f64>,
    global_cost: f64,
    total_cost: f64,
}

impl<'a> SearchState<'a> {
    fn new(ctx: &'a ProblemContext, w: PresetWeights) -> Self {
        let mut state = Self {
            ctx,
            w,
            assign: vec![vec![None; ctx.num_days]; ctx.num_staff],
            asg_grid: vec![[0i64; SLOTS_PER_DAY]; ctx.num_days],
            day_costs: vec![0.0; ctx.num_days],
            staff_costs: vec![0.0; ctx.num_staff],
            staff_assigned_days: vec![0; ctx.num_staff],
            staff_worked_minutes: vec![0.0; ctx.num_staff],
            global_cost: 0.0,
            total_cost: 0.0,
        };
        for d in 0..ctx.num_days {
            state.day_costs[d] = state.compute_day_cost(d);
        }
        for s in 0..ctx.num_staff {
            state.staff_costs[s] = state.compute_staff_cost(s);
        }
        state.global_cost = state.compute_global_cost();
        state.total_cost = state.day_costs.iter().sum::<f64>()
            + state.staff_costs.iter().sum::<f64>()
            + state.global_cost;
        state
    }

    fn compute_day_cost(&self, d: usize) -> f64 {
        let mut cost = 0.0;
        let short_w = if self.ctx.is_weekend[d] {
            self.w.weekend_shortage
        } else {
            self.w.shortage
        };
        let req_row = &self.ctx.req_grid[d];
        let asg_row = &self.asg_grid[d];
        for q in 0..SLOTS_PER_DAY {
            let req = req_row[q];
            let asg = asg_row[q];
            if req > asg {
                cost += ((req - asg) * SLOT_MINUTES) as f64 * short_w;
            } else if req > 0 && asg > req {
                cost += ((asg - req) * SLOT_MINUTES) as f64 * self.w.excess;
            }
        }
        for &(a, b) in &self.ctx.avoid_pairs {
            if let (Some(ca_idx), Some(cb_idx)) = (self.assign[a][d], self.assign[b][d]) {
                let ca = &self.ctx.candidates[a][d][ca_idx];
                let cb = &self.ctx.candidates[b][d][cb_idx];
                let overlap = (ca.end.min(cb.end) - ca.start.max(cb.start)).max(0);
                if overlap > 0 {
                    cost += overlap as f64 * self.w.avoid_per_min;
                }
            }
        }
        cost
    }

    fn compute_staff_cost(&self, s: usize) -> f64 {
        let tail = &self.ctx.tail_profiles[s];
        let mut prev_worked = tail.streak > 0;
        let mut run_len = tail.streak;
        let mut touched_month = false;
        let mut prev_end = tail.last_day_end;
        let mut consec_penalty = 0.0;
        let mut short_interval_count = 0usize;
        let mut early_count = 0usize;
        let mut _mid_count = 0usize;
        let mut late_count = 0usize;
        let mut disc_total = 0usize;
        let mut disc_late = 0usize;
        let mut assigned_days = 0usize;
        let mut worked_minutes = 0.0;
        let mut heavy_week_days = 0usize;

        for d in 0..self.ctx.num_days {
            if let Some(c_idx) = self.assign[s][d] {
                let cand = &self.ctx.candidates[s][d][c_idx];
                assigned_days += 1;
                worked_minutes += cand.worked_minutes;
                if prev_worked {
                    run_len += 1;
                } else {
                    run_len = 1;
                    prev_worked = true;
                }
                touched_month = true;
                if let Some(pe) = prev_end
                    && (MINUTES_PER_DAY - pe) + cand.start < SHORT_INTERVAL_MINUTES
                {
                    short_interval_count += 1;
                }
                prev_end = Some(cand.end);

                match cand.band_role {
                    BandRole::Early => early_count += 1,
                    BandRole::Mid => _mid_count += 1,
                    BandRole::Late => late_count += 1,
                    BandRole::Other => {}
                }
                if self.ctx.discretionary[s][d] {
                    disc_total += 1;
                    if cand.band_role == BandRole::Late {
                        disc_late += 1;
                    }
                }
                if self.ctx.heavy_other_week[s][d] {
                    heavy_week_days += 1;
                }
            } else {
                if prev_worked && touched_month {
                    consec_penalty += self.w.consec3 * run_len.saturating_sub(3) as f64
                        + self.w.consec4 * run_len.saturating_sub(4) as f64;
                }
                run_len = 0;
                prev_worked = false;
                touched_month = false;
                prev_end = None;
            }
        }
        if prev_worked && touched_month {
            consec_penalty += self.w.consec3 * run_len.saturating_sub(3) as f64
                + self.w.consec4 * run_len.saturating_sub(4) as f64;
        }

        let mut cost = consec_penalty
            + (short_interval_count as f64) * self.w.short_interval
            + (early_count as f64 - late_count as f64).abs() * self.w.band_diff
            + (heavy_week_days as f64) * self.w.home_week
            - (assigned_days as f64) * self.w.request_reward;

        if disc_total >= 3 {
            let late_ratio = disc_late as f64 / disc_total as f64;
            if late_ratio > 0.5 {
                cost += self.w.late_skew * 10.0 * (late_ratio - 0.5) * (disc_total as f64);
            }
        }
        if let Some(target) = self.ctx.target_hours[s] {
            cost += self.w.target_hours * ((worked_minutes / 60.0) - target).abs();
        }
        cost
    }

    fn compute_global_cost(&self) -> f64 {
        let mut ratios_sum = 0.0;
        let mut ratios_sq_sum = 0.0;
        let mut ratio_count = 0usize;
        for s in 0..self.ctx.num_staff {
            let req_days = self.ctx.requested_days[s];
            if req_days >= 1 {
                let ratio = (self.staff_assigned_days[s] as f64 / req_days as f64).min(1.0);
                ratios_sum += ratio;
                ratios_sq_sum += ratio * ratio;
                ratio_count += 1;
            }
        }
        let ratio_var = if ratio_count >= 2 {
            let n = ratio_count as f64;
            let mean = ratios_sum / n;
            (ratios_sq_sum / n - mean * mean).max(0.0)
        } else {
            0.0
        };

        let hours_var = if self.ctx.num_staff >= 2 {
            let n = self.ctx.num_staff as f64;
            let mut h_sum = 0.0;
            let mut h_sq_sum = 0.0;
            for &mins in &self.staff_worked_minutes {
                let h = mins / 60.0;
                h_sum += h;
                h_sq_sum += h * h;
            }
            let mean = h_sum / n;
            (h_sq_sum / n - mean * mean).max(0.0)
        } else {
            0.0
        };

        self.w.ratio_var * 100.0 * ratio_var + self.w.hours_var * hours_var / 10.0
    }

    fn set_slot_raw(&mut self, s: usize, d: usize, new_opt: Option<usize>) {
        let old_opt = self.assign[s][d];
        if old_opt == new_opt {
            return;
        }
        if let Some(old_idx) = old_opt {
            let cand = &self.ctx.candidates[s][d][old_idx];
            for q in cand.slot_start..cand.slot_end {
                self.asg_grid[d][q] -= 1;
            }
            self.staff_assigned_days[s] -= 1;
            self.staff_worked_minutes[s] -= cand.worked_minutes;
        }
        if let Some(new_idx) = new_opt {
            let cand = &self.ctx.candidates[s][d][new_idx];
            for q in cand.slot_start..cand.slot_end {
                self.asg_grid[d][q] += 1;
            }
            self.staff_assigned_days[s] += 1;
            self.staff_worked_minutes[s] += cand.worked_minutes;
        }
        self.assign[s][d] = new_opt;
    }

    fn apply_single_move(&mut self, s: usize, d: usize, new_opt: Option<usize>) -> f64 {
        let old_total = self.total_cost;
        self.set_slot_raw(s, d, new_opt);
        let new_day = self.compute_day_cost(d);
        let new_staff = self.compute_staff_cost(s);
        let new_global = self.compute_global_cost();
        let delta = (new_day - self.day_costs[d])
            + (new_staff - self.staff_costs[s])
            + (new_global - self.global_cost);
        self.day_costs[d] = new_day;
        self.staff_costs[s] = new_staff;
        self.global_cost = new_global;
        self.total_cost = old_total + delta;
        delta
    }

    fn apply_swap_move(
        &mut self,
        d: usize,
        s1: usize,
        new_opt1: Option<usize>,
        s2: usize,
        new_opt2: Option<usize>,
    ) -> f64 {
        let old_total = self.total_cost;
        self.set_slot_raw(s1, d, new_opt1);
        self.set_slot_raw(s2, d, new_opt2);
        let new_day = self.compute_day_cost(d);
        let new_staff1 = self.compute_staff_cost(s1);
        let new_staff2 = self.compute_staff_cost(s2);
        let new_global = self.compute_global_cost();
        let delta = (new_day - self.day_costs[d])
            + (new_staff1 - self.staff_costs[s1])
            + (new_staff2 - self.staff_costs[s2])
            + (new_global - self.global_cost);
        self.day_costs[d] = new_day;
        self.staff_costs[s1] = new_staff1;
        self.staff_costs[s2] = new_staff2;
        self.global_cost = new_global;
        self.total_cost = old_total + delta;
        delta
    }
}

fn solve_single_preset(
    ctx: &ProblemContext,
    preset: ShiftPlanPreset,
    seed: u64,
    iterations: usize,
) -> Vec<Vec<Option<usize>>> {
    let w = PresetWeights::for_preset(preset, ctx.has_requirements);
    let mut state = SearchState::new(ctx, w);

    let mut day_order: Vec<usize> = (0..ctx.num_days).collect();
    if preset == ShiftPlanPreset::WeekendPeak {
        day_order.sort_by_key(|&d| (!ctx.is_weekend[d], d));
    }

    let mut staff_order: Vec<usize> = (0..ctx.num_staff).collect();
    if preset == ShiftPlanPreset::CoverageMax {
        staff_order.sort_by_key(|&s| (ctx.total_candidates_per_staff[s], s));
    }

    // Greedy initialization
    for &d in &day_order {
        for &s in &staff_order {
            let cand_count = ctx.candidates[s][d].len();
            if cand_count == 0 {
                continue;
            }
            let mut best_opt = state.assign[s][d];
            let mut best_cost = state.total_cost;
            for c_idx in 0..cand_count {
                state.apply_single_move(s, d, Some(c_idx));
                if state.total_cost < best_cost {
                    best_cost = state.total_cost;
                    best_opt = Some(c_idx);
                }
            }
            state.apply_single_move(s, d, best_opt);
        }
    }

    let mut movable_slots = Vec::new();
    for s in 0..ctx.num_staff {
        for d in 0..ctx.num_days {
            if !ctx.candidates[s][d].is_empty() {
                movable_slots.push((s, d));
            }
        }
    }
    if movable_slots.is_empty() || ctx.num_days == 0 {
        return state.assign;
    }

    let mut best_total = state.total_cost;
    let mut best_assign = state.assign.clone();
    let mut rng = SplitMix64::new(seed);
    let mut assigned_on_day = Vec::with_capacity(ctx.num_staff);

    for iter in 0..iterations {
        let temp = 50.0 - (50.0 - 0.5) * (iter as f64 / iterations as f64);
        if rng.next_f64() < 0.70 || ctx.num_staff < 2 {
            let (s, d) = movable_slots[rng.next_usize(movable_slots.len())];
            let cand_len = ctx.candidates[s][d].len();
            let old_opt = state.assign[s][d];
            let old_code = old_opt.unwrap_or(cand_len);
            let mut new_code = rng.next_usize(cand_len);
            if new_code >= old_code {
                new_code += 1;
            }
            let new_opt = (new_code < cand_len).then_some(new_code);
            let delta = state.apply_single_move(s, d, new_opt);
            if delta <= 0.0 || rng.next_f64() < (-delta / temp).exp() {
                if state.total_cost < best_total {
                    best_total = state.total_cost;
                    best_assign = state.assign.clone();
                }
            } else {
                state.apply_single_move(s, d, old_opt);
            }
        } else {
            let d = rng.next_usize(ctx.num_days);
            assigned_on_day.clear();
            for s in 0..ctx.num_staff {
                if state.assign[s][d].is_some() {
                    assigned_on_day.push(s);
                }
            }
            if assigned_on_day.len() < 2 {
                continue;
            }
            let i1 = rng.next_usize(assigned_on_day.len());
            let mut i2 = rng.next_usize(assigned_on_day.len() - 1);
            if i2 >= i1 {
                i2 += 1;
            }
            let s1 = assigned_on_day[i1];
            let s2 = assigned_on_day[i2];
            let (Some(idx1), Some(idx2)) = (state.assign[s1][d], state.assign[s2][d]) else {
                continue;
            };
            let c1 = &ctx.candidates[s1][d][idx1];
            let c2 = &ctx.candidates[s2][d][idx2];
            let new_idx1 = ctx.candidates[s1][d]
                .iter()
                .position(|c| c.start == c2.start && c.end == c2.end);
            let new_idx2 = ctx.candidates[s2][d]
                .iter()
                .position(|c| c.start == c1.start && c.end == c1.end);
            let (Some(n1), Some(n2)) = (new_idx1, new_idx2) else {
                continue;
            };
            if n1 == idx1 && n2 == idx2 {
                continue;
            }
            let delta = state.apply_swap_move(d, s1, Some(n1), s2, Some(n2));
            if delta <= 0.0 || rng.next_f64() < (-delta / temp).exp() {
                if state.total_cost < best_total {
                    best_total = state.total_cost;
                    best_assign = state.assign.clone();
                }
            } else {
                state.apply_swap_move(d, s1, Some(idx1), s2, Some(idx2));
            }
        }
    }

    best_assign
}

pub fn generate_shift_base_plans(
    input: &ShiftPlanGenerationInput,
) -> Result<Vec<GeneratedShiftPlan>, HistoricalAnalysisError> {
    if input.store_id.trim().is_empty() {
        return Err(HistoricalAnalysisError::InvalidInput(
            "store_id must not be blank",
        ));
    }
    input
        .store_timezone
        .parse::<Tz>()
        .map_err(|_| HistoricalAnalysisError::InvalidInput("store_timezone is invalid"))?;
    if month_day_count(&input.target_month).is_none() {
        return Err(HistoricalAnalysisError::InvalidInput(
            "target_month is invalid",
        ));
    }
    if input.staff.len() > MAX_OPTIMIZER_STAFF {
        return Err(HistoricalAnalysisError::InvalidInput("too many staff"));
    }
    validate_staff_list(&input.staff)?;
    let parsed_bands = validate_and_parse_time_bands(&input.time_bands)?;
    calc_auto_break_minutes(0.0, &input.payroll_settings)
        .map_err(|_| HistoricalAnalysisError::InvalidInput("payroll_settings is invalid"))?;

    let mut presets = Vec::new();
    let source_presets: &[ShiftPlanPreset] = if input.presets.is_empty() {
        &ShiftPlanPreset::curated_four()
    } else {
        &input.presets
    };
    for &preset in source_presets {
        if !presets.contains(&preset) {
            presets.push(preset);
        }
    }

    let ctx = build_problem_context(input, &parsed_bands)?;
    let iterations = input.max_iterations_per_plan.clamp(100, 5_000);
    let mut plans = Vec::with_capacity(presets.len());

    for (idx, preset) in presets.into_iter().enumerate() {
        let start_time = Instant::now();
        let preset_seed = input.seed ^ ((idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let assignment = solve_single_preset(&ctx, preset, preset_seed, iterations);

        let mut proposed_shifts = Vec::new();
        for (s_idx, staff_row) in assignment.iter().enumerate() {
            for (d_idx, opt) in staff_row.iter().enumerate() {
                if let Some(c_idx) = opt {
                    let cand = &ctx.candidates[s_idx][d_idx][*c_idx];
                    proposed_shifts.push(DraftLaborShift {
                        store_id: input.store_id.clone(),
                        staff_id: input.staff[s_idx].staff_id.clone(),
                        shift_date: ctx.day_dates[d_idx].clone(),
                        start_time: format_minutes(cand.start),
                        end_time: format_minutes(cand.end),
                    });
                }
            }
        }
        proposed_shifts.sort_by(|left, right| {
            left.shift_date
                .cmp(&right.shift_date)
                .then_with(|| left.staff_id.cmp(&right.staff_id))
        });

        let snapshot = evaluate_shift_plan_snapshot(
            &input.store_id,
            &input.target_month,
            &input.staff,
            &input.time_bands,
            &input.requirements,
            &input.requests,
            &input.previous_tail_shifts,
            &proposed_shifts,
            &input.wage_spans,
            &input.payroll_settings,
        )?;

        plans.push(GeneratedShiftPlan {
            preset,
            plan_name: preset.label().to_owned(),
            plan_description: preset.description().to_owned(),
            seed: preset_seed,
            is_optimal_guaranteed: false,
            elapsed_ms: start_time.elapsed().as_millis() as u64,
            proposed_shifts,
            snapshot,
        });
    }

    Ok(plans)
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoreOptimizationSpec {
    pub store_id: String,
    pub store_timezone: String,
    pub time_bands: Vec<ShiftTimeBand>,
    pub requirements: Vec<MonthlyHeadcountRule>,
    pub member_staff_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MultiStoreShiftPlanInput {
    pub target_month: String,
    pub stores: Vec<StoreOptimizationSpec>,
    pub staff: Vec<ShiftDeviationStaff>,
    pub requests: Vec<CandidateRequestInterval>,
    pub wage_spans: Vec<EffectiveWageSpan>,
    pub payroll_settings: PayrollSettings,
    pub presets: Vec<ShiftPlanPreset>,
    pub seed: u64,
    pub max_iterations_per_plan: usize,
    pub request_priorities: BTreeMap<(String, String), String>,
    pub volume_preferences: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedMultiStorePlan {
    pub preset: ShiftPlanPreset,
    pub plan_name: String,
    pub plan_description: String,
    pub run_id: String,
    pub elapsed_ms: u64,
    pub shifts_by_store: BTreeMap<String, Vec<DraftLaborShift>>,
    pub snapshots_by_store: BTreeMap<String, ShiftPlanSnapshotReport>,
}

#[derive(Clone)]
struct MultiStoreCandidate {
    store_idx: usize,
    cand: ShiftCandidate,
}

const VOLUME_PREFERENCE_OFFSET_HOURS: f64 = 8.0;
const REQUEST_PRIORITY_MUST_BONUS: f64 = 180.0;
const REQUEST_PRIORITY_BACKUP_PENALTY: f64 = 90.0;

fn request_priority_rank(priority: &str) -> u8 {
    match priority {
        "must" => 2,
        "backup" => 1,
        _ => 0,
    }
}

/// 同一スタッフ・同日の複数リクエスト優先度を、行順に依存せず最強(must > backup)へ統合する。
/// `normal` 等の未知値は格納しない。
pub fn merge_request_priority(
    map: &mut BTreeMap<(String, String), String>,
    key: (String, String),
    priority: &str,
) {
    let rank = request_priority_rank(priority);
    if rank == 0 {
        return;
    }
    match map.get(&key) {
        Some(existing) if request_priority_rank(existing) >= rank => {}
        _ => {
            map.insert(key, priority.to_owned());
        }
    }
}

pub fn generate_multi_store_shift_plans(
    input: &MultiStoreShiftPlanInput,
) -> Result<Vec<GeneratedMultiStorePlan>, HistoricalAnalysisError> {
    let days_in_month = month_day_count(&input.target_month).ok_or(
        HistoricalAnalysisError::InvalidInput("target_month is invalid"),
    )?;
    if input.stores.is_empty() {
        return Err(HistoricalAnalysisError::InvalidInput(
            "stores must not be empty",
        ));
    }
    if input.staff.len() > MAX_OPTIMIZER_STAFF {
        return Err(HistoricalAnalysisError::InvalidInput("too many staff"));
    }
    validate_staff_list(&input.staff)?;
    calc_auto_break_minutes(0.0, &input.payroll_settings)
        .map_err(|_| HistoricalAnalysisError::InvalidInput("payroll_settings is invalid"))?;

    let num_days = days_in_month as usize;
    let num_staff = input.staff.len();
    let num_stores = input.stores.len();

    let mut day_dates = Vec::with_capacity(num_days);
    let mut is_weekend = Vec::with_capacity(num_days);
    let mut date_to_idx = BTreeMap::new();
    for day in 1..=days_in_month {
        let date_str = format!("{}-{day:02}", input.target_month);
        let parsed = NaiveDate::parse_from_str(&date_str, "%Y-%m-%d")
            .map_err(|_| HistoricalAnalysisError::InvalidInput("invalid date in month"))?;
        let wd = parsed.weekday().num_days_from_sunday();
        is_weekend.push(wd == 0 || wd == 6);
        date_to_idx.insert(date_str.clone(), (day - 1) as usize);
        day_dates.push(date_str);
    }

    let staff_idx_map: BTreeMap<&str, usize> = input
        .staff
        .iter()
        .enumerate()
        .map(|(i, s)| (s.staff_id.as_str(), i))
        .collect();

    // Build store membership matrix & requirement grids
    let mut member_of = vec![vec![false; num_stores]; num_staff];
    let mut req_grids = vec![vec![[0i64; SLOTS_PER_DAY]; num_days]; num_stores];
    let mut store_bands: Vec<Vec<ParsedTimeBand>> = Vec::with_capacity(num_stores);
    let mut total_req_slots_by_store = vec![0i64; num_stores];

    for (st_idx, store) in input.stores.iter().enumerate() {
        store
            .store_timezone
            .parse::<Tz>()
            .map_err(|_| HistoricalAnalysisError::InvalidInput("store_timezone is invalid"))?;
        for sid in &store.member_staff_ids {
            if let Some(&s_idx) = staff_idx_map.get(sid.as_str()) {
                member_of[s_idx][st_idx] = true;
            }
        }
        let parsed_bands = validate_and_parse_time_bands(&store.time_bands)?;
        store_bands.push(parsed_bands);

        for rule in &store.requirements {
            if rule.store_id != store.store_id {
                continue;
            }
            let Some(&d_idx) = date_to_idx.get(&rule.shift_date) else {
                continue;
            };
            let Some((qs, qe)) = time_range_to_minutes(&rule.start_time, &rule.end_time) else {
                continue;
            };
            let slot_start =
                ((qs + SLOT_MINUTES - 1) / SLOT_MINUTES).clamp(0, SLOTS_PER_DAY as i64) as usize;
            let slot_end = (qe / SLOT_MINUTES).clamp(0, SLOTS_PER_DAY as i64) as usize;
            for q in slot_start..slot_end {
                req_grids[st_idx][d_idx][q] = rule.required_count;
                total_req_slots_by_store[st_idx] += rule.required_count;
            }
        }
    }

    // Index requests by (staff_id, date) preserving preferred_store_id
    let mut reqs_by_staff_date: BTreeMap<(&str, &str), Vec<&CandidateRequestInterval>> =
        BTreeMap::new();
    for req in &input.requests {
        reqs_by_staff_date
            .entry((req.staff_id.as_str(), req.request_date.as_str()))
            .or_default()
            .push(req);
    }

    let fallback_bands = [
        ParsedTimeBand {
            band_id: "__fallback_early".to_owned(),
            start: 480,
            end: 840,
        },
        ParsedTimeBand {
            band_id: "__fallback_mid".to_owned(),
            start: 600,
            end: 960,
        },
        ParsedTimeBand {
            band_id: "__fallback_late".to_owned(),
            start: 840,
            end: 1200,
        },
    ];

    // Build joint candidates[s_idx][d_idx] across all eligible stores
    let mut candidates: Vec<Vec<Vec<MultiStoreCandidate>>> =
        vec![vec![Vec::new(); num_days]; num_staff];
    let mut requested_days = vec![0usize; num_staff];

    for (s_idx, person) in input.staff.iter().enumerate() {
        for (d_idx, date_str) in day_dates.iter().enumerate() {
            let Some(day_reqs) =
                reqs_by_staff_date.get(&(person.staff_id.as_str(), date_str.as_str()))
            else {
                continue;
            };
            requested_days[s_idx] += 1;
            let mut day_cands = Vec::new();

            for (st_idx, _store) in input.stores.iter().enumerate() {
                if !member_of[s_idx][st_idx] {
                    continue;
                }
                let bands: &[ParsedTimeBand] = if store_bands[st_idx].is_empty() {
                    &fallback_bands
                } else {
                    &store_bands[st_idx]
                };

                let mut raw_pairs: BTreeSet<(i64, i64)> = BTreeSet::new();
                for req in day_reqs {
                    // Note: If staff belongs to multiple stores (member_of[s_idx][st_idx] == true),
                    // allow allocation to any member store so newly added stores (like S2) can be staffed
                    // even when legacy requests had preferred_store_id set to S1.
                    let Some((rs_raw, re_raw)) =
                        time_range_to_minutes(&req.start_time, &req.end_time)
                    else {
                        continue;
                    };
                    let rs = rs_raw.max(0);
                    let re = re_raw.min(MAX_SHIFT_MINUTE);
                    if re <= rs {
                        continue;
                    }
                    let mut matched_band = false;
                    for b in bands {
                        let bs = b.start;
                        let be = b.end.min(MAX_SHIFT_MINUTE);
                        if rs <= bs && be <= re {
                            raw_pairs.insert((bs, be));
                            matched_band = true;
                        }
                        let cs = rs.max(bs);
                        let ce = re.min(be);
                        if ce - cs >= 180 {
                            raw_pairs.insert((cs, ce));
                            matched_band = true;
                        }
                    }
                    if !matched_band && re - rs <= 540 {
                        raw_pairs.insert((rs, re));
                    }
                }

                for (cs, ce) in raw_pairs {
                    if ce - cs < 60 {
                        continue;
                    }
                    let bound = (ce - cs) as f64;
                    let break_minutes =
                        calc_auto_break_minutes(bound, &input.payroll_settings).unwrap_or(0.0);
                    let worked_minutes = (bound - break_minutes).max(0.0);
                    if worked_minutes > 480.0 {
                        continue;
                    }
                    let band_id = classify_shift_band(cs, ce, bands);
                    let band_role = if band_id.contains("late") || band_id.contains("遅") {
                        BandRole::Late
                    } else if band_id.contains("mid") || band_id.contains("中") {
                        BandRole::Mid
                    } else {
                        BandRole::Early
                    };
                    day_cands.push(MultiStoreCandidate {
                        store_idx: st_idx,
                        cand: ShiftCandidate {
                            start: cs,
                            end: ce,
                            slot_start: ((cs + SLOT_MINUTES - 1) / SLOT_MINUTES) as usize,
                            slot_end: (ce / SLOT_MINUTES) as usize,
                            worked_minutes,
                            band_role,
                        },
                    });
                }
            }
            candidates[s_idx][d_idx] = day_cands;
        }
    }

    let source_presets: &[ShiftPlanPreset] = if input.presets.is_empty() {
        &ShiftPlanPreset::curated_four()
    } else {
        &input.presets
    };
    let run_id = format!("RUN_{}_{}", input.target_month, input.seed);
    let iterations = input.max_iterations_per_plan.clamp(100, 3_000);
    let mut plans = Vec::with_capacity(source_presets.len());

    for (p_idx, &preset) in source_presets.iter().enumerate() {
        let start_time = Instant::now();
        let w = PresetWeights::for_preset(preset, total_req_slots_by_store.iter().any(|&t| t > 0));
        let mut rng =
            SplitMix64::new(input.seed ^ ((p_idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)));

        let mut assign: Vec<Vec<Option<usize>>> = vec![vec![None; num_days]; num_staff];
        let mut asg_grids = vec![vec![[0i64; SLOTS_PER_DAY]; num_days]; num_stores];
        let mut staff_worked = vec![0.0f64; num_staff];

        // Greedy initialization
        for d in 0..num_days {
            for s in 0..num_staff {
                let cands = &candidates[s][d];
                if cands.is_empty() {
                    continue;
                }
                let mut best_c = None;
                let mut best_gain = 0.0;
                for (c_idx, mc) in cands.iter().enumerate() {
                    let mut gain = 0.0;
                    for q in mc.cand.slot_start..mc.cand.slot_end {
                        let req = req_grids[mc.store_idx][d][q];
                        let asg = asg_grids[mc.store_idx][d][q];
                        if asg < req {
                            gain += w.shortage;
                        } else if req > 0 {
                            gain -= w.excess;
                        }
                    }
                    if gain > best_gain {
                        best_gain = gain;
                        best_c = Some(c_idx);
                    }
                }
                if let Some(c_idx) = best_c {
                    assign[s][d] = Some(c_idx);
                    let mc = &cands[c_idx];
                    for q in mc.cand.slot_start..mc.cand.slot_end {
                        asg_grids[mc.store_idx][d][q] += 1;
                    }
                    staff_worked[s] += mc.cand.worked_minutes;
                }
            }
        }

        // 反復外で一度だけ構築し、評価関数内の String 確保とマップ探索を排除する
        let vol_offset: Vec<f64> = input
            .staff
            .iter()
            .map(|st| {
                match input
                    .volume_preferences
                    .get(&st.staff_id)
                    .map(String::as_str)
                {
                    Some("more") => VOLUME_PREFERENCE_OFFSET_HOURS,
                    Some("less") => -VOLUME_PREFERENCE_OFFSET_HOURS,
                    _ => 0.0,
                }
            })
            .collect();
        let prio_cost: Vec<Vec<f64>> = input
            .staff
            .iter()
            .map(|st| {
                day_dates
                    .iter()
                    .map(|date| {
                        match input
                            .request_priorities
                            .get(&(st.staff_id.clone(), date.clone()))
                            .map(String::as_str)
                        {
                            Some("must") => -REQUEST_PRIORITY_MUST_BONUS,
                            Some("backup") => REQUEST_PRIORITY_BACKUP_PENALTY,
                            _ => 0.0,
                        }
                    })
                    .collect()
            })
            .collect();

        let eval_total = |asg: &Vec<Vec<[i64; SLOTS_PER_DAY]>>,
                          sw: &Vec<f64>,
                          cur_assign: &Vec<Vec<Option<usize>>>,
                          adj_hours: &mut [f64]|
         -> f64 {
            let mut cost = 0.0;
            let mut store_rates = Vec::with_capacity(num_stores);
            for st in 0..num_stores {
                let mut filled = 0i64;
                for d in 0..num_days {
                    let sw_w = if is_weekend[d] {
                        w.weekend_shortage
                    } else {
                        w.shortage
                    };
                    for q in 0..SLOTS_PER_DAY {
                        let r = req_grids[st][d][q];
                        let a = asg[st][d][q];
                        if r > a {
                            cost += ((r - a) * SLOT_MINUTES) as f64 * sw_w;
                            filled += a;
                        } else {
                            filled += r;
                            if r > 0 && a > r {
                                cost += ((a - r) * SLOT_MINUTES) as f64 * w.excess;
                            }
                        }
                    }
                }
                if total_req_slots_by_store[st] > 0 {
                    store_rates.push(filled as f64 / total_req_slots_by_store[st] as f64);
                }
            }
            if store_rates.len() >= 2 {
                let mean = store_rates.iter().sum::<f64>() / store_rates.len() as f64;
                let var = store_rates
                    .iter()
                    .map(|r| (r - mean) * (r - mean))
                    .sum::<f64>()
                    / store_rates.len() as f64;
                cost += var * 10000.0; // Penalize unfair store coverage imbalance
            }
            if num_staff >= 2 {
                for (s, m) in sw.iter().enumerate() {
                    adj_hours[s] = (m / 60.0) - vol_offset[s];
                }
                let mean_h = adj_hours.iter().sum::<f64>() / num_staff as f64;
                let var_h = adj_hours
                    .iter()
                    .map(|h| {
                        let d = h - mean_h;
                        d * d
                    })
                    .sum::<f64>()
                    / num_staff as f64;
                cost += var_h * w.hours_var;
            }
            for s in 0..num_staff {
                for d in 0..num_days {
                    if cur_assign[s][d].is_some() {
                        cost += prio_cost[s][d];
                    }
                }
            }
            cost
        };

        let mut adj_hours_buf = vec![0.0; num_staff];
        let mut cur_cost = eval_total(&asg_grids, &staff_worked, &assign, &mut adj_hours_buf);
        let mut best_cost = cur_cost;
        let mut best_assign = assign.clone();

        for iter in 0..iterations {
            if num_staff == 0 || num_days == 0 {
                break;
            }
            let s = rng.next_usize(num_staff);
            let d = rng.next_usize(num_days);
            let cands = &candidates[s][d];
            if cands.is_empty() {
                continue;
            }
            let old_opt = assign[s][d];
            let new_opt = if rng.next_f64() < 0.25 {
                None
            } else {
                Some(rng.next_usize(cands.len()))
            };
            if old_opt == new_opt {
                continue;
            }

            if let Some(old_idx) = old_opt {
                let mc = &cands[old_idx];
                for q in mc.cand.slot_start..mc.cand.slot_end {
                    asg_grids[mc.store_idx][d][q] -= 1;
                }
                staff_worked[s] -= mc.cand.worked_minutes;
            }
            if let Some(new_idx) = new_opt {
                let mc = &cands[new_idx];
                for q in mc.cand.slot_start..mc.cand.slot_end {
                    asg_grids[mc.store_idx][d][q] += 1;
                }
                staff_worked[s] += mc.cand.worked_minutes;
            }
            assign[s][d] = new_opt;

            let next_cost = eval_total(&asg_grids, &staff_worked, &assign, &mut adj_hours_buf);
            let temp = (100.0 * (1.0 - (iter as f64 / iterations as f64))).max(1.0);
            if next_cost <= cur_cost || rng.next_f64() < ((cur_cost - next_cost) / temp).exp() {
                cur_cost = next_cost;
                if next_cost < best_cost {
                    best_cost = next_cost;
                    best_assign = assign.clone();
                }
            } else {
                // Revert
                if let Some(new_idx) = new_opt {
                    let mc = &cands[new_idx];
                    for q in mc.cand.slot_start..mc.cand.slot_end {
                        asg_grids[mc.store_idx][d][q] -= 1;
                    }
                    staff_worked[s] -= mc.cand.worked_minutes;
                }
                if let Some(old_idx) = old_opt {
                    let mc = &cands[old_idx];
                    for q in mc.cand.slot_start..mc.cand.slot_end {
                        asg_grids[mc.store_idx][d][q] += 1;
                    }
                    staff_worked[s] += mc.cand.worked_minutes;
                }
                assign[s][d] = old_opt;
            }
        }

        // Partition shifts and evaluate per-store snapshots
        let mut shifts_by_store: BTreeMap<String, Vec<DraftLaborShift>> = input
            .stores
            .iter()
            .map(|st| (st.store_id.clone(), Vec::new()))
            .collect();

        for s in 0..num_staff {
            for d in 0..num_days {
                if let Some(c_idx) = best_assign[s][d] {
                    let mc = &candidates[s][d][c_idx];
                    let store_id = &input.stores[mc.store_idx].store_id;
                    if let Some(list) = shifts_by_store.get_mut(store_id) {
                        list.push(DraftLaborShift {
                            store_id: store_id.clone(),
                            staff_id: input.staff[s].staff_id.clone(),
                            shift_date: day_dates[d].clone(),
                            start_time: format_minutes(mc.cand.start),
                            end_time: format_minutes(mc.cand.end),
                        });
                    }
                }
            }
        }

        let mut snapshots_by_store = BTreeMap::new();
        for store in &input.stores {
            let store_shifts = shifts_by_store
                .get(&store.store_id)
                .cloned()
                .unwrap_or_default();
            let store_staff: Vec<ShiftDeviationStaff> = input
                .staff
                .iter()
                .filter(|p| store.member_staff_ids.contains(&p.staff_id))
                .cloned()
                .collect();
            let store_reqs: Vec<CandidateRequestInterval> = input
                .requests
                .iter()
                .filter(|r| {
                    store.member_staff_ids.contains(&r.staff_id)
                        && r.preferred_store_id
                            .as_deref()
                            .is_none_or(|ps| ps.is_empty() || ps == store.store_id)
                })
                .cloned()
                .collect();
            let snap = evaluate_shift_plan_snapshot(
                &store.store_id,
                &input.target_month,
                &store_staff,
                &store.time_bands,
                &store.requirements,
                &store_reqs,
                &[],
                &store_shifts,
                &input.wage_spans,
                &input.payroll_settings,
            )?;
            snapshots_by_store.insert(store.store_id.clone(), snap);
        }

        plans.push(GeneratedMultiStorePlan {
            preset,
            plan_name: preset.label().to_owned(),
            plan_description: preset.description().to_owned(),
            run_id: run_id.clone(),
            elapsed_ms: start_time.elapsed().as_millis() as u64,
            shifts_by_store,
            snapshots_by_store,
        });
    }

    Ok(plans)
}
