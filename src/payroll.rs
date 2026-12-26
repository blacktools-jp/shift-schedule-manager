//! Pure payroll calculations ported from the GAS PalLog implementation.

use serde::{Deserialize, Serialize};

const MINUTES_PER_DAY: i64 = 24 * 60;

/// The representations accepted by the GAS `AUTO_BREAK_ENABLED` setting.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum AutoBreakSetting {
    Missing,
    Boolean(bool),
    Text(String),
}

/// Payroll values that were stored in the GAS `Settings` sheet.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PayrollSettings {
    pub auto_break_enabled: AutoBreakSetting,
    pub break_rule_1_threshold_hours: f64,
    pub break_rule_1_minutes: f64,
    pub break_rule_2_threshold_hours: f64,
    pub break_rule_2_minutes: f64,
    pub night_shift_start_minute: i64,
    pub night_shift_end_minute: i64,
    pub night_shift_rate: f64,
    pub overtime_rate: f64,
}

impl Default for PayrollSettings {
    fn default() -> Self {
        Self {
            auto_break_enabled: AutoBreakSetting::Boolean(false),
            break_rule_1_threshold_hours: 6.0,
            break_rule_1_minutes: 45.0,
            break_rule_2_threshold_hours: 8.0,
            break_rule_2_minutes: 60.0,
            night_shift_start_minute: 22 * 60,
            night_shift_end_minute: 5 * 60,
            night_shift_rate: 1.25,
            overtime_rate: 1.25,
        }
    }
}

/// Global break deduction rules shared by every store.
///
/// This intentionally excludes night and overtime rates so changing a break rule
/// cannot silently alter another payroll setting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PayrollBreakSettings {
    pub auto_break_enabled: bool,
    pub break_rule_1_threshold_hours: f64,
    pub break_rule_1_minutes: f64,
    pub break_rule_2_threshold_hours: f64,
    pub break_rule_2_minutes: f64,
}

impl Default for PayrollBreakSettings {
    fn default() -> Self {
        Self {
            auto_break_enabled: false,
            break_rule_1_threshold_hours: 6.0,
            break_rule_1_minutes: 45.0,
            break_rule_2_threshold_hours: 8.0,
            break_rule_2_minutes: 60.0,
        }
    }
}

impl PayrollBreakSettings {
    pub fn is_valid(&self) -> bool {
        self.break_rule_1_threshold_hours.is_finite()
            && self.break_rule_1_threshold_hours >= 0.0
            && (self.break_rule_1_threshold_hours * 60.0).is_finite()
            && self.break_rule_2_threshold_hours.is_finite()
            && self.break_rule_2_threshold_hours > self.break_rule_1_threshold_hours
            && (self.break_rule_2_threshold_hours * 60.0).is_finite()
            && self.break_rule_1_minutes.is_finite()
            && (0.0..=1440.0).contains(&self.break_rule_1_minutes)
            && self.break_rule_2_minutes.is_finite()
            && (0.0..=1440.0).contains(&self.break_rule_2_minutes)
    }

    pub fn apply_to(&self, settings: &mut PayrollSettings) {
        settings.auto_break_enabled = AutoBreakSetting::Boolean(self.auto_break_enabled);
        settings.break_rule_1_threshold_hours = self.break_rule_1_threshold_hours;
        settings.break_rule_1_minutes = self.break_rule_1_minutes;
        settings.break_rule_2_threshold_hours = self.break_rule_2_threshold_hours;
        settings.break_rule_2_minutes = self.break_rule_2_minutes;
    }
}

/// Global night-window and premium settings shared by every store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PayrollNightSettings {
    pub night_shift_start_minute: i64,
    pub night_shift_end_minute: i64,
    pub night_shift_rate: f64,
}

impl Default for PayrollNightSettings {
    fn default() -> Self {
        Self {
            night_shift_start_minute: 22 * 60,
            night_shift_end_minute: 5 * 60,
            night_shift_rate: 1.25,
        }
    }
}

impl PayrollNightSettings {
    pub fn is_valid(&self) -> bool {
        (0..MINUTES_PER_DAY).contains(&self.night_shift_start_minute)
            && (0..MINUTES_PER_DAY).contains(&self.night_shift_end_minute)
            && self.night_shift_start_minute != self.night_shift_end_minute
            && self.night_shift_rate.is_finite()
            && (1.0..=10.0).contains(&self.night_shift_rate)
    }

    pub fn apply_to(&self, settings: &mut PayrollSettings) {
        settings.night_shift_start_minute = self.night_shift_start_minute;
        settings.night_shift_end_minute = self.night_shift_end_minute;
        settings.night_shift_rate = self.night_shift_rate;
    }
}

/// Global overtime premium shared by every store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PayrollOvertimeSettings {
    pub overtime_rate: f64,
}

impl Default for PayrollOvertimeSettings {
    fn default() -> Self {
        Self {
            overtime_rate: 1.25,
        }
    }
}

impl PayrollOvertimeSettings {
    pub fn is_valid(&self) -> bool {
        self.overtime_rate.is_finite() && self.overtime_rate > 0.0
    }

    pub fn apply_to(&self, settings: &mut PayrollSettings) {
        settings.overtime_rate = self.overtime_rate;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoBreakCalculationError {
    InvalidDuration,
    InvalidSettings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayrollCalculationError {
    InvalidInput,
}

/// One completed shift supplied to the payroll calculation.
#[derive(Debug, Clone, PartialEq)]
pub struct ShiftPayInput {
    pub start_minute: i64,
    pub end_minute: i64,
    pub break_minutes: f64,
    pub hourly_wage: f64,
    pub overtime_minutes_override: Option<f64>,
}

/// Calculated work minutes and rounded yen components for one shift.
#[derive(Debug, Clone, PartialEq)]
pub struct ShiftPay {
    pub worked_minutes: f64,
    pub night_minutes: f64,
    pub overtime_minutes: f64,
    pub base_pay: i64,
    pub night_pay: i64,
    pub overtime_pay: i64,
    pub total_pay: i64,
}

/// Returns whether an auto-break setting uses one of GAS's enabled values.
pub fn is_auto_break_enabled(setting: &AutoBreakSetting) -> bool {
    match setting {
        AutoBreakSetting::Missing => false,
        AutoBreakSetting::Boolean(enabled) => *enabled,
        AutoBreakSetting::Text(value) => matches!(
            value.to_ascii_lowercase().as_str(),
            "on" | "true" | "yes" | "1"
        ),
    }
}

/// Calculates the configured break deduction from the shift's bound minutes.
///
/// Threshold comparisons intentionally use strict greater-than to match GAS.
pub fn calc_auto_break_minutes(
    bound_minutes: f64,
    settings: &PayrollSettings,
) -> Result<f64, AutoBreakCalculationError> {
    if !bound_minutes.is_finite() || bound_minutes < 0.0 {
        return Err(AutoBreakCalculationError::InvalidDuration);
    }
    let rule_1_threshold_minutes = settings.break_rule_1_threshold_hours * 60.0;
    let rule_2_threshold_minutes = settings.break_rule_2_threshold_hours * 60.0;
    if !rule_1_threshold_minutes.is_finite()
        || !rule_2_threshold_minutes.is_finite()
        || settings.break_rule_1_threshold_hours < 0.0
        || settings.break_rule_2_threshold_hours <= settings.break_rule_1_threshold_hours
        || !settings.break_rule_1_minutes.is_finite()
        || !settings.break_rule_2_minutes.is_finite()
        || !(0.0..=1440.0).contains(&settings.break_rule_1_minutes)
        || !(0.0..=1440.0).contains(&settings.break_rule_2_minutes)
    {
        return Err(AutoBreakCalculationError::InvalidSettings);
    }
    if !is_auto_break_enabled(&settings.auto_break_enabled) {
        return Ok(0.0);
    }

    if bound_minutes > rule_2_threshold_minutes {
        Ok(settings.break_rule_2_minutes)
    } else if bound_minutes > rule_1_threshold_minutes {
        Ok(settings.break_rule_1_minutes)
    } else {
        Ok(0.0)
    }
}

/// Sums overlap with the recurring daily night window, including overnight windows.
pub fn calc_night_minutes(
    start_minute: i64,
    end_minute: i64,
    night_start_minute: i64,
    night_end_minute: i64,
) -> Result<i64, PayrollCalculationError> {
    if end_minute <= start_minute
        || !(0..MINUTES_PER_DAY).contains(&night_start_minute)
        || !(0..MINUTES_PER_DAY).contains(&night_end_minute)
    {
        return Err(PayrollCalculationError::InvalidInput);
    }

    let duration = end_minute
        .checked_sub(start_minute)
        .ok_or(PayrollCalculationError::InvalidInput)?;
    let night_window_minutes = if night_end_minute <= night_start_minute {
        MINUTES_PER_DAY - night_start_minute + night_end_minute
    } else {
        night_end_minute - night_start_minute
    };
    let complete_days = duration / MINUTES_PER_DAY;
    let remaining_minutes = duration % MINUTES_PER_DAY;
    let mut total = i128::from(complete_days) * i128::from(night_window_minutes);
    let remaining_start = i128::from(start_minute.rem_euclid(MINUTES_PER_DAY));
    let remaining_end = remaining_start + i128::from(remaining_minutes);
    let window_start = i128::from(night_start_minute);
    let window_length = i128::from(night_window_minutes);
    let day_minutes = i128::from(MINUTES_PER_DAY);

    for day_offset in -1i128..=1 {
        let segment_start = window_start + day_offset * day_minutes;
        let segment_end = segment_start + window_length;
        total += (remaining_end.min(segment_end) - remaining_start.max(segment_start)).max(0);
    }

    i64::try_from(total).map_err(|_| PayrollCalculationError::InvalidInput)
}

/// Calculates minutes above a configured overtime threshold.
pub fn calc_overtime_minutes(worked_minutes: f64, threshold_hours: f64) -> f64 {
    (worked_minutes - threshold_hours * 60.0).max(0.0)
}

/// Calculates a single shift's base pay and additive night/overtime premiums.
pub fn calc_shift_pay(
    input: &ShiftPayInput,
    settings: &PayrollSettings,
) -> Result<ShiftPay, PayrollCalculationError> {
    let night_minutes = calc_night_minutes(
        input.start_minute,
        input.end_minute,
        settings.night_shift_start_minute,
        settings.night_shift_end_minute,
    )? as f64;
    let bound_minutes = input
        .end_minute
        .checked_sub(input.start_minute)
        .ok_or(PayrollCalculationError::InvalidInput)? as f64;
    calc_shift_pay_from_minutes(
        bound_minutes,
        night_minutes,
        input.break_minutes,
        input.hourly_wage,
        input.overtime_minutes_override,
        settings,
    )
}

/// Calculates pay when a caller already has the elapsed work and night minutes.
pub fn calc_shift_pay_from_minutes(
    bound_minutes: f64,
    night_minutes: f64,
    break_minutes: f64,
    hourly_wage: f64,
    overtime_minutes_override: Option<f64>,
    settings: &PayrollSettings,
) -> Result<ShiftPay, PayrollCalculationError> {
    if !bound_minutes.is_finite()
        || bound_minutes < 0.0
        || !night_minutes.is_finite()
        || night_minutes < 0.0
        || night_minutes > bound_minutes
        || !break_minutes.is_finite()
        || break_minutes < 0.0
        || !hourly_wage.is_finite()
        || hourly_wage < 0.0
        || !settings.night_shift_rate.is_finite()
        || settings.night_shift_rate < 0.0
        || !settings.overtime_rate.is_finite()
        || settings.overtime_rate < 0.0
    {
        return Err(PayrollCalculationError::InvalidInput);
    }
    let worked_minutes = (bound_minutes - break_minutes).max(0.0);
    let night_minutes = night_minutes.min(worked_minutes);
    let overtime_minutes = match overtime_minutes_override {
        None => 0.0,
        Some(minutes) if !minutes.is_finite() || minutes < 0.0 => {
            return Err(PayrollCalculationError::InvalidInput);
        }
        Some(minutes) => minutes.min(worked_minutes),
    };

    let wage_per_minute = hourly_wage / 60.0;
    let base_pay_raw = worked_minutes * wage_per_minute;
    let night_pay_raw = night_minutes * wage_per_minute * (settings.night_shift_rate - 1.0);
    let overtime_pay_raw = overtime_minutes * wage_per_minute * (settings.overtime_rate - 1.0);
    let total_pay_raw = base_pay_raw + night_pay_raw + overtime_pay_raw;

    Ok(ShiftPay {
        worked_minutes,
        night_minutes,
        overtime_minutes,
        base_pay: js_round_to_yen(base_pay_raw)?,
        night_pay: js_round_to_yen(night_pay_raw)?,
        overtime_pay: js_round_to_yen(overtime_pay_raw)?,
        total_pay: js_round_to_yen(total_pay_raw)?,
    })
}

fn js_round_to_yen(value: f64) -> Result<i64, PayrollCalculationError> {
    if !value.is_finite() {
        return Err(PayrollCalculationError::InvalidInput);
    }
    let rounded = (value + 0.5).floor();
    let exclusive_max = -(i64::MIN as f64);
    if !rounded.is_finite() || rounded < i64::MIN as f64 || rounded >= exclusive_max {
        return Err(PayrollCalculationError::InvalidInput);
    }
    Ok(rounded as i64)
}
