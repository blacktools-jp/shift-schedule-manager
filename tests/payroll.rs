use pallog::attendance::{
    AdminStorePayrollStaffSummary, PayrollMonthLockError, StorePayrollSummaryStatus,
    aggregate_store_payroll_totals, validate_payroll_unlock_reason,
};
use pallog::payroll::{
    AutoBreakCalculationError, AutoBreakSetting, PayrollBreakSettings, PayrollCalculationError,
    PayrollNightSettings, PayrollOvertimeSettings, PayrollSettings, ShiftPayInput,
    calc_auto_break_minutes, calc_night_minutes, calc_overtime_minutes, calc_shift_pay,
    is_auto_break_enabled,
};

fn settings(auto_break_enabled: AutoBreakSetting) -> PayrollSettings {
    PayrollSettings {
        auto_break_enabled,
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

#[test]
fn auto_break_is_disabled_for_missing_false_and_off() {
    // Arrange
    let values = [
        AutoBreakSetting::Missing,
        AutoBreakSetting::Boolean(false),
        AutoBreakSetting::Text("off".to_owned()),
    ];

    // Act
    let results: Vec<_> = values.iter().map(is_auto_break_enabled).collect();

    // Assert
    assert_eq!(results, [false, false, false]);
}

#[test]
fn payroll_unlock_reason_is_trimmed_and_rejects_blank_controls_or_long_text() {
    assert_eq!(
        validate_payroll_unlock_reason("  再確認のため  ").expect("valid reason"),
        "再確認のため"
    );
    assert!(matches!(
        validate_payroll_unlock_reason(" \t "),
        Err(PayrollMonthLockError::InvalidReason)
    ));
    assert!(matches!(
        validate_payroll_unlock_reason("理由\n追記"),
        Err(PayrollMonthLockError::InvalidReason)
    ));
    assert!(matches!(
        validate_payroll_unlock_reason(&"あ".repeat(501)),
        Err(PayrollMonthLockError::InvalidReason)
    ));
}

#[test]
fn auto_break_accepts_boolean_and_case_insensitive_text_aliases() {
    // Arrange
    let values = [
        AutoBreakSetting::Boolean(true),
        AutoBreakSetting::Text("on".to_owned()),
        AutoBreakSetting::Text("TRUE".to_owned()),
        AutoBreakSetting::Text("yes".to_owned()),
        AutoBreakSetting::Text("1".to_owned()),
    ];

    // Act
    let results: Vec<_> = values.iter().map(is_auto_break_enabled).collect();

    // Assert
    assert_eq!(results, [true, true, true, true, true]);
}

#[test]
fn auto_break_uses_strict_six_and_eight_hour_boundaries() {
    // Arrange
    let config = settings(AutoBreakSetting::Boolean(true));
    let cases = [
        (300.0, 0.0),
        (360.0, 0.0),
        (361.0, 45.0),
        (480.0, 45.0),
        (481.0, 60.0),
        (600.0, 60.0),
    ];

    // Act and assert
    for (bound_minutes, expected) in cases {
        assert_eq!(
            calc_auto_break_minutes(bound_minutes, &config).expect("valid break inputs"),
            expected
        );
    }
}

#[test]
fn global_break_settings_validate_and_apply_without_changing_other_payroll_rules() {
    let global = PayrollBreakSettings {
        auto_break_enabled: true,
        break_rule_1_threshold_hours: 6.0,
        break_rule_1_minutes: 45.0,
        break_rule_2_threshold_hours: 8.0,
        break_rule_2_minutes: 60.0,
    };
    assert!(global.is_valid());

    let mut configured = PayrollSettings {
        night_shift_rate: 1.4,
        overtime_rate: 1.6,
        ..PayrollSettings::default()
    };
    global.apply_to(&mut configured);
    assert_eq!(
        configured.auto_break_enabled,
        AutoBreakSetting::Boolean(true)
    );
    assert_eq!(configured.break_rule_1_threshold_hours, 6.0);
    assert_eq!(configured.break_rule_1_minutes, 45.0);
    assert_eq!(configured.break_rule_2_threshold_hours, 8.0);
    assert_eq!(configured.break_rule_2_minutes, 60.0);
    assert_eq!(configured.night_shift_rate, 1.4);
    assert_eq!(configured.overtime_rate, 1.6);
    assert_eq!(calc_auto_break_minutes(360.0, &configured), Ok(0.0));
    assert_eq!(calc_auto_break_minutes(361.0, &configured), Ok(45.0));
    assert_eq!(calc_auto_break_minutes(480.0, &configured), Ok(45.0));
    assert_eq!(calc_auto_break_minutes(481.0, &configured), Ok(60.0));

    let invalid = [
        PayrollBreakSettings {
            break_rule_1_threshold_hours: -0.1,
            ..global.clone()
        },
        PayrollBreakSettings {
            break_rule_2_threshold_hours: 6.0,
            ..global.clone()
        },
        PayrollBreakSettings {
            break_rule_1_minutes: -1.0,
            ..global.clone()
        },
        PayrollBreakSettings {
            break_rule_2_minutes: 1441.0,
            ..global.clone()
        },
        PayrollBreakSettings {
            break_rule_1_threshold_hours: f64::INFINITY,
            ..global
        },
    ];
    assert!(invalid.iter().all(|settings| !settings.is_valid()));
}

#[test]
fn global_night_settings_validate_and_apply_the_window_and_premium_rate() {
    let global = PayrollNightSettings {
        night_shift_start_minute: 20 * 60,
        night_shift_end_minute: 23 * 60,
        night_shift_rate: 1.5,
    };
    assert!(global.is_valid());
    let mut configured = PayrollSettings {
        break_rule_1_minutes: 30.0,
        overtime_rate: 1.75,
        ..PayrollSettings::default()
    };
    global.apply_to(&mut configured);
    assert_eq!(configured.night_shift_start_minute, 1200);
    assert_eq!(configured.night_shift_end_minute, 1380);
    assert_eq!(configured.night_shift_rate, 1.5);
    assert_eq!(configured.break_rule_1_minutes, 30.0);
    assert_eq!(configured.overtime_rate, 1.75);
    assert_eq!(calc_night_minutes(19 * 60, 22 * 60, 1200, 1380), Ok(120));

    let invalid = [
        PayrollNightSettings {
            night_shift_start_minute: -1,
            ..global.clone()
        },
        PayrollNightSettings {
            night_shift_end_minute: 1440,
            ..global.clone()
        },
        PayrollNightSettings {
            night_shift_end_minute: 20 * 60,
            ..global.clone()
        },
        PayrollNightSettings {
            night_shift_rate: 0.99,
            ..global.clone()
        },
        PayrollNightSettings {
            night_shift_rate: 10.01,
            ..global.clone()
        },
        PayrollNightSettings {
            night_shift_rate: f64::INFINITY,
            ..global
        },
    ];
    assert!(invalid.iter().all(|settings| !settings.is_valid()));
}

#[test]
fn global_overtime_settings_validate_and_apply_only_the_premium_rate() {
    let global = PayrollOvertimeSettings { overtime_rate: 1.5 };
    assert!(global.is_valid());
    let mut configured = PayrollSettings {
        night_shift_rate: 1.75,
        break_rule_1_minutes: 30.0,
        ..PayrollSettings::default()
    };
    global.apply_to(&mut configured);
    assert_eq!(configured.overtime_rate, 1.5);
    assert_eq!(configured.night_shift_rate, 1.75);
    assert_eq!(configured.break_rule_1_minutes, 30.0);
    let no_override = ShiftPayInput {
        start_minute: 9 * 60,
        end_minute: 18 * 60,
        break_minutes: 0.0,
        hourly_wage: 1200.0,
        overtime_minutes_override: None,
    };
    assert_eq!(
        calc_shift_pay(&no_override, &configured)
            .unwrap()
            .overtime_pay,
        0
    );
    let explicit_overtime = ShiftPayInput {
        overtime_minutes_override: Some(60.0),
        ..no_override
    };
    assert_eq!(
        calc_shift_pay(&explicit_overtime, &configured)
            .unwrap()
            .overtime_pay,
        600
    );

    let invalid = [
        PayrollOvertimeSettings { overtime_rate: 0.0 },
        PayrollOvertimeSettings {
            overtime_rate: -0.01,
        },
        PayrollOvertimeSettings {
            overtime_rate: f64::NAN,
        },
        PayrollOvertimeSettings {
            overtime_rate: f64::INFINITY,
        },
    ];
    assert!(invalid.iter().all(|settings| !settings.is_valid()));
}

#[test]
fn auto_break_rejects_invalid_durations_and_settings() {
    // Arrange
    let config = settings(AutoBreakSetting::Boolean(true));
    let mut invalid_rule_order = config.clone();
    invalid_rule_order.break_rule_2_threshold_hours = 6.0;
    let mut invalid_break_minutes = config.clone();
    invalid_break_minutes.break_rule_1_minutes = 1441.0;
    let mut non_finite_threshold = config.clone();
    non_finite_threshold.break_rule_1_threshold_hours = f64::NAN;
    let mut invalid_disabled_config = settings(AutoBreakSetting::Boolean(false));
    invalid_disabled_config.break_rule_2_minutes = -1.0;

    // Act and assert
    for duration in [-1.0, f64::NAN, f64::INFINITY] {
        assert_eq!(
            calc_auto_break_minutes(duration, &config),
            Err(AutoBreakCalculationError::InvalidDuration)
        );
    }
    for invalid in [
        invalid_rule_order,
        invalid_break_minutes,
        non_finite_threshold,
        invalid_disabled_config,
    ] {
        assert_eq!(
            calc_auto_break_minutes(360.0, &invalid),
            Err(AutoBreakCalculationError::InvalidSettings)
        );
    }
}

#[test]
fn night_minutes_cover_daytime_and_cross_midnight_intervals() {
    // Arrange
    let night_start = 22 * 60;
    let night_end = 5 * 60;
    let cases = [
        (540, 1080, 0),
        (600, 660, 0),
        (270, 330, 30),
        (1080, 1380, 60),
        (1200, 1560, 240),
        (1260, 1800, 420),
        (1380, 1680, 300),
    ];

    // Act and assert
    for (start, end, expected) in cases {
        assert_eq!(
            calc_night_minutes(start, end, night_start, night_end)
                .expect("valid shift and night window"),
            expected
        );
    }

    assert_eq!(
        calc_night_minutes(0, 1440, 720, 720).expect("equal window endpoints cover a full day"),
        1440
    );
}

#[test]
fn night_minutes_reject_invalid_shift_intervals_and_windows() {
    // Arrange
    let invalid_intervals = [(540, 540), (600, 540), (i64::MIN, i64::MAX)];

    // Act and assert
    for (start, end) in invalid_intervals {
        assert_eq!(
            calc_night_minutes(start, end, 22 * 60, 5 * 60),
            Err(PayrollCalculationError::InvalidInput)
        );
    }
    assert_eq!(
        calc_night_minutes(540, 600, 1440, 300),
        Err(PayrollCalculationError::InvalidInput)
    );
}

#[test]
fn overtime_helper_returns_only_minutes_above_eight_hours() {
    // Arrange
    let cases = [(480.0, 0.0), (400.0, 0.0), (540.0, 60.0)];

    // Act and assert
    for (worked_minutes, expected) in cases {
        assert_eq!(calc_overtime_minutes(worked_minutes, 8.0), expected);
    }
}

#[test]
fn explicit_overtime_is_not_inferred_from_threshold_and_is_clamped_to_worked_time() {
    // Arrange
    let config = settings(AutoBreakSetting::Boolean(false));
    let base_input = ShiftPayInput {
        start_minute: 540,
        end_minute: 780,
        break_minutes: 0.0,
        hourly_wage: 1200.0,
        overtime_minutes_override: None,
    };

    // Act and assert
    for (override_minutes, expected) in [(None, 0.0), (Some(30.0), 30.0), (Some(300.0), 240.0)] {
        let input = ShiftPayInput {
            overtime_minutes_override: override_minutes,
            ..base_input.clone()
        };
        let result = calc_shift_pay(&input, &config).expect("valid overtime input");
        assert_eq!(result.worked_minutes, 240.0);
        assert_eq!(result.overtime_minutes, expected);
    }

    for invalid_override in [-1.0, f64::NAN, f64::INFINITY] {
        let input = ShiftPayInput {
            overtime_minutes_override: Some(invalid_override),
            ..base_input.clone()
        };
        assert_eq!(
            calc_shift_pay(&input, &config),
            Err(PayrollCalculationError::InvalidInput)
        );
    }
}

#[test]
fn store_payroll_summary_aggregates_staff_rows_and_standalone_store_expenses() {
    let staff = vec![
        AdminStorePayrollStaffSummary {
            staff_id: "U1".to_owned(),
            staff_name: "Aki".to_owned(),
            payroll_status: StorePayrollSummaryStatus::Calculated,
            source_locked: None,
            attendance_count: 2,
            pending_count: 0,
            worked_minutes: Some(540.0),
            night_minutes: Some(60.0),
            overtime_minutes: Some(0.0),
            payroll_total_yen: Some(10800),
            transport_cost_yen: Some(800.0),
            daily_other_expense_yen: 300,
            grand_total_yen: Some(11900.0),
        },
        AdminStorePayrollStaffSummary {
            staff_id: "U2".to_owned(),
            staff_name: "Mori".to_owned(),
            payroll_status: StorePayrollSummaryStatus::Calculated,
            source_locked: None,
            attendance_count: 0,
            pending_count: 0,
            worked_minutes: Some(0.0),
            night_minutes: Some(0.0),
            overtime_minutes: Some(0.0),
            payroll_total_yen: Some(0),
            transport_cost_yen: Some(0.0),
            daily_other_expense_yen: 0,
            grand_total_yen: Some(0.0),
        },
    ];

    let totals = aggregate_store_payroll_totals(&staff, 900)
        .expect("valid staff and store totals should aggregate");

    assert_eq!(totals.staff_count, 2);
    assert_eq!(totals.worked_minutes, Some(540.0));
    assert_eq!(totals.night_minutes, Some(60.0));
    assert_eq!(totals.overtime_minutes, Some(0.0));
    assert_eq!(totals.payroll_total_yen, Some(10800));
    assert_eq!(totals.transport_cost_yen, Some(800.0));
    assert_eq!(totals.daily_other_expense_yen, 300);
    assert_eq!(totals.store_expense_yen, 900);
    assert_eq!(totals.grand_total_yen, Some(12800.0));
}

#[test]
fn store_payroll_summary_never_replaces_pending_amounts_with_zero() {
    let staff = vec![AdminStorePayrollStaffSummary {
        staff_id: "U1".to_owned(),
        staff_name: "Aki".to_owned(),
        payroll_status: StorePayrollSummaryStatus::Pending,
        source_locked: None,
        attendance_count: 1,
        pending_count: 1,
        worked_minutes: None,
        night_minutes: None,
        overtime_minutes: None,
        payroll_total_yen: None,
        transport_cost_yen: Some(500.0),
        daily_other_expense_yen: 75,
        grand_total_yen: None,
    }];

    let totals = aggregate_store_payroll_totals(&staff, 900)
        .expect("known expenses can be shown while payroll is pending");

    assert_eq!(totals.worked_minutes, None);
    assert_eq!(totals.payroll_total_yen, None);
    assert_eq!(totals.transport_cost_yen, Some(500.0));
    assert_eq!(totals.daily_other_expense_yen, 75);
    assert_eq!(totals.store_expense_yen, 900);
    assert_eq!(totals.grand_total_yen, None);
}

#[test]
fn daytime_shift_pay_has_no_premiums() {
    // Arrange
    let input = ShiftPayInput {
        start_minute: 540,
        end_minute: 1080,
        break_minutes: 60.0,
        hourly_wage: 1200.0,
        overtime_minutes_override: None,
    };
    let config = settings(AutoBreakSetting::Boolean(true));

    // Act
    let result = calc_shift_pay(&input, &config).expect("valid shift interval");

    // Assert
    assert_eq!(result.worked_minutes, 480.0);
    assert_eq!(result.night_minutes, 0.0);
    assert_eq!(result.overtime_minutes, 0.0);
    assert_eq!(
        (
            result.base_pay,
            result.night_pay,
            result.overtime_pay,
            result.total_pay
        ),
        (9600, 0, 0, 9600)
    );
}

#[test]
fn night_premium_is_added_to_base_pay() {
    // Arrange
    let input = ShiftPayInput {
        start_minute: 1080,
        end_minute: 1380,
        break_minutes: 0.0,
        hourly_wage: 1200.0,
        overtime_minutes_override: None,
    };
    let config = settings(AutoBreakSetting::Boolean(false));

    // Act
    let result = calc_shift_pay(&input, &config).expect("valid shift interval");

    // Assert
    assert_eq!(
        (
            result.worked_minutes,
            result.night_minutes,
            result.overtime_minutes
        ),
        (300.0, 60.0, 0.0)
    );
    assert_eq!(
        (
            result.base_pay,
            result.night_pay,
            result.overtime_pay,
            result.total_pay
        ),
        (6000, 300, 0, 6300)
    );
}

#[test]
fn long_shift_does_not_receive_automatic_overtime() {
    // Arrange
    let input = ShiftPayInput {
        start_minute: 540,
        end_minute: 1440,
        break_minutes: 60.0,
        hourly_wage: 1000.0,
        overtime_minutes_override: None,
    };
    let config = settings(AutoBreakSetting::Boolean(true));

    // Act
    let result = calc_shift_pay(&input, &config).expect("valid shift interval");

    // Assert
    assert_eq!(
        (
            result.worked_minutes,
            result.night_minutes,
            result.overtime_minutes
        ),
        (840.0, 120.0, 0.0)
    );
    assert_eq!(
        (
            result.base_pay,
            result.night_pay,
            result.overtime_pay,
            result.total_pay
        ),
        (14000, 500, 0, 14500)
    );
}

#[test]
fn explicit_overtime_premium_stacks_with_night_premium_and_clamps_to_worked_time() {
    // Arrange
    let config = settings(AutoBreakSetting::Boolean(true));
    let input_360 = ShiftPayInput {
        start_minute: 540,
        end_minute: 1440,
        break_minutes: 60.0,
        hourly_wage: 1000.0,
        overtime_minutes_override: Some(360.0),
    };
    let input_900 = ShiftPayInput {
        overtime_minutes_override: Some(900.0),
        ..input_360.clone()
    };

    // Act
    let result_360 = calc_shift_pay(&input_360, &config).expect("valid shift interval");
    let result_900 = calc_shift_pay(&input_900, &config).expect("valid shift interval");

    // Assert
    assert_eq!(
        (
            result_360.overtime_minutes,
            result_360.overtime_pay,
            result_360.total_pay
        ),
        (360.0, 1500, 16000)
    );
    assert_eq!(
        (
            result_900.overtime_minutes,
            result_900.overtime_pay,
            result_900.total_pay
        ),
        (840.0, 3500, 18000)
    );
}

#[test]
fn excessive_break_cannot_make_worked_minutes_or_pay_negative() {
    // Arrange
    let input = ShiftPayInput {
        start_minute: 540,
        end_minute: 840,
        break_minutes: 600.0,
        hourly_wage: 1200.0,
        overtime_minutes_override: None,
    };
    let config = settings(AutoBreakSetting::Boolean(true));

    // Act
    let result = calc_shift_pay(&input, &config).expect("valid shift interval");

    // Assert
    assert_eq!(
        (
            result.worked_minutes,
            result.night_minutes,
            result.overtime_minutes
        ),
        (0.0, 0.0, 0.0)
    );
    assert_eq!(
        (
            result.base_pay,
            result.night_pay,
            result.overtime_pay,
            result.total_pay
        ),
        (0, 0, 0, 0)
    );
}

#[test]
fn positive_fractional_yen_uses_javascript_math_round() {
    // Arrange
    let config = settings(AutoBreakSetting::Boolean(false));
    let cases = [(29.4, 0), (30.0, 1), (90.0, 2)];

    // Act
    for (hourly_wage, expected) in cases {
        let input = ShiftPayInput {
            start_minute: 540,
            end_minute: 541,
            break_minutes: 0.0,
            hourly_wage,
            overtime_minutes_override: None,
        };
        let result = calc_shift_pay(&input, &config).expect("valid shift and wage");
        assert_eq!((result.base_pay, result.total_pay), (expected, expected));
    }
}

#[test]
fn each_pay_component_and_total_are_rounded_from_raw_yen() {
    // Arrange
    let input = ShiftPayInput {
        start_minute: 22 * 60,
        end_minute: 22 * 60 + 1,
        break_minutes: 0.0,
        hourly_wage: 90.0,
        overtime_minutes_override: Some(1.0),
    };
    let mut config = settings(AutoBreakSetting::Boolean(false));
    config.night_shift_rate = 2.0;
    config.overtime_rate = 2.0;

    // Act
    let result = calc_shift_pay(&input, &config).expect("valid shift and rates");

    // Assert
    assert_eq!(
        (
            result.base_pay,
            result.night_pay,
            result.overtime_pay,
            result.total_pay
        ),
        (2, 2, 2, 5)
    );
}

#[test]
fn payroll_rejects_non_finite_or_negative_wages_and_rates() {
    // Arrange
    let input = ShiftPayInput {
        start_minute: 540,
        end_minute: 600,
        break_minutes: 0.0,
        hourly_wage: 1200.0,
        overtime_minutes_override: None,
    };
    let config = settings(AutoBreakSetting::Boolean(false));
    let mut negative_night_rate = config.clone();
    negative_night_rate.night_shift_rate = -0.1;
    let mut non_finite_night_rate = config.clone();
    non_finite_night_rate.night_shift_rate = f64::NAN;
    let mut infinite_overtime_rate = config.clone();
    infinite_overtime_rate.overtime_rate = f64::INFINITY;

    // Act and assert
    for invalid_wage in [-1.0, f64::NAN, f64::INFINITY, f64::MAX] {
        let invalid_input = ShiftPayInput {
            hourly_wage: invalid_wage,
            ..input.clone()
        };
        assert_eq!(
            calc_shift_pay(&invalid_input, &config),
            Err(PayrollCalculationError::InvalidInput)
        );
    }
    for invalid_config in [
        negative_night_rate,
        non_finite_night_rate,
        infinite_overtime_rate,
    ] {
        assert_eq!(
            calc_shift_pay(&input, &invalid_config),
            Err(PayrollCalculationError::InvalidInput)
        );
    }
}

#[test]
fn total_pay_is_rounded_from_raw_components_not_from_rounded_parts() {
    // Arrange
    let input = ShiftPayInput {
        start_minute: 22 * 60,
        end_minute: 22 * 60 + 1,
        break_minutes: 0.0,
        hourly_wage: 29.4,
        overtime_minutes_override: None,
    };
    let mut config = settings(AutoBreakSetting::Boolean(false));
    config.night_shift_rate = 2.0;

    // Act
    let result = calc_shift_pay(&input, &config).expect("valid shift interval");

    // Assert
    assert_eq!(
        (result.base_pay, result.night_pay, result.total_pay),
        (0, 0, 1)
    );
}
