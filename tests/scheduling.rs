use pallog::db::connect_and_migrate;
use pallog::payroll::{AutoBreakSetting, PayrollSettings};
use pallog::scheduling::{
    AvoidStaffPair, CandidateRequestInterval, CreateHeadcountTemplate, DraftLaborShift,
    EffectiveWageSpan, FairnessSwapHint, HeadcountEstimationConfig, HeadcountRule,
    HeadcountRuleError, HistoricalAnalysisError, HistoricalLoadError, HistoricalSourceKind,
    HistoricalWorkSpan, LaborCostError, MonthlyHeadcountRule, ShiftAdjustmentError,
    ShiftDeviationError, ShiftDeviationStaff, ShiftHourlyWage, ShiftOptimizationInput,
    ShiftOptimizationOutput, ShiftPlanGenerationInput, ShiftPlanPreset, ShiftRequestForDeviation,
    ShiftTimeBand, ShortageHotspotHint, StaffingCoverageError, StaffingShift, UpsertHeadcountRule,
    analyze_staffing_coverage, apply_store_headcount_template, calculate_draft_shift_deviations,
    create_store_headcount_template, delete_store_headcount_rule, delete_store_headcount_template,
    discover_shift_time_bands, estimate_draft_labor_cost, estimate_headcount_rules_from_history,
    evaluate_shift_plan_snapshot, evaluate_staff_time_band_fairness, generate_shift_base_plans,
    get_shift_plan_draft, is_valid_headcount_rule, list_shift_plan_drafts,
    list_store_headcount_rules, list_store_headcount_templates, list_store_monthly_headcount_rules,
    list_store_shift_adjustment_candidates, load_store_historical_work_spans,
    save_shift_plan_draft, upsert_store_headcount_rule,
};
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

#[test]
fn optimization_dtos_compose_existing_scheduling_types() {
    let staff = ShiftDeviationStaff {
        staff_id: "staff-1".to_owned(),
        staff_name: "Staff One".to_owned(),
    };
    let request = ShiftRequestForDeviation {
        staff_id: "staff-1".to_owned(),
        target_month: "2026-11".to_owned(),
        request_date: "2026-11-02".to_owned(),
        preferred_start: "09:00".to_owned(),
        preferred_end: "17:00".to_owned(),
    };
    let requirement = MonthlyHeadcountRule {
        store_id: "store-1".to_owned(),
        shift_date: "2026-11-02".to_owned(),
        start_time: "09:00".to_owned(),
        end_time: "17:00".to_owned(),
        required_count: 1,
        source_template_id: None,
    };
    let existing_shift = StaffingShift {
        store_id: "store-1".to_owned(),
        staff_id: "staff-2".to_owned(),
        shift_date: "2026-11-02".to_owned(),
        start_time: "09:00".to_owned(),
        end_time: "17:00".to_owned(),
    };
    let input = ShiftOptimizationInput {
        target_month: "2026-11".to_owned(),
        staff: vec![staff],
        requests: vec![request],
        staffing_requirements: vec![requirement],
        existing_shifts: vec![existing_shift],
    };

    assert_eq!(input.target_month, "2026-11");
    assert_eq!(input.staff[0].staff_id, "staff-1");
    assert_eq!(input.requests[0].request_date, "2026-11-02");
    assert_eq!(input.staffing_requirements[0].required_count, 1);
    assert_eq!(input.existing_shifts[0].staff_id, "staff-2");

    let output = ShiftOptimizationOutput {
        proposed_shifts: vec![DraftLaborShift {
            store_id: "store-1".to_owned(),
            staff_id: "staff-1".to_owned(),
            shift_date: "2026-11-02".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "17:00".to_owned(),
        }],
    };
    assert_eq!(output.proposed_shifts[0].staff_id, "staff-1");
    assert_eq!(output.proposed_shifts[0].shift_date, "2026-11-02");
}

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

async fn test_database() -> (SqlitePool, PathBuf) {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-scheduling-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should connect and migrate");
    (pool, path)
}

async fn remove_test_database(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

async fn seed_stores(pool: &SqlitePool) {
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-01', 'Store 1', 'Asia/Tokyo', 'active'), ('ST-02', 'Store 2', 'Asia/Tokyo', 'active')",
    )
    .execute(pool)
    .await
    .expect("stores should be inserted");
}

#[test]
fn headcount_rules_validate_weekday_time_order_and_count() {
    assert!(is_valid_headcount_rule(2, "09:00", "12:00", 2));
    assert!(is_valid_headcount_rule(0, "23:00", "23:59", 1));
    assert!(!is_valid_headcount_rule(-1, "09:00", "12:00", 2));
    assert!(!is_valid_headcount_rule(7, "09:00", "12:00", 2));
    assert!(!is_valid_headcount_rule(2, "24:00", "25:00", 2));
    assert!(!is_valid_headcount_rule(2, "09:00", "09:00", 2));
    assert!(!is_valid_headcount_rule(2, "12:00", "09:00", 2));
    assert!(!is_valid_headcount_rule(2, "09:00", "12:00", 0));
    assert!(!is_valid_headcount_rule(2, "09:00", "12:00", 101));
}

#[tokio::test]
async fn headcount_rules_are_isolated_by_store_and_weekday_band() {
    let (pool, path) = test_database().await;
    seed_stores(&pool).await;

    let tuesday_morning = UpsertHeadcountRule {
        end_time: "12:00".to_owned(),
        required_count: 2,
    };
    let stored = upsert_store_headcount_rule(&pool, "ST-01", 2, "09:00", &tuesday_morning)
        .await
        .expect("the first store rule should be saved");
    assert_eq!(stored.store_id, "ST-01");
    assert_eq!(stored.weekday, 2);
    assert_eq!(stored.start_time, "09:00");
    assert_eq!(stored.end_time, "12:00");
    assert_eq!(stored.required_count, 2);

    let other_band = UpsertHeadcountRule {
        end_time: "16:00".to_owned(),
        required_count: 1,
    };
    upsert_store_headcount_rule(&pool, "ST-01", 2, "13:00", &other_band)
        .await
        .expect("an adjacent Tuesday band should be saved");
    upsert_store_headcount_rule(
        &pool,
        "ST-02",
        2,
        "09:00",
        &UpsertHeadcountRule {
            end_time: "12:00".to_owned(),
            required_count: 3,
        },
    )
    .await
    .expect("the same weekday band should be independent in another store");

    let updated = upsert_store_headcount_rule(
        &pool,
        "ST-01",
        2,
        "09:00",
        &UpsertHeadcountRule {
            end_time: "12:30".to_owned(),
            required_count: 4,
        },
    )
    .await
    .expect("saving the same weekday/start should update one rule");
    assert_eq!(updated.end_time, "12:30");
    assert_eq!(updated.required_count, 4);

    let store_one_rules = list_store_headcount_rules(&pool, "ST-01")
        .await
        .expect("store one rules should be listed");
    let store_two_rules = list_store_headcount_rules(&pool, "ST-02")
        .await
        .expect("store two rules should be listed");
    assert_eq!(store_one_rules.len(), 2);
    assert_eq!(store_one_rules[0].start_time, "09:00");
    assert_eq!(store_one_rules[0].required_count, 4);
    assert_eq!(store_one_rules[1].start_time, "13:00");
    assert_eq!(store_two_rules.len(), 1);
    assert_eq!(store_two_rules[0].required_count, 3);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn headcount_rules_reject_invalid_and_overlapping_bands_and_delete_exactly_one() {
    let (pool, path) = test_database().await;
    seed_stores(&pool).await;
    let saved = UpsertHeadcountRule {
        end_time: "12:00".to_owned(),
        required_count: 2,
    };
    upsert_store_headcount_rule(&pool, "ST-01", 2, "09:00", &saved)
        .await
        .expect("the initial rule should be saved");

    assert!(matches!(
        upsert_store_headcount_rule(
            &pool,
            "ST-01",
            2,
            "11:30",
            &UpsertHeadcountRule {
                end_time: "13:00".to_owned(),
                required_count: 1,
            }
        )
        .await,
        Err(HeadcountRuleError::Overlap)
    ));
    assert!(matches!(
        upsert_store_headcount_rule(&pool, "ST-01", 8, "09:00", &saved).await,
        Err(HeadcountRuleError::InvalidInput)
    ));
    assert!(matches!(
        upsert_store_headcount_rule(&pool, "MISSING", 2, "09:00", &saved).await,
        Err(HeadcountRuleError::NotFound)
    ));
    assert_eq!(
        list_store_headcount_rules(&pool, "ST-01")
            .await
            .expect("the original rule should remain")
            .len(),
        1
    );

    delete_store_headcount_rule(&pool, "ST-01", 2, "09:00")
        .await
        .expect("the exact rule should be deleted");
    assert!(
        list_store_headcount_rules(&pool, "ST-01")
            .await
            .expect("store one list should be readable")
            .is_empty()
    );
    assert!(matches!(
        delete_store_headcount_rule(&pool, "ST-01", 2, "09:00").await,
        Err(HeadcountRuleError::NotFound)
    ));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn headcount_templates_snapshot_weekly_rules_and_replace_one_store_month() {
    let (pool, path) = test_database().await;
    seed_stores(&pool).await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('S1', 'Staff 1', 'staff', 'active', '2024-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted for the confirmed-shift invariant");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SHIFT-DEC', 'ST-01', 'S1', '2026-12-01', '09:00', '12:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed shift draft should be inserted");
    for weekday in 1..=5 {
        upsert_store_headcount_rule(
            &pool,
            "ST-01",
            weekday,
            "09:00",
            &UpsertHeadcountRule {
                end_time: "12:00".to_owned(),
                required_count: 2,
            },
        )
        .await
        .expect("weekday rule should be saved");
    }
    upsert_store_headcount_rule(
        &pool,
        "ST-02",
        1,
        "09:00",
        &UpsertHeadcountRule {
            end_time: "12:00".to_owned(),
            required_count: 4,
        },
    )
    .await
    .expect("the second store rule should be saved");

    let store_one_template = create_store_headcount_template(
        &pool,
        "ST-01",
        &CreateHeadcountTemplate {
            name: "平日午前".to_owned(),
        },
    )
    .await
    .expect("store one weekly rules should be snapshotted");
    let store_two_template = create_store_headcount_template(
        &pool,
        "ST-02",
        &CreateHeadcountTemplate {
            name: "平日午前".to_owned(),
        },
    )
    .await
    .expect("same template name should be allowed in a different store");
    assert_eq!(store_one_template.rule_count, 5);
    assert_ne!(
        store_one_template.template_id,
        store_two_template.template_id
    );
    assert_eq!(
        list_store_headcount_templates(&pool, "ST-01")
            .await
            .unwrap()
            .len(),
        1
    );

    upsert_store_headcount_rule(
        &pool,
        "ST-01",
        1,
        "09:00",
        &UpsertHeadcountRule {
            end_time: "12:00".to_owned(),
            required_count: 7,
        },
    )
    .await
    .expect("weekly settings can change after the template snapshot");
    sqlx::query(
        "INSERT INTO monthly_headcount_rules (store_id, shift_date, start_time, end_time, required_count) VALUES ('ST-01', '2026-12-31', '14:00', '15:00', 9), ('ST-01', '2026-11-30', '14:00', '15:00', 8), ('ST-02', '2026-12-31', '14:00', '15:00', 6)",
    )
    .execute(&pool)
    .await
    .expect("prior store and month rules should be inserted");

    assert!(matches!(
        apply_store_headcount_template(&pool, "ST-01", &store_two_template.template_id, "2026-12")
            .await,
        Err(HeadcountRuleError::NotFound)
    ));
    let before_valid_apply = list_store_monthly_headcount_rules(&pool, "ST-01", "2026-12")
        .await
        .expect("foreign-store apply should leave existing target rows intact");
    assert_eq!(before_valid_apply.len(), 1);
    assert_eq!(before_valid_apply[0].required_count, 9);

    let applied =
        apply_store_headcount_template(&pool, "ST-01", &store_one_template.template_id, "2026-12")
            .await
            .expect("template should expand across the selected month");
    assert_eq!(applied.count, 23);
    let december = list_store_monthly_headcount_rules(&pool, "ST-01", "2026-12")
        .await
        .expect("the selected store month should be listed");
    assert_eq!(december.len(), 23);
    assert!(december.iter().all(|rule| rule.required_count == 2));
    assert!(december.iter().any(|rule| rule.shift_date == "2026-12-01"));
    let weekend_rule_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM monthly_headcount_rules WHERE store_id = 'ST-01' AND shift_date BETWEEN '2026-12-01' AND '2026-12-31' AND strftime('%w', shift_date) IN ('0', '6')",
    )
    .fetch_one(&pool)
    .await
    .expect("expanded dates should be checked against the calendar weekdays");
    assert_eq!(weekend_rule_count, 0);
    assert!(
        december
            .iter()
            .all(|rule| rule.source_template_id.as_deref()
                == Some(store_one_template.template_id.as_str()))
    );

    let store_two_december = list_store_monthly_headcount_rules(&pool, "ST-02", "2026-12")
        .await
        .expect("the other store month should remain unchanged");
    assert_eq!(store_two_december.len(), 1);
    assert_eq!(store_two_december[0].required_count, 6);
    let store_one_november = list_store_monthly_headcount_rules(&pool, "ST-01", "2026-11")
        .await
        .expect("another month should remain unchanged");
    assert_eq!(store_one_november.len(), 1);
    assert_eq!(store_one_november[0].required_count, 8);
    let weekly = list_store_headcount_rules(&pool, "ST-01")
        .await
        .expect("weekly settings should remain unchanged by application");
    assert_eq!(weekly[0].required_count, 7);
    let shift_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM confirmed_shifts WHERE shift_id = 'SHIFT-DEC' AND store_id = 'ST-01' AND shift_date = '2026-12-01' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .expect("confirmed shift should remain queryable");
    assert_eq!(shift_count, 1);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn headcount_template_apply_rolls_back_and_missing_template_preserves_month() {
    let (pool, path) = test_database().await;
    seed_stores(&pool).await;
    upsert_store_headcount_rule(
        &pool,
        "ST-01",
        1,
        "09:00",
        &UpsertHeadcountRule {
            end_time: "12:00".to_owned(),
            required_count: 2,
        },
    )
    .await
    .expect("weekly rule should be saved");
    let template = create_store_headcount_template(
        &pool,
        "ST-01",
        &CreateHeadcountTemplate {
            name: "月曜午前".to_owned(),
        },
    )
    .await
    .expect("template should be saved");
    sqlx::query(
        "INSERT INTO monthly_headcount_rules (store_id, shift_date, start_time, end_time, required_count) VALUES ('ST-01', '2026-12-31', '14:00', '15:00', 9)",
    )
    .execute(&pool)
    .await
    .expect("existing monthly rule should be inserted");
    sqlx::query(
        "CREATE TRIGGER test_fail_headcount_apply BEFORE INSERT ON monthly_headcount_rules WHEN NEW.shift_date = '2026-12-14' BEGIN SELECT RAISE(ABORT, 'forced template apply failure'); END",
    )
    .execute(&pool)
    .await
    .expect("failure trigger should be installed");

    let failed_apply =
        apply_store_headcount_template(&pool, "ST-01", &template.template_id, "2026-12").await;
    assert!(
        matches!(&failed_apply, Err(HeadcountRuleError::Database(_))),
        "forced failure should remain a database error: {failed_apply:?}"
    );
    sqlx::query("DROP TRIGGER test_fail_headcount_apply")
        .execute(&pool)
        .await
        .expect("failure trigger should be removed");
    let after_failure = list_store_monthly_headcount_rules(&pool, "ST-01", "2026-12")
        .await
        .expect("month should still be readable after rollback");
    assert_eq!(after_failure.len(), 1);
    assert_eq!(after_failure[0].shift_date, "2026-12-31");
    assert_eq!(after_failure[0].required_count, 9);

    assert!(matches!(
        apply_store_headcount_template(&pool, "ST-01", "MISSING", "2026-12").await,
        Err(HeadcountRuleError::NotFound)
    ));
    assert!(matches!(
        apply_store_headcount_template(&pool, "ST-01", &template.template_id, "2026-13").await,
        Err(HeadcountRuleError::InvalidInput)
    ));
    let after_missing = list_store_monthly_headcount_rules(&pool, "ST-01", "2026-12")
        .await
        .expect("missing-template request should leave month readable");
    assert_eq!(after_missing, after_failure);

    assert!(matches!(
        delete_store_headcount_template(&pool, "ST-02", &template.template_id).await,
        Err(HeadcountRuleError::NotFound)
    ));
    assert!(matches!(
        create_store_headcount_template(
            &pool,
            "ST-01",
            &CreateHeadcountTemplate {
                name: "   ".to_owned()
            }
        )
        .await,
        Err(HeadcountRuleError::InvalidInput)
    ));

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn headcount_rule_database_constraints_reject_invalid_and_overlapping_rows() {
    let (pool, path) = test_database().await;
    seed_stores(&pool).await;
    for (store_id, weekday, start_time, end_time, required_count) in [
        ("ST-01", 7, "09:00", "12:00", 2),
        ("ST-01", 2, "24:00", "25:00", 2),
        ("ST-01", 2, "12:00", "09:00", 2),
        ("ST-01", 2, "09:00", "12:00", 0),
        ("MISSING", 2, "09:00", "12:00", 2),
    ] {
        assert!(sqlx::query(
            "INSERT INTO headcount_rules (store_id, weekday, start_time, end_time, required_count) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(store_id)
        .bind(weekday)
        .bind(start_time)
        .bind(end_time)
        .bind(required_count)
        .execute(&pool)
        .await
        .is_err());
    }

    sqlx::query(
        "INSERT INTO headcount_rules (store_id, weekday, start_time, end_time, required_count) VALUES ('ST-01', 2, '09:00', '12:00', 2)",
    )
    .execute(&pool)
    .await
    .expect("the initial valid rule should be stored");
    assert!(sqlx::query(
        "INSERT INTO headcount_rules (store_id, weekday, start_time, end_time, required_count) VALUES ('ST-01', 2, '11:30', '13:00', 1)",
    )
    .execute(&pool)
    .await
    .is_err());

    let stored_count: i64 = sqlx::query_scalar("SELECT count(*) FROM headcount_rules")
        .fetch_one(&pool)
        .await
        .expect("stored rule count should be readable");
    assert_eq!(stored_count, 1);
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_adjustment_candidates_rank_only_known_store_month_overages() {
    let (pool, path) = test_database().await;
    seed_stores(&pool).await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, shift_visibility) VALUES ('U1', 'A Staff', 'staff', 'active', '2024-01-01', ''), ('U2', 'B Staff', 'staff', 'active', '2024-01-01', ''), ('U3', 'Unknown Request', 'staff', 'active', '2024-01-01', ''), ('U4', 'Hidden Staff', 'staff', 'active', '2024-01-01', 'none'), ('U5', 'Inactive Staff', 'staff', 'inactive', '2024-01-01', '')",
    )
    .execute(&pool)
    .await
    .expect("candidate staff should be inserted");
    sqlx::query(
        "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('U1', 'ST-01'), ('U2', 'ST-01'), ('U3', 'ST-01'), ('U4', 'ST-01'), ('U5', 'ST-01'), ('U2', 'ST-02')",
    )
    .execute(&pool)
    .await
    .expect("staff should have store memberships");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date, preferred_start, preferred_end) VALUES ('R-U1-1', 'U1', '2026-12', '2026-12-01', '09:00', '12:00'), ('R-U1-2', 'U1', '2026-12', '2026-12-03', '09:00', '12:00'), ('R-U2-1', 'U2', '2026-12', '2026-12-02', '09:00', '12:00'), ('R-U2-2', 'U2', '2026-12', '2026-12-04', '09:00', '12:00'), ('R-U3-NOTE', 'U3', '2026-12', '2026-12-05', '', ''), ('R-U4-1', 'U4', '2026-12', '2026-12-01', '09:00', '12:00'), ('R-U4-2', 'U4', '2026-12', '2026-12-03', '09:00', '12:00'), ('R-U5-1', 'U5', '2026-12', '2026-12-01', '09:00', '12:00'), ('R-U5-2', 'U5', '2026-12', '2026-12-03', '09:00', '12:00')",
    )
    .execute(&pool)
    .await
    .expect("global shift requests should be inserted");
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('C-U1-1', 'ST-01', 'U1', '2026-12-01', '09:00', '12:00', 'confirmed'), ('C-U1-2', 'ST-01', 'U1', '2026-12-03', '09:00', '12:00', 'confirmed'), ('C-U1-3', 'ST-01', 'U1', '2026-12-05', '09:00', '12:00', 'confirmed'), ('C-U1-4', 'ST-01', 'U1', '2026-12-07', '09:00', '12:00', 'confirmed'), ('C-U1-CANCELLED', 'ST-01', 'U1', '2026-12-09', '09:00', '12:00', 'cancelled'), ('C-U2-1', 'ST-01', 'U2', '2026-12-02', '09:00', '12:00', 'confirmed'), ('C-U2-2', 'ST-01', 'U2', '2026-12-04', '09:00', '12:00', 'confirmed'), ('C-U2-OTHER-1', 'ST-02', 'U2', '2026-12-06', '09:00', '12:00', 'confirmed'), ('C-U2-OTHER-2', 'ST-02', 'U2', '2026-12-08', '09:00', '12:00', 'confirmed'), ('C-U3-1', 'ST-01', 'U3', '2026-12-01', '09:00', '12:00', 'confirmed'), ('C-U3-2', 'ST-01', 'U3', '2026-12-03', '09:00', '12:00', 'confirmed'), ('C-U3-3', 'ST-01', 'U3', '2026-12-05', '09:00', '12:00', 'confirmed'), ('C-U4-1', 'ST-01', 'U4', '2026-12-01', '09:00', '12:00', 'confirmed'), ('C-U4-2', 'ST-01', 'U4', '2026-12-03', '09:00', '12:00', 'confirmed'), ('C-U4-3', 'ST-01', 'U4', '2026-12-05', '09:00', '12:00', 'confirmed'), ('C-U5-1', 'ST-01', 'U5', '2026-12-01', '09:00', '12:00', 'confirmed'), ('C-U5-2', 'ST-01', 'U5', '2026-12-03', '09:00', '12:00', 'confirmed'), ('C-U5-3', 'ST-01', 'U5', '2026-12-05', '09:00', '12:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed and cancelled shifts should be inserted");

    let candidates = list_store_shift_adjustment_candidates(&pool, "ST-01", "2026-12")
        .await
        .expect("adjustment candidates should be computed");
    assert_eq!(candidates.len(), 2);
    assert!(
        candidates
            .iter()
            .all(|candidate| candidate.store_id == "ST-01" && candidate.target_month == "2026-12")
    );
    assert_eq!(candidates[0].staff_id, "U1");
    assert_eq!(candidates[0].requested_days, 2);
    assert_eq!(candidates[0].confirmed_days, 4);
    assert_eq!(candidates[0].difference_days, 2);
    assert!(candidates[0].recommended_for_adjustment);
    assert_eq!(candidates[0].reason, "confirmed_days_exceed_requested_days");
    assert_eq!(candidates[1].staff_id, "U2");
    assert_eq!(candidates[1].requested_days, 2);
    assert_eq!(candidates[1].confirmed_days, 2);
    assert_eq!(candidates[1].difference_days, 0);
    assert!(!candidates[1].recommended_for_adjustment);
    assert_eq!(
        candidates[1].reason,
        "confirmed_days_not_above_requested_days"
    );

    let confirmed_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM confirmed_shifts WHERE store_id = 'ST-01' AND staff_id = 'U1' AND status = 'confirmed'",
    )
    .fetch_one(&pool)
    .await
    .expect("confirmed shifts should remain unchanged after candidate calculation");
    assert_eq!(confirmed_count, 4);
    assert!(matches!(
        list_store_shift_adjustment_candidates(&pool, "ST-01", "2026-13").await,
        Err(ShiftAdjustmentError::InvalidInput)
    ));
    assert!(matches!(
        list_store_shift_adjustment_candidates(&pool, "MISSING", "2026-12").await,
        Err(ShiftAdjustmentError::NotFound)
    ));
    sqlx::query("DROP TABLE shift_requests")
        .execute(&pool)
        .await
        .expect("the request source can be removed to exercise database errors");
    assert!(matches!(
        list_store_shift_adjustment_candidates(&pool, "ST-01", "2026-12").await,
        Err(ShiftAdjustmentError::Database(_))
    ));

    remove_test_database(pool, path).await;
}

#[test]
fn draft_labor_costs_group_daily_and_monthly_using_current_hourly_wage() {
    let estimate = estimate_draft_labor_cost(
        "ST-01",
        "2026-12",
        &[
            DraftLaborShift {
                store_id: "ST-01".to_owned(),
                staff_id: "U1".to_owned(),
                shift_date: "2026-12-01".to_owned(),
                start_time: "09:00".to_owned(),
                end_time: "13:00".to_owned(),
            },
            DraftLaborShift {
                store_id: "ST-01".to_owned(),
                staff_id: "U1".to_owned(),
                shift_date: "2026-12-02".to_owned(),
                start_time: "09:00".to_owned(),
                end_time: "11:00".to_owned(),
            },
        ],
        &[ShiftHourlyWage {
            staff_id: "U1".to_owned(),
            hourly_wage: Some(1300.0),
        }],
    )
    .expect("valid draft shifts should have a cost estimate");

    assert_eq!(estimate.store_id, "ST-01");
    assert_eq!(estimate.target_month, "2026-12");
    assert_eq!(estimate.shift_count, 2);
    assert_eq!(estimate.total_hours, 6.0);
    assert_eq!(estimate.total_estimated_cost, 7800.0);
    assert_eq!(estimate.days.len(), 2);
    assert_eq!(estimate.days[0].shift_date, "2026-12-01");
    assert_eq!(estimate.days[0].hours, 4.0);
    assert_eq!(estimate.days[0].estimated_cost, 5200.0);
    assert_eq!(estimate.days[1].estimated_cost, 2600.0);
}

#[test]
fn draft_labor_costs_reject_missing_wages_invalid_ranges_and_foreign_scope() {
    let shift = DraftLaborShift {
        store_id: "ST-01".to_owned(),
        staff_id: "U1".to_owned(),
        shift_date: "2026-12-01".to_owned(),
        start_time: "09:00".to_owned(),
        end_time: "13:00".to_owned(),
    };
    assert!(matches!(
        estimate_draft_labor_cost("ST-01", "2026-12", std::slice::from_ref(&shift), &[]),
        Err(LaborCostError::MissingHourlyWage(staff_id)) if staff_id == "U1"
    ));
    assert!(matches!(
        estimate_draft_labor_cost(
            "ST-01",
            "2026-12",
            std::slice::from_ref(&shift),
            &[ShiftHourlyWage { staff_id: "U1".to_owned(), hourly_wage: None }]
        ),
        Err(LaborCostError::MissingHourlyWage(staff_id)) if staff_id == "U1"
    ));
    assert!(matches!(
        estimate_draft_labor_cost(
            "ST-01",
            "2026-12",
            std::slice::from_ref(&shift),
            &[ShiftHourlyWage {
                staff_id: "U1".to_owned(),
                hourly_wage: Some(-1.0)
            }]
        ),
        Err(LaborCostError::InvalidInput)
    ));
    assert!(matches!(
        estimate_draft_labor_cost(
            "ST-01",
            "2026-12",
            &[DraftLaborShift {
                end_time: "08:00".to_owned(),
                ..shift.clone()
            }],
            &[ShiftHourlyWage {
                staff_id: "U1".to_owned(),
                hourly_wage: Some(1300.0)
            }]
        ),
        Err(LaborCostError::InvalidInput)
    ));
    assert!(matches!(
        estimate_draft_labor_cost(
            "ST-01",
            "2026-12",
            &[DraftLaborShift {
                shift_date: "2027-01-01".to_owned(),
                ..shift.clone()
            }],
            &[ShiftHourlyWage {
                staff_id: "U1".to_owned(),
                hourly_wage: Some(1300.0)
            }]
        ),
        Err(LaborCostError::InvalidInput)
    ));
    assert!(matches!(
        estimate_draft_labor_cost(
            "ST-01",
            "2026-12",
            &[DraftLaborShift {
                shift_date: "2026-12-32".to_owned(),
                ..shift.clone()
            }],
            &[ShiftHourlyWage {
                staff_id: "U1".to_owned(),
                hourly_wage: Some(1300.0)
            }]
        ),
        Err(LaborCostError::InvalidInput)
    ));
    assert!(matches!(
        estimate_draft_labor_cost(
            "ST-01",
            "2026-12",
            &[DraftLaborShift {
                store_id: "ST-02".to_owned(),
                ..shift
            }],
            &[ShiftHourlyWage {
                staff_id: "U1".to_owned(),
                hourly_wage: Some(1300.0)
            }]
        ),
        Err(LaborCostError::InvalidInput)
    ));
}

#[test]
fn draft_shift_deviations_update_day_hour_differences_and_rates() {
    let estimate = calculate_draft_shift_deviations(
        "ST-01",
        "2026-12",
        &[ShiftDeviationStaff {
            staff_id: "U1".to_owned(),
            staff_name: "Staff One".to_owned(),
        }],
        &[
            ShiftRequestForDeviation {
                staff_id: "U1".to_owned(),
                target_month: "2026-12".to_owned(),
                request_date: "2026-12-01".to_owned(),
                preferred_start: "09:00".to_owned(),
                preferred_end: "13:00".to_owned(),
            },
            ShiftRequestForDeviation {
                staff_id: "U1".to_owned(),
                target_month: "2026-12".to_owned(),
                request_date: "2026-12-02".to_owned(),
                preferred_start: "09:00".to_owned(),
                preferred_end: "13:00".to_owned(),
            },
        ],
        &[DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-12-02".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "14:00".to_owned(),
        }],
    )
    .expect("valid requests and draft should be compared");

    assert_eq!(estimate.len(), 1);
    assert_eq!(estimate[0].requested_days, 2);
    assert_eq!(estimate[0].requested_hours, 8.0);
    assert_eq!(estimate[0].draft_days, 1);
    assert_eq!(estimate[0].draft_hours, 5.0);
    assert_eq!(estimate[0].day_difference, -1);
    assert_eq!(estimate[0].hour_difference, -3.0);
    assert_eq!(estimate[0].day_difference_rate, Some(-50.0));
    assert_eq!(estimate[0].hour_difference_rate, Some(-37.5));
}

#[test]
fn draft_shift_deviations_reject_invalid_scope_and_keep_missing_rates_unknown() {
    let staff = [ShiftDeviationStaff {
        staff_id: "U1".to_owned(),
        staff_name: "Staff One".to_owned(),
    }];
    assert!(matches!(
        calculate_draft_shift_deviations(
            "ST-01",
            "2026-12",
            &staff,
            &[ShiftRequestForDeviation {
                staff_id: "U1".to_owned(),
                target_month: "2027-01".to_owned(),
                request_date: "2027-01-01".to_owned(),
                preferred_start: "09:00".to_owned(),
                preferred_end: "13:00".to_owned(),
            }],
            &[]
        ),
        Err(ShiftDeviationError::InvalidInput)
    ));
    let empty = calculate_draft_shift_deviations("ST-01", "2026-12", &staff, &[], &[])
        .expect("an explicit empty request and draft list is valid");
    assert_eq!(empty[0].requested_days, 0);
    assert_eq!(empty[0].draft_days, 0);
    assert_eq!(empty[0].day_difference_rate, None);
    assert_eq!(empty[0].hour_difference_rate, None);
}

#[test]
fn draft_shift_deviation_rounds_month_hours_before_rate_calculation() {
    let estimate = calculate_draft_shift_deviations(
        "ST-01",
        "2026-12",
        &[ShiftDeviationStaff {
            staff_id: "U1".to_owned(),
            staff_name: "Staff One".to_owned(),
        }],
        &[ShiftRequestForDeviation {
            staff_id: "U1".to_owned(),
            target_month: "2026-12".to_owned(),
            request_date: "2026-12-01".to_owned(),
            preferred_start: "09:00".to_owned(),
            preferred_end: "10:15".to_owned(),
        }],
        &[DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-12-01".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "10:00".to_owned(),
        }],
    )
    .expect("valid fractional hour totals should be compared");
    assert_eq!(estimate[0].requested_hours, 1.3);
    assert_eq!(estimate[0].draft_hours, 1.0);
    assert!((estimate[0].hour_difference + 0.3).abs() < 0.000_001);
    assert!((estimate[0].hour_difference_rate.unwrap() - (-0.3 / 1.3 * 100.0)).abs() < 0.000_001);
}

#[test]
fn staffing_coverage_reports_shortages_overlaps_and_half_open_boundaries() {
    let requirement = MonthlyHeadcountRule {
        store_id: "ST-01".to_owned(),
        shift_date: "2026-12-01".to_owned(),
        start_time: "09:00".to_owned(),
        end_time: "12:00".to_owned(),
        required_count: 2,
        source_template_id: None,
    };
    let one_shift = StaffingShift {
        store_id: "ST-01".to_owned(),
        staff_id: "U1".to_owned(),
        shift_date: "2026-12-01".to_owned(),
        start_time: "09:00".to_owned(),
        end_time: "12:00".to_owned(),
    };
    let shortage = analyze_staffing_coverage(&[requirement], &[one_shift])
        .expect("valid coverage input should be analyzed");
    assert_eq!(shortage.len(), 1);
    assert_eq!(shortage[0].start_time, "09:00");
    assert_eq!(shortage[0].end_time, "12:00");
    assert_eq!(shortage[0].required_count, Some(2));
    assert_eq!(shortage[0].assigned_count, 1);
    assert_eq!(shortage[0].shortage_count, 1);
    assert_eq!(shortage[0].excess_count, 0);

    let overlapping = analyze_staffing_coverage(
        &[],
        &[
            StaffingShift {
                store_id: "ST-01".to_owned(),
                staff_id: "U1".to_owned(),
                shift_date: "2026-12-01".to_owned(),
                start_time: "09:00".to_owned(),
                end_time: "12:00".to_owned(),
            },
            StaffingShift {
                store_id: "ST-01".to_owned(),
                staff_id: "U2".to_owned(),
                shift_date: "2026-12-01".to_owned(),
                start_time: "11:00".to_owned(),
                end_time: "13:00".to_owned(),
            },
        ],
    )
    .expect("overlapping assignments should be segmented");
    assert_eq!(overlapping.len(), 3);
    assert_eq!(
        (
            overlapping[0].start_time.as_str(),
            overlapping[0].end_time.as_str()
        ),
        ("09:00", "11:00")
    );
    assert_eq!(overlapping[0].assigned_count, 1);
    assert_eq!(
        (
            overlapping[1].start_time.as_str(),
            overlapping[1].end_time.as_str()
        ),
        ("11:00", "12:00")
    );
    assert_eq!(overlapping[1].assigned_count, 2);
    assert!(overlapping[1].has_overlap);
    assert_eq!(
        (
            overlapping[2].start_time.as_str(),
            overlapping[2].end_time.as_str()
        ),
        ("12:00", "13:00")
    );
    assert_eq!(overlapping[2].assigned_count, 1);
    assert!(
        overlapping
            .iter()
            .filter(|row| row.has_overlap)
            .all(|row| row.start_time == "11:00" && row.end_time == "12:00")
    );

    let adjacent = analyze_staffing_coverage(
        &[],
        &[
            StaffingShift {
                store_id: "ST-01".to_owned(),
                staff_id: "U1".to_owned(),
                shift_date: "2026-12-01".to_owned(),
                start_time: "09:00".to_owned(),
                end_time: "12:00".to_owned(),
            },
            StaffingShift {
                store_id: "ST-01".to_owned(),
                staff_id: "U2".to_owned(),
                shift_date: "2026-12-01".to_owned(),
                start_time: "12:00".to_owned(),
                end_time: "13:00".to_owned(),
            },
        ],
    )
    .expect("touching shift intervals should not count as overlapping");
    assert!(adjacent.iter().all(|row| !row.has_overlap));
}

#[test]
fn staffing_coverage_rejects_overlapping_requirements_and_invalid_ranges() {
    let rules = [
        MonthlyHeadcountRule {
            store_id: "ST-01".to_owned(),
            shift_date: "2026-12-01".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "12:00".to_owned(),
            required_count: 2,
            source_template_id: None,
        },
        MonthlyHeadcountRule {
            store_id: "ST-01".to_owned(),
            shift_date: "2026-12-01".to_owned(),
            start_time: "11:00".to_owned(),
            end_time: "13:00".to_owned(),
            required_count: 1,
            source_template_id: None,
        },
    ];
    assert!(matches!(
        analyze_staffing_coverage(&rules, &[]),
        Err(StaffingCoverageError::OverlappingRequirements)
    ));

    let invalid_shift = StaffingShift {
        store_id: "ST-01".to_owned(),
        staff_id: "U1".to_owned(),
        shift_date: "2026-12-32".to_owned(),
        start_time: "11:00".to_owned(),
        end_time: "25:00".to_owned(),
    };
    assert!(matches!(
        analyze_staffing_coverage(&[], &[invalid_shift]),
        Err(StaffingCoverageError::InvalidInput)
    ));
    let foreign_store_shift = StaffingShift {
        store_id: "ST-02".to_owned(),
        staff_id: "U1".to_owned(),
        shift_date: "2026-12-01".to_owned(),
        start_time: "09:00".to_owned(),
        end_time: "12:00".to_owned(),
    };
    assert!(matches!(
        analyze_staffing_coverage(&rules[..1], &[foreign_store_shift]),
        Err(StaffingCoverageError::InvalidInput)
    ));
}

fn work_span(
    store_id: &str,
    staff_id: &str,
    work_date: &str,
    weekday: i64,
    start_minute: i64,
    end_minute: i64,
) -> HistoricalWorkSpan {
    HistoricalWorkSpan {
        store_id: store_id.to_owned(),
        staff_id: staff_id.to_owned(),
        work_date: work_date.to_owned(),
        weekday,
        start_minute,
        end_minute,
    }
}

#[test]
fn historical_headcount_estimates_median_and_merges_contiguous_slots() {
    // Arrange
    let spans = vec![
        // 2026-10-05 (Mon=1): 09-12 -> 2 (with duplicate overlapping span for U1), 12-17 -> 3
        work_span("ST-01", "U1", "2026-10-05", 1, 540, 1020),
        work_span("ST-01", "U1", "2026-10-05", 1, 540, 600),
        work_span("ST-01", "U2", "2026-10-05", 1, 540, 1020),
        work_span("ST-01", "U3", "2026-10-05", 1, 720, 1020),
        // 2026-10-12 (Mon=1): 09-12 -> 2, 12-17 -> 3
        work_span("ST-01", "U1", "2026-10-12", 1, 540, 1020),
        work_span("ST-01", "U2", "2026-10-12", 1, 540, 1020),
        work_span("ST-01", "U3", "2026-10-12", 1, 720, 1020),
        // 2026-10-19 (Mon=1): 09-12 -> 3, 12-17 -> 3
        work_span("ST-01", "U1", "2026-10-19", 1, 540, 1020),
        work_span("ST-01", "U2", "2026-10-19", 1, 540, 1020),
        work_span("ST-01", "U3", "2026-10-19", 1, 540, 1020),
        // 2026-10-26 (Mon=1): 09-12 -> 2, 12-17 -> 4
        work_span("ST-01", "U1", "2026-10-26", 1, 540, 1020),
        work_span("ST-01", "U2", "2026-10-26", 1, 540, 1020),
        work_span("ST-01", "U3", "2026-10-26", 1, 720, 1020),
        work_span("ST-01", "U4", "2026-10-26", 1, 720, 1020),
    ];
    let config = HeadcountEstimationConfig {
        slot_minutes: 30,
        percentile: 50,
        trim_outliers_iqr: false,
    };

    // Act
    let rules = estimate_headcount_rules_from_history("ST-01", &spans, &config)
        .expect("median estimation should succeed");

    // Assert
    assert_eq!(
        rules,
        vec![
            HeadcountRule {
                store_id: "ST-01".to_owned(),
                weekday: 1,
                start_time: "09:00".to_owned(),
                end_time: "12:00".to_owned(),
                required_count: 2,
            },
            HeadcountRule {
                store_id: "ST-01".to_owned(),
                weekday: 1,
                start_time: "12:00".to_owned(),
                end_time: "17:00".to_owned(),
                required_count: 3,
            },
        ]
    );
}

#[test]
fn historical_headcount_trims_iqr_outliers_respects_75th_percentile_and_15min_threshold() {
    // Arrange
    let mut spans = Vec::new();
    let sundays = [
        "2026-10-04",
        "2026-10-11",
        "2026-10-18",
        "2026-10-25",
        "2026-11-01",
    ];
    for (idx, date) in sundays.iter().enumerate() {
        let count = if idx == 2 { 10 } else { 2 };
        for n in 0..count {
            spans.push(work_span(
                "ST-01",
                &format!("U{n}"),
                date,
                0,
                1320, // 22:00
                1440, // 24:00 -> must cap at "23:59"
            ));
        }
    }
    // Partial overlap boundary on 15-min slot: threshold is (15+1)/2 = 8 minutes.
    // 09:07-09:23 (547..563) overlaps [09:00,09:15) by 8m and [09:15,09:30) by 8m -> counted in both.
    // 09:08-09:20 (548..560) overlaps [09:00,09:15) by 7m and [09:15,09:30) by 5m -> counted in neither.
    spans.push(work_span("ST-01", "P1", "2026-10-06", 2, 547, 563));
    spans.push(work_span("ST-01", "P2", "2026-10-06", 2, 548, 560));

    let trimmed_config = HeadcountEstimationConfig {
        slot_minutes: 15,
        percentile: 75,
        trim_outliers_iqr: true,
    };

    // Act
    let rules = estimate_headcount_rules_from_history("ST-01", &spans, &trimmed_config)
        .expect("trimmed 75th estimation should succeed");

    // Assert
    assert_eq!(
        rules,
        vec![
            HeadcountRule {
                store_id: "ST-01".to_owned(),
                weekday: 0,
                start_time: "22:00".to_owned(),
                end_time: "23:59".to_owned(),
                required_count: 2,
            },
            HeadcountRule {
                store_id: "ST-01".to_owned(),
                weekday: 2,
                start_time: "09:00".to_owned(),
                end_time: "09:30".to_owned(),
                required_count: 1,
            },
        ]
    );
}

#[test]
fn historical_headcount_handles_empty_and_rejects_invalid_inputs() {
    // Arrange
    let valid_config = HeadcountEstimationConfig {
        slot_minutes: 30,
        percentile: 50,
        trim_outliers_iqr: true,
    };
    let empty_result = estimate_headcount_rules_from_history("ST-01", &[], &valid_config);

    let invalid_cases = vec![
        (" ", vec![], valid_config.clone(), "blank store_id"),
        (
            "ST-01",
            vec![],
            HeadcountEstimationConfig {
                slot_minutes: 10,
                percentile: 50,
                trim_outliers_iqr: false,
            },
            "invalid slot_minutes",
        ),
        (
            "ST-01",
            vec![],
            HeadcountEstimationConfig {
                slot_minutes: 30,
                percentile: 0,
                trim_outliers_iqr: false,
            },
            "percentile 0",
        ),
        (
            "ST-01",
            vec![],
            HeadcountEstimationConfig {
                slot_minutes: 30,
                percentile: 101,
                trim_outliers_iqr: false,
            },
            "percentile 101",
        ),
        (
            "ST-01",
            vec![work_span("ST-02", "U1", "2026-10-05", 1, 540, 600)],
            valid_config.clone(),
            "foreign store_id",
        ),
        (
            "ST-01",
            vec![work_span("ST-01", "U1", "2026-10-05", 2, 540, 600)],
            valid_config.clone(),
            "mismatched weekday",
        ),
        (
            "ST-01",
            vec![work_span("ST-01", "U1", "2026-10-05", 1, 600, 600)],
            valid_config.clone(),
            "non-positive minute span",
        ),
        (
            "ST-01",
            vec![work_span("ST-01", "U1", "2026-10-05", 1, 540, 1441)],
            valid_config,
            "end_minute > 1440",
        ),
    ];

    // Act & Assert
    assert_eq!(empty_result, Ok(Vec::new()));
    for (store_id, spans, config, label) in invalid_cases {
        let result = estimate_headcount_rules_from_history(store_id, &spans, &config);
        assert!(
            matches!(result, Err(HistoricalAnalysisError::InvalidInput(_))),
            "expected InvalidInput for case '{label}', got {result:?}"
        );
    }
}

#[test]
fn discover_shift_time_bands_clusters_three_and_two_shift_patterns() {
    // Arrange
    let three_band_spans = vec![
        // Early ~09:00-14:00 (including break-split for U1 on 10-05)
        work_span("ST-01", "U1", "2026-10-05", 1, 540, 720),
        work_span("ST-01", "U1", "2026-10-05", 1, 750, 840),
        work_span("ST-01", "U2", "2026-10-05", 1, 540, 840),
        work_span("ST-01", "U1", "2026-10-06", 2, 550, 845), // quantizes to 09:00-14:00
        // Mid ~13:00-18:00
        work_span("ST-01", "U3", "2026-10-05", 1, 780, 1080),
        work_span("ST-01", "U3", "2026-10-06", 2, 785, 1080),
        // Late ~17:00-22:00
        work_span("ST-01", "U4", "2026-10-05", 1, 1020, 1320),
        work_span("ST-01", "U4", "2026-10-06", 2, 1020, 1315),
    ];
    let two_band_spans = vec![
        work_span("ST-01", "U1", "2026-10-05", 1, 480, 960),
        work_span("ST-01", "U2", "2026-10-05", 1, 960, 1440),
    ];

    // Act
    let three_bands =
        discover_shift_time_bands(&three_band_spans, 3).expect("3-band discovery should succeed");
    let two_bands =
        discover_shift_time_bands(&two_band_spans, 3).expect("2-band discovery should succeed");
    let empty_bands = discover_shift_time_bands(&[], 3).expect("empty should return empty");

    // Assert
    assert_eq!(
        three_bands,
        vec![
            ShiftTimeBand {
                band_id: "band_1".to_owned(),
                label: "早番".to_owned(),
                start_time: "09:00".to_owned(),
                end_time: "14:00".to_owned(),
            },
            ShiftTimeBand {
                band_id: "band_2".to_owned(),
                label: "中番".to_owned(),
                start_time: "13:00".to_owned(),
                end_time: "18:00".to_owned(),
            },
            ShiftTimeBand {
                band_id: "band_3".to_owned(),
                label: "遅番".to_owned(),
                start_time: "17:00".to_owned(),
                end_time: "22:00".to_owned(),
            },
        ]
    );
    assert_eq!(
        two_bands,
        vec![
            ShiftTimeBand {
                band_id: "band_1".to_owned(),
                label: "早番".to_owned(),
                start_time: "08:00".to_owned(),
                end_time: "16:00".to_owned(),
            },
            ShiftTimeBand {
                band_id: "band_2".to_owned(),
                label: "遅番".to_owned(),
                start_time: "16:00".to_owned(),
                end_time: "24:00".to_owned(),
            },
        ]
    );
    assert!(empty_bands.is_empty());

    for invalid_max in [0usize, 9usize] {
        let res = discover_shift_time_bands(&two_band_spans, invalid_max);
        assert!(matches!(res, Err(HistoricalAnalysisError::InvalidInput(_))));
    }
}

#[test]
fn time_band_fairness_distinguishes_discretionary_skew_from_fixed_requests() {
    // Arrange
    let staff = vec![
        ShiftDeviationStaff {
            staff_id: "U1".to_owned(),
            staff_name: "Skewed All-Day".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U2".to_owned(),
            staff_name: "Balanced All-Day".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U3".to_owned(),
            staff_name: "Fixed Morning".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U4".to_owned(),
            staff_name: "Other Slot".to_owned(),
        },
    ];
    let bands = vec![
        ShiftTimeBand {
            band_id: "early".to_owned(),
            label: "早番".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "14:00".to_owned(),
        },
        ShiftTimeBand {
            band_id: "late".to_owned(),
            label: "遅番".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "22:00".to_owned(),
        },
    ];
    let dates = [
        ("2026-10-03", 6), // Sat
        ("2026-10-04", 0), // Sun
        ("2026-10-05", 1), // Mon
        ("2026-10-06", 2), // Tue
    ];
    let mut spans = Vec::new();
    let mut requests = Vec::new();
    for (idx, (date, wd)) in dates.iter().enumerate() {
        // U1: all-day request, always early -> skew 1.0
        requests.push(CandidateRequestInterval {
            staff_id: "U1".to_owned(),
            request_date: (*date).to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "22:00".to_owned(),
            preferred_store_id: None,
        });
        spans.push(work_span("ST-01", "U1", date, *wd, 540, 840));

        // U2: all-day request, 2 early + 2 late -> skew 0.5
        requests.push(CandidateRequestInterval {
            staff_id: "U2".to_owned(),
            request_date: (*date).to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "22:00".to_owned(),
            preferred_store_id: Some("ST-01".to_owned()),
        });
        if idx < 2 {
            spans.push(work_span("ST-01", "U2", date, *wd, 540, 840));
        } else {
            spans.push(work_span("ST-01", "U2", date, *wd, 1020, 1320));
        }

        // U3: fixed early request only + one ST-02-only full day (must be ignored for ST-01)
        requests.push(CandidateRequestInterval {
            staff_id: "U3".to_owned(),
            request_date: (*date).to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "14:00".to_owned(),
            preferred_store_id: None,
        });
        if idx == 0 {
            requests.push(CandidateRequestInterval {
                staff_id: "U3".to_owned(),
                request_date: (*date).to_owned(),
                start_time: "17:00".to_owned(),
                end_time: "22:00".to_owned(),
                preferred_store_id: Some("ST-02".to_owned()),
            });
        }
        spans.push(work_span("ST-01", "U3", date, *wd, 540, 840));
    }
    // U4: non-matching gap shift 14:00-16:00 -> "other"
    spans.push(work_span("ST-01", "U4", "2026-10-05", 1, 840, 960));

    // Act
    let report = evaluate_staff_time_band_fairness("ST-01", &staff, &bands, &spans, &requests)
        .expect("fairness evaluation should succeed");

    // Assert
    assert_eq!(report.len(), 4);
    assert_eq!(report[0].staff_id, "U1");
    assert_eq!(report[0].total_shifts, 4);
    assert_eq!(report[0].weekend_shifts, 2);
    assert_eq!(report[0].band_counts.get("early"), Some(&4));
    assert_eq!(report[0].band_counts.get("late"), Some(&0));
    assert!(!report[0].band_counts.contains_key("other"));
    assert_eq!(report[0].discretionary_days, 4);
    assert_eq!(report[0].discretionary_skew_ratio, Some(1.0));

    assert_eq!(report[1].staff_id, "U2");
    assert_eq!(report[1].band_counts.get("early"), Some(&2));
    assert_eq!(report[1].band_counts.get("late"), Some(&2));
    assert_eq!(report[1].discretionary_days, 4);
    assert_eq!(report[1].discretionary_skew_ratio, Some(0.5));

    assert_eq!(report[2].staff_id, "U3");
    assert_eq!(report[2].discretionary_days, 0);
    assert_eq!(report[2].discretionary_skew_ratio, None);

    assert_eq!(report[3].staff_id, "U4");
    assert_eq!(report[3].band_counts.get("other"), Some(&1));

    // Overlapping bands are allowed and unknown staff in spans is rejected
    let overlapping_bands = vec![
        ShiftTimeBand {
            band_id: "b1".to_owned(),
            label: "早番".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "15:00".to_owned(),
        },
        ShiftTimeBand {
            band_id: "b2".to_owned(),
            label: "遅番".to_owned(),
            start_time: "12:00".to_owned(),
            end_time: "18:00".to_owned(),
        },
    ];
    let overlap_res = evaluate_staff_time_band_fairness(
        "ST-01",
        &staff[..1],
        &overlapping_bands,
        &[work_span("ST-01", "U1", "2026-10-05", 1, 750, 1080)],
        &[],
    )
    .expect("overlapping bands should be permitted");
    assert_eq!(overlap_res[0].band_counts.get("b2"), Some(&1));

    let unknown_res = evaluate_staff_time_band_fairness(
        "ST-01",
        &staff[..1],
        &bands,
        &[work_span("ST-01", "UNKNOWN", "2026-10-05", 1, 540, 840)],
        &[],
    );
    assert!(matches!(
        unknown_res,
        Err(HistoricalAnalysisError::InvalidInput(_))
    ));
}

#[test]
fn snapshot_report_evaluates_day_hour_fulfillment_spread_wages_and_hints() {
    // Arrange
    let staff = vec![
        ShiftDeviationStaff {
            staff_id: "U1".to_owned(),
            staff_name: "Staff 1".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U2".to_owned(),
            staff_name: "Staff 2".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U3".to_owned(),
            staff_name: "Staff 3".to_owned(),
        },
    ];
    let bands = vec![
        ShiftTimeBand {
            band_id: "early".to_owned(),
            label: "早番".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "15:00".to_owned(),
        },
        ShiftTimeBand {
            band_id: "late".to_owned(),
            label: "遅番".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "22:00".to_owned(),
        },
    ];
    let requirements = vec![MonthlyHeadcountRule {
        store_id: "ST-01".to_owned(),
        shift_date: "2026-11-05".to_owned(),
        start_time: "09:00".to_owned(),
        end_time: "15:00".to_owned(),
        required_count: 2,
        source_template_id: None,
    }];
    let requests = vec![
        // U1: 11-01 fixed morning only (no swap allowed), 11-02 all-day (swap allowed)
        CandidateRequestInterval {
            staff_id: "U1".to_owned(),
            request_date: "2026-11-01".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "15:00".to_owned(),
            preferred_store_id: None,
        },
        CandidateRequestInterval {
            staff_id: "U1".to_owned(),
            request_date: "2026-11-02".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "22:00".to_owned(),
            preferred_store_id: None,
        },
        // U2: 11-01 and 11-02 all-day (overlapping intervals on 11-01 must merge to 13h)
        CandidateRequestInterval {
            staff_id: "U2".to_owned(),
            request_date: "2026-11-01".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "15:00".to_owned(),
            preferred_store_id: None,
        },
        CandidateRequestInterval {
            staff_id: "U2".to_owned(),
            request_date: "2026-11-01".to_owned(),
            start_time: "12:00".to_owned(),
            end_time: "22:00".to_owned(),
            preferred_store_id: None,
        },
        CandidateRequestInterval {
            staff_id: "U2".to_owned(),
            request_date: "2026-11-02".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "22:00".to_owned(),
            preferred_store_id: None,
        },
        // U3: requested 11-03 (Tue), assigned 11-04 (Wed) -> 0% match + unrequested day;
        // also requested 11-05 08:00-16:00 so U3 is a shortage hint candidate for 11-05 09:00-15:00
        CandidateRequestInterval {
            staff_id: "U3".to_owned(),
            request_date: "2026-11-03".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "15:00".to_owned(),
            preferred_store_id: None,
        },
        CandidateRequestInterval {
            staff_id: "U3".to_owned(),
            request_date: "2026-11-05".to_owned(),
            start_time: "08:00".to_owned(),
            end_time: "16:00".to_owned(),
            preferred_store_id: None,
        },
    ];
    let previous_tail = vec![
        StaffingShift {
            store_id: "ST-02".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-10-29".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "13:00".to_owned(),
        },
        StaffingShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-10-30".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "13:00".to_owned(),
        },
        StaffingShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-10-31".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "13:00".to_owned(),
        },
    ];
    let proposed = vec![
        // U1: 11-01 (Sun), 11-02 (Mon) -> 5 consecutive days with 10-29..10-31; both 09:00-15:00 (6h, 0m break)
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-01".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "15:00".to_owned(),
        },
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-02".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "15:00".to_owned(),
        },
        // U1 also covers 11-05 09:00-15:00 (6h) -> makes 11-05 shortage=1 (requires 2)
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-05".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "15:00".to_owned(),
        },
        // U2: 11-01 (Sun) 17:00-22:00 (5h, 0m break), 11-02 (Mon) 17:00-22:00 (5h, 0m break)
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U2".to_owned(),
            shift_date: "2026-11-01".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "22:00".to_owned(),
        },
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U2".to_owned(),
            shift_date: "2026-11-02".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "22:00".to_owned(),
        },
        // U3: 11-04 (Wed) 14:00-23:00 (9h bound -> 60m auto break -> 8.0h worked, 60m night) -> wrong day!
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U3".to_owned(),
            shift_date: "2026-11-04".to_owned(),
            start_time: "14:00".to_owned(),
            end_time: "23:00".to_owned(),
        },
    ];
    let wages = vec![
        EffectiveWageSpan {
            staff_id: "U1".to_owned(),
            effective_from: "2026-01-01".to_owned(),
            effective_to: None,
            hourly_wage: 1200.0,
        },
        EffectiveWageSpan {
            staff_id: "U2".to_owned(),
            effective_from: "2026-01-01".to_owned(),
            effective_to: None,
            hourly_wage: 1200.0,
        },
        EffectiveWageSpan {
            staff_id: "U3".to_owned(),
            effective_from: "2026-01-01".to_owned(),
            effective_to: None,
            hourly_wage: 1200.0,
        },
    ];
    let settings = PayrollSettings {
        auto_break_enabled: AutoBreakSetting::Boolean(true),
        ..PayrollSettings::default()
    };

    // Act
    let report = evaluate_shift_plan_snapshot(
        "ST-01",
        "2026-11",
        &staff,
        &bands,
        &requirements,
        &requests,
        &previous_tail,
        &proposed,
        &wages,
        &settings,
    )
    .expect("snapshot evaluation should succeed");

    // Assert
    // U1 worked: 6+6+6 = 18h (pay: 3 * 7200 = 21600)
    // U2 worked: 5+5 = 10h (pay: 2 * 6000 = 12000)
    // U3 worked: 8h (9h bound - 1h break, 1h night) (pay: 480*20 + 60*20*0.25 = 9900)
    // Total yen = 21600 + 12000 + 9900 = 43500
    assert_eq!(report.total_shifts, 6);
    assert_eq!(report.total_bound_hours, 37.0);
    assert_eq!(report.total_worked_hours, 36.0);
    assert_eq!(report.estimated_labor_cost_yen, Some(43500));
    assert!(report.missing_wage_staff_ids.is_empty());

    // U1: 5 consecutive days (10-29..11-02), worked 18h
    assert_eq!(report.staff_metrics[0].max_consecutive_work_days, 5);
    assert_eq!(report.staff_metrics[0].assigned_worked_hours, 18.0);
    // U2: requested 11-01 (09-22 = 13h) + 11-02 (09-22 = 13h) = 26h; matched 10h
    assert_eq!(report.staff_metrics[1].requested_hours, 26.0);
    assert_eq!(report.staff_metrics[1].matched_request_hours, 10.0);
    // U3: requested 11-03 & 11-05 (14h), assigned 11-04 (wrong day) -> 0h matched, 1 unrequested day
    assert_eq!(report.staff_metrics[2].matched_request_hours, 0.0);
    assert_eq!(report.staff_metrics[2].unrequested_assigned_days, 1);
    assert_eq!(report.staff_metrics[2].hour_fulfillment_rate, Some(0.0));
    assert_eq!(report.staff_metrics[2].day_fulfillment_rate, Some(0.0));

    // Spread of worked hours [18.0, 10.0, 8.0]: min=8.0, max=18.0, spread=10.0, mean=12.0, std=4.3
    assert_eq!(report.assigned_hours_spread.min, 8.0);
    assert_eq!(report.assigned_hours_spread.max, 18.0);
    assert_eq!(report.assigned_hours_spread.spread, 10.0);
    assert_eq!(report.assigned_hours_spread.mean, 12.0);
    assert_eq!(report.assigned_hours_spread.std_dev, 4.3);

    // Shortage & swap hints + coverage / satisfaction badge
    assert_eq!(report.coverage_shortage_intervals, 1);
    assert_eq!(report.coverage_shortage_hours, 6.0);
    assert_eq!(report.coverage_rate_percent, Some(50));
    assert_eq!(report.unfilled_slot_count, 1);
    assert_eq!(report.short_interval_count, 0);
    assert_eq!(report.satisfaction_score, 57);
    assert_eq!(
        report.reason_tags,
        vec![
            "⚠️希望消化率にばらつきあり".to_owned(),
            "⚠️5連勤以上あり".to_owned(),
        ]
    );
    assert_eq!(
        report.summary_badge,
        "🏢 店舗充足度: 50% (未充足 1枠) ｜ 😊 スタッフ納得度: 57点 (⚠️希望消化率にばらつきあり・⚠️5連勤以上あり)"
    );
    assert_eq!(
        report.shortage_hints,
        vec![ShortageHotspotHint {
            shift_date: "2026-11-05".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "15:00".to_owned(),
            shortage_count: 1,
            available_requesting_staff_ids: vec!["U3".to_owned()],
        }]
    );
    // Only 11-02 allows swapping because on 11-01 U1 only requested 09:00-15:00
    assert_eq!(
        report.fairness_swap_hints,
        vec![FairnessSwapHint {
            shift_date: "2026-11-02".to_owned(),
            staff_a_id: "U1".to_owned(),
            staff_a_band_id: "early".to_owned(),
            staff_b_id: "U2".to_owned(),
            staff_b_band_id: "late".to_owned(),
        }]
    );

    // Missing wage produces None cost and populates missing_wage_staff_ids
    let missing_wage_report = evaluate_shift_plan_snapshot(
        "ST-01",
        "2026-11",
        &staff,
        &bands,
        &requirements,
        &requests,
        &previous_tail,
        &proposed,
        &wages[..2],
        &settings,
    )
    .expect("missing wage should still produce snapshot without yen cost");
    assert_eq!(missing_wage_report.estimated_labor_cost_yen, None);
    assert_eq!(
        missing_wage_report.missing_wage_staff_ids,
        vec!["U3".to_owned()]
    );
}

#[test]
fn snapshot_report_handles_zero_requests_and_rejects_invalid_inputs() {
    // Arrange
    let staff = vec![ShiftDeviationStaff {
        staff_id: "U1".to_owned(),
        staff_name: "No Request".to_owned(),
    }];
    let settings = PayrollSettings::default();

    // Act
    let empty_req = evaluate_shift_plan_snapshot(
        "ST-01",
        "2026-11",
        &staff,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[],
        &settings,
    )
    .expect("empty month with no requests should succeed");
    let bad_prev_tail = evaluate_shift_plan_snapshot(
        "ST-01",
        "2026-11",
        &staff,
        &[],
        &[],
        &[],
        &[StaffingShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-01".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "12:00".to_owned(),
        }],
        &[],
        &[],
        &settings,
    );
    let overlapping_wages = evaluate_shift_plan_snapshot(
        "ST-01",
        "2026-11",
        &staff,
        &[],
        &[],
        &[],
        &[],
        &[],
        &[
            EffectiveWageSpan {
                staff_id: "U1".to_owned(),
                effective_from: "2026-01-01".to_owned(),
                effective_to: Some("2026-12-31".to_owned()),
                hourly_wage: 1100.0,
            },
            EffectiveWageSpan {
                staff_id: "U1".to_owned(),
                effective_from: "2026-06-01".to_owned(),
                effective_to: None,
                hourly_wage: 1200.0,
            },
        ],
        &settings,
    );

    // Assert
    assert_eq!(empty_req.overall_day_fulfillment_rate, None);
    assert_eq!(empty_req.overall_hour_fulfillment_rate, None);
    assert_eq!(empty_req.fulfillment_rate_spread, None);
    assert_eq!(empty_req.staff_metrics[0].day_fulfillment_rate, None);
    assert_eq!(empty_req.staff_metrics[0].hour_fulfillment_rate, None);
    assert_eq!(empty_req.estimated_labor_cost_yen, Some(0));
    assert_eq!(empty_req.coverage_rate_percent, None);
    assert_eq!(empty_req.satisfaction_score, 100);
    assert_eq!(empty_req.reason_tags, vec!["シフト未配置".to_owned()]);
    assert!(matches!(
        bad_prev_tail,
        Err(HistoricalAnalysisError::InvalidInput(_))
    ));
    assert!(matches!(
        overlapping_wages,
        Err(HistoricalAnalysisError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn load_store_historical_work_spans_loads_confirmed_attendance_and_blended() {
    // Arrange
    let (pool, path) = test_database().await;
    seed_stores(&pool).await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'Staff 1', 'staff', 'active', '2026-01-01'), ('U2', 'Staff 2', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("staff should be inserted");

    // Confirmed shifts:
    // U1 2026-10-01 09:00-17:00 in ST-01
    // U2 2026-10-01 22:00-02:00 overnight in ST-01 (splits into 10-01 22:00-24:00 & 10-02 00:00-02:00)
    // U2 2026-10-02 10:00-15:00 cancelled in ST-01 (must be ignored)
    // U2 2026-10-01 09:00-12:00 in ST-02 (store isolation)
    sqlx::query(
        "INSERT INTO confirmed_shifts (shift_id, store_id, staff_id, shift_date, start_time, end_time, status) VALUES ('SH-1', 'ST-01', 'U1', '2026-10-01', '09:00', '17:00', 'confirmed'), ('SH-2', 'ST-01', 'U2', '2026-10-01', '22:00', '02:00', 'confirmed'), ('SH-3', 'ST-01', 'U2', '2026-10-02', '10:00', '15:00', 'cancelled'), ('SH-4', 'ST-02', 'U2', '2026-10-01', '09:00', '12:00', 'confirmed')",
    )
    .execute(&pool)
    .await
    .expect("confirmed_shifts should be inserted");

    // Attendance in Asia/Tokyo (UTC+9):
    // 2026-10-01 09:00 JST = 2026-10-01T00:00:00Z = 1790812800? Wait: let's compute with chrono in test!
    let tz: chrono_tz::Tz = "Asia/Tokyo".parse().unwrap();
    use chrono::TimeZone;
    let ts = |y: i32, m: u32, d: u32, h: u32, min: u32| -> i64 {
        tz.with_ymd_and_hms(y, m, d, h, min, 0)
            .single()
            .unwrap()
            .timestamp()
    };
    // Row 1: U1 10-01 09:00-17:00 with break interval 12:00-13:00
    let a1_id: i64 = sqlx::query_scalar(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at) VALUES ('U1', 'ST-01', '2026-10-01', ?, 1, ?) RETURNING attendance_id",
    )
    .bind(ts(2026, 10, 1, 9, 0))
    .bind(ts(2026, 10, 1, 17, 0))
    .fetch_one(&pool)
    .await
    .expect("attendance row 1 should be inserted");
    sqlx::query(
        "INSERT INTO attendance_break_intervals (attendance_id, ordinal, start_at, end_at) VALUES (?, 0, ?, ?)",
    )
    .bind(a1_id)
    .bind(ts(2026, 10, 1, 12, 0))
    .bind(ts(2026, 10, 1, 13, 0))
    .execute(&pool)
    .await
    .expect("break interval should be inserted");

    // Row 2: U2 10-03 10:00-15:00 with break_minutes = 30 -> 10:00-14:30 (600..870)
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used, clock_out_at, break_minutes) VALUES ('U2', 'ST-01', '2026-10-03', ?, 0, ?, 30)",
    )
    .bind(ts(2026, 10, 3, 10, 0))
    .bind(ts(2026, 10, 3, 15, 0))
    .execute(&pool)
    .await
    .expect("attendance row 2 should be inserted");

    // Row 3: U2 10-04 open attendance (clock_out_at IS NULL) -> ignored
    sqlx::query(
        "INSERT INTO attendance (staff_id, store_id, local_date, clock_in_at, clock_in_qr_used) VALUES ('U2', 'ST-01', '2026-10-04', ?, 0)",
    )
    .bind(ts(2026, 10, 4, 9, 0))
    .execute(&pool)
    .await
    .expect("attendance row 3 should be inserted");

    // Act
    let confirmed = load_store_historical_work_spans(
        &pool,
        "ST-01",
        "2026-10-01",
        "2026-10-04",
        HistoricalSourceKind::ConfirmedShifts,
    )
    .await
    .expect("confirmed spans should load");
    let attendance = load_store_historical_work_spans(
        &pool,
        "ST-01",
        "2026-10-01",
        "2026-10-04",
        HistoricalSourceKind::Attendance,
    )
    .await
    .expect("attendance spans should load");
    let blended = load_store_historical_work_spans(
        &pool,
        "ST-01",
        "2026-10-01",
        "2026-10-04",
        HistoricalSourceKind::Blended,
    )
    .await
    .expect("blended spans should load");

    // Assert
    assert_eq!(
        confirmed,
        vec![
            work_span("ST-01", "U1", "2026-10-01", 4, 540, 1020),
            work_span("ST-01", "U2", "2026-10-01", 4, 1320, 1440),
            work_span("ST-01", "U2", "2026-10-02", 5, 0, 120),
        ]
    );
    assert_eq!(
        attendance,
        vec![
            work_span("ST-01", "U1", "2026-10-01", 4, 540, 720),
            work_span("ST-01", "U1", "2026-10-01", 4, 780, 1020),
            work_span("ST-01", "U2", "2026-10-03", 6, 600, 870),
        ]
    );
    // Blended: U1 on 10-01 uses attendance (split by break); U2 on 10-01..02 uses confirmed; U2 on 10-03 uses attendance
    assert_eq!(
        blended,
        vec![
            work_span("ST-01", "U1", "2026-10-01", 4, 540, 720),
            work_span("ST-01", "U1", "2026-10-01", 4, 780, 1020),
            work_span("ST-01", "U2", "2026-10-01", 4, 1320, 1440),
            work_span("ST-01", "U2", "2026-10-02", 5, 0, 120),
            work_span("ST-01", "U2", "2026-10-03", 6, 600, 870),
        ]
    );

    // Error paths: StoreNotFound, InvalidInput, InvalidStoreTimezone
    let missing_store = load_store_historical_work_spans(
        &pool,
        "ST-99",
        "2026-10-01",
        "2026-10-04",
        HistoricalSourceKind::ConfirmedShifts,
    )
    .await;
    assert!(matches!(
        missing_store,
        Err(HistoricalLoadError::StoreNotFound)
    ));

    let reversed_dates = load_store_historical_work_spans(
        &pool,
        "ST-01",
        "2026-10-05",
        "2026-10-01",
        HistoricalSourceKind::ConfirmedShifts,
    )
    .await;
    assert!(matches!(
        reversed_dates,
        Err(HistoricalLoadError::InvalidInput(_))
    ));

    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES ('ST-BAD', 'Bad TZ', 'Mars/Olympus', 'active')",
    )
    .execute(&pool)
    .await
    .expect("bad tz store should be inserted");
    let bad_tz = load_store_historical_work_spans(
        &pool,
        "ST-BAD",
        "2026-10-01",
        "2026-10-04",
        HistoricalSourceKind::ConfirmedShifts,
    )
    .await;
    assert!(matches!(
        bad_tz,
        Err(HistoricalLoadError::InvalidStoreTimezone)
    ));

    remove_test_database(pool, path).await;
}

#[test]
fn snapshot_report_calculates_satisfaction_penalties_short_intervals_and_late_skew() {
    // Arrange
    let staff = vec![
        ShiftDeviationStaff {
            staff_id: "U1".to_owned(),
            staff_name: "Late Skewed".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U2".to_owned(),
            staff_name: "Balanced".to_owned(),
        },
    ];
    let bands = vec![
        ShiftTimeBand {
            band_id: "early".to_owned(),
            label: "早番".to_owned(),
            start_time: "07:00".to_owned(),
            end_time: "12:00".to_owned(),
        },
        ShiftTimeBand {
            band_id: "late".to_owned(),
            label: "遅番".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "23:00".to_owned(),
        },
    ];
    let u1_days = [
        "2026-11-01",
        "2026-11-02",
        "2026-11-03",
        "2026-11-04",
        "2026-11-05",
    ];
    let u2_days = [
        "2026-11-01",
        "2026-11-02",
        "2026-11-03",
        "2026-11-05",
        "2026-11-06",
    ];
    let mut requests = Vec::new();
    for date in u1_days {
        requests.push(CandidateRequestInterval {
            staff_id: "U1".to_owned(),
            request_date: date.to_owned(),
            start_time: "07:00".to_owned(),
            end_time: "23:00".to_owned(),
            preferred_store_id: None,
        });
    }
    for date in u2_days {
        requests.push(CandidateRequestInterval {
            staff_id: "U2".to_owned(),
            request_date: date.to_owned(),
            start_time: "07:00".to_owned(),
            end_time: "23:00".to_owned(),
            preferred_store_id: None,
        });
    }

    // U1: 11-01 late (23:00), 11-02 early (07:00) -> 8h rest (<10h short interval!),
    // 11-03..05 late -> 4/5 late (80% > 75% late skew!) and 5 consecutive days!
    let mut proposed = vec![
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-01".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "23:00".to_owned(),
        },
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-02".to_owned(),
            start_time: "07:00".to_owned(),
            end_time: "12:00".to_owned(),
        },
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-03".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "23:00".to_owned(),
        },
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-04".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "23:00".to_owned(),
        },
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-05".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "23:00".to_owned(),
        },
    ];
    for date in u2_days {
        proposed.push(DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U2".to_owned(),
            shift_date: date.to_owned(),
            start_time: "07:00".to_owned(),
            end_time: "12:00".to_owned(),
        });
    }
    let settings = PayrollSettings::default();

    // Act
    let skewed = evaluate_shift_plan_snapshot(
        "ST-01",
        "2026-11",
        &staff,
        &bands,
        &[],
        &requests,
        &[],
        &proposed,
        &[],
        &settings,
    )
    .expect("skewed snapshot should succeed");

    // Clean balanced case: zero penalties -> 100 pts and positive reason tag
    let clean_proposed = vec![
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U1".to_owned(),
            shift_date: "2026-11-01".to_owned(),
            start_time: "07:00".to_owned(),
            end_time: "12:00".to_owned(),
        },
        DraftLaborShift {
            store_id: "ST-01".to_owned(),
            staff_id: "U2".to_owned(),
            shift_date: "2026-11-01".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "23:00".to_owned(),
        },
    ];
    let clean = evaluate_shift_plan_snapshot(
        "ST-01",
        "2026-11",
        &staff,
        &bands,
        &[],
        &requests[..1],
        &[],
        &clean_proposed,
        &[],
        &settings,
    )
    .expect("clean snapshot should succeed");

    // Assert
    assert_eq!(skewed.coverage_rate_percent, None);
    assert_eq!(skewed.short_interval_count, 1);
    assert_eq!(skewed.staff_metrics[0].short_interval_count, 1);
    assert_eq!(skewed.staff_metrics[1].short_interval_count, 0);
    // 100 - 0(A) - 8(B: U1 4/5 late) - 5(C: 1 short interval) - 5(D: U1 5 consec) = 82
    assert_eq!(skewed.satisfaction_score, 82);
    assert_eq!(
        skewed.reason_tags,
        vec![
            "⚠️終日組に遅番が偏っています".to_owned(),
            "⚠️遅番→早番の短インターバルあり".to_owned(),
            "⚠️5連勤以上あり".to_owned(),
        ]
    );
    assert_eq!(clean.satisfaction_score, 100);
    assert_eq!(
        clean.reason_tags,
        vec!["✨消化率・早遅バランス良好".to_owned()]
    );
}

#[test]
fn optimizer_generates_curated_four_and_all_eight_presets_deterministically() {
    // Arrange
    let staff: Vec<ShiftDeviationStaff> = (1..=6)
        .map(|i| ShiftDeviationStaff {
            staff_id: format!("U{i}"),
            staff_name: format!("Staff {i}"),
        })
        .collect();
    let bands = vec![
        ShiftTimeBand {
            band_id: "early".to_owned(),
            label: "早番".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "14:00".to_owned(),
        },
        ShiftTimeBand {
            band_id: "late".to_owned(),
            label: "遅番".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "22:00".to_owned(),
        },
    ];
    let mut requirements = Vec::new();
    let mut requests = Vec::new();
    for day in 1..=14 {
        let date = format!("2026-11-{day:02}");
        requirements.push(MonthlyHeadcountRule {
            store_id: "ST-01".to_owned(),
            shift_date: date.clone(),
            start_time: "09:00".to_owned(),
            end_time: "14:00".to_owned(),
            required_count: 2,
            source_template_id: None,
        });
        requirements.push(MonthlyHeadcountRule {
            store_id: "ST-01".to_owned(),
            shift_date: date.clone(),
            start_time: "17:00".to_owned(),
            end_time: "22:00".to_owned(),
            required_count: 2,
            source_template_id: None,
        });
        // U1, U2: morning only; U3: evening only; U4, U5, U6: all-day
        for id in ["U1", "U2"] {
            requests.push(CandidateRequestInterval {
                staff_id: id.to_owned(),
                request_date: date.clone(),
                start_time: "09:00".to_owned(),
                end_time: "14:00".to_owned(),
                preferred_store_id: None,
            });
        }
        requests.push(CandidateRequestInterval {
            staff_id: "U3".to_owned(),
            request_date: date.clone(),
            start_time: "17:00".to_owned(),
            end_time: "22:00".to_owned(),
            preferred_store_id: None,
        });
        for id in ["U4", "U5", "U6"] {
            requests.push(CandidateRequestInterval {
                staff_id: id.to_owned(),
                request_date: date.clone(),
                start_time: "09:00".to_owned(),
                end_time: "22:00".to_owned(),
                preferred_store_id: None,
            });
        }
    }
    let input = ShiftPlanGenerationInput {
        store_id: "ST-01".to_owned(),
        store_timezone: "Asia/Tokyo".to_owned(),
        target_month: "2026-11".to_owned(),
        staff,
        time_bands: bands,
        requirements,
        requests,
        previous_tail_shifts: Vec::new(),
        other_store_confirmed_shifts: Vec::new(),
        target_monthly_hours: std::collections::BTreeMap::from([("U4".to_owned(), 40.0)]),
        avoid_pairs: vec![AvoidStaffPair {
            staff_a_id: "U5".to_owned(),
            staff_b_id: "U6".to_owned(),
        }],
        wage_spans: Vec::new(),
        payroll_settings: PayrollSettings::default(),
        presets: Vec::new(),
        seed: 42,
        max_iterations_per_plan: 600,
    };

    // Act
    let curated_a = generate_shift_base_plans(&input).expect("curated 4 generation should succeed");
    let curated_b = generate_shift_base_plans(&input).expect("same seed must reproduce");
    let mut eight_input = input.clone();
    eight_input.presets = ShiftPlanPreset::all().to_vec();
    let eight_plans =
        generate_shift_base_plans(&eight_input).expect("all 8 presets should succeed");

    // Assert
    assert_eq!(curated_a.len(), 4);
    assert_eq!(
        curated_a.iter().map(|p| p.preset).collect::<Vec<_>>(),
        ShiftPlanPreset::curated_four()
    );
    for (left, right) in curated_a.iter().zip(&curated_b) {
        assert_eq!(left.proposed_shifts, right.proposed_shifts);
        assert_eq!(left.snapshot, right.snapshot);
        assert!(!left.is_optimal_guaranteed);
        assert!(left.snapshot.summary_badge.contains("店舗充足度"));
        assert!(
            left.snapshot
                .staff_metrics
                .iter()
                .all(|m| m.unrequested_assigned_days == 0)
        );
    }
    assert_eq!(eight_plans.len(), 8);
    let cov_max = eight_plans
        .iter()
        .find(|p| p.preset == ShiftPlanPreset::CoverageMax)
        .expect("CoverageMax must exist");
    let rest_plan = eight_plans
        .iter()
        .find(|p| p.preset == ShiftPlanPreset::RestAndRotation)
        .expect("RestAndRotation must exist");
    assert!(cov_max.snapshot.coverage_rate_percent >= rest_plan.snapshot.coverage_rate_percent);
}

#[test]
fn optimizer_handles_20_staff_30_days_and_enforces_hard_constraints() {
    // Arrange
    let staff: Vec<ShiftDeviationStaff> = (1..=20)
        .map(|i| ShiftDeviationStaff {
            staff_id: format!("S{i:02}"),
            staff_name: format!("Member {i:02}"),
        })
        .collect();
    let bands = vec![
        ShiftTimeBand {
            band_id: "early".to_owned(),
            label: "早番".to_owned(),
            start_time: "09:00".to_owned(),
            end_time: "14:00".to_owned(),
        },
        ShiftTimeBand {
            band_id: "mid".to_owned(),
            label: "中番".to_owned(),
            start_time: "13:00".to_owned(),
            end_time: "18:00".to_owned(),
        },
        ShiftTimeBand {
            band_id: "late".to_owned(),
            label: "遅番".to_owned(),
            start_time: "17:00".to_owned(),
            end_time: "22:00".to_owned(),
        },
    ];
    let mut requirements = Vec::new();
    let mut requests = Vec::new();
    for day in 1..=30 {
        let date = format!("2026-11-{day:02}");
        requirements.push(MonthlyHeadcountRule {
            store_id: "ST-01".to_owned(),
            shift_date: date.clone(),
            start_time: "09:00".to_owned(),
            end_time: "17:00".to_owned(),
            required_count: 3,
            source_template_id: None,
        });
        requirements.push(MonthlyHeadcountRule {
            store_id: "ST-01".to_owned(),
            shift_date: date.clone(),
            start_time: "17:00".to_owned(),
            end_time: "22:00".to_owned(),
            required_count: 2,
            source_template_id: None,
        });
        for i in 1..=20 {
            if (day + i) % 5 == 0 {
                continue; // regular off days
            }
            let preferred_store_id = if i == 1 && day == 10 {
                Some("ST-02".to_owned()) // must NEVER be placed in ST-01 on 11-10
            } else {
                None
            };
            let (st, et) = match i % 3 {
                0 => ("09:00", "15:00"),
                1 => ("09:00", "22:00"),
                _ => ("16:00", "22:00"),
            };
            requests.push(CandidateRequestInterval {
                staff_id: format!("S{i:02}"),
                request_date: date.clone(),
                start_time: st.to_owned(),
                end_time: et.to_owned(),
                preferred_store_id,
            });
        }
    }
    let other_store = vec![
        // S02 works ST-02 on 11-05 12:00-18:00 -> cannot be assigned overlapping time in ST-01
        StaffingShift {
            store_id: "ST-02".to_owned(),
            staff_id: "S02".to_owned(),
            shift_date: "2026-11-05".to_owned(),
            start_time: "12:00".to_owned(),
            end_time: "18:00".to_owned(),
        },
        // S04 works ST-02 overnight 11-02 22:00-02:00 -> overlaps morning on 11-03? (until 02:00), and overlaps 11-02 17:00-22:00? no, 17-22 touches 22:00; 11-02 20:00-23:00 overlaps!
        StaffingShift {
            store_id: "ST-02".to_owned(),
            staff_id: "S04".to_owned(),
            shift_date: "2026-11-02".to_owned(),
            start_time: "20:00".to_owned(),
            end_time: "02:00".to_owned(),
        },
    ];
    let input = ShiftPlanGenerationInput {
        store_id: "ST-01".to_owned(),
        store_timezone: "Asia/Tokyo".to_owned(),
        target_month: "2026-11".to_owned(),
        staff,
        time_bands: bands,
        requirements,
        requests,
        previous_tail_shifts: Vec::new(),
        other_store_confirmed_shifts: other_store,
        target_monthly_hours: std::collections::BTreeMap::new(),
        avoid_pairs: Vec::new(),
        wage_spans: Vec::new(),
        payroll_settings: PayrollSettings::default(),
        presets: Vec::new(),
        seed: 7,
        max_iterations_per_plan: 1500,
    };

    // Act
    let plans = generate_shift_base_plans(&input).expect("20x30 optimization should succeed");

    // Assert
    assert_eq!(plans.len(), 4);
    for plan in &plans {
        assert!(!plan.proposed_shifts.is_empty());
        assert!(plan.elapsed_ms < 5000);
        // Hard constraint 1: zero unrequested shifts & S01 never placed on 2026-11-10 (ST-02 only)
        assert!(
            plan.snapshot
                .staff_metrics
                .iter()
                .all(|m| m.unrequested_assigned_days == 0)
        );
        assert!(
            !plan
                .proposed_shifts
                .iter()
                .any(|s| s.staff_id == "S01" && s.shift_date == "2026-11-10")
        );
        // Hard constraint 2: S02 on 11-05 must not overlap 12:00-18:00
        for s in plan
            .proposed_shifts
            .iter()
            .filter(|s| s.staff_id == "S02" && s.shift_date == "2026-11-05")
        {
            assert!(s.end_time.as_str() <= "12:00" || s.start_time.as_str() >= "18:00");
        }
        // Hard constraint 3: S04 on 11-02 must end at or before 20:00
        for s in plan
            .proposed_shifts
            .iter()
            .filter(|s| s.staff_id == "S04" && s.shift_date == "2026-11-02")
        {
            assert!(s.end_time.as_str() <= "20:00");
        }
    }

    // Invalid inputs
    let mut bad_tz = input.clone();
    bad_tz.store_timezone = "Mars/Olympus".to_owned();
    assert!(matches!(
        generate_shift_base_plans(&bad_tz),
        Err(HistoricalAnalysisError::InvalidInput(_))
    ));

    let mut too_many = input;
    too_many.staff = (1..=201)
        .map(|i| ShiftDeviationStaff {
            staff_id: format!("X{i}"),
            staff_name: format!("Extra {i}"),
        })
        .collect();
    assert!(matches!(
        generate_shift_base_plans(&too_many),
        Err(HistoricalAnalysisError::InvalidInput(_))
    ));
}

#[sqlx::test]
async fn shift_plan_drafts_crud_and_persistence(pool: SqlitePool) {
    let store_id = "STR_TEST_DRAFT";
    sqlx::query(
        "INSERT INTO stores (store_id, name, timezone, status) VALUES (?, 'Draft Store', 'Asia/Tokyo', 'active')",
    )
    .bind(store_id)
    .execute(&pool)
    .await
    .unwrap();

    let shifts = vec![StaffingShift {
        store_id: store_id.to_owned(),
        staff_id: "STF_1".to_owned(),
        shift_date: "2026-12-01".to_owned(),
        start_time: "09:00".to_owned(),
        end_time: "15:00".to_owned(),
    }];
    let reason_tags = vec!["✨消化率均等".to_owned(), "店舗穴埋め".to_owned()];

    let draft_input = pallog::scheduling::SaveShiftPlanDraftInput {
        store_id,
        target_month: "2026-12",
        preset_key: "standard_balanced",
        plan_name: "バランス標準",
        coverage_rate_percent: 92,
        unfilled_slot_count: 2,
        satisfaction_score: 88,
        short_interval_count: 0,
        reason_tags: &reason_tags,
        summary_badge: "🏢 店舗充足: 92% | 😊 スタッフ納得度: 88点",
        shifts: &shifts,
    };

    let saved = save_shift_plan_draft(&pool, &draft_input)
        .await
        .expect("save draft should succeed");

    assert_eq!(saved.store_id, store_id);
    assert_eq!(saved.preset_key, "standard_balanced");
    assert_eq!(saved.coverage_rate_percent, 92);
    assert_eq!(saved.satisfaction_score, 88);
    assert_eq!(saved.shifts.len(), 1);
    assert_eq!(saved.reason_tags, reason_tags);

    let fetched = get_shift_plan_draft(&pool, store_id, "2026-12", "standard_balanced")
        .await
        .expect("get draft should succeed")
        .expect("draft should exist");
    assert_eq!(fetched.id, saved.id);
    assert_eq!(fetched.plan_name, "バランス標準");

    let list = list_shift_plan_drafts(&pool, store_id, "2026-12")
        .await
        .expect("list drafts should succeed");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, saved.id);
}

#[test]
fn multi_store_joint_optimizer_prevents_double_booking_and_balances_stores() {
    use pallog::scheduling::{
        MultiStoreShiftPlanInput, StoreOptimizationSpec, generate_multi_store_shift_plans,
    };
    let staff = vec![
        ShiftDeviationStaff {
            staff_id: "U1".to_owned(),
            staff_name: "Multi A".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U2".to_owned(),
            staff_name: "Multi B".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U3".to_owned(),
            staff_name: "Store1 Only".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U4".to_owned(),
            staff_name: "Store2 Only".to_owned(),
        },
    ];
    let bands = vec![
        ShiftTimeBand {
            band_id: "early".to_owned(),
            label: "早番".to_owned(),
            start_time: "08:00".to_owned(),
            end_time: "14:00".to_owned(),
        },
        ShiftTimeBand {
            band_id: "late".to_owned(),
            label: "遅番".to_owned(),
            start_time: "14:00".to_owned(),
            end_time: "20:00".to_owned(),
        },
    ];
    let mut req_s1 = Vec::new();
    let mut req_s2 = Vec::new();
    let mut requests = Vec::new();
    for day in 1..=5 {
        let date = format!("2026-11-{day:02}");
        req_s1.push(MonthlyHeadcountRule {
            store_id: "S1".to_owned(),
            shift_date: date.clone(),
            start_time: "08:00".to_owned(),
            end_time: "20:00".to_owned(),
            required_count: 1,
            source_template_id: None,
        });
        req_s2.push(MonthlyHeadcountRule {
            store_id: "S2".to_owned(),
            shift_date: date.clone(),
            start_time: "08:00".to_owned(),
            end_time: "20:00".to_owned(),
            required_count: 1,
            source_template_id: None,
        });
        for sid in ["U1", "U2", "U3", "U4"] {
            requests.push(CandidateRequestInterval {
                staff_id: sid.to_owned(),
                request_date: date.clone(),
                start_time: "08:00".to_owned(),
                end_time: "20:00".to_owned(),
                preferred_store_id: None,
            });
        }
    }

    let input = MultiStoreShiftPlanInput {
        target_month: "2026-11".to_owned(),
        stores: vec![
            StoreOptimizationSpec {
                store_id: "S1".to_owned(),
                store_timezone: "Asia/Tokyo".to_owned(),
                time_bands: bands.clone(),
                requirements: req_s1,
                member_staff_ids: vec!["U1".to_owned(), "U2".to_owned(), "U3".to_owned()],
            },
            StoreOptimizationSpec {
                store_id: "S2".to_owned(),
                store_timezone: "Asia/Tokyo".to_owned(),
                time_bands: bands,
                requirements: req_s2,
                member_staff_ids: vec!["U1".to_owned(), "U2".to_owned(), "U4".to_owned()],
            },
        ],
        staff,
        requests,
        wage_spans: Vec::new(),
        payroll_settings: PayrollSettings::default(),
        presets: vec![ShiftPlanPreset::BalancedStandard],
        seed: 42,
        max_iterations_per_plan: 300,
        request_priorities: std::collections::BTreeMap::new(),
        volume_preferences: std::collections::BTreeMap::new(),
    };

    let plans = generate_multi_store_shift_plans(&input)
        .expect("joint multi-store optimization should succeed");
    assert_eq!(plans.len(), 1);
    let plan = &plans[0];
    let s1_shifts = &plan.shifts_by_store["S1"];
    let s2_shifts = &plan.shifts_by_store["S2"];
    assert!(!s1_shifts.is_empty(), "S1 must have assigned shifts");
    assert!(!s2_shifts.is_empty(), "S2 must have assigned shifts");

    // Invariant: Zero double-booking per staff per date across S1 and S2
    let mut seen = std::collections::BTreeSet::new();
    for s in s1_shifts.iter().chain(s2_shifts.iter()) {
        assert!(
            seen.insert((s.staff_id.clone(), s.shift_date.clone())),
            "staff {} double-booked on {}",
            s.staff_id,
            s.shift_date
        );
    }
}

#[test]
fn multi_store_optimizer_respects_priority_and_volume_preference() {
    use pallog::scheduling::{
        MultiStoreShiftPlanInput, StoreOptimizationSpec, generate_multi_store_shift_plans,
    };
    use std::collections::BTreeMap;

    let staff = vec![
        ShiftDeviationStaff {
            staff_id: "U-MUST".to_owned(),
            staff_name: "Must More".to_owned(),
        },
        ShiftDeviationStaff {
            staff_id: "U-BACK".to_owned(),
            staff_name: "Backup Less".to_owned(),
        },
    ];
    let bands = vec![ShiftTimeBand {
        band_id: "B-DAY".to_owned(),
        label: "日勤".to_owned(),
        start_time: "09:00".to_owned(),
        end_time: "17:00".to_owned(),
    }];
    let mut reqs = Vec::new();
    let mut requests = Vec::new();
    let mut request_priorities = BTreeMap::new();
    // Days 1..=8 need 1 staff (U-MUST should win over U-BACK), days 9..=10 need 2 staff (both must & backup should be placed)
    for day in 1..=10 {
        let date = format!("2026-11-{day:02}");
        reqs.push(MonthlyHeadcountRule {
            store_id: "S1".to_owned(),
            shift_date: date.clone(),
            start_time: "09:00".to_owned(),
            end_time: "17:00".to_owned(),
            required_count: if day <= 8 { 1 } else { 2 },
            source_template_id: None,
        });
        for sid in ["U-MUST", "U-BACK"] {
            requests.push(CandidateRequestInterval {
                staff_id: sid.to_owned(),
                request_date: date.clone(),
                start_time: "09:00".to_owned(),
                end_time: "17:00".to_owned(),
                preferred_store_id: None,
            });
        }
        request_priorities.insert(("U-MUST".to_owned(), date.clone()), "must".to_owned());
        request_priorities.insert(("U-BACK".to_owned(), date), "backup".to_owned());
    }
    let mut volume_preferences = BTreeMap::new();
    volume_preferences.insert("U-MUST".to_owned(), "more".to_owned());
    volume_preferences.insert("U-BACK".to_owned(), "less".to_owned());

    for seed in [1_u64, 7, 42, 99] {
        let input = MultiStoreShiftPlanInput {
            target_month: "2026-11".to_owned(),
            stores: vec![StoreOptimizationSpec {
                store_id: "S1".to_owned(),
                store_timezone: "Asia/Tokyo".to_owned(),
                time_bands: bands.clone(),
                requirements: reqs.clone(),
                member_staff_ids: vec!["U-MUST".to_owned(), "U-BACK".to_owned()],
            }],
            staff: staff.clone(),
            requests: requests.clone(),
            wage_spans: Vec::new(),
            payroll_settings: PayrollSettings::default(),
            presets: vec![
                ShiftPlanPreset::BalancedStandard,
                ShiftPlanPreset::CoverageMax,
                ShiftPlanPreset::FulfillmentEqual,
            ],
            seed,
            max_iterations_per_plan: 400,
            request_priorities: request_priorities.clone(),
            volume_preferences: volume_preferences.clone(),
        };

        let plans = generate_multi_store_shift_plans(&input)
            .expect("optimization with priority and volume preference should succeed");
        for plan in &plans {
            let shifts = &plan.shifts_by_store["S1"];
            let must_count = shifts.iter().filter(|s| s.staff_id == "U-MUST").count();
            let back_count = shifts.iter().filter(|s| s.staff_id == "U-BACK").count();
            assert!(
                must_count > back_count,
                "seed={seed} preset={:?}: must+more staff ({must_count}) should be assigned more shifts than backup+less staff ({back_count})",
                plan.preset
            );
            let day9_count = shifts
                .iter()
                .filter(|s| s.shift_date == "2026-11-09")
                .count();
            let day10_count = shifts
                .iter()
                .filter(|s| s.shift_date == "2026-11-10")
                .count();
            assert_eq!(
                day9_count, 2,
                "seed={seed} preset={:?}: backup staff should still fill shortage on day 9",
                plan.preset
            );
            assert_eq!(
                day10_count, 2,
                "seed={seed} preset={:?}: backup staff should still fill shortage on day 10",
                plan.preset
            );
        }
    }
}

#[test]
fn merge_request_priority_keeps_strongest_regardless_of_order() {
    use pallog::scheduling::merge_request_priority;
    use std::collections::BTreeMap;
    let key = ("U1".to_owned(), "2026-11-01".to_owned());
    for order in [
        ["must", "normal", "backup"],
        ["normal", "backup", "must"],
        ["backup", "must", "normal"],
    ] {
        let mut map = BTreeMap::new();
        for p in order {
            merge_request_priority(&mut map, key.clone(), p);
        }
        assert_eq!(
            map.get(&key).map(String::as_str),
            Some("must"),
            "order {order:?}"
        );
    }
    let mut map = BTreeMap::new();
    merge_request_priority(&mut map, key.clone(), "normal");
    assert!(map.is_empty(), "normal must not be stored");
    merge_request_priority(&mut map, key.clone(), "backup");
    merge_request_priority(&mut map, key.clone(), "normal");
    assert_eq!(map.get(&key).map(String::as_str), Some("backup"));
}
