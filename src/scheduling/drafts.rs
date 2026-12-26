use serde::{Deserialize, Serialize};
use sqlx::{FromRow, SqlitePool};

use super::{StaffingShift, is_valid_iso_date};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ShiftPlanDraft {
    pub id: String,
    pub store_id: String,
    pub target_month: String,
    pub preset_key: String,
    pub plan_name: String,
    pub coverage_rate_percent: i64,
    pub unfilled_slot_count: i64,
    pub satisfaction_score: i64,
    pub short_interval_count: i64,
    pub reason_tags: Vec<String>,
    pub summary_badge: String,
    pub shifts: Vec<StaffingShift>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, FromRow)]
struct ShiftPlanDraftRow {
    id: String,
    store_id: String,
    target_month: String,
    preset_key: String,
    plan_name: String,
    coverage_rate_percent: i64,
    unfilled_slot_count: i64,
    satisfaction_score: i64,
    short_interval_count: i64,
    reason_tags_json: String,
    summary_badge: String,
    shifts_json: String,
    created_at: String,
    updated_at: String,
}

impl TryFrom<ShiftPlanDraftRow> for ShiftPlanDraft {
    type Error = sqlx::Error;

    fn try_from(row: ShiftPlanDraftRow) -> Result<Self, Self::Error> {
        let reason_tags = serde_json::from_str(&row.reason_tags_json)
            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        let shifts =
            serde_json::from_str(&row.shifts_json).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        Ok(Self {
            id: row.id,
            store_id: row.store_id,
            target_month: row.target_month,
            preset_key: row.preset_key,
            plan_name: row.plan_name,
            coverage_rate_percent: row.coverage_rate_percent,
            unfilled_slot_count: row.unfilled_slot_count,
            satisfaction_score: row.satisfaction_score,
            short_interval_count: row.short_interval_count,
            reason_tags,
            summary_badge: row.summary_badge,
            shifts,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveShiftPlanDraftInput<'a> {
    pub store_id: &'a str,
    pub target_month: &'a str,
    pub preset_key: &'a str,
    pub plan_name: &'a str,
    pub coverage_rate_percent: i64,
    pub unfilled_slot_count: i64,
    pub satisfaction_score: i64,
    pub short_interval_count: i64,
    pub reason_tags: &'a [String],
    pub summary_badge: &'a str,
    pub shifts: &'a [StaffingShift],
}

pub async fn save_shift_plan_draft(
    pool: &SqlitePool,
    input: &SaveShiftPlanDraftInput<'_>,
) -> Result<ShiftPlanDraft, sqlx::Error> {
    if !is_valid_iso_date(&format!("{}-01", input.target_month)) {
        return Err(sqlx::Error::Protocol(
            "target_month must be YYYY-MM".to_owned(),
        ));
    }
    let id = format!(
        "DRFT_{}_{}_{}",
        input.store_id, input.target_month, input.preset_key
    );
    let reason_tags_json =
        serde_json::to_string(input.reason_tags).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
    let shifts_json =
        serde_json::to_string(input.shifts).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;

    let row = sqlx::query_as::<_, ShiftPlanDraftRow>(
        r#"
        INSERT INTO shift_plan_drafts (
            id, store_id, target_month, preset_key, plan_name,
            coverage_rate_percent, unfilled_slot_count, satisfaction_score,
            short_interval_count, reason_tags_json, summary_badge,
            shifts_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
        ON CONFLICT(id) DO UPDATE SET
            plan_name = excluded.plan_name,
            coverage_rate_percent = excluded.coverage_rate_percent,
            unfilled_slot_count = excluded.unfilled_slot_count,
            satisfaction_score = excluded.satisfaction_score,
            short_interval_count = excluded.short_interval_count,
            reason_tags_json = excluded.reason_tags_json,
            summary_badge = excluded.summary_badge,
            shifts_json = excluded.shifts_json,
            updated_at = CURRENT_TIMESTAMP
        RETURNING *
        "#,
    )
    .bind(&id)
    .bind(input.store_id)
    .bind(input.target_month)
    .bind(input.preset_key)
    .bind(input.plan_name)
    .bind(input.coverage_rate_percent)
    .bind(input.unfilled_slot_count)
    .bind(input.satisfaction_score)
    .bind(input.short_interval_count)
    .bind(&reason_tags_json)
    .bind(input.summary_badge)
    .bind(&shifts_json)
    .fetch_one(pool)
    .await?;

    row.try_into()
}

pub async fn list_shift_plan_drafts(
    pool: &SqlitePool,
    store_id: &str,
    target_month: &str,
) -> Result<Vec<ShiftPlanDraft>, sqlx::Error> {
    let rows = sqlx::query_as::<_, ShiftPlanDraftRow>(
        r#"
        SELECT * FROM shift_plan_drafts
        WHERE store_id = ? AND target_month = ?
        ORDER BY preset_key ASC
        "#,
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_all(pool)
    .await?;

    rows.into_iter().map(TryInto::try_into).collect()
}

pub async fn get_shift_plan_draft(
    pool: &SqlitePool,
    store_id: &str,
    target_month: &str,
    preset_key: &str,
) -> Result<Option<ShiftPlanDraft>, sqlx::Error> {
    let id = format!("DRFT_{store_id}_{target_month}_{preset_key}");
    let row = sqlx::query_as::<_, ShiftPlanDraftRow>(
        r#"
        SELECT * FROM shift_plan_drafts
        WHERE id = ? AND store_id = ?
        "#,
    )
    .bind(&id)
    .bind(store_id)
    .fetch_optional(pool)
    .await?;

    match row {
        Some(r) => Ok(Some(r.try_into()?)),
        None => Ok(None),
    }
}
