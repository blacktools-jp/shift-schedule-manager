-- Migration 0042: Shift Plan Drafts and Evaluation Snapshots
CREATE TABLE IF NOT EXISTS shift_plan_drafts (
    id TEXT PRIMARY KEY,
    store_id TEXT NOT NULL REFERENCES stores(store_id) ON DELETE CASCADE,
    target_month TEXT NOT NULL,
    preset_key TEXT NOT NULL,
    plan_name TEXT NOT NULL,
    coverage_rate_percent INTEGER NOT NULL,
    unfilled_slot_count INTEGER NOT NULL,
    satisfaction_score INTEGER NOT NULL,
    short_interval_count INTEGER NOT NULL,
    reason_tags_json TEXT NOT NULL,
    summary_badge TEXT NOT NULL,
    shifts_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_shift_plan_drafts_store_month
    ON shift_plan_drafts(store_id, target_month);
