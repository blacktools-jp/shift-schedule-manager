ALTER TABLE shift_requests
    ADD COLUMN priority TEXT NOT NULL DEFAULT 'normal'
    CHECK (priority IN ('must', 'normal', 'backup'));

CREATE TABLE IF NOT EXISTS shift_request_month_preferences (
    staff_id TEXT NOT NULL REFERENCES staff(staff_id) ON DELETE CASCADE,
    target_month TEXT NOT NULL,
    volume_preference TEXT NOT NULL DEFAULT 'normal'
        CHECK (volume_preference IN ('more', 'normal', 'less')),
    message TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (staff_id, target_month)
);
