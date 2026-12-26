ALTER TABLE attendance
    ADD COLUMN overtime_minutes_override NUMERIC
    CHECK (overtime_minutes_override IS NULL OR overtime_minutes_override BETWEEN 0 AND 1440);

ALTER TABLE audit_log
    ADD COLUMN reason TEXT
    CHECK (reason IS NULL OR length(trim(reason)) BETWEEN 1 AND 500);

CREATE INDEX audit_log_by_attendance
    ON audit_log (target_store_id, entity_type, entity_id, created_at);
