ALTER TABLE attendance
    ADD COLUMN clock_out_at INTEGER CHECK (clock_out_at IS NULL OR clock_out_at >= 0);

CREATE INDEX attendance_open_by_staff_store_date
    ON attendance (staff_id, store_id, local_date, attendance_id)
    WHERE clock_out_at IS NULL;
