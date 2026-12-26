ALTER TABLE attendance
    ADD COLUMN clock_in_original_at INTEGER CHECK (clock_in_original_at IS NULL OR clock_in_original_at >= 0);

ALTER TABLE attendance
    ADD COLUMN clock_out_original_at INTEGER CHECK (clock_out_original_at IS NULL OR clock_out_original_at >= 0);

UPDATE attendance
SET clock_in_original_at = clock_in_at,
    clock_out_original_at = clock_out_at;
