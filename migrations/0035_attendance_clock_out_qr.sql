ALTER TABLE attendance
    ADD COLUMN clock_out_qr_used INTEGER NOT NULL DEFAULT 0
    CHECK (clock_out_qr_used IN (0, 1));
