ALTER TABLE attendance
    ADD COLUMN payroll_wage_id TEXT REFERENCES wage_history (wage_id) ON DELETE RESTRICT;

ALTER TABLE attendance
    ADD COLUMN payroll_hourly_wage NUMERIC
    CHECK (payroll_hourly_wage IS NULL OR payroll_hourly_wage >= 0);

ALTER TABLE attendance
    ADD COLUMN payroll_break_minutes NUMERIC
    CHECK (payroll_break_minutes IS NULL OR payroll_break_minutes BETWEEN 0 AND 1440);

ALTER TABLE attendance
    ADD COLUMN payroll_base_pay INTEGER;

ALTER TABLE attendance
    ADD COLUMN payroll_night_pay INTEGER;

ALTER TABLE attendance
    ADD COLUMN payroll_overtime_pay INTEGER;

ALTER TABLE attendance
    ADD COLUMN payroll_total_pay INTEGER;

ALTER TABLE attendance
    ADD COLUMN payroll_settings_snapshot TEXT;
