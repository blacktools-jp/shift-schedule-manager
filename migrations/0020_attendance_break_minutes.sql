ALTER TABLE attendance
    ADD COLUMN break_minutes INTEGER CHECK (break_minutes IS NULL OR break_minutes BETWEEN 0 AND 1440);
