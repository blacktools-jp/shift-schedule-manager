ALTER TABLE attendance
    ADD COLUMN memo TEXT CHECK (memo IS NULL OR length(memo) <= 500);
