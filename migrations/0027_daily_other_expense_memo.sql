ALTER TABLE daily_other_expenses
    ADD COLUMN memo TEXT CHECK (
        memo IS NULL OR length(trim(memo)) BETWEEN 1 AND 500
    );
