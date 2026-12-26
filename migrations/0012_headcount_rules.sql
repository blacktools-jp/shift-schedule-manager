CREATE TABLE headcount_rules (
    store_id TEXT NOT NULL,
    weekday INTEGER NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    required_count INTEGER NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT headcount_rules_pkey PRIMARY KEY (store_id, weekday, start_time),
    CONSTRAINT headcount_rules_store_fkey FOREIGN KEY (store_id)
        REFERENCES stores (store_id),
    CONSTRAINT headcount_rules_weekday_check CHECK (weekday BETWEEN 0 AND 6),
    CONSTRAINT headcount_rules_start_time_check CHECK (
        length(start_time) = 5
        AND substr(start_time, 1, 2) BETWEEN '00' AND '23'
        AND substr(start_time, 3, 1) = ':'
        AND substr(start_time, 4, 2) BETWEEN '00' AND '59'
    ),
    CONSTRAINT headcount_rules_end_time_check CHECK (
        length(end_time) = 5
        AND substr(end_time, 1, 2) BETWEEN '00' AND '23'
        AND substr(end_time, 3, 1) = ':'
        AND substr(end_time, 4, 2) BETWEEN '00' AND '59'
    ),
    CONSTRAINT headcount_rules_time_order_check CHECK (end_time > start_time),
    CONSTRAINT headcount_rules_count_check CHECK (required_count BETWEEN 1 AND 100)
);

CREATE TRIGGER headcount_rules_no_overlap_insert
BEFORE INSERT ON headcount_rules
WHEN EXISTS (
    SELECT 1 FROM headcount_rules AS existing
    WHERE existing.store_id = NEW.store_id
      AND existing.weekday = NEW.weekday
      AND existing.start_time <> NEW.start_time
      AND NEW.start_time < existing.end_time
      AND NEW.end_time > existing.start_time
)
BEGIN
    SELECT RAISE(ABORT, 'headcount_rule_overlap');
END;

CREATE TRIGGER headcount_rules_no_overlap_update
BEFORE UPDATE OF store_id, weekday, start_time, end_time ON headcount_rules
WHEN EXISTS (
    SELECT 1 FROM headcount_rules AS existing
    WHERE existing.store_id = NEW.store_id
      AND existing.weekday = NEW.weekday
      AND NOT (
          existing.store_id = OLD.store_id
          AND existing.weekday = OLD.weekday
          AND existing.start_time = OLD.start_time
      )
      AND NEW.start_time < existing.end_time
      AND NEW.end_time > existing.start_time
)
BEGIN
    SELECT RAISE(ABORT, 'headcount_rule_overlap');
END;
