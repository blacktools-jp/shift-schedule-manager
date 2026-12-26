CREATE TABLE headcount_templates (
    template_id TEXT PRIMARY KEY,
    store_id TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT headcount_templates_store_name_unique UNIQUE (store_id, name COLLATE NOCASE),
    CONSTRAINT headcount_templates_name_check CHECK (
        length(trim(name)) BETWEEN 1 AND 120
    ),
    CONSTRAINT headcount_templates_store_fkey FOREIGN KEY (store_id)
        REFERENCES stores (store_id) ON DELETE CASCADE
);

CREATE TABLE headcount_template_rules (
    template_id TEXT NOT NULL,
    weekday INTEGER NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    required_count INTEGER NOT NULL,
    CONSTRAINT headcount_template_rules_pkey PRIMARY KEY (template_id, weekday, start_time),
    CONSTRAINT headcount_template_rules_template_fkey FOREIGN KEY (template_id)
        REFERENCES headcount_templates (template_id) ON DELETE CASCADE,
    CONSTRAINT headcount_template_rules_weekday_check CHECK (weekday BETWEEN 0 AND 6),
    CONSTRAINT headcount_template_rules_start_time_check CHECK (
        length(start_time) = 5
        AND substr(start_time, 1, 2) BETWEEN '00' AND '23'
        AND substr(start_time, 3, 1) = ':'
        AND substr(start_time, 4, 2) BETWEEN '00' AND '59'
    ),
    CONSTRAINT headcount_template_rules_end_time_check CHECK (
        length(end_time) = 5
        AND substr(end_time, 1, 2) BETWEEN '00' AND '23'
        AND substr(end_time, 3, 1) = ':'
        AND substr(end_time, 4, 2) BETWEEN '00' AND '59'
    ),
    CONSTRAINT headcount_template_rules_time_order_check CHECK (end_time > start_time),
    CONSTRAINT headcount_template_rules_count_check CHECK (required_count BETWEEN 1 AND 100)
);

CREATE TRIGGER headcount_template_rules_no_overlap_insert
BEFORE INSERT ON headcount_template_rules
WHEN EXISTS (
    SELECT 1 FROM headcount_template_rules AS existing
    WHERE existing.template_id = NEW.template_id
      AND existing.weekday = NEW.weekday
      AND existing.start_time <> NEW.start_time
      AND NEW.start_time < existing.end_time
      AND NEW.end_time > existing.start_time
)
BEGIN
    SELECT RAISE(ABORT, 'headcount_template_rule_overlap');
END;

CREATE TRIGGER headcount_template_rules_no_overlap_update
BEFORE UPDATE OF template_id, weekday, start_time, end_time ON headcount_template_rules
WHEN EXISTS (
    SELECT 1 FROM headcount_template_rules AS existing
    WHERE existing.template_id = NEW.template_id
      AND existing.weekday = NEW.weekday
      AND NOT (
          existing.template_id = OLD.template_id
          AND existing.weekday = OLD.weekday
          AND existing.start_time = OLD.start_time
      )
      AND NEW.start_time < existing.end_time
      AND NEW.end_time > existing.start_time
)
BEGIN
    SELECT RAISE(ABORT, 'headcount_template_rule_overlap');
END;

CREATE TABLE monthly_headcount_rules (
    store_id TEXT NOT NULL,
    shift_date TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    required_count INTEGER NOT NULL,
    source_template_id TEXT,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT monthly_headcount_rules_pkey PRIMARY KEY (store_id, shift_date, start_time),
    CONSTRAINT monthly_headcount_rules_store_fkey FOREIGN KEY (store_id)
        REFERENCES stores (store_id) ON DELETE CASCADE,
    CONSTRAINT monthly_headcount_rules_source_template_fkey FOREIGN KEY (source_template_id)
        REFERENCES headcount_templates (template_id) ON DELETE SET NULL,
    CONSTRAINT monthly_headcount_rules_date_check CHECK (
        length(shift_date) = 10
        AND substr(shift_date, 1, 4) GLOB '[0-9][0-9][0-9][0-9]'
        AND substr(shift_date, 5, 1) = '-'
        AND substr(shift_date, 6, 2) BETWEEN '01' AND '12'
        AND substr(shift_date, 8, 1) = '-'
        AND substr(shift_date, 9, 2) BETWEEN '01' AND '31'
    ),
    CONSTRAINT monthly_headcount_rules_start_time_check CHECK (
        length(start_time) = 5
        AND substr(start_time, 1, 2) BETWEEN '00' AND '23'
        AND substr(start_time, 3, 1) = ':'
        AND substr(start_time, 4, 2) BETWEEN '00' AND '59'
    ),
    CONSTRAINT monthly_headcount_rules_end_time_check CHECK (
        length(end_time) = 5
        AND substr(end_time, 1, 2) BETWEEN '00' AND '23'
        AND substr(end_time, 3, 1) = ':'
        AND substr(end_time, 4, 2) BETWEEN '00' AND '59'
    ),
    CONSTRAINT monthly_headcount_rules_time_order_check CHECK (end_time > start_time),
    CONSTRAINT monthly_headcount_rules_count_check CHECK (required_count BETWEEN 1 AND 100)
);

CREATE INDEX monthly_headcount_rules_by_store_date
    ON monthly_headcount_rules (store_id, shift_date);

CREATE TRIGGER monthly_headcount_rules_no_overlap_insert
BEFORE INSERT ON monthly_headcount_rules
WHEN EXISTS (
    SELECT 1 FROM monthly_headcount_rules AS existing
    WHERE existing.store_id = NEW.store_id
      AND existing.shift_date = NEW.shift_date
      AND existing.start_time <> NEW.start_time
      AND NEW.start_time < existing.end_time
      AND NEW.end_time > existing.start_time
)
BEGIN
    SELECT RAISE(ABORT, 'monthly_headcount_rule_overlap');
END;

CREATE TRIGGER monthly_headcount_rules_no_overlap_update
BEFORE UPDATE OF store_id, shift_date, start_time, end_time ON monthly_headcount_rules
WHEN EXISTS (
    SELECT 1 FROM monthly_headcount_rules AS existing
    WHERE existing.store_id = NEW.store_id
      AND existing.shift_date = NEW.shift_date
      AND NOT (
          existing.store_id = OLD.store_id
          AND existing.shift_date = OLD.shift_date
          AND existing.start_time = OLD.start_time
      )
      AND NEW.start_time < existing.end_time
      AND NEW.end_time > existing.start_time
)
BEGIN
    SELECT RAISE(ABORT, 'monthly_headcount_rule_overlap');
END;
