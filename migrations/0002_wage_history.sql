CREATE TABLE wage_history (
    wage_id TEXT PRIMARY KEY,
    staff_id TEXT NOT NULL,
    hourly_wage REAL NOT NULL CHECK (hourly_wage >= 0),
    effective_from TEXT NOT NULL,
    effective_to TEXT,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT wage_history_id_nonblank CHECK (length(trim(wage_id)) > 0),
    CONSTRAINT wage_history_effective_from_format CHECK (
        length(effective_from) = 10
        AND substr(effective_from, 5, 1) = '-'
        AND substr(effective_from, 8, 1) = '-'
    ),
    CONSTRAINT wage_history_effective_to_format CHECK (
        effective_to IS NULL
        OR (
            length(effective_to) = 10
            AND substr(effective_to, 5, 1) = '-'
            AND substr(effective_to, 8, 1) = '-'
        )
    ),
    CONSTRAINT wage_history_interval_valid CHECK (
        effective_to IS NULL OR effective_to >= effective_from
    ),
    CONSTRAINT wage_history_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id),
    CONSTRAINT wage_history_staff_effective_from_unique
        UNIQUE (staff_id, effective_from)
);

CREATE INDEX wage_history_by_staff_effective_date
    ON wage_history (staff_id, effective_from DESC);

CREATE UNIQUE INDEX wage_history_one_open_revision_per_staff
    ON wage_history (staff_id)
    WHERE effective_to IS NULL;
