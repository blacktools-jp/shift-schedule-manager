CREATE TABLE migration_import_runs (
    import_run_id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_sha256 TEXT NOT NULL CHECK (length(source_sha256) = 64),
    operator_staff_id TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('in_progress', 'succeeded', 'rejected')),
    result_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(result_json)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT migration_import_runs_operator_fkey
        FOREIGN KEY (operator_staff_id) REFERENCES staff (staff_id) ON DELETE RESTRICT
);

CREATE INDEX migration_import_runs_by_hash
    ON migration_import_runs (source_sha256, created_at DESC);

CREATE UNIQUE INDEX migration_import_runs_success_hash_unique
    ON migration_import_runs (source_sha256)
    WHERE outcome = 'succeeded';

CREATE TABLE migration_source_records (
    source_entity TEXT NOT NULL CHECK (length(trim(source_entity)) BETWEEN 1 AND 64),
    source_key TEXT NOT NULL CHECK (length(trim(source_key)) BETWEEN 1 AND 256),
    import_run_id INTEGER NOT NULL,
    line_number INTEGER NOT NULL CHECK (line_number >= 2),
    record_json TEXT NOT NULL CHECK (json_valid(record_json)),
    CONSTRAINT migration_source_records_pkey PRIMARY KEY (source_entity, source_key),
    CONSTRAINT migration_source_records_run_fkey
        FOREIGN KEY (import_run_id) REFERENCES migration_import_runs (import_run_id) ON DELETE RESTRICT
);

CREATE INDEX migration_source_records_by_run
    ON migration_source_records (import_run_id, source_entity, line_number);

CREATE TABLE migration_payroll_summaries (
    import_run_id INTEGER NOT NULL,
    store_id TEXT NOT NULL,
    staff_id TEXT NOT NULL,
    target_month TEXT NOT NULL,
    total_worked_minutes INTEGER NOT NULL CHECK (total_worked_minutes >= 0),
    total_night_minutes INTEGER NOT NULL CHECK (total_night_minutes >= 0),
    total_overtime_minutes INTEGER NOT NULL CHECK (total_overtime_minutes >= 0),
    total_base_pay INTEGER NOT NULL CHECK (total_base_pay >= 0),
    total_night_pay INTEGER NOT NULL CHECK (total_night_pay >= 0),
    total_overtime_pay INTEGER NOT NULL CHECK (total_overtime_pay >= 0),
    total_pay INTEGER NOT NULL CHECK (total_pay >= 0),
    source_locked INTEGER NOT NULL CHECK (source_locked IN (0, 1)),
    CONSTRAINT migration_payroll_summaries_pkey
        PRIMARY KEY (import_run_id, store_id, staff_id, target_month),
    CONSTRAINT migration_payroll_summaries_run_fkey
        FOREIGN KEY (import_run_id) REFERENCES migration_import_runs (import_run_id) ON DELETE RESTRICT,
    CONSTRAINT migration_payroll_summaries_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id) ON DELETE RESTRICT,
    CONSTRAINT migration_payroll_summaries_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id) ON DELETE RESTRICT
);
