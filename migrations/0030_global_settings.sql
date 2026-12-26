CREATE TABLE global_settings (
    setting_key TEXT NOT NULL PRIMARY KEY
        CHECK (length(trim(setting_key)) BETWEEN 1 AND 100),
    setting_value TEXT NOT NULL
        CHECK (length(setting_value) BETWEEN 1 AND 2048),
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT global_settings_deadline_day_valid CHECK (
        setting_key != 'shiftRequestDeadlineDay'
        OR setting_value GLOB '[1-9]'
        OR setting_value GLOB '[12][0-9]'
        OR setting_value GLOB '3[01]'
    ),
    CONSTRAINT global_settings_staff_fkey
        FOREIGN KEY (updated_by) REFERENCES staff (staff_id) ON DELETE RESTRICT
);
