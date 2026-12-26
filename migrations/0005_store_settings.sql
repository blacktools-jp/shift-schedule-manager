CREATE TABLE store_settings (
    store_id TEXT NOT NULL,
    setting_key TEXT NOT NULL,
    setting_value TEXT NOT NULL CHECK (length(trim(setting_value)) > 0 AND length(setting_value) <= 256),
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT store_settings_store_key_pkey PRIMARY KEY (store_id, setting_key),
    CONSTRAINT store_settings_key_allowed CHECK (
        setting_key IN (
            'calendarId',
            'defaultShiftStart',
            'defaultShiftEnd',
            'serviceHoursStart',
            'serviceHoursEnd'
        )
    ),
    CONSTRAINT store_settings_time_value_valid CHECK (
        setting_key = 'calendarId'
        OR (
            length(setting_value) = 5
            AND substr(setting_value, 3, 1) = ':'
            AND substr(setting_value, 1, 2) GLOB '[0-9][0-9]'
            AND substr(setting_value, 4, 2) GLOB '[0-9][0-9]'
            AND CAST(substr(setting_value, 1, 2) AS INTEGER) BETWEEN 0 AND 23
            AND CAST(substr(setting_value, 4, 2) AS INTEGER) BETWEEN 0 AND 59
        )
    ),
    CONSTRAINT store_settings_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id)
);
