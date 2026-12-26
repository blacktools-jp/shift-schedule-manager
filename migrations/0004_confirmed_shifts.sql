CREATE TABLE confirmed_shifts (
    shift_id TEXT PRIMARY KEY,
    store_id TEXT NOT NULL,
    staff_id TEXT NOT NULL,
    shift_date TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('confirmed', 'cancelled')),
    created_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT confirmed_shifts_id_nonblank CHECK (length(trim(shift_id)) > 0),
    CONSTRAINT confirmed_shifts_date_format CHECK (
        length(shift_date) = 10
        AND substr(shift_date, 5, 1) = '-'
        AND substr(shift_date, 8, 1) = '-'
        AND substr(shift_date, 1, 4) GLOB '[0-9][0-9][0-9][0-9]'
    ),
    CONSTRAINT confirmed_shifts_start_time_format CHECK (
        length(start_time) = 5
        AND substr(start_time, 3, 1) = ':'
        AND substr(start_time, 1, 2) GLOB '[0-9][0-9]'
        AND substr(start_time, 4, 2) GLOB '[0-9][0-9]'
        AND CAST(substr(start_time, 1, 2) AS INTEGER) BETWEEN 0 AND 23
        AND CAST(substr(start_time, 4, 2) AS INTEGER) BETWEEN 0 AND 59
    ),
    CONSTRAINT confirmed_shifts_end_time_format CHECK (
        length(end_time) = 5
        AND substr(end_time, 3, 1) = ':'
        AND substr(end_time, 1, 2) GLOB '[0-9][0-9]'
        AND substr(end_time, 4, 2) GLOB '[0-9][0-9]'
        AND CAST(substr(end_time, 1, 2) AS INTEGER) BETWEEN 0 AND 23
        AND CAST(substr(end_time, 4, 2) AS INTEGER) BETWEEN 0 AND 59
    ),
    CONSTRAINT confirmed_shifts_store_staff_date_unique
        UNIQUE (store_id, staff_id, shift_date),
    CONSTRAINT confirmed_shifts_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id),
    CONSTRAINT confirmed_shifts_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id)
);

CREATE INDEX confirmed_shifts_by_store_date_status
    ON confirmed_shifts (store_id, shift_date, status);

CREATE INDEX confirmed_shifts_by_staff_date
    ON confirmed_shifts (staff_id, shift_date);
