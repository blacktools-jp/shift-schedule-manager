CREATE TABLE shift_requests (
    request_id TEXT PRIMARY KEY,
    staff_id TEXT NOT NULL,
    target_month TEXT NOT NULL,
    request_date TEXT NOT NULL,
    preferred_start TEXT NOT NULL DEFAULT '',
    preferred_end TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    submitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT shift_requests_id_nonblank CHECK (length(trim(request_id)) > 0),
    CONSTRAINT shift_requests_month_format CHECK (
        length(target_month) = 7
        AND substr(target_month, 5, 1) = '-'
        AND substr(target_month, 1, 4) GLOB '[0-9][0-9][0-9][0-9]'
        AND CAST(substr(target_month, 6, 2) AS INTEGER) BETWEEN 1 AND 12
    ),
    CONSTRAINT shift_requests_date_format CHECK (
        length(request_date) = 10
        AND substr(request_date, 5, 1) = '-'
        AND substr(request_date, 8, 1) = '-'
        AND substr(request_date, 1, 4) GLOB '[0-9][0-9][0-9][0-9]'
    ),
    CONSTRAINT shift_requests_date_in_month CHECK (substr(request_date, 1, 7) = target_month),
    CONSTRAINT shift_requests_start_time_format CHECK (
        preferred_start = ''
        OR (
            length(preferred_start) = 5
            AND substr(preferred_start, 3, 1) = ':'
            AND substr(preferred_start, 1, 2) GLOB '[0-9][0-9]'
            AND substr(preferred_start, 4, 2) GLOB '[0-9][0-9]'
            AND CAST(substr(preferred_start, 1, 2) AS INTEGER) BETWEEN 0 AND 23
            AND CAST(substr(preferred_start, 4, 2) AS INTEGER) BETWEEN 0 AND 59
        )
    ),
    CONSTRAINT shift_requests_end_time_format CHECK (
        preferred_end = ''
        OR (
            length(preferred_end) = 5
            AND substr(preferred_end, 3, 1) = ':'
            AND substr(preferred_end, 1, 2) GLOB '[0-9][0-9]'
            AND substr(preferred_end, 4, 2) GLOB '[0-9][0-9]'
            AND CAST(substr(preferred_end, 1, 2) AS INTEGER) BETWEEN 0 AND 23
            AND CAST(substr(preferred_end, 4, 2) AS INTEGER) BETWEEN 0 AND 59
        )
    ),
    CONSTRAINT shift_requests_staff_date_unique UNIQUE (staff_id, request_date),
    CONSTRAINT shift_requests_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id)
);

CREATE INDEX shift_requests_by_month_staff_date
    ON shift_requests (target_month, staff_id, request_date);
