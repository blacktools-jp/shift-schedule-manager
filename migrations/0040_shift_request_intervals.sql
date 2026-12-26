CREATE TABLE shift_request_intervals (
    request_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    preferred_start TEXT NOT NULL,
    preferred_end TEXT NOT NULL,
    preferred_store_id TEXT NULL,
    CONSTRAINT shift_request_intervals_order_positive CHECK (ordinal > 0),
    CONSTRAINT shift_request_intervals_start_time_format CHECK (
        length(preferred_start) = 5
        AND substr(preferred_start, 3, 1) = ':'
        AND substr(preferred_start, 1, 2) GLOB '[0-9][0-9]'
        AND substr(preferred_start, 4, 2) GLOB '[0-9][0-9]'
        AND CAST(substr(preferred_start, 1, 2) AS INTEGER) BETWEEN 0 AND 23
        AND CAST(substr(preferred_start, 4, 2) AS INTEGER) BETWEEN 0 AND 59
    ),
    CONSTRAINT shift_request_intervals_end_time_format CHECK (
        length(preferred_end) = 5
        AND substr(preferred_end, 3, 1) = ':'
        AND substr(preferred_end, 1, 2) GLOB '[0-9][0-9]'
        AND substr(preferred_end, 4, 2) GLOB '[0-9][0-9]'
        AND CAST(substr(preferred_end, 1, 2) AS INTEGER) BETWEEN 0 AND 23
        AND CAST(substr(preferred_end, 4, 2) AS INTEGER) BETWEEN 0 AND 59
    ),
    CONSTRAINT shift_request_intervals_positive_duration CHECK (
        preferred_start < preferred_end
    ),
    PRIMARY KEY (request_id, ordinal),
    CONSTRAINT shift_request_intervals_request_fkey
        FOREIGN KEY (request_id) REFERENCES shift_requests (request_id) ON DELETE CASCADE
);
