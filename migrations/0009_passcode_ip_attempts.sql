CREATE TABLE passcode_ip_attempts (
    ip_hash BLOB PRIMARY KEY CHECK (length(ip_hash) = 32),
    failed_attempts INTEGER NOT NULL CHECK (failed_attempts BETWEEN 1 AND 30),
    window_started_at INTEGER NOT NULL CHECK (window_started_at >= 0),
    locked_until INTEGER,
    CONSTRAINT passcode_ip_lock_state_consistent CHECK (
        (failed_attempts BETWEEN 1 AND 29 AND locked_until IS NULL)
        OR (failed_attempts = 30 AND locked_until IS NOT NULL)
    )
);

CREATE INDEX passcode_ip_attempts_by_expiry
    ON passcode_ip_attempts (window_started_at, locked_until);
