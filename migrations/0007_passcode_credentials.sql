CREATE TABLE passcode_credentials (
    staff_id TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL CHECK (
        length(password_hash) <= 512
        AND password_hash LIKE '$argon2id$v=19$m=19456,t=2,p=1$%'
    ),
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    failed_window_started_at INTEGER,
    locked_until INTEGER,
    changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT passcode_lock_times_nonnegative CHECK (
        (failed_window_started_at IS NULL OR failed_window_started_at >= 0)
        AND (locked_until IS NULL OR locked_until >= 0)
    ),
    CONSTRAINT passcode_failure_state_consistent CHECK (
        (failed_attempts = 0 AND failed_window_started_at IS NULL AND locked_until IS NULL)
        OR (failed_attempts BETWEEN 1 AND 4 AND failed_window_started_at IS NOT NULL AND locked_until IS NULL)
        OR (failed_attempts = 5 AND failed_window_started_at IS NOT NULL AND locked_until IS NOT NULL)
    ),
    CONSTRAINT passcode_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id)
);
