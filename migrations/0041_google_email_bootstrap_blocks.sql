CREATE TABLE google_email_bootstrap_blocks (
    staff_id TEXT PRIMARY KEY REFERENCES staff(staff_id) ON DELETE CASCADE,
    blocked_email TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
