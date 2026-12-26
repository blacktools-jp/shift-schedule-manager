CREATE TABLE sessions (
    session_hash BLOB PRIMARY KEY NOT NULL CHECK (length(session_hash) = 32),
    csrf_hash BLOB NOT NULL CHECK (length(csrf_hash) = 32),
    staff_id TEXT NOT NULL,
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    last_seen_at INTEGER NOT NULL CHECK (last_seen_at >= created_at),
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    CONSTRAINT sessions_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id) ON DELETE CASCADE
);

CREATE INDEX sessions_by_staff ON sessions (staff_id);
CREATE INDEX sessions_by_expiration ON sessions (expires_at);
