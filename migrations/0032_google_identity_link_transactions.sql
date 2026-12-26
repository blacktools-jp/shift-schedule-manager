CREATE TABLE google_identity_link_transactions (
    state_hash BLOB PRIMARY KEY CHECK (length(state_hash) = 32),
    staff_id TEXT NOT NULL REFERENCES staff(staff_id) ON DELETE CASCADE,
    session_hash BLOB NOT NULL REFERENCES sessions(session_hash) ON DELETE CASCADE CHECK (length(session_hash) = 32),
    nonce TEXT NOT NULL CHECK (length(nonce) = 43),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0)
);

CREATE INDEX google_identity_link_transactions_by_expiry
    ON google_identity_link_transactions (expires_at);
