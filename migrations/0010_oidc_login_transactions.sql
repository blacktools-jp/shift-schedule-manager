CREATE TABLE oidc_login_transactions (
    state_hash BLOB PRIMARY KEY CHECK (length(state_hash) = 32),
    nonce TEXT NOT NULL CHECK (length(nonce) = 43),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0)
);

CREATE INDEX oidc_login_transactions_by_expiry
    ON oidc_login_transactions (expires_at);
