CREATE TABLE mcp_oauth_clients (
    client_id TEXT PRIMARY KEY NOT NULL
        CHECK (length(client_id) = 34 AND substr(client_id, 1, 2) = 'MC'),
    client_name TEXT NOT NULL CHECK (length(client_name) BETWEEN 1 AND 100),
    redirect_uris_json TEXT NOT NULL CHECK (json_valid(redirect_uris_json)),
    created_at INTEGER NOT NULL CHECK (created_at >= 0)
);

CREATE TABLE mcp_oauth_codes (
    code_hash BLOB PRIMARY KEY NOT NULL CHECK (length(code_hash) = 32),
    client_id TEXT NOT NULL,
    staff_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) = 43),
    expires_at INTEGER NOT NULL,
    CONSTRAINT mcp_oauth_codes_client_fkey
        FOREIGN KEY (client_id) REFERENCES mcp_oauth_clients (client_id) ON DELETE CASCADE,
    CONSTRAINT mcp_oauth_codes_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id) ON DELETE CASCADE
);

CREATE INDEX mcp_oauth_codes_by_expiration ON mcp_oauth_codes (expires_at);

CREATE TABLE mcp_oauth_tokens (
    access_hash BLOB PRIMARY KEY NOT NULL CHECK (length(access_hash) = 32),
    refresh_hash BLOB NOT NULL UNIQUE CHECK (length(refresh_hash) = 32),
    client_id TEXT NOT NULL,
    staff_id TEXT NOT NULL,
    access_expires_at INTEGER NOT NULL,
    refresh_expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    CONSTRAINT mcp_oauth_tokens_client_fkey
        FOREIGN KEY (client_id) REFERENCES mcp_oauth_clients (client_id) ON DELETE CASCADE,
    CONSTRAINT mcp_oauth_tokens_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id) ON DELETE CASCADE
);

CREATE INDEX mcp_oauth_tokens_by_staff ON mcp_oauth_tokens (staff_id);
