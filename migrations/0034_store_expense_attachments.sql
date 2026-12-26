CREATE UNIQUE INDEX store_expenses_store_expense_unique
    ON store_expenses (store_id, expense_id);

CREATE TABLE store_expense_attachments (
    attachment_id TEXT PRIMARY KEY,
    store_id TEXT NOT NULL,
    expense_id TEXT NOT NULL UNIQUE,
    content_type TEXT NOT NULL CHECK (content_type IN ('application/pdf', 'image/jpeg', 'image/png')),
    size_bytes INTEGER NOT NULL CHECK (size_bytes BETWEEN 1 AND 10485760),
    sha256 TEXT NOT NULL CHECK (
        length(sha256) = 64
        AND sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    storage_key TEXT NOT NULL UNIQUE CHECK (
        length(storage_key) BETWEEN 16 AND 100
        AND storage_key NOT GLOB '*[^A-Za-z0-9._-]*'
        AND instr(storage_key, '..') = 0
    ),
    uploaded_by TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT store_expense_attachments_expense_fkey
        FOREIGN KEY (store_id, expense_id)
        REFERENCES store_expenses (store_id, expense_id)
        ON DELETE CASCADE,
    CONSTRAINT store_expense_attachments_uploader_fkey
        FOREIGN KEY (uploaded_by) REFERENCES staff (staff_id) ON DELETE RESTRICT
);

CREATE INDEX store_expense_attachments_by_store
    ON store_expense_attachments (store_id, created_at, attachment_id);
