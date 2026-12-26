CREATE TABLE store_expenses (
    expense_id TEXT PRIMARY KEY,
    store_id TEXT NOT NULL,
    target_month TEXT NOT NULL CHECK (
        target_month GLOB '[0-9][0-9][0-9][0-9]-0[1-9]'
        OR target_month GLOB '[0-9][0-9][0-9][0-9]-1[0-2]'
    ),
    label TEXT NOT NULL CHECK (length(trim(label)) BETWEEN 1 AND 200),
    amount_yen INTEGER NOT NULL CHECK (amount_yen BETWEEN 0 AND 9007199254740991),
    note TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT store_expenses_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id) ON DELETE RESTRICT,
    CONSTRAINT store_expenses_creator_fkey
        FOREIGN KEY (created_by) REFERENCES staff (staff_id) ON DELETE RESTRICT
);

CREATE INDEX store_expenses_by_store_month
    ON store_expenses (store_id, target_month, created_at, expense_id);
