CREATE TABLE payroll_month_locks (
    store_id TEXT NOT NULL,
    target_month TEXT NOT NULL CHECK (
        target_month GLOB '[0-9][0-9][0-9][0-9]-0[1-9]'
        OR target_month GLOB '[0-9][0-9][0-9][0-9]-1[0-2]'
    ),
    locked_at INTEGER NOT NULL DEFAULT (unixepoch()),
    locked_by TEXT NOT NULL,
    CONSTRAINT payroll_month_locks_pkey PRIMARY KEY (store_id, target_month),
    CONSTRAINT payroll_month_locks_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id) ON DELETE RESTRICT,
    CONSTRAINT payroll_month_locks_staff_fkey
        FOREIGN KEY (locked_by) REFERENCES staff (staff_id) ON DELETE RESTRICT
);
