CREATE TABLE attendance (
    attendance_id INTEGER PRIMARY KEY AUTOINCREMENT,
    staff_id TEXT NOT NULL,
    store_id TEXT NOT NULL,
    local_date TEXT NOT NULL,
    clock_in_at INTEGER NOT NULL CHECK (clock_in_at >= 0),
    clock_in_qr_used INTEGER NOT NULL CHECK (clock_in_qr_used IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT attendance_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id),
    CONSTRAINT attendance_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id),
    CONSTRAINT attendance_local_date_valid CHECK (
        length(local_date) = 10
        AND substr(local_date, 5, 1) = '-'
        AND substr(local_date, 8, 1) = '-'
    )
);

CREATE INDEX attendance_by_staff_store_date
    ON attendance (staff_id, store_id, local_date);

CREATE INDEX attendance_by_store_date
    ON attendance (store_id, local_date, staff_id);
