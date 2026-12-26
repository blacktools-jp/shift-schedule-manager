CREATE TABLE store_clock_qr_devices (
    device_id TEXT PRIMARY KEY NOT NULL,
    store_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE CHECK (
        length(token_hash) = 64
        AND token_hash NOT GLOB '*[^0-9a-f]*'
    ),
    device_name TEXT NOT NULL CHECK (length(trim(device_name)) BETWEEN 1 AND 80),
    created_by_staff_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TEXT,
    CONSTRAINT store_clock_qr_devices_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id) ON DELETE CASCADE,
    CONSTRAINT store_clock_qr_devices_created_by_fkey
        FOREIGN KEY (created_by_staff_id) REFERENCES staff (staff_id) ON DELETE RESTRICT
);

CREATE INDEX store_clock_qr_devices_by_store
    ON store_clock_qr_devices (store_id, created_at DESC, device_id);