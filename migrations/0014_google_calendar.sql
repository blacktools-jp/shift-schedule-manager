CREATE TABLE google_calendar_link_transactions (
    state_hash BLOB PRIMARY KEY CHECK (length(state_hash) = 32),
    staff_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    CONSTRAINT google_calendar_link_transactions_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id)
);

CREATE INDEX google_calendar_link_transactions_by_expiry
    ON google_calendar_link_transactions (expires_at);

CREATE TABLE google_calendar_connections (
    staff_id TEXT PRIMARY KEY,
    encrypted_refresh_token BLOB NOT NULL CHECK (length(encrypted_refresh_token) >= 30),
    linked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT google_calendar_connections_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id)
);

CREATE TABLE google_calendar_sync_events (
    staff_id TEXT NOT NULL,
    shift_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    store_id TEXT NOT NULL,
    shift_date TEXT NOT NULL,
    synced_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT google_calendar_sync_events_pkey PRIMARY KEY (staff_id, shift_id),
    CONSTRAINT google_calendar_sync_events_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id),
    CONSTRAINT google_calendar_sync_events_shift_fkey
        FOREIGN KEY (shift_id) REFERENCES confirmed_shifts (shift_id),
    CONSTRAINT google_calendar_sync_events_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id)
);

CREATE INDEX google_calendar_sync_events_by_staff_month
    ON google_calendar_sync_events (staff_id, shift_date);

CREATE TRIGGER google_calendar_sync_event_owner_insert
BEFORE INSERT ON google_calendar_sync_events
WHEN NOT EXISTS (
    SELECT 1 FROM confirmed_shifts
    WHERE shift_id = NEW.shift_id
      AND staff_id = NEW.staff_id
      AND store_id = NEW.store_id
      AND shift_date = NEW.shift_date
)
BEGIN
    SELECT RAISE(ABORT, 'calendar sync mapping must match the confirmed shift');
END;

CREATE TRIGGER google_calendar_sync_event_owner_update
BEFORE UPDATE OF staff_id, shift_id, store_id, shift_date ON google_calendar_sync_events
WHEN NOT EXISTS (
    SELECT 1 FROM confirmed_shifts
    WHERE shift_id = NEW.shift_id
      AND staff_id = NEW.staff_id
      AND store_id = NEW.store_id
      AND shift_date = NEW.shift_date
)
BEGIN
    SELECT RAISE(ABORT, 'calendar sync mapping must match the confirmed shift');
END;
