CREATE TABLE google_calendar_store_sync_events (
    store_id TEXT NOT NULL,
    shift_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    calendar_id TEXT NOT NULL CHECK (length(trim(calendar_id)) > 0 AND length(calendar_id) <= 256),
    shift_date TEXT NOT NULL,
    synced_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT google_calendar_store_sync_events_pkey PRIMARY KEY (store_id, shift_id),
    CONSTRAINT google_calendar_store_sync_events_shift_fkey
        FOREIGN KEY (shift_id) REFERENCES confirmed_shifts (shift_id),
    CONSTRAINT google_calendar_store_sync_events_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id)
);

CREATE INDEX google_calendar_store_sync_events_by_store_month
    ON google_calendar_store_sync_events (store_id, shift_date);

CREATE TRIGGER google_calendar_store_sync_event_owner_insert
BEFORE INSERT ON google_calendar_store_sync_events
WHEN NOT EXISTS (
    SELECT 1 FROM confirmed_shifts
    WHERE shift_id = NEW.shift_id
      AND store_id = NEW.store_id
      AND shift_date = NEW.shift_date
)
BEGIN
    SELECT RAISE(ABORT, 'store calendar sync mapping must match the confirmed shift');
END;

CREATE TRIGGER google_calendar_store_sync_event_owner_update
BEFORE UPDATE OF store_id, shift_id, shift_date ON google_calendar_store_sync_events
WHEN NOT EXISTS (
    SELECT 1 FROM confirmed_shifts
    WHERE shift_id = NEW.shift_id
      AND store_id = NEW.store_id
      AND shift_date = NEW.shift_date
)
BEGIN
    SELECT RAISE(ABORT, 'store calendar sync mapping must match the confirmed shift');
END;
