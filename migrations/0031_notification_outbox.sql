CREATE TABLE notification_outbox (
    notification_id TEXT NOT NULL PRIMARY KEY
        CHECK (length(trim(notification_id)) BETWEEN 1 AND 128),
    deduplication_key TEXT NOT NULL UNIQUE
        CHECK (length(trim(deduplication_key)) BETWEEN 1 AND 256),
    kind TEXT NOT NULL
        CHECK (length(trim(kind)) BETWEEN 1 AND 100),
    target_staff_id TEXT NOT NULL,
    target_month TEXT NOT NULL
        CHECK (
            target_month GLOB '[0-9][0-9][0-9][0-9]-[0-1][0-9]'
            AND substr(target_month, 6, 2) BETWEEN '01' AND '12'
        ),
    recipient TEXT NOT NULL
        CHECK (length(trim(recipient)) BETWEEN 3 AND 254),
    subject TEXT NOT NULL
        CHECK (length(subject) BETWEEN 1 AND 500),
    body_text TEXT NOT NULL
        CHECK (length(body_text) BETWEEN 1 AND 20000),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'sending', 'sent', 'failed')),
    attempt_count INTEGER NOT NULL DEFAULT 0
        CHECK (attempt_count >= 0),
    last_error TEXT
        CHECK (last_error IS NULL OR length(last_error) <= 1024),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    sent_at TEXT,
    CONSTRAINT notification_outbox_staff_fkey FOREIGN KEY (target_staff_id)
        REFERENCES staff (staff_id) ON DELETE RESTRICT
);

CREATE INDEX notification_outbox_by_status_created
    ON notification_outbox (status, created_at, notification_id);

CREATE INDEX notification_outbox_by_staff_month
    ON notification_outbox (target_staff_id, target_month, kind);
