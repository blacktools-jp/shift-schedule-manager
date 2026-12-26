CREATE TABLE audit_log (
    audit_id TEXT PRIMARY KEY,
    actor_staff_id TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    target_staff_id TEXT,
    target_store_id TEXT,
    target_month TEXT,
    before_json TEXT NOT NULL DEFAULT '{}',
    after_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT audit_log_id_nonblank CHECK (length(trim(audit_id)) > 0),
    CONSTRAINT audit_log_action_nonblank CHECK (length(trim(action)) > 0),
    CONSTRAINT audit_log_entity_type_nonblank CHECK (length(trim(entity_type)) > 0),
    CONSTRAINT audit_log_entity_id_nonblank CHECK (length(trim(entity_id)) > 0),
    CONSTRAINT audit_log_before_json_valid CHECK (json_valid(before_json)),
    CONSTRAINT audit_log_after_json_valid CHECK (json_valid(after_json)),
    CONSTRAINT audit_log_actor_fkey FOREIGN KEY (actor_staff_id)
        REFERENCES staff (staff_id),
    CONSTRAINT audit_log_target_staff_fkey FOREIGN KEY (target_staff_id)
        REFERENCES staff (staff_id),
    CONSTRAINT audit_log_target_store_fkey FOREIGN KEY (target_store_id)
        REFERENCES stores (store_id)
);

CREATE INDEX audit_log_by_actor_time
    ON audit_log (actor_staff_id, created_at DESC);

CREATE INDEX audit_log_by_target_time
    ON audit_log (target_staff_id, target_month, created_at DESC);
