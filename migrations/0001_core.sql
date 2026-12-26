CREATE TABLE stores (
    store_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    timezone TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'inactive')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT stores_id_nonblank CHECK (length(trim(store_id)) > 0)
);

CREATE TABLE staff (
    staff_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT,
    role TEXT NOT NULL CHECK (role IN ('admin', 'staff')),
    phone TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('active', 'inactive')),
    join_date TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    transport_cost NUMERIC(12, 2) NOT NULL DEFAULT 0 CHECK (transport_cost >= 0),
    shift_visibility TEXT NOT NULL DEFAULT '' CHECK (shift_visibility IN ('', 'admin_only', 'none')),
    CONSTRAINT staff_id_nonblank CHECK (length(trim(staff_id)) > 0)
);

CREATE UNIQUE INDEX staff_email_lower_unique
    ON staff (lower(email))
    WHERE email IS NOT NULL;

CREATE TABLE staff_store_memberships (
    staff_id TEXT NOT NULL,
    store_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT staff_store_memberships_pkey PRIMARY KEY (staff_id, store_id),
    CONSTRAINT staff_store_memberships_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id),
    CONSTRAINT staff_store_memberships_store_fkey
        FOREIGN KEY (store_id) REFERENCES stores (store_id)
);

CREATE INDEX staff_store_memberships_by_store
    ON staff_store_memberships (store_id, staff_id);
