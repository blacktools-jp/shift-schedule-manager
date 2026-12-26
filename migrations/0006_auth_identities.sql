CREATE TABLE auth_identities (
    provider TEXT NOT NULL CHECK (provider = 'google'),
    provider_subject TEXT NOT NULL,
    staff_id TEXT NOT NULL,
    linked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT auth_identities_subject_nonblank CHECK (
        length(trim(provider_subject)) > 0 AND length(provider_subject) <= 255
    ),
    CONSTRAINT auth_identities_provider_subject_pkey
        PRIMARY KEY (provider, provider_subject),
    CONSTRAINT auth_identities_staff_provider_unique
        UNIQUE (staff_id, provider),
    CONSTRAINT auth_identities_staff_fkey
        FOREIGN KEY (staff_id) REFERENCES staff (staff_id)
);
