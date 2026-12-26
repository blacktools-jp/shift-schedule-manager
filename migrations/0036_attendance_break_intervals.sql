ALTER TABLE attendance
    ADD COLUMN break_revision INTEGER NOT NULL DEFAULT 0 CHECK (break_revision >= 0);

CREATE TABLE attendance_break_intervals (
    attendance_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    start_at INTEGER NOT NULL CHECK (start_at >= 0 AND start_at % 60 = 0),
    end_at INTEGER NOT NULL CHECK (end_at > start_at AND end_at % 60 = 0),
    CONSTRAINT attendance_break_intervals_pkey PRIMARY KEY (attendance_id, ordinal),
    CONSTRAINT attendance_break_intervals_attendance_fkey
        FOREIGN KEY (attendance_id) REFERENCES attendance (attendance_id) ON DELETE RESTRICT
);
