CREATE TABLE daily_other_expenses (
    attendance_id INTEGER PRIMARY KEY,
    amount_yen INTEGER NOT NULL CHECK (amount_yen >= 0),
    CONSTRAINT daily_other_expenses_attendance_fkey
        FOREIGN KEY (attendance_id) REFERENCES attendance (attendance_id) ON DELETE RESTRICT
);
