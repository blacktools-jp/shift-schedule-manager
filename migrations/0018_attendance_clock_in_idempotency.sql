CREATE UNIQUE INDEX attendance_once_per_staff_store_local_day
    ON attendance (staff_id, store_id, local_date);
