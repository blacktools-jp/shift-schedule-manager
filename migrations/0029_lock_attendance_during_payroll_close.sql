CREATE TRIGGER attendance_insert_reject_locked_payroll_month
BEFORE INSERT ON attendance
WHEN EXISTS (
    SELECT 1
    FROM payroll_month_locks
    WHERE store_id = NEW.store_id
      AND target_month = substr(NEW.local_date, 1, 7)
)
BEGIN
    SELECT RAISE(ABORT, 'payroll month is locked');
END;

CREATE TRIGGER attendance_update_reject_locked_payroll_month
BEFORE UPDATE ON attendance
WHEN EXISTS (
    SELECT 1
    FROM payroll_month_locks
    WHERE (store_id = OLD.store_id AND target_month = substr(OLD.local_date, 1, 7))
       OR (store_id = NEW.store_id AND target_month = substr(NEW.local_date, 1, 7))
)
BEGIN
    SELECT RAISE(ABORT, 'payroll month is locked');
END;

CREATE TRIGGER attendance_delete_reject_locked_payroll_month
BEFORE DELETE ON attendance
WHEN EXISTS (
    SELECT 1
    FROM payroll_month_locks
    WHERE store_id = OLD.store_id
      AND target_month = substr(OLD.local_date, 1, 7)
)
BEGIN
    SELECT RAISE(ABORT, 'payroll month is locked');
END;

CREATE TRIGGER wage_insert_reject_locked_payroll_month
BEFORE INSERT ON wage_history
WHEN EXISTS (
    SELECT 1
    FROM attendance
    INNER JOIN payroll_month_locks
      ON payroll_month_locks.store_id = attendance.store_id
     AND payroll_month_locks.target_month = substr(attendance.local_date, 1, 7)
    WHERE attendance.staff_id = NEW.staff_id
      AND attendance.local_date >= NEW.effective_from
      AND (NEW.effective_to IS NULL OR attendance.local_date <= NEW.effective_to)
)
BEGIN
    SELECT RAISE(ABORT, 'payroll month is locked');
END;

CREATE TRIGGER wage_update_reject_locked_payroll_month
BEFORE UPDATE ON wage_history
WHEN EXISTS (
    SELECT 1
    FROM attendance
    INNER JOIN payroll_month_locks
      ON payroll_month_locks.store_id = attendance.store_id
     AND payroll_month_locks.target_month = substr(attendance.local_date, 1, 7)
    WHERE attendance.staff_id = OLD.staff_id
      AND attendance.local_date >= OLD.effective_from
      AND (OLD.effective_to IS NULL OR attendance.local_date <= OLD.effective_to)
)
OR EXISTS (
    SELECT 1
    FROM attendance
    INNER JOIN payroll_month_locks
      ON payroll_month_locks.store_id = attendance.store_id
     AND payroll_month_locks.target_month = substr(attendance.local_date, 1, 7)
    WHERE attendance.staff_id = NEW.staff_id
      AND attendance.local_date >= NEW.effective_from
      AND (NEW.effective_to IS NULL OR attendance.local_date <= NEW.effective_to)
)
BEGIN
    SELECT RAISE(ABORT, 'payroll month is locked');
END;

CREATE TRIGGER wage_delete_reject_locked_payroll_month
BEFORE DELETE ON wage_history
WHEN EXISTS (
    SELECT 1
    FROM attendance
    INNER JOIN payroll_month_locks
      ON payroll_month_locks.store_id = attendance.store_id
     AND payroll_month_locks.target_month = substr(attendance.local_date, 1, 7)
    WHERE attendance.staff_id = OLD.staff_id
      AND attendance.local_date >= OLD.effective_from
      AND (OLD.effective_to IS NULL OR attendance.local_date <= OLD.effective_to)
)
BEGIN
    SELECT RAISE(ABORT, 'payroll month is locked');
END;
