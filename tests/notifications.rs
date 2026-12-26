use chrono::NaiveDate;
use pallog::db::connect_and_migrate;
use pallog::notifications::{
    NotificationDraft, NotificationOutboxError, SafeDeliveryError, SmtpAuth, SmtpSettings,
    begin_notification_attempt, enqueue_due_shift_reminders, enqueue_notification,
    get_notification, mark_notification_failed, mark_notification_sent,
    process_notification_outbox_with_sender, run_shift_reminder_job_at,
};
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

#[test]
fn smtp_settings_accept_safe_host_port_and_single_mailbox() {
    let settings = SmtpSettings {
        host: "mail.example.test".to_owned(),
        port: 587,
        sender: "noreply@example.test".to_owned(),
    };

    assert!(settings.validate().is_ok());
}

#[test]
fn smtp_settings_reject_unsafe_or_invalid_fields() {
    for settings in [
        SmtpSettings {
            host: " mail.example.test".to_owned(),
            port: 587,
            sender: "noreply@example.test".to_owned(),
        },
        SmtpSettings {
            host: "mail.example.test\r\nX-Evil: yes".to_owned(),
            port: 587,
            sender: "noreply@example.test".to_owned(),
        },
        SmtpSettings {
            host: "mail.example.test".to_owned(),
            port: 0,
            sender: "noreply@example.test".to_owned(),
        },
        SmtpSettings {
            host: "mail.example.test".to_owned(),
            port: 587,
            sender: "PalLog <noreply@example.test>".to_owned(),
        },
        SmtpSettings {
            host: "mail.example.test".to_owned(),
            port: 587,
            sender: "noreply@example.test\r\nBcc:evil@example.test".to_owned(),
        },
    ] {
        assert!(settings.validate().is_err(), "{settings:?}");
    }
}

#[test]
fn smtp_auth_debug_only_reports_whether_a_password_is_configured() {
    let secret = "smtp-secret-must-never-be-printed";
    let configured = SmtpAuth::from_password(Some(secret.to_owned()));
    let missing = SmtpAuth::from_password(None);

    assert!(configured.is_configured());
    assert!(!missing.is_configured());
    assert!(!format!("{configured:?}").contains(secret));
    assert!(format!("{configured:?}").contains("password_configured: true"));
}

#[tokio::test]
async fn notification_outbox_migration_enforces_status_dedupe_and_staff_scope() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('U1', 'User 1', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("target staff should exist");

    insert_notification(&pool, "N1", "shift-deadline:U1:2026-11")
        .await
        .expect("valid pending notification should be accepted");
    let status: String =
        sqlx::query_scalar("SELECT status FROM notification_outbox WHERE notification_id = 'N1'")
            .fetch_one(&pool)
            .await
            .expect("notification should be present");
    assert_eq!(status, "pending");

    assert!(
        insert_notification(&pool, "N2", "shift-deadline:U1:2026-11")
            .await
            .is_err()
    );
    assert!(sqlx::query(
        "INSERT INTO notification_outbox (notification_id, deduplication_key, kind, target_staff_id, target_month, recipient, subject, body_text, status) VALUES ('N3', 'invalid-status', 'shift_deadline', 'U1', '2026-11', 'u1@example.test', 'subject', 'body', 'queued')",
    )
    .execute(&pool)
    .await
    .is_err());
    assert!(sqlx::query(
        "INSERT INTO notification_outbox (notification_id, deduplication_key, kind, target_staff_id, target_month, recipient, subject, body_text) VALUES ('N4', 'unknown-staff', 'shift_deadline', 'MISSING', '2026-11', 'u1@example.test', 'subject', 'body')",
    )
    .execute(&pool)
    .await
    .is_err());
    assert!(sqlx::query(
        "INSERT INTO notification_outbox (notification_id, deduplication_key, kind, target_staff_id, target_month, recipient, subject, body_text, attempt_count) VALUES ('N5', 'negative-attempts', 'shift_deadline', 'U1', '2026-11', 'u1@example.test', 'subject', 'body', -1)",
    )
    .execute(&pool)
    .await
    .is_err());
    assert!(sqlx::query(
        "INSERT INTO notification_outbox (notification_id, deduplication_key, kind, target_staff_id, target_month, recipient, subject, body_text) VALUES ('N6', 'bad-month', 'shift_deadline', 'U1', '2026-13', 'u1@example.test', 'subject', 'body')",
    )
    .execute(&pool)
    .await
    .is_err());
    let pending_index: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'notification_outbox_by_status_created'",
    )
    .fetch_one(&pool)
    .await
    .expect("outbox status index should be queryable");
    assert_eq!(pending_index, 1);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn notification_outbox_is_idempotent_and_tracks_send_attempts() {
    let (pool, path) = test_database().await;
    seed_notification_staff(&pool).await;
    let draft = notification_draft("shift-deadline:U1:2026-11", "U1");

    let pending = enqueue_notification(&pool, &draft)
        .await
        .expect("notification should be enqueued");
    assert_eq!(pending.status, "pending");
    assert_eq!(pending.attempt_count, 0);
    assert!(pending.sent_at.is_none());

    let duplicate = NotificationDraft {
        subject: "different replay must not overwrite the original".to_owned(),
        ..draft.clone()
    };
    let duplicate_result = enqueue_notification(&pool, &duplicate)
        .await
        .expect("duplicate key should return the existing notification");
    assert_eq!(duplicate_result.notification_id, pending.notification_id);
    assert_eq!(duplicate_result.subject, pending.subject);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification_outbox WHERE deduplication_key = 'shift-deadline:U1:2026-11'",
    )
    .fetch_one(&pool)
    .await
    .expect("duplicate notification count should be readable");
    assert_eq!(count, 1);
    let mut invalid_month = draft.clone();
    invalid_month.target_month = "2026-1".to_owned();
    assert!(matches!(
        enqueue_notification(&pool, &invalid_month).await,
        Err(NotificationOutboxError::InvalidInput)
    ));
    assert!(matches!(
        begin_notification_attempt(&pool, "missing-notification").await,
        Err(NotificationOutboxError::NotFound)
    ));
    assert!(matches!(
        mark_notification_sent(&pool, &pending.notification_id).await,
        Err(NotificationOutboxError::InvalidTransition)
    ));

    let sending = begin_notification_attempt(&pool, &pending.notification_id)
        .await
        .expect("pending notification should begin sending");
    assert_eq!(sending.status, "sending");
    assert_eq!(sending.attempt_count, 1);
    assert!(sending.last_error.is_none());
    let sent = mark_notification_sent(&pool, &pending.notification_id)
        .await
        .expect("sending notification should complete");
    assert_eq!(sent.status, "sent");
    assert_eq!(sent.attempt_count, 1);
    assert!(sent.sent_at.is_some());
    assert!(matches!(
        begin_notification_attempt(&pool, &pending.notification_id).await,
        Err(NotificationOutboxError::InvalidTransition)
    ));

    let retry_draft = notification_draft("retry:U1:2026-11", "U1");
    let pending_retry = enqueue_notification(&pool, &retry_draft)
        .await
        .expect("second notification should be enqueued");
    begin_notification_attempt(&pool, &pending_retry.notification_id)
        .await
        .expect("first retry notification attempt should start");
    let failed = mark_notification_failed(
        &pool,
        &pending_retry.notification_id,
        SafeDeliveryError::TemporarySmtpFailure,
    )
    .await
    .expect("temporary SMTP failure should be recorded");
    assert_eq!(failed.status, "failed");
    assert_eq!(failed.attempt_count, 1);
    assert_eq!(failed.last_error.as_deref(), Some("temporary_smtp_failure"));

    let retrying = begin_notification_attempt(&pool, &pending_retry.notification_id)
        .await
        .expect("failed notification should be retryable");
    assert_eq!(retrying.status, "sending");
    assert_eq!(retrying.attempt_count, 2);
    let sent_after_retry = mark_notification_sent(&pool, &pending_retry.notification_id)
        .await
        .expect("retry should complete");
    assert_eq!(sent_after_retry.status, "sent");
    assert_eq!(sent_after_retry.attempt_count, 2);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn notification_outbox_claim_is_single_winner_and_db_errors_do_not_advance_state() {
    let (pool, path) = test_database().await;
    seed_notification_staff(&pool).await;

    sqlx::query(
        "CREATE TRIGGER reject_notification_insert BEFORE INSERT ON notification_outbox WHEN NEW.deduplication_key = 'insert-failure:U1:2026-11' BEGIN SELECT RAISE(ABORT, 'database unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("insert failure trigger should be created");
    assert!(matches!(
        enqueue_notification(
            &pool,
            &notification_draft("insert-failure:U1:2026-11", "U1")
        )
        .await,
        Err(NotificationOutboxError::Database(_))
    ));

    let pending = enqueue_notification(&pool, &notification_draft("single-claim:U1:2026-11", "U1"))
        .await
        .expect("notification should be enqueued");

    let (claim_one, claim_two) = tokio::join!(
        begin_notification_attempt(&pool, &pending.notification_id),
        begin_notification_attempt(&pool, &pending.notification_id)
    );
    assert_eq!(
        usize::from(claim_one.is_ok()) + usize::from(claim_two.is_ok()),
        1
    );
    assert_eq!(
        usize::from(matches!(
            claim_one,
            Err(NotificationOutboxError::InvalidTransition)
        )) + usize::from(matches!(
            claim_two,
            Err(NotificationOutboxError::InvalidTransition)
        )),
        1
    );
    let sending = get_notification(&pool, &pending.notification_id)
        .await
        .expect("notification should be readable")
        .expect("claimed notification should exist");
    assert_eq!(sending.status, "sending");
    assert_eq!(sending.attempt_count, 1);

    sqlx::query(
        "CREATE TRIGGER reject_notification_claim BEFORE UPDATE ON notification_outbox WHEN NEW.notification_id = 'N-CLAIM-FAIL' AND NEW.status = 'sending' BEGIN SELECT RAISE(ABORT, 'database unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("claim failure trigger should be created");
    let pending_claim_failure =
        enqueue_notification(&pool, &notification_draft("claim-failure:U1:2026-11", "U1"))
            .await
            .expect("claim-failure notification should be enqueued");
    sqlx::query(
        "UPDATE notification_outbox SET notification_id = 'N-CLAIM-FAIL' WHERE notification_id = ?",
    )
    .bind(&pending_claim_failure.notification_id)
    .execute(&pool)
    .await
    .expect("claim-failure ID should be changed");
    assert!(matches!(
        begin_notification_attempt(&pool, "N-CLAIM-FAIL").await,
        Err(NotificationOutboxError::Database(_))
    ));
    let after_claim_error = get_notification(&pool, "N-CLAIM-FAIL")
        .await
        .expect("claim-failure state should be readable")
        .expect("claim-failure notification should remain present");
    assert_eq!(after_claim_error.status, "pending");
    assert_eq!(after_claim_error.attempt_count, 0);

    sqlx::query(
        "CREATE TRIGGER reject_notification_sent BEFORE UPDATE ON notification_outbox WHEN NEW.notification_id = 'N-DB-FAIL' AND NEW.status = 'sent' BEGIN SELECT RAISE(ABORT, 'database unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("status failure trigger should be created");
    let pending_db_failure =
        enqueue_notification(&pool, &notification_draft("db-failure:U1:2026-11", "U1"))
            .await
            .expect("second notification should be enqueued");
    sqlx::query(
        "UPDATE notification_outbox SET notification_id = 'N-DB-FAIL' WHERE notification_id = ?",
    )
    .bind(&pending_db_failure.notification_id)
    .execute(&pool)
    .await
    .expect("test notification ID should be changed");
    begin_notification_attempt(&pool, "N-DB-FAIL")
        .await
        .expect("second notification should begin sending");
    assert!(matches!(
        mark_notification_sent(&pool, "N-DB-FAIL").await,
        Err(NotificationOutboxError::Database(_))
    ));
    let after_db_error = get_notification(&pool, "N-DB-FAIL")
        .await
        .expect("state should remain readable")
        .expect("notification should remain in the outbox");
    assert_eq!(after_db_error.status, "sending");
    assert!(after_db_error.sent_at.is_none());

    sqlx::query(
        "CREATE TRIGGER reject_notification_failed BEFORE UPDATE ON notification_outbox WHEN NEW.notification_id = 'N-FAIL-DB' AND NEW.status = 'failed' BEGIN SELECT RAISE(ABORT, 'database unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("failure transition trigger should be created");
    let pending_failure_transition = enqueue_notification(
        &pool,
        &notification_draft("failed-transition:U1:2026-11", "U1"),
    )
    .await
    .expect("failed-transition notification should be enqueued");
    sqlx::query(
        "UPDATE notification_outbox SET notification_id = 'N-FAIL-DB' WHERE notification_id = ?",
    )
    .bind(&pending_failure_transition.notification_id)
    .execute(&pool)
    .await
    .expect("failed-transition ID should be changed");
    begin_notification_attempt(&pool, "N-FAIL-DB")
        .await
        .expect("failed-transition attempt should begin");
    assert!(matches!(
        mark_notification_failed(&pool, "N-FAIL-DB", SafeDeliveryError::TemporarySmtpFailure,)
            .await,
        Err(NotificationOutboxError::Database(_))
    ));
    let after_failure_error = get_notification(&pool, "N-FAIL-DB")
        .await
        .expect("failure-transition state should be readable")
        .expect("failure-transition notification should remain present");
    assert_eq!(after_failure_error.status, "sending");
    assert_eq!(after_failure_error.last_error, None);

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn shift_reminders_select_only_active_unsubmitted_staff_and_are_idempotent() {
    let (pool, path) = test_database().await;
    seed_notification_staff(&pool).await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('U2', 'User 2', 'u2@example.test', 'staff', 'active', '2026-01-01'), ('U3', 'User 3', 'u3@example.test', 'staff', 'inactive', '2026-01-01'), ('U4', 'User 4', NULL, 'staff', 'active', '2026-01-01'), ('U5', 'User 5', 'invalid', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("other notification recipients should exist");
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('shiftRequestDeadlineDay', '15', 'U1')",
    )
    .execute(&pool)
    .await
    .expect("shared deadline should be configured");
    sqlx::query(
        "INSERT INTO shift_requests (request_id, staff_id, target_month, request_date) VALUES ('R-U2', 'U2', '2026-11', '2026-11-01')",
    )
    .execute(&pool)
    .await
    .expect("submitted staff member should have one shift request");

    let today = NaiveDate::from_ymd_opt(2026, 11, 12).expect("valid reminder date");
    let enqueue_report = enqueue_due_shift_reminders(&pool, today)
        .await
        .expect("due reminders should enqueue")
        .expect("deadline should be three days away");
    assert_eq!(enqueue_report.target_month, "2026-11");
    assert_eq!(enqueue_report.eligible, 1);
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT target_staff_id, target_month, recipient FROM notification_outbox ORDER BY target_staff_id",
    )
    .fetch_all(&pool)
    .await
    .expect("notification recipients should be queryable");
    assert_eq!(
        rows,
        vec![(
            "U1".to_owned(),
            "2026-11".to_owned(),
            "u1@example.test".to_owned()
        )]
    );
    let body: String = sqlx::query_scalar(
        "SELECT body_text FROM notification_outbox WHERE target_staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .expect("reminder body should be readable");
    assert!(body.contains("2026年11月15日"));

    let repeated_report = enqueue_due_shift_reminders(&pool, today)
        .await
        .expect("repeated reminder job should be idempotent")
        .expect("deadline should remain three days away");
    assert_eq!(repeated_report.target_month, "2026-11");
    assert_eq!(repeated_report.eligible, 1);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_outbox")
        .fetch_one(&pool)
        .await
        .expect("outbox size should be readable");
    assert_eq!(count, 1);

    let sent_to = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sent_to_for_worker = sent_to.clone();
    let delivery = process_notification_outbox_with_sender(&pool, today, move |notification| {
        let sent_to = sent_to_for_worker.clone();
        async move {
            sent_to
                .lock()
                .expect("mail sandbox capture should remain available")
                .push((notification.target_staff_id, notification.recipient));
            Ok(())
        }
    })
    .await
    .expect("eligible reminder should be sent through the mail sandbox");
    assert_eq!(delivery.attempted, 1);
    assert_eq!(delivery.sent, 1);
    assert_eq!(delivery.failed, 0);
    assert_eq!(
        *sent_to
            .lock()
            .expect("captured recipients should be readable"),
        vec![("U1".to_owned(), "u1@example.test".to_owned())]
    );

    let third_report = enqueue_due_shift_reminders(&pool, today)
        .await
        .expect("third enqueue run should remain idempotent")
        .expect("deadline should still be three days away");
    assert_eq!(third_report.eligible, 1);
    let repeated_sends = Arc::new(AtomicUsize::new(0));
    let repeated_sends_for_worker = repeated_sends.clone();
    let repeated_delivery = process_notification_outbox_with_sender(&pool, today, move |_| {
        let repeated_sends = repeated_sends_for_worker.clone();
        async move {
            repeated_sends.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    })
    .await
    .expect("rerunning the job should not fail");
    assert_eq!(repeated_delivery.attempted, 0);
    assert_eq!(repeated_delivery.sent, 0);
    assert_eq!(repeated_sends.load(Ordering::SeqCst), 0);
    let sent_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_outbox WHERE status = 'sent'")
            .fetch_one(&pool)
            .await
            .expect("sent reminder count should be readable");
    assert_eq!(sent_count, 1);

    assert_eq!(
        enqueue_due_shift_reminders(
            &pool,
            NaiveDate::from_ymd_opt(2026, 11, 11).expect("valid non-due date")
        )
        .await
        .expect("non-due day should not enqueue"),
        None
    );
    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn reminder_job_keeps_due_rows_pending_when_smtp_is_not_configured() {
    let (pool, path) = test_database().await;
    seed_notification_staff(&pool).await;
    sqlx::query(
        "INSERT INTO global_settings (setting_key, setting_value, updated_by) VALUES ('shiftRequestDeadlineDay', '15', 'U1')",
    )
    .execute(&pool)
    .await
    .expect("shared deadline should be configured");
    let now = NaiveDate::from_ymd_opt(2026, 11, 12)
        .unwrap()
        .and_hms_opt(3, 0, 0)
        .unwrap()
        .and_utc();

    let report = run_shift_reminder_job_at(&pool, &SmtpAuth::from_password(None), now)
        .await
        .expect("reminder job should queue without an SMTP secret");
    assert_eq!(report.target_month.as_deref(), Some("2026-11"));
    assert_eq!(report.pending, 1);
    assert!(!report.smtp_ready);
    assert_eq!(report.attempted, 0);
    let pending = sqlx::query_scalar::<_, String>(
        "SELECT status FROM notification_outbox WHERE target_staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .expect("notification status should be readable");
    assert_eq!(pending, "pending");

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn notification_outbox_worker_is_single_sender_and_retries_temporary_failure_daily() {
    let (pool, path) = test_database().await;
    seed_notification_staff(&pool).await;
    let pending = enqueue_notification(&pool, &notification_draft("worker:U1:2026-11", "U1"))
        .await
        .expect("notification should be enqueued");
    let today = current_tokyo_date();
    let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sends_one = sends.clone();
    let sends_two = sends.clone();
    let (run_one, run_two) = tokio::join!(
        process_notification_outbox_with_sender(&pool, today, move |_| {
            let sends = sends_one.clone();
            async move {
                sends.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }),
        process_notification_outbox_with_sender(&pool, today, move |_| {
            let sends = sends_two.clone();
            async move {
                sends.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        })
    );
    let run_one = run_one.expect("first worker run should not fail");
    let run_two = run_two.expect("second worker run should not fail");
    assert_eq!(run_one.sent + run_two.sent, 1);
    assert_eq!(sends.load(Ordering::SeqCst), 1);
    assert_eq!(
        get_notification(&pool, &pending.notification_id)
            .await
            .expect("notification should be readable")
            .expect("notification should exist")
            .status,
        "sent"
    );
    let repeat = process_notification_outbox_with_sender(&pool, today, |_| async { Ok(()) })
        .await
        .expect("repeated worker run should not fail");
    assert_eq!(repeat.attempted, 0);

    let retry = enqueue_notification(&pool, &notification_draft("worker-retry:U1:2026-11", "U1"))
        .await
        .expect("retry notification should be enqueued");
    let failed = process_notification_outbox_with_sender(&pool, today, |_| async {
        Err(SafeDeliveryError::TemporarySmtpFailure)
    })
    .await
    .expect("temporary failure should persist in the outbox");
    assert_eq!(failed.failed, 1);
    let failed_record = get_notification(&pool, &retry.notification_id)
        .await
        .expect("temporary failure state should be readable")
        .expect("temporary failure notification should remain in the outbox");
    assert_eq!(failed_record.status, "failed");
    assert!(failed_record.sent_at.is_none());
    let retry_same_day =
        process_notification_outbox_with_sender(&pool, today, |_| async { Ok(()) })
            .await
            .expect("same-day run should not retry the temporary failure");
    assert_eq!(retry_same_day.attempted, 0);
    let next_day = today.succ_opt().expect("next date should exist");
    let retried = process_notification_outbox_with_sender(&pool, next_day, |_| async { Ok(()) })
        .await
        .expect("next-day run should retry a temporary SMTP failure");
    assert_eq!(retried.sent, 1);
    let after_retry = get_notification(&pool, &retry.notification_id)
        .await
        .expect("retry row should be readable")
        .expect("retry row should exist");
    assert_eq!(after_retry.status, "sent");
    assert_eq!(after_retry.attempt_count, 2);

    let unknown = enqueue_notification(
        &pool,
        &notification_draft("worker-unknown:U1:2026-11", "U1"),
    )
    .await
    .expect("unknown-outcome notification should be enqueued");
    let uncertain = process_notification_outbox_with_sender(&pool, today, |_| async {
        Err(SafeDeliveryError::DeliveryOutcomeUnknown)
    })
    .await
    .expect("unknown delivery outcome should be stored safely");
    assert_eq!(uncertain.failed, 1);
    sqlx::query("UPDATE notification_outbox SET updated_at = '2000-01-01 00:00:00' WHERE notification_id = ?")
        .bind(&unknown.notification_id)
        .execute(&pool)
        .await
        .expect("unknown outcome should be made older than the retry date");
    let no_unknown_retry =
        process_notification_outbox_with_sender(&pool, next_day, |_| async { Ok(()) })
            .await
            .expect("unknown outcome should not be retried automatically");
    assert_eq!(no_unknown_retry.attempted, 0);
    let unknown_record = get_notification(&pool, &unknown.notification_id)
        .await
        .expect("unknown outcome should be readable")
        .expect("unknown outcome should remain stored");
    assert_eq!(
        unknown_record.last_error.as_deref(),
        Some("delivery_outcome_unknown")
    );

    let permanent = enqueue_notification(
        &pool,
        &notification_draft("worker-permanent:U1:2026-11", "U1"),
    )
    .await
    .expect("permanent-failure notification should be enqueued");
    let rejected = process_notification_outbox_with_sender(&pool, today, |_| async {
        Err(SafeDeliveryError::PermanentSmtpFailure)
    })
    .await
    .expect("permanent rejection should be stored safely");
    assert_eq!(rejected.failed, 1);
    let permanent_failure = get_notification(&pool, &permanent.notification_id)
        .await
        .expect("permanent failure state should be readable")
        .expect("permanent failure notification should remain in the outbox");
    assert_eq!(permanent_failure.status, "failed");
    assert!(permanent_failure.sent_at.is_none());
    sqlx::query("UPDATE notification_outbox SET updated_at = '2000-01-01 00:00:00' WHERE notification_id = ?")
        .bind(&permanent.notification_id)
        .execute(&pool)
        .await
        .expect("permanent failure should be made older than the retry date");
    let no_permanent_retry =
        process_notification_outbox_with_sender(&pool, next_day, |_| async { Ok(()) })
            .await
            .expect("permanent rejection should not be retried automatically");
    assert_eq!(no_permanent_retry.attempted, 0);
    let permanent_record = get_notification(&pool, &permanent.notification_id)
        .await
        .expect("permanent failure should be readable")
        .expect("permanent failure should remain stored");
    assert_eq!(
        permanent_record.last_error.as_deref(),
        Some("permanent_smtp_failure")
    );

    remove_test_database(pool, path).await;
}

#[tokio::test]
async fn accepted_smtp_with_failed_sent_update_remains_claimed_and_is_not_resent() {
    let (pool, path) = test_database().await;
    seed_notification_staff(&pool).await;
    let notification = enqueue_notification(
        &pool,
        &notification_draft("smtp-accepted-db-failure:U1:2026-11", "U1"),
    )
    .await
    .expect("notification should be enqueued");
    sqlx::query(
        "CREATE TRIGGER reject_smtp_accepted_sent BEFORE UPDATE ON notification_outbox WHEN NEW.status = 'sent' BEGIN SELECT RAISE(ABORT, 'database unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("sent-update failure trigger should be created");
    let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sends_for_attempt = sends.clone();
    assert!(matches!(
        process_notification_outbox_with_sender(&pool, current_tokyo_date(), move |_| {
            let sends = sends_for_attempt.clone();
            async move {
                sends.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        })
        .await,
        Err(NotificationOutboxError::Database(_))
    ));
    let sending = get_notification(&pool, &notification.notification_id)
        .await
        .expect("outbox should remain readable")
        .expect("notification should remain in the outbox");
    assert_eq!(sending.status, "sending");
    assert_eq!(sending.attempt_count, 1);
    assert_eq!(sends.load(Ordering::SeqCst), 1);
    let repeat =
        process_notification_outbox_with_sender(&pool, current_tokyo_date(), |_| async { Ok(()) })
            .await
            .expect("stuck sending notification should not be claimed again");
    assert_eq!(repeat.attempted, 0);
    assert_eq!(sends.load(Ordering::SeqCst), 1);

    remove_test_database(pool, path).await;
}

fn current_tokyo_date() -> NaiveDate {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock should be after Unix epoch");
    let timestamp = chrono::DateTime::<chrono::Utc>::from_timestamp(
        duration.as_secs() as i64,
        duration.subsec_nanos(),
    )
    .expect("system timestamp should be representable");
    timestamp
        .with_timezone(&chrono_tz::Asia::Tokyo)
        .date_naive()
}

fn notification_draft(deduplication_key: &str, target_staff_id: &str) -> NotificationDraft {
    NotificationDraft {
        deduplication_key: deduplication_key.to_owned(),
        kind: "shift_deadline".to_owned(),
        target_staff_id: target_staff_id.to_owned(),
        target_month: "2026-11".to_owned(),
        recipient: "u1@example.test".to_owned(),
        subject: "Shift request deadline".to_owned(),
        body_text: "Please submit your November shifts.".to_owned(),
    }
}

async fn seed_notification_staff(pool: &SqlitePool) {
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date, email) VALUES ('U1', 'User 1', 'staff', 'active', '2026-01-01', 'u1@example.test')",
    )
    .execute(pool)
    .await
    .expect("target staff should exist");
}

async fn insert_notification(
    pool: &SqlitePool,
    notification_id: &str,
    deduplication_key: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO notification_outbox (notification_id, deduplication_key, kind, target_staff_id, target_month, recipient, subject, body_text) VALUES (?, ?, 'shift_deadline', 'U1', '2026-11', 'u1@example.test', 'subject', 'body')",
    )
    .bind(notification_id)
    .bind(deduplication_key)
    .execute(pool)
    .await
    .map(|_| ())
}

async fn test_database() -> (SqlitePool, PathBuf) {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pallog-notification-test-{}-{id}.sqlite3",
        std::process::id()
    ));
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should connect and migrate");
    (pool, path)
}

async fn remove_test_database(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}
