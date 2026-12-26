use pallog::auth::{
    AdminStaffGoogleIdentityStatus, AuthIdentityError, PasscodeAttempt, PasscodeCredentialError,
    PasscodeError, admin_issue_or_reset_passcode, admin_read_google_identity_status,
    admin_unlink_google_identity, change_staff_passcode, create_session, csrf_token_valid,
    generate_initial_passcode, hash_passcode, issue_initial_passcode, link_google_identity,
    link_google_identity_for_session, passcode_login, resolve_google_staff_id,
    resolve_or_bootstrap_google_staff_id, resolve_session, revoke_session,
    unlink_google_identity_for_session, verify_passcode, verify_staff_passcode,
};
use pallog::db::connect_and_migrate;
use pallog::global_settings::{PasscodeLoginSettings, save_passcode_login_settings};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

fn new_database_path() -> PathBuf {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "pallog-auth-test-{}-{id}.sqlite3",
        std::process::id()
    ))
}

async fn test_database() -> (SqlitePool, PathBuf) {
    let path = new_database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("SQLite should connect and migrations should apply");
    (pool, path)
}

async fn seed_staff(pool: &SqlitePool, staff_id: &str, status: &str) {
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, ?, 'staff', ?, '2026-01-01')",
    )
    .bind(staff_id)
    .bind(format!("Staff {staff_id}"))
    .bind(status)
    .execute(pool)
    .await
    .expect("staff should be inserted");
}

async fn remove_database(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

#[tokio::test]
async fn google_subject_resolves_to_one_shared_active_staff_id() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;
    seed_staff(&pool, "U2", "inactive").await;

    link_google_identity(&pool, "U1", "google-sub-1")
        .await
        .expect("registered Google subject should link to U1");
    link_google_identity(&pool, "U2", "google-sub-2")
        .await
        .expect("inactive pre-registered identity can be linked by an admin later");

    assert_eq!(
        resolve_google_staff_id(&pool, "google-sub-1")
            .await
            .expect("active identity lookup should succeed")
            .as_deref(),
        Some("U1")
    );
    assert_eq!(
        resolve_google_staff_id(&pool, "google-sub-2")
            .await
            .expect("inactive identity lookup should succeed")
            .as_deref(),
        None
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn google_identity_rejects_empty_missing_and_duplicate_links() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;
    seed_staff(&pool, "U2", "active").await;

    assert!(matches!(
        link_google_identity(&pool, "U1", "").await,
        Err(AuthIdentityError::InvalidInput)
    ));
    assert!(matches!(
        link_google_identity(&pool, "MISSING", "google-sub-1").await,
        Err(AuthIdentityError::StaffNotFound)
    ));
    link_google_identity(&pool, "U1", "google-sub-1")
        .await
        .expect("first identity link should succeed");
    assert!(matches!(
        link_google_identity(&pool, "U2", "google-sub-1").await,
        Err(AuthIdentityError::Conflict)
    ));
    assert!(matches!(
        link_google_identity(&pool, "U1", "google-sub-2").await,
        Err(AuthIdentityError::Conflict)
    ));
    assert!(matches!(
        link_google_identity(&pool, "U1", "google-sub-1").await,
        Err(AuthIdentityError::Conflict)
    ));

    remove_database(pool, path).await;
}

#[tokio::test]
async fn google_identity_rejects_whitespace_and_control_characters() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;

    assert!(matches!(
        link_google_identity(&pool, " ", "google-sub-1").await,
        Err(AuthIdentityError::InvalidInput)
    ));
    assert!(matches!(
        link_google_identity(&pool, "U1", " google-sub-1").await,
        Err(AuthIdentityError::InvalidInput)
    ));
    assert!(matches!(
        link_google_identity(&pool, "U1", "google-sub-1\nforged").await,
        Err(AuthIdentityError::InvalidInput)
    ));
    assert!(matches!(
        resolve_google_staff_id(&pool, " ").await,
        Err(AuthIdentityError::InvalidInput)
    ));

    remove_database(pool, path).await;
}

#[tokio::test]
async fn google_identity_link_for_session_is_audited_and_never_accepts_subject_conflicts() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;
    seed_staff(&pool, "U2", "active").await;
    let session = create_session(&pool, "U1")
        .await
        .expect("active staff should receive a session");
    let actor = resolve_session(&pool, &session.session_token)
        .await
        .expect("session lookup should succeed")
        .expect("session should be active");

    link_google_identity_for_session(&pool, &actor, "google-sub-session")
        .await
        .expect("verified provider subject should link to the session owner");
    assert!(matches!(
        link_google_identity_for_session(&pool, &actor, "google-sub-session").await,
        Err(AuthIdentityError::Conflict)
    ));
    assert!(matches!(
        link_google_identity_for_session(&pool, &actor, "google-sub-another").await,
        Err(AuthIdentityError::Conflict)
    ));

    let identity: (String, String) = sqlx::query_as(
        "SELECT provider_subject, staff_id FROM auth_identities WHERE provider = 'google'",
    )
    .fetch_one(&pool)
    .await
    .expect("one identity should be stored");
    assert_eq!(identity, ("google-sub-session".to_owned(), "U1".to_owned()));
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'auth.google_identity.link' AND entity_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .expect("link audit should be queryable");
    assert_eq!(audit_count, 1);
    let audit_payload: (String, String) = sqlx::query_as(
        "SELECT before_json, after_json FROM audit_log WHERE action = 'auth.google_identity.link'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit_payload,
        (
            "{\"linked\":false}".to_owned(),
            "{\"linked\":true}".to_owned()
        )
    );
    assert!(!audit_payload.0.contains("google-sub-session"));
    assert!(!audit_payload.1.contains("google-sub-session"));

    assert!(matches!(
        link_google_identity_for_session(&pool, &actor, " ").await,
        Err(AuthIdentityError::InvalidInput)
    ));
    remove_database(pool, path).await;
}

#[tokio::test]
async fn google_identity_link_rolls_back_when_audit_fails_and_rejects_revoked_sessions() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;
    let session = create_session(&pool, "U1")
        .await
        .expect("active staff should receive a session");
    let actor = resolve_session(&pool, &session.session_token)
        .await
        .expect("session lookup should succeed")
        .expect("session should be active");
    sqlx::query(
        "CREATE TRIGGER reject_google_identity_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'auth.google_identity.link' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit failure trigger should be created");
    assert!(matches!(
        link_google_identity_for_session(&pool, &actor, "google-sub-rollback").await,
        Err(AuthIdentityError::Database)
    ));
    let identity_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(identity_count, 0);
    assert_eq!(audit_count, 0);
    sqlx::query("DROP TRIGGER reject_google_identity_audit")
        .execute(&pool)
        .await
        .unwrap();

    revoke_session(&pool, &session.session_token)
        .await
        .expect("session should be revocable");
    assert!(matches!(
        link_google_identity_for_session(&pool, &actor, "google-sub-revoked").await,
        Err(AuthIdentityError::SessionInvalid)
    ));
    remove_database(pool, path).await;
}

#[test]
fn generated_initial_passcode_has_eight_ascii_digits() {
    let passcode = generate_initial_passcode().expect("OS randomness should be available");

    assert_eq!(passcode.len(), 8);
    assert!(passcode.bytes().all(|byte| byte.is_ascii_digit()));
}

#[test]
fn passcode_hash_uses_argon2id_and_verifies_only_the_exact_code() {
    let hash = hash_passcode("01234567").expect("valid passcode should be hashed");

    assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert!(!hash.contains("01234567"));
    assert!(verify_passcode("01234567", &hash).expect("hash should verify"));
    assert!(
        !verify_passcode("76543210", &hash).expect("wrong passcode should be a normal mismatch")
    );
}

#[test]
fn passcode_hashing_rejects_non_eight_digit_codes_and_malformed_hashes() {
    for invalid in ["", "1234567", "123456789", "1234abcd", "１２３４５６７８"] {
        assert!(matches!(
            hash_passcode(invalid),
            Err(PasscodeError::InvalidInput)
        ));
    }
    assert!(matches!(
        verify_passcode("12345678", "not-a-phc-hash"),
        Err(PasscodeError::InvalidHash)
    ));
}

#[tokio::test]
async fn initial_passcode_is_returned_once_and_only_its_argon2id_hash_is_stored() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;

    let passcode = issue_initial_passcode(&pool, "U1")
        .await
        .expect("admin should be able to issue the first passcode");
    assert_eq!(passcode.len(), 8);
    assert!(passcode.bytes().all(|byte| byte.is_ascii_digit()));

    let stored_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM passcode_credentials WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .expect("passcode hash should be stored");
    assert!(stored_hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert!(!stored_hash.contains(&passcode));
    assert_eq!(
        verify_staff_passcode(&pool, "U1", &passcode)
            .await
            .expect("issued passcode should verify"),
        PasscodeAttempt::Authenticated
    );
    assert!(matches!(
        issue_initial_passcode(&pool, "U1").await,
        Err(PasscodeCredentialError::AlreadyConfigured)
    ));

    remove_database(pool, path).await;
}

#[tokio::test]
async fn twenty_concurrent_passcode_logins_succeed_without_sqlite_snapshot_conflicts() {
    let (pool, path) = test_database().await;
    let mut credentials = Vec::new();
    for index in 1..=20 {
        let staff_id = format!("U{index:02}");
        seed_staff(&pool, &staff_id, "active").await;
        let passcode = issue_initial_passcode(&pool, &staff_id)
            .await
            .expect("each test account should receive a passcode");
        credentials.push((staff_id, passcode));
    }

    let mut tasks = tokio::task::JoinSet::new();
    for (staff_id, passcode) in credentials {
        let pool = pool.clone();
        tasks.spawn(async move {
            passcode_login(&pool, &staff_id, &passcode, IpAddr::V4(Ipv4Addr::LOCALHOST)).await
        });
    }
    let mut successful = 0;
    while let Some(result) = tasks.join_next().await {
        assert!(
            result
                .expect("login task should not panic")
                .expect("concurrent passcode login should not fail")
                .is_some(),
            "valid passcode should create a session"
        );
        successful += 1;
    }
    assert_eq!(successful, 20);

    remove_database(pool, path).await;
}

#[tokio::test]
async fn passcode_authentication_uses_the_same_result_for_unknown_and_inactive_staff() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;
    seed_staff(&pool, "U2", "inactive").await;
    let inactive_passcode = issue_initial_passcode(&pool, "U2")
        .await
        .expect("an inactive staff member may be provisioned before activation");

    assert_eq!(
        verify_staff_passcode(&pool, "MISSING", "12345678")
            .await
            .expect("unknown account should be a normal authentication failure"),
        PasscodeAttempt::InvalidCredentials
    );
    assert_eq!(
        verify_staff_passcode(&pool, "U2", &inactive_passcode)
            .await
            .expect("inactive account should be a normal authentication failure"),
        PasscodeAttempt::InvalidCredentials
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn five_failed_attempts_lock_staff_passcode_for_fifteen_minutes() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;
    let passcode = issue_initial_passcode(&pool, "U1")
        .await
        .expect("initial passcode should be issued");
    let incorrect = if passcode == "00000000" {
        "11111111"
    } else {
        "00000000"
    };

    for _ in 0..5 {
        assert_eq!(
            verify_staff_passcode(&pool, "U1", incorrect)
                .await
                .expect("wrong passcode attempt should be recorded"),
            PasscodeAttempt::InvalidCredentials
        );
    }
    assert_eq!(
        verify_staff_passcode(&pool, "U1", &passcode)
            .await
            .expect("locked account should return a normal invalid response"),
        PasscodeAttempt::InvalidCredentials
    );
    let locked_until: i64 =
        sqlx::query_scalar("SELECT locked_until FROM passcode_credentials WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .expect("lock expiry should be stored");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock should be after the Unix epoch")
        .as_secs() as i64;
    assert!(locked_until >= now + 890);

    sqlx::query(
        "UPDATE passcode_credentials SET failed_window_started_at = ?, locked_until = ? WHERE staff_id = 'U1'",
    )
    .bind(now - 901)
    .bind(now - 1)
    .execute(&pool)
    .await
    .expect("test should expire the lock window");
    assert_eq!(
        verify_staff_passcode(&pool, "U1", &passcode)
            .await
            .expect("expired lock should allow a valid passcode"),
        PasscodeAttempt::Authenticated
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn staff_can_change_passcode_after_verifying_the_current_code() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;
    let initial = issue_initial_passcode(&pool, "U1")
        .await
        .expect("initial passcode should be issued");

    change_staff_passcode(&pool, "U1", &initial, "87654321")
        .await
        .expect("correct current passcode should allow changing it");
    assert_eq!(
        verify_staff_passcode(&pool, "U1", &initial)
            .await
            .expect("old passcode attempt should be recorded"),
        PasscodeAttempt::InvalidCredentials
    );
    assert_eq!(
        verify_staff_passcode(&pool, "U1", "87654321")
            .await
            .expect("new passcode should verify"),
        PasscodeAttempt::Authenticated
    );
    assert!(matches!(
        change_staff_passcode(&pool, "U1", "87654321", "bad").await,
        Err(PasscodeCredentialError::InvalidInput)
    ));

    remove_database(pool, path).await;
}

#[tokio::test]
async fn administrator_issues_and_resets_passcodes_with_atomic_audit_and_session_revocation() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADMIN', 'Admin', 'admin', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("active administrator should be inserted");
    seed_staff(&pool, "U1", "active").await;

    let first = admin_issue_or_reset_passcode(&pool, "ADMIN", "U1")
        .await
        .expect("administrator should issue the first code");
    assert_eq!(first.passcode().len(), 8);
    assert!(first.passcode().bytes().all(|byte| byte.is_ascii_digit()));
    assert!(!first.reset());
    let first_code = first.passcode().to_owned();
    let first_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM passcode_credentials WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .expect("only a credential hash should be stored");
    assert!(first_hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert!(!first_hash.contains(&first_code));
    drop(first);
    assert_eq!(
        verify_staff_passcode(&pool, "U1", &first_code)
            .await
            .expect("issued code should verify"),
        PasscodeAttempt::Authenticated
    );

    let session_one = create_session(&pool, "U1")
        .await
        .expect("target should receive a session");
    let session_two = create_session(&pool, "U1")
        .await
        .expect("target should receive another session");
    sqlx::query(
        "UPDATE passcode_credentials SET failed_attempts = 3, failed_window_started_at = 1000 WHERE staff_id = 'U1'",
    )
    .execute(&pool)
    .await
    .expect("test lockout state should be set");

    let reset = admin_issue_or_reset_passcode(&pool, "ADMIN", "U1")
        .await
        .expect("administrator should replace an existing code");
    assert!(reset.reset());
    let reset_code = reset.passcode().to_owned();
    assert_ne!(reset_code, first_code);
    let remaining_sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .expect("session count should be readable");
    assert_eq!(remaining_sessions, 0);
    let lockout: (i64, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT failed_attempts, failed_window_started_at, locked_until FROM passcode_credentials WHERE staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .expect("lockout state should be readable");
    assert_eq!(lockout, (0, None, None));
    assert_eq!(
        verify_staff_passcode(&pool, "U1", &first_code)
            .await
            .expect("old code should be rejected"),
        PasscodeAttempt::InvalidCredentials
    );
    assert_eq!(
        verify_staff_passcode(&pool, "U1", &reset_code)
            .await
            .expect("new code should verify"),
        PasscodeAttempt::Authenticated
    );
    let audits: Vec<(String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT action, entity_type, entity_id, target_staff_id, before_json, after_json FROM audit_log WHERE entity_type = 'passcode_credential' ORDER BY rowid",
    )
    .fetch_all(&pool)
    .await
    .expect("passcode audit rows should be readable");
    assert_eq!(
        audits,
        vec![
            (
                "passcode.issue".to_owned(),
                "passcode_credential".to_owned(),
                "U1".to_owned(),
                "U1".to_owned(),
                "{}".to_owned(),
                "{}".to_owned()
            ),
            (
                "passcode.reset".to_owned(),
                "passcode_credential".to_owned(),
                "U1".to_owned(),
                "U1".to_owned(),
                "{}".to_owned(),
                "{}".to_owned()
            ),
        ]
    );
    assert!(
        resolve_session(&pool, &session_one.session_token)
            .await
            .expect("revoked session lookup should succeed")
            .is_none()
    );
    assert!(
        resolve_session(&pool, &session_two.session_token)
            .await
            .expect("revoked session lookup should succeed")
            .is_none()
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn administrator_passcode_reset_rolls_back_when_audit_cannot_be_written() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADMIN', 'Admin', 'admin', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("active administrator should be inserted");
    seed_staff(&pool, "U1", "active").await;
    let old_code = issue_initial_passcode(&pool, "U1")
        .await
        .expect("existing credential should be created");
    let session = create_session(&pool, "U1")
        .await
        .expect("target should receive a session");
    sqlx::query(
        "CREATE TRIGGER reject_passcode_audit BEFORE INSERT ON audit_log WHEN NEW.entity_type = 'passcode_credential' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .expect("audit failure trigger should be created");

    assert!(matches!(
        admin_issue_or_reset_passcode(&pool, "ADMIN", "U1").await,
        Err(PasscodeCredentialError::Database)
    ));
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id = 'U1'")
        .fetch_one(&pool)
        .await
        .expect("session state should remain readable");
    assert_eq!(sessions, 1);
    assert!(
        resolve_session(&pool, &session.session_token)
            .await
            .expect("preexisting session should still resolve")
            .is_some()
    );
    assert_eq!(
        verify_staff_passcode(&pool, "U1", &old_code)
            .await
            .expect("old passcode should remain valid"),
        PasscodeAttempt::Authenticated
    );
    sqlx::query("DROP TRIGGER reject_passcode_audit")
        .execute(&pool)
        .await
        .expect("test trigger should be removed");

    remove_database(pool, path).await;
}

#[tokio::test]
async fn administrator_passcode_issue_requires_active_admin_and_active_target() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADMIN', 'Admin', 'admin', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .expect("active administrator should be inserted");
    seed_staff(&pool, "STAFF", "active").await;
    seed_staff(&pool, "INACTIVE", "inactive").await;

    assert!(matches!(
        admin_issue_or_reset_passcode(&pool, "STAFF", "STAFF").await,
        Err(PasscodeCredentialError::NotAuthorized)
    ));
    assert!(matches!(
        admin_issue_or_reset_passcode(&pool, "ADMIN", "INACTIVE").await,
        Err(PasscodeCredentialError::NotFound)
    ));
    assert!(matches!(
        admin_issue_or_reset_passcode(&pool, "ADMIN", "MISSING").await,
        Err(PasscodeCredentialError::NotFound)
    ));
    let credentials: i64 = sqlx::query_scalar("SELECT count(*) FROM passcode_credentials")
        .fetch_one(&pool)
        .await
        .unwrap();
    let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(credentials, 0);
    assert_eq!(audits, 0);

    remove_database(pool, path).await;
}

#[tokio::test]
async fn sessions_store_only_hashes_and_resolve_active_staff() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;

    let created = create_session(&pool, "U1")
        .await
        .expect("active staff should receive an opaque session");
    assert_eq!(created.session_token.len(), 64);
    assert!(
        created
            .session_token
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    );
    assert_eq!(created.csrf_token.len(), 64);
    assert_ne!(created.session_token, created.csrf_token);

    let (stored_session_hash, stored_csrf_hash): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT session_hash, csrf_hash FROM sessions WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .expect("session hashes should be stored");
    assert_eq!(stored_session_hash.len(), 32);
    assert_eq!(stored_csrf_hash.len(), 32);
    assert_ne!(stored_session_hash, created.session_token.as_bytes());
    assert_ne!(stored_csrf_hash, created.csrf_token.as_bytes());

    let resolved = resolve_session(&pool, &created.session_token)
        .await
        .expect("session lookup should succeed")
        .expect("active session should resolve");
    assert_eq!(resolved.staff_id(), "U1");
    assert!(!resolved.is_admin());
    assert!(csrf_token_valid(&resolved, &created.csrf_token));
    assert!(!csrf_token_valid(&resolved, "0".repeat(64).as_str()));

    revoke_session(&pool, &created.session_token)
        .await
        .expect("session should be revocable");
    assert!(
        resolve_session(&pool, &created.session_token)
            .await
            .expect("revoked lookup should succeed")
            .is_none()
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn sessions_expire_after_idle_or_absolute_deadline_and_inactive_staff_cannot_login() {
    let (pool, path) = test_database().await;
    seed_staff(&pool, "U1", "active").await;
    seed_staff(&pool, "U2", "inactive").await;

    let idle = create_session(&pool, "U1")
        .await
        .expect("active staff should receive a session");
    let absolute = create_session(&pool, "U1")
        .await
        .expect("active staff should receive another session");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock should be after the Unix epoch")
        .as_secs() as i64;
    let idle_hash = Sha256::digest(idle.session_token.as_bytes()).to_vec();
    let absolute_hash = Sha256::digest(absolute.session_token.as_bytes()).to_vec();
    sqlx::query("UPDATE sessions SET created_at = ?, last_seen_at = ? WHERE session_hash = ?")
        .bind(now - 1801)
        .bind(now - 1801)
        .bind(idle_hash)
        .execute(&pool)
        .await
        .expect("test should age the idle session");
    sqlx::query(
        "UPDATE sessions SET created_at = ?, last_seen_at = ?, expires_at = ? WHERE session_hash = ?",
    )
        .bind(now - 43201)
        .bind(now - 43201)
        .bind(now - 1)
        .bind(absolute_hash)
        .execute(&pool)
        .await
        .expect("test should expire the absolute session");

    assert!(
        resolve_session(&pool, &idle.session_token)
            .await
            .expect("idle expiration should be checked")
            .is_none()
    );
    assert!(
        resolve_session(&pool, &absolute.session_token)
            .await
            .expect("absolute expiration should be checked")
            .is_none()
    );
    assert!(create_session(&pool, "U2").await.is_err());

    remove_database(pool, path).await;
}

#[tokio::test]
async fn google_login_bootstraps_unlinked_active_staff_by_verified_email_and_pins_subject() {
    // Arrange
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES
            ('U1', 'Alice', 'alice@example.test', 'staff', 'active', '2026-01-01'),
            ('U2', 'Bob', 'Bob@Example.test', 'staff', 'active', '2026-01-01'),
            ('U3', 'Inactive', 'inactive@example.test', 'staff', 'inactive', '2026-01-01'),
            ('U4', 'Inactive Linked', 'inactive-linked@example.test', 'staff', 'inactive', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    link_google_identity(&pool, "U4", "google-sub-inactive")
        .await
        .unwrap();

    // Act (triangulation: two distinct accounts, case-insensitive match for U2)
    let first_u1 = resolve_or_bootstrap_google_staff_id(
        &pool,
        "google-sub-u1",
        Some("Alice@Example.Test"),
        true,
    )
    .await;
    let first_u2 = resolve_or_bootstrap_google_staff_id(
        &pool,
        "google-sub-u2",
        Some("bob@example.test"),
        true,
    )
    .await;
    let second_u1_changed_email = resolve_or_bootstrap_google_staff_id(
        &pool,
        "google-sub-u1",
        Some("changed-email@example.test"),
        true,
    )
    .await;

    // Assert
    assert_eq!(first_u1, Ok(Some("U1".to_owned())));
    assert_eq!(first_u2, Ok(Some("U2".to_owned())));
    assert_eq!(second_u1_changed_email, Ok(Some("U1".to_owned())));
    let stored_u1_sub: String = sqlx::query_scalar(
        "SELECT provider_subject FROM auth_identities WHERE provider = 'google' AND staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_u1_sub, "google-sub-u1");
    let audit_rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT target_staff_id, before_json, after_json FROM audit_log WHERE action = 'auth.google_identity.bootstrap_email' ORDER BY target_staff_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit_rows,
        vec![
            (
                "U1".to_owned(),
                "{\"linked\":false}".to_owned(),
                "{\"linked\":true,\"source\":\"verified_email\"}".to_owned(),
            ),
            (
                "U2".to_owned(),
                "{\"linked\":false}".to_owned(),
                "{\"linked\":true,\"source\":\"verified_email\"}".to_owned(),
            ),
        ]
    );
    for (_, before_json, after_json) in &audit_rows {
        assert!(!before_json.contains("example.test"));
        assert!(!after_json.contains("example.test"));
        assert!(!before_json.contains("google-sub"));
        assert!(!after_json.contains("google-sub"));
    }

    // Arrange / Act / Assert (negative & boundary cases)
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES ('U5', 'Unverified', 'unverified@example.test', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (sub, email, verified) in [
        ("sub-unverified", Some("unverified@example.test"), false),
        ("sub-empty", Some(""), true),
        ("sub-blank", Some("  "), true),
        ("sub-padded", Some(" unverified@example.test "), true),
        ("sub-ctrl", Some("unverified\n@example.test"), true),
        ("sub-no-at", Some("unverified.example.test"), true),
        ("sub-two-at", Some("a@b@example.test"), true),
        ("sub-unknown", Some("unknown@example.test"), true),
        ("sub-inactive", Some("inactive@example.test"), true),
        ("sub-steal-u1", Some("alice@example.test"), true),
        ("google-sub-inactive", Some("alice@example.test"), true),
        ("google-sub-inactive", None, true),
    ] {
        let resolved = resolve_or_bootstrap_google_staff_id(&pool, sub, email, verified).await;
        assert_eq!(
            resolved,
            Ok(None),
            "expected None for ({sub}, {email:?}, {verified})"
        );
    }
    assert_eq!(
        resolve_google_staff_id(&pool, "google-sub-u1")
            .await
            .unwrap()
            .as_deref(),
        Some("U1")
    );
    assert_eq!(
        resolve_google_staff_id(&pool, "sub-steal-u1")
            .await
            .unwrap(),
        None
    );

    // Arrange / Act / Assert (audit write failure rolls back auth_identities insert)
    sqlx::query(
        "CREATE TRIGGER reject_bootstrap_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'auth.google_identity.bootstrap_email' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let rollback_result = resolve_or_bootstrap_google_staff_id(
        &pool,
        "sub-rollback",
        Some("unverified@example.test"),
        true,
    )
    .await;
    assert_eq!(rollback_result, Err(AuthIdentityError::Database));
    assert_eq!(
        resolve_google_staff_id(&pool, "sub-rollback")
            .await
            .unwrap(),
        None
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn staff_google_identity_unlink_requires_usable_passcode_and_allows_relink() {
    // Arrange
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES
            ('ADMIN-1', 'Admin', 'admin', 'active', '2026-01-01'),
            ('U1', 'Staff 1', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    link_google_identity(&pool, "U1", "google-sub-initial")
        .await
        .unwrap();
    let session = create_session(&pool, "U1").await.unwrap();
    let actor = resolve_session(&pool, &session.session_token)
        .await
        .unwrap()
        .unwrap();

    // Act / Assert (no passcode configured -> LastAuthenticationMethod)
    let without_passcode = unlink_google_identity_for_session(&pool, &actor, true).await;
    assert_eq!(
        without_passcode,
        Err(AuthIdentityError::LastAuthenticationMethod)
    );
    assert!(
        without_passcode
            .unwrap_err()
            .to_string()
            .contains("last usable authentication method")
    );

    // Arrange: issue passcode, then disable passcode login globally
    let _passcode = issue_initial_passcode(&pool, "U1").await.unwrap();
    save_passcode_login_settings(
        &pool,
        "ADMIN-1",
        &PasscodeLoginSettings { enabled: false },
        true,
        true,
    )
    .await
    .unwrap();

    // Act / Assert (passcode disabled globally -> LastAuthenticationMethod)
    assert_eq!(
        unlink_google_identity_for_session(&pool, &actor, true).await,
        Err(AuthIdentityError::LastAuthenticationMethod)
    );
    // Re-enable globally, but process config has default_passcode_enabled=false -> still denied
    save_passcode_login_settings(
        &pool,
        "ADMIN-1",
        &PasscodeLoginSettings { enabled: true },
        true,
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        unlink_google_identity_for_session(&pool, &actor, false).await,
        Err(AuthIdentityError::LastAuthenticationMethod)
    );

    // Arrange / Act / Assert (audit failure rolls back delete)
    sqlx::query(
        "CREATE TRIGGER reject_unlink_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'auth.google_identity.unlink' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        unlink_google_identity_for_session(&pool, &actor, true).await,
        Err(AuthIdentityError::Database)
    );
    assert_eq!(
        resolve_google_staff_id(&pool, "google-sub-initial")
            .await
            .unwrap()
            .as_deref(),
        Some("U1")
    );
    sqlx::query("DROP TRIGGER reject_unlink_audit")
        .execute(&pool)
        .await
        .unwrap();

    // Act (usable passcode + valid session -> unlink succeeds, session stays active, relink succeeds)
    unlink_google_identity_for_session(&pool, &actor, true)
        .await
        .expect("staff with usable passcode should unlink");

    // Assert
    assert_eq!(
        resolve_google_staff_id(&pool, "google-sub-initial")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        unlink_google_identity_for_session(&pool, &actor, true).await,
        Err(AuthIdentityError::NotLinked)
    );
    assert!(
        resolve_session(&pool, &session.session_token)
            .await
            .unwrap()
            .is_some(),
        "self unlink must keep current browser session alive for immediate relink"
    );
    link_google_identity_for_session(&pool, &actor, "google-sub-new")
        .await
        .expect("staff should be able to relink a different Google account");
    assert_eq!(
        resolve_google_staff_id(&pool, "google-sub-new")
            .await
            .unwrap()
            .as_deref(),
        Some("U1")
    );
    let unlink_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'auth.google_identity.unlink' AND target_staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unlink_audit_count, 1);

    // Arrange / Act / Assert (revoked session -> SessionInvalid)
    revoke_session(&pool, &session.session_token).await.unwrap();
    assert_eq!(
        unlink_google_identity_for_session(&pool, &actor, true).await,
        Err(AuthIdentityError::SessionInvalid)
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn admin_google_identity_status_and_unlink_enforce_role_session_revocation_and_last_admin_guard()
 {
    // Arrange
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES
            ('ADMIN-1', 'Admin 1', NULL, 'admin', 'active', '2026-01-01'),
            ('ADMIN-INACTIVE', 'Inactive Admin', NULL, 'admin', 'inactive', '2026-01-01'),
            ('U1', 'Linked Staff', NULL, 'staff', 'active', '2026-01-01'),
            ('U2', 'Email Ready Staff', 'ready@example.test', 'staff', 'active', '2026-01-01'),
            ('U3', 'No Auth Staff', NULL, 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    link_google_identity(&pool, "ADMIN-1", "google-sub-admin")
        .await
        .unwrap();
    link_google_identity(&pool, "U1", "google-sub-u1")
        .await
        .unwrap();
    let _u1_session = create_session(&pool, "U1").await.unwrap();
    let _u2_passcode = issue_initial_passcode(&pool, "U2").await.unwrap();

    // Act / Assert: status read across three distinct target states + auth errors
    assert_eq!(
        admin_read_google_identity_status(&pool, "ADMIN-1", "U1").await,
        Ok(AdminStaffGoogleIdentityStatus {
            linked: true,
            passcode_configured: false,
            email_bootstrap_eligible: false,
        })
    );
    assert_eq!(
        admin_read_google_identity_status(&pool, "ADMIN-1", "U2").await,
        Ok(AdminStaffGoogleIdentityStatus {
            linked: false,
            passcode_configured: true,
            email_bootstrap_eligible: true,
        })
    );
    assert_eq!(
        admin_read_google_identity_status(&pool, "ADMIN-1", "U3").await,
        Ok(AdminStaffGoogleIdentityStatus {
            linked: false,
            passcode_configured: false,
            email_bootstrap_eligible: false,
        })
    );
    assert_eq!(
        admin_read_google_identity_status(&pool, "U1", "U2").await,
        Err(AuthIdentityError::NotAuthorized)
    );
    assert_eq!(
        admin_read_google_identity_status(&pool, "ADMIN-INACTIVE", "U2").await,
        Err(AuthIdentityError::NotAuthorized)
    );
    assert_eq!(
        admin_read_google_identity_status(&pool, "ADMIN-1", "MISSING").await,
        Err(AuthIdentityError::StaffNotFound)
    );

    // Act / Assert: admin self-unlink without passcode is rejected
    assert_eq!(
        admin_unlink_google_identity(&pool, "ADMIN-1", "ADMIN-1", true, true).await,
        Err(AuthIdentityError::LastAuthenticationMethod)
    );

    // Arrange: grant ADMIN-1 a passcode, add ADMIN-2 with Google only, disable passcode login globally
    let _admin1_passcode = issue_initial_passcode(&pool, "ADMIN-1").await.unwrap();
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADMIN-2', 'Admin 2', 'admin', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    link_google_identity(&pool, "ADMIN-2", "google-sub-admin2")
        .await
        .unwrap();
    save_passcode_login_settings(
        &pool,
        "ADMIN-1",
        &PasscodeLoginSettings { enabled: false },
        true,
        true,
    )
    .await
    .unwrap();

    // Act / Assert: ADMIN-1 unlinking ADMIN-2 leaves ADMIN-1 still able to log in via Google -> allowed
    admin_unlink_google_identity(&pool, "ADMIN-1", "ADMIN-2", true, true)
        .await
        .expect("ADMIN-1 still has Google login so unlinking ADMIN-2 is safe");
    // Now ADMIN-1 is the last usable admin while passcode is disabled -> self-unlink must fail
    assert_eq!(
        admin_unlink_google_identity(&pool, "ADMIN-1", "ADMIN-1", true, true).await,
        Err(AuthIdentityError::LastAuthenticationMethod)
    );
    assert_eq!(
        resolve_google_staff_id(&pool, "google-sub-admin")
            .await
            .unwrap()
            .as_deref(),
        Some("ADMIN-1")
    );

    // Act / Assert: audit failure rolls back admin unlink of U1
    sqlx::query(
        "CREATE TRIGGER reject_admin_unlink_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'auth.google_identity.admin_unlink' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        admin_unlink_google_identity(&pool, "ADMIN-1", "U1", true, true).await,
        Err(AuthIdentityError::Database)
    );
    assert_eq!(
        resolve_google_staff_id(&pool, "google-sub-u1")
            .await
            .unwrap()
            .as_deref(),
        Some("U1")
    );
    let u1_sessions_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(u1_sessions_before, 1);
    sqlx::query("DROP TRIGGER reject_admin_unlink_audit")
        .execute(&pool)
        .await
        .unwrap();

    // Act: admin unlinks passcode-less staff U1 -> allowed, revokes U1 sessions, records audit
    admin_unlink_google_identity(&pool, "ADMIN-1", "U1", true, true)
        .await
        .expect("admin should be able to unlink staff even without staff passcode");

    // Assert
    assert_eq!(
        resolve_google_staff_id(&pool, "google-sub-u1")
            .await
            .unwrap(),
        None
    );
    let u1_sessions_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions WHERE staff_id = 'U1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(u1_sessions_after, 0);
    assert_eq!(
        admin_unlink_google_identity(&pool, "ADMIN-1", "U1", true, true).await,
        Err(AuthIdentityError::NotLinked)
    );
    let admin_audit: (String, String, String) = sqlx::query_as(
        "SELECT actor_staff_id, before_json, after_json FROM audit_log WHERE action = 'auth.google_identity.admin_unlink' AND target_staff_id = 'U1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        admin_audit,
        (
            "ADMIN-1".to_owned(),
            "{\"linked\":true}".to_owned(),
            "{\"linked\":false}".to_owned(),
        )
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn google_identity_unlink_blocks_subsequent_automatic_email_bootstrap_until_cleared() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES
            ('ADMIN-1', 'Admin 1', NULL, 'admin', 'active', '2026-01-01'),
            ('U1', 'Staff 1', 'staff1@example.com', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let _admin_code = issue_initial_passcode(&pool, "ADMIN-1").await.unwrap();

    // 1. Initial login: bootstraps successfully via email
    let bootstrapped = resolve_or_bootstrap_google_staff_id(
        &pool,
        "google-sub-first",
        Some("staff1@example.com"),
        true,
    )
    .await
    .expect("initial bootstrap should succeed");
    assert_eq!(bootstrapped.as_deref(), Some("U1"));

    // 2. Admin unlinks Google identity
    admin_unlink_google_identity(&pool, "ADMIN-1", "U1", true, true)
        .await
        .expect("admin unlink should succeed");

    // 3. Immediately attempting to login with the same email must NOT automatically re-link
    let blocked_rebootstrap = resolve_or_bootstrap_google_staff_id(
        &pool,
        "google-sub-first",
        Some("staff1@example.com"),
        true,
    )
    .await
    .expect("bootstrap evaluation should run");
    assert_eq!(
        blocked_rebootstrap, None,
        "unlinked email must be blocked from immediate automatic re-bootstrap"
    );

    // 4. Also verify admin status reflects bootstrap eligibility is false
    let status = admin_read_google_identity_status(&pool, "ADMIN-1", "U1")
        .await
        .expect("status read should succeed");
    assert!(!status.linked);
    assert!(
        !status.email_bootstrap_eligible,
        "blocked email must not be reported as bootstrap eligible"
    );

    remove_database(pool, path).await;
}

#[tokio::test]
async fn staff_google_identity_unlink_revokes_other_sessions_of_same_staff() {
    let (pool, path) = test_database().await;
    sqlx::query(
        "INSERT INTO staff (staff_id, name, email, role, status, join_date) VALUES
            ('U1', 'Staff 1', 'staff1@example.com', 'staff', 'active', '2026-01-01')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let _first_passcode = issue_initial_passcode(&pool, "U1").await.unwrap();

    // Create session A and session B
    let session_a = create_session(&pool, "U1")
        .await
        .expect("session A should be created");
    let session_b = create_session(&pool, "U1")
        .await
        .expect("session B should be created");

    let actor_a = resolve_session(&pool, &session_a.session_token)
        .await
        .unwrap()
        .expect("session A should resolve");

    // Link Google identity
    link_google_identity_for_session(&pool, &actor_a, "google-sub-u1")
        .await
        .expect("link should succeed");

    // Unlink from session A
    unlink_google_identity_for_session(&pool, &actor_a, true)
        .await
        .expect("unlink should succeed");

    // Session A must remain valid
    let active_a = resolve_session(&pool, &session_a.session_token)
        .await
        .expect("session A resolution should succeed");
    assert_eq!(
        active_a.map(|s| s.staff_id().to_owned()),
        Some("U1".to_owned())
    );

    // Session B must have been revoked
    let active_b = resolve_session(&pool, &session_b.session_token)
        .await
        .expect("session B resolution should succeed");
    assert_eq!(
        active_b, None,
        "other sessions must be revoked on staff unlink"
    );

    remove_database(pool, path).await;
}
