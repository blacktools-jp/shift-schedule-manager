use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use pallog::auth::verify_passcode;
use pallog::bootstrap::{BootstrapError, bootstrap_initial_admin};
use pallog::db::connect_and_migrate;
use pallog::web::create_router;
use sqlx::SqlitePool;
use tower::ServiceExt;

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

fn database_path() -> PathBuf {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "pallog-bootstrap-test-{}-{id}.sqlite3",
        std::process::id()
    ))
}

fn run_bootstrap(database: &PathBuf, staff_id: &str, name: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pallog"))
        .args(["bootstrap-admin", "--staff-id", staff_id, "--name", name])
        .env("PALLOG_DATABASE_PATH", database)
        .env("PALLOG_BIND_ADDR", "not-an-address")
        .output()
        .expect("bootstrap command should launch")
}

async fn remove_database(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

#[test]
fn bootstrap_cli_creates_one_admin_and_stores_only_the_argon2id_hash() {
    let path = database_path();
    let output = run_bootstrap(&path, "ADMIN-1", "Initial Admin");
    assert!(output.status.success(), "bootstrap CLI should succeed");
    let stdout = String::from_utf8(output.stdout).expect("CLI output should be UTF-8");
    let passcode = stdout
        .lines()
        .find_map(|line| line.strip_prefix("One-time passcode: "))
        .expect("CLI should reveal the passcode exactly once");
    assert!(
        passcode.len() == 8 && passcode.bytes().all(|byte| byte.is_ascii_digit()),
        "CLI should return an eight-digit passcode"
    );
    assert_eq!(
        stdout
            .lines()
            .filter(|line| line.starts_with("One-time passcode:"))
            .count(),
        1,
        "CLI should print the passcode once"
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime should build");
    runtime.block_on(async {
        let pool = connect_and_migrate(&path)
            .await
            .expect("bootstrap database should be readable");
        let (staff_id, name, role, status): (String, String, String, String) =
            sqlx::query_as("SELECT staff_id, name, role, status FROM staff")
                .fetch_one(&pool)
                .await
                .expect("initial admin should exist");
        assert_eq!(
            (
                staff_id.as_str(),
                name.as_str(),
                role.as_str(),
                status.as_str()
            ),
            ("ADMIN-1", "Initial Admin", "admin", "active")
        );
        let hash: String =
            sqlx::query_scalar("SELECT password_hash FROM passcode_credentials WHERE staff_id = ?")
                .bind("ADMIN-1")
                .fetch_one(&pool)
                .await
                .expect("admin passcode hash should exist");
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert_ne!(hash, passcode);
        assert!(verify_passcode(passcode, &hash).expect("stored hash should verify"));
        let admin_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM staff WHERE role = 'admin' AND status = 'active'",
        )
        .fetch_one(&pool)
        .await
        .expect("active admin count should be queryable");
        assert_eq!(admin_count, 1);
        remove_database(pool, path.clone()).await;
    });
}

#[test]
fn bootstrap_cli_rejects_a_second_admin_and_never_prints_another_passcode() {
    let path = database_path();
    let first = run_bootstrap(&path, "ADMIN-1", "Initial Admin");
    assert!(first.status.success(), "first bootstrap should succeed");
    let second = run_bootstrap(&path, "ADMIN-2", "Second Admin");
    assert!(!second.status.success(), "second bootstrap should fail");
    assert!(
        second.stdout.is_empty(),
        "failed bootstrap must not reveal a code"
    );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime should build");
    runtime.block_on(async {
        let pool = connect_and_migrate(&path)
            .await
            .expect("database should remain readable");
        let staff_count: i64 = sqlx::query_scalar("SELECT count(*) FROM staff")
            .fetch_one(&pool)
            .await
            .expect("staff count should be queryable");
        assert_eq!(staff_count, 1);
        remove_database(pool, path.clone()).await;
    });
}

#[test]
fn bootstrap_cli_rejects_fixed_passcodes_and_invalid_arguments_before_database_creation() {
    let path = database_path();
    let output = Command::new(env!("CARGO_BIN_EXE_pallog"))
        .args([
            "bootstrap-admin",
            "--staff-id",
            "ADMIN-1",
            "--name",
            "Initial Admin",
            "--passcode",
            "00000000",
        ])
        .env("PALLOG_DATABASE_PATH", &path)
        .env("PALLOG_BIND_ADDR", "not-an-address")
        .output()
        .expect("bootstrap command should launch");
    assert!(
        !output.status.success(),
        "fixed passcode argument must be rejected"
    );
    assert!(
        output.stdout.is_empty(),
        "invalid arguments must not print a code"
    );
    assert!(
        !path.exists(),
        "invalid arguments must not create a database"
    );
}

#[tokio::test]
async fn initial_admin_bootstrap_is_not_exposed_as_an_http_route() {
    let path = database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    let response = create_router(pool.clone())
        .oneshot(
            Request::builder()
                .uri("/api/admin/bootstrap")
                .body(Body::empty())
                .expect("request should build"),
        )
        .await
        .expect("router should return a response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn bootstrap_service_rejects_invalid_input_and_serializes_concurrent_creation() {
    let path = database_path();
    let pool = connect_and_migrate(&path)
        .await
        .expect("test database should migrate");
    assert!(matches!(
        bootstrap_initial_admin(&pool, " ", "Initial Admin").await,
        Err(BootstrapError::InvalidInput)
    ));

    let first_pool = pool.clone();
    let second_pool = pool.clone();
    let (first, second) = tokio::join!(
        bootstrap_initial_admin(&first_pool, "ADMIN-1", "Initial Admin"),
        bootstrap_initial_admin(&second_pool, "ADMIN-2", "Other Admin"),
    );
    let successful = usize::from(first.is_ok()) + usize::from(second.is_ok());
    assert_eq!(successful, 1, "only one concurrent bootstrap may succeed");
    assert!(
        matches!(first, Ok(_) | Err(BootstrapError::ActiveAdminExists))
            && matches!(second, Ok(_) | Err(BootstrapError::ActiveAdminExists)),
        "losing bootstrap should report an existing active administrator"
    );

    let (staff_count, credential_count, admin_count): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM staff), (SELECT count(*) FROM passcode_credentials), (SELECT count(*) FROM staff WHERE role = 'admin' AND status = 'active')",
    )
    .fetch_one(&pool)
    .await
    .expect("bootstrap counts should be queryable");
    assert_eq!((staff_count, credential_count, admin_count), (1, 1, 1));
    remove_database(pool, path).await;
}
