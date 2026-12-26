use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pallog::db::connect_and_migrate;
use pallog::mcp_oauth::{
    McpConfig, McpOAuthError, client_name_for_redirect, exchange_authorization_code,
    is_allowed_redirect_uri, issue_authorization_code, redirect_host, refresh_token_pair,
    register_client, resolve_access_token,
};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

fn new_database_path() -> PathBuf {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "pallog-mcp-oauth-test-{}-{id}.sqlite3",
        std::process::id()
    ))
}

async fn open_database() -> (SqlitePool, PathBuf) {
    let path = new_database_path();
    let _ = std::fs::remove_file(&path);
    let pool = connect_and_migrate(&path)
        .await
        .expect("disposable database should migrate");
    (pool, path)
}

async fn remove_database(pool: SqlitePool, path: PathBuf) {
    pool.close().await;
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
}

#[test]
fn redirect_uri_rules_match_the_plan() {
    let cases = [
        ("https://agent.example/callback", true),
        ("https://agent.example/cb?x=1", true),
        ("http://127.0.0.1:8765/cb", true),
        ("http://localhost:3000/cb", true),
        ("http://agent.example/cb", false),
        ("https://agent.example/cb#x", false),
        ("https://a:b@agent.example/cb", false),
        ("myapp://cb", false),
        ("", false),
    ];
    for (uri, expected) in cases {
        assert_eq!(is_allowed_redirect_uri(uri), expected, "{uri}");
    }
    let too_long = format!("https://agent.example/{}", "a".repeat(2000));
    assert!(!is_allowed_redirect_uri(&too_long));
}

#[test]
fn redirect_host_is_lowercased() {
    assert_eq!(
        redirect_host("https://AGENT.example/cb"),
        Some("agent.example".to_owned())
    );
    assert_eq!(redirect_host("not a url"), None);
}

#[tokio::test]
async fn register_returns_mc_prefixed_id_and_stores_one_row() {
    let (pool, path) = open_database().await;
    let client = register_client(
        &pool,
        Some("MUSE"),
        &["https://agent.example/cb".to_owned()],
    )
    .await
    .expect("valid registration should succeed");

    assert_eq!(client.client_id.len(), 34);
    assert!(client.client_id.starts_with("MC"));
    assert!(
        client.client_id[2..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(client.client_name, "MUSE");
    assert_eq!(client.redirect_uris, vec!["https://agent.example/cb"]);

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_oauth_clients")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn register_without_name_uses_default_and_trims_name() {
    let (pool, path) = open_database().await;
    let uris = ["https://agent.example/cb".to_owned()];
    let default_named = register_client(&pool, None, &uris).await.unwrap();
    assert_eq!(default_named.client_name, "外部AI");
    let blank_named = register_client(&pool, Some("   "), &uris).await.unwrap();
    assert_eq!(blank_named.client_name, "外部AI");
    let trimmed = register_client(&pool, Some("  MUSE  "), &uris)
        .await
        .unwrap();
    assert_eq!(trimmed.client_name, "MUSE");
    remove_database(pool, path).await;
}

#[tokio::test]
async fn register_rejects_invalid_metadata_without_writing() {
    let (pool, path) = open_database().await;
    let ok = ["https://agent.example/cb".to_owned()];

    let zero: Vec<String> = Vec::new();
    assert_eq!(
        register_client(&pool, None, &zero).await,
        Err(McpOAuthError::InvalidClientMetadata)
    );

    let six: Vec<String> = (0..6)
        .map(|i| format!("https://agent.example/cb{i}"))
        .collect();
    assert_eq!(
        register_client(&pool, None, &six).await,
        Err(McpOAuthError::InvalidClientMetadata)
    );

    let duplicate = [
        "https://agent.example/cb".to_owned(),
        "https://agent.example/cb".to_owned(),
    ];
    assert_eq!(
        register_client(&pool, None, &duplicate).await,
        Err(McpOAuthError::InvalidClientMetadata)
    );

    let long_name = "あ".repeat(101);
    assert_eq!(
        register_client(&pool, Some(&long_name), &ok).await,
        Err(McpOAuthError::InvalidClientMetadata)
    );

    assert_eq!(
        register_client(&pool, None, &["http://evil.example/cb".to_owned()]).await,
        Err(McpOAuthError::InvalidClientMetadata)
    );

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_oauth_clients")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn register_rejects_when_500_clients_exist() {
    let (pool, path) = open_database().await;
    for i in 0..500 {
        sqlx::query(
            "INSERT INTO mcp_oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES (?, 'seed', '[\"https://agent.example/cb\"]', unixepoch())",
        )
        .bind(format!("MC{i:032x}"))
        .execute(&pool)
        .await
        .unwrap();
    }
    assert_eq!(
        register_client(&pool, None, &["https://agent.example/cb".to_owned()]).await,
        Err(McpOAuthError::TooManyClients)
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_oauth_clients")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 500);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn register_evicts_stale_unused_clients_when_the_cap_is_reached() {
    let (pool, path) = open_database().await;
    for i in 0..500 {
        sqlx::query(
            "INSERT INTO mcp_oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES (?, 'seed', '[\"https://agent.example/cb\"]', 0)",
        )
        .bind(format!("MC{i:032x}"))
        .execute(&pool)
        .await
        .unwrap();
    }
    register_client(&pool, None, &["https://agent.example/cb".to_owned()])
        .await
        .expect("unused registrations must not exhaust the cap forever");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_oauth_clients")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn redirect_lookup_is_exact_match_only() {
    let (pool, path) = open_database().await;
    let client = register_client(
        &pool,
        Some("MUSE"),
        &["https://agent.example/cb".to_owned()],
    )
    .await
    .unwrap();

    assert_eq!(
        client_name_for_redirect(&pool, &client.client_id, "https://agent.example/cb")
            .await
            .unwrap(),
        Some("MUSE".to_owned())
    );
    assert_eq!(
        client_name_for_redirect(&pool, &client.client_id, "https://agent.example/cb/extra")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        client_name_for_redirect(&pool, "MCunknown", "https://agent.example/cb")
            .await
            .unwrap(),
        None
    );
    remove_database(pool, path).await;
}

const REDIRECT: &str = "https://agent.example/cb";
const VERIFIER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-._~";

fn challenge_for(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

async fn insert_staff(pool: &SqlitePool, staff_id: &str, status: &str) {
    sqlx::query(
        "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES (?, 'Test Staff', 'staff', ?, '2024-01-01')",
    )
    .bind(staff_id)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

async fn count(pool: &SqlitePool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn client_and_staff(pool: &SqlitePool) -> (String, String) {
    let client = register_client(pool, Some("MUSE"), &[REDIRECT.to_owned()])
        .await
        .unwrap();
    insert_staff(pool, "S-ACTIVE", "active").await;
    (client.client_id, "S-ACTIVE".to_owned())
}

#[tokio::test]
async fn code_exchange_success_issues_hashed_tokens() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let code = issue_authorization_code(
        &pool,
        &client_id,
        &staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    let pair = exchange_authorization_code(&pool, &code, &client_id, REDIRECT, VERIFIER)
        .await
        .unwrap();

    assert_eq!(pair.expires_in, 3600);
    assert_ne!(pair.access_token, pair.refresh_token);
    assert_eq!(pair.access_token.len(), 64);
    assert_eq!(count(&pool, "mcp_oauth_codes").await, 0);
    assert_eq!(count(&pool, "mcp_oauth_tokens").await, 1);

    let stored_access: Vec<u8> = sqlx::query_scalar("SELECT access_hash FROM mcp_oauth_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        stored_access,
        Sha256::digest(pair.access_token.as_bytes()).to_vec()
    );
    remove_database(pool, path).await;
}

#[tokio::test]
async fn code_is_single_use() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let code = issue_authorization_code(
        &pool,
        &client_id,
        &staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    exchange_authorization_code(&pool, &code, &client_id, REDIRECT, VERIFIER)
        .await
        .unwrap();
    assert_eq!(
        exchange_authorization_code(&pool, &code, &client_id, REDIRECT, VERIFIER).await,
        Err(McpOAuthError::InvalidGrant)
    );
    assert_eq!(count(&pool, "mcp_oauth_tokens").await, 1);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn wrong_verifier_consumes_the_code() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let code = issue_authorization_code(
        &pool,
        &client_id,
        &staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    let other = "b".repeat(43);
    assert_eq!(
        exchange_authorization_code(&pool, &code, &client_id, REDIRECT, &other).await,
        Err(McpOAuthError::InvalidGrant)
    );
    assert_eq!(
        exchange_authorization_code(&pool, &code, &client_id, REDIRECT, VERIFIER).await,
        Err(McpOAuthError::InvalidGrant)
    );
    assert_eq!(count(&pool, "mcp_oauth_codes").await, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn wrong_redirect_or_client_is_invalid_grant() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let other_client = register_client(
        &pool,
        Some("Other"),
        &["https://other.example/cb".to_owned()],
    )
    .await
    .unwrap();
    let code = issue_authorization_code(
        &pool,
        &client_id,
        &staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    assert_eq!(
        exchange_authorization_code(
            &pool,
            &code,
            &client_id,
            "https://agent.example/other",
            VERIFIER
        )
        .await,
        Err(McpOAuthError::InvalidGrant)
    );
    let code2 = issue_authorization_code(
        &pool,
        &client_id,
        &staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    assert_eq!(
        exchange_authorization_code(&pool, &code2, &other_client.client_id, REDIRECT, VERIFIER)
            .await,
        Err(McpOAuthError::InvalidGrant)
    );
    remove_database(pool, path).await;
}

#[tokio::test]
async fn expired_code_is_invalid_grant() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let code = issue_authorization_code(
        &pool,
        &client_id,
        &staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    sqlx::query("UPDATE mcp_oauth_codes SET expires_at = 0")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        exchange_authorization_code(&pool, &code, &client_id, REDIRECT, VERIFIER).await,
        Err(McpOAuthError::InvalidGrant)
    );
    assert_eq!(count(&pool, "mcp_oauth_tokens").await, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn inactive_staff_is_rejected_at_exchange() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let code = issue_authorization_code(
        &pool,
        &client_id,
        &staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    sqlx::query("UPDATE staff SET status = 'inactive' WHERE staff_id = ?")
        .bind(&staff_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        exchange_authorization_code(&pool, &code, &client_id, REDIRECT, VERIFIER).await,
        Err(McpOAuthError::InvalidGrant)
    );
    assert_eq!(count(&pool, "mcp_oauth_tokens").await, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn short_verifier_is_invalid_request_and_keeps_code() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let code = issue_authorization_code(
        &pool,
        &client_id,
        &staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    assert_eq!(
        exchange_authorization_code(&pool, &code, &client_id, REDIRECT, &"a".repeat(42)).await,
        Err(McpOAuthError::InvalidRequest)
    );
    assert_eq!(count(&pool, "mcp_oauth_codes").await, 1);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn bad_challenge_is_invalid_request() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    assert_eq!(
        issue_authorization_code(&pool, &client_id, &staff_id, REDIRECT, &"a".repeat(42)).await,
        Err(McpOAuthError::InvalidRequest)
    );
    let plus = format!("{}+", "a".repeat(42));
    assert_eq!(
        issue_authorization_code(&pool, &client_id, &staff_id, REDIRECT, &plus).await,
        Err(McpOAuthError::InvalidRequest)
    );
    assert_eq!(count(&pool, "mcp_oauth_codes").await, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn issue_for_unregistered_redirect_is_invalid_client() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    assert_eq!(
        issue_authorization_code(
            &pool,
            &client_id,
            &staff_id,
            "https://agent.example/nope",
            &challenge_for(VERIFIER)
        )
        .await,
        Err(McpOAuthError::InvalidClient)
    );
    remove_database(pool, path).await;
}

#[tokio::test]
async fn issue_for_inactive_staff_is_invalid_grant() {
    let (pool, path) = open_database().await;
    let (client_id, _) = client_and_staff(&pool).await;
    insert_staff(&pool, "S-OFF", "inactive").await;
    assert_eq!(
        issue_authorization_code(
            &pool,
            &client_id,
            "S-OFF",
            REDIRECT,
            &challenge_for(VERIFIER)
        )
        .await,
        Err(McpOAuthError::InvalidGrant)
    );
    remove_database(pool, path).await;
}

#[tokio::test]
async fn issue_writes_audit_row() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    issue_authorization_code(
        &pool,
        &client_id,
        &staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    let row: (String, String, String, String) = sqlx::query_as(
        "SELECT action, entity_id, actor_staff_id, after_json FROM audit_log WHERE action = 'mcp.authorize'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.0, "mcp.authorize");
    assert_eq!(row.1, client_id);
    assert_eq!(row.2, staff_id);
    let after: serde_json::Value = serde_json::from_str(&row.3).unwrap();
    assert_eq!(after["redirectHost"], "agent.example");
    assert_eq!(after["clientName"], "MUSE");
    remove_database(pool, path).await;
}

#[tokio::test]
async fn audit_failure_issues_no_code() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    sqlx::query(
        "CREATE TRIGGER fail_mcp_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'mcp.authorize' BEGIN SELECT RAISE(ABORT, 'forced'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        issue_authorization_code(
            &pool,
            &client_id,
            &staff_id,
            REDIRECT,
            &challenge_for(VERIFIER)
        )
        .await,
        Err(McpOAuthError::Database)
    );
    assert_eq!(count(&pool, "mcp_oauth_codes").await, 0);
    remove_database(pool, path).await;
}

async fn issued_pair(
    pool: &SqlitePool,
    client_id: &str,
    staff_id: &str,
) -> pallog::mcp_oauth::McpTokenPair {
    let code = issue_authorization_code(
        pool,
        client_id,
        staff_id,
        REDIRECT,
        &challenge_for(VERIFIER),
    )
    .await
    .unwrap();
    exchange_authorization_code(pool, &code, client_id, REDIRECT, VERIFIER)
        .await
        .unwrap()
}

#[tokio::test]
async fn refresh_rotates_pair_and_reuse_is_rejected() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let first = issued_pair(&pool, &client_id, &staff_id).await;
    let second = refresh_token_pair(&pool, &first.refresh_token, &client_id)
        .await
        .unwrap();

    assert_ne!(second.access_token, first.access_token);
    assert_ne!(second.refresh_token, first.refresh_token);
    assert_eq!(count(&pool, "mcp_oauth_tokens").await, 1);
    assert!(
        resolve_access_token(&pool, &first.access_token)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        resolve_access_token(&pool, &second.access_token)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        refresh_token_pair(&pool, &first.refresh_token, &client_id).await,
        Err(McpOAuthError::InvalidGrant)
    );
    remove_database(pool, path).await;
}

#[tokio::test]
async fn refresh_with_other_client_revokes_the_pair() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let other = register_client(
        &pool,
        Some("Other"),
        &["https://other.example/cb".to_owned()],
    )
    .await
    .unwrap();
    let pair = issued_pair(&pool, &client_id, &staff_id).await;
    assert_eq!(
        refresh_token_pair(&pool, &pair.refresh_token, &other.client_id).await,
        Err(McpOAuthError::InvalidGrant)
    );
    assert_eq!(count(&pool, "mcp_oauth_tokens").await, 0);
    remove_database(pool, path).await;
}

#[tokio::test]
async fn expired_refresh_is_rejected() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let pair = issued_pair(&pool, &client_id, &staff_id).await;
    sqlx::query("UPDATE mcp_oauth_tokens SET refresh_expires_at = 0")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        refresh_token_pair(&pool, &pair.refresh_token, &client_id).await,
        Err(McpOAuthError::InvalidGrant)
    );
    remove_database(pool, path).await;
}

#[tokio::test]
async fn resolve_returns_owner_and_role() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let pair = issued_pair(&pool, &client_id, &staff_id).await;
    let owner = resolve_access_token(&pool, &pair.access_token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owner.staff_id, staff_id);
    assert_eq!(owner.role, "staff");
    assert_eq!(
        owner.token_hash.to_vec(),
        Sha256::digest(pair.access_token.as_bytes()).to_vec()
    );
    remove_database(pool, path).await;
}

#[tokio::test]
async fn resolve_rejects_expired_inactive_and_garbage() {
    let (pool, path) = open_database().await;
    let (client_id, staff_id) = client_and_staff(&pool).await;
    let pair = issued_pair(&pool, &client_id, &staff_id).await;
    assert!(
        resolve_access_token(&pool, "not-a-token")
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query("UPDATE mcp_oauth_tokens SET access_expires_at = 0")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        resolve_access_token(&pool, &pair.access_token)
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query("UPDATE mcp_oauth_tokens SET access_expires_at = 9999999999")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE staff SET status = 'inactive' WHERE staff_id = ?")
        .bind(&staff_id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        resolve_access_token(&pool, &pair.access_token)
            .await
            .unwrap()
            .is_none()
    );
    remove_database(pool, path).await;
}

#[test]
fn config_accepts_https_origin_and_loopback_http() {
    let config = McpConfig::new("https://a.test/").unwrap();
    assert_eq!(config.origin(), "https://a.test");
    assert_eq!(config.resource(), "https://a.test/mcp");
    assert_eq!(
        McpConfig::new("http://localhost:3000").unwrap().origin(),
        "http://localhost:3000"
    );
}

#[test]
fn config_rejects_bad_origins() {
    for bad in [
        "https://a.test/x",
        "http://a.test",
        "https://a.test?q=1",
        "https://a.test#f",
        "https://u:p@a.test",
        "",
        "ftp://a.test",
    ] {
        assert!(McpConfig::new(bad).is_err(), "{bad}");
    }
}
