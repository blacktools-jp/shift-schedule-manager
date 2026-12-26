use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use http_body_util::BodyExt;
use pallog::attachments::{AttachmentStore, StoredAttachment};
use pallog::auth::{NewSession, create_session};
use pallog::db::connect_and_migrate;
use pallog::store_expenses::{
    NewStoreExpense, StoreExpenseError, create_store_expense_with_attachment,
};
use pallog::web::create_router_with_attachment_store;
use serde_json::Value;
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
struct TestActor {
    router: axum::Router,
    session: NewSession,
}

impl TestActor {
    async fn request(&self, request: Request<Body>) -> axum::response::Response {
        let mut request = request;
        request.headers_mut().insert(
            "cookie",
            HeaderValue::from_str(&format!(
                "pallog_session={}; pallog_csrf={}",
                self.session.session_token, self.session.csrf_token
            ))
            .unwrap(),
        );
        request
            .headers_mut()
            .insert("host", HeaderValue::from_static("localhost"));
        request
            .headers_mut()
            .insert("origin", HeaderValue::from_static("http://localhost"));
        if request.method() != axum::http::Method::GET {
            request.headers_mut().insert(
                "x-csrf-token",
                HeaderValue::from_str(&self.session.csrf_token).unwrap(),
            );
        }
        self.router.clone().oneshot(request).await.unwrap()
    }
}

struct TestContext {
    pool: SqlitePool,
    db_path: PathBuf,
    attachment_path: PathBuf,
    admin_member: TestActor,
    admin_nonmember: TestActor,
    staff_member: TestActor,
}

impl TestContext {
    async fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "pallog-attachment-integration-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let db_path = base.join("pallog.sqlite3");
        let attachment_path = base.join("attachments");
        let pool = connect_and_migrate(&db_path).await.unwrap();
        let router = create_router_with_attachment_store(
            pool.clone(),
            AttachmentStore::new(&attachment_path),
        );
        sqlx::query(
            "INSERT INTO stores (store_id, name, timezone, status) VALUES ('S1', 'Store One', 'Asia/Tokyo', 'active'), ('S2', 'Store Two', 'Asia/Tokyo', 'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO staff (staff_id, name, role, status, join_date) VALUES ('ADMIN-1', 'Member Admin', 'admin', 'active', '2024-01-01'), ('ADMIN-2', 'Other Admin', 'admin', 'active', '2024-01-01'), ('STAFF-1', 'Store Staff', 'staff', 'active', '2024-01-01')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO staff_store_memberships (staff_id, store_id) VALUES ('ADMIN-1', 'S1'), ('ADMIN-2', 'S2'), ('STAFF-1', 'S1')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let actor = |session: NewSession| TestActor {
            router: router.clone(),
            session,
        };
        let admin_member = actor(create_session(&pool, "ADMIN-1").await.unwrap());
        let admin_nonmember = actor(create_session(&pool, "ADMIN-2").await.unwrap());
        let staff_member = actor(create_session(&pool, "STAFF-1").await.unwrap());
        Self {
            pool,
            db_path,
            attachment_path,
            admin_member,
            admin_nonmember,
            staff_member,
        }
    }

    async fn cleanup(self) {
        self.pool.close().await;
        let _ = std::fs::remove_dir_all(self.db_path.parent().unwrap());
    }
}

fn append_text_part(body: &mut Vec<u8>, boundary: &str, name: &str, value: &str) {
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        )
        .as_bytes(),
    );
}

fn multipart_expense(file: Option<&[u8]>) -> (String, Vec<u8>) {
    let boundary = "pallog-attachment-test-boundary";
    let mut body = Vec::new();
    append_text_part(&mut body, boundary, "targetMonth", "2026-11");
    append_text_part(&mut body, boundary, "label", "交通費");
    append_text_part(&mut body, boundary, "amountYen", "850");
    append_text_part(&mut body, boundary, "note", "領収書あり");
    if let Some(file) = file {
        let declared_type = if file.starts_with(b"%PDF-") {
            "application/pdf"
        } else if file.starts_with(&[0xff, 0xd8, 0xff]) {
            "image/jpeg"
        } else if file.starts_with(b"\x89PNG\r\n\x1a\n") {
            "image/png"
        } else {
            "application/octet-stream"
        };
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"receipt.bin\"\r\nContent-Type: {declared_type}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(file);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

fn upload_request(content_type: &str, body: Vec<u8>) -> Request<Body> {
    upload_request_for_store("S1", content_type, body)
}

fn upload_request_for_store(store_id: &str, content_type: &str, body: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(format!("/api/admin/stores/{store_id}/expenses"))
        .header("content-type", content_type)
        .body(Body::from(body))
        .unwrap()
}

async fn response_json(response: axum::response::Response) -> Value {
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[tokio::test]
async fn private_receipt_upload_download_is_store_scoped_and_audited() {
    let context = TestContext::new().await;
    let receipt = b"%PDF-1.7\nsynthetic receipt\n";
    let (content_type, body) = multipart_expense(Some(receipt));
    let created = context
        .admin_member
        .request(upload_request(&content_type, body))
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created = response_json(created).await;
    assert_eq!(created["storeId"], "S1");
    assert_eq!(created["attachmentContentType"], "application/pdf");
    assert_eq!(created["attachmentSizeBytes"], receipt.len() as i64);
    assert_eq!(created["attachmentUploadedBy"], "ADMIN-1");
    assert_eq!(created["attachmentSha256"].as_str().unwrap().len(), 64);
    assert!(created.get("attachmentStorageKey").is_none());
    let attachment_id = created["attachmentId"].as_str().unwrap().to_owned();
    let expense_id = created["expenseId"].as_str().unwrap().to_owned();
    assert_eq!(
        std::fs::read_dir(&context.attachment_path).unwrap().count(),
        1
    );

    let download_uri = format!("/api/admin/stores/S1/expense-attachments/{attachment_id}");
    let download = context
        .admin_member
        .request(
            Request::builder()
                .uri(&download_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(download.headers()["content-type"], "application/pdf");
    assert_eq!(
        download.headers()["content-disposition"],
        "attachment; filename=\"receipt.pdf\""
    );
    assert_eq!(download.headers()["x-content-type-options"], "nosniff");
    assert_eq!(download.headers()["cache-control"], "no-store");
    assert_eq!(
        download
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        receipt
    );
    let audit: (String, String, String, String, String) = sqlx::query_as(
        "SELECT action, actor_staff_id, target_store_id, target_month, created_at FROM audit_log WHERE entity_type = 'store_expense_attachment' AND entity_id = ?",
    )
    .bind(&attachment_id)
    .fetch_one(&context.pool)
    .await
    .unwrap();
    assert_eq!(audit.0, "store_expense.attachment.download");
    assert_eq!(audit.1, "ADMIN-1");
    assert_eq!(audit.2, "S1");
    assert_eq!(audit.3, "2026-11");
    assert!(!audit.4.is_empty());

    let denied = context
        .admin_nonmember
        .request(
            Request::builder()
                .uri(&download_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(denied.status(), StatusCode::NOT_FOUND);
    let denied_body = response_json(denied).await;
    assert!(denied_body.get("storageKey").is_none());
    assert!(denied_body.get("attachmentId").is_none());
    let staff_denied = context
        .staff_member
        .request(
            Request::builder()
                .uri(&download_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(staff_denied.status(), StatusCode::FORBIDDEN);
    let unknown = context
        .admin_member
        .request(
            Request::builder()
                .uri("/api/admin/stores/S1/expense-attachments/AT-unknown")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'store_expense.attachment.download'",
    )
    .fetch_one(&context.pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 1);

    let (content_type, body) = multipart_expense(Some(b"%PDF-1.7\nstore two receipt"));
    let store_two_expense = context
        .admin_nonmember
        .request(upload_request_for_store("S2", &content_type, body))
        .await;
    assert_eq!(store_two_expense.status(), StatusCode::CREATED);
    let store_two_expense = response_json(store_two_expense).await;
    let store_two_attachment = store_two_expense["attachmentId"].as_str().unwrap();
    let store_two_download = context
        .admin_nonmember
        .request(
            Request::builder()
                .uri(format!(
                    "/api/admin/stores/S2/expense-attachments/{store_two_attachment}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(store_two_download.status(), StatusCode::OK);
    let cross_store_download = context
        .admin_member
        .request(
            Request::builder()
                .uri(format!(
                    "/api/admin/stores/S2/expense-attachments/{store_two_attachment}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(cross_store_download.status(), StatusCode::NOT_FOUND);

    let deleted = context
        .admin_member
        .request(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/admin/stores/S1/expenses/{expense_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        std::fs::read_dir(&context.attachment_path).unwrap().count(),
        1
    );
    context.cleanup().await;
}

#[tokio::test]
async fn upload_sniffs_supported_types_instead_of_trusting_browser_mime() {
    let context = TestContext::new().await;
    let mut png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
    png.extend_from_slice(&[0; 8]);
    let cases: [(&[u8], &str); 3] = [
        (b"%PDF-1.7\nreceipt", "application/pdf"),
        (&[0xff, 0xd8, 0xff, 0xe0], "image/jpeg"),
        (&png, "image/png"),
    ];
    for (file, expected_type) in cases {
        let (content_type, body) = multipart_expense(Some(file));
        let response = context
            .admin_member
            .request(upload_request(&content_type, body))
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = response_json(response).await;
        assert_eq!(created["attachmentContentType"], expected_type);
    }
    let stored_mime_types: Vec<String> = sqlx::query_scalar(
        "SELECT content_type FROM store_expense_attachments ORDER BY content_type",
    )
    .fetch_all(&context.pool)
    .await
    .unwrap();
    assert_eq!(
        stored_mime_types,
        vec!["application/pdf", "image/jpeg", "image/png"]
    );
    context.cleanup().await;
}

#[tokio::test]
async fn upload_rejects_executable_and_oversize_files_without_orphaning_expenses() {
    let context = TestContext::new().await;
    for file in [b"MZ fake executable".as_slice(), b"%PDF-"] {
        let (content_type, body) = multipart_expense(Some(file));
        let response = context
            .admin_member
            .request(upload_request(&content_type, body))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let mut too_large = b"%PDF-1.7\n".to_vec();
    too_large.resize(10 * 1024 * 1024 + 1, b'x');
    let (content_type, body) = multipart_expense(Some(&too_large));
    let response = context
        .admin_member
        .request(upload_request(&content_type, body))
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM store_expenses")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    assert!(!context.attachment_path.exists());

    let mut maximum = b"%PDF-1.7\n".to_vec();
    maximum.resize(10 * 1024 * 1024, b'x');
    let (content_type, body) = multipart_expense(Some(&maximum));
    let response = context
        .admin_member
        .request(upload_request(&content_type, body))
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = response_json(response).await;
    assert_eq!(created["attachmentSizeBytes"], 10 * 1024 * 1024);
    assert_eq!(
        std::fs::read_dir(&context.attachment_path).unwrap().count(),
        1
    );
    context.cleanup().await;
}

#[tokio::test]
async fn database_failure_rolls_back_expense_and_removes_staged_receipt() {
    let context = TestContext::new().await;
    sqlx::query(
        "CREATE TRIGGER reject_receipt_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'store_expense.create' BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    )
    .execute(&context.pool)
    .await
    .unwrap();
    let (content_type, body) = multipart_expense(Some(b"%PDF-1.7\nrollback"));
    let response = context
        .admin_member
        .request(upload_request(&content_type, body))
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM store_expenses")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    assert_eq!(
        std::fs::read_dir(&context.attachment_path).unwrap().count(),
        0
    );
    context.cleanup().await;
}

#[tokio::test]
async fn storage_failure_returns_error_without_creating_an_expense() {
    let context = TestContext::new().await;
    std::fs::write(&context.attachment_path, b"not a directory").unwrap();
    let (content_type, body) = multipart_expense(Some(b"%PDF-1.7\nstorage error"));
    let response = context
        .admin_member
        .request(upload_request(&content_type, body))
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM store_expenses")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    context.cleanup().await;
}

#[tokio::test]
async fn upload_requires_store_membership_for_the_selected_store() {
    let context = TestContext::new().await;
    let (content_type, body) = multipart_expense(Some(b"%PDF-1.7\nprivate"));
    let response = context
        .admin_nonmember
        .request(upload_request(&content_type, body))
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!context.attachment_path.exists());
    context.cleanup().await;
}

#[tokio::test]
async fn attachment_create_rechecks_admin_membership_inside_the_write_transaction() {
    let context = TestContext::new().await;
    sqlx::query(
        "DELETE FROM staff_store_memberships WHERE staff_id = 'ADMIN-1' AND store_id = 'S1'",
    )
    .execute(&context.pool)
    .await
    .unwrap();
    let attachment = StoredAttachment {
        attachment_id: "AT-test-attachment-id".to_owned(),
        content_type: "application/pdf".to_owned(),
        size_bytes: 16,
        sha256: "a".repeat(64),
        storage_key: "AT-test-attachment-id.blob".to_owned(),
    };
    let result = create_store_expense_with_attachment(
        &context.pool,
        NewStoreExpense {
            actor_staff_id: "ADMIN-1",
            store_id: "S1",
            target_month: "2026-11",
            label: "交通費",
            amount_yen: 850,
            note: "領収書あり",
            attachment: Some(&attachment),
        },
    )
    .await;
    assert!(matches!(result, Err(StoreExpenseError::AccessDenied)));
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM store_expenses")
        .fetch_one(&context.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    context.cleanup().await;
}

#[tokio::test]
async fn download_audit_failure_fails_closed_without_returning_receipt_bytes() {
    let context = TestContext::new().await;
    let receipt = b"%PDF-1.7\nsecret receipt contents";
    let (content_type, body) = multipart_expense(Some(receipt));
    let created = context
        .admin_member
        .request(upload_request(&content_type, body))
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created = response_json(created).await;
    let attachment_id = created["attachmentId"].as_str().unwrap();
    sqlx::query(
        "CREATE TRIGGER reject_receipt_download_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'store_expense.attachment.download' BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    )
    .execute(&context.pool)
    .await
    .unwrap();
    let response = context
        .admin_member
        .request(
            Request::builder()
                .uri(format!(
                    "/api/admin/stores/S1/expense-attachments/{attachment_id}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert!(!body.windows(receipt.len()).any(|window| window == receipt));
    context.cleanup().await;
}
