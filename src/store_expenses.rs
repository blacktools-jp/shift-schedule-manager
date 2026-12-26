use chrono::NaiveDate;
use serde::Serialize;
use sqlx::SqlitePool;
use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::attachments::StoredAttachment;

const MAX_SAFE_YEN_AMOUNT: i64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, Serialize, sqlx::FromRow, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StoreExpense {
    pub expense_id: String,
    pub store_id: String,
    pub target_month: String,
    pub label: String,
    pub amount_yen: i64,
    pub note: String,
    pub created_by: String,
    pub created_at: String,
    pub attachment_id: Option<String>,
    pub attachment_content_type: Option<String>,
    pub attachment_size_bytes: Option<i64>,
    pub attachment_sha256: Option<String>,
    pub attachment_uploaded_by: Option<String>,
    pub attachment_created_at: Option<String>,
    #[serde(skip_serializing)]
    pub attachment_storage_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StoreExpenseMonth {
    pub store_id: String,
    pub target_month: String,
    pub is_locked: bool,
    pub total_amount_yen: i64,
    pub expenses: Vec<StoreExpense>,
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct StoreExpenseAttachmentDownload {
    pub attachment_id: String,
    pub store_id: String,
    pub expense_id: String,
    pub target_month: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub storage_key: String,
}

pub struct NewStoreExpense<'a> {
    pub actor_staff_id: &'a str,
    pub store_id: &'a str,
    pub target_month: &'a str,
    pub label: &'a str,
    pub amount_yen: i64,
    pub note: &'a str,
    pub attachment: Option<&'a StoredAttachment>,
}

#[derive(Debug)]
pub enum StoreExpenseError {
    InvalidInput,
    AccessDenied,
    StoreNotFound,
    ExpenseNotFound,
    LockedMonth,
    Database(sqlx::Error),
}

impl Display for StoreExpenseError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInput => "store expense input or total is invalid",
            Self::AccessDenied => "store expense access is denied",
            Self::StoreNotFound => "store was not found",
            Self::ExpenseNotFound => "store expense was not found in this store",
            Self::LockedMonth => "payroll month is locked",
            Self::Database(_) => "store expense ledger could not be saved",
        })
    }
}

impl Error for StoreExpenseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

pub async fn list_store_expenses_for_month(
    pool: &SqlitePool,
    store_id: &str,
    target_month: &str,
) -> Result<StoreExpenseMonth, StoreExpenseError> {
    validate_scope(store_id, target_month)?;
    let mut transaction = pool.begin().await.map_err(StoreExpenseError::Database)?;
    let store_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
            .bind(store_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(StoreExpenseError::Database)?;
    if !store_exists {
        return Err(StoreExpenseError::StoreNotFound);
    }
    let is_locked = month_is_locked(&mut transaction, store_id, target_month).await?;
    let expenses = sqlx::query_as::<_, StoreExpense>(
        "SELECT expense.expense_id, expense.store_id, expense.target_month, expense.label, expense.amount_yen, expense.note, expense.created_by, expense.created_at, attachment.attachment_id, attachment.content_type AS attachment_content_type, attachment.size_bytes AS attachment_size_bytes, attachment.sha256 AS attachment_sha256, attachment.uploaded_by AS attachment_uploaded_by, attachment.created_at AS attachment_created_at, attachment.storage_key AS attachment_storage_key FROM store_expenses AS expense LEFT JOIN store_expense_attachments AS attachment ON attachment.expense_id = expense.expense_id AND attachment.store_id = expense.store_id WHERE expense.store_id = ? AND expense.target_month = ? ORDER BY expense.created_at, expense.expense_id",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_all(&mut *transaction)
    .await
    .map_err(StoreExpenseError::Database)?;
    let total_amount_yen = checked_total(expenses.iter().map(|expense| expense.amount_yen))?;
    transaction
        .commit()
        .await
        .map_err(StoreExpenseError::Database)?;
    Ok(StoreExpenseMonth {
        store_id: store_id.to_owned(),
        target_month: target_month.to_owned(),
        is_locked,
        total_amount_yen,
        expenses,
    })
}

pub async fn create_store_expense(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    target_month: &str,
    label: &str,
    amount_yen: i64,
    note: &str,
) -> Result<StoreExpense, StoreExpenseError> {
    create_store_expense_with_attachment(
        pool,
        NewStoreExpense {
            actor_staff_id,
            store_id,
            target_month,
            label,
            amount_yen,
            note,
            attachment: None,
        },
    )
    .await
}

pub async fn create_store_expense_with_attachment(
    pool: &SqlitePool,
    input: NewStoreExpense<'_>,
) -> Result<StoreExpense, StoreExpenseError> {
    let NewStoreExpense {
        actor_staff_id,
        store_id,
        target_month,
        label,
        amount_yen,
        note,
        attachment,
    } = input;
    validate_scope(store_id, target_month)?;
    let label = label.trim();
    let note = note.trim();
    if label.is_empty()
        || label.chars().count() > 200
        || label.chars().any(char::is_control)
        || note.chars().count() > 500
        || note.chars().any(char::is_control)
        || !(0..=MAX_SAFE_YEN_AMOUNT).contains(&amount_yen)
    {
        return Err(StoreExpenseError::InvalidInput);
    }

    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StoreExpenseError::Database)?;
    ensure_store_exists(&mut transaction, store_id).await?;
    if attachment.is_some() {
        let may_upload: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM staff INNER JOIN staff_store_memberships USING (staff_id) INNER JOIN stores USING (store_id) WHERE staff.staff_id = ? AND staff.role = 'admin' AND staff.status = 'active' AND stores.store_id = ? AND stores.status = 'active')",
        )
        .bind(actor_staff_id)
        .bind(store_id)
        .fetch_one(&mut *transaction)
        .await
        .map_err(StoreExpenseError::Database)?;
        if !may_upload {
            return Err(StoreExpenseError::AccessDenied);
        }
    }
    if month_is_locked(&mut transaction, store_id, target_month).await? {
        return Err(StoreExpenseError::LockedMonth);
    }
    let amounts = sqlx::query_scalar::<_, i64>(
        "SELECT amount_yen FROM store_expenses WHERE store_id = ? AND target_month = ?",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_all(&mut *transaction)
    .await
    .map_err(StoreExpenseError::Database)?;
    let current_total = checked_total(amounts)?;
    if current_total
        .checked_add(amount_yen)
        .is_none_or(|total| total > MAX_SAFE_YEN_AMOUNT)
    {
        return Err(StoreExpenseError::InvalidInput);
    }

    let expense_id = sqlx::query_scalar::<_, String>(
        "INSERT INTO store_expenses (expense_id, store_id, target_month, label, amount_yen, note, created_by) VALUES ('SE' || lower(hex(randomblob(16))), ?, ?, ?, ?, ?, ?) RETURNING expense_id",
    )
    .bind(store_id)
    .bind(target_month)
    .bind(label)
    .bind(amount_yen)
    .bind(note)
    .bind(actor_staff_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StoreExpenseError::Database)?;
    if let Some(attachment) = attachment {
        sqlx::query(
            "INSERT INTO store_expense_attachments (attachment_id, store_id, expense_id, content_type, size_bytes, sha256, storage_key, uploaded_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&attachment.attachment_id)
        .bind(store_id)
        .bind(&expense_id)
        .bind(&attachment.content_type)
        .bind(attachment.size_bytes)
        .bind(&attachment.sha256)
        .bind(&attachment.storage_key)
        .bind(actor_staff_id)
        .execute(&mut *transaction)
        .await
        .map_err(StoreExpenseError::Database)?;
    }
    let expense = sqlx::query_as::<_, StoreExpense>(
        "SELECT expense.expense_id, expense.store_id, expense.target_month, expense.label, expense.amount_yen, expense.note, expense.created_by, expense.created_at, attachment.attachment_id, attachment.content_type AS attachment_content_type, attachment.size_bytes AS attachment_size_bytes, attachment.sha256 AS attachment_sha256, attachment.uploaded_by AS attachment_uploaded_by, attachment.created_at AS attachment_created_at, attachment.storage_key AS attachment_storage_key FROM store_expenses AS expense LEFT JOIN store_expense_attachments AS attachment ON attachment.expense_id = expense.expense_id AND attachment.store_id = expense.store_id WHERE expense.expense_id = ? AND expense.store_id = ?",
    )
    .bind(&expense_id)
    .bind(store_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(StoreExpenseError::Database)?;
    let after = serde_json::to_string(&expense).map_err(|_| StoreExpenseError::InvalidInput)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'store_expense.create', 'store_expense', ?, ?, ?, '{}', ?)",
    )
    .bind(actor_staff_id)
    .bind(&expense.expense_id)
    .bind(store_id)
    .bind(target_month)
    .bind(after)
    .execute(&mut *transaction)
    .await
    .map_err(StoreExpenseError::Database)?;
    transaction
        .commit()
        .await
        .map_err(StoreExpenseError::Database)?;
    Ok(expense)
}

pub async fn delete_store_expense(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    expense_id: &str,
) -> Result<Option<String>, StoreExpenseError> {
    if !valid_store_id(store_id)
        || expense_id.trim().is_empty()
        || expense_id.len() > 100
        || expense_id.chars().any(char::is_control)
    {
        return Err(StoreExpenseError::InvalidInput);
    }
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StoreExpenseError::Database)?;
    let expense = sqlx::query_as::<_, StoreExpense>(
        "SELECT expense.expense_id, expense.store_id, expense.target_month, expense.label, expense.amount_yen, expense.note, expense.created_by, expense.created_at, attachment.attachment_id, attachment.content_type AS attachment_content_type, attachment.size_bytes AS attachment_size_bytes, attachment.sha256 AS attachment_sha256, attachment.uploaded_by AS attachment_uploaded_by, attachment.created_at AS attachment_created_at, attachment.storage_key AS attachment_storage_key FROM store_expenses AS expense LEFT JOIN store_expense_attachments AS attachment ON attachment.expense_id = expense.expense_id AND attachment.store_id = expense.store_id WHERE expense.store_id = ? AND expense.expense_id = ?",
    )
    .bind(store_id)
    .bind(expense_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(StoreExpenseError::Database)?
    .ok_or(StoreExpenseError::ExpenseNotFound)?;
    if month_is_locked(&mut transaction, store_id, &expense.target_month).await? {
        return Err(StoreExpenseError::LockedMonth);
    }
    let deleted = sqlx::query("DELETE FROM store_expenses WHERE store_id = ? AND expense_id = ?")
        .bind(store_id)
        .bind(expense_id)
        .execute(&mut *transaction)
        .await
        .map_err(StoreExpenseError::Database)?;
    if deleted.rows_affected() != 1 {
        return Err(StoreExpenseError::ExpenseNotFound);
    }
    let before = serde_json::to_string(&expense).map_err(|_| StoreExpenseError::InvalidInput)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'store_expense.delete', 'store_expense', ?, ?, ?, ?, '{}')",
    )
    .bind(actor_staff_id)
    .bind(&expense.expense_id)
    .bind(store_id)
    .bind(&expense.target_month)
    .bind(before)
    .execute(&mut *transaction)
    .await
    .map_err(StoreExpenseError::Database)?;
    transaction
        .commit()
        .await
        .map_err(StoreExpenseError::Database)?;
    Ok(expense.attachment_storage_key)
}

pub async fn authorize_store_expense_attachment_download(
    pool: &SqlitePool,
    actor_staff_id: &str,
    store_id: &str,
    attachment_id: &str,
) -> Result<StoreExpenseAttachmentDownload, StoreExpenseError> {
    if !valid_store_id(store_id)
        || attachment_id.trim().is_empty()
        || attachment_id.len() > 100
        || attachment_id.chars().any(char::is_control)
    {
        return Err(StoreExpenseError::InvalidInput);
    }
    let mut transaction = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(StoreExpenseError::Database)?;
    let attachment = sqlx::query_as::<_, StoreExpenseAttachmentDownload>(
        "SELECT attachment.attachment_id, attachment.store_id, attachment.expense_id, expense.target_month, attachment.content_type, attachment.size_bytes, attachment.sha256, attachment.storage_key FROM store_expense_attachments AS attachment INNER JOIN store_expenses AS expense ON expense.store_id = attachment.store_id AND expense.expense_id = attachment.expense_id INNER JOIN stores AS store ON store.store_id = attachment.store_id INNER JOIN staff AS actor ON actor.staff_id = ? WHERE attachment.store_id = ? AND attachment.attachment_id = ? AND actor.role = 'admin' AND actor.status = 'active' AND store.status = 'active' AND EXISTS (SELECT 1 FROM staff_store_memberships AS membership WHERE membership.staff_id = actor.staff_id AND membership.store_id = store.store_id)",
    )
    .bind(actor_staff_id)
    .bind(store_id)
    .bind(attachment_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(StoreExpenseError::Database)?
    .ok_or(StoreExpenseError::ExpenseNotFound)?;
    let audit = serde_json::json!({
        "attachmentId": attachment.attachment_id,
        "contentType": attachment.content_type,
        "sizeBytes": attachment.size_bytes,
        "sha256": attachment.sha256,
    });
    let audit = serde_json::to_string(&audit).map_err(|_| StoreExpenseError::InvalidInput)?;
    sqlx::query(
        "INSERT INTO audit_log (audit_id, actor_staff_id, action, entity_type, entity_id, target_store_id, target_month, before_json, after_json) VALUES ('A' || lower(hex(randomblob(16))), ?, 'store_expense.attachment.download', 'store_expense_attachment', ?, ?, ?, '{}', ?)",
    )
    .bind(actor_staff_id)
    .bind(&attachment.attachment_id)
    .bind(store_id)
    .bind(&attachment.target_month)
    .bind(audit)
    .execute(&mut *transaction)
    .await
    .map_err(StoreExpenseError::Database)?;
    transaction
        .commit()
        .await
        .map_err(StoreExpenseError::Database)?;
    Ok(attachment)
}

fn validate_scope(store_id: &str, target_month: &str) -> Result<(), StoreExpenseError> {
    if !valid_store_id(store_id) || !valid_month(target_month) {
        return Err(StoreExpenseError::InvalidInput);
    }
    Ok(())
}

fn valid_store_id(store_id: &str) -> bool {
    crate::domain::StoreId::try_from(store_id.to_owned()).is_ok()
}

fn valid_month(target_month: &str) -> bool {
    NaiveDate::parse_from_str(&format!("{target_month}-01"), "%Y-%m-%d")
        .is_ok_and(|date| date.format("%Y-%m").to_string() == target_month)
}

async fn ensure_store_exists(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    store_id: &str,
) -> Result<(), StoreExpenseError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stores WHERE store_id = ?)")
        .bind(store_id)
        .fetch_one(&mut **transaction)
        .await
        .map_err(StoreExpenseError::Database)?;
    if !exists {
        return Err(StoreExpenseError::StoreNotFound);
    }
    Ok(())
}

async fn month_is_locked(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    store_id: &str,
    target_month: &str,
) -> Result<bool, StoreExpenseError> {
    let is_locked: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM payroll_month_locks WHERE store_id = ? AND target_month = ?)",
    )
    .bind(store_id)
    .bind(target_month)
    .fetch_one(&mut **transaction)
    .await
    .map_err(StoreExpenseError::Database)?;
    Ok(is_locked)
}

fn checked_total(amounts: impl IntoIterator<Item = i64>) -> Result<i64, StoreExpenseError> {
    amounts.into_iter().try_fold(0_i64, |total, amount| {
        total
            .checked_add(amount)
            .filter(|total| *total <= MAX_SAFE_YEN_AMOUNT)
            .ok_or(StoreExpenseError::InvalidInput)
    })
}
