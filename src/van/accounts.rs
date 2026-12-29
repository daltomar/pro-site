//! Account management. Used only from the command line on the server; no web
//! request can create, reset or unblock an account. The one exception is
//! `change_password`, with which users replace their own password.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::{
    crypto::{self, EncryptionKey, SECRET_LEN},
    printed_codes,
    session::VanUser,
};
use crate::auth::credentials::hash_password;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub struct NewAccount {
    pub password: String,
    pub secret: [u8; SECRET_LEN],
}

pub fn is_valid_username(name: &str) -> bool {
    (2..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

pub async fn create(
    pool: &PgPool,
    key: &EncryptionKey,
    username: &str,
    role: &str,
) -> Result<NewAccount> {
    if !is_valid_username(username) {
        return Err("username must be 2-32 characters: a-z, 0-9, dot, dash or underscore".into());
    }
    if !["admin", "driver"].contains(&role) {
        return Err("role must be 'admin' or 'driver'".into());
    }
    let id = Uuid::new_v4();
    let password = crypto::generate_password();
    let secret = crypto::generate_secret();
    let mut tx = pool.begin().await?;
    let created = sqlx::query(
        "INSERT INTO van_users (id, username, role, password_hash, totp_secret)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(username)
    .bind(role)
    .bind(hash_password(&password).map_err(|e| e.to_string())?)
    .bind(crypto::encrypt(key, id, &secret))
    .execute(&mut *tx)
    .await?;
    if created.rows_affected() == 0 {
        return Err(format!("'{username}' already exists").into());
    }
    sqlx::query("INSERT INTO van_drivers (id, name, user_id) VALUES ($1, $2, $3)")
        .bind(Uuid::new_v4())
        .bind(username)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    log(pool, Some(username), None, "account created").await;
    Ok(NewAccount { password, secret })
}

pub async fn reset_password(pool: &PgPool, username: &str) -> Result<String> {
    let id = find(pool, username).await?;
    let password = crypto::generate_password();
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE van_users SET password_hash = $2 WHERE id = $1")
        .bind(id)
        .bind(hash_password(&password).map_err(|e| e.to_string())?)
        .execute(&mut *tx)
        .await?;
    end_sessions(&mut tx, id).await?;
    tx.commit().await?;
    log(pool, Some(username), None, "password reset").await;
    Ok(password)
}

/// Replaces the password whose hash is `old_hash` and ends the user's other
/// sessions. Returns false if the password is no longer that one.
pub async fn change_password(
    pool: &PgPool,
    user: &VanUser,
    old_hash: &str,
    new: &str,
) -> Result<bool> {
    let new_hash = hash_password(new).map_err(|e| e.to_string())?;
    let mut tx = pool.begin().await?;
    let changed = sqlx::query(
        "UPDATE van_users SET password_hash = $3 WHERE id = $1 AND password_hash = $2 AND active",
    )
    .bind(user.id)
    .bind(old_hash)
    .bind(new_hash)
    .execute(&mut *tx)
    .await?;
    if changed.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query("DELETE FROM van_sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(user.id)
        .bind(&user.token_hash)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// New phone code. Also returns an account with a printed list to the app.
pub async fn reset_code(
    pool: &PgPool,
    key: &EncryptionKey,
    username: &str,
) -> Result<[u8; SECRET_LEN]> {
    let id = find(pool, username).await?;
    let secret = crypto::generate_secret();
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE van_users
         SET totp_secret = $2, totp_last_step = 0, failed_codes = 0, blocked_until = NULL
         WHERE id = $1",
    )
    .bind(id)
    .bind(crypto::encrypt(key, id, &secret))
    .execute(&mut *tx)
    .await?;
    printed_codes::remove(&mut tx, id).await?;
    end_sessions(&mut tx, id).await?;
    tx.commit().await?;
    log(pool, Some(username), None, "phone code reset").await;
    Ok(secret)
}

/// New printed list. From now on the account logs in with it instead of the app.
pub async fn print_codes(pool: &PgPool, key: &EncryptionKey, username: &str) -> Result<Vec<String>> {
    let id = find(pool, username).await?;
    let mut tx = pool.begin().await?;
    // First, because it locks the account: a login under way finishes before.
    sqlx::query("UPDATE van_users SET failed_codes = 0, blocked_until = NULL WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let codes = printed_codes::replace(&mut tx, key, id).await?;
    end_sessions(&mut tx, id).await?;
    tx.commit().await?;
    log(pool, Some(username), None, "printed codes created").await;
    Ok(codes)
}

pub async fn set_active(pool: &PgPool, username: &str, active: bool) -> Result<()> {
    let id = find(pool, username).await?;
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE van_users SET active = $2 WHERE id = $1")
        .bind(id)
        .bind(active)
        .execute(&mut *tx)
        .await?;
    end_sessions(&mut tx, id).await?;
    tx.commit().await?;
    let event = if active { "account unblocked" } else { "account blocked" };
    log(pool, Some(username), None, event).await;
    Ok(())
}

pub struct ListedAccount {
    pub username: String,
    pub role: String,
    pub active: bool,
    /// Unused printed codes, or None if the account uses the app.
    pub codes_left: Option<i64>,
}

pub async fn list(pool: &PgPool) -> Result<Vec<ListedAccount>> {
    let rows = sqlx::query("SELECT id, username, role, active FROM van_users ORDER BY username")
        .fetch_all(pool)
        .await?;
    let mut accounts = Vec::new();
    for row in &rows {
        accounts.push(ListedAccount {
            username: row.get("username"),
            role: row.get("role"),
            active: row.get("active"),
            codes_left: printed_codes::left(pool, row.get("id")).await?,
        });
    }
    Ok(accounts)
}

async fn find(pool: &PgPool, username: &str) -> Result<Uuid> {
    sqlx::query_scalar("SELECT id FROM van_users WHERE username = $1")
        .bind(username)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| format!("no account named '{username}'").into())
}

async fn end_sessions(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
) -> std::result::Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM van_sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Records an event. Never pass text typed by a visitor: people sometimes type
/// their password into the username field.
pub async fn log(pool: &PgPool, username: Option<&str>, ip: Option<&str>, event: &str) {
    if let Err(e) = sqlx::query("INSERT INTO van_log (username, ip_address, event) VALUES ($1, $2, $3)")
        .bind(username)
        .bind(ip)
        .bind(event)
        .execute(pool)
        .await
    {
        tracing::error!("van: failed to write log entry '{}': {}", event, e);
    }
}
