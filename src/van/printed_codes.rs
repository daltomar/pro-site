//! Lists of single-use codes on paper, for people without an authenticator app.

use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, Rng};
use sha2::Sha256;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::crypto::EncryptionKey;

/// Codes on one list.
pub const COUNT: usize = 50;

/// All codes of a list are valid at the same time. With 8 digits a guess is
/// still less likely to hit one of them than to hit a 6-digit code of the app.
const DIGITS: usize = 8;

/// The digits alone could be found by trying all of them, so a plain hash would
/// not protect them in a stolen database. The key is not in the database.
fn hash(key: &EncryptionKey, user_id: Uuid, code: &str) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(b"van printed code:");
    mac.update(user_id.as_bytes());
    mac.update(code.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn generate() -> Vec<String> {
    let mut codes = Vec::with_capacity(COUNT);
    while codes.len() < COUNT {
        let code = format!("{:0DIGITS$}", OsRng.gen_range(0..10u32.pow(DIGITS as u32)));
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    codes
}

/// Creates a new list. Every code of an earlier one stops working.
pub async fn replace(
    db: &mut PgConnection,
    key: &EncryptionKey,
    user_id: Uuid,
) -> Result<Vec<String>, sqlx::Error> {
    remove(db, user_id).await?;
    let codes = generate();
    let hashes: Vec<Vec<u8>> = codes.iter().map(|code| hash(key, user_id, code)).collect();
    sqlx::query("INSERT INTO van_printed_codes (user_id, code_hash) SELECT $1, unnest($2::bytea[])")
        .bind(user_id)
        .bind(hashes)
        .execute(db)
        .await?;
    Ok(codes)
}

/// Removes the list, so the account logs in with the app again.
pub async fn remove(db: &mut PgConnection, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM van_printed_codes WHERE user_id = $1").bind(user_id).execute(db).await?;
    Ok(())
}

/// Whether the account logs in with a list, even if all its codes are used.
pub async fn in_use(db: &mut PgConnection, user_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM van_printed_codes WHERE user_id = $1)")
        .bind(user_id)
        .fetch_one(db)
        .await
}

/// Uses up a code. Returns false if it is wrong or was used before.
pub async fn redeem(
    db: &mut PgConnection,
    key: &EncryptionKey,
    user_id: Uuid,
    code: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE van_printed_codes SET used_at = now()
         WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
    )
    .bind(user_id)
    .bind(hash(key, user_id, code))
    .execute(db)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Unused codes, or None if the account uses the app.
pub async fn left(pool: &PgPool, user_id: Uuid) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT CASE WHEN count(*) > 0 THEN count(*) FILTER (WHERE used_at IS NULL) END
         FROM van_printed_codes WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_have_different_eight_digit_codes() {
        let codes = generate();
        assert_eq!(codes.iter().collect::<std::collections::HashSet<_>>().len(), COUNT);
        assert!(codes.iter().all(|c| c.len() == DIGITS && c.bytes().all(|b| b.is_ascii_digit())));
    }

    #[test]
    fn hashes_depend_on_key_user_and_code() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let base = hash(&[7; 32], a, "12345678");
        assert_eq!(base, hash(&[7; 32], a, "12345678"));
        assert_ne!(base, hash(&[8; 32], a, "12345678"));
        assert_ne!(base, hash(&[7; 32], b, "12345678"));
        assert_ne!(base, hash(&[7; 32], a, "12345679"));
    }
}
