use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form,
};
use chrono::Utc;
use serde::Deserialize;
use sqlx::Row;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

use super::{
    accounts::{is_valid_username, log},
    crypto::{self, EncryptionKey},
    pages, printed_codes, server_error,
    session::{self, VanUser, IDLE_SECS, MAX_SECS},
};
use crate::{
    auth::credentials::{dummy_verify, generate_session_token, verify_password},
    AppState,
};

/// Wrong codes allowed before the account is blocked for a while.
const FREE_CODE_FAILURES: i32 = 3;
const MAX_BLOCK_SECS: i64 = 15 * 60;

const FAILED: &str = "Usuário, senha ou código inválido. Após vários códigos errados, \
                      aguarde até 15 minutos antes de tentar de novo.";

#[derive(Deserialize)]
pub struct FormQuery {
    expired: Option<String>,
}

pub async fn form(Query(query): Query<FormQuery>) -> Response {
    let notice = query.expired.map(|_| "Sessão encerrada por inatividade. Entre novamente.");
    pages::login(notice).into_response()
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
    code: String,
}

pub async fn submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let Some(key) = state.config.van_encryption_key.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let ip = client_ip(&headers);
    if state.van_login_limiter.check_key(&rate_limit_key(ip)).is_err() {
        tracing::warn!("van: login rate limit hit for {}", ip);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "60")],
            pages::login(Some("Muitas tentativas. Aguarde um minuto.")),
        )
            .into_response();
    }

    match authenticate(&state, key, &form, &ip.to_string()).await {
        Ok(Some(raw_token)) => {
            let mut response = Redirect::to("/van").into_response();
            session::set_cookie(&mut response, &raw_token);
            response
        }
        Ok(None) => pages::login(Some(FAILED)).into_response(),
        Err(e) => server_error("login", e),
    }
}

/// Returns the raw session token if username, password and code are all correct.
async fn authenticate(
    state: &AppState,
    key: &EncryptionKey,
    form: &LoginForm,
    ip: &str,
) -> Result<Option<String>, sqlx::Error> {
    let username = form.username.trim().to_lowercase();
    let code: String = form.code.chars().filter(|c| !c.is_whitespace()).collect();

    let account = if is_valid_username(&username) {
        sqlx::query("SELECT id, password_hash FROM van_users WHERE username = $1 AND active")
            .bind(&username)
            .fetch_optional(&state.pool)
            .await?
    } else {
        None
    };
    let Some(account) = account else {
        dummy_verify(&form.password);
        log(&state.pool, None, Some(ip), "login failed: unknown or blocked account").await;
        return Ok(None);
    };
    let id: Uuid = account.get("id");
    let password_hash: String = account.get("password_hash");

    // Wrong passwords never block the account; otherwise anyone who knows a
    // username could lock its owner out. Guessing a password is limited per IP,
    // and a guessed one is useless without a code.
    if !verify_password(&form.password, &password_hash) {
        log(&state.pool, Some(&username), Some(ip), "login failed: wrong password").await;
        return Ok(None);
    }

    // The row lock makes parallel attempts wait for each other, so a code cannot
    // be used twice and the failure count cannot be outrun. The password hash is
    // compared again in case the password was reset in the meantime.
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT totp_secret, totp_last_step, failed_codes,
                COALESCE(blocked_until > now(), FALSE) AS blocked
         FROM van_users WHERE id = $1 AND active AND password_hash = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(&password_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else { return Ok(None) };

    if row.get("blocked") {
        drop(tx);
        log(&state.pool, Some(&username), Some(ip), "login refused: too many wrong codes").await;
        return Ok(None);
    }

    // An account uses either a printed list or the app, never both. The time step
    // of an app code is stored, so that code and older ones are used up.
    let last_step: i64 = row.get("totp_last_step");
    let printed = printed_codes::in_use(&mut tx, id).await?;
    let step = if printed {
        printed_codes::redeem(&mut tx, key, id, &code).await?.then_some(last_step)
    } else {
        let Some(secret) = crypto::decrypt(key, id, row.get("totp_secret")) else {
            tracing::error!("van: cannot decrypt a phone code secret; was VAN_ENCRYPTION_KEY changed?");
            return Ok(None);
        };
        crypto::matching_step(&secret, &code, Utc::now().timestamp(), last_step)
    };

    let Some(step) = step else {
        let failures = row.get::<i32, _>("failed_codes").saturating_add(1);
        sqlx::query(
            "UPDATE van_users
             SET failed_codes = $2, blocked_until = now() + make_interval(secs => $3)
             WHERE id = $1",
        )
        .bind(id)
        .bind(failures)
        .bind(block_secs(failures) as f64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        log(&state.pool, Some(&username), Some(ip), "login failed: wrong code").await;
        return Ok(None);
    };

    sqlx::query(
        "UPDATE van_users
         SET totp_last_step = $2, failed_codes = 0, blocked_until = NULL WHERE id = $1",
    )
    .bind(id)
    .bind(step)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM van_sessions
         WHERE last_seen_at <= now() - make_interval(secs => $1)
            OR created_at <= now() - make_interval(secs => $2)",
    )
    .bind(IDLE_SECS as f64)
    .bind(MAX_SECS as f64)
    .execute(&mut *tx)
    .await?;
    let (raw_token, token_hash) = generate_session_token();
    sqlx::query("INSERT INTO van_sessions (token_hash, user_id) VALUES ($1, $2)")
        .bind(&token_hash)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let event = if printed { "login with a printed code" } else { "login" };
    log(&state.pool, Some(&username), Some(ip), event).await;
    Ok(Some(raw_token))
}

#[derive(Deserialize)]
pub struct LogoutForm {
    form_token: String,
}

pub async fn logout(
    State(state): State<AppState>,
    user: VanUser,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    if !user.accepts_form_token(&form.form_token) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    if let Err(e) = sqlx::query("DELETE FROM van_sessions WHERE token_hash = $1")
        .bind(&user.token_hash)
        .execute(&state.pool)
        .await
    {
        return server_error("logout", e);
    }
    let ip = client_ip(&headers).to_string();
    log(&state.pool, Some(&user.username), Some(&ip), "logout").await;

    let mut response = Redirect::to("/van/login").into_response();
    session::clear_cookie(&mut response);
    response
}

/// 30 s after the fourth wrong code in a row, doubling up to 15 minutes.
fn block_secs(failures: i32) -> i64 {
    match failures - FREE_CODE_FAILURES {
        ..=0 => 0,
        extra => (30 << (extra - 1).min(5)).min(MAX_BLOCK_SECS),
    }
}

/// The visitor's address as set by NGINX, which overwrites any value sent by the client.
pub fn client_ip(headers: &HeaderMap) -> IpAddr {
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// One IPv6 connection usually has a whole /64 network, so that counts as one visitor.
pub fn rate_limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !(u64::MAX as u128))),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_grow_up_to_fifteen_minutes() {
        let secs: Vec<_> = [1, 3, 4, 5, 6, 9, 50, i32::MAX].map(block_secs).into();
        assert_eq!(secs, [0, 0, 30, 60, 120, 900, 900, 900]);
    }

    #[test]
    fn ipv6_addresses_are_limited_per_network() {
        let key = |s: &str| rate_limit_key(s.parse().unwrap());
        assert_eq!(key("2001:db8:1:2:aaaa::1"), key("2001:db8:1:2:bbbb::2"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_ne!(key("10.0.0.1"), key("10.0.0.2"));
    }
}
