use axum::{
    async_trait,
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap, HeaderValue},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;
use constant_time_eq::constant_time_eq;
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use super::server_error;
use crate::AppState;

const COOKIE: &str = "__Secure-van_session";
pub const IDLE_SECS: i64 = 15 * 60;
pub const MAX_SECS: i64 = 12 * 60 * 60;

/// A logged-in /van user. Extracting it also counts as activity.
pub struct VanUser {
    pub id: Uuid,
    pub username: String,
    pub is_admin: bool,
    pub token_hash: String,
    /// Whether the menu shows the Fahrtenbuch.
    pub fahrtenbuch: bool,
    form_token: String,
}

impl VanUser {
    /// Hidden field that every form must contain.
    pub fn form_token(&self) -> &str {
        &self.form_token
    }

    pub fn accepts_form_token(&self, token: &str) -> bool {
        constant_time_eq(token.as_bytes(), self.form_token.as_bytes())
    }
}

#[async_trait]
impl FromRequestParts<AppState> for VanUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let to_login = || Redirect::to("/van/login").into_response();

        let raw_token = raw_token(&parts.headers).ok_or_else(to_login)?;
        let token_hash = hex::encode(Sha256::digest(&raw_token));

        let row = sqlx::query(
            "UPDATE van_sessions s SET last_seen_at = now()
             FROM van_users u
             WHERE s.token_hash = $1 AND u.id = s.user_id AND u.active
               AND s.last_seen_at > now() - make_interval(secs => $2)
               AND s.created_at > now() - make_interval(secs => $3)
             RETURNING u.id, u.username, u.role",
        )
        .bind(&token_hash)
        .bind(IDLE_SECS as f64)
        .bind(MAX_SECS as f64)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| server_error("session lookup", e))?
        .ok_or_else(to_login)?;

        Ok(VanUser {
            id: row.get("id"),
            username: row.get("username"),
            is_admin: row.get::<String, _>("role") == "admin",
            token_hash,
            fahrtenbuch: state.config.van_fahrtenbuch,
            // Derived from the cookie value, which other sites cannot read.
            form_token: hex::encode(Sha256::digest([b"form:".as_slice(), &raw_token].concat())),
        })
    }
}

fn raw_token(headers: &HeaderMap) -> Option<Vec<u8>> {
    let jar = CookieJar::from_headers(headers);
    hex::decode(jar.get(COOKIE)?.value()).ok()
}

pub fn set_cookie(response: &mut Response, raw_token: &str) {
    // No Max-Age: the browser forgets it on closing; the server enforces the limits.
    let cookie = format!("{COOKIE}={raw_token}; HttpOnly; Secure; SameSite=Strict; Path=/van");
    response
        .headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
}

pub fn clear_cookie(response: &mut Response) {
    let cookie = format!("{COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/van; Max-Age=0");
    response
        .headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
}
