use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    response::Response,
    Router,
};
use chrono::Utc;
use sqlx::PgPool;
use tower::ServiceExt;

use super::{app, VAN_KEY};
use crate::van::{
    accounts,
    crypto::{code_at_step, step_at},
};

const PAGES: [&str; 4] = ["/van", "/van/documentos", "/van/fahrtenbuch", "/van/financas"];

struct Account {
    password: String,
    secret: [u8; 20],
}

impl Account {
    fn code(&self) -> String {
        code_at_step(&self.secret, step_at(Utc::now().timestamp()))
    }
}

async fn create(pool: &PgPool, username: &str, role: &str) -> Account {
    let new = accounts::create(pool, &VAN_KEY, username, role).await.unwrap();
    Account { password: new.password, secret: new.secret }
}

/// Lets the current code be used again, so tests need not wait 30 seconds.
async fn forget_used_codes(pool: &PgPool) {
    sqlx::query("UPDATE van_users SET totp_last_step = 0").execute(pool).await.unwrap();
}

async fn send(app: &Router, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    if method == "POST" {
        request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    app.clone().oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap()
}

async fn login(app: &Router, username: &str, password: &str, code: &str, ip: &str) -> Option<String> {
    let body = format!("username={username}&password={password}&code={code}");
    let response = send(app, "POST", "/van/login", &[("x-real-ip", ip)], &body).await;
    let cookie = response.headers().get(header::SET_COOKIE)?.to_str().unwrap();
    for attribute in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/van"] {
        assert!(cookie.contains(attribute), "cookie lacks {attribute}");
    }
    Some(cookie.split(';').next().unwrap().to_string())
}

async fn status(app: &Router, path: &str, cookie: &str) -> StatusCode {
    send(app, "GET", path, &[("cookie", cookie)], "").await.status()
}

async fn text(response: Response) -> String {
    String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap()
}

#[sqlx::test]
async fn pages_need_a_van_login(pool: PgPool) {
    let app = app(&pool);
    super::create_user(&pool).await;
    let other = super::post_login(&app, "/login", super::PASSWORD, "10.0.0.1").await;
    let other = super::session_cookie(&other).unwrap();
    let as_van = other.replace("session=", "__Secure-van_session=");

    for path in PAGES {
        for cookie in ["", "__Secure-van_session=zz", &other, &as_van] {
            assert_eq!(status(&app, path, cookie).await, StatusCode::SEE_OTHER, "{path} {cookie}");
        }
    }

    // And the other way round: a /van session opens nothing else.
    let account = create(&pool, "owner", "admin").await;
    let van = login(&app, "owner", &account.password, &account.code(), "10.0.0.2").await.unwrap();
    for path in PAGES {
        assert_eq!(status(&app, path, &van).await, StatusCode::OK);
    }
    let token = van.split_once('=').unwrap().1;
    let elsewhere = format!("session={token}; admin_session={token}");
    for path in ["/restricted/", "/admin/content", "/admin/credentials"] {
        assert_eq!(status(&app, path, &elsewhere).await, StatusCode::SEE_OTHER, "{path}");
    }
}

#[sqlx::test]
async fn all_three_parts_must_be_right(pool: PgPool) {
    let app = app(&pool);
    let a = create(&pool, "owner", "admin").await;
    let b = create(&pool, "friend", "driver").await;
    let code = a.code();

    assert!(login(&app, "nobody", &a.password, &code, "10.0.0.1").await.is_none());
    assert!(login(&app, "owner", "wrong", &code, "10.0.0.2").await.is_none());
    assert!(login(&app, "owner", &a.password, "", "10.0.0.3").await.is_none());
    assert!(login(&app, "owner", &a.password, &b.code(), "10.0.0.4").await.is_none());
    assert!(login(&app, "friend", &a.password, &b.code(), "10.0.0.5").await.is_none());
    assert!(login(&app, "Owner", &a.password, &code, "10.0.0.6").await.is_some());
}

#[sqlx::test]
async fn a_code_works_only_once_even_in_parallel(pool: PgPool) {
    let app = app(&pool);
    let account = create(&pool, "owner", "admin").await;
    let code = account.code();

    let tasks: Vec<_> = (0..6)
        .map(|i| {
            let (app, password, code) = (app.clone(), account.password.clone(), code.clone());
            tokio::spawn(async move {
                login(&app, "owner", &password, &code, &format!("10.0.0.{i}")).await.is_some()
            })
        })
        .collect();
    let mut successes = 0;
    for task in tasks {
        successes += task.await.unwrap() as i32;
    }
    assert_eq!(successes, 1);
}

#[sqlx::test]
async fn wrong_codes_block_the_account_but_wrong_passwords_do_not(pool: PgPool) {
    let app = app(&pool);
    let account = create(&pool, "owner", "admin").await;

    for i in 0..10 {
        login(&app, "owner", "wrong", "000000", &format!("10.0.1.{i}")).await;
    }
    let first = login(&app, "owner", &account.password, &account.code(), "10.0.2.1").await;
    assert!(first.is_some());
    forget_used_codes(&pool).await;

    for i in 0..4 {
        login(&app, "owner", &account.password, "x", &format!("10.0.3.{i}")).await;
    }
    assert!(login(&app, "owner", &account.password, &account.code(), "10.0.4.1").await.is_none());

    sqlx::query("UPDATE van_users SET blocked_until = now()").execute(&pool).await.unwrap();
    assert!(login(&app, "owner", &account.password, &account.code(), "10.0.4.2").await.is_some());
}

#[sqlx::test]
async fn sessions_end_when_idle_and_after_twelve_hours(pool: PgPool) {
    let app = app(&pool);
    let account = create(&pool, "owner", "admin").await;
    let cookie = login(&app, "owner", &account.password, &account.code(), "10.0.0.1").await.unwrap();

    let shift = |column: &'static str, minutes: i32| {
        let pool = pool.clone();
        async move {
            sqlx::query(&format!(
                "UPDATE van_sessions SET {column} = now() - make_interval(mins => $1)"
            ))
            .bind(minutes)
            .execute(&pool)
            .await
            .unwrap();
        }
    };

    // Activity after 14 minutes restarts the 15 minutes.
    shift("last_seen_at", 14).await;
    assert_eq!(status(&app, "/van", &cookie).await, StatusCode::OK);
    let idle: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM now() - last_seen_at)::float8 FROM van_sessions",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(idle < 60.0);

    shift("last_seen_at", 16).await;
    assert_eq!(status(&app, "/van", &cookie).await, StatusCode::SEE_OTHER);

    shift("last_seen_at", 0).await;
    shift("created_at", 12 * 60 + 1).await;
    assert_eq!(status(&app, "/van", &cookie).await, StatusCode::SEE_OTHER);
}

#[sqlx::test]
async fn resets_and_blocks_end_sessions_at_once(pool: PgPool) {
    let app = app(&pool);
    let mut account = create(&pool, "owner", "admin").await;

    let cookie = login(&app, "owner", &account.password, &account.code(), "10.0.0.1").await.unwrap();
    let old_password = account.password.clone();
    forget_used_codes(&pool).await;
    account.password = accounts::reset_password(&pool, "owner").await.unwrap();
    assert_eq!(status(&app, "/van", &cookie).await, StatusCode::SEE_OTHER);
    assert!(login(&app, "owner", &old_password, &account.code(), "10.0.0.2").await.is_none());

    let cookie = login(&app, "owner", &account.password, &account.code(), "10.0.0.3").await.unwrap();
    let old_code = account.code();
    account.secret = accounts::reset_code(&pool, &VAN_KEY, "owner").await.unwrap();
    assert_eq!(status(&app, "/van", &cookie).await, StatusCode::SEE_OTHER);
    assert!(login(&app, "owner", &account.password, &old_code, "10.0.0.4").await.is_none());

    let cookie = login(&app, "owner", &account.password, &account.code(), "10.0.0.5").await.unwrap();
    forget_used_codes(&pool).await;
    accounts::set_active(&pool, "owner", false).await.unwrap();
    assert_eq!(status(&app, "/van", &cookie).await, StatusCode::SEE_OTHER);
    assert!(login(&app, "owner", &account.password, &account.code(), "10.0.0.6").await.is_none());
    forget_used_codes(&pool).await;
    accounts::set_active(&pool, "owner", true).await.unwrap();
    assert!(login(&app, "owner", &account.password, &account.code(), "10.0.0.7").await.is_some());
}

#[sqlx::test]
async fn logout_needs_the_form_token_and_ends_the_session(pool: PgPool) {
    let app = app(&pool);
    let account = create(&pool, "friend", "driver").await;
    let cookie = login(&app, "friend", &account.password, &account.code(), "10.0.0.1").await.unwrap();

    let page = text(send(&app, "GET", "/van", &[("cookie", &cookie)], "").await).await;
    assert!(page.contains("friend (motorista)"));
    let token = page.split(r#"name="form_token" value=""#).nth(1).unwrap().split('"').next().unwrap();

    let forged = send(&app, "POST", "/van/logout", &[("cookie", &cookie)], "form_token=x").await;
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    assert_eq!(status(&app, "/van", &cookie).await, StatusCode::OK);

    let body = format!("form_token={token}");
    send(&app, "POST", "/van/logout", &[("cookie", &cookie)], &body).await;
    assert_eq!(status(&app, "/van", &cookie).await, StatusCode::SEE_OTHER);
}

#[sqlx::test]
async fn login_is_rate_limited_and_refuses_other_sites(pool: PgPool) {
    let app = app(&pool);
    let body = "username=a&password=b&code=c";
    for site in ["cross-site", "same-site", "none"] {
        let response = send(&app, "POST", "/van/login", &[("sec-fetch-site", site)], body).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{site}");
    }
    let headers = [("sec-fetch-site", "same-origin"), ("x-real-ip", "10.0.0.1")];
    for _ in 0..5 {
        assert_eq!(send(&app, "POST", "/van/login", &headers, body).await.status(), StatusCode::OK);
    }
    let limited = send(&app, "POST", "/van/login", &headers, body).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test]
async fn secrets_are_not_stored_or_logged_in_the_clear(pool: PgPool) {
    let app = app(&pool);
    let account = create(&pool, "owner", "admin").await;
    // A password typed into the username field must not reach the log.
    login(&app, "MySecretPassword", "x", "000000", "10.0.0.1").await;
    let cookie = login(&app, "owner", &account.password, &account.code(), "10.0.0.2").await.unwrap();

    let dump: String = sqlx::query_scalar(
        "SELECT (SELECT string_agg(t::text, ' ') FROM van_users t)
             || (SELECT string_agg(t::text, ' ') FROM van_sessions t)
             || (SELECT string_agg(t::text, ' ') FROM van_log t)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let dump = dump.to_lowercase();
    for secret in [
        account.password.to_lowercase(),
        hex::encode(account.secret),
        cookie.split_once('=').unwrap().1.to_string(),
        "mysecretpassword".to_string(),
    ] {
        assert!(!dump.contains(&secret));
    }
}

#[sqlx::test]
async fn responses_carry_security_headers(pool: PgPool) {
    let response = send(&app(&pool), "GET", "/van/login", &[], "").await;
    let headers = response.headers();
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers["x-robots-tag"], "noindex, nofollow");
    let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(policy.contains("default-src 'none'") && policy.contains("frame-ancestors 'none'"));
}
