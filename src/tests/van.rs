use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    response::Response,
    Router,
};
use chrono::Utc;
use sqlx::PgPool;
use std::path::PathBuf;
use tower::ServiceExt;
use uuid::Uuid;

use super::{app, VAN_KEY};
use crate::van::{
    accounts,
    crypto::{code_at_step, step_at},
};

const PAGES: [&str; 4] = ["/van", "/van/documentos", "/van/fahrtenbuch", "/van/financas"];

/// A separate directory per test database.
pub fn files_dir(pool: &PgPool) -> PathBuf {
    let name = pool.connect_options().get_database().unwrap().to_string();
    let dir = std::env::temp_dir().join("pro-site-tests").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn stored_files(pool: &PgPool) -> usize {
    std::fs::read_dir(files_dir(pool)).unwrap().count()
}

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

/// A logged-in user with the token their forms carry.
struct Session {
    app: Router,
    cookie: String,
    token: String,
}

impl Session {
    async fn start(pool: &PgPool, app: &Router, username: &str, role: &str) -> Self {
        let account = create(pool, username, role).await;
        let ip = format!("10.9.0.{}", username.len());
        let cookie = login(app, username, &account.password, &account.code(), &ip).await.unwrap();
        let page = text(send(app, "GET", "/van", &[("cookie", &cookie)], "").await).await;
        let token = page.split(r#"name="form_token" value=""#).nth(1).unwrap();
        let token = token.split('"').next().unwrap().to_string();
        Session { app: app.clone(), cookie, token }
    }

    async fn get(&self, path: &str) -> Response {
        send(&self.app, "GET", path, &[("cookie", &self.cookie)], "").await
    }

    async fn post(&self, path: &str, fields: &str) -> StatusCode {
        let body = format!("form_token={}&{fields}", self.token);
        send(&self.app, "POST", path, &[("cookie", &self.cookie)], &body).await.status()
    }

    async fn upload(&self, token: &str, title: &str, file: &[u8]) -> Response {
        let mut body = Vec::new();
        for (name, value) in
            [("form_token", token), ("title", title), ("category", "insurance"), ("date", "2026-03-01")]
        {
            body.extend(format!("--B\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").bytes());
        }
        body.extend(b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"../../x.html\"\r\nContent-Type: text/html\r\n\r\n");
        body.extend(file);
        body.extend(b"\r\n--B--\r\n");
        let request = Request::post("/van/documentos")
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=B")
            .header(header::COOKIE, &self.cookie)
            .body(Body::from(body))
            .unwrap();
        self.app.clone().oneshot(request).await.unwrap()
    }
}

async fn document_id(pool: &PgPool) -> Uuid {
    sqlx::query_scalar("SELECT id FROM van_documents").fetch_one(pool).await.unwrap()
}

const PDF: &[u8] = b"%PDF-1.7\nexample";

#[sqlx::test]
async fn documents_can_be_uploaded_viewed_edited_and_deleted(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;

    let response = admin.upload(&admin.token, "Apólice <b>\"2026\"", PDF).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(stored_files(&pool), 1);
    let id = document_id(&pool).await;

    let list = text(admin.get("/van/documentos").await).await;
    assert!(list.contains("Apólice &lt;b&gt;&quot;2026&quot;") && list.contains("Seguro · 01/03/2026 · PDF, 1 KB"));

    let view = admin.get(&format!("/van/arquivos/{id}")).await;
    assert_eq!(view.headers()[header::CONTENT_TYPE], "application/pdf");
    assert_eq!(view.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(view.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().starts_with("inline"));
    assert_eq!(text(view).await.as_bytes(), PDF);
    let download = admin.get(&format!("/van/arquivos/{id}?baixar=1")).await;
    let disposition = download.headers()[header::CONTENT_DISPOSITION].to_str().unwrap();
    assert!(disposition.starts_with("attachment") && disposition.ends_with("%222026%22.pdf"));

    let edit = format!("/van/documentos/{id}");
    assert_eq!(admin.get(&edit).await.status(), StatusCode::OK);
    assert_eq!(admin.post(&edit, "title=&category=other&date=").await, StatusCode::BAD_REQUEST);
    assert_eq!(admin.post(&edit, "title=Novo&category=other&date=").await, StatusCode::SEE_OTHER);
    assert!(text(admin.get("/van/documentos").await).await.contains("Novo"));

    assert_eq!(admin.post(&format!("{edit}/excluir"), "").await, StatusCode::SEE_OTHER);
    assert_eq!(stored_files(&pool), 0);
    assert_eq!(admin.get(&format!("/van/arquivos/{id}")).await.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn bad_uploads_are_refused_and_leave_nothing_behind(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;

    let mut too_big = PDF.to_vec();
    too_big.resize(15 * 1024 * 1024 + 1, 0);
    let mut far_too_big = PDF.to_vec();
    far_too_big.resize(20 * 1024 * 1024, 0);
    for (title, file, message) in [
        ("x", &b"<html><script>"[..], "Só são aceitos"),
        ("x", b"", "Escolha um arquivo"),
        ("", PDF, "Título"),
        ("x", &too_big, "maior que 15 MB"),
        ("x", &far_too_big, "maior que 15 MB"),
    ] {
        let response = admin.upload(&admin.token, title, file).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{message}");
        assert!(text(response).await.contains(message), "{message}");
    }
    assert_eq!(admin.upload("wrong", "x", PDF).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(stored_files(&pool), 0);

    too_big.pop();
    assert_eq!(admin.upload(&admin.token, "x", &too_big).await.status(), StatusCode::SEE_OTHER);
}

#[sqlx::test]
async fn vehicle_data_and_due_dates_can_be_edited(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;

    let form = "plate=B-XY+123&insurer=%3Cscript%3E&unknown=1";
    assert_eq!(admin.post("/van/veiculo", form).await, StatusCode::SEE_OTHER);
    let long = format!("plate={}", "x".repeat(201));
    assert_eq!(admin.post("/van/veiculo", &long).await, StatusCode::BAD_REQUEST);
    let page = text(admin.get("/van").await).await;
    assert!(page.contains("<dt>Placa</dt><dd>B-XY 123</dd>") && page.contains("<dd>&lt;script&gt;</dd>"));

    for bad in ["label=HU&due_on=", "label=&due_on=2020-01-01", "label=HU&due_on=2026-02-30"] {
        assert_eq!(admin.post("/van/vencimentos", bad).await, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(admin.post("/van/vencimentos", "label=HU&due_on=2020-01-31").await, StatusCode::SEE_OTHER);
    let page = text(admin.get("/van").await).await;
    assert!(page.contains(r#"class="overdue""#) && page.contains("31/01/2020 · vencido há"));

    let id: Uuid = sqlx::query_scalar("SELECT id FROM van_due_dates").fetch_one(&pool).await.unwrap();
    let path = format!("/van/vencimentos/{id}");
    assert_eq!(admin.get(&path).await.status(), StatusCode::OK);
    assert_eq!(admin.post(&path, "label=HU&due_on=2199-12-31").await, StatusCode::SEE_OTHER);
    assert!(text(admin.get("/van").await).await.contains("31/12/2199"));
    assert_eq!(admin.post(&format!("{path}/excluir"), "").await, StatusCode::SEE_OTHER);
    assert_eq!(admin.post(&format!("{path}/excluir"), "").await, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn drivers_can_look_but_not_change_anything(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;
    let driver = Session::start(&pool, &app, "friend", "driver").await;
    admin.upload(&admin.token, "Apólice", PDF).await;
    admin.post("/van/vencimentos", "label=HU&due_on=2030-01-31").await;
    admin.post("/van/veiculo", "plate=B-XY+123").await;
    let document = document_id(&pool).await;
    let due: Uuid = sqlx::query_scalar("SELECT id FROM van_due_dates").fetch_one(&pool).await.unwrap();

    for path in ["/van", "/van/documentos", &format!("/van/arquivos/{document}")] {
        let response = driver.get(path).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = text(response).await;
        assert!(!body.contains("Editar") && !body.contains("Adicionar"), "{path}");
    }

    let edit_document = format!("/van/documentos/{document}");
    let edit_due = format!("/van/vencimentos/{due}");
    for path in ["/van/veiculo", &edit_document, &edit_due] {
        assert_eq!(driver.get(path).await.status(), StatusCode::FORBIDDEN, "GET {path}");
    }
    for path in [
        "/van/veiculo",
        "/van/vencimentos",
        &edit_due,
        &format!("{edit_due}/excluir"),
        &edit_document,
        &format!("{edit_document}/excluir"),
    ] {
        let status = driver.post(path, "title=x&category=other&label=x&due_on=2030-01-01").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "POST {path}");

        // Without a login, and for the administrator without a valid form token.
        assert_eq!(send(&app, "POST", path, &[], "").await.status(), StatusCode::SEE_OTHER);
        let forged = send(&app, "POST", path, &[("cookie", &admin.cookie)], "form_token=x").await;
        assert_eq!(forged.status(), StatusCode::FORBIDDEN, "forged {path}");
    }
    assert_eq!(driver.upload(&driver.token, "x", PDF).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(status(&app, &format!("/van/arquivos/{document}"), "").await, StatusCode::SEE_OTHER);
    assert_eq!(stored_files(&pool), 1);
    assert_eq!(document_id(&pool).await, document);
}
