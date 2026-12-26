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

use super::{app, app_with, VAN_KEY};
use crate::van::{
    accounts,
    crypto::{code_at_step, step_at},
};

const PAGES: [&str; 4] = ["/van", "/van/documentos", "/van/fahrtenbuch", "/van/financas"];

fn files_dir(pool: &PgPool) -> PathBuf {
    let name = pool.connect_options().get_database().unwrap().to_string();
    std::env::temp_dir().join("pro-site-tests").join(name)
}

/// An empty directory for one test. Test databases reuse their names, so files
/// of an earlier run may still be there.
pub fn new_files_dir(pool: &PgPool) -> PathBuf {
    let dir = files_dir(pool);
    let _ = std::fs::remove_dir_all(&dir);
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
async fn printed_codes_replace_the_app(pool: PgPool) {
    let app = app(&pool);
    let mut friend = create(&pool, "friend", "driver").await;
    let owner = create(&pool, "owner", "admin").await;
    let before = login(&app, "friend", &friend.password, &friend.code(), "10.2.0.1").await.unwrap();
    forget_used_codes(&pool).await;

    let list = accounts::print_codes(&pool, &VAN_KEY, "friend").await.unwrap();
    let others = accounts::print_codes(&pool, &VAN_KEY, "owner").await.unwrap();
    assert_eq!(status(&app, "/van", &before).await, StatusCode::SEE_OTHER);

    // Neither the app, a code of someone else, nor a wrong password works.
    for (password, code) in [
        (&friend.password, &friend.code()),
        (&friend.password, &others[0]),
        (&owner.password, &list[0]),
    ] {
        assert!(login(&app, "friend", password, code, "10.2.0.2").await.is_none());
    }

    // As printed, with a space. A wrong password above did not use it up.
    let spaced = format!("{}+{}", &list[0][..4], &list[0][4..]);
    let cookie = login(&app, "friend", &friend.password, &spaced, "10.2.0.3").await.unwrap();
    let page = text(send(&app, "GET", "/van", &[("cookie", &cookie)], "").await).await;
    assert!(page.contains("restantes na sua lista: 49.") && !page.contains("lista nova"));
    assert!(login(&app, "friend", &friend.password, &list[0], "10.2.0.4").await.is_none());
    // In any order.
    assert!(login(&app, "friend", &friend.password, &list[30], "10.2.0.5").await.is_some());

    // A new list voids the old one.
    let new = accounts::print_codes(&pool, &VAN_KEY, "friend").await.unwrap();
    assert!(login(&app, "friend", &friend.password, &list[1], "10.2.0.6").await.is_none());
    assert!(login(&app, "friend", &friend.password, &new[1], "10.2.0.7").await.is_some());

    // An empty list does not fall back to the app; reset-code does.
    sqlx::query("UPDATE van_printed_codes SET used_at = now()").execute(&pool).await.unwrap();
    forget_used_codes(&pool).await;
    assert!(login(&app, "friend", &friend.password, &friend.code(), "10.2.0.8").await.is_none());
    friend.secret = accounts::reset_code(&pool, &VAN_KEY, "friend").await.unwrap();
    assert!(login(&app, "friend", &friend.password, &new[2], "10.2.0.9").await.is_none());
    let cookie = login(&app, "friend", &friend.password, &friend.code(), "10.2.0.10").await.unwrap();
    let page = text(send(&app, "GET", "/van", &[("cookie", &cookie)], "").await).await;
    assert!(!page.contains("sua lista"));

    let dump: String = sqlx::query_scalar(
        "SELECT (SELECT string_agg(t::text, ' ') FROM van_printed_codes t)
             || (SELECT string_agg(event, ' ') FROM van_log)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(dump.contains("login with a printed code"));
    assert!(others.iter().chain(&new).all(|c| !dump.contains(c) && !dump.contains(&hex::encode(c))));
}

#[sqlx::test]
async fn printed_codes_work_once_in_parallel_and_wrong_ones_block(pool: PgPool) {
    let app = app(&pool);
    let friend = create(&pool, "friend", "driver").await;
    let list = accounts::print_codes(&pool, &VAN_KEY, "friend").await.unwrap();
    let tasks: Vec<_> = (0..4)
        .map(|i| {
            let (app, password, code) = (app.clone(), friend.password.clone(), list[0].clone());
            tokio::spawn(async move {
                login(&app, "friend", &password, &code, &format!("10.3.0.{i}")).await.is_some()
            })
        })
        .collect();
    let mut successes = 0;
    for task in tasks {
        successes += task.await.unwrap() as i32;
    }
    assert_eq!(successes, 1);

    for i in 0..4 {
        login(&app, "friend", &friend.password, "x", &format!("10.3.1.{i}")).await;
    }
    assert!(login(&app, "friend", &friend.password, &list[1], "10.3.2.1").await.is_none());
    sqlx::query("UPDATE van_users SET blocked_until = now()").execute(&pool).await.unwrap();
    let cookie = login(&app, "friend", &friend.password, &list[1], "10.3.2.2").await.unwrap();

    // Once few are left, the page says so.
    sqlx::query(
        "UPDATE van_printed_codes SET used_at = now() WHERE code_hash IN
             (SELECT code_hash FROM van_printed_codes WHERE used_at IS NULL LIMIT 38)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let left = accounts::list(&pool).await.unwrap()[0].codes_left;
    assert_eq!(left, Some(10));
    let page = text(send(&app, "GET", "/van", &[("cookie", &cookie)], "").await).await;
    assert!(page.contains("restantes na sua lista: 10. Peça uma lista nova"));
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
        Self::open(app, username, &account, &ip).await
    }

    async fn open(app: &Router, username: &str, account: &Account, ip: &str) -> Self {
        let cookie = login(app, username, &account.password, &account.code(), ip).await.unwrap();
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
        let fields = [("form_token", token), ("title", title), ("category", "insurance"), ("date", "2026-03-01")];
        self.multipart("/van/documentos", &fields, file).await
    }

    async fn multipart(&self, path: &str, fields: &[(&str, &str)], file: &[u8]) -> Response {
        let mut body = Vec::new();
        for (name, value) in fields {
            body.extend(format!("--B\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").bytes());
        }
        body.extend(b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"../../x.html\"\r\nContent-Type: text/html\r\n\r\n");
        body.extend(file);
        body.extend(b"\r\n--B--\r\n");
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=B")
            .header(header::COOKIE, &self.cookie)
            .body(Body::from(body))
            .unwrap();
        self.app.clone().oneshot(request).await.unwrap()
    }

    /// Sends the form for a finance entry. `path` is the list (new) or one entry (edit).
    async fn entry(
        &self,
        path: &str,
        id: Uuid,
        (kind, amount, date, description): (&str, &str, &str, &str),
        document: &str,
        file: &[u8],
    ) -> StatusCode {
        let id = id.to_string();
        let fields = [
            ("form_token", self.token.as_str()),
            ("entry_id", &id),
            ("kind", kind),
            ("amount", amount),
            ("date", date),
            ("description", description),
            ("document_id", document),
        ];
        self.multipart(path, &fields, file).await.status()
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
    // Both blocks can be opened and start closed.
    for title in ["Veículo", "Seguro"] {
        assert!(page.contains(&format!(r#"<details class="section"><summary><h2>{title}</h2>"#)), "{title}");
    }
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
async fn users_can_change_their_own_password(pool: PgPool) {
    let app = app(&pool);
    let owner = Session::start(&pool, &app, "owner", "admin").await;
    let account = create(&pool, "friend", "driver").await;
    let friend = Session::open(&app, "friend", &account, "10.1.0.1").await;
    forget_used_codes(&pool).await;
    let elsewhere = Session::open(&app, "friend", &account, "10.1.0.2").await;
    let old = account.password.clone();
    const PATH: &str = "/van/senha";
    // The spaces at the ends are part of the password.
    let new = " uma senha nova ç ";
    let encoded = "+uma+senha+nova+%C3%A7+";

    assert_eq!(status(&app, PATH, "").await, StatusCode::SEE_OTHER);
    assert!(text(friend.get("/van").await).await.contains(PATH));
    let good = format!("current={old}&new={encoded}&repeat={encoded}");
    assert_eq!(send(&app, "POST", PATH, &[], &good).await.status(), StatusCode::SEE_OTHER);
    let forged = send(&app, "POST", PATH, &[("cookie", &friend.cookie)], &good).await;
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);

    let long = "x".repeat(129);
    for bad in [
        format!("current=wrong&new={encoded}&repeat={encoded}"),
        format!("current={old}&new={encoded}&repeat=something-else"),
        format!("current={old}&new=elevenchars&repeat=elevenchars"),
        format!("current={old}&new={long}&repeat={long}"),
        format!("current={old}&new={old}&repeat={old}"),
        String::new(),
    ] {
        assert_eq!(friend.post(PATH, &bad).await, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(elsewhere.get("/van").await.status(), StatusCode::OK);

    // A user name in the form changes nothing: it is always the own account.
    assert_eq!(friend.post(PATH, &format!("{good}&username=owner")).await, StatusCode::SEE_OTHER);
    assert_eq!(friend.get("/van/senha?alterada=1").await.status(), StatusCode::OK);
    assert_eq!(elsewhere.get("/van").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(owner.get("/van").await.status(), StatusCode::OK);

    forget_used_codes(&pool).await;
    assert!(login(&app, "friend", &old, &account.code(), "10.1.0.3").await.is_none());
    assert!(login(&app, "friend", encoded, "000000", "10.1.0.4").await.is_none());
    assert!(login(&app, "friend", encoded, &account.code(), "10.1.0.5").await.is_some());

    let log: String = sqlx::query_scalar("SELECT string_agg(t::text, ' ') FROM van_log t")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(log.contains("password changed") && !log.contains(new.trim()) && !log.contains(&old));
}

#[sqlx::test]
async fn guessing_the_current_password_is_limited(pool: PgPool) {
    let app = app(&pool);
    let friend = Session::start(&pool, &app, "friend", "driver").await;
    let guess = "current=wrong&new=long-enough-1&repeat=long-enough-1";
    for _ in 0..5 {
        assert_eq!(friend.post("/van/senha", guess).await, StatusCode::BAD_REQUEST);
    }
    assert_eq!(friend.post("/van/senha", guess).await, StatusCode::TOO_MANY_REQUESTS);
}

#[sqlx::test]
async fn the_fahrtenbuch_can_be_hidden_without_losing_trips(pool: PgPool) {
    let shown = app(&pool);
    let admin = Session::start(&pool, &shown, "owner", "admin").await;
    let owner = driver_id(&pool, "owner").await;
    admin.post(LOGBOOK, &trip(owner, "2026-05-01T08:00", "2026-05-01T09:00", "")).await;
    let id = trip_ids(&pool).await[0];
    let path = format!("{LOGBOOK}/{id}");

    let hidden = app_with(&pool, false);
    let cookie = [("cookie", admin.cookie.as_str())];
    for page in ["/van", "/van/documentos", "/van/financas"] {
        let response = send(&hidden, "GET", page, &cookie, "").await;
        assert_eq!(response.status(), StatusCode::OK, "{page}");
        let body = text(response).await;
        for word in ["ahrtenbuch", "/van/motoristas", "iage"] {
            assert!(!body.contains(word), "{page} shows {word}");
        }
    }
    for page in [LOGBOOK, &path, &format!("{path}/editar"), "/van/motoristas"] {
        assert_eq!(send(&hidden, "GET", page, &cookie, "").await.status(), StatusCode::NOT_FOUND, "{page}");
    }
    let form = format!("form_token={}&{}", admin.token, trip(owner, "2026-05-02T08:00", "", ""));
    for page in [LOGBOOK, &format!("{path}/excluir"), "/van/motoristas"] {
        assert_eq!(send(&hidden, "POST", page, &cookie, &form).await.status(), StatusCode::NOT_FOUND, "{page}");
    }

    // Accounts created meanwhile are on the driver list once it is shown again.
    create(&pool, "friend", "driver").await;
    let shown = app(&pool);
    let page = text(send(&shown, "GET", LOGBOOK, &cookie, "").await).await;
    assert!(page.contains(&path) && page.contains("friend"));
    assert_eq!(trip_ids(&pool).await, [id]);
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

async fn driver_id(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM van_drivers WHERE name = $1").bind(name).fetch_one(pool).await.unwrap()
}

async fn trip_ids(pool: &PgPool) -> Vec<Uuid> {
    sqlx::query_scalar("SELECT id FROM van_trips ORDER BY started_at").fetch_all(pool).await.unwrap()
}

fn trip(driver: Uuid, started: &str, ended: &str, more: &str) -> String {
    format!("trip_id={}&driver_id={driver}&started={started}&ended={ended}&route=Berlin&{more}", Uuid::new_v4())
}

const LOGBOOK: &str = "/van/fahrtenbuch";

#[sqlx::test]
async fn drivers_add_trips_only_as_themselves_and_cannot_change_them(pool: PgPool) {
    let app = app(&pool);
    let _admin = Session::start(&pool, &app, "owner", "admin").await;
    let driver = Session::start(&pool, &app, "friend", "driver").await;
    let (owner_id, friend_id) = (driver_id(&pool, "owner").await, driver_id(&pool, "friend").await);

    let form = trip(owner_id, "2026-05-01T08:00", "2026-05-01T09:00", "");
    assert_eq!(driver.post(LOGBOOK, &form).await, StatusCode::SEE_OTHER);
    let recorded: Uuid = sqlx::query_scalar("SELECT driver_id FROM van_trips").fetch_one(&pool).await.unwrap();
    assert_eq!(recorded, friend_id);

    // Sending the same form again (a double tap) does not add a second trip.
    assert_eq!(driver.post(LOGBOOK, &format!("{form}&confirm=1")).await, StatusCode::SEE_OTHER);
    let ids = trip_ids(&pool).await;
    assert_eq!(ids.len(), 1);

    let path = format!("{LOGBOOK}/{}", ids[0]);
    let page = text(driver.get(&path).await).await;
    assert!(page.contains("Registrada por friend") && !page.contains("Corrigir") && !page.contains("Excluir"));
    assert!(!text(driver.get(LOGBOOK).await).await.contains("/van/motoristas"));

    for page in [format!("{path}/editar"), "/van/motoristas".into()] {
        assert_eq!(driver.get(&page).await.status(), StatusCode::FORBIDDEN);
    }
    let edit = trip(friend_id, "2026-05-01T08:30", "", "confirm=1&name=x");
    for page in [
        format!("{path}/editar"),
        format!("{path}/excluir"),
        "/van/motoristas".into(),
        format!("/van/motoristas/{friend_id}"),
    ] {
        assert_eq!(driver.post(&page, &edit).await, StatusCode::FORBIDDEN, "{page}");
    }
    let forged = send(&app, "POST", LOGBOOK, &[("cookie", &driver.cookie)], &edit).await;
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "POST", LOGBOOK, &[], &edit).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(trip_ids(&pool).await.len(), 1);
}

#[sqlx::test]
async fn corrections_and_deletions_keep_the_original(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;
    let driver = Session::start(&pool, &app, "friend", "driver").await;
    let owner = driver_id(&pool, "owner").await;
    admin.post(LOGBOOK, &trip(owner, "2026-05-01T08:00", "2026-05-01T09:00", "note=antes")).await;
    let path = format!("{LOGBOOK}/{}", trip_ids(&pool).await[0]);
    let edit = format!("{path}/editar");

    // Saving without a change adds no version.
    admin.post(&edit, &trip(owner, "2026-05-01T08:00", "2026-05-01T09:00", "note=antes")).await;
    let versions = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM van_trip_versions").fetch_one(&pool).await.unwrap()
    };
    assert_eq!(versions().await, 0);

    let status = admin.post(&edit, &trip(owner, "2026-05-01T08:15", "2026-05-01T09:00", "note=depois")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(versions().await, 1);
    let page = text(driver.get(&path).await).await;
    for part in ["01/05/2026 08:15 – 09:00", "01/05/2026 08:00 – 09:00", "depois", "antes", "Versões anteriores"] {
        assert!(page.contains(part), "{part}");
    }
    assert!(text(driver.get(LOGBOOK).await).await.contains("corrigida"));

    assert_eq!(admin.post(&format!("{path}/excluir"), "").await, StatusCode::SEE_OTHER);
    assert!(!text(driver.get(LOGBOOK).await).await.contains("08:15"));
    assert_eq!(driver.get(&path).await.status(), StatusCode::NOT_FOUND);
    assert!(!text(driver.get(&format!("{LOGBOOK}?excluidas=1")).await).await.contains("08:15"));
    assert!(text(admin.get(&format!("{LOGBOOK}?excluidas=1")).await).await.contains("08:15"));
    assert!(text(admin.get(&path).await).await.contains("Excluída por owner"));
    assert_eq!(admin.post(&edit, &trip(owner, "2026-05-01T08:00", "", "")).await, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn implausible_trips_are_refused_or_need_confirmation(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;
    let owner = driver_id(&pool, "owner").await;
    let ok = trip(owner, "2026-05-01T08:00", "2026-05-01T10:00", "km_start=1.000&km_end=1100");
    assert_eq!(admin.post(LOGBOOK, &ok).await, StatusCode::SEE_OTHER);

    for bad in [
        trip(owner, "", "", ""),
        trip(owner, "2026-05-02T08:00", "2026-05-02T07:00", ""),
        trip(owner, "2199-01-01T08:00", "", ""),
        trip(owner, "2026-05-02T08:00", "2199-01-01T08:00", ""),
        trip(owner, "2026-05-02T08:00", "", "km_start=1200&km_end=1150"),
        trip(owner, "2026-05-02T08:00", "", "km_start=abc"),
        trip(Uuid::new_v4(), "2026-05-02T08:00", "", ""),
        trip(owner, "2026-05-02T08:00", "", "").replace("route=Berlin", "route="),
    ] {
        assert_eq!(admin.post(LOGBOOK, &format!("{bad}&confirm=1")).await, StatusCode::BAD_REQUEST, "{bad}");
    }

    for (doubtful, message) in [
        (trip(owner, "2026-05-01T09:00", "2026-05-01T11:00", ""), "coincide com outra viagem"),
        (trip(owner, "2026-05-01T07:00", "2026-05-01T12:00", ""), "coincide com outra viagem"),
        (trip(owner, "2026-05-01T09:00", "", ""), "coincide com outra viagem"),
        (trip(owner, "2026-05-01T08:00", "", ""), "coincide com outra viagem"),
        (trip(owner, "2026-05-02T08:00", "", "km_start=1050"), "já registrou 1100 km"),
        (trip(owner, "2026-04-30T08:00", "", "km_end=1050"), "registrou só 1000 km"),
    ] {
        let body = format!("form_token={}&{doubtful}", admin.token);
        let response = send(&app, "POST", LOGBOOK, &[("cookie", &admin.cookie)], &body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let page = text(response).await;
        assert!(page.contains(message) && page.contains(r#"name="confirm""#), "{message}");
    }
    assert_eq!(trip_ids(&pool).await.len(), 1);

    // Directly after the first trip is fine; an overlap is saved once confirmed.
    let next = trip(owner, "2026-05-01T10:00", "2026-05-01T11:00", "km_start=1100");
    assert_eq!(admin.post(LOGBOOK, &next).await, StatusCode::SEE_OTHER);
    let confirmed = trip(owner, "2026-05-01T09:00", "", "confirm=1");
    assert_eq!(admin.post(LOGBOOK, &confirmed).await, StatusCode::SEE_OTHER);
}

#[sqlx::test]
async fn the_search_tells_who_was_driving(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;
    let driver = Session::start(&pool, &app, "friend", "driver").await;
    let (owner, friend) = (driver_id(&pool, "owner").await, driver_id(&pool, "friend").await);
    admin.post("/van/motoristas", "name=Maria+Exemplo").await;
    let maria = driver_id(&pool, "Maria Exemplo").await;
    for (who, from, to) in [
        (owner, "2026-07-01T08:00", "2026-07-01T09:00"),
        (friend, "2026-07-02T08:00", "2026-07-02T09:00"),
        (maria, "2026-07-03T08:00", ""),
    ] {
        assert_eq!(admin.post(LOGBOOK, &trip(who, from, to, "")).await, StatusCode::SEE_OTHER);
    }

    // Only the part between the search heading and the list of all trips.
    let ask = |when: &'static str| {
        let driver = &driver;
        async move {
            let page = text(driver.get(&format!("{LOGBOOK}?quando={when}")).await).await;
            page.split("Quem dirigia?").nth(1).unwrap().split("<details").next().unwrap().to_string()
        }
    };
    for when in ["2026-07-01T08:00", "2026-07-01T08:30", "2026-07-01T09:00"] {
        let answer = ask(when).await;
        assert!(answer.contains(">owner<") && !answer.contains(">friend<"), "{when}");
    }
    let between = ask("2026-07-01T12:00").await;
    assert!(between.contains("Nenhuma viagem registrada"));
    assert!(between.contains(">owner<") && between.contains(">friend<"));
    let open = ask("2026-07-03T18:00").await;
    assert!(open.contains("Provável") && open.contains(">Maria Exemplo<"));
    assert!(ask("x").await.contains("inválida"));

    // Stored as German local time: 08:00 in summer is 06:00 UTC.
    let hour: f64 = sqlx::query_scalar(
        "SELECT extract(hour FROM min(started_at) AT TIME ZONE 'UTC')::float8 FROM van_trips",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(hour, 6.0);
}

#[sqlx::test]
async fn the_driver_list_can_be_managed(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;
    let owner = driver_id(&pool, "owner").await;
    admin.post(LOGBOOK, &trip(owner, "2026-05-01T08:00", "", "")).await;

    let path = format!("/van/motoristas/{owner}");
    assert_eq!(admin.post(&path, "name=Dono+Completo").await, StatusCode::SEE_OTHER); // not active
    assert_eq!(admin.post("/van/motoristas", "name=dono+completo").await, StatusCode::BAD_REQUEST);
    assert_eq!(admin.post("/van/motoristas", "name=").await, StatusCode::BAD_REQUEST);
    assert_eq!(admin.post(&format!("/van/motoristas/{}", Uuid::new_v4()), "name=x").await, StatusCode::NOT_FOUND);

    let page = text(admin.get(LOGBOOK).await).await;
    assert!(page.contains(">Dono Completo</a>") && !page.contains(">Dono Completo</option>"));
    let status = admin.post(LOGBOOK, &trip(owner, "2026-05-02T08:00", "", "")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // An existing trip of an inactive driver can still be corrected.
    let edit = format!("{LOGBOOK}/{}/editar", trip_ids(&pool).await[0]);
    assert!(text(admin.get(&edit).await).await.contains(">Dono Completo</option>"));
    assert_eq!(admin.post(&edit, &trip(owner, "2026-05-01T08:05", "", "")).await, StatusCode::SEE_OTHER);
}

const FINANCES: &str = "/van/financas";

/// The table rows as (date, description, amount, balance), without markup.
async fn entry_rows(session: &Session) -> Vec<Vec<String>> {
    entry_rows_at(session, FINANCES).await
}

async fn entry_rows_at(session: &Session, path: &str) -> Vec<Vec<String>> {
    let page = text(session.get(path).await).await;
    let Some(body) = page.split("<tbody>").nth(1) else { return Vec::new() };
    let strip = |cell: &str| {
        let (mut out, mut in_tag) = (String::new(), false);
        for c in cell.chars() {
            match c {
                '<' => in_tag = true,
                '>' => in_tag = false,
                _ if !in_tag => out.push(c),
                _ => {}
            }
        }
        out.replace(" Editar", "")
    };
    body.split("</tbody>").next().unwrap().split("</tr>").filter(|r| r.contains("<td"))
        .map(|r| r.split("</td>").take(4).map(strip).collect())
        .collect()
}

#[sqlx::test]
async fn the_balance_starts_at_zero_and_follows_the_dates(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;
    let new = Uuid::new_v4;
    assert!(entry_rows(&admin).await.is_empty());

    let ok = StatusCode::SEE_OTHER;
    assert_eq!(admin.entry(FINANCES, new(), ("expense", "80,50", "2026-03-10", "Diesel"), "", b"").await, ok);
    assert_eq!(admin.entry(FINANCES, new(), ("revenue", "1.000", "2026-03-05", "Aluguel"), "", b"").await, ok);
    let last = new();
    assert_eq!(admin.entry(FINANCES, last, ("expense", "20", "2026-03-10", "Lavagem"), "", b"").await, ok);
    // The same form sent twice.
    assert_eq!(admin.entry(FINANCES, last, ("expense", "20", "2026-03-10", "Lavagem"), "", PDF).await, ok);
    assert_eq!(stored_files(&pool), 0);

    assert_eq!(
        entry_rows(&admin).await,
        [
            ["05/03/2026", "Saldo inicial", "", "0,00"],
            ["05/03/2026", "Aluguel", "+1.000,00", "1.000,00"],
            ["10/03/2026", "Diesel", "-80,50", "919,50"],
            ["10/03/2026", "Lavagem", "-20,00", "899,50"],
        ]
    );

    let path = format!("{FINANCES}/{last}");
    let form = text(admin.get(&path).await).await;
    assert!(form.contains(r#"value="20,00""#) && form.contains(r#"value="expense" selected"#));
    assert_eq!(admin.entry(&path, last, ("revenue", "20", "2026-03-01", "Troco"), "", b"").await, ok);
    let rows = entry_rows(&admin).await;
    assert_eq!(rows[0], ["01/03/2026", "Saldo inicial", "", "0,00"]);
    assert_eq!(rows[1], ["01/03/2026", "Troco", "+20,00", "20,00"]);
    assert_eq!(rows[3][3], "939,50");

    assert_eq!(admin.post(&format!("{path}/excluir"), "").await, ok);
    assert_eq!(entry_rows(&admin).await.len(), 3);
    assert_eq!(admin.entry(&path, last, ("revenue", "20", "2026-03-01", "x"), "", PDF).await, StatusCode::NOT_FOUND);
    assert_eq!(stored_files(&pool), 0);
}

#[sqlx::test]
async fn long_lists_open_at_the_newest_entries_and_carry_the_balance_over(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;
    sqlx::query(
        "INSERT INTO van_entries (id, entry_date, description, amount_cents, created_by)
         SELECT gen_random_uuid(), DATE '2026-01-01' + n, 'n' || n, 100, 'owner'
         FROM generate_series(1, 101) n",
    )
    .execute(&pool)
    .await
    .unwrap();

    let newest = entry_rows(&admin).await;
    assert_eq!(newest.len(), 2);
    assert_eq!(newest[0][1..], ["Saldo anterior", "", "100,00"]);
    assert_eq!(newest[1][1..], ["n101", "+1,00", "101,00"]);

    let oldest = entry_rows_at(&admin, "/van/financas?pagina=1").await;
    assert_eq!(oldest.len(), 101);
    assert_eq!(oldest[0][1..], ["Saldo inicial", "", "0,00"]);
    assert_eq!(oldest[100][1..], ["n100", "+1,00", "100,00"]);
    assert_eq!(entry_rows_at(&admin, "/van/financas?pagina=99").await, newest);
}

#[sqlx::test]
async fn entries_can_be_linked_to_documents(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;
    let (ok, bad) = (StatusCode::SEE_OTHER, StatusCode::BAD_REQUEST);

    // A file sent with the entry becomes a receipt under Documentos.
    let first = Uuid::new_v4();
    assert_eq!(admin.entry(FINANCES, first, ("expense", "300", "2026-04-02", "Freios"), "", PDF).await, ok);
    let document = document_id(&pool).await;
    assert!(text(admin.get("/van/documentos").await).await.contains("Recibo · 02/04/2026 · PDF"));
    let link = format!(r#"href="/van/arquivos/{document}""#);
    assert!(text(admin.get(FINANCES).await).await.contains(&link));

    // It can be reused, and cannot be deleted while linked.
    let second = Uuid::new_v4();
    let reuse = document.to_string();
    assert_eq!(admin.entry(FINANCES, second, ("expense", "5", "2026-04-03", "Taxa"), &reuse, b"").await, ok);
    let delete = format!("/van/documentos/{document}/excluir");
    assert_eq!(admin.post(&delete, "").await, bad);
    assert_eq!(stored_files(&pool), 1);
    for id in [first, second] {
        let path = format!("{FINANCES}/{id}");
        assert_eq!(admin.entry(&path, id, ("expense", "5", "2026-04-03", "x"), "", b"").await, ok);
    }
    assert_eq!(admin.post(&delete, "").await, ok);
    assert_eq!(stored_files(&pool), 0);

    // Nothing is saved, neither entry nor file, if any part is wrong.
    let id = Uuid::new_v4();
    let good = ("expense", "5", "2026-04-03", "x");
    for (fields, linked, file) in [
        (("expense", "abc", "2026-04-03", "x"), "", PDF),
        (("expense", "5", "", "x"), "", PDF),
        (("expense", "5", "2026-04-03", ""), "", PDF),
        (("other", "5", "2026-04-03", "x"), "", PDF),
        (good, "", &b"<html>"[..]),
        (good, reuse.as_str(), b""), // deleted above
        (good, "nonsense", b""),
    ] {
        assert_eq!(admin.entry(FINANCES, id, fields, linked, file).await, bad, "{fields:?} {linked}");
    }
    assert_eq!(entry_rows(&admin).await.len(), 3);
    assert_eq!(stored_files(&pool), 0);
}

#[sqlx::test]
async fn drivers_can_only_read_finances(pool: PgPool) {
    let app = app(&pool);
    let admin = Session::start(&pool, &app, "owner", "admin").await;
    let driver = Session::start(&pool, &app, "friend", "driver").await;
    let id = Uuid::new_v4();
    let fields = ("expense", "300", "2026-04-02", "Freios <b>");
    admin.entry(FINANCES, id, fields, "", PDF).await;

    let page = text(driver.get(FINANCES).await).await;
    assert!(page.contains("Freios &lt;b&gt;") && page.contains("-300,00"));
    assert!(!page.contains("Editar") && !page.contains("Adicionar"));

    let path = format!("{FINANCES}/{id}");
    assert_eq!(driver.get(&path).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(driver.entry(FINANCES, Uuid::new_v4(), fields, "", b"").await, StatusCode::FORBIDDEN);
    assert_eq!(driver.entry(&path, id, fields, "", b"").await, StatusCode::FORBIDDEN);
    assert_eq!(driver.post(&format!("{path}/excluir"), "").await, StatusCode::FORBIDDEN);

    for target in [FINANCES, path.as_str()] {
        let forged = admin.multipart(target, &[("form_token", "x")], b"").await;
        assert_eq!(forged.status(), StatusCode::FORBIDDEN);
        assert_eq!(send(&app, "POST", target, &[], "").await.status(), StatusCode::SEE_OTHER);
    }
    assert_eq!(entry_rows(&admin).await.len(), 2);
}
