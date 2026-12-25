use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    response::Response,
    Router,
};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{auth::credentials::hash_password, build_router, config::Config, AppState};

const USER: &str = "test-user";
const PASSWORD: &str = "correct-password";
const VAN_KEY: [u8; 32] = [7; 32];

mod van;

fn app(pool: &PgPool) -> Router {
    app_with(pool, true)
}

fn app_with(pool: &PgPool, van_fahrtenbuch: bool) -> Router {
    let config = Config {
        database_url: String::new(),
        admin_secret: "secret".into(),
        admin_username: "admin".into(),
        admin_password: "admin-password".into(),
        admin_session_duration_secs: 3600,
        session_duration_secs: 3600,
        server_addr: String::new(),
        restricted_images_dir: String::new(),
        van_encryption_key: Some(VAN_KEY),
        van_files_dir: Some(van::new_files_dir(pool)),
        van_fahrtenbuch,
    };
    build_router(AppState::new(pool.clone(), config))
}

async fn create_user(pool: &PgPool) {
    sqlx::query("INSERT INTO users (username, password_hash) VALUES ($1, $2)")
        .bind(USER)
        .bind(hash_password(PASSWORD).unwrap())
        .execute(pool)
        .await
        .unwrap();
}

async fn post_login(app: &Router, path: &str, password: &str, ip: &str) -> Response {
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("x-real-ip", ip)
        .body(Body::from(format!("username={USER}&password={password}")))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

/// The `session=...` pair from a login response, if the login succeeded.
fn session_cookie(response: &Response) -> Option<String> {
    let cookie = response.headers().get(header::SET_COOKIE)?.to_str().unwrap();
    Some(cookie.split(';').next().unwrap().to_string())
}

async fn restricted_status(app: &Router, cookie: &str) -> StatusCode {
    let request = Request::get("/restricted/")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

async fn revoke(app: &Router, username: &str) -> StatusCode {
    let request = Request::post("/admin/revoke")
        .header(header::AUTHORIZATION, "Bearer secret")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(format!(r#"{{"username":"{username}"}}"#)))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

async fn use_count(pool: &PgPool) -> i32 {
    sqlx::query_scalar("SELECT use_count FROM users WHERE username = $1")
        .bind(USER)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test]
async fn fourth_login_is_refused_but_last_session_works(pool: PgPool) {
    let app = app(&pool);
    create_user(&pool).await;

    let mut last = String::new();
    for _ in 0..3 {
        let response = post_login(&app, "/login", PASSWORD, "10.0.0.1").await;
        last = session_cookie(&response).expect("login within the limit");
    }

    let fourth = post_login(&app, "/login", PASSWORD, "10.0.0.1").await;
    assert_eq!(session_cookie(&fourth), None);
    assert_eq!(use_count(&pool).await, 3);

    // Page views do not consume uses, and the final session stays valid.
    for _ in 0..5 {
        assert_eq!(restricted_status(&app, &last).await, StatusCode::OK);
    }
}

#[sqlx::test]
async fn concurrent_logins_cannot_exceed_the_limit(pool: PgPool) {
    let app = app(&pool);
    create_user(&pool).await;

    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let app = app.clone();
            tokio::spawn(async move {
                let ip = format!("10.0.0.{i}");
                session_cookie(&post_login(&app, "/login", PASSWORD, &ip).await).is_some()
            })
        })
        .collect();

    let mut successes = 0;
    for task in tasks {
        successes += task.await.unwrap() as i32;
    }
    assert_eq!(successes, 3);
    assert_eq!(use_count(&pool).await, 3);
}

#[sqlx::test]
async fn wrong_password_does_not_consume_a_use(pool: PgPool) {
    let app = app(&pool);
    create_user(&pool).await;

    let response = post_login(&app, "/login", "wrong", "10.0.0.1").await;
    assert_eq!(session_cookie(&response), None);
    assert_eq!(use_count(&pool).await, 0);
}

#[sqlx::test]
async fn revoking_ends_open_sessions_and_blocks_login(pool: PgPool) {
    let app = app(&pool);
    create_user(&pool).await;

    let response = post_login(&app, "/login", PASSWORD, "10.0.0.1").await;
    let cookie = session_cookie(&response).unwrap();
    assert_eq!(restricted_status(&app, &cookie).await, StatusCode::OK);

    assert_eq!(revoke(&app, USER).await, StatusCode::OK);
    assert_eq!(restricted_status(&app, &cookie).await, StatusCode::SEE_OTHER);

    let again = post_login(&app, "/login", PASSWORD, "10.0.0.1").await;
    assert_eq!(session_cookie(&again), None);

    assert_eq!(revoke(&app, "nobody").await, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn rate_limited_logins_return_429(pool: PgPool) {
    let app = app(&pool);

    for path in ["/login", "/admin/login"] {
        for _ in 0..5 {
            let response = post_login(&app, path, "wrong", "10.0.0.1").await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let limited = post_login(&app, path, "wrong", "10.0.0.1").await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().contains_key(header::RETRY_AFTER));
    }
}

#[sqlx::test]
async fn restricted_area_requires_a_session(pool: PgPool) {
    let app = app(&pool);
    assert_eq!(restricted_status(&app, "other=1").await, StatusCode::SEE_OTHER);
}
