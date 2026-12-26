//! The /van area: a separate section with its own accounts, sessions and tables.
//! It shares nothing with the restricted area or /admin except the database.

use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::{from_fn_with_state, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};

use crate::{config::Config, AppState};

pub mod accounts;
pub mod cli;
pub mod crypto;
mod documents;
mod drivers;
mod finances;
mod forms;
mod logbook;
mod login;
mod pages;
mod password;
mod printed_codes;
mod session;
mod vehicle;

pub fn router(state: AppState) -> Router<AppState> {
    let upload_limit = DefaultBodyLimit::max(documents::MAX_UPLOAD_BYTES);
    let mut router = Router::new()
        .route("/van", get(vehicle::overview))
        .route("/van/", get(|| async { Redirect::permanent("/van") }))
        .route("/van/veiculo", get(vehicle::edit_form).post(vehicle::edit))
        .route("/van/vencimentos", post(vehicle::add_due_date))
        .route("/van/vencimentos/:id", get(vehicle::due_date_form).post(vehicle::edit_due_date))
        .route("/van/vencimentos/:id/excluir", post(vehicle::delete_due_date))
        .route(
            "/van/documentos",
            get(documents::list).post(documents::upload).layer(upload_limit.clone()),
        )
        .route("/van/documentos/:id", get(documents::edit_form).post(documents::edit))
        .route("/van/documentos/:id/excluir", post(documents::delete))
        .route("/van/arquivos/:id", get(documents::file))
        .route("/van/financas", get(finances::list).post(finances::add).layer(upload_limit.clone()))
        .route("/van/financas/:id", get(finances::edit_form).post(finances::edit).layer(upload_limit))
        .route("/van/financas/:id/excluir", post(finances::delete))
        .route("/van/login", get(login::form).post(login::submit))
        .route(password::PATH, get(password::form).post(password::change))
        .route("/van/logout", post(login::logout));
    // While hidden, these pages do not exist. Their data stays in the database.
    if state.config.van_fahrtenbuch {
        router = router
            .route("/van/fahrtenbuch", get(logbook::list).post(logbook::add))
            .route("/van/fahrtenbuch/:id", get(logbook::show))
            .route("/van/fahrtenbuch/:id/editar", get(logbook::edit_form).post(logbook::edit))
            .route("/van/fahrtenbuch/:id/excluir", post(logbook::delete))
            .route("/van/motoristas", get(drivers::list).post(drivers::add))
            .route("/van/motoristas/:id", post(drivers::edit));
    }
    router.layer(from_fn_with_state(state, guard))
}

/// Reports configuration problems in the log at startup rather than at the first upload.
pub async fn check_config(config: &Config) {
    if config.van_encryption_key.is_none() {
        tracing::warn!("VAN_ENCRYPTION_KEY is not set: /van is switched off");
        return;
    }
    let Some(dir) = &config.van_files_dir else {
        tracing::warn!("VAN_FILES_DIR is not set: /van cannot store documents");
        return;
    };
    let probe = dir.join(".write-test");
    match tokio::fs::write(&probe, b"").await {
        Ok(()) => drop(tokio::fs::remove_file(&probe).await),
        Err(e) => tracing::error!("VAN_FILES_DIR ({}) is not writable: {}", dir.display(), e),
    }
}

/// Runs around every /van request: switches the area off when no encryption key
/// is configured, refuses cross-site form posts, and adds the security headers.
async fn guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if state.config.van_encryption_key.is_none() {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }

    // Browsers set this header themselves; page scripts cannot forge it. It also
    // covers the login form, which has no session to tie a form token to.
    let cross_site = request
        .headers()
        .get("sec-fetch-site")
        .is_some_and(|site| site != "same-origin");
    let mut response = if request.method() == Method::POST && cross_site {
        (StatusCode::FORBIDDEN, "Forbidden").into_response()
    } else {
        next.run(request).await
    };

    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; \
             frame-ancestors 'none'; base-uri 'none'",
        ),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    response
}

fn server_error(context: &str, error: impl std::fmt::Display) -> Response {
    tracing::error!("van: {}: {}", context, error);
    (StatusCode::INTERNAL_SERVER_ERROR, "Erro interno do servidor").into_response()
}
