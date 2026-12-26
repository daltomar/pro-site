//! Lets a logged-in user replace their own password. Changing it is optional:
//! the password handed over by the administrator keeps working until then.

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use super::{
    accounts::{self, log},
    forms::VanForm,
    login::{client_ip, rate_limit_key},
    pages::{self, esc},
    server_error,
    session::VanUser,
};
use crate::{auth::credentials::verify_password, AppState};

pub const PATH: &str = "/van/senha";
const MIN_CHARS: usize = 12;
/// The password field of the login page accepts no more than this.
const MAX_CHARS: usize = 128;

#[derive(Deserialize)]
pub struct FormQuery {
    alterada: Option<String>,
}

pub async fn form(user: VanUser, Query(query): Query<FormQuery>) -> Response {
    if query.alterada.is_some() {
        let content = r#"<p role="status">Senha alterada. Use a nova senha no próximo login. O código do aplicativo continua o mesmo.</p>
<p><a href="/van">Voltar</a></p>"#;
        return pages::page(&user, PATH, "Alterar senha", content).into_response();
    }
    render(&user, StatusCode::OK, None)
}

fn render(user: &VanUser, status: StatusCode, error: Option<&str>) -> Response {
    // The hidden user name tells password managers which entry to update.
    let content = format!(
        r#"{error}<p>A nova senha precisa ter pelo menos {MIN_CHARS} caracteres. O código do aplicativo não muda. Se você estiver conectado em outros aparelhos, eles serão desconectados.</p>
<form method="post" action="{PATH}">
  {token}
  <input type="text" value="{username}" autocomplete="username" readonly hidden>
  <div class="field"><label for="current">Senha atual</label><input id="current" name="current" type="password" required maxlength="{MAX_CHARS}" autocomplete="current-password"></div>
  <div class="field"><label for="new">Nova senha</label><input id="new" name="new" type="password" required minlength="{MIN_CHARS}" maxlength="{MAX_CHARS}" autocomplete="new-password"></div>
  <div class="field"><label for="repeat">Repita a nova senha</label><input id="repeat" name="repeat" type="password" required minlength="{MIN_CHARS}" maxlength="{MAX_CHARS}" autocomplete="new-password"></div>
  <button type="submit">Alterar senha</button>
</form>
<p><a href="/van">Voltar</a></p>"#,
        error = pages::error(error),
        token = pages::token_field(user),
        username = esc(&user.username),
    );
    (status, pages::page(user, PATH, "Alterar senha", &content)).into_response()
}

fn check(current: &str, new: &str, repeat: &str) -> Result<(), String> {
    if new.chars().count() < MIN_CHARS {
        return Err(format!("A nova senha precisa ter pelo menos {MIN_CHARS} caracteres."));
    }
    // Counted like the browser does, which would cut off the rest at login.
    if new.encode_utf16().count() > MAX_CHARS {
        return Err(format!("A nova senha pode ter no máximo {MAX_CHARS} caracteres."));
    }
    if new != repeat {
        return Err("As duas novas senhas não são iguais.".into());
    }
    if new == current {
        return Err("A nova senha precisa ser diferente da atual.".into());
    }
    Ok(())
}

pub async fn change(State(state): State<AppState>, headers: HeaderMap, form: VanForm) -> Response {
    let user = &form.user;
    let (current, new) = (form.raw("current"), form.raw("new"));
    if let Err(message) = check(current, new, form.raw("repeat")) {
        return render(user, StatusCode::BAD_REQUEST, Some(&message));
    }

    // Shares its limit with the login, so an open session is no faster way to
    // guess the current password.
    let ip = client_ip(&headers);
    if state.van_login_limiter.check_key(&rate_limit_key(ip)).is_err() {
        let mut response = render(
            user,
            StatusCode::TOO_MANY_REQUESTS,
            Some("Muitas tentativas. Aguarde um minuto."),
        );
        response.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
        return response;
    }

    let ip = ip.to_string();
    let old_hash: String = match sqlx::query_scalar("SELECT password_hash FROM van_users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&state.pool)
        .await
    {
        Ok(hash) => hash,
        Err(e) => return server_error("password lookup", e),
    };
    if !verify_password(current, &old_hash) {
        log(&state.pool, Some(&user.username), Some(&ip), "password change failed: wrong password").await;
        return render(user, StatusCode::BAD_REQUEST, Some("A senha atual está errada."));
    }

    match accounts::change_password(&state.pool, user, &old_hash, new).await {
        Ok(true) => {
            log(&state.pool, Some(&user.username), Some(&ip), "password changed").await;
            Redirect::to("/van/senha?alterada=1").into_response()
        }
        // The password was reset or changed elsewhere in the meantime.
        Ok(false) => Redirect::to("/van/login").into_response(),
        Err(e) => server_error("change password", e),
    }
}
