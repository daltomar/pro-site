use axum::response::Html;
use chrono::NaiveDate;

use super::session::{VanUser, IDLE_SECS};
use crate::restricted::handlers::html_escape;

const FAHRTENBUCH: &str = "/van/fahrtenbuch";
const MENU: [(&str, &str); 4] = [
    ("/van", "Visão geral"),
    ("/van/documentos", "Documentos"),
    (FAHRTENBUCH, "Fahrtenbuch"),
    ("/van/financas", "Finanças"),
];

/// Escapes text for use in HTML, including attribute values.
pub fn esc(text: &str) -> String {
    html_escape(text)
}

pub fn format_date(date: NaiveDate) -> String {
    date.format("%d/%m/%Y").to_string()
}

pub fn token_field(user: &VanUser) -> String {
    format!(r#"<input type="hidden" name="form_token" value="{}">"#, user.form_token())
}

pub fn error(message: Option<&str>) -> String {
    message
        .map(|text| format!(r#"<p class="error" role="alert">{}</p>"#, esc(text)))
        .unwrap_or_default()
}

pub const FOREVER: &str = "Isto não pode ser desfeito.";

/// A delete button that has to be unfolded first, so one stray tap deletes nothing.
pub fn delete_form(user: &VanUser, action: &str, label: &str, consequence: &str) -> String {
    format!(
        r#"<details class="delete">
  <summary>{label}</summary>
  <form method="post" action="{action}">
    {token}
    <p>{consequence}</p>
    <button type="submit">Confirmar exclusão</button>
  </form>
</details>"#,
        token = token_field(user),
    )
}

/// A complete page. `path` is the menu entry it belongs to.
pub fn page(user: &VanUser, path: &str, title: &str, content: &str) -> Html<String> {
    let mut menu = String::new();
    for (href, label) in MENU {
        if href == FAHRTENBUCH && !user.fahrtenbuch {
            continue;
        }
        let current = if href == path { r#" aria-current="page""# } else { "" };
        menu.push_str(&format!(r#"<a href="{href}"{current}>{label}</a>"#));
    }
    // Clears the screen once the session has ended from inactivity.
    let refresh = format!(
        r#"<meta http-equiv="refresh" content="{}; url=/van/login?expired=1">"#,
        IDLE_SECS + 5
    );
    let menu = format!(
        r#"<nav aria-label="Menu">{menu}</nav>
    <form method="post" action="/van/logout">
      {token}
      <span>{username} ({role})</span>
      <a href="/van/senha">Alterar senha</a>
      <button type="submit">Sair</button>
    </form>"#,
        token = token_field(user),
        username = esc(&user.username),
        role = if user.is_admin { "administrador" } else { "motorista" },
    );
    // The menu is there twice and the stylesheet shows one of them: a hamburger
    // menu on phones, a row of links elsewhere. This needs no script, which the
    // Content-Security-Policy would block.
    let body = format!(
        r#"<main class="van">
  <header>
    <details class="menu-narrow">
      <summary><span class="bars" aria-hidden="true"></span>Menu</summary>
      {menu}
    </details>
    <div class="menu-wide">{menu}</div>
  </header>
  <h1>{title}</h1>
  {content}
</main>"#
    );
    document(title, &refresh, "", &body)
}

pub fn login(notice: Option<&str>) -> Html<String> {
    let notice = error(notice);
    let body = format!(
        r#"<div class="login-wrap">
  <main class="login-card van">
    <h1>Van</h1>
    {notice}
    <form method="post" action="/van/login">
      <div class="field">
        <label for="username">Usuário</label>
        <input id="username" name="username" required autofocus maxlength="64" autocomplete="username" autocapitalize="none" spellcheck="false">
      </div>
      <div class="field">
        <label for="password">Senha</label>
        <input id="password" name="password" type="password" required maxlength="128" autocomplete="current-password">
      </div>
      <div class="field">
        <label for="code">Código do aplicativo ou da lista</label>
        <input id="code" name="code" required maxlength="12" inputmode="numeric" autocomplete="one-time-code">
      </div>
      <button type="submit">Entrar</button>
    </form>
  </main>
</div>"#
    );
    document("Entrar", "", r#" class="login-page""#, &body)
}

fn document(title: &str, head: &str, body_attributes: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{title} · Van</title>
  <link rel="stylesheet" href="/css/style.css">
  <link rel="stylesheet" href="/css/van.css">
  {head}
</head>
<body{body_attributes}>
{body}
</body>
</html>"#
    ))
}
