use axum::response::Html;

use super::session::{VanUser, IDLE_SECS};
use crate::restricted::handlers::html_escape;

const MENU: [(&str, &str); 4] = [
    ("/van", "Visão geral"),
    ("/van/documentos", "Documentos"),
    ("/van/fahrtenbuch", "Fahrtenbuch"),
    ("/van/financas", "Finanças"),
];

pub async fn overview(user: VanUser) -> Html<String> {
    page(&user, "/van", EMPTY)
}

pub async fn documents(user: VanUser) -> Html<String> {
    page(&user, "/van/documentos", EMPTY)
}

pub async fn logbook(user: VanUser) -> Html<String> {
    page(&user, "/van/fahrtenbuch", EMPTY)
}

pub async fn finances(user: VanUser) -> Html<String> {
    page(&user, "/van/financas", EMPTY)
}

const EMPTY: &str = "<p>Esta página ainda está em construção.</p>";

fn page(user: &VanUser, path: &str, content: &str) -> Html<String> {
    let mut title = "";
    let mut menu = String::new();
    for (href, label) in MENU {
        let current = if href == path {
            title = label;
            r#" aria-current="page""#
        } else {
            ""
        };
        menu.push_str(&format!(r#"<a href="{href}"{current}>{label}</a>"#));
    }
    // Clears the screen once the session has ended from inactivity.
    let refresh = format!(
        r#"<meta http-equiv="refresh" content="{}; url=/van/login?expired=1">"#,
        IDLE_SECS + 5
    );
    let body = format!(
        r#"<main class="van">
  <header>
    <nav aria-label="Menu">{menu}</nav>
    <form method="post" action="/van/logout">
      <input type="hidden" name="form_token" value="{form_token}">
      <span>{username} ({role})</span>
      <button type="submit">Sair</button>
    </form>
  </header>
  <h1>{title}</h1>
  {content}
</main>"#,
        form_token = user.form_token(),
        username = html_escape(&user.username),
        role = if user.is_admin { "administrador" } else { "motorista" },
    );
    document(title, &refresh, "", &body)
}

pub fn login(notice: Option<&str>) -> Html<String> {
    let notice = notice
        .map(|text| format!(r#"<p class="error" role="alert">{}</p>"#, html_escape(text)))
        .unwrap_or_default();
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
        <label for="code">Código do aplicativo (6 dígitos)</label>
        <input id="code" name="code" required maxlength="8" inputmode="numeric" autocomplete="one-time-code">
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
