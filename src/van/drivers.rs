//! The list of people who can be recorded as driver.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use sqlx::{postgres::PgRow, PgPool, Row};
use uuid::Uuid;

use super::{
    accounts::log,
    forms::{self, AdminForm, AdminUser},
    pages::{self, esc},
    server_error,
    session::VanUser,
};
use crate::AppState;

const PATH: &str = "/van/motoristas";
const MENU_PATH: &str = "/van/fahrtenbuch";

pub struct Driver {
    pub id: Uuid,
    pub name: String,
    pub active: bool,
    account: Option<String>,
}

fn from_row(row: &PgRow) -> Driver {
    Driver {
        id: row.get("id"),
        name: row.get("name"),
        active: row.get("active"),
        account: row.get("username"),
    }
}

pub async fn all(pool: &PgPool) -> Result<Vec<Driver>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT d.id, d.name, d.active, u.username
         FROM van_drivers d LEFT JOIN van_users u ON u.id = d.user_id
         ORDER BY d.active DESC, lower(d.name)",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(from_row).collect())
}

pub async fn active(pool: &PgPool) -> Result<Vec<Driver>, sqlx::Error> {
    Ok(all(pool).await?.into_iter().filter(|d| d.active).collect())
}

pub async fn find_active(pool: &PgPool, id: &str) -> Result<Option<Driver>, sqlx::Error> {
    let Ok(id) = id.parse::<Uuid>() else { return Ok(None) };
    Ok(active(pool).await?.into_iter().find(|d| d.id == id))
}

/// The entry belonging to the logged-in account. Every account gets one when it
/// is created.
pub async fn own(pool: &PgPool, user: &VanUser) -> Result<Driver, sqlx::Error> {
    let row = sqlx::query(
        "SELECT d.id, d.name, d.active, u.username
         FROM van_drivers d JOIN van_users u ON u.id = d.user_id WHERE d.user_id = $1",
    )
    .bind(user.id)
    .fetch_one(pool)
    .await?;
    Ok(from_row(&row))
}

pub fn select(drivers: &[Driver], selected: &str) -> String {
    let options: String = drivers
        .iter()
        .map(|d| {
            let id = d.id.to_string();
            let mark = if id == selected { " selected" } else { "" };
            format!(r#"<option value="{id}"{mark}>{}</option>"#, esc(&d.name))
        })
        .collect();
    format!(
        r#"<div class="field"><label for="driver_id">Motorista</label><select id="driver_id" name="driver_id">{options}</select></div>"#
    )
}

pub async fn list(State(state): State<AppState>, AdminUser(user): AdminUser) -> Response {
    render(&state.pool, &user, None).await
}

async fn render(pool: &PgPool, user: &VanUser, error: Option<&str>) -> Response {
    let drivers = match all(pool).await {
        Ok(drivers) => drivers,
        Err(e) => return server_error("drivers", e),
    };
    let token = pages::token_field(user);
    let mut content = format!(
        r#"{error}<p>Use o nome completo: é ele que aparece nas viagens. Motoristas inativos não podem ser escolhidos, mas as viagens deles continuam.</p>
<h2>Adicionar motorista sem conta</h2>
<form method="post" action="{PATH}">
  {token}
  <div class="field"><label for="name">Nome</label><input id="name" name="name" required maxlength="80"></div>
  <button type="submit">Adicionar</button>
</form>
<h2>Motoristas</h2>"#,
        error = pages::error(error),
    );
    for d in &drivers {
        let account = match &d.account {
            Some(username) => format!("conta “{}”", esc(username)),
            None => "sem conta".into(),
        };
        content.push_str(&format!(
            r#"<form method="post" action="{PATH}/{id}" class="driver">
  {token}
  <div class="field"><label for="name-{id}">Nome <small>({account})</small></label><input id="name-{id}" name="name" required maxlength="80" value="{name}"></div>
  <label><input type="checkbox" name="active" value="1"{checked}> Ativo</label>
  <button type="submit">Salvar</button>
</form>"#,
            id = d.id,
            name = esc(&d.name),
            checked = if d.active { " checked" } else { "" },
        ));
    }
    content.push_str(&format!(r#"<p><a href="{MENU_PATH}">Voltar</a></p>"#));
    let status = if error.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    (status, pages::page(user, MENU_PATH, "Motoristas", &content)).into_response()
}

pub async fn add(State(state): State<AppState>, form: AdminForm) -> Response {
    save(&state.pool, &form, None).await
}

pub async fn edit(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    form: AdminForm,
) -> Response {
    save(&state.pool, &form, Some(id)).await
}

async fn save(pool: &PgPool, form: &AdminForm, existing: Option<Uuid>) -> Response {
    let name = match forms::text(form.get("name"), "Nome", 80) {
        Ok(name) => name,
        Err(message) => return render(pool, &form.user, Some(&message)).await,
    };
    let id = existing.unwrap_or_else(Uuid::new_v4);
    match all(pool).await {
        Ok(drivers) => {
            if existing.is_some() && !drivers.iter().any(|d| d.id == id) {
                return StatusCode::NOT_FOUND.into_response();
            }
            if drivers.iter().any(|d| d.id != id && d.name.to_lowercase() == name.to_lowercase()) {
                return render(pool, &form.user, Some("Já existe um motorista com este nome.")).await;
            }
        }
        Err(e) => return server_error("drivers", e),
    }
    let result = sqlx::query(
        "INSERT INTO van_drivers (id, name, active) VALUES ($1, $2, $3)
         ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, active = EXCLUDED.active",
    )
    .bind(id)
    .bind(name)
    .bind(existing.is_none() || form.get("active") == "1")
    .execute(pool)
    .await;
    match result {
        Ok(_) => {
            log(pool, Some(&form.user.username), None, &format!("driver {id} saved")).await;
            Redirect::to(PATH).into_response()
        }
        Err(e) => server_error("save driver", e),
    }
}
