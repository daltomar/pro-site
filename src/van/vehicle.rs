use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use chrono::NaiveDate;
use sqlx::Row;
use std::collections::HashMap;
use uuid::Uuid;

use super::{
    accounts::log,
    forms::{self, AdminForm, AdminUser},
    pages::{self, esc},
    printed_codes, server_error,
    session::VanUser,
};
use crate::AppState;

const PATH: &str = "/van";
const EDIT_PATH: &str = "/van/veiculo";
const MAX_CHARS: usize = 200;

/// Dates this close are highlighted.
const SOON_DAYS: i32 = 60;

/// From here on, people with a printed list are asked to get a new one.
const FEW_CODES: i64 = 10;

struct Field {
    key: &'static str,
    label: &'static str,
    /// Where to find it on the Zulassungsbescheinigung Teil I (Fahrzeugschein).
    code: &'static str,
}

const fn field(key: &'static str, label: &'static str, code: &'static str) -> Field {
    Field { key, label, code }
}

const VEHICLE: [Field; 15] = [
    field("plate", "Placa", "A"),
    field("vin", "Chassi (VIN)", "E"),
    field("make", "Marca", "D.1"),
    field("model", "Modelo", "D.3"),
    field("first_registration", "Primeiro registro", "B"),
    field("fuel", "Combustível", "P.3"),
    field("displacement", "Cilindrada (cm³)", "P.1"),
    field("power", "Potência (kW)", "P.2"),
    field("emission_class", "Classe de emissões", "14"),
    field("weight", "Peso em ordem de marcha (kg)", "G"),
    field("max_weight", "Peso total permitido (kg)", "F.2"),
    field("tyres_front", "Pneus dianteiros", "15.1"),
    field("tyres_rear", "Pneus traseiros", "15.2"),
    field("colour", "Cor", "R"),
    field("notes", "Observações", ""),
];

const INSURANCE: [Field; 4] = [
    field("insurer", "Seguradora", ""),
    field("policy_number", "Número da apólice", ""),
    field("cover", "Cobertura", ""),
    field("claims_phone", "Telefone para sinistros", ""),
];

type Values = HashMap<String, String>;

async fn load(state: &AppState) -> Result<Values, sqlx::Error> {
    let rows = sqlx::query("SELECT field, value FROM van_vehicle").fetch_all(&state.pool).await?;
    Ok(rows.iter().map(|r| (r.get("field"), r.get("value"))).collect())
}

// ── Overview ──────────────────────────────────────────────────────────────────

pub async fn overview(State(state): State<AppState>, user: VanUser) -> Response {
    render_overview(&state, &user, None).await
}

async fn render_overview(state: &AppState, user: &VanUser, error: Option<&str>) -> Response {
    let values = match load(state).await {
        Ok(values) => values,
        Err(e) => return server_error("vehicle data", e),
    };
    let dates = match sqlx::query(
        "SELECT id, label, due_on, due_on - (now() AT TIME ZONE 'Europe/Berlin')::date AS days
         FROM van_due_dates ORDER BY due_on, label",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return server_error("due dates", e),
    };

    let codes_left = match printed_codes::left(&state.pool, user.id).await {
        Ok(left) => left,
        Err(e) => return server_error("printed codes", e),
    };

    let mut content = codes_left.map(codes_notice).unwrap_or_default();
    content.push_str(&format!("<h2>Vencimentos</h2>{}", pages::error(error)));
    if dates.is_empty() {
        content.push_str("<p>Nenhuma data ainda.</p>");
    } else {
        content.push_str(r#"<ul class="items">"#);
        for row in &dates {
            let id: Uuid = row.get("id");
            let label = esc(row.get("label"));
            let (class, remaining) = remaining(row.get("days"));
            let edit = if user.is_admin {
                format!(
                    r#"<div class="actions"><a href="/van/vencimentos/{id}" aria-label="Editar {label}">Editar</a></div>"#
                )
            } else {
                String::new()
            };
            content.push_str(&format!(
                r#"<li class="{class}"><div><span class="title">{label}</span><small>{date} · {remaining}</small></div>{edit}</li>"#,
                date = pages::format_date(row.get("due_on")),
            ));
        }
        content.push_str("</ul>");
    }
    if user.is_admin {
        content.push_str(&format!(
            r#"<details{open}>
  <summary>Adicionar vencimento</summary>
  <form method="post" action="/van/vencimentos">
    {token}
    {fields}
    <button type="submit">Adicionar</button>
  </form>
</details>"#,
            open = if error.is_some() { " open" } else { "" },
            token = pages::token_field(user),
            fields = due_fields("", None),
        ));
    }

    content.push_str(&section("Veículo", &VEHICLE, &values));
    content.push_str(&section("Seguro", &INSURANCE, &values));
    if user.is_admin {
        content.push_str(&format!(r#"<p><a href="{EDIT_PATH}">Editar dados do veículo e do seguro</a></p>"#));
    }

    let status = if error.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    (status, pages::page(user, PATH, "Visão geral", &content)).into_response()
}

/// Tells people with a printed list in time to ask for a new one.
fn codes_notice(left: i64) -> String {
    let (class, advice) = if left <= FEW_CODES {
        ("soon", " Peça uma lista nova ao administrador.")
    } else {
        ("", "")
    };
    format!(r#"<p class="{class}">Códigos restantes na sua lista: {left}.{advice}</p>"#)
}

/// A block that starts closed, so the due dates stay the first thing in view.
fn section(title: &str, fields: &[Field], values: &Values) -> String {
    let rows: String = fields
        .iter()
        .filter_map(|f| values.get(f.key).map(|v| format!("<dt>{}</dt><dd>{}</dd>", f.label, esc(v))))
        .collect();
    let content = if rows.is_empty() {
        "<p>Ainda não preenchido.</p>".to_string()
    } else {
        format!("<dl>{rows}</dl>")
    };
    format!(r#"<details class="section"><summary><h2>{title}</h2></summary>{content}</details>"#)
}

/// CSS class and wording for a date that is `days` away.
fn remaining(days: i32) -> (&'static str, String) {
    let plural = |n: i32| if n == 1 { "dia" } else { "dias" };
    match days {
        ..=-1 => ("overdue", format!("vencido há {} {}", -days, plural(-days))),
        0 => ("overdue", "vence hoje".into()),
        1..=SOON_DAYS => ("soon", format!("em {days} {}", plural(days))),
        _ => ("", format!("em {days} dias")),
    }
}

// ── Vehicle and insurance data ────────────────────────────────────────────────

pub async fn edit_form(State(state): State<AppState>, AdminUser(user): AdminUser) -> Response {
    match load(&state).await {
        Ok(values) => render_edit(&user, |key| values.get(key).map(String::as_str), None),
        Err(e) => server_error("vehicle data", e),
    }
}

fn render_edit<'a>(
    user: &VanUser,
    value: impl Fn(&str) -> Option<&'a str>,
    error: Option<&str>,
) -> Response {
    let inputs = |fields: &[Field]| -> String {
        fields
            .iter()
            .map(|f| {
                let hint = if f.code.is_empty() {
                    String::new()
                } else {
                    format!(" <small>campo {}</small>", f.code)
                };
                format!(
                    r#"<div class="field"><label for="{key}">{label}{hint}</label><input id="{key}" name="{key}" maxlength="{MAX_CHARS}" value="{value}"></div>"#,
                    key = f.key,
                    label = f.label,
                    value = esc(value(f.key).unwrap_or_default()),
                )
            })
            .collect()
    };
    let content = format!(
        r#"{error}<form method="post" action="{EDIT_PATH}" autocomplete="off">
    {token}
    <h2>Veículo</h2>
    <p>“Campo” é o código no Fahrzeugschein (Zulassungsbescheinigung Teil I). Campos vazios não são exibidos.</p>
    {vehicle}
    <h2>Seguro</h2>
    {insurance}
    <button type="submit">Salvar</button>
  </form>
  <p><a href="{PATH}">Voltar</a></p>"#,
        error = pages::error(error),
        token = pages::token_field(user),
        vehicle = inputs(&VEHICLE),
        insurance = inputs(&INSURANCE),
    );
    let status = if error.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    (status, pages::page(user, PATH, "Editar dados", &content)).into_response()
}

pub async fn edit(State(state): State<AppState>, form: AdminForm) -> Response {
    let fields = || VEHICLE.iter().chain(&INSURANCE);
    if let Some(f) = fields().find(|f| form.get(f.key).chars().count() > MAX_CHARS) {
        let message = format!("“{}”: no máximo {MAX_CHARS} caracteres.", f.label);
        return render_edit(&form.user, |key| Some(form.get(key)), Some(&message));
    }
    let saved = async {
        let mut tx = state.pool.begin().await?;
        sqlx::query("DELETE FROM van_vehicle").execute(&mut *tx).await?;
        for f in fields().filter(|f| !form.get(f.key).is_empty()) {
            sqlx::query("INSERT INTO van_vehicle (field, value) VALUES ($1, $2)")
                .bind(f.key)
                .bind(form.get(f.key))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await
    }
    .await;
    if let Err(e) = saved {
        return server_error("vehicle update", e);
    }
    log(&state.pool, Some(&form.user.username), None, "vehicle data changed").await;
    Redirect::to(PATH).into_response()
}

// ── Due dates ─────────────────────────────────────────────────────────────────

fn due_fields(label: &str, due_on: Option<NaiveDate>) -> String {
    format!(
        r#"<div class="field">
      <label for="label">O que vence (por exemplo HU/AU, seguro, revisão)</label>
      <input id="label" name="label" required maxlength="80" value="{label}">
    </div>
    <div class="field">
      <label for="due_on">Data</label>
      <input id="due_on" name="due_on" type="date" required value="{date}">
    </div>"#,
        label = esc(label),
        date = due_on.map(|d| d.to_string()).unwrap_or_default(),
    )
}

fn parse_due(form: &AdminForm) -> Result<(&str, NaiveDate), String> {
    let label = forms::text(form.get("label"), "O que vence", 80)?;
    let due_on = forms::date(form.get("due_on"))?.ok_or("Preencha a data.")?;
    Ok((label, due_on))
}

pub async fn add_due_date(State(state): State<AppState>, form: AdminForm) -> Response {
    let (label, due_on) = match parse_due(&form) {
        Ok(parsed) => parsed,
        Err(message) => return render_overview(&state, &form.user, Some(&message)).await,
    };
    let result = sqlx::query("INSERT INTO van_due_dates (id, label, due_on) VALUES ($1, $2, $3)")
        .bind(Uuid::new_v4())
        .bind(label)
        .bind(due_on)
        .execute(&state.pool)
        .await;
    finish(&state, &form, result, "added").await
}

pub async fn due_date_form(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<Uuid>,
) -> Response {
    render_due_date(&state, &user, id, None).await
}

async fn render_due_date(
    state: &AppState,
    user: &VanUser,
    id: Uuid,
    error: Option<&str>,
) -> Response {
    let row = match sqlx::query("SELECT label, due_on FROM van_due_dates WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(user),
        Err(e) => return server_error("due date lookup", e),
    };
    let content = format!(
        r#"{error}<form method="post" action="/van/vencimentos/{id}">
    {token}
    {fields}
    <button type="submit">Salvar</button>
  </form>
  {delete}
  <p><a href="{PATH}">Voltar</a></p>"#,
        error = pages::error(error),
        token = pages::token_field(user),
        fields = due_fields(row.get("label"), Some(row.get("due_on"))),
        delete = pages::delete_form(user, &format!("/van/vencimentos/{id}/excluir"), "Excluir vencimento", pages::FOREVER),
    );
    let status = if error.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    (status, pages::page(user, PATH, "Editar vencimento", &content)).into_response()
}

pub async fn edit_due_date(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    form: AdminForm,
) -> Response {
    let (label, due_on) = match parse_due(&form) {
        Ok(parsed) => parsed,
        Err(message) => return render_due_date(&state, &form.user, id, Some(&message)).await,
    };
    let result = sqlx::query("UPDATE van_due_dates SET label = $2, due_on = $3 WHERE id = $1")
        .bind(id)
        .bind(label)
        .bind(due_on)
        .execute(&state.pool)
        .await;
    finish(&state, &form, result, "changed").await
}

pub async fn delete_due_date(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    form: AdminForm,
) -> Response {
    let result = sqlx::query("DELETE FROM van_due_dates WHERE id = $1").bind(id).execute(&state.pool).await;
    finish(&state, &form, result, "deleted").await
}

async fn finish(
    state: &AppState,
    form: &AdminForm,
    result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>,
    what: &str,
) -> Response {
    match result {
        Ok(r) if r.rows_affected() == 0 => not_found(&form.user),
        Ok(_) => {
            log(&state.pool, Some(&form.user.username), None, &format!("due date {what}")).await;
            Redirect::to(PATH).into_response()
        }
        Err(e) => server_error("due date", e),
    }
}

fn not_found(user: &VanUser) -> Response {
    let page = pages::page(user, PATH, "Vencimento não encontrado", r#"<p><a href="/van">Voltar</a></p>"#);
    (StatusCode::NOT_FOUND, page).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_days_are_worded_and_highlighted() {
        for (days, class, text) in [
            (-2, "overdue", "vencido há 2 dias"),
            (-1, "overdue", "vencido há 1 dia"),
            (0, "overdue", "vence hoje"),
            (1, "soon", "em 1 dia"),
            (60, "soon", "em 60 dias"),
            (61, "", "em 61 dias"),
        ] {
            assert_eq!(remaining(days), (class, text.to_string()));
        }
    }
}
