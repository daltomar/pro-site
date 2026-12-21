//! The Fahrtenbuch. Drivers can add trips as themselves; only the administrator
//! can correct or delete them, and earlier versions are always kept.
//!
//! Times are entered and shown as local time in Germany and stored with time zone.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use chrono::{Duration, NaiveDateTime};
use serde::Deserialize;
use sqlx::{postgres::PgRow, PgPool, Row};
use uuid::Uuid;

use super::{
    accounts::log,
    drivers::{self, Driver},
    forms::{self, AdminForm, AdminUser, VanForm},
    pages::{self, esc},
    server_error,
    session::VanUser,
};
use crate::AppState;

const PATH: &str = "/van/fahrtenbuch";
const PAGE_SIZE: i64 = 50;
const MAX_KM: i32 = 2_000_000;

#[derive(Clone, PartialEq)]
struct Trip {
    driver_id: Uuid,
    started: NaiveDateTime,
    ended: Option<NaiveDateTime>,
    route: String,
    km_start: Option<i32>,
    km_end: Option<i32>,
    purpose: String,
    note: String,
}

/// Columns that `Trip::from_row` needs, for a table aliased `t`.
const TRIP_COLUMNS: &str = "t.driver_id,
    t.started_at AT TIME ZONE 'Europe/Berlin' AS started,
    t.ended_at AT TIME ZONE 'Europe/Berlin' AS ended,
    t.route, t.km_start, t.km_end, t.purpose, t.note";

impl Trip {
    fn from_row(row: &PgRow) -> Self {
        Trip {
            driver_id: row.get("driver_id"),
            started: row.get("started"),
            ended: row.get("ended"),
            route: row.get("route"),
            km_start: row.get("km_start"),
            km_end: row.get("km_end"),
            purpose: row.get("purpose"),
            note: row.get("note"),
        }
    }

    fn parse(form: &VanForm, driver_id: Uuid, now: NaiveDateTime) -> Result<Self, String> {
        let trip = Trip {
            driver_id,
            started: forms::date_time(form.get("started"))?.ok_or("Preencha o início da viagem.")?,
            ended: forms::date_time(form.get("ended"))?,
            route: forms::text(form.get("route"), "Trajeto ou destino", 200)?.to_string(),
            km_start: parse_km(form.get("km_start"))?,
            km_end: parse_km(form.get("km_end"))?,
            purpose: optional(form.get("purpose"), "Motivo", 200)?,
            note: optional(form.get("note"), "Observação", 500)?,
        };
        // A few minutes of tolerance for clocks that are slightly off.
        let latest = now + Duration::minutes(5);
        if trip.started > latest || trip.ended.is_some_and(|t| t > latest) {
            return Err("A viagem não pode estar no futuro.".into());
        }
        if trip.ended.is_some_and(|t| t < trip.started) {
            return Err("O fim não pode ser antes do início.".into());
        }
        if matches!((trip.km_start, trip.km_end), (Some(a), Some(b)) if b < a) {
            return Err("O km final não pode ser menor que o km inicial.".into());
        }
        Ok(trip)
    }

    /// The value of a form field.
    fn field(&self, name: &str) -> String {
        let time = |t: NaiveDateTime| t.format("%Y-%m-%dT%H:%M").to_string();
        let km = |km: Option<i32>| km.map(|k| k.to_string()).unwrap_or_default();
        match name {
            "driver_id" => self.driver_id.to_string(),
            "started" => time(self.started),
            "ended" => self.ended.map(time).unwrap_or_default(),
            "route" => self.route.clone(),
            "km_start" => km(self.km_start),
            "km_end" => km(self.km_end),
            "purpose" => self.purpose.clone(),
            "note" => self.note.clone(),
            _ => String::new(),
        }
    }

    fn period(&self) -> String {
        let start = self.started.format("%d/%m/%Y %H:%M");
        match self.ended {
            None => format!("{start}, fim não registrado"),
            Some(end) if end.date() == self.started.date() => format!("{start} – {}", end.format("%H:%M")),
            Some(end) => format!("{start} – {}", end.format("%d/%m/%Y %H:%M")),
        }
    }

    fn distance(&self) -> Option<i32> {
        Some(self.km_end? - self.km_start?)
    }
}

fn optional(value: &str, name: &str, max_chars: usize) -> Result<String, String> {
    if value.is_empty() {
        return Ok(String::new());
    }
    forms::text(value, name, max_chars).map(str::to_string)
}

fn parse_km(value: &str) -> Result<Option<i32>, String> {
    if value.is_empty() {
        return Ok(None);
    }
    // People type thousands separators: 123.456 or 123 456.
    let digits: String = value.chars().filter(|c| !matches!(c, '.' | ' ')).collect();
    digits
        .parse()
        .ok()
        .filter(|km| (0..=MAX_KM).contains(km))
        .map(Some)
        .ok_or_else(|| "Quilometragem inválida: use um número inteiro.".to_string())
}

async fn local_now(pool: &PgPool) -> Result<NaiveDateTime, sqlx::Error> {
    sqlx::query_scalar("SELECT now() AT TIME ZONE 'Europe/Berlin'").fetch_one(pool).await
}

/// Things that are probably mistakes but may be right. The user has to confirm them.
async fn warnings(pool: &PgPool, trip: &Trip, own_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    let mut warnings = Vec::new();

    let overlap = sqlx::query(&format!(
        "SELECT {TRIP_COLUMNS}, d.name FROM van_trips t JOIN van_drivers d ON d.id = t.driver_id
         WHERE t.id <> $1 AND t.deleted_at IS NULL
           AND (t.started_at = $2::timestamp AT TIME ZONE 'Europe/Berlin'
             OR (t.started_at < COALESCE($3::timestamp, $2) AT TIME ZONE 'Europe/Berlin'
                 AND COALESCE(t.ended_at, t.started_at) > $2::timestamp AT TIME ZONE 'Europe/Berlin'))
         ORDER BY t.started_at LIMIT 1"
    ))
    .bind(own_id)
    .bind(trip.started)
    .bind(trip.ended)
    .fetch_optional(pool)
    .await?;
    if let Some(row) = overlap {
        warnings.push(format!(
            "O horário coincide com outra viagem: {}, {}.",
            Trip::from_row(&row).period(),
            row.get::<String, _>("name")
        ));
    }

    let first_km = trip.km_start.or(trip.km_end);
    let last_km = trip.km_end.or(trip.km_start);
    if let (Some(first), Some(last)) = (first_km, last_km) {
        let row = sqlx::query(
            "SELECT max(GREATEST(km_start, km_end))
                        FILTER (WHERE started_at < $2::timestamp AT TIME ZONE 'Europe/Berlin') AS before,
                    min(LEAST(km_start, km_end))
                        FILTER (WHERE started_at > $2::timestamp AT TIME ZONE 'Europe/Berlin') AS after
             FROM van_trips WHERE id <> $1 AND deleted_at IS NULL",
        )
        .bind(own_id)
        .bind(trip.started)
        .fetch_one(pool)
        .await?;
        if let Some(before) = row.get::<Option<i32>, _>("before").filter(|km| *km > first) {
            warnings.push(format!("Uma viagem anterior já registrou {before} km."));
        }
        if let Some(after) = row.get::<Option<i32>, _>("after").filter(|km| *km < last) {
            warnings.push(format!("Uma viagem posterior registrou só {after} km."));
        }
    }
    Ok(warnings)
}

// ── List, search and new trips ────────────────────────────────────────────────

#[derive(Default, Deserialize)]
pub struct ListQuery {
    quando: Option<String>,
    pagina: Option<i64>,
    excluidas: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    user: VanUser,
    Query(query): Query<ListQuery>,
) -> Response {
    match render_list(&state.pool, &user, &query, None, "").await {
        Ok(response) => response,
        Err(e) => server_error("logbook", e),
    }
}

/// `rejected` is a submitted new trip that needs attention, with `messages` to show above it.
async fn render_list(
    pool: &PgPool,
    user: &VanUser,
    query: &ListQuery,
    rejected: Option<&VanForm>,
    messages: &str,
) -> Result<Response, sqlx::Error> {
    let deleted = user.is_admin && query.excluidas.is_some();
    let page = query.pagina.unwrap_or(1).clamp(1, 1_000_000);

    let mut content = String::new();
    if !deleted {
        content.push_str(&who_was_driving(pool, query.quando.as_deref()).await?);

        let own = drivers::own(pool, user).await?;
        let choices = if user.is_admin { drivers::active(pool).await? } else { Vec::new() };
        let trip_id = rejected
            .and_then(|f| f.get("trip_id").parse().ok())
            .unwrap_or_else(Uuid::new_v4);
        let value = |name: &str| match rejected {
            Some(form) => form.get(name).to_string(),
            None if name == "driver_id" => own.id.to_string(),
            None => String::new(),
        };
        content.push_str(&format!(
            r#"{messages}<details{open}>
  <summary>Adicionar viagem</summary>
  <form method="post" action="{PATH}">
    {token}
    <input type="hidden" name="trip_id" value="{trip_id}">
    {driver}
    {fields}
    {hint}
    <button type="submit">Salvar viagem</button>
  </form>
</details>"#,
            open = if rejected.is_some() { " open" } else { "" },
            token = pages::token_field(user),
            driver = if user.is_admin {
                drivers::select(&choices, &value("driver_id"))
            } else {
                format!("<p>Motorista: {}</p>", esc(&own.name))
            },
            fields = trip_fields(value, !messages.is_empty() && messages.contains(CONFIRM)),
            hint = if user.is_admin {
                ""
            } else {
                "<p><small>Registre a viagem depois de terminar. Só o administrador pode corrigir uma viagem salva.</small></p>"
            },
        ));
    }

    let rows = sqlx::query(&format!(
        "SELECT t.id, {TRIP_COLUMNS}, d.name,
                EXISTS (SELECT 1 FROM van_trip_versions v WHERE v.trip_id = t.id) AS corrected
         FROM van_trips t JOIN van_drivers d ON d.id = t.driver_id
         WHERE (t.deleted_at IS NOT NULL) = $1
         ORDER BY t.started_at DESC, t.entered_at DESC LIMIT $2 OFFSET $3"
    ))
    .bind(deleted)
    .bind(PAGE_SIZE + 1)
    .bind((page - 1) * PAGE_SIZE)
    .fetch_all(pool)
    .await?;

    content.push_str(if deleted { "<h2>Viagens excluídas</h2>" } else { "<h2>Viagens</h2>" });
    if rows.is_empty() {
        content.push_str("<p>Nenhuma viagem.</p>");
    } else {
        content.push_str(r#"<ul class="items">"#);
        rows.iter().take(PAGE_SIZE as usize).for_each(|row| content.push_str(&list_item(row)));
        content.push_str("</ul>");
    }

    let filter = if deleted { "excluidas=1&amp;" } else { "" };
    let mut links = Vec::new();
    if page > 1 {
        links.push(format!(r#"<a href="{PATH}?{filter}pagina={}">Mais recentes</a>"#, page - 1));
    }
    if rows.len() as i64 > PAGE_SIZE {
        links.push(format!(r#"<a href="{PATH}?{filter}pagina={}">Mais antigas</a>"#, page + 1));
    }
    if deleted {
        links.push(format!(r#"<a href="{PATH}">Voltar ao Fahrtenbuch</a>"#));
    } else if user.is_admin {
        links.push(r#"<a href="/van/motoristas">Motoristas</a>"#.into());
        links.push(format!(r#"<a href="{PATH}?excluidas=1">Viagens excluídas</a>"#));
    }
    if !links.is_empty() {
        content.push_str(&format!(r#"<p class="links">{}</p>"#, links.join(" ")));
    }

    let status = if rejected.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    Ok((status, pages::page(user, PATH, "Fahrtenbuch", &content)).into_response())
}

fn list_item(row: &PgRow) -> String {
    let trip = Trip::from_row(row);
    let mut details = vec![trip.period(), esc(&trip.route)];
    if let Some(km) = trip.distance() {
        details.push(format!("{km} km"));
    }
    if row.get("corrected") {
        details.push("corrigida".into());
    }
    format!(
        r#"<li><div><a class="title" href="{PATH}/{id}">{name}</a><small>{details}</small></div></li>"#,
        id = row.get::<Uuid, _>("id"),
        name = esc(row.get("name")),
        details = details.join(" · "),
    )
}

/// The search form and, if a time was given, its answer.
async fn who_was_driving(pool: &PgPool, when: Option<&str>) -> Result<String, sqlx::Error> {
    let when = when.unwrap_or_default().trim();
    let answer = match forms::date_time(when) {
        Ok(None) => String::new(),
        Err(message) => pages::error(Some(&message)),
        Ok(Some(time)) => {
            let find = |condition: &str| {
                format!(
                    "SELECT t.id, {TRIP_COLUMNS}, d.name,
                            EXISTS (SELECT 1 FROM van_trip_versions v WHERE v.trip_id = t.id) AS corrected
                     FROM van_trips t JOIN van_drivers d ON d.id = t.driver_id
                     WHERE t.deleted_at IS NULL AND {condition}"
                )
            };
            const TIME: &str = "$1::timestamp AT TIME ZONE 'Europe/Berlin'";
            let during = sqlx::query(&find(&format!(
                "t.started_at <= {TIME} AND t.ended_at >= {TIME} ORDER BY t.started_at"
            )))
            .bind(time)
            .fetch_all(pool)
            .await?;
            let before = sqlx::query(&find(&format!(
                "t.started_at <= {TIME} ORDER BY t.started_at DESC LIMIT 1"
            )))
            .bind(time)
            .fetch_optional(pool)
            .await?;
            let after = sqlx::query(&find(&format!(
                "t.started_at > {TIME} ORDER BY t.started_at LIMIT 1"
            )))
            .bind(time)
            .fetch_optional(pool)
            .await?;

            let items = |rows: &[PgRow]| rows.iter().map(list_item).collect::<String>();
            let time = time.format("%d/%m/%Y %H:%M");
            if !during.is_empty() {
                format!(r#"<p>Em {time}:</p><ul class="items">{}</ul>"#, items(&during))
            } else if let Some(open) =
                before.as_ref().filter(|r| r.get::<Option<NaiveDateTime>, _>("ended").is_none())
            {
                format!(
                    r#"<p>Provável em {time}, mas o fim desta viagem não foi registrado:</p><ul class="items">{}</ul>"#,
                    list_item(open)
                )
            } else {
                let mut text = format!("<p>Nenhuma viagem registrada em {time}.</p>");
                for (label, row) in [("Viagem anterior", before), ("Viagem seguinte", after)] {
                    if let Some(row) = row {
                        text.push_str(&format!(
                            r#"<p>{label}:</p><ul class="items">{}</ul>"#,
                            list_item(&row)
                        ));
                    }
                }
                text
            }
        }
    };
    Ok(format!(
        r#"<h2>Quem dirigia?</h2>
<form method="get" action="{PATH}" class="search">
  <div class="field">
    <label for="quando">Data e hora</label>
    <input id="quando" name="quando" type="datetime-local" required value="{}">
  </div>
  <button type="submit">Procurar</button>
</form>
{answer}"#,
        esc(when)
    ))
}

const CONFIRM: &str = r#"class="warning""#;

fn warning_box(warnings: &[String]) -> String {
    let items: String = warnings.iter().map(|w| format!("<li>{}</li>", esc(w))).collect();
    format!(r#"<div {CONFIRM} role="alert"><p>Confira antes de salvar:</p><ul>{items}</ul></div>"#)
}

fn trip_fields(value: impl Fn(&str) -> String, ask_confirmation: bool) -> String {
    let input = |name: &str, label: &str, attributes: &str| {
        format!(
            r#"<div class="field"><label for="{name}">{label}</label><input id="{name}" name="{name}" {attributes} value="{}"></div>"#,
            esc(&value(name))
        )
    };
    let mut fields = [
        input("started", "Início", r#"type="datetime-local" required"#),
        input("ended", "Fim (opcional)", r#"type="datetime-local""#),
        input("route", "Trajeto ou destino", r#"required maxlength="200""#),
        input("km_start", "Km inicial (opcional)", r#"inputmode="numeric" maxlength="12""#),
        input("km_end", "Km final (opcional)", r#"inputmode="numeric" maxlength="12""#),
        input("purpose", "Motivo (opcional)", r#"maxlength="200""#),
        input("note", "Observação (opcional)", r#"maxlength="500""#),
    ]
    .concat();
    if ask_confirmation {
        fields.push_str(
            r#"<p><label><input type="checkbox" name="confirm" value="1"> Está correto, salvar mesmo assim</label></p>"#,
        );
    }
    fields
}

pub async fn add(State(state): State<AppState>, form: VanForm) -> Response {
    match add_trip(&state.pool, &form).await {
        Ok(response) => response,
        Err(e) => server_error("add trip", e),
    }
}

async fn add_trip(pool: &PgPool, form: &VanForm) -> Result<Response, sqlx::Error> {
    // Generated with the form, so sending the same form twice saves one trip.
    let Ok(trip_id) = form.get("trip_id").parse::<Uuid>() else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };
    let again = |messages: String| async move {
        render_list(pool, &form.user, &ListQuery::default(), Some(form), &messages).await
    };

    // Drivers always record trips as themselves, whatever the request says.
    let driver_id = if form.user.is_admin {
        match drivers::find_active(pool, form.get("driver_id")).await? {
            Some(driver) => driver.id,
            None => return again(pages::error(Some("Escolha o motorista."))).await,
        }
    } else {
        drivers::own(pool, &form.user).await?.id
    };
    let trip = match Trip::parse(form, driver_id, local_now(pool).await?) {
        Ok(trip) => trip,
        Err(message) => return again(pages::error(Some(&message))).await,
    };
    if form.get("confirm") != "1" {
        let warnings = warnings(pool, &trip, trip_id).await?;
        if !warnings.is_empty() {
            return again(warning_box(&warnings)).await;
        }
    }

    let added = sqlx::query(
        "INSERT INTO van_trips
             (id, driver_id, started_at, ended_at, route, km_start, km_end, purpose, note, entered_by)
         VALUES ($1, $2, $3::timestamp AT TIME ZONE 'Europe/Berlin',
                 $4::timestamp AT TIME ZONE 'Europe/Berlin', $5, $6, $7, $8, $9, $10)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(trip_id)
    .bind(trip.driver_id)
    .bind(trip.started)
    .bind(trip.ended)
    .bind(&trip.route)
    .bind(trip.km_start)
    .bind(trip.km_end)
    .bind(&trip.purpose)
    .bind(&trip.note)
    .bind(&form.user.username)
    .execute(pool)
    .await?;
    if added.rows_affected() == 1 {
        log(pool, Some(&form.user.username), None, &format!("trip {trip_id} added")).await;
    }
    Ok(Redirect::to(PATH).into_response())
}

// ── One trip ──────────────────────────────────────────────────────────────────

pub async fn show(State(state): State<AppState>, user: VanUser, Path(id): Path<Uuid>) -> Response {
    match render_trip(&state.pool, &user, id).await {
        Ok(response) => response,
        Err(e) => server_error("trip", e),
    }
}

async fn render_trip(pool: &PgPool, user: &VanUser, id: Uuid) -> Result<Response, sqlx::Error> {
    let row = sqlx::query(&format!(
        "SELECT {TRIP_COLUMNS}, d.name, t.entered_by, t.deleted_by,
                t.entered_at AT TIME ZONE 'Europe/Berlin' AS entered,
                t.deleted_at AT TIME ZONE 'Europe/Berlin' AS deleted
         FROM van_trips t JOIN van_drivers d ON d.id = t.driver_id WHERE t.id = $1"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else { return Ok(not_found(user)) };
    let deleted: Option<NaiveDateTime> = row.get("deleted");
    if deleted.is_some() && !user.is_admin {
        return Ok(not_found(user));
    }

    let mut content = String::new();
    if let Some(deleted) = deleted {
        content.push_str(&pages::error(Some(&format!(
            "Excluída por {} em {}.",
            row.get::<String, _>("deleted_by"),
            deleted.format("%d/%m/%Y %H:%M")
        ))));
    }
    content.push_str(&describe(&row));
    content.push_str(&format!(
        "<p><small>Registrada por {} em {}.</small></p>",
        esc(row.get("entered_by")),
        row.get::<NaiveDateTime, _>("entered").format("%d/%m/%Y %H:%M"),
    ));

    let versions = sqlx::query(&format!(
        "SELECT {TRIP_COLUMNS}, d.name, t.replaced_by,
                t.replaced_at AT TIME ZONE 'Europe/Berlin' AS replaced
         FROM van_trip_versions t JOIN van_drivers d ON d.id = t.driver_id
         WHERE t.trip_id = $1 ORDER BY t.id DESC"
    ))
    .bind(id)
    .fetch_all(pool)
    .await?;
    if !versions.is_empty() {
        content.push_str("<h2>Versões anteriores</h2>");
        for version in &versions {
            content.push_str(&format!(
                "<p>Válida até a correção de {} em {}:</p>{}",
                esc(version.get("replaced_by")),
                version.get::<NaiveDateTime, _>("replaced").format("%d/%m/%Y %H:%M"),
                describe(version),
            ));
        }
    }

    if user.is_admin && deleted.is_none() {
        content.push_str(&format!(r#"<p><a href="{PATH}/{id}/editar">Corrigir viagem</a></p>"#));
        content.push_str(&pages::delete_form(
            user,
            &format!("{PATH}/{id}/excluir"),
            "Excluir viagem",
            "A viagem sai do Fahrtenbuch, mas continua visível para você em “Viagens excluídas”.",
        ));
    }
    content.push_str(&format!(r#"<p><a href="{PATH}">Voltar</a></p>"#));
    Ok(pages::page(user, PATH, "Viagem", &content).into_response())
}

fn describe(row: &PgRow) -> String {
    let trip = Trip::from_row(row);
    let km = |km: Option<i32>| km.map(|k| format!("{k} km")).unwrap_or_default();
    let rows: String = [
        ("Motorista", row.get::<String, _>("name")),
        ("Horário", trip.period()),
        ("Trajeto ou destino", trip.route.clone()),
        ("Km inicial", km(trip.km_start)),
        ("Km final", km(trip.km_end)),
        ("Distância", km(trip.distance())),
        ("Motivo", trip.purpose.clone()),
        ("Observação", trip.note.clone()),
    ]
    .iter()
    .filter(|(_, value)| !value.is_empty())
    .map(|(label, value)| format!("<dt>{label}</dt><dd>{}</dd>", esc(value)))
    .collect();
    format!("<dl>{rows}</dl>")
}

async fn load(pool: &PgPool, id: Uuid) -> Result<Option<Trip>, sqlx::Error> {
    let row = sqlx::query(&format!(
        "SELECT {TRIP_COLUMNS} FROM van_trips t WHERE t.id = $1 AND t.deleted_at IS NULL"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(Trip::from_row))
}

pub async fn edit_form(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<Uuid>,
) -> Response {
    let result = async {
        let Some(trip) = load(&state.pool, id).await? else { return Ok(not_found(&user)) };
        render_edit(&state.pool, &user, id, &trip, None, "").await
    }
    .await;
    result.unwrap_or_else(|e: sqlx::Error| server_error("trip form", e))
}

async fn render_edit(
    pool: &PgPool,
    user: &VanUser,
    id: Uuid,
    trip: &Trip,
    rejected: Option<&VanForm>,
    messages: &str,
) -> Result<Response, sqlx::Error> {
    // The current driver stays selectable even if no longer active.
    let choices: Vec<Driver> = drivers::all(pool)
        .await?
        .into_iter()
        .filter(|d| d.active || d.id == trip.driver_id)
        .collect();
    let value = |name: &str| match rejected {
        Some(form) => form.get(name).to_string(),
        None => trip.field(name),
    };
    let content = format!(
        r#"{messages}<form method="post" action="{PATH}/{id}/editar">
    {token}
    {driver}
    {fields}
    <p><small>A versão atual continua visível no histórico da viagem.</small></p>
    <button type="submit">Salvar correção</button>
  </form>
  <p><a href="{PATH}/{id}">Voltar</a></p>"#,
        token = pages::token_field(user),
        driver = drivers::select(&choices, &value("driver_id")),
        fields = trip_fields(value, messages.contains(CONFIRM)),
    );
    let status = if rejected.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    Ok((status, pages::page(user, PATH, "Corrigir viagem", &content)).into_response())
}

pub async fn edit(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    form: AdminForm,
) -> Response {
    match edit_trip(&state.pool, id, &form).await {
        Ok(response) => response,
        Err(e) => server_error("edit trip", e),
    }
}

async fn edit_trip(pool: &PgPool, id: Uuid, form: &VanForm) -> Result<Response, sqlx::Error> {
    let user = &form.user;
    let Some(current) = load(pool, id).await? else { return Ok(not_found(user)) };

    let driver_id = match form.get("driver_id").parse::<Uuid>() {
        Ok(chosen) if chosen == current.driver_id => Some(chosen),
        _ => drivers::find_active(pool, form.get("driver_id")).await?.map(|d| d.id),
    };
    let parsed = match driver_id {
        Some(driver_id) => Trip::parse(form, driver_id, local_now(pool).await?),
        None => Err("Escolha o motorista.".into()),
    };
    let trip = match parsed {
        Ok(trip) => trip,
        Err(message) => {
            let message = pages::error(Some(&message));
            return render_edit(pool, user, id, &current, Some(form), &message).await;
        }
    };
    if form.get("confirm") != "1" {
        let warnings = warnings(pool, &trip, id).await?;
        if !warnings.is_empty() {
            let message = warning_box(&warnings);
            return render_edit(pool, user, id, &current, Some(form), &message).await;
        }
    }

    let to_trip = Redirect::to(&format!("{PATH}/{id}")).into_response();
    if trip == current {
        return Ok(to_trip);
    }
    let mut tx = pool.begin().await?;
    let kept = sqlx::query(
        "WITH current AS (
             SELECT * FROM van_trips WHERE id = $1 AND deleted_at IS NULL FOR UPDATE
         )
         INSERT INTO van_trip_versions
             (trip_id, driver_id, started_at, ended_at, route, km_start, km_end, purpose, note, replaced_by)
         SELECT id, driver_id, started_at, ended_at, route, km_start, km_end, purpose, note, $2
         FROM current",
    )
    .bind(id)
    .bind(&user.username)
    .execute(&mut *tx)
    .await?;
    if kept.rows_affected() == 0 {
        return Ok(not_found(user));
    }
    sqlx::query(
        "UPDATE van_trips
         SET driver_id = $2, started_at = $3::timestamp AT TIME ZONE 'Europe/Berlin',
             ended_at = $4::timestamp AT TIME ZONE 'Europe/Berlin',
             route = $5, km_start = $6, km_end = $7, purpose = $8, note = $9
         WHERE id = $1",
    )
    .bind(id)
    .bind(trip.driver_id)
    .bind(trip.started)
    .bind(trip.ended)
    .bind(&trip.route)
    .bind(trip.km_start)
    .bind(trip.km_end)
    .bind(&trip.purpose)
    .bind(&trip.note)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    log(pool, Some(&user.username), None, &format!("trip {id} corrected")).await;
    Ok(to_trip)
}

pub async fn delete(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    form: AdminForm,
) -> Response {
    let result = sqlx::query(
        "UPDATE van_trips SET deleted_at = now(), deleted_by = $2
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(id)
    .bind(&form.user.username)
    .execute(&state.pool)
    .await;
    match result {
        Ok(r) if r.rows_affected() == 0 => not_found(&form.user),
        Ok(_) => {
            log(&state.pool, Some(&form.user.username), None, &format!("trip {id} deleted")).await;
            Redirect::to(PATH).into_response()
        }
        Err(e) => server_error("delete trip", e),
    }
}

fn not_found(user: &VanUser) -> Response {
    let content = format!(r#"<p><a href="{PATH}">Voltar</a></p>"#);
    (StatusCode::NOT_FOUND, pages::page(user, PATH, "Viagem não encontrada", &content)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kilometres_accept_separators_but_no_nonsense() {
        assert_eq!(parse_km(""), Ok(None));
        assert_eq!(parse_km("123.456"), Ok(Some(123_456)));
        assert_eq!(parse_km("123 456"), Ok(Some(123_456)));
        for bad in ["-1", "12,5", "abc", "2000001", "99999999999"] {
            assert!(parse_km(bad).is_err(), "{bad}");
        }
    }
}
