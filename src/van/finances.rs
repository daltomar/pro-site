//! Revenues and expenses in euros with a running balance that starts at zero.

use axum::{
    extract::{Multipart, Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use chrono::NaiveDate;
use serde::Deserialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::{
    accounts::log,
    documents,
    forms::{self, AdminForm, AdminUser, Upload, UploadError},
    pages::{self, esc},
    server_error,
    session::VanUser,
};
use crate::AppState;

const PATH: &str = "/van/financas";
const PAGE_SIZE: i64 = 100;
const MAX_CENTS: i64 = 1_000_000_000;

struct Entry {
    date: NaiveDate,
    description: String,
    amount_cents: i64,
    document_id: Option<Uuid>,
}

impl Entry {
    fn parse(form: &Upload) -> Result<Self, String> {
        let amount = parse_amount(form.get("amount"))?;
        Ok(Entry {
            amount_cents: match form.get("kind") {
                "revenue" => amount,
                "expense" => -amount,
                _ => return Err("Escolha despesa ou receita.".into()),
            },
            date: forms::date(form.get("date"))?.ok_or("Preencha a data.")?,
            description: forms::text(form.get("description"), "Descrição", 200)?.to_string(),
            document_id: match form.get("document_id") {
                "" => None,
                id => Some(id.parse().map_err(|_| "Documento inválido.")?),
            },
        })
    }

    /// The value of a form field.
    fn field(&self, name: &str) -> String {
        match name {
            "kind" => if self.amount_cents > 0 { "revenue" } else { "expense" }.into(),
            "amount" => format_cents(self.amount_cents.abs()),
            "date" => self.date.to_string(),
            "description" => self.description.clone(),
            "document_id" => self.document_id.map(|id| id.to_string()).unwrap_or_default(),
            _ => String::new(),
        }
    }
}

/// Reads an amount as people type it: 1234,5 or 1.234,50 or 12.50.
/// A single dot followed by three digits separates thousands (1.234 is 1234,00).
fn parse_amount(text: &str) -> Result<i64, String> {
    let error = || "Valor inválido. Exemplo: 1.234,50".to_string();
    let text = text.trim_end_matches('€').trim();
    let (whole, decimals) = match text.split_once(',') {
        Some(parts) => parts,
        None => match text.rsplit_once('.') {
            Some((whole, end)) if end.len() != 3 => (whole, end),
            _ => (text, ""),
        },
    };

    let groups: Vec<&str> = whole.split('.').collect();
    let grouped_correctly =
        groups.len() == 1 || ((1..=3).contains(&groups[0].len()) && groups[1..].iter().all(|g| g.len() == 3));
    let whole = groups.concat();
    let only_digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !grouped_correctly
        || whole.is_empty()
        || whole.len() > 9
        || decimals.len() > 2
        || !only_digits(&whole)
        || !only_digits(decimals)
    {
        return Err(error());
    }
    let cents: i64 = format!("{whole}{decimals:0<2}").parse().map_err(|_| error())?;
    match cents {
        1..=MAX_CENTS => Ok(cents),
        _ => Err(error()),
    }
}

/// 1.234,56
fn format_cents(cents: i64) -> String {
    let digits = (cents.abs() / 100).to_string();
    let mut whole = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            whole.push('.');
        }
        whole.push(digit);
    }
    format!("{}{whole},{:02}", if cents < 0 { "-" } else { "" }, cents.abs() % 100)
}

// ── List ──────────────────────────────────────────────────────────────────────

#[derive(Default, Deserialize)]
pub struct ListQuery {
    pagina: Option<i64>,
}

pub async fn list(
    State(state): State<AppState>,
    user: VanUser,
    Query(query): Query<ListQuery>,
) -> Response {
    render_list(&state.pool, &user, &query, None)
        .await
        .unwrap_or_else(|e| server_error("finances", e))
}

/// `rejected` is a submitted new entry that could not be saved, and the reason.
async fn render_list(
    pool: &PgPool,
    user: &VanUser,
    query: &ListQuery,
    rejected: Option<(&Upload, &str)>,
) -> Result<Response, sqlx::Error> {
    let summary = sqlx::query(
        "SELECT COALESCE(sum(amount_cents), 0)::bigint AS balance, count(*) AS entries,
                (now() AT TIME ZONE 'Europe/Berlin')::date AS today
         FROM van_entries",
    )
    .fetch_one(pool)
    .await?;
    // Oldest first, like a bank statement. Without a page number the last page
    // is shown, so the newest entries are always visible.
    let last_page = (summary.get::<i64, _>("entries").max(1) + PAGE_SIZE - 1) / PAGE_SIZE;
    let page = query.pagina.unwrap_or(last_page).clamp(1, last_page);
    let rows = sqlx::query(
        "SELECT * FROM (
             SELECT id, entry_date, description, amount_cents, document_id, created_at,
                    (sum(amount_cents) OVER (ORDER BY entry_date, created_at, id))::bigint AS balance
             FROM van_entries
         ) entries
         ORDER BY entry_date, created_at, id LIMIT $1 OFFSET $2",
    )
    .bind(PAGE_SIZE)
    .bind((page - 1) * PAGE_SIZE)
    .fetch_all(pool)
    .await?;

    let mut content = format!(
        r#"<p class="balance">Saldo atual: <strong>{} €</strong></p>"#,
        format_cents(summary.get("balance"))
    );
    if user.is_admin {
        let today = summary.get::<NaiveDate, _>("today").to_string();
        let value = |name: &str| match rejected {
            Some((form, _)) => form.get(name).to_string(),
            None if name == "date" => today.clone(),
            None => String::new(),
        };
        let entry_id = rejected
            .and_then(|(form, _)| form.get("entry_id").parse().ok())
            .unwrap_or_else(Uuid::new_v4);
        content.push_str(&format!(
            r#"{error}<details{open}>
  <summary>Adicionar lançamento</summary>
  <form method="post" action="{PATH}" enctype="multipart/form-data">
    {token}
    <input type="hidden" name="entry_id" value="{entry_id}">
    {fields}
    <button type="submit">Salvar</button>
  </form>
</details>"#,
            error = pages::error(rejected.map(|(_, message)| message)),
            open = if rejected.is_some() { " open" } else { "" },
            token = pages::token_field(user),
            fields = entry_fields(pool, value).await?,
        ));
    }

    if rows.is_empty() {
        content.push_str("<p>Nenhum lançamento ainda.</p>");
    } else {
        content.push_str(
            r#"<table class="entries">
<thead><tr><th>Data</th><th>Descrição</th><th>Valor (€)</th><th>Saldo (€)</th></tr></thead>
<tbody>"#,
        );
        let first = &rows[0];
        content.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td></td><td>{}</td></tr>",
            pages::format_date(first.get("entry_date")),
            if page == 1 { "Saldo inicial" } else { "Saldo anterior" },
            format_cents(first.get::<i64, _>("balance") - first.get::<i64, _>("amount_cents")),
        ));
        for row in &rows {
            let id: Uuid = row.get("id");
            let amount: i64 = row.get("amount_cents");
            let mut description = esc(row.get("description"));
            let class = match row.get::<Option<Uuid>, _>("document_id") {
                Some(document) => {
                    // The link covers the whole row (see van.css).
                    description = format!(
                        r#"<a class="row-link" href="/van/arquivos/{document}" target="_blank" rel="noopener">{description}</a>"#
                    );
                    r#" class="linked""#
                }
                None => "",
            };
            if user.is_admin {
                description.push_str(&format!(r#" <a class="edit" href="{PATH}/{id}">Editar</a>"#));
            }
            content.push_str(&format!(
                r#"<tr{class}><td>{date}</td><td>{description}</td><td class="{kind}">{sign}{amount}</td><td>{balance}</td></tr>"#,
                date = pages::format_date(row.get("entry_date")),
                kind = if amount > 0 { "revenue" } else { "expense" },
                sign = if amount > 0 { "+" } else { "" },
                amount = format_cents(amount),
                balance = format_cents(row.get("balance")),
            ));
        }
        content.push_str("</tbody></table><p><small>Linhas sublinhadas abrem o documento.</small></p>");
    }

    let mut links = Vec::new();
    if page > 1 {
        links.push(format!(r#"<a href="{PATH}?pagina={}">Mais antigos</a>"#, page - 1));
    }
    if page < last_page {
        links.push(format!(r#"<a href="{PATH}?pagina={}">Mais recentes</a>"#, page + 1));
    }
    if !links.is_empty() {
        content.push_str(&format!(r#"<p class="links">{}</p>"#, links.join(" ")));
    }
    let status = if rejected.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    Ok((status, pages::page(user, PATH, "Finanças", &content)).into_response())
}

async fn entry_fields(
    pool: &PgPool,
    value: impl Fn(&str) -> String,
) -> Result<String, sqlx::Error> {
    let option = |key: &str, label: &str, selected: &str| {
        let mark = if key == selected { " selected" } else { "" };
        format!(r#"<option value="{key}"{mark}>{}</option>"#, esc(label))
    };
    let kind = value("kind");
    let document = value("document_id");
    let documents: String = sqlx::query(
        "SELECT id, title, document_date FROM van_documents
         ORDER BY COALESCE(document_date, uploaded_at::date) DESC, uploaded_at DESC",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|row| {
        let mut label: String = row.get("title");
        if let Some(date) = row.get::<Option<NaiveDate>, _>("document_date") {
            label.push_str(&format!(" ({})", pages::format_date(date)));
        }
        option(&row.get::<Uuid, _>("id").to_string(), &label, &document)
    })
    .collect();

    Ok(format!(
        r#"<div class="field"><label for="kind">Tipo</label><select id="kind" name="kind">{kinds}</select></div>
    <div class="field"><label for="amount">Valor em euros</label><input id="amount" name="amount" required inputmode="decimal" maxlength="16" placeholder="0,00" value="{amount}"></div>
    <div class="field"><label for="date">Data</label><input id="date" name="date" type="date" required value="{date}"></div>
    <div class="field"><label for="description">Descrição</label><input id="description" name="description" required maxlength="200" value="{description}"></div>
    <div class="field"><label for="document_id">Documento já enviado (opcional)</label><select id="document_id" name="document_id"><option value="">Nenhum</option>{documents}</select></div>
    <div class="field"><label for="file">Ou enviar um novo (PDF, JPG ou PNG, até 15 MB)</label><input id="file" name="file" type="file" accept="application/pdf,image/jpeg,image/png"></div>"#,
        kinds = option("expense", "Despesa", &kind) + &option("revenue", "Receita", &kind),
        amount = esc(&value("amount")),
        date = esc(&value("date")),
        description = esc(&value("description")),
    ))
}

// ── Add and edit ──────────────────────────────────────────────────────────────

pub async fn add(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    multipart: Multipart,
) -> Response {
    let form = match Upload::read(&user, multipart).await {
        Ok(form) => form,
        Err(UploadError::Invalid(message)) => {
            let form = Upload::default();
            return render_list(&state.pool, &user, &ListQuery::default(), Some((&form, &message)))
                .await
                .unwrap_or_else(|e| server_error("finances", e));
        }
        Err(e) => return e.into_response(),
    };
    // Generated with the form, so sending the same form twice saves one entry.
    let Ok(id) = form.get("entry_id").parse::<Uuid>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match save(&state, &user, &form, id, true).await {
        Ok(_) => Redirect::to(PATH).into_response(),
        Err(UploadError::Invalid(message)) => {
            render_list(&state.pool, &user, &ListQuery::default(), Some((&form, &message)))
                .await
                .unwrap_or_else(|e| server_error("finances", e))
        }
        Err(e) => e.into_response(),
    }
}

/// Saves an entry and, if one was sent, its new document: both or neither.
/// Returns whether anything was saved.
async fn save(
    state: &AppState,
    user: &VanUser,
    form: &Upload,
    id: Uuid,
    is_new: bool,
) -> Result<bool, UploadError> {
    let mut entry = Entry::parse(form)?;
    let mut tx = state.pool.begin().await?;

    let mut new_file = None;
    if let Some(bytes) = form.file() {
        let title: String = entry.description.chars().take(documents::MAX_TITLE_CHARS).collect();
        let details = documents::Details::receipt(title, entry.date);
        let file = documents::store(state, &mut tx, user, &details, bytes).await?;
        entry.document_id = Some(file.id);
        new_file = Some(file);
    } else if let Some(document) = entry.document_id {
        // Also keeps it from being deleted before the entry is saved.
        let found = sqlx::query("SELECT 1 FROM van_documents WHERE id = $1 FOR KEY SHARE")
            .bind(document)
            .fetch_optional(&mut *tx)
            .await?;
        if found.is_none() {
            return Err("Este documento não existe mais.".to_string().into());
        }
    }

    let query = if is_new {
        sqlx::query(
            "INSERT INTO van_entries (id, entry_date, description, amount_cents, document_id, created_by)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO NOTHING",
        )
    } else {
        sqlx::query(
            "UPDATE van_entries
             SET entry_date = $2, description = $3, amount_cents = $4, document_id = $5
             WHERE id = $1",
        )
    };
    let query = query
        .bind(id)
        .bind(entry.date)
        .bind(&entry.description)
        .bind(entry.amount_cents)
        .bind(entry.document_id);
    let query = if is_new { query.bind(&user.username) } else { query };
    let saved = query.execute(&mut *tx).await?.rows_affected() == 1;
    if saved {
        let new_document = new_file.map(|file| file.keep());
        tx.commit().await?;
        if let Some(document) = new_document {
            log(&state.pool, Some(&user.username), None, &format!("document {document} added")).await;
        }
        let what = if is_new { "added" } else { "changed" };
        log(&state.pool, Some(&user.username), None, &format!("entry {id} {what}")).await;
    }
    Ok(saved)
}

pub async fn edit_form(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<Uuid>,
) -> Response {
    render_edit(&state.pool, &user, id, None).await.unwrap_or_else(|e| server_error("entry", e))
}

async fn render_edit(
    pool: &PgPool,
    user: &VanUser,
    id: Uuid,
    rejected: Option<(&Upload, &str)>,
) -> Result<Response, sqlx::Error> {
    let row = sqlx::query(
        "SELECT entry_date, description, amount_cents, document_id FROM van_entries WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else { return Ok(not_found(user)) };
    let entry = Entry {
        date: row.get("entry_date"),
        description: row.get("description"),
        amount_cents: row.get("amount_cents"),
        document_id: row.get("document_id"),
    };
    let value = |name: &str| match rejected {
        Some((form, _)) => form.get(name).to_string(),
        None => entry.field(name),
    };
    let content = format!(
        r#"{error}<form method="post" action="{PATH}/{id}" enctype="multipart/form-data">
    {token}
    {fields}
    <button type="submit">Salvar</button>
  </form>
  {delete}
  <p><a href="{PATH}">Voltar</a></p>"#,
        error = pages::error(rejected.map(|(_, message)| message)),
        token = pages::token_field(user),
        fields = entry_fields(pool, value).await?,
        delete = pages::delete_form(
            user,
            &format!("{PATH}/{id}/excluir"),
            "Excluir lançamento",
            "Isto não pode ser desfeito. O documento vinculado não é excluído.",
        ),
    );
    let status = if rejected.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    Ok((status, pages::page(user, PATH, "Editar lançamento", &content)).into_response())
}

pub async fn edit(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<Uuid>,
    multipart: Multipart,
) -> Response {
    let form = match Upload::read(&user, multipart).await {
        Ok(form) => form,
        // The form did not arrive completely, so there is nothing to show again.
        Err(e) => return e.into_response(),
    };
    match save(&state, &user, &form, id, false).await {
        Ok(true) => Redirect::to(PATH).into_response(),
        Ok(false) => not_found(&user),
        Err(UploadError::Invalid(message)) => {
            render_edit(&state.pool, &user, id, Some((&form, &message)))
                .await
                .unwrap_or_else(|e| server_error("entry", e))
        }
        Err(e) => e.into_response(),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    form: AdminForm,
) -> Response {
    match sqlx::query("DELETE FROM van_entries WHERE id = $1").bind(id).execute(&state.pool).await {
        Ok(r) if r.rows_affected() == 0 => not_found(&form.user),
        Ok(_) => {
            log(&state.pool, Some(&form.user.username), None, &format!("entry {id} deleted")).await;
            Redirect::to(PATH).into_response()
        }
        Err(e) => server_error("delete entry", e),
    }
}

fn not_found(user: &VanUser) -> Response {
    let content = format!(r#"<p><a href="{PATH}">Voltar</a></p>"#);
    (StatusCode::NOT_FOUND, pages::page(user, PATH, "Lançamento não encontrado", &content)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_are_read_as_typed() {
        for (text, cents) in [
            ("12", 1200),
            ("12,5", 1250),
            ("12,50", 1250),
            ("12.50", 1250),
            ("0,01", 1),
            ("1.234", 123_400),
            ("1.234,56", 123_456),
            ("1.234.567,89", 123_456_789),
            ("1234,56 €", 123_456),
            ("10.000.000", 1_000_000_000),
        ] {
            assert_eq!(parse_amount(text), Ok(cents), "{text}");
        }
        for bad in [
            "", "0", "0,00", "-5", "+5", "abc", "1,234", "1,2,3", "12.34,5", "1.23.456", ",50", "1 000",
            "10.000.000,01", "99999999999999999999", "1,234.56", "٣",
        ] {
            assert!(parse_amount(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn amounts_are_written_with_separators() {
        for (cents, text) in
            [(0, "0,00"), (5, "0,05"), (-1250, "-12,50"), (123_456, "1.234,56"), (-100_000_000, "-1.000.000,00")]
        {
            assert_eq!(format_cents(cents), text);
        }
    }
}
