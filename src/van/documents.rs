use axum::{
    extract::{multipart::MultipartError, Multipart, Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use chrono::NaiveDate;
use serde::Deserialize;
use sqlx::{postgres::PgRow, Row};
use std::path::PathBuf;
use tokio::{fs, io::AsyncWriteExt};
use uuid::Uuid;

use super::{
    accounts::log,
    forms::{self, AdminForm, AdminUser},
    pages::{self, esc},
    server_error,
    session::VanUser,
};
use crate::AppState;

const PATH: &str = "/van/documentos";
const MAX_FILE_BYTES: usize = 15 * 1024 * 1024;
/// Room for the file plus the other form fields.
pub const MAX_UPLOAD_BYTES: usize = 16 * 1024 * 1024;

const CATEGORIES: [(&str, &str); 6] = [
    ("registration", "Registro"),
    ("insurance", "Seguro"),
    ("inspection", "Inspeção"),
    ("service", "Manutenção"),
    ("receipt", "Recibo"),
    ("other", "Outro"),
];

fn category_label(key: &str) -> &'static str {
    CATEGORIES.iter().find(|(k, _)| *k == key).map_or("Outro", |(_, label)| label)
}

/// Recognises the allowed types by their content; the file name is ignored.
fn detect_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"%PDF-") {
        Some("application/pdf")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else {
        None
    }
}

fn extension(mime_type: &str) -> &'static str {
    match mime_type {
        "application/pdf" => "pdf",
        "image/jpeg" => "jpg",
        "image/png" => "png",
        _ => "bin",
    }
}

// ── List ──────────────────────────────────────────────────────────────────────

pub async fn list(State(state): State<AppState>, user: VanUser) -> Response {
    render_list(&state, &user, None).await
}

async fn render_list(state: &AppState, user: &VanUser, error: Option<&str>) -> Response {
    let rows = match sqlx::query(
        "SELECT id, title, category, document_date, mime_type, size_bytes
         FROM van_documents
         ORDER BY COALESCE(document_date, uploaded_at::date) DESC, uploaded_at DESC",
    )
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => return server_error("document list", e),
    };

    let mut content = String::new();
    if user.is_admin {
        content.push_str(&upload_form(state, user, error));
    }
    if rows.is_empty() {
        content.push_str("<p>Nenhum documento ainda.</p>");
    } else {
        content.push_str(r#"<ul class="items">"#);
        for row in &rows {
            content.push_str(&list_item(row, user.is_admin));
        }
        content.push_str("</ul>");
    }
    let status = if error.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    (status, pages::page(user, PATH, "Documentos", &content)).into_response()
}

fn list_item(row: &PgRow, is_admin: bool) -> String {
    let id: Uuid = row.get("id");
    let title = esc(row.get("title"));
    let mut details = vec![category_label(row.get("category")).to_string()];
    if let Some(date) = row.get::<Option<NaiveDate>, _>("document_date") {
        details.push(pages::format_date(date));
    }
    details.push(format!(
        "{}, {}",
        extension(row.get("mime_type")).to_uppercase(),
        format_size(row.get("size_bytes"))
    ));
    let edit = if is_admin {
        format!(r#" <a href="{PATH}/{id}" aria-label="Editar {title}">Editar</a>"#)
    } else {
        String::new()
    };
    format!(
        r#"<li>
  <div><a class="title" href="/van/arquivos/{id}" target="_blank" rel="noopener">{title}</a><small>{details}</small></div>
  <div class="actions"><a href="/van/arquivos/{id}?baixar=1" aria-label="Baixar {title}">Baixar</a>{edit}</div>
</li>"#,
        details = details.join(" · "),
    )
}

fn format_size(bytes: i64) -> String {
    match bytes {
        ..=1_048_575 => format!("{} KB", (bytes + 1023) / 1024),
        _ => format!("{:.1} MB", bytes as f64 / 1_048_576.0).replace('.', ","),
    }
}

fn upload_form(state: &AppState, user: &VanUser, error: Option<&str>) -> String {
    if state.config.van_files_dir.is_none() {
        return r#"<p class="error">O envio está desligado: VAN_FILES_DIR não está configurado no servidor.</p>"#.into();
    }
    format!(
        r#"{error}<details{open}>
  <summary>Adicionar documento</summary>
  <form method="post" action="{PATH}" enctype="multipart/form-data">
    {token}
    {fields}
    <div class="field">
      <label for="file">Arquivo (PDF, JPG ou PNG, até 15 MB)</label>
      <input id="file" name="file" type="file" required accept="application/pdf,image/jpeg,image/png">
    </div>
    <button type="submit">Enviar</button>
  </form>
</details>"#,
        error = pages::error(error),
        open = if error.is_some() { " open" } else { "" },
        token = pages::token_field(user),
        fields = detail_fields("", "other", None),
    )
}

fn detail_fields(title: &str, category: &str, date: Option<NaiveDate>) -> String {
    let options: String = CATEGORIES
        .iter()
        .map(|(key, label)| {
            let selected = if *key == category { " selected" } else { "" };
            format!(r#"<option value="{key}"{selected}>{label}</option>"#)
        })
        .collect();
    format!(
        r#"<div class="field">
      <label for="title">Título</label>
      <input id="title" name="title" required maxlength="120" value="{title}">
    </div>
    <div class="field">
      <label for="category">Categoria</label>
      <select id="category" name="category">{options}</select>
    </div>
    <div class="field">
      <label for="date">Data do documento (opcional)</label>
      <input id="date" name="date" type="date" value="{date}">
    </div>"#,
        title = esc(title),
        date = date.map(|d| d.to_string()).unwrap_or_default(),
    )
}

struct Details {
    title: String,
    category: &'static str,
    date: Option<NaiveDate>,
}

impl Details {
    fn parse(title: &str, category: &str, date: &str) -> Result<Self, String> {
        Ok(Details {
            title: forms::text(title, "Título", 120)?.to_string(),
            category: CATEGORIES
                .iter()
                .find(|(key, _)| *key == category)
                .map(|(key, _)| *key)
                .ok_or("Categoria inválida.")?,
            date: forms::date(date)?,
        })
    }
}

// ── Upload ────────────────────────────────────────────────────────────────────

enum UploadError {
    /// Shown to the user.
    Invalid(String),
    Forbidden,
    Server(String),
}

impl From<String> for UploadError {
    fn from(message: String) -> Self {
        UploadError::Invalid(message)
    }
}

impl From<MultipartError> for UploadError {
    fn from(e: MultipartError) -> Self {
        UploadError::Invalid(if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            "O arquivo é maior que 15 MB.".into()
        } else {
            "O envio foi interrompido. Tente de novo.".into()
        })
    }
}

pub async fn upload(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    multipart: Multipart,
) -> Response {
    match store_upload(&state, &user, multipart).await {
        Ok(()) => Redirect::to(PATH).into_response(),
        Err(UploadError::Invalid(message)) => render_list(&state, &user, Some(&message)).await,
        Err(UploadError::Forbidden) => forms::forbidden(),
        Err(UploadError::Server(e)) => server_error("upload", e),
    }
}

async fn store_upload(
    state: &AppState,
    user: &VanUser,
    mut multipart: Multipart,
) -> Result<(), UploadError> {
    let dir = state.config.van_files_dir.as_ref().ok_or(UploadError::Forbidden)?;

    // The form token comes first, so a forged request is refused before its
    // file is read into memory.
    match multipart.next_field().await? {
        Some(field) if field.name() == Some("form_token") => {
            if !user.accepts_form_token(&field.text().await?) {
                return Err(UploadError::Forbidden);
            }
        }
        _ => return Err(UploadError::Forbidden),
    }

    let (mut title, mut category, mut date) = (String::new(), String::new(), String::new());
    let mut file = None;
    while let Some(field) = multipart.next_field().await? {
        match field.name() {
            Some("title") => title = field.text().await?,
            Some("category") => category = field.text().await?,
            Some("date") => date = field.text().await?,
            Some("file") => file = Some(field.bytes().await?),
            _ => {}
        }
    }

    let details = Details::parse(title.trim(), category.trim(), date.trim())?;
    let bytes = file.filter(|b| !b.is_empty()).ok_or("Escolha um arquivo.".to_string())?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err("O arquivo é maior que 15 MB.".to_string().into());
    }
    let mime_type =
        detect_type(&bytes).ok_or("Só são aceitos arquivos PDF, JPG ou PNG.".to_string())?;

    let id = Uuid::new_v4();
    let path = dir.join(id.to_string());
    let stored = async {
        let mut file =
            fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).await?;
        file.write_all(&bytes).await?;
        file.sync_all().await
    }
    .await
    .map_err(|e| format!("cannot write to VAN_FILES_DIR: {e}"));

    let saved = match stored {
        Ok(()) => sqlx::query(
            "INSERT INTO van_documents
                 (id, title, category, document_date, mime_type, size_bytes, uploaded_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(&details.title)
        .bind(details.category)
        .bind(details.date)
        .bind(mime_type)
        .bind(bytes.len() as i64)
        .bind(&user.username)
        .execute(&state.pool)
        .await
        .map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    if let Err(e) = saved {
        let _ = fs::remove_file(&path).await;
        return Err(UploadError::Server(e));
    }

    log(&state.pool, Some(&user.username), None, &format!("document {id} added")).await;
    Ok(())
}

// ── Edit and delete ───────────────────────────────────────────────────────────

pub async fn edit_form(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<Uuid>,
) -> Response {
    render_edit(&state, &user, id, None).await
}

async fn render_edit(state: &AppState, user: &VanUser, id: Uuid, error: Option<&str>) -> Response {
    let row = match sqlx::query(
        "SELECT title, category, document_date FROM van_documents WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(user),
        Err(e) => return server_error("document lookup", e),
    };
    let content = format!(
        r#"{error}<form method="post" action="{PATH}/{id}">
    {token}
    {fields}
    <button type="submit">Salvar</button>
  </form>
  {delete}
  <p><a href="{PATH}">Voltar</a></p>"#,
        error = pages::error(error),
        token = pages::token_field(user),
        fields = detail_fields(row.get("title"), row.get("category"), row.get("document_date")),
        delete = pages::delete_form(user, &format!("{PATH}/{id}/excluir"), "Excluir documento", pages::FOREVER),
    );
    let status = if error.is_some() { StatusCode::BAD_REQUEST } else { StatusCode::OK };
    (status, pages::page(user, PATH, "Editar documento", &content)).into_response()
}

pub async fn edit(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    form: AdminForm,
) -> Response {
    let details = match Details::parse(form.get("title"), form.get("category"), form.get("date")) {
        Ok(details) => details,
        Err(message) => return render_edit(&state, &form.user, id, Some(&message)).await,
    };
    let result = sqlx::query(
        "UPDATE van_documents SET title = $2, category = $3, document_date = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(&details.title)
    .bind(details.category)
    .bind(details.date)
    .execute(&state.pool)
    .await;
    match result {
        Ok(r) if r.rows_affected() == 0 => not_found(&form.user),
        Ok(_) => {
            log(&state.pool, Some(&form.user.username), None, &format!("document {id} changed")).await;
            Redirect::to(PATH).into_response()
        }
        Err(e) => server_error("document update", e),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    form: AdminForm,
) -> Response {
    match sqlx::query("DELETE FROM van_documents WHERE id = $1").bind(id).execute(&state.pool).await {
        Ok(r) if r.rows_affected() == 0 => return not_found(&form.user),
        Ok(_) => {}
        Err(e) => return server_error("document delete", e),
    }
    if let Some(path) = file_path(&state, id) {
        if let Err(e) = fs::remove_file(&path).await {
            tracing::error!("van: could not remove the file of deleted document {}: {}", id, e);
        }
    }
    log(&state.pool, Some(&form.user.username), None, &format!("document {id} deleted")).await;
    Redirect::to(PATH).into_response()
}

// ── View and download ─────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct FileQuery {
    baixar: Option<String>,
}

pub async fn file(
    State(state): State<AppState>,
    user: VanUser,
    Path(id): Path<Uuid>,
    Query(query): Query<FileQuery>,
) -> Response {
    let row = match sqlx::query("SELECT title, mime_type FROM van_documents WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return not_found(&user),
        Err(e) => return server_error("file lookup", e),
    };
    let Some(path) = file_path(&state, id) else {
        return server_error("file", "VAN_FILES_DIR is not set");
    };
    let bytes = match fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(e) => return server_error("cannot read a stored file", e),
    };

    let mime_type: String = row.get("mime_type");
    let kind = if query.baixar.is_some() { "attachment" } else { "inline" };
    let extension = extension(&mime_type);
    let disposition = format!(
        "{kind}; filename=\"documento.{extension}\"; filename*=UTF-8''{}.{extension}",
        percent_encode(row.get("title"))
    );
    ([(header::CONTENT_TYPE, mime_type), (header::CONTENT_DISPOSITION, disposition)], bytes)
        .into_response()
}

fn file_path(state: &AppState, id: Uuid) -> Option<PathBuf> {
    Some(state.config.van_files_dir.as_ref()?.join(id.to_string()))
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn not_found(user: &VanUser) -> Response {
    let page: Html<String> =
        pages::page(user, PATH, "Documento não encontrado", r#"<p><a href="/van/documentos">Voltar</a></p>"#);
    (StatusCode::NOT_FOUND, page).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pdf_jpg_and_png_are_recognised() {
        assert_eq!(detect_type(b"%PDF-1.7 ..."), Some("application/pdf"));
        assert_eq!(detect_type(&[0xff, 0xd8, 0xff, 0xe0]), Some("image/jpeg"));
        assert_eq!(detect_type(b"\x89PNG\r\n\x1a\n"), Some("image/png"));
        for other in [&b"<html>"[..], b"<svg xmlns=", b"GIF89a", b"MZ", b" %PDF-1.7", b""] {
            assert_eq!(detect_type(other), None);
        }
    }

    #[test]
    fn sizes_and_names_are_formatted() {
        assert_eq!(format_size(1), "1 KB");
        assert_eq!(format_size(1_572_864), "1,5 MB");
        assert_eq!(percent_encode("Apólice \"1\"\r\n"), "Ap%C3%B3lice%20%221%22%0D%0A");
    }
}
