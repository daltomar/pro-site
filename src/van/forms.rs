use axum::{
    async_trait,
    body::Bytes,
    extract::{multipart::MultipartError, FromRequest, FromRequestParts, Multipart, Request},
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Form,
};
use chrono::{Datelike, NaiveDate, NaiveDateTime};
use std::{collections::HashMap, ops::Deref};

use super::{server_error, session::VanUser};
use crate::AppState;

/// A logged-in administrator. Everyone else gets 403 (or the login page).
pub struct AdminUser(pub VanUser);

#[async_trait]
impl FromRequestParts<AppState> for AdminUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let user = VanUser::from_request_parts(parts, state).await?;
        if !user.is_admin {
            return Err(forbidden());
        }
        Ok(AdminUser(user))
    }
}

/// A form sent by any logged-in user, with its form token already checked.
pub struct VanForm {
    pub user: VanUser,
    fields: HashMap<String, String>,
}

impl VanForm {
    /// The trimmed value of a field; empty if it was not sent.
    pub fn get(&self, name: &str) -> &str {
        self.raw(name).trim()
    }

    /// The value exactly as typed. For passwords, where spaces count.
    pub fn raw(&self, name: &str) -> &str {
        self.fields.get(name).map(String::as_str).unwrap_or_default()
    }
}

#[async_trait]
impl FromRequest<AppState> for VanForm {
    type Rejection = Response;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, Response> {
        let (mut parts, body) = request.into_parts();
        let user = VanUser::from_request_parts(&mut parts, state).await?;
        let Form(fields) =
            Form::<HashMap<String, String>>::from_request(Request::from_parts(parts, body), state)
                .await
                .map_err(IntoResponse::into_response)?;
        let form = VanForm { user, fields };
        if !form.user.accepts_form_token(form.get("form_token")) {
            return Err(forbidden());
        }
        Ok(form)
    }
}

/// A `VanForm` that only an administrator may send.
pub struct AdminForm(VanForm);

impl Deref for AdminForm {
    type Target = VanForm;

    fn deref(&self) -> &VanForm {
        &self.0
    }
}

#[async_trait]
impl FromRequest<AppState> for AdminForm {
    type Rejection = Response;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, Response> {
        let form = VanForm::from_request(request, state).await?;
        if !form.user.is_admin {
            return Err(forbidden());
        }
        Ok(AdminForm(form))
    }
}

pub enum UploadError {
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

impl From<sqlx::Error> for UploadError {
    fn from(e: sqlx::Error) -> Self {
        UploadError::Server(e.to_string())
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

impl IntoResponse for UploadError {
    fn into_response(self) -> Response {
        match self {
            UploadError::Invalid(message) => (StatusCode::BAD_REQUEST, message).into_response(),
            UploadError::Forbidden => forbidden(),
            UploadError::Server(e) => server_error("upload", e),
        }
    }
}

/// A form that may contain a file, with its form token already checked.
#[derive(Default)]
pub struct Upload {
    fields: HashMap<String, String>,
    file: Option<Bytes>,
}

impl Upload {
    pub async fn read(user: &VanUser, mut multipart: Multipart) -> Result<Self, UploadError> {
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
        let mut upload = Upload::default();
        while let Some(field) = multipart.next_field().await? {
            match field.name().map(str::to_string) {
                Some(name) if name == "file" => upload.file = Some(field.bytes().await?),
                Some(name) => drop(upload.fields.insert(name, field.text().await?)),
                None => {}
            }
        }
        Ok(upload)
    }

    /// The trimmed value of a field; empty if it was not sent.
    pub fn get(&self, name: &str) -> &str {
        self.fields.get(name).map(|v| v.trim()).unwrap_or_default()
    }

    /// Browsers send an empty file if none was chosen.
    pub fn file(&self) -> Option<&[u8]> {
        self.file.as_deref().filter(|bytes| !bytes.is_empty())
    }
}

pub fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, "Acesso negado").into_response()
}

/// Checks a required text field.
pub fn text<'a>(value: &'a str, name: &str, max_chars: usize) -> Result<&'a str, String> {
    match value.chars().count() {
        0 => Err(format!("Preencha o campo “{name}”.")),
        n if n > max_chars => Err(format!("“{name}”: no máximo {max_chars} caracteres.")),
        _ => Ok(value),
    }
}

/// Reads the value of an `<input type="date">`; `None` if it was left empty.
pub fn date(value: &str) -> Result<Option<NaiveDate>, String> {
    if value.is_empty() {
        return Ok(None);
    }
    NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .ok()
        .filter(|d| (1900..=2200).contains(&d.year()))
        .map(Some)
        .ok_or_else(|| "Data inválida.".to_string())
}

/// Reads the value of an `<input type="datetime-local">`; `None` if it was left empty.
pub fn date_time(value: &str) -> Result<Option<NaiveDateTime>, String> {
    if value.is_empty() {
        return Ok(None);
    }
    ["%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S"]
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(value, format).ok())
        .filter(|t| (1900..=2200).contains(&t.year()))
        .map(Some)
        .ok_or_else(|| "Data ou hora inválida.".to_string())
}
