use std::{env, path::PathBuf};

use crate::van::crypto::{parse_key, EncryptionKey};

pub struct Config {
    pub database_url: String,
    pub admin_secret: String,
    pub admin_username: String,
    pub admin_password: String,
    pub admin_session_duration_secs: i64,
    pub session_duration_secs: i64,
    pub server_addr: String,
    pub restricted_images_dir: String,
    /// Without this key the /van area is switched off.
    pub van_encryption_key: Option<EncryptionKey>,
    pub van_files_dir: Option<PathBuf>,
    /// Shows the Fahrtenbuch and its driver list. Hidden unless set to true.
    pub van_fahrtenbuch: bool,
}

impl Config {
    pub fn from_env() -> Self {
        Self {
            database_url: env::var("DATABASE_URL").expect("DATABASE_URL must be set"),
            admin_secret: env::var("ADMIN_SECRET").expect("ADMIN_SECRET must be set"),
            admin_username: env::var("ADMIN_USERNAME").expect("ADMIN_USERNAME must be set"),
            admin_password: env::var("ADMIN_PASSWORD").expect("ADMIN_PASSWORD must be set"),
            admin_session_duration_secs: env::var("ADMIN_SESSION_DURATION_SECS")
                .unwrap_or_else(|_| "3600".to_string())
                .parse()
                .expect("ADMIN_SESSION_DURATION_SECS must be a number"),
            session_duration_secs: env::var("SESSION_DURATION_SECS")
                .unwrap_or_else(|_| "3600".to_string())
                .parse()
                .expect("SESSION_DURATION_SECS must be a number"),
            server_addr: env::var("SERVER_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:3000".to_string()),
            restricted_images_dir: env::var("RESTRICTED_IMAGES_DIR")
                .expect("RESTRICTED_IMAGES_DIR must be set"),
            van_encryption_key: env::var("VAN_ENCRYPTION_KEY").ok().filter(|k| !k.is_empty()).map(
                |k| parse_key(&k).expect("VAN_ENCRYPTION_KEY must be 64 hexadecimal characters"),
            ),
            van_files_dir: env::var("VAN_FILES_DIR").ok().filter(|d| !d.is_empty()).map(PathBuf::from),
            van_fahrtenbuch: env::var("VAN_FAHRTENBUCH").ok().filter(|v| !v.is_empty()).is_some_and(
                |v| v.parse().expect("VAN_FAHRTENBUCH must be true or false"),
            ),
        }
    }
}
