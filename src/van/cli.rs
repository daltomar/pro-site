//! `restricted-site van-user ...`

use qrcode::{render::unicode, EcLevel, QrCode};
use sqlx::PgPool;

use super::{
    accounts::{self, Result},
    crypto::{EncryptionKey, SECRET_LEN},
};

const COLUMNS: usize = 4;

const USAGE: &str = "Usage: restricted-site van-user <command>

  add <username> <admin|driver>   Create an account
  reset-password <username>       New password; ends open sessions
  reset-code <username>           New phone code; ends open sessions
  print-codes <username>          New list of single-use codes to print, instead of
                                  the app; ends open sessions
  block <username>                Refuse logins; ends open sessions
  unblock <username>              Allow logins again
  list                            Show all accounts";

pub async fn run(pool: &PgPool, key: Option<&EncryptionKey>, args: &[String]) -> Result<()> {
    let key = key.ok_or("VAN_ENCRYPTION_KEY is not set")?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["add", username, role] => {
            let account = accounts::create(pool, key, username, role).await?;
            println!("Account '{username}' ({role}) created.\n");
            print_password(&account.password);
            print_code(username, &account.secret)?;
        }
        ["reset-password", username] => {
            print_password(&accounts::reset_password(pool, username).await?);
        }
        ["reset-code", username] => {
            print_code(username, &accounts::reset_code(pool, key, username).await?)?;
        }
        ["print-codes", username] => {
            print_list(username, &accounts::print_codes(pool, key, username).await?);
        }
        ["block", username] => {
            accounts::set_active(pool, username, false).await?;
            println!("'{username}' is blocked and logged out.");
        }
        ["unblock", username] => {
            accounts::set_active(pool, username, true).await?;
            println!("'{username}' can log in again.");
        }
        ["list"] => {
            for account in accounts::list(pool).await? {
                let state = if account.active { "active" } else { "BLOCKED" };
                let method = match account.codes_left {
                    Some(left) => format!("printed codes, {left} left"),
                    None => "app".into(),
                };
                println!("{:<32} {:<7} {state:<8} {method}", account.username, account.role);
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

/// The part to print is in Portuguese, like the pages.
fn print_list(username: &str, codes: &[String]) {
    println!("'{username}' now logs in with these codes instead of the app. Older lists are void.");
    println!("Shown only once. Print the part between the lines:\n");
    println!("{}", "-".repeat(72));
    println!("Van - códigos de acesso de {username}\n");
    println!("Use um código novo em cada login e risque-o depois.");
    println!("Guarde esta folha separada da senha.\n");
    // Numbered from top to bottom.
    let rows = codes.len().div_ceil(COLUMNS);
    for row in 0..rows {
        let line: Vec<String> = (row..codes.len())
            .step_by(rows)
            .map(|i| format!("{:>2}) {} {}", i + 1, &codes[i][..4], &codes[i][4..]))
            .collect();
        println!("{}\n", line.join("     "));
    }
    println!("{}\n", "-".repeat(72));
    println!("Clear the terminal afterwards.");
}

fn print_password(password: &str) {
    println!("Password (shown only once): {password}\n");
}

fn print_code(username: &str, secret: &[u8; SECRET_LEN]) -> Result<()> {
    let secret = data_encoding::BASE32_NOPAD.encode(secret);
    let uri = format!("otpauth://totp/Van:{username}?secret={secret}&issuer=Van");
    let qr = QrCode::with_error_correction_level(&uri, EcLevel::L)?
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .build();
    println!("Scan with an authenticator app (shown only once):\n\n{qr}\n");
    println!("Or type this key into the app: {secret}\n");
    println!("Clear the terminal afterwards.");
    Ok(())
}
