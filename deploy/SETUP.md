# Server Setup Guide

Complete setup instructions for a fresh Ubuntu 22.04/24.04 server.

---

## 1. Install PostgreSQL

```bash
sudo apt update
sudo apt install -y postgresql postgresql-contrib
sudo systemctl enable --now postgresql
```

Verify it is running:
```bash
sudo systemctl status postgresql
```

---

## 2. Create the database and user

```bash
sudo -u postgres psql <<'SQL'
CREATE USER restricted_site WITH PASSWORD 'choose-a-strong-password-here';
CREATE DATABASE restricted_site OWNER restricted_site;
\q
SQL
```

Test the connection:
```bash
psql "postgres://restricted_site:choose-a-strong-password-here@localhost:5432/restricted_site" -c '\l'
```

---

## 3. Install Rust (on the server, for building)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup update stable
```

Or cross-compile on your development machine and copy the binary. Cross-compilation is recommended for production.

---

## 4. Install sqlx-cli (to run migrations)

```bash
cargo install sqlx-cli --no-default-features --features rustls,postgres
```

---

## 5. Clone or copy the project

```bash
git clone <your-repo> /opt/restricted-site-src
cd /opt/restricted-site-src
```

---

## 6. Configure the environment

```bash
cp .env.example .env
nano .env
```

Fill in all values:

```
DATABASE_URL=postgres://restricted_site:your-password@localhost:5432/restricted_site
ADMIN_SECRET=generate-with: openssl rand -hex 32
ADMIN_USERNAME=choose-an-admin-username
ADMIN_PASSWORD=choose-a-strong-admin-password
ADMIN_SESSION_DURATION_SECS=3600
SESSION_DURATION_SECS=3600
SERVER_ADDR=127.0.0.1:3000
RESTRICTED_IMAGES_DIR=/opt/restricted-site-images
RUST_LOG=info
```

`ADMIN_SECRET`, `ADMIN_USERNAME`, `ADMIN_PASSWORD` and `RESTRICTED_IMAGES_DIR` have
no defaults: the service will not start without them.

Generate a strong admin secret:
```bash
openssl rand -hex 32
```

Create the images directory. Keep it outside the project directory so that private
images never end up in git:
```bash
sudo mkdir -p /opt/restricted-site-images
sudo chown www-data:www-data /opt/restricted-site-images
```

---

## 7. Run database migrations

```bash
DATABASE_URL="postgres://restricted_site:your-password@localhost:5432/restricted_site" \
  sqlx migrate run
```

---

## 8. Build the binary

```bash
cargo build --release
```

---

## 9. Deploy the binary and static files

```bash
sudo mkdir -p /opt/restricted-site
sudo cp target/release/restricted-site /opt/restricted-site/
sudo cp -r static /opt/restricted-site/
sudo cp .env /opt/restricted-site/.env
sudo chmod 600 /opt/restricted-site/.env
sudo chown -R www-data:www-data /opt/restricted-site
```

---

## 10. Install the systemd service

```bash
sudo cp deploy/systemd.service /etc/systemd/system/restricted-site.service
sudo systemctl daemon-reload
sudo systemctl enable --now restricted-site
sudo systemctl status restricted-site
```

Check logs:
```bash
sudo journalctl -u restricted-site -f
```

---

## 11. Install NGINX

```bash
sudo apt install -y nginx
```

---

## 12. Obtain a TLS certificate (Let's Encrypt)

```bash
sudo apt install -y certbot python3-certbot-nginx
sudo certbot --nginx -d yourdomain.com
```

---

## 13. Configure NGINX

```bash
sudo cp deploy/nginx.conf /etc/nginx/sites-available/restricted-site
# Edit the file and replace yourdomain.com with your actual domain
sudo nano /etc/nginx/sites-available/restricted-site

sudo ln -s /etc/nginx/sites-available/restricted-site /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

---

## 14. Verify the deployment

### Issue credentials
```bash
curl -X POST https://yourdomain.com/admin/issue \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET"
```

### List users
```bash
curl https://yourdomain.com/admin/users \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET"
```

### Revoke a user

This also ends any session the user has open.

```bash
curl -X POST https://yourdomain.com/admin/revoke \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"username": "example-user"}'
```

### Reset a user
```bash
curl -X POST https://yourdomain.com/admin/reset \
  -H "Authorization: Bearer YOUR_ADMIN_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"username": "example-user"}'
```

---

## The /van area

`/van` has its own accounts, managed only on the server. It is switched off until
`VAN_ENCRYPTION_KEY` is set in `.env`:

```bash
openssl rand -hex 32
```

The key protects the secrets behind the phone codes. Keep a copy somewhere safe and
separate from the database backups. If it is lost, every account needs `reset-code` or `print-codes`.

Uploaded documents are stored in `VAN_FILES_DIR`. Create the directory outside the
project and set it in `.env` (`VAN_FILES_DIR=/opt/van-files`):
```bash
sudo mkdir -p /opt/van-files
sudo chown www-data:www-data /opt/van-files
sudo chmod 700 /opt/van-files
```
If the systemd unit uses `ProtectSystem=strict`, it also needs
`ReadWritePaths=/opt/van-files`. NGINX needs the `/van/(documentos|financas)` block from
`deploy/nginx.conf`. Include the directory in the backups, together with the database.

The Fahrtenbuch and its driver list are hidden by default. To show them, set
`VAN_FAHRTENBUCH=true` in `.env` and restart the service. Hiding them again keeps all
trips in the database.

Run the account commands from the directory that contains `.env`, as the service user:
```bash
cd /opt/restricted-site
sudo -u www-data ./restricted-site van-user add <username> admin
sudo -u www-data ./restricted-site van-user add <username> driver
sudo -u www-data ./restricted-site van-user reset-password <username>
sudo -u www-data ./restricted-site van-user reset-code <username>
sudo -u www-data ./restricted-site van-user print-codes <username>
sudo -u www-data ./restricted-site van-user block <username>
sudo -u www-data ./restricted-site van-user unblock <username>
sudo -u www-data ./restricted-site van-user list
```

`add` prints a password and a QR code for an authenticator app, once. The server clock
must be correct (`timedatectl`), because the codes depend on the time.

For someone without an authenticator app, `print-codes` prints a list of 50 single-use
codes. The account then logs in with the list instead of the app. Run it again when the
list runs out or is lost: the old one stops working. `reset-code` returns to the app.

Users can change their own password under "Alterar senha", but do not have to. A forgotten
password still needs `reset-password`.

Logins and account changes are recorded in the `van_log` table.

---

## Updating the binary

```bash
# Rebuild
cargo build --release

# Stop service, replace binary, restart
sudo systemctl stop restricted-site
sudo cp target/release/restricted-site /opt/restricted-site/
sudo systemctl start restricted-site
```

If there are new migrations:
```bash
DATABASE_URL="..." sqlx migrate run
```
before restarting the service. The server also runs migrations automatically on startup.

---

## Firewall (ufw)

```bash
sudo ufw allow ssh
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```
