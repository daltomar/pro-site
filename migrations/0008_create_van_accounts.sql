-- Accounts and sessions for /van. Deliberately independent of users,
-- sessions and admin_sessions: no login is valid in more than one area.
CREATE TABLE van_users (
    id              UUID PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    role            TEXT NOT NULL CHECK (role IN ('admin', 'driver')),
    password_hash   TEXT NOT NULL,
    totp_secret     BYTEA NOT NULL,              -- encrypted with VAN_ENCRYPTION_KEY
    totp_last_step  BIGINT NOT NULL DEFAULT 0,   -- codes up to this time step are used up
    failed_codes    INTEGER NOT NULL DEFAULT 0,
    blocked_until   TIMESTAMPTZ,
    active          BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE van_sessions (
    token_hash    TEXT PRIMARY KEY,
    user_id       UUID NOT NULL REFERENCES van_users(id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE van_log (
    id          BIGSERIAL PRIMARY KEY,
    logged_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    username    TEXT,                            -- NULL when no such account exists
    ip_address  TEXT,
    event       TEXT NOT NULL
);
