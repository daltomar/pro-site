-- Printed single-use codes for people without an authenticator app. While an
-- account has rows here, it logs in with these codes instead of the app's.
-- Used codes stay, so an empty list never falls back to the app.
CREATE TABLE van_printed_codes (
    user_id    UUID NOT NULL REFERENCES van_users(id) ON DELETE CASCADE,
    code_hash  BYTEA NOT NULL,     -- HMAC with VAN_ENCRYPTION_KEY, see printed_codes.rs
    used_at    TIMESTAMPTZ,        -- NULL: still valid
    PRIMARY KEY (user_id, code_hash)
);
