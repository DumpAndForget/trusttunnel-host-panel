-- +goose Up
-- Columns ending in _enc: XChaCha20-Poly1305 ciphertext. Plaintext only for
-- query/order columns (uuid, timestamps, role, revoked).

CREATE TABLE users (
    id                UUID PRIMARY KEY,
    role              TEXT NOT NULL CHECK (role IN ('admin','user')),
    -- HMAC(K_idx, phrase) for O(1) login lookup
    lookup_bi         BYTEA NOT NULL UNIQUE,
    verifier_enc      BYTEA NOT NULL,
    label_enc         BYTEA,
    tt_username_enc   BYTEA NOT NULL,
    tt_password_enc   BYTEA NOT NULL,
    random_prefix_enc BYTEA,
    revoked           BOOLEAN NOT NULL DEFAULT false,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at      TIMESTAMPTZ,
    phrase_version    INT NOT NULL DEFAULT 1
);

-- Fast paths for the two list/reconcile queries.
CREATE INDEX users_active_idx ON users (revoked) WHERE revoked = false;
CREATE INDEX users_role_idx ON users (role);

CREATE TABLE sessions (
    id         UUID PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- HMAC(K_sess, cookie) — MAC only, never the cookie
    token_mac  BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    ip_enc     BYTEA
);

CREATE INDEX sessions_user_idx ON sessions (user_id);
CREATE INDEX sessions_expiry_idx ON sessions (expires_at);

-- Allow/deny CIDR rules. position is evaluation order.
CREATE TABLE ip_rules (
    id         UUID PRIMARY KEY,
    cidr_enc   BYTEA NOT NULL,
    action     TEXT NOT NULL CHECK (action IN ('allow','deny')),
    position   INT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX ip_rules_position_idx ON ip_rules (position);

-- Panel settings key/value store
CREATE TABLE settings (
    key       TEXT PRIMARY KEY,
    value_enc BYTEA NOT NULL
);

-- Reconciler state. hosts_hash (SIGHUP-only), core_hash (restart-required).
CREATE TABLE config_state (
    id                INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    generation        BIGINT NOT NULL DEFAULT 0,
    applied_hosts_hash BYTEA,
    applied_core_hash  BYTEA,
    applied_at        TIMESTAMPTZ
);
INSERT INTO config_state (id) VALUES (1);

CREATE TABLE audit_log (
    id         UUID PRIMARY KEY,
    at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_id   UUID,
    action     TEXT NOT NULL,
    detail_enc BYTEA
);

CREATE INDEX audit_log_at_idx ON audit_log (at DESC);

-- Verify salt correctness on startup. Mismatch means wrong salt.
CREATE TABLE key_check (
    id    INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    value BYTEA NOT NULL
);

-- +goose Down
DROP TABLE IF EXISTS key_check;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS config_state;
DROP TABLE IF EXISTS settings;
DROP TABLE IF EXISTS ip_rules;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS users;
