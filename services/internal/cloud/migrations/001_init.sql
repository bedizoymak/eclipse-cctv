-- Eclipse Cloud schema v1.
-- Holds NO camera credentials, NO media, NO private keys. Tokens are stored as SHA-256 hashes.

CREATE TABLE accounts (
    id          uuid PRIMARY KEY,
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id            uuid PRIMARY KEY,
    account_id    uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    email         text NOT NULL UNIQUE CHECK (length(email) BETWEEN 3 AND 254),
    display_name  text NOT NULL DEFAULT '' CHECK (length(display_name) <= 100),
    role          text NOT NULL CHECK (role IN ('owner', 'member')),
    webauthn_id   bytea NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- WebAuthn credentials (public keys only).
CREATE TABLE credentials (
    id            bytea PRIMARY KEY,
    user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    data          jsonb NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz
);

CREATE TABLE sessions (
    token_hash   bytea PRIMARY KEY,
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id    text,
    kind         text NOT NULL CHECK (kind IN ('passkey', 'device')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked      boolean NOT NULL DEFAULT false
);
CREATE INDEX sessions_user ON sessions(user_id);

-- One-time tokens: bootstrap (first account), invite (join account), enroll (gateway), link (device).
CREATE TABLE one_time_tokens (
    token_hash   bytea PRIMARY KEY,
    purpose      text NOT NULL CHECK (purpose IN ('bootstrap', 'invite', 'enroll', 'link')),
    account_id   uuid REFERENCES accounts(id) ON DELETE CASCADE,
    user_id      uuid REFERENCES users(id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz,
    used_by      text
);

-- Client devices (browser / phone / TV). Public keys only; IDs are self-certifying.
CREATE TABLE devices (
    id          text PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    spki        bytea NOT NULL,
    name        text NOT NULL CHECK (length(name) <= 64),
    kind        text NOT NULL CHECK (kind IN ('browser', 'mobile', 'tv', 'probe')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    last_seen   timestamptz
);

CREATE TABLE gateways (
    id          text PRIMARY KEY,
    account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    spki        bytea NOT NULL,
    name        text NOT NULL DEFAULT '',
    version     text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz
);

-- Tamper-evident audit log: each row hashes the previous row's hash.
CREATE TABLE audit_log (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    account_id  uuid,
    actor       text NOT NULL,
    action      text NOT NULL,
    target      text NOT NULL DEFAULT '',
    detail      text NOT NULL DEFAULT '',
    ip          text NOT NULL DEFAULT '',
    prev_hash   bytea NOT NULL,
    hash        bytea NOT NULL
);
CREATE INDEX audit_account ON audit_log(account_id, id DESC);
