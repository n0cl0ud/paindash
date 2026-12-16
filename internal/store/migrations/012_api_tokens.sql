-- Tokens for scripts and agents. The token itself is shown once and never
-- stored: only its SHA-256 hash is.
CREATE TABLE api_tokens (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hash         bytea       NOT NULL UNIQUE,
    name         text        NOT NULL,
    owner        text        NOT NULL,
    mode         text        NOT NULL,                  -- PAINDASH_AUTH it was made with
    groups       text[]      NOT NULL DEFAULT '{}',     -- of the owner, then
    account      text        NOT NULL DEFAULT '',       -- local: fingerprint of the account
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz
);
CREATE INDEX api_tokens_owner ON api_tokens (owner);
