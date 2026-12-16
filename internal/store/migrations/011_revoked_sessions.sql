-- Sessions signed out before their expiry. The rest of a session is in its
-- sealed cookie; its id alone gives access to nothing.
CREATE TABLE revoked_sessions (
    id         text        PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
