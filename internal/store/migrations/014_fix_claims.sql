-- Who works on a fix task: one claim per pull request to make. It stops by
-- itself when it expires, or when the images it was made for no longer run.
CREATE TABLE fix_claims (
    env          text        NOT NULL,
    kind         text        NOT NULL,
    repo         text        NOT NULL,
    image        text        NOT NULL,
    places       text[]      NOT NULL, -- cluster/namespace/kind/name/container@digest
    claimed_by   text        NOT NULL,
    via          text        NOT NULL DEFAULT '', -- name of the API token
    pull_request text        NOT NULL DEFAULT '',
    claimed_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (env, kind, repo, image)
);
ALTER TABLE api_tokens ADD COLUMN claims boolean NOT NULL DEFAULT false; -- may claim fix tasks
