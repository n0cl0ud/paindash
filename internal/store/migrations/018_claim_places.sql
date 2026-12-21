-- One row per place of a claim (a container and the image it runs): two claims
-- are about the same work when they share a place, whatever else they say of
-- it. Two people who each see a part of what a pull request fixes no longer
-- replace the claim of the other.
ALTER TABLE fix_claims RENAME TO fix_claims_by_task;
CREATE TABLE fix_claims (
    env          text        NOT NULL,
    place        text        NOT NULL, -- cluster/namespace/kind/name/container@digest
    kind         text        NOT NULL,
    repo         text        NOT NULL,
    image        text        NOT NULL,
    claimed_by   text        NOT NULL,
    via          text        NOT NULL DEFAULT '', -- name of the API token
    pull_request text        NOT NULL DEFAULT '',
    claimed_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    PRIMARY KEY (env, place)
);
INSERT INTO fix_claims (env, place, kind, repo, image, claimed_by, via, pull_request, claimed_at, expires_at)
    SELECT DISTINCT ON (c.env, p.place) c.env, p.place, c.kind, c.repo, c.image, c.claimed_by, c.via, c.pull_request, c.claimed_at, c.expires_at
    FROM fix_claims_by_task c, unnest(c.places) AS p (place)
    ORDER BY c.env, p.place, c.claimed_at DESC;
DROP TABLE fix_claims_by_task;
CREATE INDEX fix_claims_by ON fix_claims (claimed_by);
