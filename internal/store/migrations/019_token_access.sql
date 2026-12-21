-- What an API token is limited to: a role (claims was the role fixer) and,
-- when its owner named some, the envs, clusters, namespaces and workloads.
ALTER TABLE api_tokens ADD COLUMN role text NOT NULL DEFAULT 'reader', ADD COLUMN scope jsonb;
UPDATE api_tokens SET role = 'fixer' WHERE claims;

-- What was last read of the groups of each user, and when: a token has the
-- groups that its owner has now, not the ones of the day it was made, and
-- sleeps when nobody read them for too long. Local accounts are not here: the
-- accounts file tells their groups at each use.
CREATE TABLE principals (
    subject text        PRIMARY KEY,
    groups  text[]      NOT NULL DEFAULT '{}',
    seen_at timestamptz NOT NULL
);
-- The owners of the tokens of before: as if their groups were read just now.
INSERT INTO principals (subject, groups, seen_at)
    SELECT DISTINCT ON (subject) subject, groups, now() FROM api_tokens
    WHERE mode <> 'local' AND subject <> '' ORDER BY subject, created_at DESC;
ALTER TABLE api_tokens DROP COLUMN claims, DROP COLUMN groups;
