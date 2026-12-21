-- When the history facts of this paindash begin: the same date for every
-- reader, whatever they read. The history of a part of an environment is
-- recounted from it, and not from the first fact of somebody else.
INSERT INTO state (key, value, updated_at)
    SELECT 'history_facts_since',
        to_char(coalesce((SELECT min(since) FROM history_facts), now()) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
        now()
    ON CONFLICT (key) DO NOTHING;
