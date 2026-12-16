-- Exceptions can stop at a container of a workload, and at a version: the
-- finding is back once a newer one runs.
ALTER TABLE exceptions
    ADD COLUMN container   text NOT NULL DEFAULT '', -- '' = any container
    ADD COLUMN max_version text NOT NULL DEFAULT ''; -- '' = any version
