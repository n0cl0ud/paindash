-- What each image contains, from its SBOM, to look a package up among what
-- runs. Filled after each scan, and once from the stored SBOMs.
CREATE TABLE packages (
    digest    text NOT NULL REFERENCES images (digest) ON DELETE CASCADE,
    name      text NOT NULL,
    version   text NOT NULL,
    type      text NOT NULL,
    locations text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX packages_digest ON packages (digest);
CREATE INDEX packages_name ON packages (lower(name));

-- The rules that listed them (scan.PackagesVersion). 0: not listed yet.
ALTER TABLE images ADD COLUMN packages_version int NOT NULL DEFAULT 0;
-- It declares more than what is listed.
ALTER TABLE images ADD COLUMN packages_partial boolean NOT NULL DEFAULT false;

-- Announced once, some time before it expires.
ALTER TABLE exceptions ADD COLUMN expiring_notified boolean NOT NULL DEFAULT false;
