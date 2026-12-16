-- What a match says for its own package: distributions rate the same CVE
-- differently, and fix it in versions of their own. Empty until the image is
-- matched by a release that records them.
ALTER TABLE findings
    ADD COLUMN severity   text NOT NULL DEFAULT '',
    ADD COLUMN fix_state  text NOT NULL DEFAULT '', -- fixed|not-fixed|wont-fix|unknown
    ADD COLUMN fix_target text NOT NULL DEFAULT '', -- lowest fix above the installed version
    ADD COLUMN url        text NOT NULL DEFAULT ''; -- advisory matched

-- Who scored the CVE, and the vulnerability DB the row comes from: every image
-- matched against that DB writes the row, the best-placed scorer stays.
ALTER TABLE vulns
    ADD COLUMN cvss_source text NOT NULL DEFAULT '', -- assigner|nvd|advisory|enrichment
    ADD COLUMN cvss_scorer text NOT NULL DEFAULT '',
    ADD COLUMN db_built_at timestamptz;
