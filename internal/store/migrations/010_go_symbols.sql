-- The functions of the advisory that a Go binary links, public APIs first
-- ('{}': unknown, the module is matched by its version alone).
ALTER TABLE findings ADD COLUMN symbols text[] NOT NULL DEFAULT '{}';

-- scan.SBOMVersion when the stored SBOM was made: the ones that lack what the
-- matching now uses are made again, once.
ALTER TABLE images ADD COLUMN sbom_version integer NOT NULL DEFAULT 1;
