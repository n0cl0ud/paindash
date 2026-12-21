-- false: the advisory names its vulnerable functions and the Go binary has none
-- of them. symbols are then the ones of the advisory. Such a row counts nowhere.
ALTER TABLE findings ADD COLUMN linked boolean NOT NULL DEFAULT true;
