-- Who did it, by the account and not only by the name it shows: the provider
-- can give the same name to two accounts, or another one to the same account.
-- Empty for what was recorded before, and without authentication.
ALTER TABLE exceptions ADD COLUMN author_subject text NOT NULL DEFAULT '', ADD COLUMN revoked_by_subject text NOT NULL DEFAULT '';
ALTER TABLE fix_claims ADD COLUMN claimed_subject text NOT NULL DEFAULT '';
