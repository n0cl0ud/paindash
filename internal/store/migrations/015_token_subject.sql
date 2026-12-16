-- Who a token belongs to, as the authentication knows them: names can be
-- chosen, or given to somebody else. Nothing tells who the existing tokens of the
-- other modes belong to: their owner could not see nor revoke them anymore.
ALTER TABLE api_tokens ADD COLUMN subject text NOT NULL DEFAULT '';
UPDATE api_tokens SET subject = 'local|' || lower(owner) WHERE mode = 'local';
DELETE FROM api_tokens WHERE mode <> 'local';
DROP INDEX api_tokens_owner;
CREATE INDEX api_tokens_subject ON api_tokens (subject);
