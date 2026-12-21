-- What an exception is for, on the events about it: who may read an event is
-- told by what it is about, not by its title. NULL for the other events, and
-- for the ones recorded before.
ALTER TABLE events ADD COLUMN scope jsonb;
