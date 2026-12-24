-- Every sign-in belongs to a line, which begins with an invite or a token made
-- by hand; renewing one puts the next into the same line. Ending one ends the
-- line: the number of its first. (0 only while a first one is being added.)
ALTER TABLE tokens ADD COLUMN line INTEGER NOT NULL DEFAULT 0 CHECK (line >= 0);
-- The one it was made in place of: by renewing if of the same line, by hand
-- (`token rotate`) if not.
ALTER TABLE tokens ADD COLUMN after INTEGER REFERENCES tokens (id);
-- How long the first sign-in of the line was good for, in ms. None after it is
-- longer. 0 for an invite.
ALTER TABLE tokens ADD COLUMN life INTEGER NOT NULL DEFAULT 0 CHECK (life >= 0);
-- Those from before: which came from which was not kept.
UPDATE tokens SET line = id, life = CASE invite WHEN 1 THEN 0 ELSE expires - created END;
CREATE INDEX tokens_by_line ON tokens (line);
CREATE INDEX tokens_by_after ON tokens (after);
CREATE TRIGGER tokens_stay_in_line BEFORE UPDATE ON tokens
WHEN (old.line <> 0 AND new.line <> old.line)
  OR new.after IS NOT old.after OR new.life <> old.life
BEGIN
    SELECT raise(ABORT, 'a token stays in its line');
END;
