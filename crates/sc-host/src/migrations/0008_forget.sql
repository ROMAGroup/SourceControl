-- Sign-ins that are over are removed after a while (`accounts::tidy`). Only
-- those: whatever a bug in our code asks for, one that works must be ended
-- first, where the record sees it.
CREATE TRIGGER tokens_end_first BEFORE DELETE ON tokens
WHEN old.revoked IS NULL
BEGIN
    SELECT raise(ABORT, 'a token that was not ended cannot be removed');
END;
-- What was made in place of a removed one no longer names it. While that one
-- is there, nothing lets go of it: it says who was replaced by whom.
CREATE TRIGGER tokens_let_go AFTER DELETE ON tokens BEGIN
    UPDATE tokens SET after = NULL WHERE after = old.id;
END;
DROP TRIGGER tokens_stay_in_line;
CREATE TRIGGER tokens_stay_in_line BEFORE UPDATE ON tokens
WHEN (old.line <> 0 AND new.line <> old.line) OR new.life <> old.life
  OR (new.after IS NOT old.after
      AND (new.after IS NOT NULL OR EXISTS (SELECT 1 FROM tokens WHERE id = old.after)))
BEGIN
    SELECT raise(ABORT, 'a token stays in its line');
END;
-- A person's agents, for the list of their sign-ins.
CREATE INDEX accounts_by_person ON accounts (person) WHERE person IS NOT NULL;
