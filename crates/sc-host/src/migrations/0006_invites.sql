-- An invite is a token that can do one thing: be exchanged, once, for a real
-- one that a person's own computer chose.
ALTER TABLE tokens ADD COLUMN invite INTEGER NOT NULL DEFAULT 0 CHECK (invite IN (0, 1));
-- When the first of a row of renewed tokens was made; 0: this is the first.
ALTER TABLE tokens ADD COLUMN born INTEGER NOT NULL DEFAULT 0 CHECK (born >= 0);
CREATE TRIGGER tokens_stay_what_they_are BEFORE UPDATE ON tokens
WHEN new.invite <> old.invite OR new.born <> old.born
BEGIN
    SELECT raise(ABORT, 'a token cannot become another kind');
END;
