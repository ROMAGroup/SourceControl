-- What a finished request answered, so that the same request sent again
-- (its answer was lost) gets that answer and is not done twice.
CREATE TABLE answers (
    scope       TEXT    NOT NULL,
    request     BLOB    NOT NULL CHECK (length(request) BETWEEN 8 AND 64),
    fingerprint BLOB    NOT NULL CHECK (length(fingerprint) = 32),
    answer      TEXT    NOT NULL CHECK (length(answer) <= 16384),
    at          INTEGER NOT NULL,
    PRIMARY KEY (scope, request)
) STRICT, WITHOUT ROWID;
CREATE INDEX answers_by_age ON answers (at);
CREATE INDEX answers_by_scope_age ON answers (scope, at);

-- How many of them each scope has, kept by the triggers: counting thousands
-- of rows on every write would cost more than the write.
CREATE TABLE answer_counts (
    scope TEXT    NOT NULL PRIMARY KEY,
    n     INTEGER NOT NULL CHECK (n >= 0)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER answers_added AFTER INSERT ON answers BEGIN
    INSERT INTO answer_counts (scope, n) VALUES (new.scope, 1)
        ON CONFLICT (scope) DO UPDATE SET n = n + 1;
END;
CREATE TRIGGER answers_removed AFTER DELETE ON answers BEGIN
    UPDATE answer_counts SET n = n - 1 WHERE scope = old.scope;
    DELETE FROM answer_counts WHERE scope = old.scope AND n = 0;
END;

-- The latest time this database has seen (ms since 1970), so that a clock set
-- back over a restart does not make an expired token work again.
CREATE TABLE clock (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    seen INTEGER NOT NULL
) STRICT;
