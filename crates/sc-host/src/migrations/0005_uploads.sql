-- Pushes that are coming in. The number names the directory their objects
-- wait in; it is never used again.
CREATE TABLE uploads (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    repository INTEGER NOT NULL REFERENCES repositories (id),
    account    INTEGER NOT NULL REFERENCES accounts (id),
    person     INTEGER NOT NULL REFERENCES accounts (id),
    -- The id the client's repository has, which an empty one here takes on.
    of         TEXT    NOT NULL CHECK (length(of) = 32),
    branch     TEXT    NOT NULL CHECK (length(branch) <= 300),
    tip        TEXT    NOT NULL CHECK (length(tip) = 64),
    hold       INTEGER NOT NULL,
    bytes      INTEGER NOT NULL CHECK (bytes >= 0),
    until      INTEGER NOT NULL,
    -- The same push again goes on with the same upload.
    UNIQUE (account, repository, branch, tip)
) STRICT;
CREATE INDEX uploads_by_end ON uploads (until);
