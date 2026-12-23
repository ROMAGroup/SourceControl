-- Who may use the host, and for what. Names and meanings: About's org-model.
CREATE TABLE accounts (
    id         INTEGER PRIMARY KEY,
    kind       TEXT    NOT NULL CHECK (kind IN ('person', 'agent')),
    -- A person's GitHub login, or what an agent is called.
    name       TEXT    NOT NULL UNIQUE COLLATE NOCASE CHECK (length(name) BETWEEN 1 AND 64),
    -- For an agent: the person who started it, and the model it runs.
    person     INTEGER REFERENCES accounts (id),
    model      TEXT,
    active     INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    host_admin INTEGER NOT NULL DEFAULT 0 CHECK (host_admin IN (0, 1)),
    max_bytes  INTEGER NOT NULL CHECK (max_bytes >= 0),
    used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    created    INTEGER NOT NULL,
    CHECK ((kind = 'agent') = (person IS NOT NULL)),
    CHECK ((kind = 'agent') = (model IS NOT NULL)),
    CHECK (kind = 'person' OR host_admin = 0)
) STRICT;

CREATE TABLE repositories (
    -- Also the name of its directory: no name from outside becomes a path.
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL UNIQUE COLLATE NOCASE CHECK (length(name) BETWEEN 1 AND 64),
    max_bytes  INTEGER NOT NULL CHECK (max_bytes >= 0),
    used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    created    INTEGER NOT NULL
) STRICT;

-- One permission each; a later one contains the ones before it.
CREATE TABLE grants (
    account    INTEGER NOT NULL REFERENCES accounts (id),
    repository INTEGER NOT NULL REFERENCES repositories (id),
    permission TEXT    NOT NULL CHECK (permission IN ('repositories.read', 'repositories.push', 'repositories.admin')),
    PRIMARY KEY (account, repository)
) STRICT, WITHOUT ROWID;

CREATE TABLE tokens (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    account   INTEGER NOT NULL REFERENCES accounts (id),
    -- BLAKE3 of the token. The token itself is shown once and kept nowhere.
    hash      BLOB    NOT NULL UNIQUE CHECK (length(hash) = 32),
    label     TEXT    NOT NULL CHECK (length(label) <= 64),
    -- 1: may do only what token_limits names, never more than its account.
    limited   INTEGER NOT NULL CHECK (limited IN (0, 1)),
    created   INTEGER NOT NULL,
    expires   INTEGER NOT NULL CHECK (expires > created),
    revoked   INTEGER,
    last_used INTEGER
) STRICT;
CREATE INDEX tokens_by_account ON tokens (account);

CREATE TABLE token_limits (
    token      INTEGER NOT NULL REFERENCES tokens (id),
    repository INTEGER NOT NULL REFERENCES repositories (id),
    permission TEXT    NOT NULL CHECK (permission IN ('repositories.read', 'repositories.push', 'repositories.admin')),
    PRIMARY KEY (token, repository)
) STRICT, WITHOUT ROWID;

-- Room promised to an upload that is still coming in.
CREATE TABLE holds (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    repository INTEGER NOT NULL REFERENCES repositories (id),
    person     INTEGER NOT NULL REFERENCES accounts (id),
    bytes      INTEGER NOT NULL CHECK (bytes >= 0),
    until      INTEGER NOT NULL
) STRICT;
CREATE INDEX holds_by_repository ON holds (repository);
CREATE INDEX holds_by_person ON holds (person);
CREATE INDEX holds_by_end ON holds (until);

-- What was done here and by whom. Each line holds the hash of the one before
-- it, so none can be changed, removed or moved without breaking the chain.
CREATE TABLE record (
    seq        INTEGER PRIMARY KEY,
    at         INTEGER NOT NULL,
    what       TEXT    NOT NULL CHECK (length(what) BETWEEN 1 AND 40),
    who        TEXT    NOT NULL CHECK (length(who) <= 200),
    token      INTEGER,
    repository TEXT    CHECK (length(repository) <= 64),
    address    TEXT    CHECK (length(address) <= 64),
    result     TEXT    NOT NULL CHECK (result IN ('started', 'done', 'refused', 'failed', 'cut off')),
    -- The line this one ends, for an act that was written before it began.
    ends       INTEGER,
    times      INTEGER NOT NULL DEFAULT 1 CHECK (times >= 1),
    note       TEXT    CHECK (length(note) <= 200),
    prev       BLOB    NOT NULL CHECK (length(prev) = 32),
    hash       BLOB    NOT NULL CHECK (length(hash) = 32)
) STRICT;
CREATE UNIQUE INDEX record_ends ON record (ends) WHERE ends IS NOT NULL;
CREATE INDEX record_started ON record (seq) WHERE result = 'started';
-- The last line written, so that lines missing at the end are noticed too.
CREATE TABLE record_tip (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    seq  INTEGER NOT NULL,
    hash BLOB    NOT NULL
) STRICT;
CREATE TRIGGER record_grows AFTER INSERT ON record BEGIN
    INSERT INTO record_tip (id, seq, hash) VALUES (1, new.seq, new.hash)
        ON CONFLICT (id) DO UPDATE SET seq = excluded.seq, hash = excluded.hash;
END;
CREATE TRIGGER record_no_update BEFORE UPDATE ON record BEGIN
    SELECT raise(ABORT, 'the record only grows');
END;
CREATE TRIGGER record_no_delete BEFORE DELETE ON record BEGIN
    SELECT raise(ABORT, 'the record only grows');
END;
-- A token only ever loses: it cannot be un-revoked, made to last longer or
-- given another secret or owner, whatever a bug in our code asks for.
CREATE TRIGGER tokens_only_lose BEFORE UPDATE ON tokens
WHEN (old.revoked IS NOT NULL AND new.revoked IS NOT old.revoked)
  OR new.expires > old.expires OR new.hash <> old.hash
  OR new.account <> old.account OR new.limited < old.limited
BEGIN
    SELECT raise(ABORT, 'a token cannot get more than it had');
END;
