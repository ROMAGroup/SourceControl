-- Agent runs that people start from another computer (docs/runs.md). The host
-- starts no program for one: a runner does, which signs in like everyone.
CREATE TABLE runners (
    account INTEGER PRIMARY KEY REFERENCES accounts (id)
) STRICT;
-- A runner has no rights of its own and starts nothing itself, whatever a bug
-- in our code asks for.
CREATE TRIGGER runners_get_nothing BEFORE INSERT ON grants
WHEN EXISTS (SELECT 1 FROM runners WHERE account = new.account)
BEGIN
    SELECT raise(ABORT, 'a runner has no permission of its own');
END;
CREATE TRIGGER runners_run_no_host BEFORE UPDATE OF host_admin ON accounts
WHEN new.host_admin <> 0 AND EXISTS (SELECT 1 FROM runners WHERE account = new.id)
BEGIN
    SELECT raise(ABORT, 'a runner cannot be a host admin');
END;
CREATE TRIGGER runners_have_no_agents BEFORE INSERT ON accounts
WHEN EXISTS (SELECT 1 FROM runners WHERE account = new.person)
BEGIN
    SELECT raise(ABORT, 'a runner has no agents of its own');
END;
CREATE TRIGGER runners_begin_with_nothing BEFORE INSERT ON runners
WHEN EXISTS (SELECT 1 FROM accounts WHERE id = new.account AND (kind <> 'person' OR host_admin <> 0))
  OR EXISTS (SELECT 1 FROM grants WHERE account = new.account)
BEGIN
    SELECT raise(ABORT, 'only a new account can become a runner');
END;
-- The repositories a runner works for; every one if none is named.
CREATE TABLE runner_places (
    account    INTEGER NOT NULL REFERENCES runners (account),
    repository INTEGER NOT NULL REFERENCES repositories (id),
    PRIMARY KEY (account, repository)
) STRICT, WITHOUT ROWID;

-- Who may start runs, where. Nobody at first.
CREATE TABLE run_starters (
    account    INTEGER NOT NULL REFERENCES accounts (id),
    repository INTEGER NOT NULL REFERENCES repositories (id),
    -- This many at once.
    most       INTEGER NOT NULL CHECK (most BETWEEN 1 AND 100),
    PRIMARY KEY (account, repository)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER runners_start_nothing BEFORE INSERT ON run_starters
WHEN EXISTS (SELECT 1 FROM runners WHERE account = new.account)
BEGIN
    SELECT raise(ABORT, 'a runner starts no runs');
END;

CREATE TABLE runs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    repository INTEGER NOT NULL REFERENCES repositories (id),
    -- Who started it, and with which sign-in, as a line: when somebody ends
    -- that one, `cut` says so. That it was renewed or ran out does not.
    account    INTEGER NOT NULL REFERENCES accounts (id),
    token      INTEGER NOT NULL,
    line       INTEGER NOT NULL,
    cut        INTEGER,
    -- Chosen by the client, so that asking again starts no second one.
    attempt    TEXT    NOT NULL CHECK (length(attempt) BETWEEN 1 AND 64),
    -- Its name in commits, and the only branch it can move.
    agent      TEXT    NOT NULL CHECK (length(agent) BETWEEN 1 AND 64),
    model      TEXT,
    branch     TEXT    NOT NULL,
    origin     TEXT    NOT NULL,
    minutes    INTEGER NOT NULL CHECK (minutes > 0),
    -- What was asked for, as JSON. Gone when the run is over.
    wish       TEXT,
    asked      INTEGER NOT NULL,
    runner     INTEGER REFERENCES runners (account),
    -- The runner's sign-in, as `line`.
    runner_line INTEGER,
    -- What is signed in with for this run alone (a hash): new each time the
    -- run is handed over.
    pass       BLOB    UNIQUE CHECK (length(pass) = 32),
    taken      INTEGER,
    -- When its time is up.
    until      INTEGER,
    facts      TEXT,
    -- Asked to end since then: its work may still come.
    closing    INTEGER,
    why        TEXT    CHECK (length(why) <= 500),
    -- Over since then: nothing of it is taken any more.
    over       INTEGER,
    -- How the runner says it ended, as JSON.
    end        TEXT,
    discard    INTEGER NOT NULL DEFAULT 0 CHECK (discard IN (0, 1)),
    UNIQUE (account, attempt),
    CHECK ((runner IS NULL) = (taken IS NULL)),
    CHECK ((runner IS NULL) = (until IS NULL)),
    CHECK ((runner IS NULL) = (runner_line IS NULL)),
    CHECK (over IS NULL OR (wish IS NULL AND pass IS NULL))
) STRICT;
CREATE INDEX runs_open ON runs (id) WHERE over IS NULL;
CREATE INDEX runs_by_account ON runs (account);
-- What decides about a run's rights never changes, and one that is over never
-- goes on.
CREATE TRIGGER runs_only_end BEFORE UPDATE ON runs
WHEN old.over IS NOT NULL
  OR new.repository <> old.repository OR new.account <> old.account
  OR new.token <> old.token OR new.line <> old.line OR new.agent <> old.agent
  OR (old.cut IS NOT NULL AND new.cut IS NULL)
  -- It has none for the moment in which its number is not known yet.
  OR (old.branch <> '' AND new.branch <> old.branch)
  OR (old.runner IS NOT NULL AND new.runner IS NOT old.runner)
  OR (old.until IS NOT NULL AND new.until > old.until)
BEGIN
    SELECT raise(ABORT, 'a run cannot get more than it had');
END;
