-- Work the host does after it has answered, or that takes a while.
CREATE TABLE jobs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Chosen by whoever asks: the same key again is the same job.
    key        TEXT    NOT NULL UNIQUE CHECK (length(key) BETWEEN 1 AND 200),
    kind       TEXT    NOT NULL CHECK (length(kind) BETWEEN 1 AND 40),
    -- The repository's number, 0 for the host's own work.
    lane       INTEGER NOT NULL CHECK (lane >= 0),
    person     INTEGER REFERENCES accounts (id),
    -- 1: changes its repository, so no other such job runs beside it.
    writes     INTEGER NOT NULL CHECK (writes IN (0, 1)),
    payload    TEXT    NOT NULL CHECK (length(payload) <= 16384),
    state      TEXT    NOT NULL CHECK (state IN ('waiting', 'running', 'done', 'dead', 'cancelled')),
    -- When it was asked for, plus a delay for less urgent work. The smallest
    -- goes first, so urgent work passes others only by that much.
    rank       INTEGER NOT NULL,
    tries      INTEGER NOT NULL DEFAULT 0 CHECK (tries >= 0),
    max_tries  INTEGER NOT NULL CHECK (max_tries >= 1),
    not_before INTEGER NOT NULL DEFAULT 0,
    deadline   INTEGER,
    holder     BLOB,
    lease      INTEGER,
    stop       INTEGER NOT NULL DEFAULT 0 CHECK (stop IN (0, 1)),
    created    INTEGER NOT NULL,
    ended      INTEGER,
    reason     TEXT    CHECK (length(reason) <= 500),
    answer     TEXT    CHECK (length(answer) <= 16384),
    CHECK ((state = 'running') = (holder IS NOT NULL)),
    CHECK ((state = 'running') = (lease IS NOT NULL)),
    CHECK ((state IN ('waiting', 'running')) = (ended IS NULL))
) STRICT;
CREATE INDEX jobs_next ON jobs (lane, rank, id) WHERE state = 'waiting';
CREATE INDEX jobs_running ON jobs (lease) WHERE state = 'running';
CREATE INDEX jobs_due ON jobs (deadline) WHERE state = 'waiting' AND deadline IS NOT NULL;
CREATE INDEX jobs_ended ON jobs (state, ended) WHERE ended IS NOT NULL;
CREATE INDEX jobs_person ON jobs (person) WHERE ended IS NULL;
-- The rule itself, not only code that keeps it.
CREATE UNIQUE INDEX jobs_one_writer ON jobs (lane) WHERE state = 'running' AND writes = 1 AND lane > 0;

-- Whose turn it is: the lane with the smallest number goes next. `live` jobs
-- are waiting or running, `busy` ones running; the triggers count them.
CREATE TABLE lanes (
    lane INTEGER PRIMARY KEY,
    turn INTEGER NOT NULL DEFAULT 0,
    live INTEGER NOT NULL DEFAULT 0 CHECK (live >= 0),
    busy INTEGER NOT NULL DEFAULT 0 CHECK (busy >= 0)
) STRICT;
CREATE TRIGGER jobs_added AFTER INSERT ON jobs BEGIN
    INSERT INTO lanes (lane) VALUES (new.lane) ON CONFLICT (lane) DO NOTHING;
    UPDATE lanes SET live = live + (new.ended IS NULL), busy = busy + (new.state = 'running')
        WHERE lane = new.lane;
END;
CREATE TRIGGER jobs_moved AFTER UPDATE OF state ON jobs BEGIN
    UPDATE lanes SET live = live + (new.ended IS NULL) - (old.ended IS NULL),
                     busy = busy + (new.state = 'running') - (old.state = 'running')
        WHERE lane = new.lane;
END;
CREATE TRIGGER jobs_removed AFTER DELETE ON jobs BEGIN
    UPDATE lanes SET live = live - (old.ended IS NULL), busy = busy - (old.state = 'running')
        WHERE lane = old.lane;
END;
