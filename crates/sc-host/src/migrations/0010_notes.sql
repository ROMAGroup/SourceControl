-- The transcripts of agent runs (docs/runs.md): what a run's tools were asked
-- and answered, as its runner says, in the pieces in which it came. They go
-- after a while (`runs::forget_notes`); the run itself stays on record.
CREATE TABLE run_notes (
    run   INTEGER NOT NULL REFERENCES runs (id),
    -- Which byte of all of it this begins with.
    at    INTEGER NOT NULL CHECK (at >= 0),
    text  TEXT    NOT NULL,
    bytes INTEGER NOT NULL CHECK (bytes > 0 AND bytes = length(CAST(text AS BLOB))),
    PRIMARY KEY (run, at),
    CHECK (at + bytes <= 1048576)
) STRICT;
CREATE TRIGGER run_notes_only_while_it_goes_on BEFORE INSERT ON run_notes
WHEN NOT EXISTS (SELECT 1 FROM runs WHERE id = new.run AND over IS NULL)
BEGIN
    SELECT raise(ABORT, 'a run that is over gets no more notes');
END;

-- Tools that a run has besides those of every run, as JSON, by its runner's word.
ALTER TABLE runs ADD COLUMN more TEXT;
