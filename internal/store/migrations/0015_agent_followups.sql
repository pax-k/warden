-- A2b: watches the agent creates expire (TTL) and are tagged, and the agent's
-- follow-ups on its own cases wait here until they are due.
ALTER TABLE watches ADD COLUMN expires INTEGER NOT NULL DEFAULT 0;
ALTER TABLE watches ADD COLUMN tag TEXT NOT NULL DEFAULT '';

CREATE TABLE agent_followups (
  id      TEXT PRIMARY KEY,
  job     TEXT NOT NULL,
  ref     TEXT NOT NULL,
  depth   INTEGER NOT NULL,
  due     INTEGER NOT NULL,
  done    INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);
CREATE INDEX agent_followups_due ON agent_followups(done, due);
CREATE INDEX agent_followups_ref ON agent_followups(ref);
