-- A1a: the proactive agent (ADR 0010). Every run with its job, trigger,
-- tokens and tool trace, so "why did it do that?" always has an answer; and
-- the items it leaves for the operator (the inbox).
CREATE TABLE agent_runs (
  id         TEXT PRIMARY KEY,
  job        TEXT NOT NULL,
  ref        TEXT NOT NULL DEFAULT '',
  trigger    TEXT NOT NULL DEFAULT '',
  model      TEXT NOT NULL DEFAULT '',
  status     TEXT NOT NULL,
  tokens_in  INTEGER NOT NULL DEFAULT 0,
  tokens_out INTEGER NOT NULL DEFAULT 0,
  trace      TEXT NOT NULL DEFAULT '[]',
  error      TEXT NOT NULL DEFAULT '',
  started    INTEGER NOT NULL,
  finished   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX agent_runs_started ON agent_runs(started);
CREATE INDEX agent_runs_ref ON agent_runs(job, ref);

CREATE TABLE agent_items (
  id       TEXT PRIMARY KEY,
  kind     TEXT NOT NULL,
  priority TEXT NOT NULL DEFAULT 'normal',
  job      TEXT NOT NULL,
  ref      TEXT NOT NULL DEFAULT '',
  title    TEXT NOT NULL,
  body     TEXT NOT NULL DEFAULT '',
  state    TEXT NOT NULL DEFAULT 'open',
  reason   TEXT NOT NULL DEFAULT '',
  run_id   TEXT NOT NULL DEFAULT '',
  created  INTEGER NOT NULL,
  updated  INTEGER NOT NULL
);
CREATE INDEX agent_items_state ON agent_items(state, created);
CREATE INDEX agent_items_ref ON agent_items(job, ref);
