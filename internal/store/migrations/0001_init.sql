CREATE TABLE events (
  id      TEXT PRIMARY KEY,
  time    INTEGER NOT NULL,
  source  TEXT NOT NULL,
  kind    TEXT NOT NULL,
  src_ip  TEXT NOT NULL DEFAULT '',
  user    TEXT NOT NULL DEFAULT '',
  fields  TEXT NOT NULL DEFAULT '{}',
  raw     TEXT NOT NULL
);
CREATE INDEX events_time ON events(time);
CREATE INDEX events_src_ip ON events(src_ip, time);

CREATE TABLE incidents (
  id        TEXT PRIMARY KEY,
  key       TEXT NOT NULL,
  opened    INTEGER NOT NULL,
  updated   INTEGER NOT NULL,
  severity  INTEGER NOT NULL,
  state     TEXT NOT NULL,
  data      TEXT NOT NULL
);
CREATE INDEX incidents_key ON incidents(key, updated);
CREATE INDEX incidents_updated ON incidents(updated);

CREATE TABLE actions (
  id          TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL DEFAULT '',
  kind        TEXT NOT NULL,
  target      TEXT NOT NULL,
  ttl         INTEGER NOT NULL,
  reason      TEXT NOT NULL DEFAULT '',
  by          TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL,
  created     INTEGER NOT NULL,
  decision    TEXT NOT NULL DEFAULT '',
  receipt     TEXT,
  expires     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX actions_target ON actions(kind, target);
CREATE INDEX actions_status ON actions(status, expires);
CREATE INDEX actions_created ON actions(created);

CREATE TABLE audit_runs (
  id   TEXT PRIMARY KEY,
  time INTEGER NOT NULL
);

CREATE TABLE findings (
  run_id      TEXT NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
  auditor     TEXT NOT NULL,
  check_id    TEXT NOT NULL,
  severity    INTEGER NOT NULL,
  title       TEXT NOT NULL,
  detail      TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT ''
);
CREATE INDEX findings_run ON findings(run_id);

CREATE TABLE kv (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
