-- One row per rule-pack (re)load: what triggered it, whether it was applied,
-- and the packs it saw (JSON list with id, version, hash, source, error).
CREATE TABLE rule_reloads (
  id      TEXT PRIMARY KEY,
  time    INTEGER NOT NULL,
  trigger TEXT NOT NULL,
  ok      INTEGER NOT NULL,
  error   TEXT NOT NULL DEFAULT '',
  packs   TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX rule_reloads_time ON rule_reloads(time);
