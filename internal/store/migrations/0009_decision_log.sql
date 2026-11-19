-- The decision log (P0c): one row per analyst assessment, with the model
-- that made it, the evidence it saw and its typed answers, so decisions can
-- be audited and models measured. Operator feedback on an assessment, an
-- incident or an action goes into decision_labels (written by P0d).
CREATE TABLE decision_log (
  id            TEXT PRIMARY KEY,
  incident_id   TEXT NOT NULL,
  time          INTEGER NOT NULL,
  by            TEXT NOT NULL,
  model         TEXT NOT NULL DEFAULT '',
  model_version TEXT NOT NULL DEFAULT '',
  evidence_hash TEXT NOT NULL DEFAULT '',
  verdict       TEXT NOT NULL,
  confidence    REAL NOT NULL,
  answers       TEXT NOT NULL DEFAULT '[]',
  action_ids    TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX decision_log_incident ON decision_log(incident_id, time);
CREATE INDEX decision_log_time ON decision_log(time);

CREATE TABLE decision_labels (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  decision_id TEXT NOT NULL DEFAULT '',
  incident_id TEXT NOT NULL DEFAULT '',
  action_id   TEXT NOT NULL DEFAULT '',
  label       TEXT NOT NULL,
  actor       TEXT NOT NULL,
  note        TEXT NOT NULL DEFAULT '',
  time        INTEGER NOT NULL
);
CREATE INDEX decision_labels_decision ON decision_labels(decision_id);
CREATE INDEX decision_labels_incident ON decision_labels(incident_id);
CREATE INDEX decision_labels_action ON decision_labels(action_id);
