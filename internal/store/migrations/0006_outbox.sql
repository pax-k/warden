-- Changes waiting for exporters (ADR 0008 §5): written only when exporters
-- are configured, read past a cursor per exporter, pruned behind the
-- slowest one (and after 7 days at most).
CREATE TABLE outbox (
  seq  INTEGER PRIMARY KEY AUTOINCREMENT,
  time INTEGER NOT NULL,
  kind TEXT NOT NULL,    -- incident | action | finding
  data TEXT NOT NULL
);
CREATE INDEX outbox_time ON outbox(time);
