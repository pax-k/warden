CREATE INDEX events_kind ON events(kind, time);

CREATE TABLE chat_conversations (
  id      TEXT PRIMARY KEY,
  title   TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL
);
CREATE INDEX chat_conversations_updated ON chat_conversations(updated);

-- raw is the provider's own message JSON, replayed verbatim; view is the
-- normalized form the UI renders.
CREATE TABLE chat_messages (
  conv_id    TEXT NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
  seq        INTEGER NOT NULL,
  role       TEXT NOT NULL,
  raw        TEXT NOT NULL DEFAULT '',
  view       TEXT NOT NULL DEFAULT '{}',
  created    INTEGER NOT NULL,
  tokens_in  INTEGER NOT NULL DEFAULT 0,
  tokens_out INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (conv_id, seq)
);

CREATE TABLE rule_drafts (
  id        TEXT PRIMARY KEY,
  rule_id   TEXT NOT NULL,
  yaml      TEXT NOT NULL,
  rationale TEXT NOT NULL DEFAULT '',
  by        TEXT NOT NULL DEFAULT '',
  status    TEXT NOT NULL,
  result    TEXT NOT NULL DEFAULT '{}',
  created   INTEGER NOT NULL,
  decided   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX rule_drafts_status ON rule_drafts(status, created);

CREATE TABLE watches (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  query      TEXT NOT NULL DEFAULT '{}',
  window     INTEGER NOT NULL,
  threshold  INTEGER NOT NULL,
  severity   INTEGER NOT NULL DEFAULT 2,
  notify     INTEGER NOT NULL DEFAULT 0,
  enabled    INTEGER NOT NULL DEFAULT 1,
  by         TEXT NOT NULL DEFAULT '',
  created    INTEGER NOT NULL,
  last_fired INTEGER NOT NULL DEFAULT 0,
  last_count INTEGER NOT NULL DEFAULT 0
);
