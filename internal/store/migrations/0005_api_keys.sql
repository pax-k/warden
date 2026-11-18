-- Integration keys (ADR 0008): named, scoped, stored as SHA-256 hashes.
CREATE TABLE api_keys (
  name      TEXT PRIMARY KEY,
  hash      TEXT NOT NULL UNIQUE,
  scopes    TEXT NOT NULL,          -- space-separated
  created   INTEGER NOT NULL,
  revoked   INTEGER NOT NULL DEFAULT 0,
  last_used INTEGER NOT NULL DEFAULT 0,
  uses      INTEGER NOT NULL DEFAULT 0
);
