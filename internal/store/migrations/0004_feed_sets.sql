-- Content of feed sets (ADR 0007), stored once per list and hash. Actions
-- and receipts of block_set carry only the hash.
CREATE TABLE feed_sets (
  list     TEXT NOT NULL,
  hash     TEXT NOT NULL,
  count    INTEGER NOT NULL,
  prefixes TEXT NOT NULL, -- newline-separated, sorted
  created  INTEGER NOT NULL,
  PRIMARY KEY (list, hash)
);
