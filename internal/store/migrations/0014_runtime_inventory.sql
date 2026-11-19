-- E1a: the latest runtime inventory from auditor.runtime (nginx, PHP-FPM,
-- JVMs, …), so a CVE published later can be checked against what runs
-- without a new scan. Each audit run replaces it.
CREATE TABLE runtime_inventory (
  pid   INTEGER NOT NULL,
  kind  TEXT NOT NULL,
  time  INTEGER NOT NULL,
  data  TEXT NOT NULL
);
