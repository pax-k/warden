-- Each signal rewrote the whole incident into the outbox, so an exporter that
-- was down kept every copy for a week. An incident now keeps only its latest
-- unsent copy: ref is the incident id ('' for rows that are never replaced).
ALTER TABLE outbox ADD COLUMN ref TEXT NOT NULL DEFAULT '';
CREATE INDEX outbox_ref ON outbox(kind, ref);
