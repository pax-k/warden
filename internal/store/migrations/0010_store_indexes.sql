-- T1: indexes for queries that scanned whole tables. /v1/status counts open
-- incidents on every poll, and the chat token budget sums recent messages.
CREATE INDEX incidents_state ON incidents(state);
CREATE INDEX chat_messages_created ON chat_messages(created);
