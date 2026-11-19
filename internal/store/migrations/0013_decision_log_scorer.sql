-- Scorer rows in the decision log (J1, scorer.jev): the hash of the state
-- sent, the questions' version, why a call gave no answer, and its latency
-- and tokens. Analyst rows leave them at their defaults.
ALTER TABLE decision_log ADD COLUMN state_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE decision_log ADD COLUMN questions_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decision_log ADD COLUMN error TEXT NOT NULL DEFAULT '';
ALTER TABLE decision_log ADD COLUMN latency_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decision_log ADD COLUMN tokens_in INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decision_log ADD COLUMN tokens_out INTEGER NOT NULL DEFAULT 0;
