-- Approved rule drafts start in monitor: they decide as usual but never
-- execute until the operator promotes them. Drafts approved before this
-- migration were already enforcing, by the operator's earlier decision.
ALTER TABLE rule_drafts ADD COLUMN mode TEXT NOT NULL DEFAULT 'monitor';
UPDATE rule_drafts SET mode = 'enforce' WHERE status = 'approved';
