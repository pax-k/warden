-- T3: retention keeps incidents an active action points to; this index
-- makes that check a lookup instead of a scan of actions per incident.
CREATE INDEX actions_incident ON actions(incident_id);
