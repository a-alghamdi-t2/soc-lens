-- depends: 0006.incidents
-- 12/13: alerts no longer get the agent's own severity. An alert keeps Kaspersky's severity; the agent's
-- judgement of how serious it is lives in its incident decision (verdicts.incident: is_incident and level).
ALTER TABLE alerts DROP COLUMN agent_severity;
ALTER TABLE verdicts DROP COLUMN severity;
