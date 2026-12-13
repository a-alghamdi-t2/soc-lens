ALTER TABLE verdicts ADD COLUMN severity smallint;
ALTER TABLE alerts ADD COLUMN agent_severity smallint;
ALTER TABLE alerts ADD CONSTRAINT alerts_agent_severity CHECK (agent_severity BETWEEN 1 AND 4);
