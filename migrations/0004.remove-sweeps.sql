-- depends: 0003.short-incident-titles
-- Batch 4 (12/10): the sweep agent is removed. The incident agent stays; it already keeps device memory.
-- Removed for good (agreed 12/10): the sweeps' history, their findings, and the incidents sweeps opened.
-- Device memory (facts, their history, and changes waiting for a person) stays.

-- Waiting suggestions that came from sweep findings: never approved, nothing ran.
DELETE FROM actions WHERE finding_id IS NOT NULL AND status = 'pending';

-- The incidents sweeps opened ("Agent", entry A). Their events stay; links to them go with them.
DELETE FROM incidents WHERE entry_point = 'A';
-- Reviews of those incidents (their incident_id became NULL above).
DELETE FROM verdicts WHERE incident_id IS NULL;

-- Every sweep run, and the runs of the removed incidents. Their findings, tool calls, verdicts and
-- "looks resolved" suggestions go with them (ON DELETE CASCADE); memory changes waiting for a person stay.
DELETE FROM agent_runs WHERE trigger = 'sweep' OR incident_id IS NULL;

ALTER TABLE actions DROP COLUMN finding_id;
DROP TABLE sweep_findings;
DROP TABLE device_reviews;
ALTER TABLE agent_runs DROP CONSTRAINT agent_runs_trigger;
ALTER TABLE agent_runs ADD CONSTRAINT agent_runs_trigger CHECK (trigger = 'incident');
ALTER TABLE agent_runs DROP COLUMN summary;

-- Nobody has the Sweeps page any more.
UPDATE users SET pages = array_remove(pages, 'sweeps') WHERE 'sweeps' = ANY(pages);

-- The sweep's settings leave the saved agent setting.
UPDATE settings SET value = value - 'batch_size' - 'sweep_interval_minutes' - 'incident_min_severity'
                                  - 'ignored_login_accounts'
WHERE key = 'agent';
