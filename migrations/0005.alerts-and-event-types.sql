-- depends: 0004.remove-sweeps
-- Batch 5 (12/13): incidents become ALERTS, decided by per-type switches (Settings -> Event types).
-- Agreed 12/13: alerts start empty, from the events collected after this update. The old incidents,
-- notifications, their reviews and "looks resolved" are deleted. Events, device memory (facts, their history,
-- waiting changes) and the history of actions that ran stay (their incident link becomes empty).
-- Real incidents come back in batch 6 as their own table.

-- 1. The old items and everything about them.
DELETE FROM incidents;                 -- incident_events and resolve_suggestions go with them (CASCADE)
DELETE FROM verdicts;
DELETE FROM agent_runs;                -- tool_calls go with them; waiting memory changes stay (run_id -> NULL)
DROP TABLE notification_events;
DROP TABLE rule_notifications;

-- 2. incidents -> alerts.
ALTER TABLE incidents RENAME TO alerts;
ALTER TABLE incident_events RENAME TO alert_events;
ALTER TABLE alert_events RENAME COLUMN incident_id TO alert_id;
ALTER INDEX incident_events_event RENAME TO alert_events_event;
ALTER TABLE verdicts RENAME COLUMN incident_id TO alert_id;
ALTER INDEX verdicts_incident RENAME TO verdicts_alert;
ALTER TABLE agent_runs RENAME COLUMN incident_id TO alert_id;
ALTER TABLE actions RENAME COLUMN incident_id TO alert_id;
ALTER TABLE resolve_suggestions RENAME COLUMN incident_id TO alert_id;
ALTER INDEX resolve_suggestions_incident RENAME TO resolve_suggestions_alert;

ALTER TABLE agent_runs DROP CONSTRAINT agent_runs_trigger;
ALTER TABLE agent_runs ADD CONSTRAINT agent_runs_trigger CHECK (trigger = 'alert');

-- Alerts have no entry point or spread key: one alert = one device + one event type (threats: + the threat).
DROP INDEX incidents_spread;
ALTER TABLE alerts DROP CONSTRAINT incidents_entry_point;
ALTER TABLE alerts DROP COLUMN entry_point;
ALTER TABLE alerts DROP COLUMN spread_key;
ALTER TABLE alerts RENAME CONSTRAINT incidents_agent_severity TO alerts_agent_severity;
ALTER TABLE alerts RENAME CONSTRAINT incidents_status TO alerts_status;
ALTER INDEX incidents_lookup RENAME TO alerts_lookup;
ALTER INDEX incidents_open RENAME TO alerts_open;
ALTER INDEX incidents_pkey RENAME TO alerts_pkey;
ALTER SEQUENCE incidents_id_seq RENAME TO alerts_id_seq;
ALTER TABLE alerts ADD COLUMN type_key text NOT NULL DEFAULT '';   -- the event type (event_types.type_key), or "threat"
ALTER TABLE alerts ADD COLUMN type_name text NOT NULL DEFAULT '';  -- its name as shown
CREATE INDEX alerts_type ON alerts (source_instance, type_key, status);
COMMENT ON COLUMN alerts.rule_id IS 'threat (a malware detection chain) or event (one event type)';
COMMENT ON COLUMN alerts.group_key IS 'device + type (threats: device + SHA256 or threat name); an open alert takes every later match';

-- 3. Event types: one row per type seen, with its two switches (Settings -> Event types).
CREATE TABLE event_types (
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    type_key         text        NOT NULL,   -- KSC code + name, e.g. "KLPRCI_TaskState|Failed" ("Running (25%)" -> "Running")
    event_type       text        NOT NULL,   -- KSC's code
    name             text        NOT NULL,   -- KSC's name, without progress numbers
    ksc_severity     smallint,               -- the highest KSC severity seen for it (1 Info .. 4 Critical)
    show_alert       boolean     NOT NULL,   -- events of this type make (or join) an alert
    send_agent       boolean     NOT NULL,   -- the agent reviews those alerts
    seen             boolean     NOT NULL DEFAULT false,  -- false: shown as New until someone looks at it
    event_count      bigint      NOT NULL DEFAULT 0,
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    sample_event_id  bigint      REFERENCES events(id) ON DELETE SET NULL,  -- the latest event, shown as an example
    updated_by       text,
    updated_at       timestamptz,
    PRIMARY KEY (source, source_instance, type_key)
);

-- "Always ignore" on one device only (12/13): events of this type on this device make no alert.
CREATE TABLE event_type_ignores (
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    type_key         text        NOT NULL,
    device_id        text        NOT NULL,   -- the subject device key, as in alerts.device_ids
    device_name      text        NOT NULL DEFAULT '',
    created_by       text        NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, source_instance, type_key, device_id)
);

-- 4. Alerts start from now: the grouping bookmark moves to the newest event already saved.
UPDATE checkpoints c SET last_event_id = GREATEST(COALESCE(c.last_event_id, 0),
       COALESCE((SELECT max(e.id) FROM events e WHERE e.source = c.source AND e.source_instance = c.source_instance), 0)),
       updated_at = now()
WHERE c.stream = 'grouping';
INSERT INTO checkpoints (source, source_instance, stream, last_event_id, updated_at)
SELECT e.source, e.source_instance, 'grouping', max(e.id), now() FROM events e
WHERE NOT EXISTS (SELECT 1 FROM checkpoints c WHERE c.source = e.source AND c.source_instance = e.source_instance
                  AND c.stream = 'grouping')
GROUP BY e.source, e.source_instance;

-- 5. People: the Incidents page is now Alerts; Notifications joined it; "Close incidents" -> "Close alerts".
-- Whoever could open Incidents or Notifications can open Alerts.
UPDATE users SET pages = array_append(array_remove(array_remove(pages, 'notifications'), 'incidents'), 'alerts')
WHERE pages && ARRAY['incidents', 'notifications'];
UPDATE users SET abilities = array_replace(abilities, 'close_incidents', 'close_alerts');
-- Settings -> Event types is new: whoever could change the agent's settings can change it.
UPDATE users SET abilities = array_append(abilities, 'settings_event_types')
WHERE 'settings_agent' = ANY(abilities) AND NOT 'settings_event_types' = ANY(abilities);
ALTER TABLE users ALTER COLUMN pages SET DEFAULT '{dashboard,alerts}';
COMMENT ON COLUMN users.pages IS 'dashboard|alerts|devices|actions|changelog|database';
COMMENT ON COLUMN users.abilities IS
    'view_settings|settings_collection|settings_event_types|settings_health|settings_agent|settings_actions|settings_notifications|'
    'device_memory|request_actions|approve_actions|close_alerts|incident_emails';
