-- Back to incidents and notifications, empty. The alerts and their reviews are not kept.
DELETE FROM alerts;
DELETE FROM verdicts;
DELETE FROM agent_runs;
DROP TABLE event_type_ignores;
DROP TABLE event_types;

DROP INDEX alerts_type;
ALTER TABLE alerts DROP COLUMN type_key;
ALTER TABLE alerts DROP COLUMN type_name;
ALTER TABLE alerts ADD COLUMN entry_point text NOT NULL DEFAULT 'C';
ALTER TABLE alerts ALTER COLUMN entry_point DROP DEFAULT;
ALTER TABLE alerts ADD CONSTRAINT incidents_entry_point CHECK (entry_point IN ('A', 'B', 'C'));
ALTER TABLE alerts ADD COLUMN spread_key text;
ALTER TABLE alerts RENAME CONSTRAINT alerts_agent_severity TO incidents_agent_severity;
ALTER TABLE alerts RENAME CONSTRAINT alerts_status TO incidents_status;
ALTER INDEX alerts_lookup RENAME TO incidents_lookup;
ALTER INDEX alerts_open RENAME TO incidents_open;
ALTER INDEX alerts_pkey RENAME TO incidents_pkey;
ALTER SEQUENCE alerts_id_seq RENAME TO incidents_id_seq;
ALTER TABLE alerts RENAME TO incidents;
CREATE INDEX incidents_spread ON incidents (source_instance, rule_id, spread_key, last_seen) WHERE spread_key IS NOT NULL;

ALTER TABLE alert_events RENAME COLUMN alert_id TO incident_id;
ALTER INDEX alert_events_event RENAME TO incident_events_event;
ALTER TABLE alert_events RENAME TO incident_events;
ALTER TABLE verdicts RENAME COLUMN alert_id TO incident_id;
ALTER INDEX verdicts_alert RENAME TO verdicts_incident;
ALTER TABLE agent_runs RENAME COLUMN alert_id TO incident_id;
ALTER TABLE actions RENAME COLUMN alert_id TO incident_id;
ALTER TABLE resolve_suggestions RENAME COLUMN alert_id TO incident_id;
ALTER INDEX resolve_suggestions_alert RENAME TO resolve_suggestions_incident;
ALTER TABLE agent_runs DROP CONSTRAINT agent_runs_trigger;
ALTER TABLE agent_runs ADD CONSTRAINT agent_runs_trigger CHECK (trigger = 'incident');

CREATE TABLE rule_notifications (
    id               bigserial   PRIMARY KEY,
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    rule_id          text        NOT NULL,
    group_key        text        NOT NULL,
    title            text        NOT NULL,
    vendor_severity  smallint,
    status           text        NOT NULL DEFAULT 'new',
    device_ids       text[]      NOT NULL DEFAULT '{}',
    device_names     text[]      NOT NULL DEFAULT '{}',
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    event_count      integer     NOT NULL DEFAULT 0,
    details          jsonb       NOT NULL DEFAULT '{}',
    handled_at       timestamptz,
    handled_by       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT rule_notifications_status CHECK (status IN ('new', 'handled'))
);
CREATE INDEX rule_notifications_lookup ON rule_notifications (source_instance, rule_id, group_key, last_seen);
CREATE INDEX rule_notifications_status ON rule_notifications (status, last_seen);
CREATE TABLE notification_events (
    notification_id  bigint NOT NULL REFERENCES rule_notifications(id) ON DELETE CASCADE,
    event_id         bigint NOT NULL REFERENCES events(id),
    PRIMARY KEY (notification_id, event_id)
);
CREATE INDEX notification_events_event ON notification_events (event_id);

UPDATE users SET pages = array_replace(pages, 'alerts', 'incidents'),
                 abilities = array_replace(array_remove(abilities, 'settings_event_types'), 'close_alerts', 'close_incidents');
ALTER TABLE users ALTER COLUMN pages SET DEFAULT '{dashboard,incidents,notifications}';
COMMENT ON COLUMN users.pages IS NULL;
