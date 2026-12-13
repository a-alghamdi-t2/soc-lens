-- depends: 0005.alerts-and-event-types
-- Batch 6 (12/13): real INCIDENTS on top of the alerts. The incident agent (the alert review) decides whether
-- an alert is an incident, how serious (the SOC's 4 levels, Settings -> Incident agent), and whether it joins an
-- open incident (the same threat on several devices is one incident). An analyst can also move an alert to an
-- incident. An alert is in at most one incident. Incident emails come back, for incidents only.

CREATE TABLE incidents (
    id               bigserial   PRIMARY KEY,
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    title            text        NOT NULL,
    level            smallint    NOT NULL,             -- 1 Low, 2 Medium, 3 High, 4 Critical (names in the settings)
    level_by         text        NOT NULL,             -- 'agent', or the email of the person who set it
    status           text        NOT NULL DEFAULT 'open',
    reason           text        NOT NULL DEFAULT '',  -- why it is an incident (the agent's or the analyst's words)
    created_by       text        NOT NULL,             -- 'agent' or an email
    device_ids       text[]      NOT NULL DEFAULT '{}',
    device_names     text[]      NOT NULL DEFAULT '{}',
    first_seen       timestamptz,                      -- from its alerts
    last_seen        timestamptz,
    alert_count      integer     NOT NULL DEFAULT 0,
    closed_at        timestamptz,
    closed_by        text,
    close_note       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT incidents_level CHECK (level BETWEEN 1 AND 4),
    CONSTRAINT incidents_status CHECK (status IN ('open', 'closed'))
);
CREATE INDEX incidents_open ON incidents (source_instance, status, last_seen);

CREATE TABLE incident_alerts (
    incident_id  bigint      NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id     bigint      NOT NULL UNIQUE REFERENCES alerts(id) ON DELETE CASCADE,  -- one incident per alert
    added_by     text        NOT NULL,       -- 'agent' or an email
    reason       text        NOT NULL DEFAULT '',
    run_id       bigint      REFERENCES agent_runs(id) ON DELETE SET NULL,
    added_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (incident_id, alert_id)
);

-- "Agent suggests, an analyst confirms" mode: what the agent would have done, waiting for a person.
CREATE TABLE incident_suggestions (
    id           bigserial   PRIMARY KEY,
    run_id       bigint      REFERENCES agent_runs(id) ON DELETE SET NULL,
    alert_id     bigint      NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    incident_id  bigint      REFERENCES incidents(id) ON DELETE CASCADE,  -- join this one; NULL = a new incident
    title        text,
    level        smallint    NOT NULL CHECK (level BETWEEN 1 AND 4),
    reason       text        NOT NULL,
    status       text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'dismissed')),
    decided_by   text,
    decided_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX incident_suggestions_pending ON incident_suggestions (status, created_at);

-- The agent's incident decision, kept with its review: {"is_incident", "reason", "level", "join_incident", "title"}.
ALTER TABLE verdicts ADD COLUMN incident jsonb;

-- People: whoever could open Alerts can open Incidents; Close alerts -> also Manage incidents;
-- Change agent -> also Change incident agent.
UPDATE users SET pages = array_append(pages, 'incidents') WHERE 'alerts' = ANY(pages) AND NOT 'incidents' = ANY(pages);
UPDATE users SET abilities = array_append(abilities, 'manage_incidents')
WHERE 'close_alerts' = ANY(abilities) AND NOT 'manage_incidents' = ANY(abilities);
UPDATE users SET abilities = array_append(abilities, 'settings_incidents')
WHERE 'settings_agent' = ANY(abilities) AND NOT 'settings_incidents' = ANY(abilities);
ALTER TABLE users ALTER COLUMN pages SET DEFAULT '{dashboard,alerts,incidents}';

-- Email settings: alerts are never emailed; incidents from a level (default High). The old keys go.
UPDATE settings SET value = (value - 'sources' - 'min_kaspersky_severity' - 'min_agent_severity'
                             - 'wait_for_review_minutes') || '{"min_level": 3}'::jsonb
WHERE key = 'notifications';
COMMENT ON COLUMN users.pages IS 'dashboard|alerts|incidents|devices|actions|changelog|database';
COMMENT ON COLUMN users.abilities IS
    'view_settings|settings_collection|settings_event_types|settings_incidents|settings_health|settings_agent|'
    'settings_actions|settings_notifications|device_memory|request_actions|approve_actions|close_alerts|'
    'manage_incidents|incident_emails';
