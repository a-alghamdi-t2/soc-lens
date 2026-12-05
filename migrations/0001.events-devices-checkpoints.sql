-- The soc-lens schema: events, devices, checkpoints, incidents (docs/architecture.md).
-- One file while in the lab: edit this file; for a database that already has it, run the change by hand once.
-- Times are timestamptz: PostgreSQL keeps the moment in UTC; screens show Asia/Riyadh.

CREATE TABLE events (
    id                    bigserial PRIMARY KEY,
    source                text        NOT NULL,
    source_instance       text        NOT NULL,
    source_event_id       bigint      NOT NULL,
    collected_at          timestamptz NOT NULL,
    occurred_at           timestamptz,
    registered_at         timestamptz,

    reporter_device_id    text,
    reporter_device_name  text,
    reporter_group        text,
    reporter_ip           inet,

    subject_device_id     text,
    subject_device_name   text,
    subject_match         text        NOT NULL,

    product               text,
    product_version       text,
    event_type            text        NOT NULL,
    event_type_id         integer,
    event_name            text,
    vendor_severity       smallint,
    description           text,

    task_name             text,
    task_id               text,
    task_state            integer,

    sha256                text,
    md5                   text,
    object_name           text,
    threat_name           text,
    user_name             text,
    detection_type        integer,

    raw                   jsonb       NOT NULL,

    -- Never store twice.
    CONSTRAINT events_key UNIQUE (source, source_instance, source_event_id),
    CONSTRAINT events_subject_match CHECK (
        subject_match IN ('reporter', 'matched', 'no_match', 'several_matches', 'unknown'))
);

CREATE INDEX events_subject_time ON events (source_instance, subject_device_id, occurred_at);
CREATE INDEX events_type_time    ON events (event_type, occurred_at);
CREATE INDEX events_sha256       ON events (sha256) WHERE sha256 IS NOT NULL;

-- One row per device: its current state, overwritten by each refresh.
CREATE TABLE devices (
    source              text        NOT NULL,
    source_instance     text        NOT NULL,
    device_id           text        NOT NULL,
    first_seen_at       timestamptz NOT NULL DEFAULT now(),  -- when soc-lens first saved it
    refreshed_at        timestamptz NOT NULL,                -- old value = no longer listed by KSC

    agent_id            text,
    device_name         text,
    netbios_name        text,
    fqdn                text,
    windows_domain      text,

    group_id            integer,
    group_name          text,
    group_path          text,
    unassigned          boolean,
    ip                  inet,
    connect_ip          inet,

    last_visible        timestamptz,
    last_agent_contact  timestamptz,
    last_info_update    timestamptz,
    status_bits         integer,

    protection_state    integer,
    protection_error    integer,
    bases_time          timestamptz,
    last_update         timestamptz,
    last_full_scan      timestamptz,
    virus_count         integer,
    uncured_count       integer,
    status_id           integer,
    status_mask         bigint,

    agent_version       text,
    protection_version  text,
    os_name             text,
    os_build            integer,
    reboot_required     boolean,
    computer_type       integer,
    created_in_ksc      timestamptz,

    raw                 jsonb       NOT NULL,

    PRIMARY KEY (source, source_instance, device_id)
);

CREATE INDEX devices_name ON devices (source_instance, device_name);

-- The collector's bookmark: the highest event_db_id saved, per KSC server.
CREATE TABLE checkpoints (
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    stream           text        NOT NULL,
    last_event_id    bigint,
    updated_at       timestamptz NOT NULL,
    PRIMARY KEY (source, source_instance, stream)
);

-- Incidents: events grouped by rules, or opened by the agent's sweep (docs/architecture.md, "Grouping").
-- No severity of our own (Decided 11/29): Kaspersky's (vendor_severity) and the agent's (agent_severity).

CREATE TABLE incidents (
    id               bigserial PRIMARY KEY,
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    rule_id          text        NOT NULL,   -- which rule opened it, e.g. threat, update_failed
    group_key        text        NOT NULL,   -- what its events share, e.g. device + SHA256
    entry_point      text        NOT NULL,   -- A: found by the agent's sweep, B: our rules, C: Kaspersky's own alerts
    title            text        NOT NULL,
    vendor_severity  smallint,               -- Kaspersky's highest severity among its events (1 Info .. 4 Critical)
    agent_severity   smallint,               -- the agent's judgement from its latest review (null: not reviewed yet)
    status           text        NOT NULL DEFAULT 'open',
    device_ids       text[]      NOT NULL DEFAULT '{}',
    device_names     text[]      NOT NULL DEFAULT '{}',
    spread_key       text,                   -- e.g. a SHA256 to look for on other devices
    first_seen       timestamptz NOT NULL,
    last_seen        timestamptz NOT NULL,
    event_count      integer     NOT NULL DEFAULT 0,
    details          jsonb       NOT NULL DEFAULT '{}',
    closed_at        timestamptz,            -- closed by a person in the web app (new events then open a new incident)
    closed_by        text,
    close_note       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT incidents_entry_point CHECK (entry_point IN ('A', 'B', 'C')),
    CONSTRAINT incidents_agent_severity CHECK (agent_severity BETWEEN 1 AND 4),
    CONSTRAINT incidents_status CHECK (status IN ('open', 'closed'))
);

CREATE INDEX incidents_lookup ON incidents (source_instance, rule_id, group_key, last_seen);
CREATE INDEX incidents_spread ON incidents (source_instance, rule_id, spread_key, last_seen) WHERE spread_key IS NOT NULL;
CREATE INDEX incidents_open   ON incidents (status, last_seen);

-- Which events belong to which incident. An event belongs to one incident, plus a
-- "spread" incident when the same file is seen on several devices.
CREATE TABLE incident_events (
    incident_id  bigint NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_id     bigint NOT NULL REFERENCES events(id),
    PRIMARY KEY (incident_id, event_id)
);

CREATE INDEX incident_events_event ON incident_events (event_id);

-- Notifications (12/03): what soc-lens's own rules find (e.g. a failed update). Grouped like incidents
-- (same rule, same device, within the rule's window), but no agent review and no emails; someone marks
-- them handled. Their events stay free, so an agent sweep can still open an incident about them.
CREATE TABLE rule_notifications (
    id               bigserial   PRIMARY KEY,
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    rule_id          text        NOT NULL,   -- e.g. update_failed
    group_key        text        NOT NULL,   -- what its events share, e.g. the device
    title            text        NOT NULL,
    vendor_severity  smallint,               -- Kaspersky's highest severity among its events
    status           text        NOT NULL DEFAULT 'new',   -- new | handled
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

-- Settings page values: behaviour (switches, thresholds, percentages), never connections (.env).
CREATE TABLE settings (
    key         text        PRIMARY KEY,   -- e.g. health_checks
    value       jsonb       NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    updated_by  text        NOT NULL
);

-- Every settings change: who, when, old and new value.
CREATE TABLE settings_changes (
    id          bigserial   PRIMARY KEY,
    key         text        NOT NULL,
    old_value   jsonb,
    new_value   jsonb       NOT NULL,
    changed_at  timestamptz NOT NULL DEFAULT now(),
    changed_by  text        NOT NULL
);

-- ---------- Investigation agent (step 4) ----------

-- One agent call on one batch of one device (a sweep) or on one incident.
CREATE TABLE agent_runs (
    id                 bigserial   PRIMARY KEY,
    source             text        NOT NULL,
    source_instance    text        NOT NULL,
    device_id          text        NOT NULL,   -- subject device key (as in incidents.device_ids)
    trigger            text        NOT NULL,   -- sweep | incident
    incident_id        bigint      REFERENCES incidents(id) ON DELETE SET NULL,
    first_event_id     bigint,                 -- our events.id range given to the agent
    last_event_id      bigint,
    event_count        integer     NOT NULL DEFAULT 0,
    model              text,
    prompt_tokens      integer,
    completion_tokens  integer,
    status             text        NOT NULL DEFAULT 'running',  -- running | ok | failed | rejected
    error              text,
    summary            text,                   -- sweep runs: the agent's summary of the whole batch
    started_at         timestamptz NOT NULL DEFAULT now(),
    finished_at        timestamptz,
    CONSTRAINT agent_runs_trigger CHECK (trigger IN ('sweep', 'incident')),
    CONSTRAINT agent_runs_status CHECK (status IN ('running', 'ok', 'failed', 'rejected'))
);

CREATE INDEX agent_runs_device ON agent_runs (source_instance, device_id, started_at);

-- The agent's answer to an incident review, after every check passed.
CREATE TABLE verdicts (
    id                  bigserial   PRIMARY KEY,
    run_id              bigint      NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
    incident_id         bigint      REFERENCES incidents(id) ON DELETE SET NULL,
    device_id           text        NOT NULL,
    severity            smallint    NOT NULL,
    summary             text        NOT NULL,
    timeline            jsonb       NOT NULL DEFAULT '[]',   -- [{time, what, event_ids}]
    recommended_action  text        NOT NULL,   -- none | contact_user | check_with_it | an action template's name
    links               jsonb       NOT NULL DEFAULT '[]',   -- [{incident_id, reason}]
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT verdicts_severity CHECK (severity BETWEEN 1 AND 4)
);

CREATE INDEX verdicts_incident ON verdicts (incident_id);
CREATE INDEX verdicts_device ON verdicts (device_id, created_at);

-- A sweep's findings: each notable thing in a device's batch, with its own severity (Decided 11/29).
CREATE TABLE sweep_findings (
    id                  bigserial   PRIMARY KEY,
    run_id              bigint      NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
    device_id           text        NOT NULL,
    seq                 integer     NOT NULL,   -- order within the run's answer
    severity            smallint    NOT NULL,
    title               text        NOT NULL,
    summary             text        NOT NULL,
    timeline            jsonb       NOT NULL DEFAULT '[]',   -- [{time, what, event_ids}]
    recommended_action  text        NOT NULL,   -- none | contact_user | check_with_it | an action template's name
    links               jsonb       NOT NULL DEFAULT '[]',   -- [{incident_id, reason}]
    incident_id         bigint      REFERENCES incidents(id) ON DELETE SET NULL,  -- the incident opened for it (4e), or holding its events
    note                text,                    -- why it opened no incident, if so
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT sweep_findings_severity CHECK (severity BETWEEN 1 AND 4)
);

CREATE INDEX sweep_findings_device ON sweep_findings (device_id, created_at);

-- Action templates (12/03): KSC tasks a KSC admin made, read by the collector (--actions) every cycle.
-- Every KSC task is kept here except soc-lens's own copies; the Actions page shows those whose name starts
-- with the prefix (setting "action_prefix"). A task deleted in KSC stays with in_ksc = false, so its
-- settings come back if it reappears.
CREATE TABLE action_templates (
    source             text        NOT NULL,
    source_instance    text        NOT NULL,
    task_id            text        NOT NULL,   -- KSC's task id
    name               text        NOT NULL,   -- its name in KSC now
    in_ksc             boolean     NOT NULL DEFAULT true,
    agent_can_suggest  boolean     NOT NULL DEFAULT true,   -- the agent sees it (Settings -> Actions)
    when_to_use        text        NOT NULL DEFAULT '',     -- shown to the agent next to the name
    first_seen         timestamptz NOT NULL DEFAULT now(),
    last_seen          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, source_instance, task_id)
);

-- Actions on devices (step 7): requested by an analyst or suggested by the agent, approved by a person,
-- run by copying a KSC template task. Code only, never the agent.
CREATE TABLE actions (
    id               bigserial   PRIMARY KEY,
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    template_task_id text        NOT NULL,   -- the KSC template to copy (action_templates.task_id)
    template_name    text        NOT NULL,   -- its name when requested (kept if it is renamed or deleted later)
    device_ids       text[]      NOT NULL,   -- KSC device ids
    device_names     text[]      NOT NULL,
    reason           text        NOT NULL,
    requested_by     text        NOT NULL,   -- an analyst's name, or 'agent'
    requested_at     timestamptz NOT NULL DEFAULT now(),
    agent_run_id     bigint      REFERENCES agent_runs(id) ON DELETE SET NULL,  -- the run that suggested it
    finding_id       bigint      REFERENCES sweep_findings(id) ON DELETE SET NULL,  -- the sweep finding that suggested it
    incident_id      bigint      REFERENCES incidents(id) ON DELETE SET NULL,
    status           text        NOT NULL DEFAULT 'pending',
    decided_by       text,                   -- who approved or rejected it
    decided_at       timestamptz,
    decision_note    text,
    ksc_task_id      bigint,                 -- our copy in KSC
    started_at       timestamptz,
    finished_at      timestamptz,
    results          jsonb       NOT NULL DEFAULT '{}',  -- per device: state, times, KSC text, src_event_id
    last_event_id    bigint,                 -- highest KSC event of the run (its copy is deleted after the collector passes it)
    task_deleted_at  timestamptz,
    error            text,
    CONSTRAINT actions_status CHECK (status IN ('pending', 'approved', 'rejected', 'in_progress', 'done', 'failed'))
);

CREATE INDEX actions_open ON actions (source_instance, status);
CREATE INDEX actions_finding ON actions (finding_id);

-- Every tool call the agent made: the evidence trail.
CREATE TABLE tool_calls (
    id           bigserial   PRIMARY KEY,
    run_id       bigint      NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
    seq          integer     NOT NULL,
    tool         text        NOT NULL,
    arguments    jsonb       NOT NULL,
    result       jsonb,
    duration_ms  integer,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX tool_calls_run ON tool_calls (run_id, seq);

-- Review bookmark (code only): per device, the last event the agent reviewed (our events.id).
CREATE TABLE device_reviews (
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    device_id        text        NOT NULL,
    last_event_id    bigint      NOT NULL,
    reviewed_at      timestamptz NOT NULL,
    PRIMARY KEY (source, source_instance, device_id)
);

-- Laptop memory: facts written by the agent or an analyst.
CREATE TABLE device_facts (
    id                bigserial   PRIMARY KEY,
    source            text        NOT NULL,
    source_instance   text        NOT NULL,
    device_id         text        NOT NULL,
    kind              text        NOT NULL DEFAULT 'recent',   -- recent (expires) | lasting
    text              text        NOT NULL,
    source_event_ids  bigint[]    NOT NULL DEFAULT '{}',
    added_by          text        NOT NULL,                    -- agent | an analyst's name
    locked            boolean     NOT NULL DEFAULT false,      -- the agent can't change or expire it
    status            text        NOT NULL DEFAULT 'active',   -- active | retired
    version           integer     NOT NULL DEFAULT 1,
    expires_at        timestamptz,                             -- recent facts only
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT device_facts_kind CHECK (kind IN ('recent', 'lasting')),
    CONSTRAINT device_facts_status CHECK (status IN ('active', 'retired'))
);

CREATE INDEX device_facts_device ON device_facts (source_instance, device_id, status);

-- Every version of every fact: nothing is lost silently.
CREATE TABLE device_fact_history (
    id                bigserial   PRIMARY KEY,
    fact_id           bigint      NOT NULL REFERENCES device_facts(id) ON DELETE CASCADE,
    version           integer     NOT NULL,
    kind              text        NOT NULL,
    text              text        NOT NULL,
    status            text        NOT NULL,
    locked            boolean     NOT NULL,
    reason            text        NOT NULL,
    source_event_ids  bigint[]    NOT NULL DEFAULT '{}',
    changed_by        text        NOT NULL,
    changed_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX device_fact_history_fact ON device_fact_history (fact_id, version);

-- The agent's "looks resolved" (agent step 2): later events show an open incident's problem is gone.
-- Code closes nothing: an analyst closes the incident from it (accepted) or dismisses it.
CREATE TABLE resolve_suggestions (
    id           bigserial   PRIMARY KEY,
    run_id       bigint      NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
    incident_id  bigint      NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    device_id    text        NOT NULL,
    reason       text        NOT NULL,
    event_ids    bigint[]    NOT NULL DEFAULT '{}',
    status       text        NOT NULL DEFAULT 'open',   -- open | accepted | dismissed
    decided_by   text,
    decided_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT resolve_suggestions_status CHECK (status IN ('open', 'accepted', 'dismissed'))
);

CREATE INDEX resolve_suggestions_incident ON resolve_suggestions (incident_id, status);

-- The agent's memory changes waiting for a person (agent step 2), when the agent setting
-- facts_need_approval is on. Approving makes the change in device_facts (in the agent's name).
CREATE TABLE fact_proposals (
    id                bigserial   PRIMARY KEY,
    source            text        NOT NULL,
    source_instance   text        NOT NULL,
    device_id         text        NOT NULL,
    run_id            bigint      REFERENCES agent_runs(id) ON DELETE SET NULL,
    action            text        NOT NULL,             -- add | change | retire
    fact_id           bigint      REFERENCES device_facts(id) ON DELETE CASCADE,
    text              text,
    reason            text        NOT NULL,
    source_event_ids  bigint[]    NOT NULL DEFAULT '{}',
    status            text        NOT NULL DEFAULT 'waiting',  -- waiting | approved | rejected
    decided_by        text,
    decided_at        timestamptz,
    decision_note     text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fact_proposals_action CHECK (action IN ('add', 'change', 'retire')),
    CONSTRAINT fact_proposals_status CHECK (status IN ('waiting', 'approved', 'rejected'))
);

CREATE INDEX fact_proposals_device ON fact_proposals (source_instance, device_id, status);

-- ---------- Web app (step 8) ----------

-- People who can sign in. The first admin comes from .env once (WEB_ADMIN_EMAIL); everyone else by invite.
-- An admin can open every page and do everything; for others, pages and abilities list what they may use.
CREATE TABLE users (
    id                   bigserial   PRIMARY KEY,
    email                text        NOT NULL,                       -- lowercase
    name                 text        NOT NULL DEFAULT '',
    password_hash        text        NOT NULL,                       -- argon2; never the password itself
    is_admin             boolean     NOT NULL DEFAULT false,
    pages                text[]      NOT NULL DEFAULT '{dashboard,incidents,notifications}',  -- dashboard|incidents|notifications|sweeps|devices|actions|changelog
    abilities            text[]      NOT NULL DEFAULT '{}',          -- approve_actions|close_incidents|incident_emails|change_settings
    email_incidents      boolean     NOT NULL DEFAULT true,          -- their own choice: incident emails (needs incident_emails or admin)
    email_weekly         boolean     NOT NULL DEFAULT true,          -- their own choice: the weekly report (same rule)
    disabled             boolean     NOT NULL DEFAULT false,
    failed_logins        integer     NOT NULL DEFAULT 0,             -- wrong passwords in a row
    locked_until         timestamptz,                                -- set after 5 wrong passwords
    created_at           timestamptz NOT NULL DEFAULT now(),
    created_by           text        NOT NULL,                       -- admin's email, or '.env'
    last_login_at        timestamptz,
    password_changed_at  timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX users_email ON users (email);

-- Links sent by email: an invite (new person) or a password reset (existing person). Work once, then expire.
CREATE TABLE invites (
    id          bigserial   PRIMARY KEY,
    kind        text        NOT NULL,                  -- invite | reset
    email       text        NOT NULL,                  -- lowercase
    token_hash  text        NOT NULL UNIQUE,           -- sha256 of the link's secret; the secret itself is only in the email
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    revoked_at  timestamptz,
    CONSTRAINT invites_kind CHECK (kind IN ('invite', 'reset'))
);

CREATE INDEX invites_email ON invites (email);

-- Signed-in browsers. The cookie holds a secret; we keep only its sha256.
CREATE TABLE sessions (
    token_hash    text        PRIMARY KEY,
    user_id       bigint      NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    last_seen_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX sessions_user ON sessions (user_id);

-- Emails soc-lens sent (or tried to): incident alerts and weekly reports (step 8e).
-- An incident is emailed once; a weekly report once per period.
CREATE TABLE notifications (
    id            bigserial   PRIMARY KEY,
    kind          text        NOT NULL,                -- incident | weekly
    incident_ids  bigint[]    NOT NULL DEFAULT '{}',   -- incident emails: the incidents in it
    period        text,                                -- weekly: the report's date (Asia/Riyadh), e.g. 2026-12-06
    recipients    text[]      NOT NULL DEFAULT '{}',   -- who it went to
    subject       text        NOT NULL,
    status        text        NOT NULL,                -- sent | failed | no_recipients
    error         text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT notifications_kind CHECK (kind IN ('incident', 'weekly')),
    CONSTRAINT notifications_status CHECK (status IN ('sent', 'failed', 'no_recipients'))
);

CREATE INDEX notifications_time ON notifications (kind, created_at);
