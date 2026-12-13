-- Puts the tables and columns back, empty. The deleted sweep history and incidents can't come back.

ALTER TABLE agent_runs ADD COLUMN summary text;
ALTER TABLE agent_runs DROP CONSTRAINT agent_runs_trigger;
ALTER TABLE agent_runs ADD CONSTRAINT agent_runs_trigger CHECK (trigger IN ('sweep', 'incident'));

CREATE TABLE device_reviews (
    source           text        NOT NULL,
    source_instance  text        NOT NULL,
    device_id        text        NOT NULL,
    last_event_id    bigint      NOT NULL,
    reviewed_at      timestamptz NOT NULL,
    PRIMARY KEY (source, source_instance, device_id)
);

CREATE TABLE sweep_findings (
    id                  bigserial   PRIMARY KEY,
    run_id              bigint      NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
    device_id           text        NOT NULL,
    seq                 integer     NOT NULL,
    severity            smallint    NOT NULL,
    title               text        NOT NULL,
    summary             text        NOT NULL,
    timeline            jsonb       NOT NULL DEFAULT '[]',
    recommended_action  text        NOT NULL,
    links               jsonb       NOT NULL DEFAULT '[]',
    incident_id         bigint      REFERENCES incidents(id) ON DELETE SET NULL,
    note                text,
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT sweep_findings_severity CHECK (severity BETWEEN 1 AND 4)
);
CREATE INDEX sweep_findings_device ON sweep_findings (device_id, created_at);

ALTER TABLE actions ADD COLUMN finding_id bigint REFERENCES sweep_findings(id) ON DELETE SET NULL;
