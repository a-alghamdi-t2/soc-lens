-- depends: 0007.no-alert-agent-severity
-- Batch 7 (12/13): the Events page. Events are filtered and sorted by when they happened on the device
-- (KSC's registration time when that is missing), so that time gets an index. Whoever can open Alerts can
-- open Events.
CREATE INDEX events_happened ON events (source_instance, (COALESCE(occurred_at, registered_at)) DESC, id DESC);

UPDATE users SET pages = array_append(pages, 'events') WHERE 'alerts' = ANY(pages) AND NOT 'events' = ANY(pages);
ALTER TABLE users ALTER COLUMN pages SET DEFAULT '{dashboard,alerts,incidents,events}';
COMMENT ON COLUMN users.pages IS 'dashboard|alerts|incidents|events|devices|actions|changelog|database';
