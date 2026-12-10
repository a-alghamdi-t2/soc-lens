-- Back to one "change_settings" ability. request_actions and database simply disappear.

UPDATE users
SET abilities = ARRAY['change_settings'] || abilities
WHERE abilities && ARRAY['settings_collection', 'settings_health', 'settings_agent', 'settings_actions',
                         'settings_notifications', 'device_memory'];

UPDATE users
SET abilities = ARRAY(SELECT a FROM unnest(abilities) a
                      WHERE a IN ('change_settings', 'approve_actions', 'close_incidents', 'incident_emails')),
    pages = array_remove(pages, 'database');

COMMENT ON COLUMN users.pages IS NULL;
COMMENT ON COLUMN users.abilities IS NULL;
