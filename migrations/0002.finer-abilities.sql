-- depends: 0001.events-devices-checkpoints
-- Finer abilities (batch 1). "change_settings" is split by settings section; requesting an action
-- becomes its own ability. Nothing is taken away: whoever could do it before still can.
--   change_settings  -> view_settings, settings_collection, settings_health, settings_agent,
--                       settings_actions, settings_notifications, device_memory
--   the Actions page -> request_actions (requesting used to come with the page)
-- The new "database" page is not given to anyone; admins open every page anyway.

UPDATE users
SET abilities = array_remove(abilities, 'change_settings')
             || ARRAY['view_settings', 'settings_collection', 'settings_health', 'settings_agent',
                      'settings_actions', 'settings_notifications', 'device_memory']
WHERE 'change_settings' = ANY(abilities);

UPDATE users
SET abilities = abilities || ARRAY['request_actions']
WHERE 'actions' = ANY(pages) AND NOT 'request_actions' = ANY(abilities);

COMMENT ON COLUMN users.pages IS
    'dashboard|incidents|notifications|sweeps|devices|actions|changelog|database';
COMMENT ON COLUMN users.abilities IS
    'view_settings|settings_collection|settings_health|settings_agent|settings_actions|settings_notifications|'
    'device_memory|request_actions|approve_actions|close_incidents|incident_emails';
