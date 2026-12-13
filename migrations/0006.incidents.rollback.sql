UPDATE settings SET value = (value - 'min_level') WHERE key = 'notifications';
ALTER TABLE users ALTER COLUMN pages SET DEFAULT '{dashboard,alerts}';
UPDATE users SET pages = array_remove(pages, 'incidents'),
                 abilities = array_remove(array_remove(abilities, 'manage_incidents'), 'settings_incidents');
ALTER TABLE verdicts DROP COLUMN incident;
DROP TABLE incident_suggestions;
DROP TABLE incident_alerts;
DROP TABLE incidents;
DELETE FROM notifications WHERE kind = 'incident';
DELETE FROM settings_changes WHERE key LIKE 'incident:%';
