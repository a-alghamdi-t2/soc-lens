ALTER TABLE users ALTER COLUMN pages SET DEFAULT '{dashboard,alerts,incidents}';
UPDATE users SET pages = array_remove(pages, 'events');
DROP INDEX events_happened;
