-- depends: 0002.finer-abilities
-- Short incident titles (batch 2, 12/10). New incidents already get them from the rules
-- ("<what> on <device> · <one detail>"); this rewrites the long ones already saved, where the whole
-- KSC text was in the title. Only Kaspersky "vendor_critical" incidents change; the events keep the full text.

-- One notice: "<name>: Event type: …(full text)… (<device>)"  ->  "<name> on <device> · <detail>"
UPDATE incidents
SET title = left(
        split_part(title, ': ', 1) || ' on ' || substring(title from '\(([^()]*)\)\s*$')
        || COALESCE(' · ' || left(regexp_replace(COALESCE(          -- the same order as rules._HINT_FIELDS
               (regexp_match(title, 'Server address: ([^\r\n]+)'))[1], (regexp_match(title, 'Object name: ([^\r\n]+)'))[1],
               (regexp_match(title, 'Additional: ([^\r\n]+)'))[1], (regexp_match(title, 'Error: ([^\r\n]+)'))[1],
               (regexp_match(title, 'Invalid user name: ([^\r\n]+)'))[1], (regexp_match(title, '\nName: ([^\r\n]+)'))[1],
               (regexp_match(title, 'Application: ([^\r\n]+)'))[1]),
               '\s*\([^()]*\)\s*$', ''), 60), ''),
        200),
    updated_at = now()
WHERE rule_id = 'vendor_critical' AND title LIKE '%Event type:%' AND title ~ '\(([^()]*)\)\s*$';

-- Several notices: "<name>: 3 notices (<device>)"  ->  "<name> on <device> · 3 notices"
UPDATE incidents
SET title = regexp_replace(title, '^(.*): (\d+) notices \(([^()]*)\)$', '\1 on \3 · \2 notices'),
    updated_at = now()
WHERE rule_id = 'vendor_critical' AND title ~ '^.*: \d+ notices \([^()]*\)$';

-- KSC status: "KSC status Critical: <reason> (<device>)"  ->  "KSC status Critical on <device>: <reason>"
UPDATE incidents
SET title = regexp_replace(title, '^KSC status Critical: (.*) \(([^()]*)\)$', 'KSC status Critical on \2: \1'),
    updated_at = now()
WHERE rule_id = 'vendor_critical' AND title ~ '^KSC status Critical: .* \([^()]*\)$';
