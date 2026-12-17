# soc-lens database tables

All tables are created by one file: `migrations/0001.events-devices-checkpoints.sql`. Times are stored in UTC and shown in Asia/Riyadh.

Words used below:
- **source / source_instance:** where data comes from (`kaspersky`) and which KSC server (`lab2`). Every table that holds collected data has both, so two KSC servers never mix.
- **KSC field:** the Kaspersky Open API name the value comes from.
- **device key:** a device's KSC id (`hostname`, a GUID), or `name:<device name>` when KSC gave only a name.

## Overview

| Group | Tables |
|---|---|
| What we collect | `events`, `devices`, `checkpoints` |
| Alerts | `alerts`, `alert_events`, `event_types`, `event_type_ignores` |
| Incidents | `incidents`, `incident_alerts`, `incident_suggestions` |
| Settings | `settings`, `settings_changes` |
| Investigation agent | `agent_runs`, `verdicts`, `tool_calls`, `device_facts`, `device_fact_history` (`sweep_findings` and `device_reviews` were dropped with the sweeps by migration 0004, 12/10) |
| Actions | `actions` |
| Web app | `users`, `invites`, `sessions`, `notifications` |
| Migration tool | `_yoyo_*` tables (yoyo's own record of what was applied; don't edit) |

---

## What we collect

### events
One row per KSC event. Never stored twice (`source`, `source_instance`, `source_event_id` is unique).

| Column | Meaning | KSC field |
|---|---|---|
| id | Our number for the event (the one the agent cites) | |
| source_event_id | KSC's number (`event_db_id`) | event_db_id |
| collected_at | When soc-lens saved it | |
| occurred_at | When it happened | rise_time |
| registered_at | When KSC recorded it | registration_time |
| reporter_device_id / _name / _group / _ip | The device that sent the event | hostname, hostdn, group_name, KLEVP_EVENT_HOST_IP_ADDRESS |
| subject_device_id / _name | The device the event is **about** (usually the reporter; for server events about another device, that device) | |
| subject_match | How the subject was found: reporter, matched, no_match, several_matches, unknown | |
| product / product_version | Who reported it: KES, 1103 (Network Agent), 1093 (KSC) | product_name, product_displ_version |
| event_type / event_type_id / event_name | What kind of event | event_type, event_type_id, event_type_display_name |
| vendor_severity | Kaspersky's severity: 1 Info, 2 Warning, 3 Error, 4 Critical | GNRL_EA_SEVERITY |
| description | Kaspersky's full text | GNRL_EA_DESCRIPTION |
| task_name / task_id / task_state | The task it belongs to, and its new state | task_display_name, KLEVP_EVENT_GROUP_TASK_ID, task_new_state |
| sha256 / md5 | File hashes (threat events; backup events from their text) | GNRL_EA_PARAM_1, _9 |
| object_name | The file or object | GNRL_EA_PARAM_2 |
| threat_name | The threat | GNRL_EA_PARAM_5 |
| user_name | The user | GNRL_EA_PARAM_7 |
| detection_type | How it was detected | GNRL_EA_PARAM_8 |
| raw | The full KSC record, as received | |

### devices
One row per device: its current state, overwritten every refresh (every 15 minutes).

| Column | Meaning | KSC field |
|---|---|---|
| device_id | The device key | KLHST_WKS_HOSTNAME |
| first_seen_at | When soc-lens first saved it | |
| refreshed_at | Last refresh; an old value = KSC no longer lists it | |
| agent_id | Network Agent instance id | KLHST_INSTANCEID |
| device_name | Name in KSC (can be renamed there) | KLHST_WKS_DN |
| netbios_name / fqdn / windows_domain | Windows names | KLHST_WKS_WINHOSTNAME, _FQDN, _WINDOMAIN |
| group_id / group_name / group_path | KSC administration group | KLHST_WKS_GROUPID, name, grp_full_name |
| unassigned | In "Unassigned devices" | KLHST_WKS_FROM_UNASSIGNED |
| ip / connect_ip | The device's own IP address; the address KSC saw it connect from (usually the same; can differ behind NAT or a VPN; same in the lab) | KLHST_WKS_IP_LONG, _CONNECT_IP_LONG |
| last_visible | Last seen on the network | KLHST_WKS_LAST_VISIBLE |
| last_agent_contact | Last contact with KSC | KLHST_WKS_LAST_NAGENT_CONNECTED |
| last_info_update | Last info update | KLHST_WKS_LAST_INFOUDATE |
| status_bits | Status flags (bit 16 = protection installed) | KLHST_WKS_STATUS |
| protection_state / protection_error | Real-time protection state, error code | KLHST_WKS_RTP_STATE, _RTP_ERROR_CODE |
| bases_time | Date of the antivirus databases | KLHST_WKS_RTP_AV_BASES_TIME |
| last_update | Last update attempt | KLHST_WKS_LAST_UPDATE |
| last_full_scan | Last full scan | KLHST_WKS_LAST_FULLSCAN |
| virus_count / uncured_count | Threats found (total); not removed now | KLHST_WKS_VIRUS_COUNT, _UNCURED_COUNT |
| status_id / status_mask | KSC status (OK, Critical, Warning) and its reasons | KLHST_WKS_STATUS_ID, _STATUS_MASK |
| agent_version / protection_version | Network Agent and antivirus versions | KLHST_WKS_NAG_VERSION, _RTP_AV_VERSION |
| os_name / os_build | Operating system | KLHST_WKS_OS_NAME, _OS_BUILD_NUMBER |
| reboot_required | Restart pending | KLHST_WKS_RBT_REQUIRED |
| computer_type | Device type | KLHST_WKS_CTYPE |
| created_in_ksc | When KSC added it | KLHST_WKS_CREATED |
| raw | The full KSC record | |
| serial_number / manufacturer / cpu | From KSC's hardware inventory (migration 0009), matched by device name | HWInvStorageSrvViewName: SerialNumber, Manufacturer, CPU |
| memory_mb / disk_gb | Memory in MB, disk in GB (same source) | MemorySize, DiskSize |
| hardware_seen_at | When KSC last scanned the hardware | LastVisible |

### checkpoints
Bookmarks: how far a reader has got.

| Column | Meaning |
|---|---|
| stream | Which bookmark: `events` (the collector: highest KSC event number saved) or `grouping` (highest of our `events.id` grouped) |
| last_event_id | The bookmark |
| updated_at | When it moved |

---

Index `events_happened` (migration 0008): `(source_instance, COALESCE(occurred_at, registered_at) DESC, id DESC)`, for the Events page.

## Alerts (since 12/13, migration 0005)

### alerts
Events grouped per device and event type (threats: per device and file). Kaspersky's severity only (12/13): the agent's judgement is its incident decision.

| Column | Meaning |
|---|---|
| id | Alert number (ALR-12) |
| rule_id | threat (a detection chain) or event (any other type) |
| group_key | What its events share: device + type, or device + SHA256 |
| type_key / type_name | The event type (`event_types.type_key`) of its first event, and its name |
| title | Worked out from its events, e.g. "EICAR-Test-File on LAB-PC01 (removed)" |
| vendor_severity | Kaspersky's highest severity among its events (1–4) |
| status | open or closed. An open alert takes every later match; after closing, a new one opens |
| device_ids / device_names | The device |
| first_seen / last_seen, event_count, details | Its first and last event, how many, extra facts from the rule |
| closed_at / closed_by / close_note | Closed by a person: when, who, why ("Always ignored …" when closed that way) |
| created_at / updated_at | When opened; last changed |

### alert_events
Which events belong to which alert (`alert_id`, `event_id`).

### event_types
One row per event type seen, with its switches (Settings → Event types).

| Column | Meaning |
|---|---|
| source / source_instance / type_key | The type: KSC code + name, e.g. `KLPRCI_TaskState\|Failed` |
| event_type / name | KSC's code and name (no progress numbers) |
| ksc_severity | The highest Kaspersky severity seen for it |
| show_alert / send_agent | Show in Alerts; Send to agent (only with Show) |
| seen | false = shown as New until someone looks at it |
| event_count / first_seen / last_seen / sample_event_id | How many events, when, and the latest one as an example |
| updated_by / updated_at | Who last changed a switch |

### event_type_ignores
"Always ignore" on one device: (`type_key`, `device_id`, `device_name`, `created_by`, `created_at`). Events of that type on that device make no alert.

The old `incidents`, `incident_events`, `rule_notifications` and `notification_events` were removed or renamed by migration 0005. `verdicts`, `agent_runs`, `actions` and `resolve_suggestions` now have `alert_id`.

## Incidents (since 12/13, migration 0006)

### incidents
Real security problems, each holding one or more alerts (keys INC-3).

| Column | Meaning |
|---|---|
| id, source, source_instance | The incident |
| title / reason | Its title, and why it is an incident (the agent's or the person's words) |
| level / level_by | 1 Low, 2 Medium, 3 High, 4 Critical (names in Settings → Incident agent); 'agent' or the person who set it |
| status, closed_at / closed_by / close_note | open or closed, and who closed it, when, why |
| created_by | 'agent' or a person's email |
| device_ids / device_names, first_seen / last_seen, alert_count | From its alerts |
| created_at / updated_at | When opened; last changed |

### incident_alerts
Which alerts are in which incident (`incident_id`, `alert_id` unique: one incident per alert, `added_by`, `reason`, `run_id`, `added_at`).

### incident_suggestions
"Suggest" mode: what the agent would do, waiting for a person (`alert_id`, `incident_id` to join or NULL for a new one, `title`, `level`, `reason`, `status` pending/accepted/dismissed, `decided_by`, `decided_at`).

`verdicts.incident` holds the agent's decision with each review: `{is_incident, reason, level, join_incident, title}`.

## Settings

### settings
Values from the settings page (behaviour only; connections stay in `.env`).

| Column | Meaning |
|---|---|
| key | `health_checks`, `agent`, `actions` |
| value | The settings, as JSON |
| updated_at / updated_by | Last change |

### settings_changes
Every settings change.

| Column | Meaning |
|---|---|
| key | Which setting |
| old_value / new_value | Before and after |
| changed_at / changed_by | When and who |

---

## Investigation agent

The agent runs in two ways (`agent_runs.trigger`):

| Kind of run | Looks at | Answer saved in | Incident? |
|---|---|---|---|
| Incident review | One existing incident | `verdicts` (one row) | Yes, the one reviewed |
| Sweep | One device's new events | `agent_runs.summary` + `sweep_findings` (0 or more rows) | Only findings of severity 2+ get a new incident |

**links** = other incidents the answer is related to, each with a reason. **timeline** = the agent's step-by-step story, each step citing its event ids.

### agent_runs
One agent run: an incident review, or a sweep of one device's batch.

| Column | Meaning |
|---|---|
| id | Run number |
| device_id | The device key |
| trigger | incident (sweeps were removed, 12/10) |
| incident_id | The incident reviewed (incident runs) |
| first_event_id / last_event_id / event_count | The events given to it (our ids) |
| model | e.g. openai/gpt-oss-120b |
| prompt_tokens / completion_tokens | Input / output tokens, summed over all the run's calls to Groq (output includes the model's hidden thinking) |
| status | running, ok, failed (Groq or a crash), rejected (answer broke the checks twice) |
| error | Why it failed or was rejected |
| started_at / finished_at | Times |

### verdicts
An incident review's answer, saved only after every check passed.

| Column | Meaning |
|---|---|
| run_id / incident_id / device_id | Which run, incident and device |
| severity | The agent's severity (1–4) |
| summary | Plain explanation |
| timeline | Steps: [{time, what, event_ids}] |
| recommended_action | none, contact_user, check_with_it, or an action template's name (before 12/03 also full_scan, update_databases) |
| links | Related incidents: [{incident_id, reason}] |
| created_at | When saved |

### sweep_findings
Each notable thing a sweep found, with its own severity.

| Column | Meaning |
|---|---|
| run_id / device_id | Which sweep and device |
| seq | Its order in the answer |
| severity / title / summary / timeline / recommended_action / links | As in verdicts, plus a title |
| incident_id | The incident it belongs to: opened for it (with the other findings of the same sweep that share its events), or the older incident that already holds its events |
| note | Why it opened no incident, if so (e.g. "its events are already in incident #12") |
| created_at | When saved |

### tool_calls
Every tool the agent called: the evidence trail.

| Column | Meaning |
|---|---|
| run_id / seq | Which run, in which order |
| tool / arguments | What it asked |
| result | {ok, text}: what it got back |
| duration_ms / created_at | How long; when |

### device_reviews
The review bookmark (moved by code only, with a saved answer).

| Column | Meaning |
|---|---|
| device_id | The device key |
| last_event_id | The last of our `events.id` the sweep reviewed |
| reviewed_at | When it moved |

### device_facts
Device memory: notes about a device for future reviews.

| Column | Meaning |
|---|---|
| id | Fact number |
| device_id | The device key |
| kind | recent (expires after 30 days) or lasting (analysts only) |
| text | The fact |
| source_event_ids | The events it's based on |
| added_by | agent, or an analyst's name |
| locked | Only an analyst can change it |
| status | active or retired |
| version | Goes up with each change |
| expires_at | When a recent fact expires |
| created_at / updated_at | Times |

### device_fact_history
Every version of every fact, with who and why.

| Column | Meaning |
|---|---|
| fact_id / version | Which fact, which version |
| kind / text / status / locked | The fact as it was |
| reason | Why it changed |
| source_event_ids | Its events |
| changed_by / changed_at | Who and when |

### resolve_suggestions
"Looks resolved": the agent thinks later events show an open incident's problem is gone. Code closes nothing.

| Column | Meaning |
|---|---|
| run_id | The agent run that said so |
| incident_id / device_id | Which incident, on which device |
| reason / event_ids | Why, and the events that show it |
| status | open, accepted (someone closed the incident from it) or dismissed |
| decided_by / decided_at | Who and when |

### fact_proposals
The agent's memory changes waiting for a person (agent setting "facts need approval", on by default).

| Column | Meaning |
|---|---|
| device_id / run_id | Which device; which agent run suggested it |
| action | add, change or retire |
| fact_id | The fact it changes or retires |
| text / reason / source_event_ids | The suggested wording, why, and its events |
| status | waiting, approved or rejected |
| decided_by / decided_at / decision_note | Who decided, when, and an optional note |

---

## Actions

### action_templates
KSC's tasks, read by the collector (`--actions`) every cycle (12/03). The Actions page offers those whose name starts with the prefix (setting `action_prefix`). soc-lens's own copies are never saved.

| Column | Meaning |
|---|---|
| task_id | KSC's task id |
| name | Its name in KSC now |
| in_ksc | false = deleted in KSC (kept so its settings come back if it reappears) |
| agent_can_suggest | The agent sees it (Settings → Actions; on by default) |
| when_to_use | Shown to the agent next to the name |
| first_seen / last_seen | When the collector first and last saw it |

### actions
Actions on devices: requested, approved by a person, run in KSC by copying a template.

| Column | Meaning |
|---|---|
| id | Action number |
| template_task_id / template_name | The template to copy, and its name when requested |
| device_ids / device_names | Target devices |
| reason | Why |
| requested_by / requested_at | An analyst's name or agent; when |
| agent_run_id / incident_id | The review that suggested it; its incident (finding_id dropped by migration 0004) |
| status | pending, approved, rejected, in_progress, done, failed |
| decided_by / decided_at / decision_note | Who approved or rejected it, when, note |
| ksc_task_id | Our copy in KSC |
| started_at / finished_at | Times |
| results | Per device: state, start, finish, KSC text, event number |
| last_event_id | The run's last KSC event (the copy is deleted after the collector saves it) |
| task_deleted_at | When our copy was deleted |
| error | Why it failed |

---

## Web app

### users
People who can sign in. The first admin comes from .env once; everyone else by invite.

| Column | Meaning |
|---|---|
| id | User number |
| email | Lowercase; one account per email |
| name | Shown in the app |
| password_hash | argon2 hash; the password itself is never stored |
| is_admin | Can open every page, do everything, and manage users |
| pages | Pages they may open (dashboard, incidents, notifications, devices, actions, changelog, database). New people: dashboard, incidents |
| abilities | What they may do. Settings: view_settings (see, read-only), settings_collection, settings_health, settings_agent, settings_actions, settings_notifications (change one section each; changing includes seeing). Work: request_actions, approve_actions, close_incidents, device_memory, incident_emails = "Get emails". `change_settings` was split by migration 0002 (12/10): whoever had it got all seven settings abilities, and whoever had the Actions page got request_actions |
| email_incidents / email_weekly | Their own choice (Account page): incident emails, weekly report. Used only if they are admin or have "Get emails" |
| disabled | Turned off: cannot sign in, signed out at once |
| failed_logins / locked_until | Wrong passwords in a row; 5 lock the account for 15 minutes |
| created_at / created_by | When; which admin (or `.env`) |
| last_login_at | Last sign-in |
| password_changed_at | Last password change |

### invites
Links sent by email: an invite (new person) or a password reset. They work once and expire (invite 48 h, reset 2 h).

| Column | Meaning |
|---|---|
| id | Link number |
| kind | invite or reset |
| email | Who it is for |
| token_hash | sha256 of the link's secret (the secret is only in the email) |
| created_by / created_at | Which admin, when |
| expires_at | After this the link does nothing |
| used_at / revoked_at | Used, or cancelled (also when a newer link for the same email is sent) |

### sessions
Signed-in browsers. Ends after 12 hours, on sign-out, on a password change (other browsers) or when the account is turned off.

| Column | Meaning |
|---|---|
| token_hash | sha256 of the cookie's secret |
| user_id | Whose |
| created_at / expires_at / last_seen_at | Times |

User changes (created, invite sent, pages or abilities changed, turned off, password changed) are written to `settings_changes` with key `user:<email>`, and closing or reopening an incident with key `incident:<number>`, so the change log shows them too.

### notifications
Emails soc-lens sent or tried to: incident emails and weekly reports (step 8e).

| Column | Meaning |
|---|---|
| id | Number |
| kind | incident or weekly |
| incident_ids | Incident emails: the incidents in it (each incident is emailed once) |
| period | Weekly: the report's date, e.g. 2026-12-06 |
| recipients | Who got it |
| subject | The email's subject |
| status | sent, failed (tried again, at most 3 times), no_recipients (nobody to send to; not tried again) |
| error | Why some or all sends failed |
| created_at | When |

