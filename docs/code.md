# soc-lens code, batch by batch

Two packages under `src/`:
- **`soc_core`**: parts that don't know Kaspersky (database, settings, grouping engine, agent memory, the model client).
- **`source_kaspersky`**: everything that knows KSC (reading it, its fields, rules, the agent's view, actions).
- **`soc_web`**: the web app's server (FastAPI). The pages themselves are a React app in `web/`.

Scripts in `scripts/` are the commands you run until the UI exists.

## How it all runs

One loop, `python -m source_kaspersky.collect --every 60 --agent --actions`, every 60 seconds:

1. **Collect:** ask KSC for new events (and devices every 15 min), save them. *(batch 2)*
2. **Group:** put the new events into incidents. *(batch 3)*
3. **Agent:** review new or changed incidents (sweeps were removed on 12/10).
4. **Actions:** follow approved scans or updates, then clean up. *(batch 7)*

Health (batch 4) is computed when someone asks (scripts, agent, chat). The chat (batch 6) is a separate window.

The web app is a second process, `python -m soc_web` *(batch 8)*: it reads the same database and serves the pages.

---

## Batch 1: Foundation

| File | What it does |
|---|---|
| `soc_core/settings.py` | Reads `.env`: `CoreSettings` (database URLs, `EVENT_SOURCE`, Groq key, model, reasoning, output limit). `get_settings()` |
| `soc_core/db.py` | `connect(url)` opens a database connection (works with Neon's pooler). `apply_migrations(url)` creates or updates tables with yoyo |
| `soc_core/app_settings.py` | `get_setting(key)` / `set_setting(key, value, by)`: settings-page values in `settings`; each change also goes to `settings_changes` |
| `migrations/0001...sql` | All tables (see `tables.md`) |

Scripts: `migrate.py` (create or update the tables), `settings.py` (show or change the agent's settings).

---

## Batch 2: Collecting from KSC

| File | What it does |
|---|---|
| `source_kaspersky/settings.py` | `KasperskySettings` from `.env` (`KASPERSKY_*`): KSC address, certificate, instance name, login |
| `schema.py` | The shapes, checked by pydantic: `Event`, `Device` (with helpers like `protection_installed`), `Checkpoint` (`ask_after`: where to continue). `utc_now()` |
| `parse.py` | KSC record → our shape. `parse_event` (fields, hashes, the backup event's text), `parse_device`. `resolve_subject` finds the device an event is **about**, never guessing. Helpers: `to_utc`, `ip_from_number` (KSC stores IPs as numbers), `text_fields` (reads "Key: value" text) |
| `client.py` | `KscClient`: the real KSC Open API. `read_devices`, `highest_event_id`, `read_events_after(n)` |
| `fake.py` | `FakeKsc`: same three calls, from saved lab files (for tests and trying things without KSC) |
| `store.py` | Database side: `save_devices`, `load_devices`, `load_checkpoint`, `save_events_page` (a page of events + the bookmark in one transaction; never twice). `_check_skipped` warns when a re-read event differs. `reparse_events` re-parses stored `raw` |
| `collector.py` | `collect_once`: one cycle: devices (if due), then events after the bookmark, in pages of 500, re-reading 50 below the bookmark as a safety margin; skips events older than the start date (`CollectionSettings`, Settings → Collection). Returns a `Summary` |
| `collect.py` | The loop and its command line. `run_cycle` (collect, then group, one database wake-up). `loop` (every N seconds; touches the database only when there's something new; calls the agent and actions steps). `AgentTimer` (when the agent should run). `make_source`, `make_model` |

Script: `reprocess.py` (`--rejudge`: recompute incident titles and Kaspersky severity; `--yes`: lab only, re-parse everything and rebuild incidents).

---

## Batch 3: Grouping into incidents

| File | What it does |
|---|---|
| `soc_core/incidents.py` | The engine, not Kaspersky-specific. `group_new_events`: for each new event, ask the rules for a `Match` (rule, group key, window), attach it to an open incident with the same key inside the window or open a new one; then ask the rules once per touched incident for a `Verdict` (title, details). Sets Kaspersky's severity. `_spread` opens or updates a spread incident when the same file is on several devices. `rejudge` (recompute, same IDs), `reset_grouping` (lab: start over). Its bookmark is the `grouping` checkpoint |
| `source_kaspersky/rules.py` | `KasperskyRules`: `match` (which rule, group key, entry point) and `judge` (title and details: e.g. "(removed)" / "(NOT removed)"; KSC status reason as the title) for threat, update_failed, vendor_critical; threat_spread |

---

## Batch 4: Device checks (health)

| File | What it does |
|---|---|
| `source_kaspersky/health.py` | 10 checks (`check_antivirus_installed`, `check_protection_running`, `check_databases_up_to_date`, ... ; 8 on by default), each returning pass/fail with a reason. `HealthSettings`: on/off, weight (enabled weights must add up to 100), critical flag, limits (days). `evaluate(device)` gives a `DeviceHealth`: score, critical, results. `equal_weights`, `default_settings`, `load_settings`, `save_settings` |

Script: `health.py` (each device's score and failed checks).

---

## Batch 5: Investigation agent

| File | What it does |
|---|---|
| `soc_core/agent_settings.py` | `AgentSettings`: fact expiry, approval of memory changes, tool-call limits, retries, runs per cycle, time zone. `load_` / `save_agent_settings` |
| `soc_core/memory.py` | Device memory. `active_facts`, `add_fact`, `change_fact`, `retire_fact` (each writes history); `analyst_update` (analysts only: lasting, lock). The agent can't touch locked facts |
| `soc_core/llm.py` | Talking to the model. `GroqModel.chat` (sends the conversation and tools; waits and retries when Groq says "wait"; sets the output limit). `ScriptedModel` (fake for tests). `ChatResponse`, `ToolCall`, `ssl_context` (trusted certificates) |
| `source_kaspersky/agent_context.py` | What the agent is given. `select_incident_events`, `open_incidents`, `counters`. `fold` (identical events → one line), `event_json` / `render_events` (each event as one JSON line; `text_details`, `_without_repeats`). `AgentContext.render` (header with device state + NOT REPORTING line, open incidents, memory, events). `build_context`, `context_for_incident` |
| `source_kaspersky/field_guide.py` | What event fields mean (our JSON keys and Kaspersky's detail labels), shared by both agents' instructions; `own_action_sql` labels events of soc-lens's own KSC tasks (`from_soc_lens`) |
| `source_kaspersky/agent_tools.py` | The agent's six read-only tools: `get_events`, `get_event_raw`, `get_device`, `get_incidents`, `find_related`, `get_fleet_stats`. `Tool.schema` (the description sent to the model), `run_tool` (runs one; errors come back as text). `_device` finds a device by name or id, never guessing |
| `source_kaspersky/agent.py` | One run. The answer (`IncidentVerdict`). The instructions (`incident_prompt`, built on `_base`). `run_agent`: saves a run row, loops model ↔ tools (up to the limit), then `parse_answer` + `check_answer` (shape, event IDs, links, memory), one repair try, and `_save` in one transaction (verdict, looks-resolved suggestions, memory changes, a pending action request, the caller's step) |
| `source_kaspersky/agent_loop.py` | The agent on its own. `agent_step`: the incident queue (`incidents_to_review`), up to the runs-per-cycle cap. `_may_try` (retry after 30 min, stop after 3 failures) |

Scripts: `agent_context.py` (print exactly what the agent sees), `agent_tool.py` (call one tool by hand), `agent_run.py` (one run by hand), `agent_history.py` (review a device's older events), `facts.py` (list or retire facts).

---

## Batch 6: Chat agent

| File | What it does |
|---|---|
| `source_kaspersky/chat.py` | `chat_turn`: answers one question (model ↔ tools), keeps the conversation in memory, writes nothing. Tools: the agent's six plus `search_devices`, `search_events`, `list_incidents`, `get_incident`, `get_health_summary`. `chat_prompt`: its instructions |

Script: `chat.py` (the terminal chat).

---

## Batch 7: Actions

| File | What it does |
|---|---|
| `source_kaspersky/ksc_tasks.py` | KSC task calls: `KscTasks.list_tasks` (every KSC task: the templates), `copy_template` (copy an admin's template for chosen devices, manual start), `run`, `host_states` (each device's latest state), `delete` |
| `source_kaspersky/actions.py` | Templates: `sync_templates` (save KSC's list; deleted ones fail their waiting requests), `templates` (on offer: matching the prefix), `agent_templates` (ticked for the agent), `set_template`, `load_prefix` / `save_prefix`. `request_action` (a template; analyst or agent; no duplicates), `approve` / `reject` (a person), `start_action` (copy + start), `follow_action` (per device: not started yet → running → finished / failed; timeout 24 h), `cleanup_action` (delete the copy after its events are saved), `actions_step` (one pass, from the loop) |

Script: `actions.py` (templates, list, show, request, approve and start, reject). The collector's `TemplateWatch` reads KSC's task list every cycle with `--actions` and writes only when it changed.

---

## Batch 8a: Web app base (sign-in, users, invites)

| File | What it does |
|---|---|
| `soc_web/settings.py` | `WebSettings` from .env: the public address, the first admin, the mail server (SMTP) |
| `soc_web/users.py` | Users, email links and sessions: `bootstrap_admin` (first admin from .env, once), `sign_in` (5 wrong passwords lock 15 min), `create_link` / `use_link` (invite or reset, once, expiring), `update_user` (pages, abilities, admin, turned off; an admin can't remove their own admin), `start_session` / `session_user`. Every change goes to `settings_changes` |
| `soc_web/mail.py` | The soc-lens email design (`link_email`, `test_email`) and `send` through SMTP |
| `soc_web/app.py` | The API: sign in/out, me, password, links, users (admins only), test email. Checks the session cookie and the `X-Requested-With` header; `need_page` / `need_ability` for later pages. Serves `web/dist` |
| `soc_web/__main__.py` | `python -m soc_web` starts it |
| `web/src/` | The React app: `App.jsx` (pages and who may open them), `components/Shell.jsx` (menu on the left, page on the right), `components/Switch.jsx` (the on/off switch), `pages/SignIn.jsx`, `pages/SetPassword.jsx` (invite and reset links), `pages/Users.jsx`, `pages/Settings.jsx`, `pages/Account.jsx`, `styles.css` (the look) |
| `web/dist/` | The built app (made by `npm run build`); the server sends these files |

Script: `web_users.py` (list users; print a password-reset link when no email works, e.g. the admin forgot the password).

---

## Batch 8b: Data pages (dashboard, incidents, sweeps, devices, Ask)

| File | What it does |
|---|---|
| `soc_web/views.py` | What the pages show, read from the database: `dashboard` (counts, both severities, events per day and by time of day, latest sweep summary, device health, checks), `incidents_list` / `incident_detail` (events, agent reviews, actions), `set_incident_status` (close with a note, reopen; logged), `sweeps_list` / `sweep_detail`, `devices_list` / `device_detail` (health checks, facts, incidents, events, sweeps) |
| `soc_web/ask.py` | The Ask bar: runs the chat agent's `chat_turn`; conversations stay in memory only (30 min, per person) |
| `soc_web/data_routes.py` | The API for those pages; each route checks the page (and `close_incidents` for closing) |
| `web/src/pages/Dashboard.jsx` | Overview: four summary cards, incidents that need attention, agent findings, device health, events chart, time-of-day map |
| `web/src/pages/Incidents.jsx` | The three tabs, open/closed, search, list and detail (close / reopen) |
| `web/src/pages/Sweeps.jsx` / `Devices.jsx` | Sweep runs with findings; devices (cards, filters) and one device's page |
| `web/src/components/Bits.jsx` | Severity pills, the segmented ring, the answer renderer (no HTML trusted) |

Pages refresh every 60 seconds, only while the browser tab is visible.

---

## Batch 8c: Actions, settings and the change log

| File | What it does |
|---|---|
| `source_kaspersky/ksc_status.py` | KSC's own verdict on a device (12/10): `status` (OK / Critical / Warning from KLHST_WKS_STATUS_ID) and `reasons` (the KLHST_WKS_STATUS_MASK bits in plain words, from the KSC 14 Open API docs) |
| `soc_web/database.py` | The Database page (12/10): `tables`, `table` (columns + newest 50 rows), `run_query` (one statement that returns rows, wrapped in `SELECT * FROM (…) LIMIT 51 OFFSET …`, sent prepared so a second statement can't run, on its own connection in a READ ONLY transaction, 10 s timeout, 50 rows a page with a total if counting is quick, up to 10,000 for a CSV, always rolled back; the first page is logged as `database:query`) |
| `web/src/components/Pager.jsx` | Previous / Next under a list, "51–100 of 863" (12/10) |
| `web/src/components/Confirm.jsx` | The "are you sure?" pop-up, drawn on the page body (12/10) |
| `soc_web/database_routes.py` | `/api/database/tables`, `/tables/{name}`, `/query` (page `database`) |
| `soc_web/manage.py` | `actions_list`, `request` (needs "Request actions"), `decide` (approve or reject; needs "Approve actions"), `settings_all` / `save` (health checks, agent, action runner; each checked by its model before saving), `changelog` (settings_changes, newest first, by kind or search) |
| `soc_web/manage_routes.py` | The API for those |
| `web/src/pages/Actions.jsx` | Templates (prefix, with a confirm pop-up), new request (a template, devices, reason), approve / reject, per-device progress |
| `web/src/theme.js` | Light or dark (12/05): follows the computer the first time, then remembers the choice in the browser |
| `web/src/components/Toast.jsx` | The confirmation after every change: `toast(title, detail)`, `toast.error(...)`; a drawn check, a ring and sparks, then it slides away |
| `web/src/components/Detail.jsx` | Calm parts for the pop-ups: `Fold` (open on demand), `Clamp` (two lines, More), `Steps`, `Rec` (recommended action chip), `FindingCard` |
| `web/src/components/Popup.jsx` | The centered window that opens one incident, notification or sweep (12/05); closes with X, Esc or a click outside |
| `web/src/components/Suggested.jsx` | Actions where the agent suggested them (sweep findings, incidents), with Approve and Reject |
| `web/src/pages/ChangeLog.jsx` | Every change: who, when, and what changed (old → new) |
| `web/src/pages/SettingsForms.jsx` | Settings tabs: Health checks (on, weight, critical, thresholds; total must be 100), Agent, Actions (what the agent may suggest, and when; the action runner) |

Reading the templates from KSC, starting and following an approved action is the collector's job (`--actions`, batch 7).

---

## Batch 8e: Incident emails and the weekly report

| File | What it does |
|---

## UI redesign (12/02)

| File | What it does |
|---|---|
| `web/src/styles.css` | The new look, written from scratch: colour tokens, buttons, inputs, tables, cards, the menu and top bar, the Ask panel |
| `web/src/components/Shell.jsx` | Menu (Monitor, Respond, counts), top bar (where you are, the Ask box, the KSC badge), the page |
| `web/src/components/Ask.jsx` | Ask soc-lens as a panel on the right (Ctrl K); keeps the conversation between pages |
| `web/src/components/Logo.jsx`, `Loader.jsx` | The shield-lens mark; while loading, its lens turns |
| `web/src/components/Lists.jsx` | `IncidentTable` (one table for Overview, Incidents and a device), `EventTimeline` |
| `web/src/components/Bits.jsx` | `KSev` (Kaspersky severity), `ASev` (the agent's, as 4 bars and "3/4"), `Source`, `Device`, `HealthBar`, `PageHead`, `Answer` |
| `soc_web/views.py` | `menu_counts`: open incidents, actions waiting, and when the last new event was saved (only for pages the person may open). Incident search also takes "INC-23" |
| `soc_web/data_routes.py` | `GET /api/counts` for the menu and the KSC badge; `/api/me` also gives the instance name |
| `soc_web/mail.py`, `notify.py` | Emails in the new look; the logo is a small PNG sent inside the email (`MARK_PNG`), because mail apps block SVG and remote pictures |

---|---|
| `soc_web/notify.py` | `NotifySettings` (the `notifications` setting), `recipients`, `due_incidents` (the rules against flooding), `incident_email` / `weekly_email` (the soc-lens designs), `incident_step` / `weekly_step` / `notify_step` (one pass), `Notifier` (runs a pass every minute inside the web app), `test_email` |
| `web/src/pages/SettingsForms.jsx` | The Notifications tab: on/off, sources, both severity levels, waits, weekly day and hour, example emails, latest emails |
| `web/src/pages/Account.jsx` | Each person's two email switches |

---

## Lab-only scripts (used while exploring KSC; not part of the running system)

| Script | What it did |
|---|---|
| `ksc_probe.py` | First read-only look at the KSC API: devices and events, saved to JSON |
| `ksc_action_test.py` | Started an existing task and followed each device's state |
| `ksc_hw_probe.py` | Read-only: can serial numbers from the KSC hardware inventory be matched to devices by name (12/17) |
| `ksc_scan_test.py` | Copied a scan template for one device, ran it, deleted the copy |
| `collect-samples.ps1` | Read Kaspersky event samples from a laptop's Windows logs, with names masked |

---

## Agent step 2 (12/02)

| File | What it does |
|---|---|
| `source_kaspersky/agent.py` | New instructions (after the incident, cause first, important facts, resolves); the `resolves` answer field and its checks; memory changes wait in `fact_proposals` when approval is on (identical repeats skipped) |
| `source_kaspersky/agent_loop.py` | `open_finding_incidents`: findings sharing events become one incident; each finding saved as a review; the "already in incident #N" note |
| `source_kaspersky/chat.py` | `get_incident` lists every finding of a sweep-opened incident |
| `soc_core/memory.py` | `waiting_proposals`, `decide_proposal` (approve with edited wording, or reject), `is_repeat` |
| `soc_core/agent_settings.py` | `facts_need_approval` (on) |
| `soc_web/views.py` | `device_memory`, `decide_fact_proposal`, `edit_fact`, `delete_fact`, `decide_resolve`; incident page gets `findings` and `resolve`; lists get `looks_resolved` |
| `soc_web/data_routes.py` | `POST /api/incidents/{id}/resolve/{sid}/accept|dismiss`, `POST /api/memory/{id}/approve|reject`, `PATCH` and `DELETE /api/facts/{id}` |
| `web/src/components/Memory.jsx` | The memory panel used on the sweep and device pages |

---

## Under a path behind a reverse proxy (12/03)

| File | What it does |
|---|---|
| `soc_web/settings.py` | `base_path` and `public_url`, both from `WEB_PUBLIC_URL` |
| `soc_web/app.py` | `under_base_path`: /soclens/... reaches the normal routes (a proxy that strips the path works too); the page is served with its path; cookie path |
| `web/vite.config.js` | `base: './'`: relative file names in the build |
| `web/src/api.js` | `BASE` (read from the page) in front of every API call |
| `web/src/main.jsx` | the router's `basename` |
| `tests/web/test_base_path.py` | pages, files, API, cookie, links under /soclens; the stripping proxy; the root unchanged |

---

## Agent step 3 (12/03)

| File | What it does |
|---|---|
| `source_kaspersky/chat.py` | New instructions; "now" refreshed every question; `_answer` loop; the citation check with one repair |
| `source_kaspersky/citations.py` (new) | `normalise` (#12 to INC-12), `cited`, `seen`, `unchecked` |
| `soc_web/ask.py` | Returns `unchecked` |
| `web/src/components/Bits.jsx`, `Ask.jsx` | INC links, italics, the "could not be checked" note |
| `tests/kaspersky/test_chat.py`, `test_citations.py` | Fresh time, instructions, repair, note, numbers from earlier questions |

---

## Notifications for our own rules (12/03)

| File | What it does |
|---|---|
| `soc_core/incidents.py` | `Match.notify`: such matches are grouped into `rule_notifications`; a handled one is never reused; spread incidents are entry C |
| `source_kaspersky/rules.py` | `update_failed` makes notifications |
| `source_kaspersky/agent_context.py` | The agent's "update failures" count comes from the notifications |
| `soc_web/views.py`, `data_routes.py` | `/api/notifications` (list, one, mark handled or new), menu count |
| `soc_web/manage_routes.py` | The email log moved to `/api/emails` |
| `soc_web/notify.py` | "rules" left the default email sources; weekly report line |
| `soc_web/users.py` | Page "notifications"; new people get it |
| `web/src/pages/Notifications.jsx` (new) | The page |
| `web/src/api.js`, `Shell.jsx` | Menu entry; `refreshCounts` after a change |

---

## Batch 5: alerts and event types (12/13)

| File | What it does |
|---|---|
| `migrations/0005.alerts-and-event-types.sql` (+ rollback) | Renames incidents to alerts, deletes the old incidents, notifications, reviews and suggestions, adds `event_types` and `event_type_ignores`, moves the grouping bookmark to the newest event, renames pages and abilities |
| `soc_core/alerts.py` (was `incidents.py`) | `group_new_events`: counts event types, then puts each shown event in the open alert of its device + type (or opens one), respects per-device ignores, sets "looks resolved" aside when events join. `backfill_event_types`, `rejudge`, `reset_grouping` |
| `source_kaspersky/rules.py` | `event_type` (code + name), `defaults` (the agreed starting switches), `match` (threat or event), `judge` (titles; task name first for task states) |
| `source_kaspersky/agent_loop.py` | The queue: alerts whose type has Send on; re-review at most hourly |
| `source_kaspersky/agent_context.py` | Detections and update failures counted from the events |
| `source_kaspersky/chat.py` | Alert tools show the event type |
| `soc_web/event_types.py` (new) | Settings → Event types list and switches, Seen, Always ignore, unignore |
| `soc_web/views.py`, `data_routes.py`, `manage_routes.py` | Alert list by type, device, status, looks resolved; the type dashboard; `/alerts/{id}/ignore`; `/settings/event-types`; Notifications removed; menu count of new types |
| `soc_web/notify.py` | Incident emails paused; weekly report on alerts |
| `soc_web/users.py` | Pages without notifications; ability `settings_event_types` |
| `web/src/pages/Alerts.jsx` | Type dashboard, filters, Always ignore pop-up |
| `web/src/pages/EventTypes.jsx` (new) | Settings → Event types |
| `web/src/pages/Dashboard.jsx`, `Settings.jsx`, `SettingsForms.jsx`, `ChangeLog.jsx`, `Account.jsx`, `components/*` | Severity bar, new types in "Needs you", paused emails, change log kinds, type tags |
| `tests/kaspersky/test_grouping.py`, `tests/web/test_pages.py`, `test_notify.py`, `test_migration_alerts.py` (new) | The new behaviour and the migration |

---

## Batch 6: incidents and the incident agent (12/13)

| File | What it does |
|---|---|
| `migrations/0006.incidents.sql` (+ rollback) | `incidents`, `incident_alerts`, `incident_suggestions`, `verdicts.incident`; pages and abilities; email settings to `min_level` |
| `soc_core/incident_settings.py` (new) | `IncidentSettings`: mode, definition, the 4 levels |
| `soc_core/incidents.py` (new) | `open_incident`, `add_alert` (moves, reopens, raises the agent's level), `remove_alert`, `set_status`, `set_level`, `apply_agent_decision` (open or suggest), `decide_suggestion` |
| `source_kaspersky/agent.py` | `IncidentDecision` in the answer, the team's definition and levels in the instructions, `_check_incident`, saved with the review and applied |
| `source_kaspersky/agent_context.py` | `incidents_for`: open incidents (and the alert's own) with types, threats and hashes, shown to the agent |
| `source_kaspersky/chat.py`, `citations.py` | `list_incidents`, `get_incident`; INC- keys checked like ALR- |
| `soc_web/incident_views.py`, `incident_routes.py` (new) | Incidents list and detail, Move to incident, take out, title and level, close and reopen, suggestions |
| `soc_web/notify.py` | Incident emails from a level; the weekly report counts incidents |
| `soc_web/views.py`, `data_routes.py`, `manage.py`, `users.py`, `app.py` | Alerts carry their incident; counts; Overview; settings; abilities |
| `web/src/pages/Incidents.jsx` (new) | The page, the detail, the agent's suggestions |
| `web/src/pages/Alerts.jsx`, `Dashboard.jsx`, `SettingsForms.jsx`, `Settings.jsx`, `ChangeLog.jsx`, `Account.jsx`, `components/*` | The incident part and Move to incident, the Overview card, Settings → Incident agent, incident emails, INC links |
| `tests/kaspersky/test_incidents.py`, `tests/web/test_incident_pages.py`, `tests/web/test_migration_alerts.py` | The agent's decisions, the page, emails, the migration |
| `migrations/0007.no-alert-agent-severity.sql` (+ rollback) | Drops `alerts.agent_severity` and `verdicts.severity`: alerts keep Kaspersky's severity; the agent's judgement is the incident level |

---

## Batch 7: the Events page (12/13)

| File | What it does |
|---|---|
| `migrations/0008.events-page.sql` (+ rollback) | Index on when events happened; the Events page for whoever has Alerts |
| `soc_web/event_views.py` (new) | `Filters`, `window` (ranges in local time), `events_list`, `events_summary` (chart, totals, top types and devices), `events_options`, `event_detail`, `events_csv` |
| `soc_web/event_routes.py` (new) | `/api/events`, `/summary`, `/options`, `/export`, `/{id}` |
| `source_kaspersky/rules.py` | `TYPE_KEY_SQL`: the event type key in SQL, the same as `event_type` |
| `soc_web/users.py`, `app.py` | The `events` page |
| `web/src/pages/Events.jsx` (new) | Filters, chart, top lists, the list, one event, CSV |
| `web/src/pages/Devices.jsx`, `Alerts.jsx`, `api.js`, `App.jsx`, `styles.css` | "See events" links, the menu |
| `tests/web/test_event_pages.py` (new), `tests/kaspersky/test_grouping.py`, `tests/web/test_migration_alerts.py` | The page, the SQL type key, migration 0008 |


## Batch 8: the UI pass (12/13)

- `web/package.json`: adds `lucide-react` (icons) and `@fontsource/ibm-plex-sans` (font). `web/dist` is built and committed, so the server needs no npm.
- `web/src/styles.css`: new colour tokens for both themes, flat surfaces, and a "Batch 8" layer at the end (sidebar, buttons, inputs, tables, `Select`, Overview, toolbars, level squares).
- `web/src/components/Icon.jsx`: our icon names mapped onto Lucide icons.
- `web/src/components/Select.jsx` (new): the dropdown used on every page; it replaces every native `<select>`.
- Pages rewritten or restyled: Overview (`Dashboard.jsx`), Alerts, Incidents, Events, Devices, Actions, Event types, Users, Change log, Settings forms, sign-in.
- `src/source_kaspersky/rules.py`: alert titles end with `: hint` or ` (N notices)` instead of ` · …`.
- `src/soc_web/views.py`: the alerts list also returns `open` and `closed` counts, for the Open / Closed tabs.
- Batch 8b: `components/Logo.jsx` (new viewfinder mark and its loading spinner), `components/LoadingLine.jsx` (new), `api.js` (counts running calls; `quiet: true` for background refreshes), `useData.js` (refreshes are quiet), `web/public/favicon.svg`, equal-height rows on the Overview, Devices detail and Database pages.
- Batch 8c: `components/Detail.jsx` (`Clamp` measures if text is really cut; `By`, `Said` for who wrote it; `DeviceNames`), compact incident alerts (`Incidents.jsx`), `users.show_names` (emails to names in incident, alert and action views), `DELETE /api/users/{id}` (`users.delete_user`, not yourself, logged), KSC product codes as names on the Events page and in the CSV (`event_views.product_name`), emails with the new mark, colours and font (`mail.py`, `notify.py`; long device lists cut to three and "N more"), favicon address `favicon.svg?v=2`.
- 12/17, device hardware: `migrations/0009.device-hardware.sql`, `source_kaspersky/hardware.py` (name matching), `client.read_hardware` (SrvView `HWInvStorageSrvViewName`), `fake.read_hardware` (`tests/fixtures/kaspersky/lab_hardware.json`), `store.save_hardware`, collector step `_refresh_hardware`, `views._hardware` (device page and the serial search on Devices).
- 12/17, items 2-5: `views.action_devices` (New request filters: group, critical, failing, not reporting, KSC status, serial), `manage.request(approve_now=...)` (approvers approve in one step; `left_out` names devices that already had an open request), `pages/Actions.jsx` (filters incl. "Failing" checks: devices failing all the chosen ones, Select all shown, Clear, full names, one Run button), `components/Select.jsx` multi-choice, `csv.js` + Devices › Download CSV (the filtered list), device names wrap instead of being cut.
