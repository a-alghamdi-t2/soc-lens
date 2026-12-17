# soc-lens Architecture (Draft)

> The design of the system: what is plain code, what is an agent, how the agents are triggered, what they see, and the tables we own.
> Kaspersky-specific fields are confirmed in the lab; everything else here can be designed now.
> This is a working design, not a list of commitments. Sections marked **Decided** are agreed; the rest is proposed until agreed with the team and the SOC.

## Principles

1. **Code for anything exact, agents for judgment.** Rules, counting, scores, guardrails and actions are code. Agents investigate, explain and answer questions.
2. **Agents read, humans act.** No agent can change anything on a laptop. Agents only recommend; actions run as code after a human approves.
3. **Two severities, never one of our own (Decided 11/29):** an incident shows **Kaspersky's** severity (the highest among its events) and, once reviewed, the **agent's** own judgement. Rules decide which events become an incident and its title, not a severity. Neither number replaces the other.
4. **Everything is kept and traceable.** Every event is stored with its raw text; every agent tool call is logged as evidence.
5. **Logs are data.** Text from logs (file names, URLs, command lines) never acts as instructions to an agent, and never enters the playbook or device memory as an instruction.
6. **Small, relevant context.** The agent starts with what it always needs and fetches the rest on demand.

## Flow

```mermaid
flowchart LR
    SRC["Source<br/>(KSC API)"] --> COL["Collector"] --> DB[("Database")]
    DB --> SWEEP["A: Sweep<br/>(every X minutes)"]
    DB --> RULES["B: Our rules + grouping"]
    DB --> VENDOR["C: Kaspersky's own alerts"]
    SWEEP --> Q["Queue<br/>(B and C first)"]
    RULES --> Q
    VENDOR --> Q
    Q --> INV["Investigation agent"]
    INV --> OUT["Output guardrails<br/>(code)"] --> UI["Dashboard"]
    UI --> AN(["Analyst"])
    AN -- "question" --> CHAT["Chat agent"] --> AN
    AN -- "right / wrong / false alarm" --> DB
    AN -- "approve" --> ACT["Action runner<br/>(code)"] --> SRC
```

## Plain code (not agents)

| Part | Job |
|---|---|
| Collector | Pulls events and device state from each source, resumes from a checkpoint |
| Parser | Turns vendor text into our schema, keeps the raw text |
| Rules | Fixed checks that set a minimum severity |
| Grouping | Counts repeats, spread across laptops, duration; groups only obvious cases into incidents (see [Grouping](#grouping)) |
| Health score | Scores each laptop from its device state |
| Fleet statistics | Keeps counts across laptops, e.g. how many laptops had each event type today |
| Repeat compression | Turns repeated events into one line per message type with a count, first and last seen. Keeps meaningful numbers (error codes), masks only what varies (versions, IPs, ports, times), and groups the same error code across different message shapes |
| Input guardrails | Cleans log text before an agent sees it |
| Output guardrails | Checks the agent's answer is valid (shape, real event IDs of this device, real incidents, allowed memory changes) |
| Site mapping | Gives each device a site (e.g. Riyadh, Qassim, Amman, Irbid) from KSC data (see [Device location](#device-location)) |
| Version check | Compares each device's security software versions with the approved list and notifies on any mismatch (see [Software versions](#software-versions)) |
| Action runner | Runs approved actions (full scan, third-party updates) through the source's API, logs them (see [Actions](#actions)) |

## Events page (batch 7, decided 12/13)

Every event soc-lens collected, also those that never became an alert (`soc_web/event_views.py`, `web/src/pages/Events.jsx`).
- **Time:** when it happened on the device (KSC's registration time when that is missing), shown and grouped in the display time zone (Settings → Agent, Asia/Riyadh). The page opens on the last 24 hours; 1 hour, 7 days, 30 days or a custom from–to (local time, at most a year). Events with a wrong device clock (in the future) are shown as they are.
- **Filters:** device, KSC group, Kaspersky severity (several), event type (several; the same type key as Settings → Event types, `rules.TYPE_KEY_SQL`), in an alert or not, and a search (object, threat, user, hash, task, device, Kaspersky's text, or an event number). All in the address, so a view can be shared as a link.
- **Chart** by hour (ranges up to 2 days) or by day, split by severity; a click filters to that hour or day. Top 5 event types and devices, each a filter.
- **List:** 50 per page, newest first, by day; one event in full (its fields, Kaspersky's text split, times, its alert and incident, the original KSC record). **Download CSV** of the filter, newest 10,000, times in local time (cells that would run as a spreadsheet formula are quoted).
- **Who:** the Events page right; migration 0008 gave it to whoever has Alerts, and adds the index `events_happened`.
- Links: "See all its events" on a device, "See these events" on an alert.

## Incidents (batch 6, decided 12/13)

**No agent severity on alerts (12/13, migration 0007).** An alert shows Kaspersky's severity only; the agent's judgement of how serious it is lives in its incident decision (incident or not, and the level on the SOC's scale). `alerts.agent_severity` and `verdicts.severity` were dropped.

**Alerts are what Kaspersky reported; incidents are the real security problems.** The alert review (Agent 1) is the **incident agent**: besides its alert severity, every review answers `incident`: `is_incident`, a `reason`, the `level` on the SOC's scale (1 Low, 2 Medium, 3 High, 4 Critical; names and descriptions editable) and `join_incident` (an open incident) or a `title` for a new one. Its context lists the open incidents across all devices with their types, threat names and file hashes, so the same threat on several devices becomes **one incident**.

- **Settings → Incident agent** (`incidents` setting): what counts as an incident (text that goes into the instructions as written), the 4 levels, and the **mode**: *the agent opens incidents* (default) or *the agent suggests, an analyst confirms* (`incident_suggestions`, accepted or dismissed on the Incidents page).
- **Code checks** the decision: a reason; a level when it is an incident; the incident to join exists and is open (or is the alert's own, which then reopens: the problem is back); a title for a new one; nulls when it is not an incident. "Not an incident" changes nothing: only a person takes an alert out.
- **Level:** the level in the agent's latest review that joins (or keeps) an alert is the incident's level, higher or lower, also over a person's (decided 12/13). The agent sees who set the current level.
- **People** (ability "Manage incidents"): Move to incident (a new or an open one), take an alert out, change title and level, close (optionally with its open alerts, needs "Close alerts") and reopen. All in the change log (`incident:N`).
- **One incident per alert** (`incident_alerts.alert_id` is unique). Incident devices, dates and count come from its alerts.
- **Emails** are for incidents only, never alerts: from a level (Settings → Emails, High at first), at most one email every N minutes, up to M incidents each, each incident once.
- **Migration 0006** adds `incidents`, `incident_alerts`, `incident_suggestions`, `verdicts.incident`; gives the Incidents page to whoever has Alerts, "Manage incidents" to whoever can close alerts, "Change incident agent" to whoever can change the agent; moves the email settings to `min_level`.

## Alerts (batch 5, decided 12/13; replaces the grouping below)

**Everything is an alert; incidents come later.** Incidents were renamed **alerts** (keys ALR-12) and the Notifications page joined the Alerts page. Real incidents return in batch 6, decided by the incident agent on top of the alerts; until then incident emails are paused (the weekly report still goes out, counting alerts).

- **Event types** (`event_types`, Settings → Event types): one row per type seen, keyed by KSC's code + name with progress numbers left out ("Running (25%)" is "Running"). Two switches: **Show in Alerts** (its events make or join an alert) and **Send to agent** (the agent reviews those alerts; needs Show). A type seen for the first time is marked **New** until someone changes it or presses Seen; it starts with the agreed defaults (`rules.DEFAULTS`, `NAME_DEFAULTS`), else Info off/off, Warning and above on/on. Each change goes to the change log.
- **Grouping** (`soc_core/alerts.py`): an event whose type is shown joins the **open** alert of the same device + type (threats: device + SHA256, else threat + object; the detection chain types join one alert). No time window: an open alert takes every later match; once closed, the next match opens a new alert. A backup event with no hash makes no alert. The cross-device `threat_spread` rule was dropped (one alert per device).
- **Always ignore** (on an alert): the type everywhere (Show off; needs "Change event types") or on that device only (`event_type_ignores`; needs "Close alerts"), optionally closing the open alerts it covers.
- **The agent** reviews open alerts whose type has Send on: once, then again when events joined, at most once an hour. New events set an open "looks resolved" aside.
- **Migration 0005** deleted the old incidents, notifications, reviews and suggestions (events, device memory, action history and people stay) and moved the grouping bookmark to the newest event, so alerts start from the events collected after the update. Event types are listed from the events already saved on the first run (marked seen).

The section below is the history of the earlier design.

## Grouping (before 12/13)

**Incidents and notifications (decided 12/03, after the meeting with the SOC team):** soc-lens's own rules (today: "Update failed") make **notifications**, not incidents. They are grouped exactly as before (same rule, same device, within 60 minutes), shown on the Notifications page (keys NTF-12) and marked handled by anyone with that page; a handled one is never reused, new events open a new one. No agent review and no emails; the weekly report counts them in one line. Their events stay free, so an agent sweep can still open an incident about them, and the agent's device summary still counts update failures. Incidents come from Kaspersky's own alerts (including "same file on several devices", labelled Kaspersky alert since 12/03) and from agent sweeps. The email settings tab is called "Emails" to avoid confusion.

Grouping can fail both ways: too little floods the analyst with separate incidents, and too much hides one attack inside another. Hiding is the dangerous one, so we start strict.

1. **Code groups only obvious cases**, using fixed keys:
   - Same laptop and same threat within a time window
   - Same threat or file hash on several laptops within a time window (possible outbreak)
   - Same repeated error on one laptop
   
   Everything else starts as its own incident. When in doubt, don't merge.
2. **The investigation agent can suggest links** (e.g. "same user, 5 minutes later") with its reason. It never merges anything itself.
3. **The analyst confirms, merges or splits.** Each decision is saved in `labels`, to improve the grouping rules and as training data later.

Exact keys and time windows are set from real events in the lab.

### Built (step 2, tested on the lab history)

| Rule | Events | Grouped by | Entry | Severity |
|---|---|---|---|---|
| `threat` | detected, disinfection impossible, deleted, backup created (`00000134`) | device + SHA256 (else threat + object), events within **10 min** | C | **4 (critical) while not removed; 3 (high) once removed** |
| `threat_spread` | the same SHA256 on **2+ devices** within **24 h** | SHA256 | B | 4. Links the device incidents' events; never merges them |
| `update_failed` | KES update errors `000003fa`, `000003fd` | device, within 60 min | B | 2 |
| `vendor_critical` | any other event Kaspersky marks Critical (severity 4) | device + event type, within 60 min | C | 2 |

- **No severity of our own (Decided 11/29, replacing "never below Kaspersky's"):** an incident stores **Kaspersky's** severity (`vendor_severity`: the highest among its events; 1 Info, 2 Warning, 3 Error, 4 Critical) and the **agent's** (`agent_severity`, 1–4, from its latest review; empty until reviewed). With the earlier floor, our rules' number never changed what was shown (every lab incident was Kaspersky's 4), so it was dropped. What we lose: Kaspersky's label can't tell "removed" from "not removed" ("Disinfection impossible" is Critical even when the file was deleted a second later); the title ("(removed)") and the agent carry that. Both are always labelled: "#13 vendor_critical (Kaspersky severity: Critical = 4 of 4; agent severity: 2 of 4): KSC status Critical: Security application is not installed (LAB-PC01)"; events show "Kaspersky severity: Warning = 2 of 4". Lab: all 7 incidents have Kaspersky 4.
- **Titles say why** (Decided): KSC status events use KSC's reason ("KSC status Critical: Security application is not installed"); other Kaspersky Critical events use their text, or "N notices" when several differ; update failures list their errors. `scripts/reprocess.py --rejudge` recomputes titles and Kaspersky's severity of stored incidents without rebuilding them (same IDs; the agent's severity is kept).
- **Later (with the UI):** a setting giving specific Kaspersky Critical event types their own severity (e.g. "status Critical: security application not installed" at 3).
- **Titles follow the evidence:** recomputed every time an incident gets new events (a threat is "(NOT removed)" until its "deleted" event arrives, then "(removed)"). Notifications (later) must handle an incident that changes.
- **Judged after attaching:** a run attaches all new events first, then judges each touched incident.
- **Runs after every collector save** (same database connection), from its own bookmark (`checkpoints`, stream `grouping`, our `events.id`).
- **A closed incident is never reused**; new events open a new one.
- **Lab result** (events 1–473): 7 incidents, no wrong merges: licence limited mode on KSC-SRV (3 events), KSC-SRV status Critical, LAB-PC01 status Critical (subject, not the reporter), one failed update run (3 events: "Update files are corrupted", "Not all components were updated"), and the three EICAR chains (manual scan, real-time, zip scan), each with 4 events and "removed".
- **Backup events** (`00000134`) have no params; the parser reads `SHA256:`, `MD5:`, `Path to object:` and `Object name:` from their text, so they join their chain. `Name:` is not read (it appears twice in real-time events: process, then threat). **A backup event without a hash opens no incident**: it is supporting evidence, never an alert on its own.
- **Lesson from the first run on Neon (11/26):** backup events stored before the parser read their text had no hash, so each became its own "NOT removed" critical incident (3 false alerts). Fixed by the rule above and by **`scripts/reprocess.py --yes`**: it parses stored events again from `raw` with the current parser and rebuilds the incidents (lab only; stop the collector first). Tests now also cover rows stored by an older parser.
- **Not built yet (step 9, see [Build steps](#build-steps-in-the-lab)):** the sensitive events other than update errors (their event types have not been seen in the lab, and we don't guess names; step 3's device checks already catch protection not running from the device state), and "same threat 3 times on one laptop in 24 hours".
- **Code:** `src/soc_core/incidents.py` (the grouping engine, no Kaspersky knowledge), `src/source_kaspersky/rules.py` (the rules), `migrations/0001.events-devices-checkpoints.sql`, `tests/kaspersky/test_grouping.py`.

## Sensitive events

Some events are normal IT work most of the time, and an attacker's move the rest of the time. The first one can be IT and the second an attacker, so a past decision never covers a new occurrence.

| Event | Why it is sensitive |
|---|---|
| Network Agent uninstalled | Blinds the SOC to the laptop |
| Antivirus stopped, with no restart soon after | The laptop is unprotected |
| A protection part turned off | Part of the protection is gone |
| Server certificate changed | Normally IT; could also be a fake server |
| Updates failing repeatedly | Databases get old, new threats are missed |

- **Every occurrence goes to an analyst.** The rule sets the severity; nothing lowers it.
- **The agent checks the context** and says what it found, e.g. "a new integration with the server completed 2 minutes later, which looks like IT maintenance". This is a suggestion, not a decision.
- **An analyst's "false alarm" covers that one occurrence only.** It never becomes a lesson that marks the event as harmless.
- **Lessons for sensitive events can only say what to check** (see [Playbook](#playbook-learning-from-analysts)).
- The list is a starting point, agreed with the SOC and editable on the settings page.

## Device location

The SOC wants to filter by site (e.g. Riyadh, Qassim, Amman, Irbid). KSC stores no geographic location, so a site is worked out from what KSC does store:

| KSC data | Gives a site when |
|---|---|
| Administration group | Devices are grouped by branch |
| IP address and subnet | Each office has its own IP range |
| Active Directory OU or domain | AD is organized by site |
| Location field (`KLHST_LOCATION`) | An admin filled it in (free text, often empty) |
| IP used to connect to KSC | Rough city guess for laptops outside the office; unreliable over VPN |

- A **site mapping** on the settings page links each group, IP range or OU to a site. Code applies it; every device shows its site and which data it came from.
- Devices that match nothing show as **Unknown site**, never guessed.
- The dashboard and the chat agent can filter by site.
- **Signal:** a laptop normally seen at one site that connects from an unusual network is flagged for review.

Which of these KSC data is filled in for our devices is checked once we connect to KSC.

## Software versions

Laptops don't all run the same versions. On two company laptops we already found Kaspersky Endpoint Security 12.5 on one and 14.0 on the other, both with Network Agent 14.2. Newer releases keep coming.

- Each device record stores the product name and version of its antivirus and Network Agent.
- The settings page holds a list of **approved versions** per product.
- A device whose version is **not on the list** is flagged and a notification is sent (e.g. email):
  - **Older** than approved: the laptop should be upgraded.
  - **Newer** than approved: the laptop is fine, but our parser may not know that version's events yet, so the new version is checked before it is approved. This works together with the unknown event-type check.
- The health score includes "antivirus version outdated".
- The parser is tested against every approved version; the lab covers both 12.5 and 14.0.

## Agent 1: Investigation agent (step 4, designed 11/28)

**Job:** gather context, decide how serious it is, explain it, recommend a next step. It reads; code checks its answer, stores it and does everything else.

### When it runs

| Trigger | What it looks at | Priority |
|---|---|---|
| **An incident opens or changes** (step 2: our rules, entry B, and Kaspersky's own alerts, entry C) | The incident's events plus its device's context | First |
| **The sweep, every 10 minutes** (a setting; entry A) | Each device's **new events since its last review**, grouped by **subject device** | After incidents |

- **Review bookmark (code, never the agent):** per device, the last event the agent reviewed. Code picks the events after it (this device only, our own logins removed, up to the batch size), sends them, and moves the bookmark **only after the answer has passed every check and been saved, in the same transaction**. A failed, timed-out or rejected answer leaves the bookmark where it was, so the events are sent again.
- **First sweep of a device starts from now (Decided):** its review bookmark is set to its newest event, so history is not reviewed (it is covered by the incidents that already exist). A one-off command can review a device's whole history when wanted.
- **Events already in an incident are marked in a sweep batch** (`"in_incident": [15]`): incident runs judge them; the sweep only looks at what is around them, so nothing gets two verdicts. An incident run never marks its own incident (tested).
- **The sweep reads only events grouping has already handled (Decided 11/29, built in 4e):** it stops at grouping's checkpoint, so an event that belongs to an incident always carries its mark; it can't reach the sweep before grouping has seen it.
- **Quiet devices are skipped:** no new events, no model call.
- **Batches:** up to **50 events** per call (a setting). Nothing is cut: if a batch would be too big for the model, code sends fewer events per call instead.
- **Our own logins are removed from the sweep:** login audit events (`KLAUD_EV_SERVERCONNECT`) from the accounts in a setting list. Lab: `KSC-SRV\Administrator` (also your console account there); production: the soc-lens account only.
- **A sweep answers with a list of findings (Decided 11/29):** each separate notable thing in the batch is its own finding, with its own severity, title, summary, timeline and recommended action; routine activity is no finding (an empty list is fine). Each finding at or above a setting (1–4, default 2) opens its own incident "found by the agent" (entry A, built in 4e). A finding must cite at least one event of the batch that is not already in an incident.
- **Two prompts and two answers (Decided 11/29):** an incident review and a sweep have their own instructions and answer formats. Later in the UI: an **incidents page** (Kaspersky's severity and the agent's verdict) and a **sweeps page** (each run's summary and findings).
- **What the agent's severity means:** in an incident review, how serious **that incident** is in this device's context; in a sweep, how serious **each finding** is. Never the device's overall state: that is the health score (step 3).

Measured earlier (local Kaspersky logs on two laptops, 7 days): about 25–35 events per laptop per day, events in only 5–11% of 15-minute windows, none on Friday and Saturday. On one laptop, 500 Network Agent events compressed into 44 message types. The same Windows event ID was used for very different messages, so the parser reads the text, not only the ID.

### What it is given every time

| Item | From |
|---|---|
| Instructions and the output format | — |
| **Device header:** name, group, OS, versions, protection state, database age, last full scan, last contact, health score with failed checks and the Critical flag | devices, device checks |
| **Open incidents on this device:** rule, severity, outcome | incidents |
| **Device memory:** counters and facts (below) | memory |
| **The batch:** the new events, **one JSON object per line** (Decided 11/29), times in Riyadh, KES text included, identical repeats folded (`"ids": [...], "count": 12, "first", "last"`) | events |
| Playbook lessons that match the batch | after the UI |

Event text and memory facts are passed **as data in separate blocks, never as instructions**: the agent is told never to follow anything written inside them (a file name or command line can't steer it).

### Tools (all read-only)

| Tool | Returns |
|---|---|
| `get_events(device, from, to, type, page)` | Events for a device, 50 per page, "page 1 of N" |
| `get_event_raw(event_id)` | The full original record of one event |
| `get_device(device)` | Full device state and its health checks |
| `get_incidents(device, since, status)` | Other incidents (the relevant ones are already given): e.g. "did this device fail updates last week?" |
| `find_related(sha256 or threat name)` | The same file or threat on other devices |
| `get_fleet_stats(event_type)` | How common an event type is, today and over time |
| `get_similar_cases(incident)` (after the UI) | Closed incidents with an analyst decision, chosen by code: same rule; ranked by the strongest matching detail (threats: same SHA256, then same threat name; update failures: same error; Kaspersky Critical: same event type), then this device's own cases first, then most recent; top 5 (a setting) plus a total ("8 past cases: 6 false alarm, 2 real") |
| `lookup_hash / url / ip` (step 10) | Outside threat intelligence: approved, built later, each behind an on/off setting |

Code limits the number of tool calls per run (a setting). Nothing is cut; pages say how many more there are.

### What it must answer (fixed format, checked by code)

**Incident review:** one verdict with the fields below. **Sweep:** a `summary` of the whole batch, a list of `findings` (each with severity, **title**, summary, timeline, recommended action, links; its timeline can't be empty), and memory changes.

| Field | Checked by code |
|---|---|
| **Severity 1–4** (1 = nothing notable) | 1–4 only. **No floor (Decided 11/29):** the agent's own judgement, stored next to Kaspersky's (incident review: `incidents.agent_severity` and `verdicts`; sweep: each finding in `sweep_findings`) |
| **Summary** in plain language | No hard limit; instructed to keep it short |
| **Timeline:** time, what happened, event IDs | Every event ID exists and belongs to this device or incident |
| **Recommended action** from a fixed list: none, full scan, contact the user, check with IT | Only listed actions; a full scan goes to the action runner **only after an analyst approves** |
| **Links to other incidents**, with reasons ("related to #14: both update failures at the same time") | Shown on both incidents; **never combines their events** (grouping rules and analysts decide that) |
| **Memory changes:** add, change or retire facts, each with a reason and source events | Only unlocked facts; every source event must exist |
| **Evidence:** the tool calls it used | Every call logged in full |

Stored: `agent_runs` (device, trigger, events covered, model, tokens, time, status), `verdicts` (the answer), `tool_calls` (every call: tool, arguments, result, time).

### How we judge it (lab cases, expected answers written before building)

| Lab case | Expected |
|---|---|
| EICAR ×3, removed | Agent severity 1 or 2 (Kaspersky 4): a known test file means testing, not an attack (Decided 11/30); "test file, removed by KES"; found by manual scan / real-time (PowerShell) / scan of a zip |
| Update failure (11/24) | Agent severity 2 (Kaspersky 4); linked to the KSC download errors that day |
| LAB-PC01 status Critical (11/23) | Agent severity 2 (Kaspersky 4); says it is resolved (KES installed afterwards) |
| A routine 10 minutes on KSC-SRV | Sweep: no findings |

### Built so far (4a–4e)

- **4a, tables and settings:** `agent_runs`, `verdicts`, `tool_calls`, `device_reviews` (the review bookmark), `device_facts`, `device_fact_history` (all in `0001`); the `agent` setting: batch size 50, sweep every 10 minutes, a sweep opens an incident from severity 2, ignored login accounts, recent facts last 30 days, 10 tool calls per run, top 5 similar cases, display time zone Asia/Riyadh. `scripts/settings.py` shows and changes them (every change recorded). Code: `src/soc_core/agent_settings.py`, `src/soc_core/memory.py` (facts, history, locking, expiry).
- **4b, what the agent is given:** `src/source_kaspersky/agent_context.py`; `scripts/agent_context.py --device NAME` or `--incident ID` prints it exactly (read only). Lab: the zip-scan incident is about 1,100 tokens; a LAB-PC01 batch of 50 events about 3,700; a KSC-SRV batch of 50 about 2,600.
- **Event format (Decided 11/29):** one JSON object per line, our field names, in this order: `id` (ours, the one to cite; folded repeats: `ids`, `count`, `first`, `last`), `time`, `type`, `name`, `kaspersky_severity` ("Critical (4 of 4)"), `product` (KES, Network Agent or KSC), `task`, `threat_name`, `sha256`, `md5`, `object`, `user`, `reported_by` (only when another device sent it, e.g. KSC-SRV about LAB-PC01), `ip` / `version` (only when they differ from the header, e.g. the IP changed or KES was upgraded since), `in_incident` (already in another incident), then `details` (KES "Key: value" text as fields; a line is left out only when **both its label and its value** are the same as a field shown above, ignoring capitals only (Decided 11/29), e.g. "SHA256: 275A…" = `"sha256": "275a…"`, also MD5 and Object; nothing else is ever dropped, so "Component: Malware Scan" stays next to `"task": "Malware Scan"`, and "Name: EICAR-Test-File" stays next to `threat_name`). **Program vs threat (Decided 11/29):** KES describes the program that touched a file as "Name" + "Application path" + "Process ID", and the threat's own "Name" comes later in the same text (real-time detections, e.g. powershell.exe and EICAR-Test-File). A "Name" line directly before "Application path" is shown as `"Application name"`; if the layout differs, both stay as "Name" and "Name (2)", so nothing is lost or `text` (anything else). Empty fields are left out. Left out on purpose: what is the same for the whole device (name, device id, IP, domain, group: once in the header), KSC's internal numbers (`GNRL_EA_ID`, `KLVSRV_ID`, `host_id`, `group_id`), the host status bits, `registration_time`, and the KSC event number (the UI shows it). The same format is used in sweep batches, incident runs and `get_events`. Measured cost: about 10–40% more tokens than the earlier plain text (most on KSC-SRV's many short events). **Windows needs `tzdata`** (in `requirements.txt`) for the Riyadh time zone.
- **4c, the tools:** `src/source_kaspersky/agent_tools.py`: `get_events`, `get_event_raw`, `get_device`, `get_incidents`, `find_related`, `get_fleet_stats` (counts for today, 7 and 30 days, plus which devices had it in the last 30 days, most first, 50 per page), each with a description and a JSON schema for the model; read only (tested); nothing cut; 50 events per page. Wrong arguments, an unknown device or an unknown tool come back as an error text the agent can read and correct, never a crash; devices are found by name (any case) or id, never guessed between devices with the same name. Events show the same way as in the batch, including **"(part of incident #N)"** for events already in an incident (also in sweep batches). `scripts/agent_tool.py` calls a tool by hand. Lab: most answers are 50–450 tokens.
- **4d, the run:** `src/soc_core/llm.py` (Groq client, plus `ScriptedModel`, a fake for tests) and `src/source_kaspersky/agent.py` (instructions, answer format, checks, the run). `scripts/agent_run.py --incident ID` or `--device NAME` runs it once by hand: it saves the run, tool calls, verdict and memory changes as real runs will, but doesn't move the review bookmark or open incidents (4e).
  - **Groq facts (checked 11/29):** `openai/gpt-oss-120b`, 131,072-token context, `reasoning_effort` low/medium/high (setting `GROQ_REASONING_EFFORT`, default medium), `include_reasoning` off. **Tool use can't be combined with Groq's strict answer format** (where Groq itself forces the reply to match a schema), so the final answer is JSON in the reply and our code checks it (pydantic, then the checks below). **Limits:** we are on a paid plan; Groq's public page lists base limits of 30 requests and 8,000 tokens per minute, 1,000 requests and 200,000 tokens per day for this model, and each organization's real limits are on console.groq.com/settings/limits. Over a limit Groq answers HTTP 429 with `retry-after`, and the client waits (up to 3 minutes per call) and tries again.
  - **Size (lab, estimated at 4 characters per token):** instructions about 1,200 tokens, tool definitions about 800; an incident run's first request about 3,300; a 50-event sweep request about 6,000. Every tool call re-sends the conversation.
  - **Flow:** a run row first (status running); tool calls saved as they happen; the final answer checked; **one repair try** with the exact problems; then saved in one transaction (verdict, memory changes, status, and the caller's own step for 4e) or marked rejected/failed with the reason. A crash never leaves half an answer.
  - **Two severities, side by side (Decided 11/29):** Kaspersky's and the agent's; the agent's is never checked against Kaspersky's. Display (with the UI): the **higher of the two large**, the other one small beside it, each labelled ("Kaspersky: 4", "agent: 3"). Which one decides alerts and the queue is decided later, once analysts' decisions show which to trust.
  - **Two prompts, two answers:** `incident_prompt` / `IncidentVerdict` (saved in `verdicts` and as `incidents.agent_severity`) and `sweep_prompt` / `SweepAnswer` (the summary in `agent_runs.summary`, each finding in `sweep_findings`). Both share the same base: data is not instructions, the event fields, the severity scale, tools, actions and memory.
  - **Checks:** the shape (only known fields; severity 1–4; action from the list); summaries not empty; timeline times readable and every item cites events (an incident verdict's timeline may be empty only at severity 1; a finding's never); every cited event exists and belongs to this device or incident; each finding cites at least one batch event not already in an incident, and has a title; links only to other real incidents, each with a reason; memory changes only on this device's current, unlocked facts, with text and source events for add/change.
  - **First live runs (11/30, `lab2`) and what changed:** the plumbing worked (Groq, checks, saving; about 3,000–3,500 tokens in, 1,000–1,200 out per incident), the judgement didn't: it read an intermediate step ("disinfection impossible") as a failure though the object was then deleted, made no tool calls, invented links ("same device, other problems"), saved facts that only restated the incident, and judged an old incident by the device's state today (LAB-PC01 has been off since the checkpoint). **Decided 11/30:** the instructions stay **general, never fitted to the lab** (no lab events or cases named in them): judge each object by its final outcome; titles are facts worked out by code; think about what would confirm or change the judgement (resolved later? repeats? other devices? how common?) and use tools when that could change the answer, not forced; links only for a real connection shown by evidence; facts only for lasting knowledge, with one good and one bad example. The answer examples in the instructions use neutral placeholders (no lab times, event numbers, devices or titles); a test checks the instructions name nothing from the lab. **Test files are not mentioned in the instructions** (Decided 11/30); "1 or 2 for EICAR" is only our expected answer in the table above. `reasoning_effort` is **high** (default and `.env.example`). **Output limit:** Groq's default `max_completion_tokens` (1024 per its reasoning page) is too small for high reasoning, which shares the same room: the first high run used it all thinking and wrote nothing. We always send `GROQ_MAX_COMPLETION_TOKENS` (default 16,384; the model allows 65,536), and a reply that ran out of room (`finish_reason` "length", empty) fails at once with a clear error instead of a pointless repair try. **Header (Decided 11/30, replacing "postponed"):** it still shows the device's current state, labelled "as KSC knows it now" with its time; a device past the "Network Agent in contact" limit (health setting, 3 days) gets a NOT REPORTING line saying its values are from its last contact; an incident review's task line gives the incident's own dates and how long ago; the instructions say old databases or unknown protection on a device that isn't reporting are not proof of a problem. Reason: KSC only knows what a device last reported, so for an offline laptop "now" means "as of its last contact" (the first queue read an offline lab laptop as broken protection). A fixed set of lab cases rerun after every change (4f) comes later. `scripts/facts.py` lists a device's facts and retires one as an analyst (`--by` your name; history kept).
  - **Planned for 4e:** an incident opened for a finding shows Kaspersky's highest severity among the finding's events and the finding's severity as the agent's.
- **4e, the agent on its own:** `src/source_kaspersky/agent_loop.py`, run from the collector: `python -m source_kaspersky.collect --every 60 --agent` (Decided 11/30: inside the collector loop, so Neon is woken once for both; the agent wakes the database only after saved events, for a due sweep with something to sweep, or for a waiting retry).
  - **Incident queue, right away:** after each cycle that saved events, every open rule incident (B/C; not spread incidents, which span devices) with no good review, or with more events than at its last good review.
  - **Sweep, every `sweep_interval_minutes`:** devices (by subject) with new events up to grouping's bookmark; a device seen for the first time starts from now (bookmark = its newest event, no run); quiet devices skipped; batches of `batch_size`; the bookmark moves (only forward) in the same transaction as the checked answer; a device with only ignored login audits left moves its bookmark without a run.
  - **Findings open incidents:** each finding at or above `incident_min_severity` opens its own incident (entry A, rule `agent_finding`, title = the finding's): it holds the finding's events that are in no other incident; Kaspersky's severity = the highest among them; agent severity = the finding's; `sweep_findings.incident_id` points to it. These incidents aren't queued for an incident review, and `--rejudge` / `--yes` regrouping leave them alone.
  - **Retries and limits (settings):** a failed or rejected review waits `retry_minutes` (30) before trying again; after `max_tries` (3) failures in a row it is left for a person (logged; a good manual run resets it); at most `max_runs_per_cycle` (20) runs per cycle. An agent error never stops collecting.
  - **Older events:** `scripts/agent_history.py --device NAME` shows how many runs reviewing a device's events before its bookmark would take; `--yes` runs them (findings open incidents; the bookmark doesn't move; `--after N` continues after a stop).
- **Tests:** `tests/kaspersky/test_memory.py`, `test_agent_context.py`, `test_agent_tools.py`, `test_agent_loop.py` (4e), `test_agent.py` (scripted model: tool calls, repair, rejection, limits, memory, failures, the shared transaction; the Groq client's waiting on 429).

## Device memory (built with step 4)

What the agent remembers about a device between reviews.

**Counters (code, always exact, never written by the agent):** detections, incidents (open and total), update failures and Kaspersky Critical events, over 7 / 30 / 90 days.

**Facts (written by the agent or an analyst):**

| Part | Example |
|---|---|
| Text | "EICAR test files were used here on 11/25–11/26 for lab testing" |
| Source events | 249–252, 293–296, 450–453 |
| Added by | agent or analyst |
| Kind | **recent** (expires after **30 days**, a setting) or **lasting** (until removed) |
| Locked | the agent can't change or expire it |

- The agent can add recent facts and change or retire unlocked ones, always with a reason and source events. It is told to update an existing fact rather than add a near-duplicate. **No cap**: expiry keeps the list short.
- **Every change keeps the old version**, the reason and the source events (`device_facts`, `device_fact_history`).
- Only an analyst can make a fact lasting or lock it (needs the UI; until then all agent facts are recent).
- Facts reach the agent as data with their sources, never as instructions.

## Playbook (learning from analysts)

Lessons the agent reads, learned from analyst feedback instead of retraining the model.

1. The analyst presses **False alarm** (or **Correct**) on a verdict and writes the reason.
2. The system drafts a lesson with a **scope**: source, event type, error code and conditions, e.g. "Error #1277 followed by a successful connection within 15 minutes = network not ready yet; low concern."
3. A super admin approves, edits or rejects it. Only approved lessons are used.
4. A lesson is loaded when the events in the batch **match its scope exactly**. Lessons that are only similar are shown as "possibly relevant", never applied as known patterns.
5. Lessons never lower a rule's minimum severity, and are reviewed regularly.

There are two kinds of lessons:

| Kind | Says | Allowed for |
|---|---|---|
| **Explaining** | Why a pattern is usually harmless, e.g. the #1277 example above | Non-sensitive events only |
| **Checking** | What to verify, e.g. "Network Agent uninstalled: check whether a new integration completed within 10 minutes and whether IT logged maintenance for this laptop" | All events, and the only kind for [sensitive events](#sensitive-events) |

## Actions

Actions change laptops, so they are code, never agents. Every action needs a human approval and is logged in `actions`.

| Action | What runs in KSC | Kaspersky licence needed |
|---|---|---|
| **Full scan** | A virus scan task on the chosen devices | Basic protection |
| **Update third-party software** (e.g. Chrome) | The *Install required updates and fix vulnerabilities* task | The **Vulnerability and patch management** feature |

### Built (step 7, 11/30)

- **Actions now (templates, Decided 12/03):** any KSC task a KSC admin made can be a **template**. The collector (`--actions`) reads KSC's task list every cycle (`Tasks.ResetTasksIterator` with no filter → `GetNextTask` → `ReleaseTasksIterator`, the same calls the lab script used to list tasks) and saves it in `action_templates`, writing only when the list changed. The Actions page offers the tasks whose name starts with the **template prefix** (setting `action_prefix`, default `soc-lens:`; empty = every task; case doesn't matter), so a new template shows within a minute. Changing the prefix (needs "Change actions") asks first in a pop-up and applies at once. soc-lens's own copies (`soc-lens action #…`) are never templates. A template deleted in KSC disappears and its waiting requests fail with a clear message; its settings come back if it reappears. The template's own settings (what a scan checks, what it does with a threat) stay the KSC admin's: soc-lens only chooses the devices. No `.env` lines (the old `KASPERSKY_SCAN/UPDATE_TEMPLATE_TASK_ID` are gone and ignored if left). Third-party app updates still wait for a licence with Vulnerability and patch management.
- **Flow:** pending → approved → in progress → done (or rejected / failed), in the `actions` table (who requested, who decided and when, the KSC copy, results per device, the run's last KSC event, when the copy was deleted).
- **Who:** an analyst requests on the Actions page (or `scripts/actions.py --request "soc-lens: Full scan"`), or **the agent suggests**: each review is shown the templates ticked in Settings → Actions with their "when to use" text (Decided 12/03), and a verdict or sweep finding whose recommended action is one of those names becomes a pending request, linked to the finding and its incident. An open request of the same template for the same device isn't repeated. A person approves or rejects it on the sweep, on the incident or on the Actions page (the same request). **The requester may approve** (Decided 11/30). Approving checks that the template is still on offer; the collector starts it on its next cycle.
- **Following:** the collector loop with `--actions` reads each device's task state ("not started yet", "running", "finished", "finished with warning", "failed"). A state counts as our run only if it started after our start mark. KSC keeps only each device's latest run, and "start" is also set for a scheduled run, so the time is how we tell our run from an older one. The mark is set **5 seconds before** we start the task, because our clock (KSC-SRV) and the device's clock can differ by a few seconds; without the margin a run that really is ours could look older and be missed (kept, Decided 11/30). That's why "started" can read a few seconds before "decided". done when every device finished, or after `timeout_hours` (setting `actions`, default 24) with devices that never ran marked "did not run (timed out)". KSC is asked every cycle while an action is active; with nothing active the loop looks only when the database is awake anyway.
- **Cleanup (Decided rule):** the copy is deleted only after the collector's bookmark has passed the run's last event. When KSC gives **no event number** for a device's run (seen 11/30), the runner waits until a final-state event of our copy (found by its task name, "soc-lens action #N (template name)") from that device is saved, or `cleanup_wait_minutes` (60) after the action finished. Nothing ran anywhere: deleted at once. Error 1186 ("not found") counts as deleted.
- **Where:** on any KSC soc-lens reads, production included (Decided 12/03; the lab-only guard is removed). The KSC account in `.env` needs the right to create, start and delete tasks. A person still approves every action.
- **Lab result 11/30, action #1 (database update on LAB-PC01):** copying the "Install update" task (102) works like the scan template (copy = task 110). LAB-PC01 was off; when it came back (KSC-SRV given 6 GB of the host's 15.7 GB so LAB-PC01's 2 GB fit), the run **failed at once: "Cannot start two tasks at the same time"**, with no event number. KES's own scheduled update started at the same moment after days offline, and KES runs one update at a time. soc-lens recorded the failure and deleted the copy; that run also showed the missing-event-number gap, fixed above. Retrying, or skipping the database update when the device's own update just ran, is a choice for later.
- Code: `src/source_kaspersky/ksc_tasks.py` (KSC calls), `actions.py` (requests, decisions, running, following, cleanup), `scripts/actions.py`; tests `tests/kaspersky/test_actions.py`.

### How a scan action is created (Proposed, testing in the lab)

The settings of a Kaspersky Endpoint Security scan task (what to scan, what to do with threats) are KES-specific. The Open API docs describe task settings (`TASK_ADDITIONAL_PARAMS`) only for Administration Server and Network Agent tasks, so soc-lens does not invent them:
- A KSC admin creates **one template scan task** in the console, with the settings the SOC approves.
- For each approved action, soc-lens **copies** the template (`Tasks.GetTaskData` → `Tasks.AddTask`), points the copy at the chosen devices only (`HostList`, group `-1`, manual start), starts it (`Tasks.RunTask`), follows it per device, and stores the result in `actions`.
- The scan settings stay owned by the KSC admin; soc-lens only chooses which devices and when.
- Lab template (KSC 15.1, KES 14.2): task type **Malware Scan** (KES 14.2's name for a virus scan); scope Documents, kernel memory, running processes and startup objects, disk boot sectors, all removable drives, all hard drives; action "Disinfect, delete if disinfection fails"; **"Run only when the computer is idle" turned off** so an analyst's scan starts at once; for specific devices; manual start.
- **What KSC recorded** (events 352–359): "Task for specific devices "soc-lens test scan …" has been **added** by user …" (`KLAUD_EV_OBJECTMODIFY`, `param_8` = `109/2/1`, first number = task ID), then "… has been **started** by user …" (`KLAUD_EV_TASK_STATE_CHANGED`), then the device's Modified → Scheduled → Running → Completed successfully. Both audits name the KSC account, which is why soc-lens needs its own account.
- **The scan's result is only "Completed successfully"**, with no text and no summary (objects scanned, threats found) in the events KSC received. Nothing was found, so there were no threat events either. If a scan finds something, the threat events (detected → not disinfected → backup → deleted) are the result to show.
- **`last_full_scan` is filled by this scan**: exactly its finish time (13:59:15 UTC). So KSC counts this template's scope as a full scan, and the dashboard can show "last full scan" per device.
- **Automatic tasks keep running alongside**: the hourly update reached LAB-PC01 during our scan (13:47, events 356–358). Nothing clashed.
- The template itself reaches the device as Scheduled (event 339) but, being manual, never runs.
- **Deleting a task deletes its events on KSC** (found on 11/26 by the collector: 348, 354, 355, 359 were gone; the audits 352, 353 stayed).
- **It happens in two steps** (task 110, 11/26, EICAR inside a zip found by the scan copy): one minute after deletion, the task's **state events** (442, 446, 447, 454) were still there but **detached**: no `hostname`, `host_id` or host IP, only the name `hostdn`. The **detections** (450–453) were still complete. Yesterday's state events were gone a day later, so removal comes later. The parser links a detached event to its device by name (exactly one match, else flagged). **Answered (probe at 12:00 UTC): within about 35 minutes of the deletion (gone by the collector's 11:48 UTC cycle), KSC removed the four state events (442, 446, 447, 454); the detections 450–453 stayed, complete with device, hashes and path; the audits 444, 445, 457 stayed.** So deleting a task removes its state events but keeps what it found (one example; the action-runner rule stays anyway). A new audit event records the deletion: "Task … has been deleted by user …" (`KLAUD_EV_OBJECTMODIFY`, `param_8` = `110/2/2`).
- **A scan finding a threat inside an archive** reports the path as `…\eicar-test.zip//eicar.com` (`//` = inside the archive), the same four-event chain as real-time, with `engine` 10 and, on "detected", `method` 3 and "Reason: Expert analysis". The backup event names the archive itself (`Object name: eicar-test.zip`). Real-time protection left the zip alone; only the scan opened it. **Rule for the action runner (Decided, built whatever the re-check shows): delete the copy only after the collector's bookmark has passed the run's last event (`src_event_id`)**, so its results, and any detections it raised, are saved in soc-lens first.
- **Cleaning up works**: `Tasks.DeleteTask` removed task 109. The script's guard refused to delete the template ("not one we created"), because it only deletes tasks whose name starts with "soc-lens test". Asking for a task that no longer exists returns KSC error **1186** "Task #109 was not found." The action runner should delete its copy after storing the result (and after the collector has saved the run's events, see above), so KSC does not fill up with one task per action.
- Open question for the team: should SOC scans wait until the computer is idle (no slowdown for the user) or start at once (faster answer)? It lives in the template, so the KSC admin and the SOC decide it, not soc-lens.
- Lab script: `scripts/ksc_scan_test.py`.
- **Lab result (11/25): it works.** Template 108 was copied into task 109 ("soc-lens test scan …", LAB-PC01 only); KSC accepted the copy and gave it its own storage ID (`klprts-TaskStorageId` must not be copied: it is the template's own ID). Started 16:37:50 local; LAB-PC01 running 1 second later (event 354); full scan finished OK after **21 minutes** (13:37:51 → 13:59:15 UTC, event 359). Followed with the per-device state, no run ID needed.

### Updating third-party software

Today the SOC emails people when an app like Chrome has a vulnerability. The goal is one button.

1. The SOC learns about a vulnerability (e.g. in Chrome).
2. soc-lens shows **which devices have the vulnerable version**, from KSC's *Find vulnerabilities and required updates* task (available in every licence).
3. An analyst presses **Update**; an approver confirms.
4. soc-lens creates and runs the install task through the KSC API, then tracks each device: installed, pending (offline), failed.

**Staged rollout.** The install task can first run on a test group or a random percentage of devices, wait, then continue to all. On the settings page:

| Setting | Default |
|---|---|
| Staged rollout | On |
| First wave | 10% of target devices, or a chosen test group |
| Wait before the rest | 24 hours |
| Stop if failures exceed | Set with the SOC |

**Two different licences:**

- **Kaspersky licence:** must include *Vulnerability and patch management* (Endpoint Security for Business Advanced, Total Security for Business, EDR Optimum, or the standalone add-on; not Select). soc-lens reads the installed licence through the KSC API (`LicenseKeys`) and hides the **Update** button with a clear reason when the feature is missing.
- **Software vendor's licence agreement (EULA):** each update comes with its vendor's terms (e.g. Google for Chrome). KSC won't install an update until its EULA is accepted. soc-lens shows the EULA to the approver, records who accepted it and when, and never accepts it automatically.

**Other conditions:** the KSC server needs internet access to download non-Microsoft updates, and the action account needs rights to create these tasks.

## Agent 2: Chat agent

**Runs:** when an analyst asks a question.

**Job:** answer questions about laptops, events and incidents.

**Tools (all read-only, fixed filters, no free SQL):**

| Tool | Returns |
|---|---|
| `search_devices(filters)` | Laptops matching filters, e.g. databases older than 3 days, or site = Qassim |
| `search_vulnerable(app_or_cve)` | Devices with a vulnerable version of an app |
| `search_events(filters)` | Events matching filters |
| `get_incident(id)` | An incident with its verdict and evidence |
| `get_health_summary()` | Counts across all laptops, e.g. protection parts turned off |

**Built (step 6, 11/30):** `src/source_kaspersky/chat.py`, run in a terminal for now: `python scripts\chat.py` (Decided: terminal now, the UI reuses `chat_turn` later; **nothing is stored**, Decided; read only, no free SQL). Tools: the investigation agent's six (`get_events`, `get_event_raw`, `get_device`, `get_incidents`, `find_related`, `get_fleet_stats`) plus `search_devices` (name, group, health below, a failing check, critical only, no contact for N days), `search_events` (across devices: type, text, Kaspersky severity, time range; each event names its device), `list_incidents` (status, device, rule, since, Kaspersky or agent severity, reviewed or not), `get_incident` (both severities, the agent's latest review with timeline and links, the sweep's finding for agent-opened incidents, its events), `list_sweeps` (summaries and findings), `get_health_summary` (average health, failing count per check with names, open and unreviewed incidents). 50 per page. Setting `chat_max_tool_calls` (15 per question). **Later:** `search_vulnerable` (we don't collect vulnerability data yet); filters by site (with site mapping).

## Tables we own (designed on paper, created in the lab)

| Table | Holds |
|---|---|
| `incidents` | Grouped alerts: devices, first and last seen, rule severity, entry point (A, B or C), status |
| `incident_events` | Which events belong to which incident |
| `verdicts` | Each incident review's answer, linked to its incident |
| `sweep_findings` | Each sweep finding (own severity, title, timeline); linked to the incident opened for it (4e) |
| `tool_calls` | Every agent tool call: tool, inputs, result, time (the evidence trail) |
| `labels` | Analyst decisions: verdict right or wrong, real or false alarm, merge or split of incidents, notes |
| `review_bookmarks` | Per laptop: the last event ID the agent reviewed |
| `laptop_facts` | Device memory: fact, layer, date, source event IDs, added by, expiry, locked |
| `laptop_fact_history` | Every change to a fact: old version, new version, reason, by whom, when |
| `playbook_lessons` | Lessons: text, scope, source label, approved by, status |
| `fleet_stats` | Counts per event type across laptops, per day |
| `actions` | Every action: who requested (analyst or agent), who decided, target devices, status, result per device, the KSC copy and when it was deleted (built 11/30; wave and EULA columns come with third-party updates) |
| `site_mapping` | Rules linking a group, IP range or OU to a site |
| `approved_versions` | Approved versions per product (antivirus, Network Agent), who approved them and when |
| `settings_changes` | Every rule or threshold change: who, when, old and new value |

Event and device tables follow the source's real fields, confirmed in the lab (see [Data model](#data-model)).

## Data model

How `schema.py` describes the data we collect. Every field comes from the KSC 14.2 Open API docs, never from guesses.

Labels used in this section: **Decided** = agreed, build it. **To confirm** = taken from the docs, checked in the lab before we rely on it. **Later** = agreed idea, not built now.

### Source

- **Decided:** soc-lens reads from the **KSC API only**. The laptop's own Kaspersky logs were used to learn what events look like, not as a source.
- **Decided:** `EVENT_SOURCE` is `kaspersky_api` or `kaspersky_fake`. The fake answers in the API's exact shape and field names, for tests. Both set `source = kaspersky`; fake data is kept apart by using a separate database, not by a label.
- **Proposed:** `source_instance` = a short name we configure for each KSC server (e.g. `ksc-main`), stored on every event, device and checkpoint. The docs list no attribute for the main server's own ID (only for secondary servers and virtual servers), so we name it ourselves.
- **Decided:** the shapes live in `source_kaspersky`, not `soc_core`: their fields carry Kaspersky's meanings. `soc_core` holds only what has no Kaspersky meaning (settings, database connection, shared plumbing).
- **Code:** `src/source_kaspersky/schema.py` (the shapes), `src/source_kaspersky/parse.py` (KSC record → shape), tested against the lab data in `tests/fixtures/kaspersky/` (events 1–359, devices before KES and after the full scan).

### Event (from the `EventsSrvViewName` view)

| Field | API attribute | Note |
|---|---|---|
| `source`, `source_instance`, `collected_at` | — | Ours |
| `source_event_id` | `event_db_id` | KSC's counter, per server |
| `occurred_at` | `rise_time` | UTC. Not for ordering (can be earlier than smaller-numbered events) |
| `registered_at` | `registration_time` | UTC, when KSC received it |
| `reporter_device_id`, `reporter_device_name`, `reporter_group`, `reporter_ip` | `hostname`, `hostdn`, `group_name`, `KLEVP_EVENT_HOST_IP_ADDRESS` | The device that **sent** the event. IP number read left to right |
| `subject_device_id`, `subject_device_name`, `subject_match` | — | The device the event is **about**: the reporter, or found by a per-type rule (see [Event device](#event-device-reporter-and-subject-proposed)). `subject_match`: `reporter`, `matched`, `no_match`, `several_matches`, `unknown` |
| `product`, `product_version` | `product_name`, `product_displ_version` | The product that created the event (`1093`, `1103`, `KES`) |
| `event_type`, `event_type_id`, `event_name` | `event_type`, `event_type_id`, `event_type_display_name` | KES's own events: hex `event_type`, no `event_type_id` |
| `vendor_severity` | `GNRL_EA_SEVERITY` | 1 Info, 2 Warning, 3 Error, 4 Critical |
| `description` | `GNRL_EA_DESCRIPTION` | Trimmed |
| `task_name`, `task_id`, `task_state` | `task_display_name`, `KLEVP_EVENT_GROUP_TASK_ID`, `task_new_state` | Links results to the task we started. `task_id` is text |
| `sha256`, `object_name`, `threat_name`, `user_name` | `GNRL_EA_PARAM_1`, `_2`, `_5`, `_7` | Threat events only (`GNRL_EV_VIRUS_FOUND`, `GNRL_EV_OBJECT_NOTCURED`, `GNRL_EV_OBJECT_DELETED`). **Confirmed in the lab** with EICAR. Hashes stored lowercase |
| `md5` | `md5` inside the `GNRL_EA_PARAM_9` JSON | Threat events only. Confirmed in the lab |
| `detection_type` | `GNRL_EA_PARAM_8` | Threat events only. Code (EICAR: `60`, shown as "Type: Virus") |
| `raw` | all attributes | The full record as JSON |

**Never store twice:** `source + source_instance + source_event_id`. If a key already exists with a different device or time, we log a warning instead of skipping it, because that means the numbering restarted (reinstall, restore from backup).

### Device (from the host attributes list)

The device record is the laptop's **current state**; each refresh overwrites it. `first_seen_at` is kept by the devices table (set on the first insert).

| Group | Fields (API attribute) |
|---|---|
| Ours | `source`, `source_instance`, `refreshed_at`, `raw` |
| Identity | `device_id` (`KLHST_WKS_HOSTNAME`), `agent_id` (`KLHST_INSTANCEID`) |
| Names | `device_name` (`KLHST_WKS_DN`), `netbios_name` (`KLHST_WKS_WINHOSTNAME`, 15 characters max), `fqdn` (`KLHST_WKS_FQDN`), `windows_domain` (`KLHST_WKS_WINDOMAIN`) |
| Location | `group_id` (`KLHST_WKS_GROUPID`), `group_name` (`name`), `group_path` (`grp_full_name`), `unassigned` (`KLHST_WKS_FROM_UNASSIGNED`), `ip` (`KLHST_WKS_IP_LONG`), `connect_ip` (`KLHST_WKS_CONNECT_IP_LONG`) |
| Contact | `last_visible` (`KLHST_WKS_LAST_VISIBLE`), `last_agent_contact` (`KLHST_WKS_LAST_NAGENT_CONNECTED`), `last_info_update` (`KLHST_WKS_LAST_INFOUDATE`), `status_bits` (`KLHST_WKS_STATUS`) |
| Protection | `protection_state` (`KLHST_WKS_RTP_STATE`), `protection_error` (`KLHST_WKS_RTP_ERROR_CODE`), `bases_time` (`KLHST_WKS_RTP_AV_BASES_TIME`), `last_update` (`KLHST_WKS_LAST_UPDATE`), `last_full_scan` (`KLHST_WKS_LAST_FULLSCAN`), `virus_count` (`KLHST_WKS_VIRUS_COUNT`), `uncured_count` (`KLHST_WKS_UNCURED_COUNT`), `status_id` (`KLHST_WKS_STATUS_ID`), `status_mask` (`KLHST_WKS_STATUS_MASK`) |
| Software | `agent_version` (`KLHST_WKS_NAG_VERSION`), `protection_version` (`KLHST_WKS_RTP_AV_VERSION`), `os_name`, `os_build`, `reboot_required`, `computer_type` (`KLHST_WKS_CTYPE`), `created_in_ksc` (`KLHST_WKS_CREATED`) |

Everything else (clusters, encryption, cloud, VM type, IPv6, licence expiry, owner) stays in `raw`. The meaning and possible values of every field are in [ksc-field-reference.md](ksc-field-reference.md). In short:

- `agent_id` empty: KSC knows the device but has no Network Agent on it, so it gets none of its events. Shown as a warning.
- `unassigned` true: the device is in "Unassigned devices", where group policies usually don't apply. Shown as a warning.
- `last_visible` far newer than `last_agent_contact`: the device is on the network but its agent is silent (broken agent). **To confirm** how `last_visible` is updated.
- `status_bits`: bit 0 visible, bit 2 Network Agent installed, bit 3 Network Agent alive, bit 4 real-time protection installed. `Device.agent_alive` and `Device.protection_installed` read bits 3 and 4.
- `protection_state`: 0 Unknown, 1 Stopped, 2 Suspended, 3 Starting, 4 Running, 5–8 Running (modes), 9 Failure. 1, 2 and 9 concern the SOC.
- `last_update` is the last update **attempt** (even when nothing new was found); `bases_time` is how new the databases are. Use `bases_time` for "databases too old".
- `last_full_scan` is the finish time of the last full scan (confirmed with our template scan).
- `virus_count` is a running total since the last reset; `uncured_count` is threats still present now.
- `status_id`: 0 OK, 1 Critical, 2 Warning (docs, and 0 and 1 seen in the lab).
- `status_mask`: the reasons behind the status, one bit each, e.g. bit 2 antivirus not running, bit 5 antivirus not installed, bit 7 databases too old, bit 8 Network Agent inactive too long. Each "too long" limit is set in KSC's own settings.

### Checkpoint (the collector's bookmark, Proposed)

One bookmark per KSC server for its events. Devices need none: every refresh reads all of them.

| Field | Meaning |
|---|---|
| `source`, `source_instance` | Which KSC server |
| `stream` | `events` (the only one for now) |
| `last_event_id` | The highest `event_db_id` saved. Empty = never collected, so read everything |
| `updated_at` | When the bookmark last moved |

How the collector uses it, each cycle:
1. Read the bookmark N and ask KSC for `(event_db_id > N)`, oldest first, page by page. This filter and the sorting were confirmed in the lab.
2. Save each page and move the bookmark to the page's highest `event_db_id` **in the same database transaction**. A crash can then never move the bookmark past events that were not saved; at worst a page is read again and its events are skipped by the event key.
3. **Safety margin (setting, default small):** ask for `(event_db_id > N − overlap)`, in case KSC makes an event visible after a higher-numbered one. Not seen in the lab (numbers were always complete), and cheap: re-read events are skipped by the key.
4. **Numbering restart:** if KSC's highest `event_db_id` is lower than N, the server was reinstalled or restored. The collector warns and does not move on silently.
5. **Gaps:** if the first number KSC returns is more than N + 1, the events in between are gone from KSC. **Lab: deleting a task deletes the events devices reported for it** (task 109: events 348, 354, 355, 359 gone; KSC's own audit events 352, 353 kept). KSC's storage limit can also remove events. The collector reports the gap; it is normal after a task is deleted.
6. **Same number, different event:** if a re-read event's number is already stored with a different device or time, the collector keeps the stored one and warns (numbering restart).

### Storage and time (Decided)

- **Database:** PostgreSQL. **Neon** for the lab and development (direct URL for migrations, pooled URL for the app). **Production (decided 12/02): a PostgreSQL on the same server as soc-lens**, so the data stays inside the company; no code change (both URLs point to it; the tests already run on plain PostgreSQL 16). Its own database and user, never inside KSC's database; nightly backups by IT.
- **Times are stored in UTC** (`timestamptz`) and **shown in Asia/Riyadh time** everywhere people look (dashboard, agent answers, reports). The display time zone is a setting on the settings page (default Asia/Riyadh), not in `.env`.

### Collector (built, tested on the fake KSC and a real PostgreSQL)

**Hardware (12/17):** each time the device list is refreshed, the collector also reads KSC's hardware inventory
(SrvView `HWInvStorageSrvViewName`) for serial numbers, manufacturer, CPU, memory and disk. A hardware record has no
KSC device ID, so `source_kaspersky/hardware.py` matches it by name (display name, NetBIOS name, FQDN or its first
part); a name that fits two devices is skipped, never guessed. If KSC refuses (rights), it is a warning and events
are still collected. Lab check with `scripts/ksc_hw_probe.py`: every PC matched exactly one device.

| File | Job |
|---|---|
| `migrations/0001.events-devices-checkpoints.sql` | Creates `events` (key: source + source_instance + source_event_id), `devices` (key: source + source_instance + device_id; `first_seen_at` set by the database on first insert) and `checkpoints` |
| `scripts/migrate.py` | Applies new migrations to `DATABASE_URL` (yoyo) |
| `src/soc_core/db.py` | Connects to PostgreSQL (pooled-URL safe), applies migrations |
| `src/source_kaspersky/client.py` | Reads devices and events from KSC with the lab-tested calls (read only) |
| `src/source_kaspersky/fake.py` | `EVENT_SOURCE=kaspersky_fake`: answers like KSC from the lab data |
| `src/source_kaspersky/collector.py` | Only the cycle: ask KSC, parse, hand to `store.py`; warnings above |
| `src/source_kaspersky/store.py` | Database reads and writes for events, devices and the bookmark (save a page and move the bookmark in one transaction; the stored devices; re-parsing from `raw`) |
| `src/source_kaspersky/collect.py` | One cycle: `python -m source_kaspersky.collect`; loop: `--every 60`. Log in `logs/collector.log` |
| `tests/kaspersky/test_collector.py` | First run, re-read with overlap, crash mid-page, gap, restart, same number different event, stored values; needs `TEST_DATABASE_URL` (a throwaway database) |

A device that KSC no longer lists keeps its old `refreshed_at`; the dashboard can show it as "no longer in KSC".

**The loop (Decided for the lab):** every 60 s it asks **KSC** for its newest event number and touches the database only when there is something new; devices are refreshed every 15 minutes (the Network Agent syncs every 15 minutes, so more often brings nothing). It keeps one KSC login for the whole loop (each login is an audit event) and opens the database connection only for a cycle that saves. Reason: Neon's Free plan has 100 CU-hours a month and suspends compute after 5 idle minutes; a query every minute would keep it awake all month and use up the allowance. Two collectors running at once are harmless (events are skipped by the key, the bookmark only moves forward), but the scheduled task allows one instance. **Lab (Decided): it runs in a PowerShell window** (`python -m source_kaspersky.collect --every 60`, in the `.venv`); start it again after a restart. A Windows scheduled task was tried and dropped (it stayed "Queued" after a stop/start). How it runs in production is decided later.

**First run on the lab KSC (11/26):** migration applied on Neon; 2 devices, 426 events (numbers 1–430), bookmark 430. Second run: read 51 (the 50-id margin + 1 new: the first run's own login audit), saved 1. The 4 missing numbers were task 109's events, deleted with the task.

### Settings switches

- **Decided:** on/off notifications for a **version change**, one switch per product (antivirus, Network Agent). Detected by comparing the new value with the stored one before overwriting.
- **Proposed:** on/off notification when a **new device joins** KSC (from `created_in_ksc`).

### Later

- **Device history:** a table of past device states, to see trends ("databases fine on Monday, 9 days old by Friday"). Added once we know what the SOC asks about.
- **Virus counter on the dashboard, with a reset button.** Resetting writes to KSC, so it follows the [Actions](#actions) rules: human approval, logged, not available in the read-only phase.

## Open questions for the team

- **Threat intelligence:** which services may we use for hash, URL and IP lookups, given Kaspersky Security Network is turned off?
- **Rule thresholds:** the proposed thresholds need to be agreed with the SOC.
- **Sweep interval:** chosen for quality first; set with the SOC.
- **Memory windows:** how long recent facts are kept.
- **Always vs. on demand:** confirm the split of what the agent always sees.
- **Sensitive events:** agree the list with the SOC.
- **IT change records:** can IT give us a record of planned maintenance per laptop? It would be strong evidence when checking sensitive events.
- **Notifications:** which channel (email, Teams, other), who receives what, and how to avoid sending the same notification repeatedly.
- **Approved versions:** which antivirus and Network Agent versions count as approved today.

## Device checks (step 3, built)

One health score per device from its KSC device data. Each check is **pass or fail**; **missing data is a fail (0 for that check)**, with the reason shown.

| # | Check | Passes when | Device field | Default |
|---|---|---|---|---|
| 1 | Antivirus installed | `status_bits & 16` (bit 4; lab: 13 before KES, 29 after) | `status_bits` | On, **critical** |
| 2 | Real-time protection running | state 4–8 (Running modes) | `protection_state` | On, **critical** |
| 3 | Databases up to date | at most `bases_max_age_days` old (3) | `bases_time` | On |
| 4 | Recent full scan | within `full_scan_max_age_days` (7) | `last_full_scan` | On |
| 5 | Network Agent in contact | within `agent_contact_max_age_days` (3; laptops are off Friday and Saturday) | `last_agent_contact` | On |
| 6 | No threats left on the device | `uncured_count` = 0 | `uncured_count` | On |
| 7 | In a managed group | not in "Unassigned devices" | `unassigned` | On |
| 8 | No restart pending | | `reboot_required` | On |
| 9 | Agent responding while the device is visible | seen on the network but agent silent > `max_silent_days` (1) | `last_visible`, `last_agent_contact` | Off until `last_visible` is confirmed in the lab |
| 10 | Antivirus version approved | version in `approved_versions` | `protection_version` | Off until the approved list exists |

- **Settings (Decided), per check:** on/off, a percentage, a "critical" mark, its own thresholds. **The percentages of the checks that are on must add up to exactly 100** (saving is refused otherwise; the UI will use sliders that keep the sum at 100, and a "reset to equal" button). Default: 8 checks on, 12.5% each.
- **Score** = the sum of the percentages of the passed checks. **Critical** = a check marked critical failed, whatever the score (so a device with no antivirus is never shown as "fine").
- KSC's own status (OK / Warning / Critical) is shown on the device but not scored (it sums up reasons our checks already count).
- Stored in the database: `settings` (the values, key `health_checks`) and `settings_changes` (who, when, old and new value). Connections stay in `.env`.
- Lab (11/25 data, default checks): LAB-PC01 100%; KSC-SRV 50% and **Critical** (no antivirus, so no protection, databases or full scan).
- **Code:** `src/source_kaspersky/health.py` (checks, settings, scoring), `src/soc_core/app_settings.py` (settings and their history), `scripts/health.py` (prints each device's health), `tests/kaspersky/test_health.py`.

## Web app (step 8)

Decided 11/30:
- **React pages + a Python API (FastAPI)** in one process, `python -m soc_web`. React is built once (`npm run build`); the server only needs Python.
- **Look (changed 12/13, batch 8, after the SOC team's second review):** professional and minimal. Flat panels with thin borders, no gradients, glows, shadows or blur. IBM Plex Sans; one dark indigo accent (#4f5fc9 dark, #3f4fb8 light); dark and light themes with a switch in the top bar. Colour only where it means something: a level or KSC severity is a small square and the word, never a pill; "Critical" and "Not reporting" are plain coloured words. Icons are Lucide line icons (`components/Icon.jsx` maps our names onto them), with no icon tiles. Dropdowns are one custom `components/Select.jsx` (label and value on the button, search when there are many options, keyboard support). No "a · b · c" meta lines: details are written as a sentence or as label and value. The Overview keeps the summary numbers, Needs you, The agent today, the events chart (by day or by time of day) and the weakest devices. The menu stays on the left (Monitor and Respond, with counts of open incidents and actions waiting), the top bar holds the Ask box, the KSC badge and the theme switch. Cards side by side always share one height: on the Overview, Needs you and Weakest devices take the height of their neighbour and scroll inside; the device page is two equal columns (Device, Checks). Logo: a viewfinder (four corners and a dot) in the accent colour, no tile; it is also the favicon and the loading mark. Who wrote what is always shown: the agent's words have an accent line on the left and the label "The agent"; a person's words show their name (history stores the email, pages show the name); KSC data is labelled "KSC" where it could be confused. An incident shows its devices as "73 devices: A, B, C and 70 more" with Show all; its alerts are one line each and open on click. **Overview (12/17):** an executive view: devices and average health, the checks chosen in Settings › Health checks (up to 8, in equal rows), a health line in three colours (80–100%, 60–79%, under 60%), open incidents by level with this week's opened and closed, and what the agent did this week (incidents "suggested" or "opened" following the incident mode). Decisions are made in their own pages; the left bar shows how many wait on each. **Actions (12/17):** someone who may approve actions asks and approves in one step (their note is the reason); someone who may only request still waits for an approver; the agent's suggestions always wait. New request chooses devices with the Devices page's filters. Devices › Download CSV saves the filtered list. While a load a person waits for takes over 150 ms, a 2px accent line runs from right to left across the top of the page (background refreshes don't show it).
- **Wording on screen:** keys instead of bare numbers (INC-23 for an incident, ACT-4 for an action, RUN-12 for a sweep; search accepts INC-23 too), full words for times ("3 hours ago"), sentence-case labels, and no "·" between facts: each fact gets its own column or label.
- **Users:** the first admin comes from .env (`WEB_ADMIN_EMAIL`, `WEB_ADMIN_PASSWORD`) only while there is no admin; it is stored hashed and changed in the app. Everyone else is invited by email: the link sets their password, works once, expires after 48 hours. Password resets the same way (2 hours). Forgot the admin password: `scripts/web_users.py reset-link`.
- **Access:** per person, each page on or off and each ability on or off (approve actions, close incidents, get incident emails, change settings), plus admin. Checked on the server for every request; the app only hides what someone cannot use. Admins can't remove their own admin or turn themselves off, so there is always one admin.
- **Sign-in safety:** argon2 password hashes, 12 characters at least, 5 wrong passwords lock 15 minutes, session cookie HttpOnly + SameSite=Strict (+ Secure on https), 12 hours; changes need our own header; we store only hashes of link and cookie secrets.
- **Email:** real SMTP from .env. Without it, the admin sees the invite link to copy. Emails use the soc-lens design.
- **Coverage page:** skipped for now; devices show their KSC group instead of a location.
- **Data pages (8b):** read only, except closing and reopening incidents (needs "Close incidents"; who, when and the note are kept on the incident and in the change log). Closed incidents stay closed: new events open a new one.
- **Start date (Decided 12/06):** Settings → Collection, "Collect events from" (Riyadh time, saved as `collection.events_from`). The collector asks KSC only for events after it (`rise_time > T"..."` added to the `event_db_id` filter, KSC's documented UTC syntax, not yet lab-tested; if KSC refuses it, the collector reads by number and skips older events itself). The bookmark still moves past skipped events. Events already saved stay. The setting takes only today or a later day (Riyadh); soc-lens never goes back. With no date, a new installation (no bookmark yet) collects from today 00:00 Riyadh, never KSC's whole history; a running one carries on from its bookmark.
- **AI model region (Decided 12/06):** soc-lens calls Groq's KSA region (`https://api.me-central-1.groqcloud.com`, me-central-1), so data sent to the model stays in the Kingdom. The address is fixed in `src/soc_core/llm.py` (`GROQ_URL`), not a setting; the same API key works.
- **Look (12/05 redesign):** light and dark mode (the moon / sun button in the top bar; first visit follows the computer). Every colour is a theme token in `web/src/styles.css`. One chip style for every severity and status. The Overview is "Today": a greeting, the four numbers, and **Needs you**, one list of what waits for a person (actions to approve, incidents that look resolved, new notifications) with the button on each line. Every change (approve, reject, close, mark handled, save) shows a confirmation toast in the corner. Incident rows are grouped by day; devices show failing checks as chips; a device's health is a ring.
- **Polish (12/05, later):** no text line under page titles; tighter spacing. Pop-ups are one column: chips, the title, one line of facts (source, device, time, events); long parts folded (timelines, all events past 5); the main button (Close incident, Mark handled) in a footer bar. Sweeps: grouped by day, filters (All, With findings, Memory to review, a device), and a Memory column (red = waiting for a person, green = saved). Notifications are grouped by day too.
- **Opening an item (12/05):** an incident, notification or sweep opens in a centered window over its list (details on the right, the story on the left), instead of a side panel; the list uses the full width. The address keeps `?id=`, so links still open it. Incidents the agent thinks are resolved have a green bar and glow in the list, and a "Looks resolved" filter.
- **Ask soc-lens:** the chat agent (step 6), opened from the top bar on any page (or Ctrl K) as a panel on the right, for people who can open the Overview (dashboard). The conversation stays while you move between pages. It can read all soc-lens data, whatever pages the person has. Conversations stay in the server's memory only (30 minutes, per person); nothing is stored.
- **Actions in the web app (8c, 12/03):** anyone who can open Actions can request a template for devices there (the request buttons on the incident and device pages are gone). The agent's suggestions show on the sweep and the incident, with Approve and Reject, and on the Actions page. Someone with "Approve actions" (and the Actions page) decides. The collector starts and follows it (`--actions`). Requests, decisions, the prefix and template settings are written to the change log.
- **Settings pages (8c):** health checks, agent and action runner, for people with "View settings" (read-only) or the ability to change that section (and admins; 12/10: one ability per section). Each is checked before saving (e.g. weights must add up to 100); the collector picks it up on its next cycle. The display time zone is not changed from the web. Users and Email stay admin-only.
- **Change log:** every change in `settings_changes` (settings, users, incidents, actions), with old → new values. A setting's first save is compared with the defaults that were in use.
- **Emails (8e):** sent by the web app (a background loop, once a minute), so `python -m soc_web` must be running. To admins and people with "Get emails" who left their own switch on (Account page). Both kinds start off; turn them on in Settings → Notifications.
  - Incident emails: only incidents opened after they were turned on (at most a day old); Kaspersky severity at or above a level (default Critical) or the agent's at or above a level (default 3); wait up to 15 minutes for the agent's review so the email includes it; at most one email every 10 minutes, the rest grouped (up to 10); each incident once; failed sends tried again at most 3 times. Recorded in `notifications`.
  - Weekly report: chosen day and hour (default Sunday 08:00, Asia/Riyadh), covering the 7 days before; once per week; skipped if the app was off for more than 2 days after the time.
- **Refresh:** pages reload every 60 seconds only while the tab is visible, so a forgotten tab does not keep Neon awake.
- **Under a path behind a reverse proxy (decided 12/03):** the path comes from `WEB_PUBLIC_URL` (`https://ds.t2.sa/soclens` gives `/soclens`), so there is one setting and email links always match. The pages are built with relative file names; the server adds the path when it serves the page and tells the page its path (`<meta name="soc-base">`), so one build works at any path or at the root. The API lives under `/soclens/api/...`. Works whether the proxy keeps `/soclens` or strips it. The sign-in cookie is limited to the path (no clash with other apps on the same domain) and Secure on https. Start the web app on 127.0.0.1 (the default) when the proxy is on the same server.
- **KSC badge:** the instance name (KASPERSKY_INSTANCE) and a dot: green when soc-lens saved a new event in the last 30 minutes, amber when it has been longer (a quiet KSC or a stopped collector), grey before the first event.

## Build steps (in the lab)

| # | Step | Status |
|---|---|---|
| 1 | Collector loop (every 60 s, Neon touched only when there is something new; lab: in a PowerShell window) | Done |
| 2 | Rules and grouping | Done |
| 3 | Device checks (health per device) | Done |
| 4 | Investigation agent, with device memory | Done (4a–4e); 4f, fixed test cases, later (docs/agent.md) |
| 5 | (merged into 4) | |
| 6 | Chat agent | Built (terminal, nothing stored); `search_vulnerable` later |
| 7 | Action runner (delete its task copy only after the collector has saved the run's events) | Built: full scan, database update; third-party updates need a licence |
| 8 | The UI: 8a base (sign-in, users, invites, menu); 8b dashboard, incidents, sweeps, devices; 8c actions, settings, change log; 8d coverage; 8e emails and weekly report | 8a, 8b, 8c, 8e built; 8d (coverage) skipped for now |
| 9 | Rules that need more lab tests: the other sensitive events (protection stopped, agent removed, a protection part turned off, server certificate changed: stop File Threat Protection, then uninstall the Network Agent on LAB-PC01 to see their events), and "same threat 3 times on one laptop in 24 hours" | |
| 10 | Threat intelligence lookups (`lookup_hash`, `lookup_url`, `lookup_ip`): approved by security, each behind an on/off setting | |

After the UI, because they need it: the playbook (analyst feedback), site mapping, approved versions, notifications.

## Rollout plan

| Phase | Goal |
|---|---|
| **1. Lab** | Test everything possible on the lab KSC and test laptop |
| **2. Connect to the real KSC** | Read-only: see which events, device fields, sites and licence features we actually get |
| **3. Actions on a test wave** | Run actions (scan, updates) on about 10% of devices first |
| **4. Full use** | Everything, on all devices |

## Found in the lab

Lab: KSC 15.1.0.28509 on Windows Server 2022, Network Agent 17.0.0.3992 on a Windows 11 test laptop.

- The Open API answers on port 13299 and the KlAkOAPI library connects with certificate verification. The name in the URL must match the server certificate's name.
- KlAkOAPI needs `pywin32` only on Windows, and only for NTLM login (logging in as the current Windows account). Basic login with a username and password works on any operating system, so the collector does not have to run on Windows.
- KlAkOAPI is not on PyPI. It ships with KSC (`KlAkOAPI.tar.gz` in the KSC install folder) and is installed from that file.
- The KSC server is itself a managed device (it has its own Network Agent). Its IP shows as `127.0.0.1`, so an IP address does not reliably identify a device.
- The Network Agent synchronizes every 15 minutes by default, so device data in KSC can be up to about 15 minutes old.

From the first `scripts/ksc_probe.py` run (2 devices, 98 events):

- `KLHST_WKS_HOSTNAME` is the same value `klnagchk` shows as "Device ID". `KLHST_INSTANCEID` (agent ID) is a different value.
- IP numbers (`KLHST_WKS_IP_LONG`, `KLEVP_EVENT_HOST_IP_ADDRESS`) read most-significant byte first, despite the docs saying little-endian: `2130706433` = 127.0.0.1, `168430100` = 10.10.10.20.
- A device with only the Network Agent: `status_bits` 13 (visible, agent installed, agent alive), `status_id` 1 (Critical), `status_mask` 32 (bit 5, antivirus not installed), `protection_state` 0 (Unknown). This supports 1 = Critical.
- Attributes with no value can be missing entirely (no KES: no `KLHST_WKS_RTP_AV_BASES_TIME`, no `KLHST_WKS_LAST_FULLSCAN`). Events also omit fields (some have no `event_type_id`). Code must treat every field as optional.
- `KLHST_WKS_LAST_UPDATE` has a value even with no antivirus installed, so it means nothing unless protection is installed.
- `KLHST_WKS_CTYPE` set bit 1 ("Server") on the Windows 11 laptop too. Use `KLHST_WKS_OS_NAME` to tell servers from workstations.
- `product_name` is a code: `1093` Administration Server, `1103` Network Agent, `KES` Kaspersky Endpoint Security. We need a code-to-name table.
- `GNRL_EA_PARAM_*` meanings change per event type. In audit events, PARAM_3 is the user and PARAM_9 the source IP; in threat events (confirmed with EICAR), PARAM_7 is the user. So threat fields (`sha256`, `object_name`, `threat_name`, `user_name`) must be mapped per event type, not globally.
- Audit events (`KLAUD_EV_*`) record who changed what on the KSC server (policies, tasks, settings, logins). Useful to the SOC.
- `event_db_id` started at 1 on the new server, so it is a counter per server. The key must include the server ID.
- Sorting failed with "Field 'type' is not found". That was **our request's format**, not KSC refusing: the sort order must be wrapped as typed params (`KlAkArray([paramParams({...})])`, as in Kaspersky's `sample_task.py`). Fixed in the probe and **retested: sorting works** (newest first: 144, 143, 142, 141). Without sorting, KSC's own order is not strictly by `event_db_id` (67 appeared between 45 and 46).
- Some descriptions start with a space. Trim text before storing.

From the second run (`--after 50`, 2026-11-24):

- **The filter `(event_db_id > N)` works.** With N = 50, KSC returned exactly events 51 to 127 (77 events). The checkpoint can be "the last `event_db_id` saved".
- **The device on an event is the one that reported it, not always the one it is about.** "Device status is Critical" for LAB-PC01 (event 84) and "Device moved by rule" (event 81) are both attributed to KSC-SRV; LAB-PC01 appears only in the text and params. Grouping events by device must take this into account.

From the third run (all 31 event attributes, and a filter by device):

- **No other attribute names the device an event is about.** On events 81 and 84 (about LAB-PC01), every device attribute (`host_id`, `KLEVP_EVENT_HOST_NETBIOSNAME`, IPs, domain, status) describes KSC-SRV, the reporter. LAB-PC01 is only in the text and params.
- **Filtering by device returns only what that device reported.** `(hostname = "<LAB-PC01 ID>")` returned events 82 and 83 only, not 84. So "events per laptop" from KSC misses server events about that laptop.
- `host_id` is KSC's small internal number for the device (KSC-SRV = 1, LAB-PC01 = 2).
- `KLEVP_EVENT_HOST_STATUS` is the reporter's status bits, same meaning as `KLHST_WKS_STATUS` (docs; 13 in all events seen).
- `task_old_state` gives the task's previous state (0 → 1, 1 → 1), so task events show the change, not just the new state.
- `GNRL_EA_ID` identifies the **message template** (KSC 13.1 docs: "Event type localization identity"). The same message always has the same number whatever the console language ("Task has started" = 65646, status Critical = 1138). We can use it to classify events instead of parsing translated text, which also helps the subject-device rules.
- `GetRecordRange(start, end)` includes `end`: asking for 0–3 returned 4 events. The probe now asks for 0 to n−1.

From the fourth run (after KES 14.2.0.536 was pushed to LAB-PC01 by KSC, not yet activated):

- **LAB-PC01's device data changed exactly as predicted:** `status_bits` 13 → **29** (protection installed), `status_id` 1 → **0** (OK), `status_mask` 32 → **0**, `protection_state` 0 → **4** (Running), `protection_version` = `14.2.0.536`, and `bases_time` **appeared**. `last_full_scan` is still missing (no full scan has run).
- **"Not activated" does not make a device Critical.** KES shows "Application is not activated", yet KSC reports the device OK with no status reasons. A SOC relying on status alone would not see unlicensed protection.
- **KES events look different from KSC events:**
  - `product_name` is `KES`, `product_displ_version` is the KES build.
  - KES's **own** events (218, 219, 220) have a **hex code** as `event_type` (`000003fa` = "Error verifying application databases and modules", `000003fd` = "Not all components were updated") and **no** `event_type_id`. KES **task** events (215–217, 221, 237, 238) use the normal `KLPRCI_TaskState` / `KLEVP_GroupTaskSyncState` names with `event_type_id` 512–515, like KSC's.
  - `GNRL_EA_DESCRIPTION` is **multi-line "Field: value" text** (Event type, Result description, Error, Object type, Object name, **User**, Release date). The user is in there (`LAB-PC01\labuser (Active user)`), but the text is in the console language.
  - `GNRL_EA_ID` was the **same value (1907735613) for different KES messages**, so it does not identify the message for KES events. For KSC events it mostly repeats what `event_type` already says, and it is often 0 or -1. **Decision (Proposed): not a schema field; it stays in `raw` only.**
- **The remote install is visible step by step** (task 106): Scheduled "Waiting for connection" → "Copying files to the specified device..." → "Setup started." → "Installation completed successfully. Waiting for application initialization." → Completed successfully. About 8 minutes. These events are reported by LAB-PC01 but carry `product_name` 1093 (the task belongs to KSC).
- **First KES problem seen:** KES's "Install update" task on LAB-PC01 reported "Update files are corrupted" (severity 4, Critical) for some database files, then "Completed successfully" with "Not all components were updated". KSC's own update download had logged "Failed to verify the signature of a file" earlier. To watch: whether the next update run clears it.
- **Audit shows failed actions too:** "Access denied: Adding installation package … by user KSC-SRV\Administrator" appeared twice while the package was being created, followed by deletes and a successful add.
- New task result: `event_type_id` 516 = "Completed with warning" (severity 2), e.g. "Find vulnerabilities" on LAB-PC01 failing to reach Windows Update (no internet).

From the fifth run (EICAR detected by a manual scan on LAB-PC01, KES not activated):

- **The threat params are confirmed** (Kaspersky's newer "Threat detection events" page is right; the older KSC 13.1 table is not): `param_1` SHA256, `param_2` full file path, `param_5` threat name, `param_7` user, `param_8` detection type code (`60` for EICAR, "Type: Virus"), `param_9` JSON with `engine`, `method`, `blacklist`, `cloud_sb` and **`md5`**. `param_6` (UID) was not sent. Every value matched what we knew about the file (hash `275A021B…FD0F`, path `C:\Users\labuser\Desktop\eicar.com`, user `LAB-PC01\labuser`).
- **One detection produced four events** within 14 seconds, all with task "Malware Scan":
  1. `GNRL_EV_VIRUS_FOUND` "Malicious object detected" (`event_type_id` 260, severity 4)
  2. `GNRL_EV_OBJECT_NOTCURED` "Disinfection impossible" (id 10, severity 4)
  3. `00000134` "A backup copy of the object was created" (KES hex code, severity 1, no params)
  4. `GNRL_EV_OBJECT_DELETED` "Object deleted" (id 9, severity 2)
  Events 1, 2 and 4 carry the same params. The SOC should see this as **one incident**, not four alerts. First idea for a grouping key: device + SHA256 + file path, within a short time window. **This comes from one example only** (manual scan, test file, deleted). The rule must be designed from several scenarios before it is decided. Scenarios to test after activation:
  - real-time detection when a file is written (different component and task name)
  - quarantine instead of delete, or a file KES cannot delete (locked)
  - a detection with no file: web threat (URL), behavior detection (process)
  - many infected files at once (one folder, an archive)
  - the same file on two devices
- **Threat events arrive fast:** detected 07:21:59, registered by KSC 07:22:07. The agent sends them right away, not at the 15-minute sync.
- **Device data reacted:** `virus_count` 0 → **1**. Status stayed OK (one virus is below the "too many viruses" threshold).
- **`last_visible` and `last_agent_contact` can differ:** `last_visible` moved to 07:22:17 (when the events arrived) while `last_agent_contact` stayed at the last full sync, 07:17:41.
- **Unactivated KES detected EICAR on a manual scan but not when the file was written.** File Threat Protection showed as running. To retest after activation.
- A note for anyone repeating the test: the first attempt used a mistyped EICAR line (67 bytes, missing a `$`), and KES correctly ignored it. Always check the file is 68 bytes with SHA256 `275A021B…FD0F`.

Activating KES with a trial license (Kaspersky Next EDR Foundations, 30 days, 100 devices):

- The activation code was added in KSC (KSC-SRV has internet) with "Automatically distribute license key to managed devices". **KSC counted LAB-PC01 as using the key within a minute, but KES was not activated**: KES's License page and `avp.com license /check` showed no license.
- **KES activated only after LAB-PC01 got internet access** to `activation.kaspersky.com:443` (temporary adapter). Activation time 14:17:06 local, about 6 minutes after the connection was added.
- Lesson for the SOC: **KSC's license count does not prove the endpoint is activated.** Laptops that cannot reach Kaspersky's activation servers (or a KSC activation proxy) can stay unactivated while KSC counts them. What KSC exposes about this through the API still has to be checked.
- `avp.com license /check` on the endpoint is the reliable local check (license type, product, activation and expiry dates, status). It names the application "Kaspersky Endpoint Security 10 for Windows (Workstations component)", an internal name, even for KES 14.2.

After activation (real-time EICAR test, events 253–296):

- **Real-time protection caught EICAR once KES was activated** (before activation it did not). KES deleted the file about 13 seconds after detecting it, which is why a check 5 seconds after writing still found the file.
- **Same four-event chain as the manual scan** (detected → disinfection impossible → backup copy → deleted), with the **same params**. Differences: `task_display_name` is "File Threat Protection" instead of "Malware Scan", and `param_9` has `"engine":1` instead of `10`.
- **The description names the process that wrote the file**: `Name: powershell.exe`, `Application path`, `Process ID: 10492`. No param carries this; it is only in the (translated) text. Valuable for the SOC ("what created this file").
- **Activation left a trace**: KES event `000000e2` "The license allows the use of components that have not been installed" (severity 2, task "Protection") at the activation time. There was no explicit "license activated" event.
- **Adding the key is audited**: `KLAUD_EV_OBJECTMODIFY` "User … has added license key '<serial>' from '127.0.0.1'" (`param_1` = key serial, `param_3` = user).
- **Still missing: a per-device license field.** None of the host attributes we read shows whether a device's KES is activated. Needed to catch "KSC counts it, but the laptop is not activated". To find in the API docs.
- ~~KES's "Install update" task (102) has not run since 11/24.~~ Resolved on 11/25, see below: it runs by itself after KSC downloads new updates.

Actions test (events 297–316, 11/25):

- **Starting a task from our code works.** `scripts/ksc_action_test.py --run 102 --yes` called `Tasks.RunTask("102")` at 12:02:32 UTC. LAB-PC01 reported Running 1 second later and Completed successfully 8 seconds later. `GetTaskStatistics` showed the same (running 1, then completed OK 1). The events for one start, in `event_db_id` order:

  | # | Event | Device | What it says |
  |---|---|---|---|
  | 311 | `KLEVP_GroupTaskSyncState` Modified | LAB-PC01 | Our start reached the device |
  | 312 | `KLEVP_GroupTaskSyncState` Scheduled | LAB-PC01 | |
  | 313 | `KLAUD_EV_SERVERCONNECT` | KSC-SRV | Our login, `KSC-SRV\Administrator` from 10.10.10.1 |
  | 314 | `KLAUD_EV_TASK_STATE_CHANGED` | KSC-SRV | "Group task "Managed devices/Install update" has been started by user "KSC-SRV\Administrator"" |
  | 315 | `KLPRCI_TaskState` Running | LAB-PC01 | |
  | 316 | `KLPRCI_TaskState` Completed successfully | LAB-PC01 | "No available updates" |

- **The audit names the user, not the tool.** Event 314 looks the same whether a person clicked "Start" in the console or our code called the API. The IP in the login event (10.10.10.1) is just where the connection came from (our hosts-file entry). **Decision for production: soc-lens uses its own KSC account**, so the audit log reads "started by user soc-lens-…" and every action we take is visible as ours.
- **Starting a task is not the same as the device doing work.** Our run completed in 8 seconds with "No available updates": the databases were already current because of the automatic run below. "Completed successfully" must be read together with the description.
- **Task 102 now runs by itself after KSC downloads updates.** KSC's "Download updates to the Administration Server repository" task (105) succeeded at 11:37 UTC (source `https://s13.upd.kaspersky.com/`, no signature errors this time) and logged "Databases have been updated" (event 307). Two seconds later task 102 reached LAB-PC01 (Modified, Scheduled), ran at 11:47 and completed (events 305–309). This matches Kaspersky's recommended schedule for this task, "When new updates are downloaded to the repository" with a randomized start delay, which explains the 10-minute wait. On 11/24 the download task was failing, so this trigger never fired. That is the most likely reason 102 did not run then.
- **LAB-PC01's databases moved forward.** `bases_time` went from 2026-11-24 05:00 to **2026-11-25 07:42 UTC**, the same as the KES window on LAB-PC01 ("Version: 11/25/2026 10:42:00 AM", local time UTC+3). No KES update errors (`000003fa`, `000003fd`) this time.
- **`last_update` is the last update attempt, not the database date.** It is 12:02:40 (our run, which found nothing new). KES's window also says "updated 1 minute ago" for that run. For "are this laptop's databases old?", use `bases_time`.
- **Task statistics count devices by their latest result.** "Before: completed OK: 1" was the automatic 11:47 run, not 11/24.
- **Following one run per device works.** Starting a task returns no run ID, but KSC keeps each device's latest state for the task (`Tasks.ResetHostIteratorForTaskStatusEx`) with `start_time`, `finish_time`, `state_code`, `state_descr` and `src_event_id`. A device that is running or finished with a `start_time` after our click is running our run. Second test: click 12:55:06, running 12:55:07 UTC (event 335), finished OK 12:55:14 (event 337, "No available updates"). The action runner uses this, and links the result to its event through `src_event_id`.
- **Only the latest state is kept**: a later automatic run replaces it (our 12:02 run was replaced by the 12:37 automatic one). The action runner must read the result as soon as the run finishes and store it in `actions`; the events keep the full history.

### Event device: reporter and subject (Proposed)

Because of the finding above, an event gets two device fields:

| Field | Meaning | Where it comes from |
|---|---|---|
| `reporter_device_id` / `reporter_device_name` | The device that sent the event | Always KSC's `hostname` / `hostdn` |
| `subject_device_id` / `subject_device_name` | The device the event is about | Same as the reporter by default. For known server event types, taken from the event's params or text by a per-type rule, then matched to the Device table by name |

Rules so far:

| Event type | Subject comes from |
|---|---|
| `KLSRV_HOST_MOVED_WITH_RULE_EX` | `param_1` (device name) |
| `KLSRV_HOST_STATUS_CRITICAL` (and probably the Warning/OK variants) | The name in quotes in the text. Fragile: the text is translated into the KSC console language |
| Anything else | The reporter |

- If the name matches exactly one device, fill `subject_device_id`. If it matches none or several (renamed or duplicate names), keep only `subject_device_name` and flag it. Never guess.
- Counts, timelines and grouping per device use the subject.
- For status changes we should not depend on these events at all: the Device data already gives each device's `status_id` and `status_mask`, and comparing one reading with the next shows "LAB-PC01 became Critical" directly. The events are then extra context.
- **An event's time can be earlier than events with smaller numbers.** Event 83 (LAB-PC01, task "Modified") is stamped 14:53 UTC, 20 minutes before LAB-PC01 joined KSC, while its `event_db_id` comes after 82. The clocks are not the cause: KSC-SRV and LAB-PC01 agreed within about a minute when checked. The docs don't explain it. It is handled: we order events by `event_db_id`, never by time.
- **Every API login creates an audit event** (`KLAUD_EV_SERVERCONNECT`, event 99 = our probe run, from 10.10.10.1). The collector will show up in KSC's audit log, which is good for transparency.
- **Noise:** KSC's "Download updates" task runs every hour and produces about 7 events per run (~170 per day) from one server task.

## Confirm in the lab

- Event and device fields on the production KSC 14.2 (the lab runs KSC 15.1; first check: `scripts/ksc_probe.py`, read-only)
- **Actions through the API (Done in the lab, 11/25):** starting an existing task from our code works and can be followed in the events and task statistics (see [Found in the lab](#found-in-the-lab)). Still to test: creating a task from code (a scan on LAB-PC01), and a separate account allowed to act. Production stays read-only until the SOC agrees.
- Whether `event_db_id` ever restarts (reinstall, restore from backup); the collector warns if it does
- How `last_visible` is updated when the Network Agent is broken
- Differences in events and device fields between Kaspersky Endpoint Security 12.5 and 14.0, and where KSC reports each device's product version
- Which licence features the KSC server has (`LicenseKeys`), and whether the install task can be created
- Whether Chrome appears in KSC's software updates list, and how the staged rollout and EULA steps behave
- Which location data is filled in: groups, IP ranges, AD OUs, the location field
- Whether web and behaviour detections include URLs and IPs (file detections include SHA256, MD5 and the path: confirmed)
- Exact event names for ransomware-like behaviour
- How the sensitive events appear in the KSC API (agent uninstalled, antivirus stopped, certificate changed)
- Grouping keys and time windows
- How many events a laptop produces per hour and per day
- Whether our Groq setup supports prompt caching
- Permissions needed for read-only and action accounts

## Database page and finer permissions (12/10, batch 1)

- **Database page** (`/database`, page `database`; admins always): table list with approximate row counts, a table's columns and newest 50 rows, and an SQL box. Read-only by design: each query opens its own short connection, the transaction is READ ONLY, only one statement that returns rows (SELECT / WITH / VALUES / TABLE) runs, wrapped in `SELECT * FROM (…) LIMIT 501` and sent as a prepared statement (a second statement after `;` cannot run), `statement_timeout` 10 s, at most 500 rows shown, always rolled back. Typed queries (and their errors) go to the Change log as `database:query`; clicking a table is not logged.
- **Abilities** (admins have all): View settings; Change collection / health checks / agent / actions / emails (one each; changing a section includes seeing Settings, other sections read-only); Request actions; Approve actions; Close incidents; Edit device memory; Get emails. Migration `0002` converts `change_settings` to all the settings abilities plus device memory, and gives Request actions to whoever had the Actions page.

## Batch 2 (12/10): pages, short titles, filters, fixes

- **Pages of 50** on Incidents, Notifications and Sweeps (`views._paging`: `page`, `pages`, `total`, `size` in each list's answer; `?page=` in the address, a new filter goes back to page 1) and on the Database page (server-side `LIMIT 50 OFFSET …`, a total when counting takes under 3 s; Download CSV takes up to 10,000 rows; only the first page of a typed query is logged).
- **Short incident titles:** Kaspersky ("vendor_critical") incidents are titled `<what happened> on <device> · <one detail>`; the detail is the first of Server address, Object name, Additional, Error, Invalid user name, Name, Application found in KSC's text (`rules._hint`), or "N notices". KSC status: `KSC status Critical on <device>: <reason>`. Migration `0003` rewrote the long titles already saved. In the event list, KSC's "Label: value" lines show as rows (`Lists.Described`).
- **Incident filters:** event type (the types inside the incidents with the same status, with counts) and device.
- **Fixes:** the menu numbers reload whenever a list loads; the events chart uses a monotone curve (no dip below zero); the Actions prefix pop-up is drawn on the page body (`components/Confirm.jsx`), so the bar can't clip it; long device names end in "…" inside their column; the Database table header is solid.

## Batch 3 (12/10): the Devices page

- **Rings at the top** (`views.devices_list` → `summary`): the number of devices, the **average health** (our checks; "Fleet health" on the Overview is now "Average health" too), and **KSC OK / Warning / Critical** as a % of devices. Under them, one ring per check that is on in Settings → Health checks: the % of devices passing, and "N failing".
- **Click a ring** (KSC status or a check) to show only those devices; the list slides in under the rings, weakest health first. Several check rings combine (devices failing all of them), and a KSC ring combines with them. Chips above the list clear them. The list shows 50 per page.
- **KSC status column** (OK / Warning / Critical) next to our health; KSC's reasons on hover and in the device page ("KSC says"), decoded from KLHST_WKS_STATUS_MASK (`source_kaspersky/ksc_status.py`).
- **Checks:** "Antivirus installed" is now **"Kaspersky app installed"** (fails with "Kaspersky app not installed"). New check **"Network Agent installed"** (KLHST_WKS_STATUS bit 2), off by default so saved weights still add up; a check added after the setting was saved loads as off (weight 0) until someone turns it on.

## Batch 4 (12/10): the sweep agent is removed

- **Two agents now:** the **incident agent** (reviews each open Kaspersky or rule incident; gives its own severity; says when another open incident looks resolved; proposes memory changes for the device) and the **chat agent**. The sweep (reviewing every device's new events in batches) is gone, with its timer, prompt, answer shape, settings (batch size, sweep interval, "finding opens an incident" severity, ignored login accounts), the Sweeps page and the chat's `list_sweeps`.
- **Collector:** with `--agent` it reviews right after a cycle that saved events, and while reviews are waiting (the per-cycle cap or a retry) it looks again every 2 minutes (`collect.AgentTimer.PENDING_EVERY`).
- **Memory review** is on the Devices page: a "Memory to review" chip (devices with changes waiting) and a "N to review" badge per device; the device page opens on "What soc-lens remembers".
- **Overview:** the "Agent findings" card is now **"Agent today"**: reviews today, looks resolved, memory to review, open incidents (alerts come with batch 5).
- **Migration 0004** (agreed 12/10): deletes the incidents sweeps opened (entry A) with their reviews, every sweep run with its findings and tool calls, the sweeps' waiting action suggestions; drops `sweep_findings`, `device_reviews`, `actions.finding_id`, `agent_runs.summary`; removes "sweeps" from people's pages and the sweep settings from the saved agent setting. Device memory stays. The rollback puts the tables back empty.
- **Trade-off (noted 12/09):** events no rule turns into an incident are no longer read by an agent; new rules (batch 5) and the Events page cover part of that.
