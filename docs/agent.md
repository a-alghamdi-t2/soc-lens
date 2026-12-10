# Agent notes

Short notes from running the investigation agent live (Groq, `openai/gpt-oss-120b`, lab instance `lab2`).

## 11/30 runs (reasoning high, output limit 16,384)

| Run | Expected | Got | Notes |
|---|---|---|---|
| #22 EICAR, removed | 1–2 | 3, action none | Fair on its own scale; link to #23 (same file) is real |
| #21 update failure | 2 | 3, check_with_it | Judged by today's device state (LAB-PC01 off since the checkpoint) |
| KSC-SRV sweep | no findings | no findings | Correct |

First automatic queue (`--agent`, 11/30): all six `lab2` incidents got 3. Fair: #19 (KSC-SRV has no antivirus), #22/#23 (EICAR removed, action none). Misled by LAB-PC01 being off since the checkpoint: #20, #21 ("protection unknown, databases old" read as broken protection). #18 (licence) borderline.

About 3,200–5,500 tokens in and 2,900–3,900 out per run. No tool calls in any run.

## Open issues (to decide)

1. **Header shows the device state now.** Old incidents got judged by today's state. **Done 11/30:** the header still shows the current state, labelled "as KSC knows it now" with its time; a device past the "Network Agent in contact" limit gets a NOT REPORTING line (its values are from its last contact); the task line gives the incident's own dates; the instructions say old databases or unknown protection on a device that isn't reporting are not proof of a problem.
2. **A memory fact every run, none useful** (Kaspersky's normal behaviour, a restated incident, a stale one-off). Options: (a) stronger wording, (b) code check: source events from at least two different days, (c) the agent only proposes facts and an analyst accepts them, (d) switch agent facts off for now. Suggested: (c).
3. **Impossible link:** #21 said it "may be causing" #20, which happened a day earlier. Possible line: "a cause must come before its effect".
4. **No tool calls.** Not forced (decided); fixing 1 removes the main reason #21 went wrong.
5. Run 7 is missing from the outputs: check whether it failed.

## Re-run after the header change (#20, #21)

Both still 3. It now says the device isn't reporting, but misses that both problems were fixed later (KES installed after #20; the next update succeeded after #21), still links #21 to #20 for "both involve protection status", and #20's summary had a garbled sentence. No tool calls.

**The gap: "was it fixed later?"** The evidence comes after the incident's events, and the agent never looks (`get_events`). Options:
- **A. Give it the "after" evidence directly (suggested):** an incident review also includes the device's events in a short window after the incident (e.g. the next 24 hours or the next 20 events), marked "context: what happened afterwards". General, not lab-fitted; adds some tokens.
- **B. Stronger wording about tools:** cheap, but close to forcing; wording hasn't moved the model so far.
- **C. Leave it** and measure with 4f.

Re-check the link rule after A.

## Chat agent (first try, 11/30)

Good: picked the right tool each time, answered "EICAR on other devices?" correctly (one device, 6 events), small talk without tools.

Problems: (1) inconsistent event IDs in a long answer (the same IDs listed for different events; at least some made up), the worst one; (2) said "all 12 events in the system are Critical" after searching only Critical ones; (3) called an 11/23 condition the most dangerous without checking it was fixed later; (4) overreach ("no protection for devices that rely on the server") and an invented label ("High" for agent severity 3).

Planned fixes (agreed, to do together with the dataset):
- **A. Citation check in code:** cite IDs in a fixed form ("event 2638", "#22"); code checks each cited ID appeared in that question's tool results; one repair try with the bad IDs.
- **B. Two general lines:** say what was searched ("12 Critical events", not "all events"); for an old condition, check the dates and whether it was resolved later before calling it current.
- **C. The same severity scale meanings** as the investigation agent, so no invented names.

## First sweep findings (11/30, run 28)

- **#24, KSN turned off on LAB-PC01** (event type 000007e5): a fair finding, severity 2, check with IT.
- **#25, our own task copy deleted** (KSC audit "Task 'soc-lens action #1 update_databases' has been deleted by …"): a false alarm. The agent didn't know the task was soc-lens's own cleanup. Options: (a) mark such events (`"soc_lens_action": N`, recognised by our copy names and the `actions` table) and say in the instructions they aren't findings on their own; suggested, since a failed action stays visible; (b) leave them out of sweeps like our own logins.

## Sweep run 32: good news dressed up as findings (11/30)

Findings 3 and 4 (same run) were good news: "update installed" (link: resolves #21) and "security application confirmed installed" (link: #20 no longer true). With no other way to say it, the agent made them severity-2 findings; finding 3 opened #26, an incident about a successful update. Finding 4 cited only event 6438, already taken by #26, so it got no incident, silently.

Later:
- **A way to say "this looks resolved":** sweep answers and incident reviews get a `resolves` list (incident, reason, events). Good news is never a finding. Code closes nothing; the UI shows "the agent thinks #21 is resolved" and an analyst confirms and closes.
- **No silent skip:** a finding whose events were all taken by another finding's incident points to that incident, with a note why.
- **Optional:** when the sweep opens an incident, also write a `verdicts` row copied from the finding (no extra Groq call), so every incident's latest judgement is in one place for the UI.

## Small fixes noted (later)

- **Chat `get_incident`** says "Not reviewed by the agent yet" for incidents the sweep found; it should say they were found by the sweep (run N) and the finding is the review.
- **Collector:** after we delete a task copy, KSC strips the device from its events ("detached"); the overlap re-read then warns "KSC's numbering may have restarted" (seen 11/30 for events 497, 506, 515). Recognise this case (same number and time, device now missing) and log a calm note; a real restart still warns.

## Plan: fix the logic once, with the dataset

Collect all the open fixes (the investigation agent's issues above, option A "after" evidence, the chat's A–C, the own-action events, "resolves", the silent skip, and the small fixes), build the dataset of test cases (4f) first, then make the changes once and measure them against it.

## 4f: fixed test cases (later)

A fixed set of lab cases with expected answers, re-run after every change to the instructions or context, so changes are measured instead of judged from single runs. Expected answers: the table in architecture.md ("Judging it on the lab").

## Agent work, step 1 (12/02): shared groundwork

- **Our own tasks are labelled.** Any event about a task soc-lens started in KSC (its copies are named "soc-lens action #N ...") gets `"from_soc_lens": "action #N (full scan)"` in what both agents see, including KSC's notes about creating, running or deleting the task. Recognised only for an action that exists and had started by then. The instructions say these events are not suspicious in themselves; their outcome still counts. Fixes false alarms like #25.
- **Event field guide.** One text (`source_kaspersky/field_guide.py`) explains our JSON keys and Kaspersky's detail labels ("Result description", "Application name", "Reason", "Threat level", "User (Initiator)", "Database release date"...), shared by the investigation agent and the chat. General only; a test checks no lab details are in it.


## Agent work, step 2 (12/02): the investigation agent

Agreed with the user point by point before building.

- **Instructions (exact wording agreed):**
  - Incident reviews: "Before you answer, find out what happened on this device after the incident's last event. Later events can show that the problem was fixed, or that it continued or spread. Your tools can look this up. If nothing is known after the incident, say so." No tool is named, and there is no extra line in the task.
  - Both agents: "Causes come before their effects. Never say one thing caused, led to or explains another unless it happened first." (Fixes #21 "causing" #20, a day earlier.)
  - Memory: a fact must be important, would change a future review, and be shown more than once; never a summary, normal Kaspersky or Windows behaviour, or a one-off.
  - Sweeps: good news is not a finding; a problem that went away goes in "resolves" or the summary.
- **"Looks resolved":** both answers have a `resolves` list (incident, reason, events). Code checks: the incident exists, is open and on this device; at least one cited event is later than its start. Saved in `resolve_suggestions`; code never closes anything. The incident page shows "The agent thinks this is resolved" with Close incident (note "Resolved, as the agent found: ...") or Dismiss (change log); lists show "Looks resolved"; the sweep page lists them. Reopening an incident clears an old suggestion.
- **Findings that share events become one incident.** Findings of the same sweep that share at least one event (also through a third finding) make one incident that holds all of them: title from the most serious, agent severity the highest. The group opens an incident when any finding reaches the setting; weaker findings in it still join. A group whose events are all in incidents opened before (Kaspersky or rules) opens nothing; each finding then points there with a note ("Opened no incident: its events are already in incident #N").
- **Every finding is also a review** of its incident (a `verdicts` row, no extra model call), so Ask soc-lens sees sweep-opened incidents as reviewed and lists each finding. The incident page shows an "Agent findings" section.
- **Memory approval:** agent setting `facts_need_approval`, on by default, never mentioned to the agent. The agent's add/change/retire wait in `fact_proposals`. On the sweep page (a Memory card beside the findings: what this sweep suggested, and the device's saved facts) and on the device page (waiting changes and saved facts): Approve, Edit then approve, Reject; saved facts: Edit, Lock, Delete (history kept). All need "Edit device memory". A suggestion 100% identical to one waiting or rejected is skipped. With the setting off, changes go straight in and people can still edit, lock and delete.

## Agent work, step 3 (12/03): the chat agent (Ask soc-lens)

Agreed with the user before building.

- **Instructions:** small talk needs no tools (answer briefly, then offer help; "how are you?" got a refusal before); the agent's severity meanings, always written with the number and whose it is ("agent severity 3 of 4", "Kaspersky: Critical"), never other names; say exactly what was searched; check dates and later events before calling a problem current; causes come before effects; incidents written INC-12, events "event 2638"; read-only, an analyst acts on the Actions or Incidents page.
- **Fresh time:** the instructions (with "Now: ...") are rebuilt for every question, not once per conversation.
- **Citation check (code):** every INC-n and event n in an answer must have come back from the tools in this conversation. If not, the model is asked once to look them up or leave them out; if still wrong, the answer is shown with "Could not be checked against soc-lens data: ...". "#12" in an answer is turned into INC-12 (not "KSC #", "action #", "run #").
- **Links:** INC-n in an answer opens that incident (for people who can open Incidents); the panel closes. Answers also show *italic* text now.
- Both agents are told the current time (the investigation agent in its device section, with ages such as "1.5 days old").

## Actions from KSC templates (12/03)
- The "Recommended action" section no longer names full scan or database update. Agreed wording: *One of: "none", "contact_user", "check_with_it", or the exact name of one of the available actions below. An action becomes a request that an analyst approves before anything runs.* Below it: "Available actions:" with each template the agent may suggest and its "when to use" text (Settings → Actions), or "No actions are available."
- Code checks the answer: any other value is sent back once with the reason. Case and spaces at the ends don't matter; it is saved with KSC's spelling. A template becomes a pending request linked to the finding (and its incident), shown with Approve and Reject on the sweep, the incident and the Actions page.
- "contact_user" and "check_with_it" stay advice only.

## Chat agent test round (12/06)
Tested easy, follow-up, hard, edge and off-topic questions in the lab. Changes agreed:
- `citations.py`: only "incident #12" becomes INC-12. A bare "#1963" stays (it was KSC's error code and became INC-1963).
- Instruction lines: questions about now always get a fresh look at the latest events; no "root cause" without an event showing it, and no invented details ("manually"); never name tools or add 【】 / "Source:" marks; sweeps as RUN-90; off-topic requests (weather, poems, personal life) get one polite sentence; answers as short as the question; plain Markdown, no HTML.
- The answer display shows `<br>` as a line break and drops any 【...】 mark that slips through.
- Not changed, by choice: carrying a device over to a follow-up question, asking which device "the other device" is, internal names (agent_finding, check_with_it), the out-of-date warning.

## Rules for the instructions (decided)

- General, never fitted to the lab: no lab events, devices, dates or test files in them (a test checks this).
- Tools are offered, never forced. Exception decided 12/02: incident reviews must check what happened on the device after the incident's last event (instructions only, general wording).
