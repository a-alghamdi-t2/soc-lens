"""What the event fields mean, for both agents (investigation and chat).

General Kaspersky knowledge only: nothing from a particular lab or company (a test checks this).
Part 1 explains the JSON keys we build for each event; part 2 the labels inside Kaspersky's own
text ("details"), which KES writes as "Label: value" lines.
"""

JSON_KEYS = """Event fields (one JSON object per event):
- "id": our event id, the one to cite. "ids", "count", "first", "last": identical events folded into one line.
- "time": when it happened. "device": which device it is about (in lists across devices).
- "type": KSC's event type code. "name": its name in words.
- "kaspersky_severity": Kaspersky's fixed label for that event type (Info 1, Warning 2, Error 3, Critical 4), not a judgement of this case.
- "product": the Kaspersky program that reported it (KES = the antivirus on the device, Network Agent = the agent that talks to KSC, KSC = the management server).
- "task": the Kaspersky task involved (a scan, an update, an installation...). "threat_name": the detected threat. "object": the file or other object involved. "sha256"/"md5": the file's fingerprints (the same hash means the same file, wherever it appears). "user": the Windows account involved.
- "reported_by": another device (usually the KSC server) sent this event about this device.
- "ip"/"version": shown only when they differed from the device's current values at the time.
- "in_incident": the event already belongs to that incident and is judged in that incident's own review.
- "from_soc_lens": the event comes from a task soc-lens itself started in KSC after a person approved it (a scan, a database update or any other soc-lens task), including KSC's own notes about creating, running or deleting that task. Such events are not suspicious in themselves; their outcome still counts (what a scan found, a task that failed).
- "details": Kaspersky's own text split into fields (labels below). "text": Kaspersky's text as it is."""

DETAIL_LABELS = """Labels inside "details" (Kaspersky's wording):
- Same as a field above: "Event type" = "name", "Name" = "threat_name" (the threat), "Task name" = "task", "Object" = "object", "SHA256"/"MD5" = "sha256"/"md5", "User" = "user", followed by its role: "(Initiator)" = the account whose action led to it, "(Active user)" = whoever was signed in at the time.
- "Result description": what Kaspersky did or found for the object (Detected, Deleted, Quarantined, Disinfected, Blocked, Not processed, Backup copy created, Error...). Judge an object by its last result: a later Deleted or Quarantined means it was handled.
- "Type": the kind of threat (virus, trojan, adware, a legitimate tool that can be misused...).
- "Application name", "Application path", "Process ID": the program that was running and touched or opened the object. It is not the detector and not necessarily malicious (often a browser, an archiver, a script host or Windows itself).
- "Path to object" with "Object name": the file or other object involved, in two parts. "Object type": what kind of object (file, web page, process, registry key...).
- "Reason": why Kaspersky decided something, or why an action could not be done (for example "Disinfection impossible", which usually leads to deletion or quarantine).
- "Threat level" and "Precision": how certain the detection is (an exact match is more certain than a heuristic one).
- "Component": the Kaspersky part that acted (File Threat Protection, Web Threat Protection, Malware Scan, Behavior Detection...).
- "Database release date" or "Release date": the date of the antivirus databases in use; an old date means outdated protection.
- "Error": the error Kaspersky reported."""

FIELD_GUIDE = JSON_KEYS + "\n\n" + DETAIL_LABELS


def own_action_sql(alias: str) -> str:
    """SQL for the "from_soc_lens" mark: the soc-lens action whose KSC task this event is about.
    Recognised by our task copies' names ("soc-lens action #N ...", see actions.task_name) in the event's
    task name or text, and only for an action that really exists and had started by then."""
    t = alias
    return (
        "(SELECT jsonb_build_object('id', a.id, 'template', a.template_name) FROM actions a "
        f"WHERE a.source = {t}.source AND a.source_instance = {t}.source_instance AND a.started_at IS NOT NULL "
        f"AND COALESCE({t}.occurred_at, {t}.registered_at, {t}.collected_at) >= a.started_at - interval '10 minutes' "
        f"AND ({t}.task_name LIKE 'soc-lens action #' || a.id || ' %%' "
        f"     OR {t}.description LIKE '%%soc-lens action #' || a.id || ' %%') "
        "ORDER BY a.id DESC LIMIT 1) AS soc_lens_action"
    )
