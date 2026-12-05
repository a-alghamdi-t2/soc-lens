"""Made-up lab data for the web tests (two devices, a week of events, incidents of all three kinds,
sweeps with findings, a review, an action). Times are relative to `now`."""

from datetime import datetime, timedelta

from psycopg.types.json import Jsonb

INSTANCE = "lab-test"
SRV = "11111111-aaaa-bbbb-cccc-000000000001"
PC = "22222222-aaaa-bbbb-cccc-000000000002"


def seed(conn, now: datetime) -> dict:
    h = lambda hours: now - timedelta(hours=hours)  # noqa: E731
    for dev_id, name, bits, rtp, bases, contact in [
        (SRV, "KSC-SRV", 0, 1, h(400), h(0.05)),          # no antivirus: critical
        (PC, "LAB-PC01", 16, 1, h(30), h(0.1)),            # protection stopped
    ]:
        conn.execute(
            "INSERT INTO devices (source, source_instance, device_id, refreshed_at, device_name, group_name, group_path, "
            "ip, last_visible, last_agent_contact, last_info_update, status_bits, protection_state, bases_time, last_update, "
            "last_full_scan, virus_count, uncured_count, agent_version, protection_version, os_name, reboot_required, raw) "
            "VALUES ('kaspersky', %s, %s, %s, %s, 'Managed devices', 'Managed devices', '10.0.0.5', %s, %s, %s, %s, %s, %s, %s, "
            "%s, 0, 0, '15.1.0', '12.6.0', 'Windows 11 Pro', false, '{}')",
            (INSTANCE, dev_id, now, name, contact, contact, contact, bits, rtp, bases, bases, h(500), ))
    ids = []
    for i in range(30):
        dev, dname = (PC, "LAB-PC01") if i % 3 else (SRV, "KSC-SRV")
        sev = 4 if i in (3, 4) else 1
        row = conn.execute(
            "INSERT INTO events (source, source_instance, source_event_id, collected_at, occurred_at, subject_device_id, "
            "subject_device_name, subject_match, event_type, event_name, vendor_severity, description, threat_name, raw) "
            "VALUES ('kaspersky', %s, %s, %s, %s, %s, %s, 'reporter', %s, %s, %s, %s, %s, '{}') RETURNING id",
            (INSTANCE, 1000 + i, h(i * 5), h(i * 5 + 0.1), dev, dname,
             "GNRL_EV_VIRUS_FOUND" if sev == 4 else "KLPRCI_TaskState", "Object detected" if sev == 4 else "Task state changed",
             sev, "Detected: EICAR-Test-File" if sev == 4 else "Task finished", "EICAR-Test-File" if sev == 4 else None)).fetchone()
        ids.append(row[0])

    def incident(entry, rule, title, vsev, asev, dev, dname, events, details=None, status="open", hours=1):
        iid = conn.execute(
            "INSERT INTO incidents (source, source_instance, rule_id, group_key, entry_point, title, vendor_severity, "
            "agent_severity, status, device_ids, device_names, first_seen, last_seen, event_count, details) "
            "VALUES ('kaspersky', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (INSTANCE, rule, f"{rule}:{dev}", entry, title, vsev, asev, status, [dev], [dname], h(hours + 2), h(hours),
             len(events), Jsonb(details or {}))).fetchone()[0]
        for e in events:
            conn.execute("INSERT INTO incident_events VALUES (%s, %s)", (iid, e))
        return iid

    threat = incident("C", "threat", "EICAR-Test-File on LAB-PC01 (removed)", 4, 3, PC, "LAB-PC01", ids[3:5], hours=15)
    rule = incident("B", "update_failed", "Update failed on LAB-PC01", 4, 3, PC, "LAB-PC01", ids[6:8], hours=30)
    closed = incident("B", "update_failed", "Update failed on KSC-SRV", 2, None, SRV, "KSC-SRV", ids[9:10],
                      status="closed", hours=100)

    def run(dev, trigger, summary=None, incident_id=None, hours=1, events=5):
        return conn.execute(
            "INSERT INTO agent_runs (source, source_instance, device_id, trigger, incident_id, event_count, status, summary, "
            "started_at, finished_at) VALUES ('kaspersky', %s, %s, %s, %s, %s, 'ok', %s, %s, %s) RETURNING id",
            (INSTANCE, dev, trigger, incident_id, events, summary, h(hours), h(hours - 0.01))).fetchone()[0]

    sweep = run(PC, "sweep", "Kaspersky Security Network is not accepted on this device.", hours=0.5, events=9)
    quiet = run(SRV, "sweep", "Routine task events only.", hours=0.4, events=3)
    agent = incident("A", "agent_finding", "KSN participation disabled on LAB-PC01", 2, 2, PC, "LAB-PC01", ids[1:2],
                     details={"summary": "Cloud reputation checks are off.", "recommended_action": "check_with_it",
                              "run_id": sweep}, hours=0.5)
    conn.execute("INSERT INTO sweep_findings (run_id, device_id, seq, severity, title, summary, recommended_action, incident_id) "
                 "VALUES (%s, %s, 1, 2, 'KSN participation disabled', 'Cloud reputation checks are off.', 'check_with_it', %s)",
                 (sweep, PC, agent))
    review = run(PC, "incident", incident_id=threat, hours=14)
    conn.execute("INSERT INTO verdicts (run_id, incident_id, device_id, severity, summary, timeline, recommended_action) "
                 "VALUES (%s, %s, %s, 3, 'The test file was found and deleted.', %s, 'soc-lens: Full scan')",
                 (review, threat, PC, Jsonb([{"time": "11:12", "what": "Detected and deleted", "event_ids": ids[3:5]}])))
    for task_id, name in (("108", "soc-lens: Full scan"), ("102", "soc-lens: Update databases"), ("50", "Uninstall application")):
        conn.execute("INSERT INTO action_templates (source, source_instance, task_id, name) VALUES ('kaspersky', %s, %s, %s)",
                     (INSTANCE, task_id, name))
    conn.execute("INSERT INTO actions (source, source_instance, template_task_id, template_name, device_ids, device_names, "
                 "reason, requested_by, incident_id) VALUES ('kaspersky', %s, '108', 'soc-lens: Full scan', %s, %s, "
                 "'Confirm the device is clean', 'agent', %s)", (INSTANCE, [PC], ["LAB-PC01"], threat))
    conn.execute("INSERT INTO device_facts (source, source_instance, device_id, kind, text, added_by) "
                 "VALUES ('kaspersky', %s, %s, 'lasting', 'Lab test machine; EICAR tests are expected.', 'analyst')",
                 (INSTANCE, PC))
    suggestion = conn.execute(
        "INSERT INTO resolve_suggestions (run_id, incident_id, device_id, reason, event_ids) VALUES (%s, %s, %s, "
        "'The next update succeeded.', %s) RETURNING id", (sweep, rule, PC, ids[8:9])).fetchone()[0]
    proposal = conn.execute(
        "INSERT INTO fact_proposals (source, source_instance, device_id, run_id, action, text, reason, source_event_ids) "
        "VALUES ('kaspersky', %s, %s, %s, 'add', 'Updates fail when it is off the office network.', 'Seen twice', %s) "
        "RETURNING id", (INSTANCE, PC, sweep, ids[6:8])).fetchone()[0]
    note = conn.execute(
        "INSERT INTO rule_notifications (source, source_instance, rule_id, group_key, title, vendor_severity, device_ids, "
        "device_names, first_seen, last_seen, event_count) VALUES ('kaspersky', %s, 'update_failed', %s, "
        "'Update failed on LAB-PC01: Update files are corrupted', 4, %s, %s, now() - interval '2 hours', "
        "now() - interval '2 hours', 2) RETURNING id", (INSTANCE, PC, [PC], ["LAB-PC01"])).fetchone()[0]
    for e in ids[10:12]:
        conn.execute("INSERT INTO notification_events (notification_id, event_id) VALUES (%s, %s)", (note, e))
    return {"threat": threat, "rule": rule, "closed": closed, "agent": agent, "sweep": sweep, "quiet": quiet,
            "suggestion": suggestion, "proposal": proposal, "notification": note}
