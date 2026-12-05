from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from psycopg.rows import dict_row

from soc_core.agent_settings import AgentSettings
from source_kaspersky.agent import incident_prompt, sweep_prompt
from source_kaspersky.agent_context import event_select, render_events
from source_kaspersky.chat import chat_prompt
from source_kaspersky.field_guide import FIELD_GUIDE

SETTINGS = AgentSettings()
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
TZ = ZoneInfo("Asia/Riyadh")


def test_both_agents_get_the_same_field_guide():
    for text in (incident_prompt(SETTINGS), sweep_prompt(SETTINGS), chat_prompt(SETTINGS, NOW)):
        assert FIELD_GUIDE in text
        assert '"from_soc_lens"' in text and '"Application name", "Application path", "Process ID"' in text


def test_chat_prompt_names_nothing_from_the_lab():
    text = chat_prompt(SETTINGS, NOW)
    for lab_detail in ("EICAR", "LAB-PC01", "KSC-SRV", "2026-11-2", "Windows Update", "eicar"):
        assert lab_detail not in text, lab_detail


def _event(conn, n, when, task=None, text=None):
    return conn.execute(
        "INSERT INTO events (source, source_instance, source_event_id, collected_at, occurred_at, subject_device_id, "
        "subject_device_name, subject_match, event_type, event_name, vendor_severity, task_name, description, raw) "
        "VALUES ('kaspersky', 'lab', %s, %s, %s, 'dev-1', 'PC-1', 'reporter', 'KLPRCI_TaskState', 'Completed', 1, %s, %s, '{}') "
        "RETURNING id", (n, when, when, task, text)).fetchone()[0]


def test_events_of_our_own_tasks_are_marked(conn):
    started = NOW - timedelta(hours=1)
    action = conn.execute(
        "INSERT INTO actions (source, source_instance, template_task_id, template_name, device_ids, device_names, reason, "
        "requested_by, status, "
        "started_at) VALUES ('kaspersky', 'lab', '108', 'soc-lens: Full scan', '{dev-1}', '{PC-1}', 'test', 'analyst', 'in_progress', %s) "
        "RETURNING id", (started,)).fetchone()[0]
    ours = _event(conn, 1, started + timedelta(minutes=5), task=f"soc-lens action #{action} (soc-lens: Full scan)")
    deleted = _event(conn, 2, started + timedelta(minutes=50),
                     text=f"Task 'soc-lens action #{action} (soc-lens: Full scan)' has been deleted by admin")
    other = _event(conn, 3, started + timedelta(minutes=6), task="Daily scan")
    fake = _event(conn, 4, started + timedelta(minutes=7), task="soc-lens action #999 (soc-lens: Full scan)")  # no such action
    early = _event(conn, 5, started - timedelta(days=1), task=f"soc-lens action #{action} (soc-lens: Full scan)")  # before it ran
    longer = _event(conn, 6, started + timedelta(minutes=8), task=f"soc-lens action #{action}0 (soc-lens: Full scan)")  # #N0, not #N
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(f"SELECT {event_select()} FROM events ORDER BY id", ())
        rows = {r["id"]: r for r in cur.fetchall()}
    marked = {i for i, r in rows.items() if r["soc_lens_action"]}
    assert marked == {ours, deleted}
    assert rows[ours]["soc_lens_action"] == {"id": action, "template": "soc-lens: Full scan"}
    assert {other, fake, early, longer}.isdisjoint(marked)
    lines = render_events([rows[ours]], TZ)
    assert f'"from_soc_lens": "action #{action} (soc-lens: Full scan)"' in lines[0]
