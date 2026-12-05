"""The parser against real lab data (tests/fixtures/kaspersky, saved by scripts/ksc_probe.py)."""

import json
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path

import pytest

from source_kaspersky.schema import SubjectMatch
from source_kaspersky.parse import (
    device_ids_by_name,
    ip_from_number,
    parse_device,
    parse_event,
    to_utc,
)

FIXTURES = Path(__file__).parent.parent / "fixtures" / "kaspersky"
NOW = datetime(2026, 11, 26, 6, 0, tzinfo=timezone.utc)
LAB_PC01 = "1a41bdf4-4735-48a1-b8f4-eca8ec3f6d2c"
KSC_SRV = "7202dc19-842b-482c-8c8c-ad52f7f91475"


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def devices():
    data = load("lab_devices.json")
    return {
        when: [parse_device(r, source_instance="lab", refreshed_at=NOW) for r in data[when]]
        for when in ("before_kes", "after_scan")
    }


@pytest.fixture(scope="module")
def events(devices):
    lookup = device_ids_by_name(devices["after_scan"])
    records = load("lab_events.json")["events"]
    return {
        r["event_db_id"]: parse_event(r, source_instance="lab", collected_at=NOW, device_ids_by_name=lookup)
        for r in records
    }


def test_every_lab_event_parses(events):
    assert len(events) == 325


def test_ip_read_left_to_right():
    assert ip_from_number(168430100) == IPv4Address("10.10.10.20")
    assert ip_from_number(2130706433) == IPv4Address("127.0.0.1")


def test_naive_times_are_utc():
    assert to_utc(datetime(2026, 11, 25, 13, 59, 15)) == datetime(2026, 11, 25, 13, 59, 15, tzinfo=timezone.utc)
    assert to_utc("") is None


def test_device_after_kes_and_full_scan(devices):
    pc = next(d for d in devices["after_scan"] if d.device_id == LAB_PC01)
    assert pc.device_name == "LAB-PC01"
    assert pc.ip == IPv4Address("10.10.10.20")
    assert pc.status_bits == 29 and pc.protection_installed and pc.agent_alive
    assert pc.status_id == 0 and pc.status_mask == 0
    assert pc.protection_state == 4
    assert pc.protection_version == "14.2.0.536"
    assert pc.bases_time == datetime(2026, 11, 25, 7, 42, tzinfo=timezone.utc)
    assert pc.last_full_scan == datetime(2026, 11, 25, 13, 59, 15, tzinfo=timezone.utc)
    assert pc.virus_count == 2


def test_missing_fields_are_none(devices):
    pc = next(d for d in devices["before_kes"] if d.device_id == LAB_PC01)
    assert pc.status_bits == 13 and not pc.protection_installed
    assert pc.bases_time is None and pc.last_full_scan is None
    assert pc.protection_version is None  # KSC sent ""
    assert pc.status_mask == 32  # antivirus not installed


def test_threat_event_eicar(events):
    e = events[249]  # GNRL_EV_VIRUS_FOUND, manual scan
    assert e.event_type == "GNRL_EV_VIRUS_FOUND"
    assert e.sha256 == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    assert e.md5 == "44d88612fea8a8f36de82e1278abb02f"
    assert e.object_name == r"C:\Users\labuser\Desktop\eicar.com"
    assert e.threat_name == "EICAR-Test-File"
    assert e.user_name == r"LAB-PC01\labuser"
    assert e.detection_type == 60
    assert e.subject_device_id == LAB_PC01 and e.subject_match is SubjectMatch.REPORTER


def test_threat_fields_only_on_threat_events(events):
    e = events[314]  # audit: task started; param_1 is the task path, not a hash
    assert e.sha256 is None and e.object_name is None and e.user_name is None


def test_backup_event_hash_and_object_from_text(events):
    e = events[295]  # 00000134 after real-time detection; text has "Name:" twice (process, threat)
    assert e.sha256 == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    assert e.md5 == "44d88612fea8a8f36de82e1278abb02f"
    assert e.object_name == r"C:\Users\labuser\Desktop\eicar.com"
    assert e.threat_name is None  # ambiguous in the text: not read


def test_kes_own_event_has_hex_type_and_no_type_id(events):
    backup = [e for e in events.values() if e.event_type == "00000134"]
    assert backup and all(e.event_type_id is None for e in backup)


def test_description_is_trimmed(events):
    assert events[299].description == "Task has started."


def test_task_event(events):
    e = events[316]
    assert (e.task_id, e.task_state, e.description) == ("102", 4, "No available updates")


def test_server_event_about_another_device(events):
    moved = events[81]  # KLSRV_HOST_MOVED_WITH_RULE_EX, sent by KSC-SRV about LAB-PC01
    assert moved.reporter_device_id == KSC_SRV
    assert (moved.subject_device_id, moved.subject_device_name, moved.subject_match) == (
        LAB_PC01, "LAB-PC01", SubjectMatch.MATCHED)
    status = events[84]  # KLSRV_HOST_STATUS_CRITICAL, text names LAB-PC01
    assert status.subject_device_id == LAB_PC01 and status.subject_match is SubjectMatch.MATCHED


def test_event_detached_by_task_deletion():
    """Event 454 one minute after task 110 was deleted: no hostname, name kept (lab, 11/26)."""
    record = {"event_db_id": 454, "event_type": "KLPRCI_TaskState", "hostdn": "LAB-PC01",
              "KLEVP_EVENT_GROUP_TASK_ID": "110", "task_new_state": 4, "rise_time": "2026-11-26T11:12:13+00:00"}
    e = parse_event(record, source_instance="lab", collected_at=NOW, device_ids_by_name={"LAB-PC01": [LAB_PC01]})
    assert e.reporter_device_id is None and e.reporter_device_name == "LAB-PC01"
    assert (e.subject_device_id, e.subject_match) == (LAB_PC01, SubjectMatch.MATCHED)
    two = parse_event(record, source_instance="lab", collected_at=NOW, device_ids_by_name={"LAB-PC01": ["a", "b"]})
    assert two.subject_device_id is None and two.subject_match is SubjectMatch.SEVERAL


def test_subject_never_guessed():
    record = {"event_db_id": 1, "event_type": "KLSRV_HOST_MOVED_WITH_RULE_EX", "hostname": KSC_SRV,
              "GNRL_EA_PARAM_1": "PC-X"}
    none = parse_event(record, source_instance="lab", collected_at=NOW, device_ids_by_name={})
    assert (none.subject_device_id, none.subject_device_name, none.subject_match) == (None, "PC-X", SubjectMatch.NO_MATCH)
    two = parse_event(record, source_instance="lab", collected_at=NOW, device_ids_by_name={"PC-X": ["a", "b"]})
    assert two.subject_device_id is None and two.subject_match is SubjectMatch.SEVERAL
    record = {"event_db_id": 2, "event_type": "KLSRV_HOST_STATUS_CRITICAL", "GNRL_EA_DESCRIPTION": "translated text"}
    unknown = parse_event(record, source_instance="lab", collected_at=NOW, device_ids_by_name={})
    assert unknown.subject_match is SubjectMatch.UNKNOWN


def test_raw_keeps_everything(events):
    assert events[249].raw["GNRL_EA_PARAM_9"].startswith('{"engine"')
