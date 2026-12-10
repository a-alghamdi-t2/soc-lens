"""Device checks on the lab devices (tests/fixtures/kaspersky/lab_devices.json)."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from source_kaspersky.health import (
    HealthSettings,
    default_settings,
    equal_weights,
    evaluate,
    load_settings,
    save_settings,
)
from source_kaspersky.parse import parse_device

FIXTURES = Path(__file__).parent.parent / "fixtures" / "kaspersky"
NOW = datetime(2026, 11, 25, 15, 0, tzinfo=timezone.utc)  # shortly after the lab's full scan


def devices(when):
    data = json.loads((FIXTURES / "lab_devices.json").read_text(encoding="utf-8"))
    return {d.device_name: d for d in (parse_device(r, source_instance="lab", refreshed_at=NOW) for r in data[when])}


def failed_ids(h):
    return [r.id for r in h.failed]


def test_defaults_eight_checks_equal_shares():
    s = default_settings()
    on = {k: c for k, c in s.checks.items() if c.enabled}
    assert len(on) == 8 and all(c.weight == 12.5 for c in on.values())
    assert {k for k, c in s.checks.items() if c.critical} == {"antivirus_installed", "protection_running"}
    assert not s.checks["agent_responding_when_visible"].enabled and not s.checks["version_approved"].enabled


def test_lab_pc01_after_kes_and_full_scan_is_healthy():
    h = evaluate(devices("after_scan")["LAB-PC01"], default_settings(), NOW)
    assert (h.score, h.critical, failed_ids(h)) == (100, False, [])


def test_ksc_srv_without_antivirus_is_critical_at_50():
    h = evaluate(devices("after_scan")["KSC-SRV"], default_settings(), NOW)
    assert h.score == 50 and h.critical
    assert failed_ids(h) == ["antivirus_installed", "protection_running", "databases_up_to_date", "recent_full_scan"]
    reasons = {r.id: r.reason for r in h.failed}
    assert reasons["antivirus_installed"] == "Kaspersky app not installed"  # status_bits 13: no 16
    assert reasons["databases_up_to_date"] == "No antivirus databases"  # missing data = fail = 0
    assert reasons["recent_full_scan"] == "Never fully scanned"


def test_lab_pc01_before_kes():
    h = evaluate(devices("before_kes")["LAB-PC01"], default_settings(), NOW)
    assert h.critical and "antivirus_installed" in failed_ids(h)


def test_thresholds_are_their_own_settings():
    pc = devices("after_scan")["LAB-PC01"]
    later = NOW + timedelta(days=10)
    h = evaluate(pc, default_settings(), later)
    assert failed_ids(h) == ["databases_up_to_date", "recent_full_scan", "agent_in_contact"]
    assert h.score == 62.5 and not h.critical  # failed checks are not marked critical
    s = default_settings()
    s.checks["databases_up_to_date"].params["bases_max_age_days"] = 30
    assert "databases_up_to_date" not in failed_ids(evaluate(pc, s, later))


def test_turning_a_check_off_needs_weights_that_add_up_to_100():
    checks = default_settings().checks
    checks["no_restart_pending"] = checks["no_restart_pending"].model_copy(update={"enabled": False})
    with pytest.raises(ValidationError, match="add up to 100"):
        HealthSettings(checks=checks)  # 7 x 12.5 = 87.5
    s = equal_weights(checks)  # "reset to equal"
    weights = [c.weight for c in s.checks.values() if c.enabled]
    assert len(weights) == 7 and abs(sum(weights) - 100) < 0.001 and weights[0] == 14.29


def test_custom_percentages_and_critical_mark():
    checks = default_settings().checks
    custom = {"antivirus_installed": 40, "protection_running": 30, "databases_up_to_date": 10, "recent_full_scan": 5,
              "agent_in_contact": 5, "no_threats_left": 5, "in_managed_group": 3, "no_restart_pending": 2}
    for k, w in custom.items():
        checks[k] = checks[k].model_copy(update={"weight": w})
    s = HealthSettings(checks=checks)
    h = evaluate(devices("after_scan")["KSC-SRV"], s, NOW)
    assert h.score == 15 and h.critical  # passes only agent, threats, group, restart: 5 + 5 + 3 + 2
    checks["no_restart_pending"] = checks["no_restart_pending"].model_copy(update={"weight": 1})
    with pytest.raises(ValidationError, match="now 99"):
        HealthSettings(checks=checks)


def test_settings_saved_with_history(conn):
    assert load_settings(conn) == default_settings()  # nothing saved yet
    checks = default_settings().checks
    checks["no_restart_pending"] = checks["no_restart_pending"].model_copy(update={"enabled": False})
    save_settings(conn, equal_weights(checks), changed_by="test")
    assert not load_settings(conn).checks["no_restart_pending"].enabled
    old, new, by = conn.execute("SELECT old_value, new_value, changed_by FROM settings_changes").fetchone()
    assert old is None and new["checks"]["no_restart_pending"]["enabled"] is False and by == "test"


def test_network_agent_is_its_own_check():
    checks = default_settings().checks
    assert not checks["agent_installed"].enabled  # off by default, so saved weights stay as they are
    checks["agent_installed"] = checks["agent_installed"].model_copy(update={"enabled": True})
    s = equal_weights(checks)
    srv = devices("after_scan")["KSC-SRV"]  # status_bits 13 = bits 0, 2, 3: agent yes, Kaspersky app no
    results = {r.id: (r.passed, r.reason) for r in evaluate(srv, s, NOW).results}
    assert results["agent_installed"] == (True, "Network Agent installed")
    assert results["antivirus_installed"] == (False, "Kaspersky app not installed")
    bare = srv.model_copy(update={"status_bits": 1})  # visible, but only found by a network scan
    results = {r.id: r.reason for r in evaluate(bare, s, NOW).failed}
    assert results["agent_installed"] == "Network Agent not installed"


def test_a_check_added_later_loads_as_off(conn):
    from soc_core.app_settings import set_setting
    saved = default_settings().model_dump()
    del saved["checks"]["agent_installed"]  # a setting saved before the check existed
    set_setting(conn, "health_checks", saved, "test")
    loaded = load_settings(conn)
    assert not loaded.checks["agent_installed"].enabled and loaded.checks["agent_installed"].weight == 0
    assert list(loaded.checks)[-1] == "version_approved"  # still in the fixed order
