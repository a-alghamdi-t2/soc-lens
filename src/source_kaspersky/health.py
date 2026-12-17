"""Device checks: one health score per device, from its KSC device data (step 3).

Each check is pass or fail. Missing data is a fail (0 for that check), with the reason shown.
Each check has, on the settings page (stored as the `health_checks` setting):
- enabled:  on/off
- weight:   its percentage; the weights of the enabled checks must add up to exactly 100
- critical: if it fails, the device is Critical whatever its score
- its own thresholds (e.g. bases_max_age_days)
Default: 8 checks on, 12.5% each; checks 1 and 2 critical; the others off. A check added later is
added to a saved setting as off (weight 0), so saved weights still add up.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from source_kaspersky.schema import Device

SETTING_KEY = "health_checks"

AGENT_INSTALLED_BIT = 4  # status_bits bit 2 (KLHST_WKS_STATUS): Network Agent installed (KSC Open API docs)
PROTECTION_INSTALLED_BIT = 16  # status_bits bit 4 (KLHST_WKS_STATUS): real-time protection installed
RUNNING_STATES = {4, 5, 6, 7, 8}  # protection_state (KLHST_WKS_RTP_STATE): Running, in its modes


@dataclass(frozen=True)
class Outcome:
    passed: bool
    reason: str


def _age(value: datetime | None, now: datetime) -> timedelta | None:
    return None if value is None else now - value


def _days(td: timedelta) -> str:
    d = td.total_seconds() / 86400
    return f"{d:.1f} days" if d < 10 else f"{d:.0f} days"


# ---------- the checks ----------

def check_antivirus_installed(d: Device, p: dict, now: datetime) -> Outcome:
    """The Kaspersky app (with real-time protection) is installed. Network Agent is its own check (12/10)."""
    if d.status_bits is None:
        return Outcome(False, "No status from KSC")
    if d.status_bits & PROTECTION_INSTALLED_BIT:
        return Outcome(True, "Kaspersky app installed")
    return Outcome(False, "Kaspersky app not installed")


def check_agent_installed(d: Device, p: dict, now: datetime) -> Outcome:
    """Network Agent, the program that lets KSC talk to the device, is installed (12/10)."""
    if d.status_bits is None:
        return Outcome(False, "No status from KSC")
    if d.status_bits & AGENT_INSTALLED_BIT:
        return Outcome(True, "Network Agent installed")
    return Outcome(False, "Network Agent not installed")


def check_protection_running(d: Device, p: dict, now: datetime) -> Outcome:
    names = {0: "Unknown", 1: "Stopped", 2: "Suspended", 3: "Starting", 9: "Failure"}
    if d.protection_state is None:
        return Outcome(False, "No protection state from KSC")
    if d.protection_state in RUNNING_STATES:
        return Outcome(True, "Real-time protection running")
    return Outcome(False, f"Real-time protection: {names.get(d.protection_state, d.protection_state)}")


def check_databases_up_to_date(d: Device, p: dict, now: datetime) -> Outcome:
    age = _age(d.bases_time, now)
    if age is None:
        return Outcome(False, "No antivirus databases")
    limit = p["bases_max_age_days"]
    ok = age <= timedelta(days=limit)
    return Outcome(ok, f"Databases {_days(age)} old (limit {limit})")


def check_recent_full_scan(d: Device, p: dict, now: datetime) -> Outcome:
    age = _age(d.last_full_scan, now)
    if age is None:
        return Outcome(False, "Never fully scanned")
    limit = p["full_scan_max_age_days"]
    return Outcome(age <= timedelta(days=limit), f"Last full scan {_days(age)} ago (limit {limit})")


def check_agent_in_contact(d: Device, p: dict, now: datetime) -> Outcome:
    age = _age(d.last_agent_contact, now)
    if age is None:
        return Outcome(False, "Network Agent never contacted KSC")
    limit = p["agent_contact_max_age_days"]
    return Outcome(age <= timedelta(days=limit), f"Network Agent last contact {_days(age)} ago (limit {limit})")


def check_no_threats_left(d: Device, p: dict, now: datetime) -> Outcome:
    if d.uncured_count is None:
        return Outcome(False, "No threat count from KSC")
    if d.uncured_count == 0:
        return Outcome(True, "No threats left on the device")
    return Outcome(False, f"{d.uncured_count} threat(s) Kaspersky could not remove")


def check_in_managed_group(d: Device, p: dict, now: datetime) -> Outcome:
    if d.unassigned is None:
        return Outcome(False, "No group information from KSC")
    if d.unassigned:
        return Outcome(False, "In Unassigned devices (group policies may not apply)")
    return Outcome(True, f"In group {d.group_path or d.group_name or '?'}")


def check_no_restart_pending(d: Device, p: dict, now: datetime) -> Outcome:
    if d.reboot_required is None:
        return Outcome(False, "No restart information from KSC")
    return Outcome(not d.reboot_required, "Restart pending" if d.reboot_required else "No restart pending")


def check_agent_responding_when_visible(d: Device, p: dict, now: datetime) -> Outcome:
    if d.last_visible is None or d.last_agent_contact is None:
        return Outcome(False, "No visibility or contact time from KSC")
    gap = d.last_visible - d.last_agent_contact
    limit = p["max_silent_days"]
    if gap > timedelta(days=limit):
        return Outcome(False, f"Seen on the network, but agent silent for {_days(gap)} (limit {limit})")
    return Outcome(True, "Agent responding")


def check_version_approved(d: Device, p: dict, now: datetime) -> Outcome:
    if not d.protection_version:
        return Outcome(False, "No antivirus version")
    approved = p["approved_versions"]
    if d.protection_version in approved:
        return Outcome(True, f"Version {d.protection_version} approved")
    return Outcome(False, f"Version {d.protection_version} not on the approved list")


@dataclass(frozen=True)
class CheckDef:
    id: str
    label: str
    run: Callable[[Device, dict, datetime], Outcome]
    enabled: bool
    critical: bool
    params: dict[str, Any]


CHECKS: list[CheckDef] = [
    CheckDef("antivirus_installed", "Kaspersky app installed", check_antivirus_installed, True, True, {}),
    CheckDef("protection_running", "Real-time protection running", check_protection_running, True, True, {}),
    CheckDef("databases_up_to_date", "Databases up to date", check_databases_up_to_date, True, False,
             {"bases_max_age_days": 3}),
    CheckDef("recent_full_scan", "Recent full scan", check_recent_full_scan, True, False,
             {"full_scan_max_age_days": 7}),
    CheckDef("agent_in_contact", "Network Agent in contact", check_agent_in_contact, True, False,
             {"agent_contact_max_age_days": 3}),
    CheckDef("no_threats_left", "No threats left on the device", check_no_threats_left, True, False, {}),
    CheckDef("in_managed_group", "In a managed group", check_in_managed_group, True, False, {}),
    CheckDef("no_restart_pending", "No restart pending", check_no_restart_pending, True, False, {}),
    # Off: how last_visible behaves with a broken agent is not confirmed in the lab yet.
    CheckDef("agent_responding_when_visible", "Agent responding while the device is visible",
             check_agent_responding_when_visible, False, False, {"max_silent_days": 1}),
    # Off by default (12/10), so saved weights don't change: turn it on in Settings -> Health checks.
    CheckDef("agent_installed", "Network Agent installed", check_agent_installed, False, False, {}),
    # Off: needs the approved-versions list (settings page).
    CheckDef("version_approved", "Antivirus version approved", check_version_approved, False, False,
             {"approved_versions": []}),
]
BY_ID = {c.id: c for c in CHECKS}


# ---------- settings ----------

class CheckSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    weight: float = Field(ge=0, le=100)  # percent
    critical: bool
    params: dict[str, Any] = {}
    # Shown on the Overview (12/17, at most 8). None = not chosen yet: then the first 8 checks that are on.
    overview: bool | None = None


OVERVIEW_MAX = 8


def overview_ids(settings: "HealthSettings") -> list[str]:
    """The checks the Overview shows, in check order: the ones marked, or the first 8 that are on."""
    on = [k for k, c in settings.checks.items() if c.enabled]
    if any(c.overview is not None for c in settings.checks.values()):
        return [k for k in on if settings.checks[k].overview][:OVERVIEW_MAX]
    return on[:OVERVIEW_MAX]


class HealthSettings(BaseModel):
    """The `health_checks` setting. Saving is refused unless the enabled weights add up to 100."""

    model_config = ConfigDict(extra="forbid")

    checks: dict[str, CheckSettings]

    @model_validator(mode="after")
    def _valid(self):
        # Always in the fixed check order (1 to 10); the database's JSON does not keep order.
        self.checks = {k: self.checks[k] for k in [c.id for c in CHECKS] if k in self.checks} | {
            k: v for k, v in self.checks.items() if k not in BY_ID}
        unknown = set(self.checks) - set(BY_ID)
        if unknown:
            raise ValueError(f"unknown checks: {sorted(unknown)}")
        enabled = [c for c in self.checks.values() if c.enabled]
        if not enabled:
            raise ValueError("at least one check must be on")
        if sum(1 for c in enabled if c.overview) > OVERVIEW_MAX:
            raise ValueError(f"at most {OVERVIEW_MAX} checks can show on the Overview")
        total = sum(c.weight for c in enabled)
        if abs(total - 100) > 0.01:
            raise ValueError(f"the percentages of the checks that are on must add up to 100 (now {total:g})")
        for check_id, c in self.checks.items():
            missing = set(BY_ID[check_id].params) - set(c.params)
            if missing:
                raise ValueError(f"{check_id}: missing thresholds {sorted(missing)}")
        return self


def equal_weights(checks: dict[str, CheckSettings]) -> HealthSettings:
    """'Reset to equal': the enabled checks share 100 equally (the last one takes the rounding rest)."""
    on = [k for k, c in checks.items() if c.enabled]
    share = round(100 / len(on), 2)
    out = {}
    for k, c in checks.items():
        w = 0.0
        if c.enabled:
            w = round(100 - share * (len(on) - 1), 2) if k == on[-1] else share
        out[k] = c.model_copy(update={"weight": w})
    return HealthSettings(checks=out)


def default_settings() -> HealthSettings:
    return equal_weights({
        c.id: CheckSettings(enabled=c.enabled, weight=0, critical=c.critical, params=dict(c.params)) for c in CHECKS
    })


# ---------- evaluation ----------

@dataclass(frozen=True)
class CheckResult:
    id: str
    label: str
    passed: bool
    reason: str
    weight: float
    critical: bool


@dataclass(frozen=True)
class DeviceHealth:
    device_id: str
    device_name: str | None
    score: float  # 0-100: sum of the weights of the passed checks
    critical: bool  # a check marked critical failed
    results: list[CheckResult]  # enabled checks only

    @property
    def failed(self) -> list[CheckResult]:
        return [r for r in self.results if not r.passed]


def evaluate(device: Device, settings: HealthSettings, now: datetime) -> DeviceHealth:
    results = []
    for check in CHECKS:
        s = settings.checks.get(check.id)
        if s is None or not s.enabled:
            continue
        outcome = check.run(device, s.params, now)
        results.append(CheckResult(check.id, check.label, outcome.passed, outcome.reason, s.weight, s.critical))
    score = round(sum(r.weight for r in results if r.passed), 1)
    return DeviceHealth(device.device_id, device.device_name, score,
                        any(r.critical and not r.passed for r in results), results)


# ---------- database ----------

def load_settings(conn) -> HealthSettings:
    """The saved `health_checks` setting, or the defaults when nothing was saved yet."""
    from soc_core.app_settings import get_setting

    value = get_setting(conn, SETTING_KEY)
    if value is None:
        return default_settings()
    checks = dict(value.get("checks") or {})
    for c in CHECKS:  # a check added after the setting was saved: shown as off until someone turns it on
        checks.setdefault(c.id, {"enabled": False, "weight": 0, "critical": c.critical, "params": dict(c.params)})
    return HealthSettings.model_validate({**value, "checks": checks})


def save_settings(conn, settings: HealthSettings, changed_by: str) -> None:
    from soc_core.app_settings import set_setting

    set_setting(conn, SETTING_KEY, HealthSettings.model_validate(settings.model_dump()).model_dump(), changed_by)
