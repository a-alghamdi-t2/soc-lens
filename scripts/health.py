"""Show each device's health score and failed checks (read only).

Run from the soc-lens folder:
  python scripts\\health.py
Uses the saved `health_checks` setting, or the defaults (8 checks, 12.5% each).
"""

from soc_core.console import utf8_output
from soc_core.db import connect
from soc_core.settings import get_settings
from source_kaspersky.store import load_devices
from source_kaspersky.health import evaluate, load_settings
from source_kaspersky.schema import utc_now
from source_kaspersky.settings import get_kaspersky_settings


def main():
    utf8_output()
    instance = get_kaspersky_settings().instance
    now = utc_now()
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        settings = load_settings(conn)
        devices = load_devices(conn, instance)
    on = [(k, c) for k, c in settings.checks.items() if c.enabled]
    print(f"Checks on: {len(on)} (" + ", ".join(f"{k} {c.weight:g}%{' critical' if c.critical else ''}" for k, c in on) + ")")
    for d in devices:
        h = evaluate(d, settings, now)
        print(f"\n{h.device_name}: {h.score:g}%{'  CRITICAL' if h.critical else ''}")
        for r in h.results:
            print(f"  {'pass' if r.passed else 'FAIL'}  {r.label} ({r.weight:g}%): {r.reason}")


if __name__ == "__main__":
    main()
