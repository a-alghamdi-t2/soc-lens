"""Run the collector: once, or in a loop.

  python -m source_kaspersky.collect                     one cycle
  python -m source_kaspersky.collect --every 60          loop: check KSC every 60 s
  python -m source_kaspersky.collect --every 60 --agent  loop, plus the investigation agent (step 4e)
  python -m source_kaspersky.collect --every 60 --agent --actions   also follow actions (step 7, lab KSC only)

The loop touches the database only when there is something to save, so Neon's compute can
scale to zero between saves (Free plan: 100 CU-hours a month, suspends after 5 idle minutes):
- every cycle: ask KSC (not the database) for its newest event number; nothing newer, nothing to do
- devices: refreshed every --devices-every seconds (default 900: the Network Agent syncs every 15 min)
- one KSC login kept for the whole loop (each login is an audit event on KSC)
- the database connection is opened for a cycle that saves, then closed
- with --agent: after a cycle that saved events, the agent reviews new or changed incidents right
  away (agent_loop.py). When reviews are left over (the per-cycle cap, or a retry waiting) it looks
  again every AgentTimer.PENDING_EVERY seconds, never just to look.
- with --actions: follows approved and running actions every cycle while one is active (KSC each
  cycle, the database when something changed), and deletes each finished action's KSC copy once the
  collector has saved the run's last event. With nothing active it looks only when the database is
  awake anyway (saved events, or the device refresh every 15 minutes).

Reads .env: EVENT_SOURCE, DATABASE_URL_POOLED, KASPERSKY_INSTANCE and the KASPERSKY_* settings;
with --agent also GROQ_API_KEY, GROQ_MODEL, GROQ_REASONING_EFFORT, GROQ_MAX_COMPLETION_TOKENS.
Log: logs/collector.log (and the console).
"""

import argparse
import logging
import sys
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from soc_core.console import utf8_output
from soc_core.db import connect
from soc_core.incidents import GroupingSummary, group_new_events
from soc_core.settings import get_settings
from source_kaspersky.actions import actions_step, sync_templates
from source_kaspersky.agent_loop import StepSummary, agent_step
from source_kaspersky.collector import Summary, collect_once
from source_kaspersky.schema import utc_now
from source_kaspersky.store import load_checkpoint
from source_kaspersky.parse import SOURCE
from source_kaspersky.rules import KasperskyRules
from source_kaspersky.settings import get_kaspersky_settings

log = logging.getLogger("soc_lens.collector")


def make_source(event_source: str):
    if event_source == "kaspersky_fake":
        from source_kaspersky.fake import FakeKsc

        return FakeKsc()
    if event_source == "kaspersky_api":
        from source_kaspersky.client import KscClient

        k = get_kaspersky_settings()
        password = k.password.get_secret_value() if k.password else None
        return KscClient(k.api_url, k.cert_path, k.username, password)
    sys.exit(f"Unknown EVENT_SOURCE '{event_source}': use kaspersky_api or kaspersky_fake.")


def setup_logging() -> None:
    Path("logs").mkdir(exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    file = RotatingFileHandler("logs/collector.log", maxBytes=5_000_000, backupCount=5, encoding="utf-8")
    console = logging.StreamHandler()
    for h in (file, console):
        h.setFormatter(fmt)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(file)
    root.addHandler(console)


def report(s: Summary, g: GroupingSummary) -> None:
    log.info("devices refreshed: %s, events read: %s, new saved: %s%s, bookmark: %s; "
             "grouping: %s events checked, %s incidents opened, %s updated, %s notifications opened",
             s.devices, s.events_read, s.events_saved,
             f" (skipped {s.events_skipped} older than the start date)" if s.events_skipped else "", s.last_event_id,
             g.events_checked, len(g.incidents_opened), len(g.incidents_updated), len(g.notifications_opened))


def run_cycle(source, db_url: str, instance: str, refresh_devices: bool) -> tuple[Summary, GroupingSummary]:
    """Collect, then group what was saved (same connection, so Neon wakes once)."""
    with connect(db_url) as conn:
        s = collect_once(source, conn, instance, refresh_devices=refresh_devices, start_today_if_new=True)
        g = group_new_events(conn, KasperskyRules(), SOURCE, instance)
    return s, g


def make_model():
    from soc_core.llm import GroqModel

    core = get_settings()
    if core.groq_api_key is None:
        sys.exit("--agent needs GROQ_API_KEY in .env.")
    return GroqModel(core.groq_api_key.get_secret_value(), core.groq_model, core.groq_reasoning_effort,
                     core.groq_max_completion_tokens)


def run_agent_step(model, db_url: str, instance: str) -> StepSummary:
    with connect(db_url) as conn:
        a = agent_step(conn, model, instance, utc_now())
    log.info("agent: %s incident reviews, %s failed%s", a.incident_runs, a.failed,
             "; work waiting" if a.pending else "")
    return a


class AgentTimer:
    """When the agent should run inside the loop, without waking the database just to look: after a cycle
    that saved events, and while reviews are waiting, every PENDING_EVERY seconds. The first step runs at once
    (incidents left from before a restart)."""

    PENDING_EVERY = 120

    def __init__(self):
        self.last_run = None  # monotonic time; None = never
        self.pending = True

    def decide(self, now: float, saved_new: bool) -> bool:
        due = self.last_run is None or now - self.last_run >= self.PENDING_EVERY
        return saved_new or (self.pending and due)

    def done(self, now: float, pending: bool) -> None:
        self.last_run, self.pending = now, pending


def run_actions_step(source, db_url: str, instance: str, collector_bookmark: int | None) -> bool:
    """Returns True while an action is still active (so the next cycle looks again)."""
    from source_kaspersky.ksc_tasks import KscTasks

    with connect(db_url) as conn:
        s = actions_step(conn, KscTasks(source.server), instance, collector_bookmark, utc_now())
    if s.started or s.finished or s.deleted or s.errors:
        log.info("actions: started %s, finished %s, KSC copies deleted %s%s", s.started or "none",
                 s.finished or "none", s.deleted or "none", f"; errors: {s.errors}" if s.errors else "")
    return s.active


class TemplateWatch:
    """Reads KSC's task list every cycle; writes to the database only when it changed (or the first time),
    so a quiet minute doesn't wake the database."""

    def __init__(self):
        self.last: list[tuple[str, str]] | None = None

    def check(self, source, db_url: str, instance: str) -> bool:
        """True = the list changed and was saved."""
        from source_kaspersky.ksc_tasks import KscTasks

        tasks = sorted(KscTasks(source.server).list_tasks())
        if tasks == self.last:
            return False
        with connect(db_url) as conn:
            failed = sync_templates(conn, instance, tasks, utc_now())
        log.info("action templates: KSC has %s tasks%s", len(tasks),
                 f"; requests failed because their template was deleted: {failed}" if failed else "")
        self.last = tasks
        return True


def loop(event_source: str, db_url: str, instance: str, every: int, devices_every: int, model=None,
         actions: bool = False) -> None:
    log.info("Collector loop started: source %s, instance %s, every %s s, devices every %s s, agent %s, actions %s",
             event_source, instance, every, devices_every, f"on ({model.name})" if model else "off",
             "on" if actions else "off")
    source = None
    last_saved = None  # highest event number we know is saved
    last_devices = 0.0
    timer = None
    actions_active = True  # look once at the start
    templates = TemplateWatch()
    while True:
        started = time.monotonic()
        try:
            if source is None:
                source = make_source(event_source)
                with connect(db_url) as conn:
                    last_saved = load_checkpoint(conn, instance).last_event_id
                log.info("Connected to KSC; bookmark in database: %s", last_saved)
            devices_due = started - last_devices >= devices_every
            newest = source.highest_event_id()
            new_events = newest is not None and (last_saved is None or newest != last_saved)
            saved_new = False
            db_awake = new_events or devices_due
            if new_events or devices_due:
                s, g = run_cycle(source, db_url, instance, refresh_devices=devices_due)
                report(s, g)
                last_saved = s.last_event_id
                saved_new = s.events_saved > 0
                if devices_due:
                    last_devices = started
            if model is not None:
                if timer is None:
                    timer = AgentTimer()
                if timer.decide(started, saved_new):
                    try:  # the agent failing must never stop collecting
                        a = run_agent_step(model, db_url, instance)
                        timer.done(started, a.pending)
                    except Exception:
                        log.exception("Agent step failed; will try again in %s s", AgentTimer.PENDING_EVERY)
                        timer.done(started, True)
            if actions:
                try:  # a template problem must never stop collecting
                    templates.check(source, db_url, instance)
                except Exception:
                    log.exception("Reading KSC's task list failed; will try again next cycle")
            if actions and (actions_active or db_awake):
                try:  # an action problem must never stop collecting
                    actions_active = run_actions_step(source, db_url, instance, last_saved)
                except Exception:
                    log.exception("Actions step failed; will try again next cycle")
                    actions_active = True
        except KeyboardInterrupt:
            raise
        except Exception:
            log.exception("Cycle failed; will reconnect to KSC on the next cycle")
            source = None
        time.sleep(max(1.0, every - (time.monotonic() - started)))


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="soc-lens collector")
    parser.add_argument("--every", type=int, help="loop: seconds between KSC checks (e.g. 60)")
    parser.add_argument("--devices-every", type=int, default=900, help="loop: seconds between device refreshes")
    parser.add_argument("--agent", action="store_true", help="also run the investigation agent (needs GROQ_API_KEY)")
    parser.add_argument("--actions", action="store_true", help="also read the action templates from KSC, and start, follow and clean up actions")
    args = parser.parse_args()

    setup_logging()
    core = get_settings()
    instance = get_kaspersky_settings().instance
    db_url = core.database_url_pooled.get_secret_value()

    model = make_model() if args.agent else None
    if args.actions and (core.event_source != "kaspersky_api" or not args.every):
        sys.exit("--actions needs the real KSC (EVENT_SOURCE=kaspersky_api) and the loop (--every).")
    if args.every:
        try:
            loop(core.event_source, db_url, instance, args.every, args.devices_every, model, args.actions)
        except KeyboardInterrupt:
            log.info("Collector loop stopped.")
        return

    s, g = run_cycle(make_source(core.event_source), db_url, instance, refresh_devices=True)
    print(f"Source {core.event_source}, instance {instance}")
    print(f"Devices refreshed: {s.devices}")
    print(f"Events read: {s.events_read}, new saved: {s.events_saved}, bookmark now: {s.last_event_id}")
    print(f"Grouping: {g.events_checked} events checked, {len(g.incidents_opened)} incidents opened, "
          f"{len(g.incidents_updated)} updated, {len(g.notifications_opened)} notifications opened")
    for w in s.warnings:
        print(f"WARNING: {w}")
    if model is not None:
        a = run_agent_step(model, db_url, instance)
        print(f"Agent: {a.incident_runs} incident reviews, {a.failed} failed")


if __name__ == "__main__":
    main()
