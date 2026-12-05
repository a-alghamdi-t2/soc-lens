"""Laptop memory: facts about a device, written by the agent or an analyst (docs/architecture.md).

- Recent facts expire after `fact_recent_days`; lasting facts stay until removed.
- The agent can add recent facts and change or retire unlocked ones, always with a reason and
  source events. Only an analyst makes a fact lasting or locks it.
- Every change writes a new version to device_fact_history: nothing is lost silently.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

import psycopg
from psycopg.rows import dict_row

AGENT = "agent"


class FactError(ValueError):
    """A change that is not allowed (locked, retired, unknown fact)."""


@dataclass(frozen=True)
class Fact:
    id: int
    device_id: str
    kind: str
    text: str
    source_event_ids: list[int]
    added_by: str
    locked: bool
    version: int
    expires_at: datetime | None
    created_at: datetime
    updated_at: datetime


def _history(cur, fact_id: int, reason: str, changed_by: str, now: datetime) -> None:
    cur.execute(
        "INSERT INTO device_fact_history (fact_id, version, kind, text, status, locked, reason, source_event_ids, "
        "changed_by, changed_at) SELECT id, version, kind, text, status, locked, %s, source_event_ids, %s, %s "
        "FROM device_facts WHERE id = %s",
        (reason, changed_by, now, fact_id),
    )


def _get(cur, fact_id: int) -> dict:
    cur.execute("SELECT * FROM device_facts WHERE id = %s FOR UPDATE", (fact_id,))
    row = cur.fetchone()
    if row is None:
        raise FactError(f"fact {fact_id} does not exist")
    return row


def active_facts(conn: psycopg.Connection, source: str, instance: str, device_id: str, now: datetime) -> list[Fact]:
    """Active, not expired facts for a device, oldest first."""
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT id, device_id, kind, text, source_event_ids, added_by, locked, version, expires_at, created_at, "
            "updated_at FROM device_facts WHERE source = %s AND source_instance = %s AND device_id = %s "
            "AND status = 'active' AND (expires_at IS NULL OR expires_at > %s) ORDER BY created_at, id",
            (source, instance, device_id, now),
        )
        return [Fact(**r) for r in cur.fetchall()]


def add_fact(conn, source: str, instance: str, device_id: str, text: str, source_event_ids: list[int],
             added_by: str, recent_days: int, now: datetime, reason: str = "added") -> int:
    if not text.strip():
        raise FactError("a fact needs text")
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "INSERT INTO device_facts (source, source_instance, device_id, kind, text, source_event_ids, added_by, "
            "expires_at, created_at, updated_at) VALUES (%s, %s, %s, 'recent', %s, %s, %s, %s, %s, %s) RETURNING id",
            (source, instance, device_id, text.strip(), list(source_event_ids), added_by,
             now + timedelta(days=recent_days), now, now),
        )
        fact_id = cur.fetchone()["id"]
        _history(cur, fact_id, reason, added_by, now)
    return fact_id


def change_fact(conn, fact_id: int, text: str, reason: str, source_event_ids: list[int], changed_by: str,
                recent_days: int, now: datetime) -> None:
    """New text and sources; a recent fact's expiry starts again. The agent can't change locked facts."""
    if not text.strip() or not reason.strip():
        raise FactError("a change needs text and a reason")
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        row = _get(cur, fact_id)
        if row["status"] != "active":
            raise FactError(f"fact {fact_id} is retired")
        if row["locked"] and changed_by == AGENT:
            raise FactError(f"fact {fact_id} is locked")
        expires = now + timedelta(days=recent_days) if row["kind"] == "recent" else None
        cur.execute(
            "UPDATE device_facts SET text = %s, source_event_ids = %s, version = version + 1, expires_at = %s, "
            "updated_at = %s WHERE id = %s",
            (text.strip(), list(source_event_ids), expires, now, fact_id),
        )
        _history(cur, fact_id, reason, changed_by, now)


def retire_fact(conn, fact_id: int, reason: str, source_event_ids: list[int], changed_by: str, now: datetime) -> None:
    if not reason.strip():
        raise FactError("retiring needs a reason")
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        row = _get(cur, fact_id)
        if row["status"] != "active":
            raise FactError(f"fact {fact_id} is already retired")
        if row["locked"] and changed_by == AGENT:
            raise FactError(f"fact {fact_id} is locked")
        cur.execute(
            "UPDATE device_facts SET status = 'retired', source_event_ids = %s, version = version + 1, updated_at = %s "
            "WHERE id = %s",
            (list(source_event_ids) or row["source_event_ids"], now, fact_id),
        )
        _history(cur, fact_id, reason, changed_by, now)


def analyst_update(conn, fact_id: int, analyst: str, reason: str, now: datetime, *,
                   lasting: bool | None = None, locked: bool | None = None, recent_days: int = 30) -> None:
    """Analyst only (the UI): make a fact lasting or recent again, lock or unlock it."""
    if analyst == AGENT:
        raise FactError("only an analyst can make a fact lasting or lock it")
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        row = _get(cur, fact_id)
        kind = row["kind"] if lasting is None else ("lasting" if lasting else "recent")
        cur.execute(
            "UPDATE device_facts SET kind = %s, locked = %s, expires_at = %s, version = version + 1, updated_at = %s "
            "WHERE id = %s",
            (kind, row["locked"] if locked is None else locked,
             None if kind == "lasting" else (row["expires_at"] or now + timedelta(days=recent_days)), now, fact_id),
        )
        _history(cur, fact_id, reason, analyst, now)


# ---------- the agent's proposals (when its memory changes need approval) ----------

def waiting_proposals(conn, source: str, instance: str, device_id: str) -> list[dict]:
    """The agent's memory changes for a device that wait for a person, oldest first, with the fact they change."""
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT p.id, p.run_id, p.action, p.fact_id, p.text, p.reason, p.source_event_ids, p.created_at, "
            "f.text AS fact_text FROM fact_proposals p LEFT JOIN device_facts f ON f.id = p.fact_id "
            "WHERE p.source = %s AND p.source_instance = %s AND p.device_id = %s AND p.status = 'waiting' "
            "ORDER BY p.id", (source, instance, device_id))
        return cur.fetchall()


def decide_proposal(conn, proposal_id: int, approve: bool, by: str, now: datetime, recent_days: int,
                    note: str | None = None, text: str | None = None) -> dict:
    """Approve (the change is made, in the agent's name, noting who approved it) or reject one proposal.
    `text`: the approver's corrected wording for an add or a change (the agent's wording stays in the proposal).
    Raises FactError if it was already decided or can't be made any more (e.g. the fact was locked since)."""
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT * FROM fact_proposals WHERE id = %s FOR UPDATE", (proposal_id,))
        p = cur.fetchone()
        if p is None:
            raise FactError(f"proposal {proposal_id} does not exist")
        if p["status"] != "waiting":
            raise FactError(f"proposal {proposal_id} was already {p['status']}")
        if approve:
            edited = text is not None and text.strip() and text.strip() != (p["text"] or "")
            reason = f"{p['reason']} (agent run {p['run_id']}, approved by {by}{', with edited wording' if edited else ''})"
            wording = text.strip() if edited else (p["text"] or "")
            if p["action"] == "add":
                add_fact(conn, p["source"], p["source_instance"], p["device_id"], wording,
                         p["source_event_ids"], AGENT, recent_days, now, reason)
            elif p["action"] == "change":
                change_fact(conn, p["fact_id"], wording, reason, p["source_event_ids"], AGENT, recent_days, now)
            else:
                retire_fact(conn, p["fact_id"], reason, p["source_event_ids"], AGENT, now)
        cur.execute("UPDATE fact_proposals SET status = %s, decided_by = %s, decided_at = %s, decision_note = %s "
                    "WHERE id = %s", ("approved" if approve else "rejected", by, now, (note or "").strip() or None,
                                      proposal_id))
        return {**p, "status": "approved" if approve else "rejected"}


def is_repeat(conn, source: str, instance: str, device_id: str, action: str, fact_id: int | None, text: str | None) -> bool:
    """The agent isn't told about approval, so it may suggest the same change again. A suggestion 100% identical
    (same device, kind of change, fact and exact text) to one waiting or rejected before is skipped."""
    return conn.execute(
        "SELECT 1 FROM fact_proposals WHERE source = %s AND source_instance = %s AND device_id = %s AND action = %s "
        "AND fact_id IS NOT DISTINCT FROM %s AND text IS NOT DISTINCT FROM %s AND status IN ('waiting', 'rejected') "
        "LIMIT 1", (source, instance, device_id, action, fact_id, text)).fetchone() is not None
