"""The chat agent's fleet tools and one chat turn, on the lab history (no Groq). Needs TEST_DATABASE_URL."""

import json
import os
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from soc_core.agent_settings import AgentSettings
from soc_core.incidents import group_new_events
from soc_core.llm import ChatResponse, ScriptedModel, ToolCall
from source_kaspersky.agent_tools import ToolEnv, run_tool
from source_kaspersky.chat import CHAT_TOOLS, chat_prompt, chat_turn
from source_kaspersky.collector import collect_once
from source_kaspersky.fake import FakeKsc
from source_kaspersky.rules import KasperskyRules

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
NOW = datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
TABLES = ["events", "devices", "incidents", "incident_events", "agent_runs", "verdicts", "sweep_findings",
          "tool_calls", "device_facts", "settings"]


@pytest.fixture()
def env(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    group_new_events(conn, KasperskyRules(), "kaspersky", "lab", now=NOW)
    conn.commit()
    return ToolEnv(conn, "lab", ZoneInfo("Asia/Riyadh"), NOW)


def call(env, name, **args):
    text, ok = run_tool(env, name, args, CHAT_TOOLS)
    assert ok, text
    return text


def counts(conn):
    return [conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABLES]


def test_search_devices(env):
    assert "Devices: 2 found" in call(env, "search_devices")
    critical = call(env, "search_devices", critical_only=True)
    assert "Devices: 1 found" in critical and "KSC-SRV" in critical and "CRITICAL" in critical
    assert "Devices: 1 found" in call(env, "search_devices", name_contains="lab")
    text, ok = run_tool(env, "search_devices", {"failing_check": "colour"}, CHAT_TOOLS)
    assert not ok and "Unknown check 'colour'" in text


def test_search_events_across_devices(env):
    text = call(env, "search_events", text_contains="eicar")
    lines = [json.loads(x) for x in text.split("<events>\n")[1].split("\n</events>")[0].splitlines()]
    assert lines and all(e["device"] == "LAB-PC01" for e in lines)
    assert "Events: 3 found" in call(env, "search_events", event_type="GNRL_EV_VIRUS_FOUND")
    assert "Events: 0 found" in call(env, "search_events", event_type="GNRL_EV_VIRUS_FOUND", device="KSC-SRV")


def test_incidents_list_and_one_in_full(env):
    text = call(env, "list_incidents")
    assert "Incidents: 6 found" in text and "agent severity: not reviewed yet" in text
    assert "Incidents: 3 found" in call(env, "list_incidents", rule="threat")
    assert "Incidents: 0 found" in call(env, "list_incidents", reviewed="yes")
    threat = env.conn.execute("SELECT id FROM incidents WHERE rule_id = 'threat' ORDER BY id LIMIT 1").fetchone()[0]
    full = call(env, "get_incident", incident_id=threat)
    assert f"Incident #{threat}: EICAR-Test-File on LAB-PC01" in full and "Not reviewed by the agent yet." in full
    assert "<events>" in full
    text, ok = run_tool(env, "get_incident", {"incident_id": 999}, CHAT_TOOLS)
    assert not ok and "No incident 999" in text


def test_sweeps_and_health_summary(env):
    assert "Sweeps: 0 found" in call(env, "list_sweeps")
    summary = call(env, "get_health_summary")
    assert "Devices: 2" in summary and "Kaspersky app installed: 1 failing (KSC-SRV)" in summary
    assert "Open incidents: 6 | not reviewed by the agent: 6" in summary


def test_agent_tools_are_there_too(env):
    assert {"get_events", "get_device", "find_related", "get_fleet_stats"} <= set(CHAT_TOOLS)


def test_a_chat_turn_uses_tools_and_writes_nothing(env):
    before = counts(env.conn)
    model = ScriptedModel([
        ChatResponse(None, [ToolCall("c1", "list_incidents", json.dumps({"rule": "threat"}))], 500, 30),
        ChatResponse("There are 3 open threat incidents, all EICAR on LAB-PC01.", prompt_tokens=900, completion_tokens=40),
    ])
    history = []
    reply = chat_turn(env.conn, model, "lab", history, "How many threat incidents are open?", AgentSettings(), NOW)
    assert reply.text.startswith("There are 3") and reply.tool_calls == [("list_incidents", {"rule": "threat"}, True)]
    assert (reply.prompt_tokens, reply.completion_tokens) == (1400, 70)
    assert history[0]["role"] == "system" and "You can only read" in history[0]["content"]
    assert "2026-11-26 16:00 (Asia/Riyadh)" in history[0]["content"]
    assert "Incidents: 3 found" in model.requests[1]["messages"][-1]["content"]
    assert counts(env.conn) == before
    # the conversation continues with its history
    model.responses.append(ChatResponse("Yes, all removed.", prompt_tokens=1000, completion_tokens=10))
    chat_turn(env.conn, model, "lab", history, "Were they removed?", AgentSettings(), NOW)
    assert [m["role"] for m in model.requests[-1]["messages"]][:4] == ["system", "user", "assistant", "tool"]


def test_chat_tool_limit(env):
    many = [ChatResponse(None, [ToolCall(f"c{i}", "get_health_summary", "{}")]) for i in range(3)]
    model = ScriptedModel(many + [ChatResponse("Done.")])
    reply = chat_turn(env.conn, model, "lab", [], "Summary?", AgentSettings(chat_max_tool_calls=2), NOW)
    assert [ok for _, _, ok in reply.tool_calls] == [True, True, False] and reply.text == "Done."


# ---------- agent step 3 ----------

def test_time_is_fresh_for_every_question(env):
    model = ScriptedModel([ChatResponse("Hi!"), ChatResponse("Still here.")])
    history = []
    chat_turn(env.conn, model, "lab", history, "hello", AgentSettings(), NOW)
    later = NOW.replace(hour=13, minute=29)
    chat_turn(env.conn, model, "lab", history, "and now?", AgentSettings(), later)
    assert "2026-11-26 16:29 (Asia/Riyadh)" in model.requests[1]["messages"][0]["content"]
    assert len([m for m in history if m["role"] == "system"]) == 1


def test_small_talk_and_the_rules_are_in_the_instructions():
    text = chat_prompt(AgentSettings(), NOW)
    for line in ("Greetings, thanks and small talk need no tools", "write its number and whose it is",
                 "never more (\"all events\") than you searched", "check its dates and whether later events show it was resolved",
                 "Causes come before their effects", "Write incidents as INC-12, sweeps as RUN-90 and events as \"event 2638\"",
                 "an analyst does that on the Actions or Incidents page",
                 # 12/06 test round
                 "always need a fresh look at the latest events", "never \"the cause\" or \"the root cause\"",
                 "Never name your tools", "no HTML (no <br>)", "decline in one short sentence",
                 "Keep the answer as short as the question"):
        assert line in text, line
    assert "actions come later" not in text


def test_made_up_numbers_get_one_repair(env):
    """The answer names an event and an incident the tools never returned: the model is asked once to fix it."""
    listed = call(env, "list_incidents", rule="threat")
    real = int(listed.split("#", 1)[1].split()[0])
    model = ScriptedModel([
        ChatResponse(None, [ToolCall("c1", "list_incidents", json.dumps({"rule": "threat"}))]),
        ChatResponse(f"See #{real}, INC-9999 and event 987654."),
        ChatResponse(f"See INC-{real}."),
    ])
    reply = chat_turn(env.conn, model, "lab", [], "Threats?", AgentSettings(), NOW)
    asked = model.requests[2]["messages"][-1]["content"]
    assert "INC-9999, event 987654 did not come back from your tools" in asked and f"INC-{real}" not in asked
    assert reply.text == f"See INC-{real}." and reply.unchecked == []


def test_still_wrong_after_the_repair_is_shown_with_a_note(env):
    model = ScriptedModel([ChatResponse("Event 424242 looks bad."), ChatResponse("Event 424242 still looks bad.")])
    reply = chat_turn(env.conn, model, "lab", [], "Anything bad?", AgentSettings(), NOW)
    assert reply.unchecked == ["event 424242"] and len(model.requests) == 2  # one repair only


def test_numbers_from_earlier_questions_count(env):
    model = ScriptedModel([
        ChatResponse(None, [ToolCall("c1", "search_events", json.dumps({"device": "LAB-PC01"}))]),
        ChatResponse("Here are three events."),
    ])
    history = []
    chat_turn(env.conn, model, "lab", history, "Latest events on LAB-PC01?", AgentSettings(), NOW)
    tool_text = next(m["content"] for m in history if m["role"] == "tool")
    line = json.loads(next(x for x in tool_text.splitlines() if x.startswith("{")))
    event = line.get("id") or line["ids"][0]
    model.responses.append(ChatResponse(f"Event {event} was the last one."))
    reply = chat_turn(env.conn, model, "lab", history, "Which was last?", AgentSettings(), NOW)
    assert reply.unchecked == [] and len(model.requests) == 3  # no repair needed
