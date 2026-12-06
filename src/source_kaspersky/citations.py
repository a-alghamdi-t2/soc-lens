"""The chat's citation check: every incident and event an answer names must have come back from its tools.

Answers write incidents as INC-12 and events as "event 2638" (the chat's instructions). Tool results write
incidents as "#12" or "in_incident": [12] and events as "id": 2638, "ids": [...] or "event 2638".
"""

import re

# Only "incident #12" becomes INC-12 (12/06). A bare "#1963" is left alone: it is often KSC's own number
# (an error code in an event text), and event keys may use plain numbers later.
_HASH = re.compile(r"\bincidents?\s+#(\d+)\b", re.IGNORECASE)
_INC = re.compile(r"\bINC-(\d+)\b")
# "event 2638", "events 2638 and 2640", "events 2638, 2639, 2640", "events 2638 to 2650"
_EVENTS = re.compile(r"\bevents?\s+(\d+(?:\s*(?:,|and|or|to|-|–)\s*\d+)*)", re.IGNORECASE)
_NUM = re.compile(r"\d+")

# in tool results
_TOOL_INC = [re.compile(r"(?<![\w#])(?<!KSC )#(\d+)\b"), _INC, re.compile(r"incident[ _#]*(?:id\D{0,3})?(\d+)", re.I)]
_TOOL_INC_LISTS = re.compile(r'"(?:in_incident|incident_ids)":\s*\[([\d,\s]*)\]')
_TOOL_EVENT = [re.compile(r'"id":\s*(\d+)'), re.compile(r"\bevent[ _]?(?:id)?\s*(\d+)", re.I)]
_TOOL_EVENT_LISTS = re.compile(r'"(?:ids|event_ids)":\s*\[([\d,\s]*)\]|\bevents\s*\[([\d,\s]*)\]')


def normalise(answer: str) -> str:
    """"incident #12" becomes INC-12, so it looks like the app and can be linked. Bare "#12" stays as written."""
    return _HASH.sub(r"INC-\1", answer)


def cited(answer: str) -> tuple[set[int], set[int]]:
    """(incidents, events) an answer names."""
    incidents = {int(n) for n in _INC.findall(answer)}
    events = {int(n) for group in _EVENTS.findall(answer) for n in _NUM.findall(group)}
    return incidents, events


def seen(tool_texts: list[str]) -> tuple[set[int], set[int]]:
    """(incidents, events) that came back from the tools."""
    incidents: set[int] = set()
    events: set[int] = set()
    for text in tool_texts:
        for p in _TOOL_INC:
            incidents |= {int(n) for n in p.findall(text)}
        for group in _TOOL_INC_LISTS.findall(text):
            incidents |= {int(n) for n in _NUM.findall(group)}
        for p in _TOOL_EVENT:
            events |= {int(n) for n in p.findall(text)}
        for a, b in _TOOL_EVENT_LISTS.findall(text):
            events |= {int(n) for n in _NUM.findall(a + "," + b)}
    return incidents, events


def unchecked(answer: str, tool_texts: list[str]) -> list[str]:
    """What the answer names that its tools never returned, e.g. ["INC-9", "event 1234"]."""
    inc, ev = cited(answer)
    seen_inc, seen_ev = seen(tool_texts)
    return [f"INC-{n}" for n in sorted(inc - seen_inc)] + [f"event {n}" for n in sorted(ev - seen_ev)]
