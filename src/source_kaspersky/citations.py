"""The chat's citation check: every alert and event an answer names must have come back from its tools.

Answers write alerts as ALR-12 and events as "event 2638" (the chat's instructions). Tool results write
alerts as "#12" or "in_alert": [12] and events as "id": 2638, "ids": [...] or "event 2638".
"""

import re

# Only "alert #12" becomes ALR-12 (12/06). A bare "#1963" is left alone: it is often KSC's own number
# (an error code in an event text), and event keys may use plain numbers later.
_HASH = re.compile(r"\balerts?\s+#(\d+)\b", re.IGNORECASE)
_INC = re.compile(r"\bALR-(\d+)\b")
# "event 2638", "events 2638 and 2640", "events 2638, 2639, 2640", "events 2638 to 2650"
_EVENTS = re.compile(r"\bevents?\s+(\d+(?:\s*(?:,|and|or|to|-|–)\s*\d+)*)", re.IGNORECASE)
_NUM = re.compile(r"\d+")

# in tool results
_TOOL_INC = [re.compile(r"(?<![\w#])(?<!KSC )#(\d+)\b"), _INC, re.compile(r"alert[ _#]*(?:id\D{0,3})?(\d+)", re.I)]
_TOOL_INC_LISTS = re.compile(r'"(?:in_alert|alert_ids)":\s*\[([\d,\s]*)\]')
_TOOL_EVENT = [re.compile(r'"id":\s*(\d+)'), re.compile(r"\bevent[ _]?(?:id)?\s*(\d+)", re.I)]
_TOOL_EVENT_LISTS = re.compile(r'"(?:ids|event_ids)":\s*\[([\d,\s]*)\]|\bevents\s*\[([\d,\s]*)\]')


def normalise(answer: str) -> str:
    """"alert #12" becomes ALR-12, so it looks like the app and can be linked. Bare "#12" stays as written."""
    return _HASH.sub(r"ALR-\1", answer)


def cited(answer: str) -> tuple[set[int], set[int]]:
    """(alerts, events) an answer names."""
    alerts = {int(n) for n in _INC.findall(answer)}
    events = {int(n) for group in _EVENTS.findall(answer) for n in _NUM.findall(group)}
    return alerts, events


def seen(tool_texts: list[str]) -> tuple[set[int], set[int]]:
    """(alerts, events) that came back from the tools."""
    alerts: set[int] = set()
    events: set[int] = set()
    for text in tool_texts:
        for p in _TOOL_INC:
            alerts |= {int(n) for n in p.findall(text)}
        for group in _TOOL_INC_LISTS.findall(text):
            alerts |= {int(n) for n in _NUM.findall(group)}
        for p in _TOOL_EVENT:
            events |= {int(n) for n in p.findall(text)}
        for a, b in _TOOL_EVENT_LISTS.findall(text):
            events |= {int(n) for n in _NUM.findall(a + "," + b)}
    return alerts, events


_INCIDENT = re.compile(r"\bINC-(\d+)\b")  # incidents (batch 6): written INC-3 in answers and in tool results


def unchecked(answer: str, tool_texts: list[str]) -> list[str]:
    """What the answer names that its tools never returned, e.g. ["INC-2", "ALR-9", "event 1234"]."""
    inc, ev = cited(answer)
    seen_inc, seen_ev = seen(tool_texts)
    incidents = {int(n) for n in _INCIDENT.findall(answer)}
    seen_incidents = {int(n) for text in tool_texts for n in _INCIDENT.findall(text)}
    return ([f"INC-{n}" for n in sorted(incidents - seen_incidents)] + [f"ALR-{n}" for n in sorted(inc - seen_inc)]
            + [f"event {n}" for n in sorted(ev - seen_ev)])
