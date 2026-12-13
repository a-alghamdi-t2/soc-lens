"""The chat's citation check, without a database."""

from source_kaspersky.citations import cited, normalise, seen, unchecked


def test_old_style_alert_numbers_become_keys():
    assert normalise("See alert #12 and Alerts #3.") == "See ALR-12 and ALR-3."
    # a bare number is left alone: here it is KSC's error code, not an alert (seen 12/06)
    assert normalise("Database error #1963, KSC #4567, action #2.") == "Database error #1963, KSC #4567, action #2."


def test_what_an_answer_names():
    assert cited("ALR-12 has events 2638, 2639 and 2650; event 7 too. 12 events in all.") == ({12}, {2638, 2639, 2650, 7})


def test_what_tools_returned():
    tools = ['#12 threat, open: EICAR', '{"id": 2638, "in_alert": [14, 15]}', '{"ids": [2640, 2641], "count": 2}',
             "Original KSC record of event 2650 (KSC #99)", "  10:01: x (events [2660, 2661])"]
    alerts, events = seen(tools)
    assert {12, 14, 15} <= alerts and 99 not in alerts
    assert {2638, 2640, 2641, 2650, 2660, 2661} <= events
    assert unchecked("ALR-12, ALR-13, event 2638 and event 9", tools) == ["ALR-13", "event 9"]
