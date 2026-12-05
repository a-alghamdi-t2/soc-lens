from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from source_kaspersky.schema import Checkpoint, Event

NOW = datetime(2026, 11, 26, 6, 0, tzinfo=timezone.utc)


def event(**kw):
    base = dict(source="kaspersky", source_instance="lab", collected_at=NOW, source_event_id=1,
                event_type="KLPRCI_TaskState", raw={})
    return Event(**(base | kw))


def test_times_must_have_a_time_zone():
    with pytest.raises(ValidationError):
        event(collected_at=datetime(2026, 11, 26, 6, 0))


def test_hashes_are_checked_and_lowercased():
    assert event(sha256="A" * 64).sha256 == "a" * 64
    with pytest.raises(ValidationError):
        event(md5="not-a-hash")


def test_shapes_are_read_only_and_strict():
    e = event()
    with pytest.raises(ValidationError):
        e.source_event_id = 2
    with pytest.raises(ValidationError):
        event(unknown_field=1)


def test_checkpoint_first_run_reads_everything():
    assert Checkpoint(source="kaspersky", source_instance="lab", updated_at=NOW).ask_after() is None


def test_checkpoint_overlap():
    cp = Checkpoint(source="kaspersky", source_instance="lab", last_event_id=359, updated_at=NOW)
    assert cp.ask_after() == 359
    assert cp.ask_after(overlap=50) == 309
    assert Checkpoint(source="kaspersky", source_instance="lab", last_event_id=10, updated_at=NOW).ask_after(50) == 0
