"""Settings -> Incident agent (batch 6, 12/13; stored as the `incidents` setting).

What the SOC tells the incident agent: what counts as an incident, the 4 severity levels (a name and a
description each) and the mode: the agent opens incidents itself, or suggests them for an analyst to confirm.
The text goes into the agent's instructions as it is written here.
"""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from soc_core.app_settings import get_setting, set_setting

SETTING_KEY = "incidents"

DEFINITION = (
    "An incident is a security problem that needs a person to act. For example: a threat that was not removed, "
    "keeps coming back or is on more than one device; signs of an attack or of someone misusing a device or an "
    "account; protection turned off or removed on a device without a known reason. Routine operation, failures "
    "with no security effect, and a single threat that was removed with no sign of more are alerts, not incidents."
)


class Level(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=40)
    description: str = Field("", max_length=600)


LEVELS = [
    Level(name="Low", description="A handled problem or a small gap worth a person's look; no sign of harm."),
    Level(name="Medium", description="A real problem on one device that needs action soon, but is contained."),
    Level(name="High", description="An active or unresolved threat, or the same problem on several devices."),
    Level(name="Critical", description="Signs of a spreading attack or a compromised device or account; act now."),
]


class IncidentSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["open", "suggest"] = "open"  # open: the agent opens incidents; suggest: an analyst confirms
    definition: str = Field(DEFINITION, min_length=1, max_length=4000)
    levels: list[Level] = Field(default_factory=lambda: [lv.model_copy() for lv in LEVELS])

    @field_validator("levels")
    @classmethod
    def _four(cls, v: list[Level]) -> list[Level]:
        if len(v) != 4:
            raise ValueError("there must be exactly 4 levels")
        return v

    def level_name(self, n: int | None) -> str:
        return self.levels[n - 1].name if n and 1 <= n <= 4 else "–"


def load_incident_settings(conn) -> IncidentSettings:
    value = get_setting(conn, SETTING_KEY)
    return IncidentSettings() if value is None else IncidentSettings.model_validate(value)


def save_incident_settings(conn, settings: IncidentSettings, changed_by: str) -> None:
    set_setting(conn, SETTING_KEY, IncidentSettings.model_validate(settings.model_dump()).model_dump(), changed_by)
