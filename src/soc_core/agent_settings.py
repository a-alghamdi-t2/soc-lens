"""Investigation agent settings (settings page; stored as the `agent` setting)."""

from pydantic import BaseModel, ConfigDict, Field

from soc_core.app_settings import get_setting, set_setting

SETTING_KEY = "agent"


class AgentSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    batch_size: int = Field(50, ge=1, le=500)  # events per call
    sweep_interval_minutes: int = Field(10, ge=1)
    incident_min_severity: int = Field(2, ge=1, le=4)  # a sweep finding at or above this opens an incident
    ignored_login_accounts: list[str] = []  # login audits from these accounts are left out of the sweep
    fact_recent_days: int = Field(30, ge=1)  # how long a recent fact lasts
    facts_need_approval: bool = True  # the agent's memory changes wait for a person (not told to the agent)
    max_tool_calls: int = Field(10, ge=0)  # per run
    chat_max_tool_calls: int = Field(15, ge=1)  # per chat question
    similar_cases_top: int = Field(5, ge=1)
    retry_minutes: int = Field(30, ge=1)  # a failed or rejected review is tried again after this
    max_tries: int = Field(3, ge=1)  # failures in a row before it is left for a person
    max_runs_per_cycle: int = Field(20, ge=1)  # agent runs per collector cycle (keeps Groq use bounded)
    display_timezone: str = "Asia/Riyadh"  # times shown to the agent (stored in UTC)


def load_agent_settings(conn) -> AgentSettings:
    value = get_setting(conn, SETTING_KEY)
    return AgentSettings() if value is None else AgentSettings.model_validate(value)


def save_agent_settings(conn, settings: AgentSettings, changed_by: str) -> None:
    set_setting(conn, SETTING_KEY, AgentSettings.model_validate(settings.model_dump()).model_dump(), changed_by)
