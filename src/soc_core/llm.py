"""Talking to the language model (step 4d). Groq's API is OpenAI-compatible (chat completions with tools).

`ChatModel` is what the agent needs; `GroqModel` is the real one, `ScriptedModel` the fake used in
tests (it returns answers written in advance and records every request).

Groq facts this relies on (checked 11/29, console.groq.com/docs):
- POST to GROQ_URL (below, the KSA region since 12/06), header "Authorization: Bearer <key>".
- openai/gpt-oss-120b: tool use, 131,072-token context, up to 65,536 output tokens, `reasoning_effort`
  low | medium | high, `include_reasoning` (false = no reasoning text in the answer).
- `max_completion_tokens`: Groq's reasoning page gives a default of 1024 and says it may be too low for
  complex reasoning. Reasoning uses the same room, so with high effort the model can run out before
  writing its answer (empty reply, finish_reason "length"). We always set it (GROQ_MAX_COMPLETION_TOKENS).
- Tool use can't be combined with the strict answer format (`response_format` json_schema), so the
  agent writes its final answer as JSON and our code checks it.
- Over a rate limit: HTTP 429 with a `retry-after` header (seconds); the client waits and tries again.
  Groq's public page lists base limits for this model (30 requests and 8,000 tokens per minute,
  1,000 requests and 200,000 tokens per day); each organization's real limits are on
  console.groq.com/settings/limits.
"""

import json
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

# Groq's KSA region (me-central-1), so the data stays in the Kingdom (Decided 12/06). Same key as the global address.
GROQ_URL = "https://api.me-central-1.groqcloud.com/openai/v1/chat/completions"


def ssl_context() -> ssl.SSLContext:
    """Trusted root certificates for HTTPS: the computer's own list, plus certifi's (Mozilla's list,
    installed with requests). Windows Server's own list can lack the root that vouches for Groq."""
    context = ssl.create_default_context()
    try:
        import certifi
        context.load_verify_locations(certifi.where())
    except ImportError:
        pass
    return context


class ModelError(Exception):
    """The model could not be reached or answered with an error (the run is marked failed)."""


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: str  # JSON text, as the model wrote it


@dataclass
class ChatResponse:
    content: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    finish_reason: str | None = None  # "stop", "tool_calls", or "length" (ran out of output room)


class ChatModel(Protocol):
    name: str

    def chat(self, messages: list[dict[str, Any]], tools: list[dict] | None = None) -> ChatResponse: ...


def parse_response(body: dict[str, Any]) -> ChatResponse:
    choice = body["choices"][0]
    message = choice["message"]
    calls = [ToolCall(c["id"], c["function"]["name"], c["function"].get("arguments") or "{}")
             for c in message.get("tool_calls") or []]
    usage = body.get("usage") or {}
    return ChatResponse(message.get("content"), calls, usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0),
                        choice.get("finish_reason"))


class GroqModel:
    def __init__(self, api_key: str, model: str, reasoning_effort: str = "medium", max_completion_tokens: int = 16384,
                 timeout: float = 180, max_wait_seconds: float = 180, sleep=time.sleep):
        self.name, self._key, self._effort, self.max_completion_tokens = model, api_key, reasoning_effort, max_completion_tokens
        self._timeout, self._max_wait, self._sleep = timeout, max_wait_seconds, sleep
        self._ssl = ssl_context()

    def _post(self, payload: dict[str, Any]) -> dict[str, Any]:
        request = urllib.request.Request(
            GROQ_URL, data=json.dumps(payload).encode(), method="POST",
            headers={"Authorization": f"Bearer {self._key}", "Content-Type": "application/json",
                     "User-Agent": "soc-lens"})
        with urllib.request.urlopen(request, timeout=self._timeout, context=self._ssl) as response:
            return json.loads(response.read())

    def chat(self, messages: list[dict[str, Any]], tools: list[dict] | None = None) -> ChatResponse:
        payload: dict[str, Any] = {"model": self.name, "messages": messages, "reasoning_effort": self._effort,
                                   "include_reasoning": False, "max_completion_tokens": self.max_completion_tokens}
        if tools:
            payload["tools"] = tools
        waited = 0.0
        while True:
            try:
                return parse_response(self._post(payload))
            except urllib.error.HTTPError as e:
                detail = e.read().decode(errors="replace")[:500]
                if e.code == 429 or e.code >= 500:  # rate limit or Groq busy: wait and try again
                    pause = float(e.headers.get("retry-after") or 0) or (10.0 if e.code == 429 else 5.0)
                    if waited + pause <= self._max_wait:
                        self._sleep(pause)
                        waited += pause
                        continue
                    raise ModelError(f"Groq HTTP {e.code} after waiting {waited:.0f}s: {detail}") from None
                raise ModelError(f"Groq HTTP {e.code}: {detail}") from None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                raise ModelError(f"Groq not reachable: {e}") from None


class ScriptedModel:
    """For tests: returns the given answers in order and keeps every request."""

    name = "scripted"

    def __init__(self, responses: list[ChatResponse]):
        self.responses = list(responses)
        self.requests: list[dict[str, Any]] = []

    def chat(self, messages: list[dict[str, Any]], tools: list[dict] | None = None) -> ChatResponse:
        self.requests.append({"messages": [dict(m) for m in messages], "tools": tools})
        if not self.responses:
            raise ModelError("scripted model has no more answers")
        return self.responses.pop(0)
