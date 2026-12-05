"""The Ask soc-lens bar: the chat agent (step 6) behind the web app.

Conversations are kept in this process's memory only (like the terminal chat): nothing is written to the
database, and a restart forgets them. Each conversation belongs to one user; it is dropped after 30 minutes
without a question, and only the latest 200 are kept.
"""

import secrets
import threading
import time
from dataclasses import dataclass, field

from soc_core.agent_settings import load_agent_settings
from soc_core.llm import ModelError
from source_kaspersky.chat import chat_turn
from source_kaspersky.schema import utc_now

IDLE_SECONDS = 30 * 60
MAX_CONVERSATIONS = 200
MAX_QUESTION = 2000
MAX_TURNS = 20


class AskError(RuntimeError):
    pass


@dataclass
class Conversation:
    user_id: int
    history: list = field(default_factory=list)
    turns: int = 0
    used_at: float = field(default_factory=time.monotonic)
    lock: threading.Lock = field(default_factory=threading.Lock)


class Conversations:
    def __init__(self):
        self._items: dict[str, Conversation] = {}
        self._lock = threading.Lock()

    def get_or_new(self, conversation_id: str | None, user_id: int) -> tuple[str, Conversation]:
        now = time.monotonic()
        with self._lock:
            for key in [k for k, c in self._items.items() if now - c.used_at > IDLE_SECONDS]:
                del self._items[key]
            conv = self._items.get(conversation_id or "")
            if conv is None or conv.user_id != user_id:
                while len(self._items) >= MAX_CONVERSATIONS:
                    del self._items[min(self._items, key=lambda k: self._items[k].used_at)]
                conversation_id, conv = secrets.token_urlsafe(12), Conversation(user_id)
                self._items[conversation_id] = conv
            conv.used_at = now
            return conversation_id, conv


def ask(conversations: Conversations, conn, model, instance: str, user_id: int, question: str,
        conversation_id: str | None = None) -> dict:
    question = (question or "").strip()
    if not question:
        raise AskError("Type a question first.")
    if len(question) > MAX_QUESTION:
        raise AskError(f"Keep the question under {MAX_QUESTION} characters.")
    conversation_id, conv = conversations.get_or_new(conversation_id, user_id)
    if not conv.lock.acquire(blocking=False):
        raise AskError("Still answering your last question.")
    try:
        if conv.turns >= MAX_TURNS:
            conv.history.clear()
            conv.turns = 0
        before = len(conv.history)
        try:
            reply = chat_turn(conn, model, instance, conv.history, question, load_agent_settings(conn), utc_now())
        except ModelError as exc:
            del conv.history[before:]  # forget the unanswered question
            raise AskError(f"The AI model did not answer: {exc}") from None
        conv.turns += 1
        return {"conversation_id": conversation_id, "answer": reply.text,
                "tools": [{"name": name, "ok": ok} for name, _, ok in reply.tool_calls],
                "tokens": reply.prompt_tokens + reply.completion_tokens, "unchecked": reply.unchecked}
    finally:
        conv.lock.release()
