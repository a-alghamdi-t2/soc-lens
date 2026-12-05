"""Chat with soc-lens in the terminal (step 6): ask about devices, events, incidents and the agent's
reviews. Read only; nothing is stored. Type "exit" (or press Ctrl+C) to leave, "new" to start over.

Run from the soc-lens folder (GROQ_API_KEY in .env):
  python scripts\\chat.py
"""

from soc_core.console import utf8_output
from soc_core.agent_settings import load_agent_settings
from soc_core.db import connect
from soc_core.llm import ModelError
from soc_core.settings import get_settings
from source_kaspersky.chat import chat_turn
from source_kaspersky.collect import make_model
from source_kaspersky.schema import utc_now
from source_kaspersky.settings import get_kaspersky_settings


def main():
    utf8_output()
    model = make_model()
    instance = get_kaspersky_settings().instance
    history: list[dict] = []
    print(f"soc-lens chat ({model.name}, instance {instance}). Ask a question; 'new' starts over, 'exit' leaves.")
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        settings = load_agent_settings(conn)
        while True:
            try:
                question = input("\nYou: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not question:
                continue
            if question.lower() in ("exit", "quit"):
                break
            if question.lower() == "new":
                history.clear()
                print("(new conversation)")
                continue
            before = len(history)
            try:
                reply = chat_turn(conn, model, instance, history, question, settings, utc_now())
            except ModelError as e:
                print(f"\n(Groq error: {e})")
                del history[before:]  # forget the unanswered question
                continue
            used = ", ".join(f"{t}{'' if ok else ' (error)'}" for t, _, ok in reply.tool_calls) or "no tools"
            print(f"\nsoc-lens: {reply.text}\n\n[{used} | tokens {reply.prompt_tokens} in + {reply.completion_tokens} out]")


if __name__ == "__main__":
    main()
