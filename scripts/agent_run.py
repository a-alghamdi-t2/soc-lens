"""Run the investigation agent once, by hand, with Groq, and print its answer (step 4d).

Run from the soc-lens folder (GROQ_API_KEY must be in .env):
  python scripts\\agent_run.py --incident 17
  python scripts\\agent_run.py --device LAB-PC01 --after 300

An incident gets the incident review (one verdict, saved as the incident's agent severity); a device
gets a sweep (a summary and a list of findings, each with its own severity). It saves the run, every
tool call and (if every check passes) the answer and memory changes, exactly as the real runs will.
It does NOT move the review bookmark or open incidents for findings (that is 4e).
"""

import argparse
import sys

from soc_core.console import utf8_output
from soc_core.agent_settings import load_agent_settings
from soc_core.db import connect
from soc_core.llm import GroqModel
from soc_core.settings import get_settings
from source_kaspersky.agent import run_agent
from source_kaspersky.agent_context import context_for_device, context_for_incident
from source_kaspersky.schema import utc_now
from source_kaspersky.settings import get_kaspersky_settings


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Run the investigation agent once")
    parser.add_argument("--device", help="device name (as in KSC): reviews its next sweep batch")
    parser.add_argument("--incident", type=int, help="incident id")
    parser.add_argument("--after", type=int, help="with --device: our events.id to start after")
    args = parser.parse_args()
    if not args.device and not args.incident:
        sys.exit("Give --device NAME or --incident ID.")
    core = get_settings()
    if core.groq_api_key is None:
        sys.exit("GROQ_API_KEY is not set in .env.")
    model = GroqModel(core.groq_api_key.get_secret_value(), core.groq_model, core.groq_reasoning_effort,
                      core.groq_max_completion_tokens)
    instance = get_kaspersky_settings().instance
    now = utc_now()
    with connect(core.database_url_pooled.get_secret_value()) as conn:
        settings = load_agent_settings(conn)
        try:
            ctx = (context_for_incident(conn, instance, args.incident, settings, now) if args.incident else
                   context_for_device(conn, instance, args.device, settings, now, args.after))
        except ValueError as e:
            sys.exit(str(e))
        if not ctx.events:
            sys.exit("No events to review.")
        print(f"Reviewing {len(ctx.events)} events with {model.name} (reasoning {core.groq_reasoning_effort}, "
          f"up to {core.groq_max_completion_tokens} output tokens per request) ...")
        result = run_agent(conn, model, instance, ctx, settings, now)
        calls = conn.execute("SELECT seq, tool, arguments, result->>'ok', length(result->>'text') FROM tool_calls "
                             "WHERE run_id = %s ORDER BY seq", (result.run_id,)).fetchall()
    print(f"\nRun {result.run_id}: {result.status} | tool calls {result.tool_calls} | "
          f"tokens {result.prompt_tokens} in + {result.completion_tokens} out")
    for seq, tool, arguments, ok, size in calls:
        print(f"  {seq}. {tool} {arguments} -> {'ok' if ok == 'true' else 'error'}, {size} characters")
    if result.error:
        print(f"\nError: {result.error}")
    if result.answer:
        print("\n" + result.answer.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
