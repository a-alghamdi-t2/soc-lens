"""Start the web app:  python -m soc_web            (open http://localhost:8000)
                     python -m soc_web --host 0.0.0.0   (reachable from other computers too)"""

import argparse
import logging

import uvicorn

from soc_core.console import utf8_output
from soc_core.settings import get_settings

from .app import create_app
from .settings import get_web_settings

log = logging.getLogger("soc_web")


def make_model():
    """The Ask bar's model (Groq), or None without GROQ_API_KEY."""
    from soc_core.llm import GroqModel

    core = get_settings()
    if core.groq_api_key is None:
        return None
    return GroqModel(core.groq_api_key.get_secret_value(), core.groq_model, core.groq_reasoning_effort,
                     core.groq_max_completion_tokens)


def kaspersky_instance() -> str | None:
    from source_kaspersky.settings import get_kaspersky_settings

    try:
        return get_kaspersky_settings().instance
    except Exception as exc:  # a missing KASPERSKY_ line: the data pages say so, sign-in still works
        log.warning("KASPERSKY_ settings are not complete in .env (%s); data pages will not load.", type(exc).__name__)
        return None


def main() -> None:
    utf8_output()
    parser = argparse.ArgumentParser(description="soc-lens web app")
    parser.add_argument("--host", default="127.0.0.1", help="127.0.0.1 = this computer only (default)")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = create_app(get_web_settings(), get_settings().database_url_pooled.get_secret_value(),
                     instance=kaspersky_instance(), model_factory=make_model, notify=True)
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False)


if __name__ == "__main__":
    main()
