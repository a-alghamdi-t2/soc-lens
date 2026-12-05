"""Print in UTF-8 on Windows too.

When output is piped or redirected (e.g. `| Select-String`), Python on Windows falls back to the old
cp1252 encoding, which can't print some characters in KSC texts (such as the narrow space before "PM")
and stops with UnicodeEncodeError. Every script and loop calls this first.
"""

import sys


def utf8_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):  # not a normal text stream (e.g. captured in tests)
            pass
