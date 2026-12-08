"""Fixture: a descended `try` whose handler reads a value written earlier."""

import os


def guarded(name: str) -> str:
    """Read a document; on failure fall back to a default, then log."""
    try:
        path = os.path.join(os.path.expanduser("~/docs"), name)
        text = open(path).read()
        with open(os.path.expanduser("~/logs/run.log"), "a") as handle:
            handle.write(name + "\n")
    except FileNotFoundError:
        backup = open(os.path.expanduser("~/docs/a.md")).read()
        text = "missing: " + backup
    finally:
        marker = open(os.path.expanduser("~/.config/app/token")).read()
    cache = os.path.join(os.path.expanduser("~/logs"), marker.strip() + ".cache")
    open(cache, "w").write(text)
    return text
