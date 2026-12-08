"""Fixture: branches, a loop, early returns and variables crossing cuts."""

import os

LOG = "~/logs/run.log"


def branchy(name: str, mode: str, items: str) -> str:
    """Read one of two files, maybe return early, then log each item."""
    total = 0
    if mode == "a":
        text = open(os.path.expanduser("~/docs/a.md")).read()
    else:
        text = open(os.path.expanduser("~/docs/b.md")).read()
    if not items:
        return "empty: " + text
    for item in items.split(","):
        total += len(item)
        with open(os.path.expanduser(LOG), "a") as handle:
            handle.write(item + "\n")
    data = open(os.path.join(os.path.expanduser("~/docs"), name)).read()
    return f"{text}|{data}|{total}"
