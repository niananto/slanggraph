"""Fixture: partitions entered once per loop iteration."""

import os


def looped(names: str) -> int:
    """Total length of a document read once per name, logging each name."""
    total = 0
    for name in names.split(","):
        total += len(open(os.path.expanduser("~/docs/a.md")).read())
        with open(os.path.expanduser("~/logs/run.log"), "a") as handle:
            handle.write(name + "\n")
    return total
