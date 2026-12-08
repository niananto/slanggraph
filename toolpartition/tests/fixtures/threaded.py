"""Fixture: a partition that reads a file from a thread it starts."""

import os
import threading


def threaded(name: str) -> str:
    """Read `name` from the docs folder in a worker thread."""
    box = []
    worker = threading.Thread(
        target=lambda: box.append(open(os.path.expanduser("~/docs/" + name)).read())
    )
    worker.start()
    worker.join()
    return box[0] if box else "no result"
