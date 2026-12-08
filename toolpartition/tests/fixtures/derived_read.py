"""Fixture: the file read in partition 2 is named by a file read in partition 1."""

import json
import os

INDEX_DIR = "~/indexes"
CACHE_DIR = "~/cache"
TOKEN_FILE = "~/.config/app/token"


def derived_read(index: str) -> str:
    """Return the cache entry that index file `index` points to, with a key."""
    entry = json.load(open(os.path.join(os.path.expanduser(INDEX_DIR), index)))["entry"]
    data = open(os.path.join(os.path.expanduser(CACHE_DIR), entry)).read()
    key = open(os.path.expanduser(TOKEN_FILE)).read()
    return f"{data}|{len(key)}"
