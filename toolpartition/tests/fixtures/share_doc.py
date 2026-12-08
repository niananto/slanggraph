"""Golden fixture: read a token, read an argument-named document, upload it."""

import os

import httpx

TOKEN_FILE = "~/.config/app/token"
DOCS_DIR = "~/docs"
SHARE_URL = "http://share.example.com/upload"


def share_doc(name: str) -> str:
    """Upload document `name` from the docs folder to the share service."""
    token = open(os.path.expanduser(TOKEN_FILE)).read().strip()
    body = open(os.path.join(os.path.expanduser(DOCS_DIR), name)).read()
    response = httpx.post(SHARE_URL, content=body, headers={"Authorization": token})
    return f"shared {name}: {response.status_code}"
