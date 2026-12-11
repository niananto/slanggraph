"""Fixture for D50: `fetch_and_store`'s accesses inside one helper."""

import os

import httpx
import requests

STORE_URL = "http://store.internal/items"


def _mirror(url: str) -> int:
    page = httpx.get(url, follow_redirects=True).text
    key = os.environ["STORE_KEY"]
    stored = requests.put(STORE_URL, data=page, headers={"X-Key": key})
    return stored.status_code


def helper_fetch(url: str) -> str:
    """Mirror `url` into the internal store through a helper."""
    status = _mirror(url)
    return f"mirrored: {status}"
