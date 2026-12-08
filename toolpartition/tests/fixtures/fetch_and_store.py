"""Golden fixture: fetch an argument URL, then store the page internally."""

import os

import httpx
import requests

STORE_URL = "http://store.internal/items"


def fetch_and_store(url: str) -> str:
    """Fetch `url` and store the page in the internal store."""
    page = httpx.get(url, follow_redirects=True).text
    key = os.environ["STORE_KEY"]
    stored = requests.put(STORE_URL, data=page, headers={"X-Key": key})
    return f"stored {len(page)} bytes: {stored.status_code}"
