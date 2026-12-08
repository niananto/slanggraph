"""Fixture: an async tool with a shared client, an offloaded read, a redirect."""

import asyncio
import os

import httpx

STORE_URL = "https://store.internal/items"


def _read(path: str) -> str:
    with open(path) as handle:
        return handle.read()


async def async_fetch(url: str, name: str) -> str:
    """Fetch `url`, read document `name` in a worker thread, store both."""
    async with httpx.AsyncClient(follow_redirects=True) as client:
        page = (await client.get(url)).text
        doc = await asyncio.to_thread(
            _read, os.path.join(os.path.expanduser("~/docs"), name)
        )
        stored = await client.put(STORE_URL, content=page + doc)
    return f"{len(page)}+{len(doc)}: {stored.status_code}"
