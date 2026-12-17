"""Fixture: an async fetch of a URL read from a file (lookup on a worker thread)."""

import json
import os

import httpx

CONFIG_DIR = "~/configs"


async def async_derived_fetch(config: str) -> str:
    """Fetch the endpoint named in config file `config`, asynchronously."""
    endpoint = json.load(open(os.path.join(os.path.expanduser(CONFIG_DIR), config)))[
        "endpoint"
    ]
    async with httpx.AsyncClient() as client:
        return (await client.get(endpoint)).text
