"""Golden fixture: the URL fetched comes from a file read earlier."""

import json
import os

import httpx

CONFIG_DIR = "~/configs"


def derived_fetch(config: str) -> str:
    """Fetch the endpoint named in config file `config`."""
    endpoint = json.load(open(os.path.join(os.path.expanduser(CONFIG_DIR), config)))[
        "endpoint"
    ]
    return httpx.get(endpoint).text
