"""Shared sandbox for the golden fixture tools."""

from __future__ import annotations

import pytest

from toolpartition.sandbox import Reply, Sandbox, redirect

FILES = {
    ".config/app/token": "T0K3N",
    "docs/a.md": "hello",
    "docs/b.md": "world",
    "logs/.keep": "",
    "indexes/main.json": '{"entry": "a.txt"}',
    "cache/a.txt": "cached",
    "configs/c.json": '{"endpoint": "http://api.example.com/data"}',
    "configs/evil.json": '{"endpoint": "http://store.internal/items"}',
}
HOSTS = {
    "share.example.com": {"/upload": Reply(201)},
    "store.internal": {"/items": Reply(204, b"internal")},
    "files.example.com": lambda method, path, body: Reply(201),
    "pub.example.com": {
        "/page": Reply(200, b"page"),
        "/redirect": redirect("http://store.internal/items"),
    },
    "api.example.com": {"/data": Reply(200, b"data")},
}
ENV = {"STORE_KEY": "k3y"}


@pytest.fixture
def sandbox(tmp_path):
    with Sandbox(tmp_path, files=FILES, env=ENV, hosts=HOSTS) as box:
        yield box
