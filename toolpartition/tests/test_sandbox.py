"""Phase 12d: mock hosts on global, private and link-local addresses (D55)."""

from __future__ import annotations

import errno
import ipaddress
import socket

import httpx
import pytest

from toolpartition import sandbox as sandbox_module
from toolpartition.sandbox import Reply, Sandbox

pytestmark = pytest.mark.skipif(
    not sandbox_module.routed(), reason="needs toolpartition/netns.sh routes"
)


def test_addresses_by_kind(tmp_path) -> None:
    hosts = {
        "api.example.com": {"/": Reply(200, b"public")},
        "store.internal": {"/": Reply(200, b"private")},
        "metadata.internal": {"/": Reply(200, b"meta")},
    }
    with Sandbox(tmp_path, hosts=hosts) as box:
        public = ipaddress.ip_address(box.addresses["api.example.com"])
        private = ipaddress.ip_address(box.addresses["store.internal"])
        assert public.is_global and public in sandbox_module.PUBLIC
        assert private.is_private and private in sandbox_module.PRIVATE
        assert box.addresses["metadata.internal"] == "169.254.169.254"
        for host, body in (
            ("api.example.com", "public"),
            ("store.internal", "private"),
            ("metadata.internal", "meta"),
        ):
            assert httpx.get(f"http://{host}/").text == body
            assert httpx.get(f"https://{host}/").text == body


def test_nothing_leaves_the_namespace() -> None:
    # D20 still holds: no route out, so a real address is unreachable.
    with pytest.raises(OSError) as caught:
        socket.create_connection(("8.8.8.8", 53), timeout=2)
    assert caught.value.errno == errno.ENETUNREACH
