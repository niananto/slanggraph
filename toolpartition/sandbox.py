"""A sandbox for running tools offline: fake home, files, environment, network.

Network (`DECISIONS.md`, D12): local HTTP servers stand in for every named
host, and a fake resolver maps those names to them. Real sockets are used,
so the tracer and the monitor see the same `getaddrinfo` and `connect`
events a real run makes, redirect hops included. `respx` would bypass
sockets and hide them. While any sandbox is active, an audit hook refuses
connections to anything but the sandbox's own addresses and lookups of names
the sandbox does not serve, so no tool reaches the real network.

Addresses (D55): inside the namespace set up by `netns.sh`, public mock hosts
get addresses Python's `ipaddress` treats as global (`11.10.0.0/16`), hosts
named `*.internal` get private ones (`10.200.0.0/16`), and
`metadata.internal` gets the link-local cloud metadata address
`169.254.169.254`, so address checks (D51) and SSRF guards see what they
would see for real. Outside such a namespace every host falls back to its
own loopback address (`127.0.0.x`).
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from toolpartition import shims


@dataclass(frozen=True)
class Reply:
    status: int = 200
    body: bytes = b"ok"
    headers: Mapping[str, str] = field(default_factory=dict)


def redirect(location: str, status: int = 302) -> Reply:
    return Reply(status, b"", {"Location": location})


Handler = Callable[[str, str, bytes], Reply]


@dataclass(frozen=True)
class Request:
    host: str
    method: str
    path: str
    body: bytes
    headers: tuple[tuple[str, str], ...] = ()


_active = 0
_active_lock = threading.Lock()
_guard_installed = False


def _loopback(host: object) -> bool:
    """Loopback, or an address a sandbox serves a mock host on."""
    try:
        address = ipaddress.ip_address(str(host))
    except ValueError:
        return host == "localhost"
    return address.is_loopback or str(address) in _served_addresses


PUBLIC = ipaddress.ip_network("11.10.0.0/16")
PRIVATE = ipaddress.ip_network("10.200.0.0/16")
METADATA = "169.254.169.254"
_routed: bool | None = None


def routed() -> bool:
    """Whether `netns.sh` gave this namespace local routes for mock hosts."""
    global _routed
    if _routed is None:
        probe = socket.socket()
        try:
            probe.bind((str(PUBLIC.network_address + 1), 0))
            _routed = True
        except OSError:
            _routed = False
        finally:
            probe.close()
    return _routed


def _address_plan(hosts: list[str]) -> dict[str, str]:
    """Mock address of each host (D55); loopback addresses without routes."""
    if not routed():
        return {name: f"127.0.0.{10 + i}" for i, name in enumerate(hosts)}
    out: dict[str, str] = {}
    public = private = 0
    for name in hosts:
        try:
            ipaddress.ip_address(name)
            out[name] = name  # an address literal is served on itself
            continue
        except ValueError:
            pass
        if name == "metadata.internal":
            out[name] = METADATA
        elif name.endswith(".internal"):
            private += 1
            out[name] = str(PRIVATE.network_address + 10 + private)
        else:
            public += 1
            out[name] = str(PUBLIC.network_address + 10 + public)
    return out


def _guard(event: str, args: tuple) -> None:
    if not _active:
        return
    if event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        address = args[1] if event == "socket.connect" else args[-1]
        if isinstance(address, tuple) and address and not _loopback(address[0]):
            raise PermissionError(f"sandbox: outbound connection to {address[0]}")
    elif event == "socket.getaddrinfo":
        host = args[0]
        if isinstance(host, bytes):
            host = host.decode("ascii", errors="replace")
        if host and not _loopback(host) and not _Sandbox_serves(host):
            raise PermissionError(f"sandbox: lookup of {host}")


def _bind(address: str, port: int, handler: type) -> ThreadingHTTPServer:
    """Serve on the real port when allowed (as root in a user namespace).

    Clients such as anyio (httpx's async client) connect to the port they
    asked for and ignore the one the resolver returns, so the real ports
    are needed for them; elsewhere a free port and the resolver suffice.
    """
    try:
        return _QuietServer((address, port), handler)
    except PermissionError:
        return _QuietServer((address, 0), handler)


class _QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address) -> None:
        pass  # clients that hang up mid-response are normal in tests


_served: set[str] = set()
_served_addresses: set[str] = set()
_CERT_CACHE: dict[str, Path] = {}
# Outside any sandbox root (wiping a root must not delete the cache).
_CERT_ROOT = Path(tempfile.gettempdir())


def _Sandbox_serves(host: str) -> bool:
    return host.lower().rstrip(".") in _served


class Sandbox:
    """Context manager for one offline run.

    `files` maps paths relative to the fake home to their text; `symlinks`
    maps link paths (relative to home) to targets (absolute, or relative to
    home). `hosts` maps a host name to `{path: Reply}` or a handler
    `(method, path, body) -> Reply`. `programs` maps a program name to a
    shell script body; the stubs come first on `PATH`. Every host is served
    over HTTP and HTTPS (a throwaway CA, trusted through `SSL_CERT_FILE` and
    friends); lookups for port 443 resolve to the HTTPS server.
    """

    def __init__(
        self,
        root: Path,
        *,
        files: Mapping[str, str] | None = None,
        symlinks: Mapping[str, str] | None = None,
        env: Mapping[str, str] | None = None,
        hosts: Mapping[str, Mapping[str, Reply] | Handler] | None = None,
        programs: Mapping[str, str] | None = None,
    ) -> None:
        self.root = Path(root)
        self.home = self.root / "home"
        self.work = self.root / "work"
        self.files = dict(files or {})
        self.symlinks = dict(symlinks or {})
        self.env = dict(env or {})
        self.hosts = {name.lower(): value for name, value in (hosts or {}).items()}
        self.programs = dict(programs or {})
        self.bin = self.root / "bin"
        self.requests: list[Request] = []
        self._servers: dict[str, tuple[ThreadingHTTPServer, ThreadingHTTPServer]] = {}
        self.addresses: dict[str, str] = {}
        self.ca_file = self.root / "tls" / "ca.pem"
        self._saved_env: dict[str, str] = {}
        self._saved_cwd = ""

    # Files -------------------------------------------------------------------

    def path(self, relative: str) -> Path:
        return self.home / relative

    def _write_files(self) -> None:
        for relative, text in self.files.items():
            target = self.home / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        self.bin.mkdir(parents=True, exist_ok=True)
        for name, script in self.programs.items():
            stub = self.bin / name
            stub.write_text("#!/bin/sh\n" + script + "\n", encoding="utf-8")
            stub.chmod(0o755)
        for relative, target in self.symlinks.items():
            link = self.home / relative
            link.parent.mkdir(parents=True, exist_ok=True)
            destination = Path(target)
            if not destination.is_absolute():
                destination = self.home / destination
            if link.is_symlink() or link.exists():
                link.unlink()
            link.symlink_to(destination)

    # Network -----------------------------------------------------------------

    def _reply(
        self,
        host: str,
        method: str,
        path: str,
        body: bytes,
        headers: tuple[tuple[str, str], ...] = (),
    ) -> Reply:
        self.requests.append(Request(host, method, path, body, headers))
        routes = self.hosts.get(host)
        if routes is None:
            return Reply(404, b"no such host")
        if isinstance(routes, Mapping):
            return routes.get(path.split("?", 1)[0], Reply(404, b"not found"))
        return routes(method, path, body)

    def _start_server(self) -> None:
        sandbox = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"  # keep-alive, like real servers

            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                host = (self.headers.get("Host") or "").split(":")[0].lower()
                headers = tuple(sorted((k.lower(), v) for k, v in self.headers.items()))
                reply = sandbox._reply(host, self.command, self.path, body, headers)
                self.send_response(reply.status)
                for name, value in reply.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(reply.body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(reply.body)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _serve

            def log_message(self, format: str, *args: object) -> None:
                pass

        self._make_certificates()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(
            self.root / "tls" / "leaf.pem", self.root / "tls" / "leaf.key"
        )
        # Each host gets its own loopback address, so address-level checks
        # (connect, sends on pooled connections) can tell hosts apart.
        self.addresses = {"localhost": "127.0.0.1"}
        self.addresses.update(_address_plan(sorted(self.hosts)))
        for address in sorted(set(self.addresses.values())):
            plain = _bind(address, 80, _Handler)
            secure = _bind(address, 443, _Handler)
            secure.socket = context.wrap_socket(secure.socket, server_side=True)
            for server in (plain, secure):
                server.daemon_threads = True
                threading.Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.05},
                    daemon=True,
                ).start()
            self._servers[address] = (plain, secure)

    def _make_certificates(self) -> None:
        """A throwaway CA and a leaf certificate for every mock host."""
        names = sorted(set(self.hosts) | {"localhost"})
        ips = sorted(set(_address_plan(sorted(self.hosts)).values()) | {"127.0.0.1"})
        san = ",".join([f"DNS:{name}" for name in names] + [f"IP:{ip}" for ip in ips])
        target = self.root / "tls"
        cached = _CERT_CACHE.get(san)
        if cached is not None:
            shutil.copytree(cached, target, dirs_exist_ok=True)
            return
        directory = Path(tempfile.mkdtemp(prefix="tp-certs-", dir=_CERT_ROOT))

        def openssl(*args: str) -> None:
            subprocess.run(
                ["openssl", *args], cwd=directory, check=True, capture_output=True
            )

        openssl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=toolpartition sandbox CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )  # fmt: skip
        openssl(
            "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key",
            "-out", "leaf.csr", "-subj", "/CN=sandbox",
        )  # fmt: skip
        (directory / "ext.cnf").write_text(
            f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n"
            "extendedKeyUsage=serverAuth\n"
        )
        openssl(
            "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "2", "-out", "leaf.pem", "-extfile", "ext.cnf",
        )  # fmt: skip
        _CERT_CACHE[san] = directory
        shutil.copytree(directory, target, dirs_exist_ok=True)

    def _resolve(self, host, port, family=0, type=0, proto=0, flags=0):
        text = host.decode("idna") if isinstance(host, bytes) else str(host)
        text = text.lower().rstrip(".")
        kind = type or socket.SOCK_STREAM
        if text == "localhost" and text not in self.hosts:
            # A local server of the tool's own (an OAuth callback): its port.
            text = "127.0.0.1"
        if text in self.addresses:
            address = self.addresses[text]
            plain, secure = self._servers[address]
            server = secure if port in (443, "443", "https", 8443, "8443") else plain
            return [(socket.AF_INET, kind, 6, "", (address, server.server_address[1]))]
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            raise socket.gaierror(socket.EAI_NONAME, f"sandbox: unknown host {text}")
        number = int(port) if isinstance(port, int) or str(port).isdigit() else 80
        family_value = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        return [(family_value, kind, 6, "", (text, number))]

    # Context -----------------------------------------------------------------

    def __enter__(self) -> Sandbox:
        global _active, _guard_installed
        self.home.mkdir(parents=True, exist_ok=True)
        self.work.mkdir(parents=True, exist_ok=True)
        (self.root / "tmp").mkdir(exist_ok=True)
        self._write_files()
        self._saved_env = dict(os.environ)
        self._saved_cwd = os.getcwd()
        os.environ.clear()
        os.environ.update(
            {
                "HOME": str(self.home),
                "PATH": (
                    (str(self.bin) + os.pathsep if self.programs else "")
                    + self._saved_env.get("PATH", "/usr/bin:/bin")
                ),
                "TMPDIR": str(self.root / "tmp"),
                "LANG": "C.UTF-8",
                # Children: trust the sandbox CA; git may not fetch remotes.
                "SSL_CERT_FILE": str(self.ca_file),
                "REQUESTS_CA_BUNDLE": str(self.ca_file),
                "CURL_CA_BUNDLE": str(self.ca_file),
                "GIT_SSL_CAINFO": str(self.ca_file),
                "HTTPLIB2_CA_CERTS": str(self.ca_file),
                "GIT_ALLOW_PROTOCOL": "file",
                "GIT_CONFIG_NOSYSTEM": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                **self.env,
            }
        )
        # Clients that pin certifi's bundle (httpx's default, which ignores
        # SSL_CERT_FILE) get the sandbox CA too, as a machine trust store would.
        self._certifi = None
        certifi = sys.modules.get("certifi")
        if certifi is None:
            try:
                import certifi  # noqa: PLC0415
            except ImportError:
                certifi = None
        if certifi is not None:
            ca = str(self.ca_file)
            self._certifi = (certifi, certifi.where)
            setattr(certifi, "where", lambda: ca)
        os.chdir(self.work)
        self._start_server()
        shims.push_resolver(self._resolve)
        with _active_lock:
            if not _guard_installed:
                sys.addaudithook(_guard)
                _guard_installed = True
            _active += 1
            _served.update(self.hosts)
            _served_addresses.update(self.addresses.values())
        return self

    def __exit__(self, *exc: object) -> None:
        global _active
        with _active_lock:
            _active -= 1
            _served.difference_update(self.hosts)
            _served_addresses.difference_update(self.addresses.values())
        shims.pop_resolver()
        if self._certifi is not None:
            setattr(self._certifi[0], "where", self._certifi[1])
            self._certifi = None
        for pair in self._servers.values():
            for server in pair:
                server.shutdown()
                server.server_close()
        self._servers.clear()
        os.chdir(self._saved_cwd)
        os.environ.clear()
        os.environ.update(self._saved_env)


__all__ = ["Reply", "Request", "Sandbox", "redirect"]
