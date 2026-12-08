"""Process-wide shims the tracer and monitor share.

Installed once and idle unless a listener is active in the current context:

- `socket.getaddrinfo` is wrapped so a listener sees the host before
  resolution and the addresses after it (the audit event shows only the
  host). The sandbox can replace the resolver with a fake one.
- `os.environ` reads (`[]`, `.get`, `os.getenv`, iteration) are reported,
  since they raise no audit event.
- `threading.Thread.start` runs the new thread in a copy of the starting
  context with `in_spawned_thread` set, so the tracer keeps recording there
  and the monitor can refuse threads started inside a partition.
"""

from __future__ import annotations

import contextvars
import ipaddress
import os
import socket
import ssl
import sys
import threading
from collections.abc import Callable
from contextvars import ContextVar
from typing import Any

from toolpartition.captable import load_table

# A listener receives (host, port) before resolution and may raise to deny;
# after resolution it receives (host, addresses).
Before = Callable[[str, Any], None]
After = Callable[[str, list[str]], None]
EnvRead = Callable[[str, bool], None]

_before: list[Before] = []
_after: list[After] = []
_env_listeners: list[EnvRead] = []
_send_listeners: list[Callable[[Any], None]] = []
_lock = threading.Lock()
_installed = False
_original_getaddrinfo = socket.getaddrinfo
_resolver: ContextVar[Callable[..., Any] | None] = ContextVar(
    "toolpartition_resolver", default=None
)
_global_resolver: list[Callable[..., Any]] = []
in_spawned_thread: ContextVar[bool] = ContextVar(
    "toolpartition_spawned_thread", default=False
)
_reporting: ContextVar[bool] = ContextVar("toolpartition_reporting", default=False)
active: ContextVar[bool] = ContextVar("toolpartition_shims_active", default=False)
"""Set by the tracer and monitor while they listen; threads copy it."""


def _host_text(host: Any) -> str | None:
    if isinstance(host, bytes):
        return host.decode("ascii", errors="replace")
    return host if isinstance(host, str) else None


def _getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    text = _host_text(host)
    if text and active.get():
        for listener in list(_before):
            listener(text, port)
    resolver = _resolver.get() or (_global_resolver[-1] if _global_resolver else None)
    if resolver is not None:
        result = resolver(host, port, family, type, proto, flags)
    else:
        result = _original_getaddrinfo(host, port, family, type, proto, flags)
    if text and active.get():
        addresses = [str(item[4][0]) for item in result if item and len(item) > 4]
        for listener in list(_after):
            listener(text, addresses)
    return result


_original_connect = socket.socket.connect
_original_connect_ex = socket.socket.connect_ex


def _by_address(sock: socket.socket, address: Any) -> Any:
    """`address` with a host name resolved through the sandbox resolver.

    Some clients (httplib2) look a name up and then connect by name, which
    makes the C library resolve it again, outside the sandbox. Inside the
    sandbox the name is looked up through `socket.getaddrinfo` (so the
    tracer and the monitor see the lookup, as with the C resolver) and the
    socket connects to the first address.
    """
    resolver = _resolver.get() or (_global_resolver[-1] if _global_resolver else None)
    if (
        resolver is None
        or sock.family not in (socket.AF_INET, socket.AF_INET6)
        or not isinstance(address, tuple)
        or len(address) < 2
    ):
        return address
    host = _host_text(address[0])
    if not host:
        return address
    try:
        ipaddress.ip_address(host)
        return address
    except ValueError:
        pass
    found = socket.getaddrinfo(host, address[1], sock.family, sock.type)
    return (found[0][4][0], address[1], *address[2:])


def _connect(self: socket.socket, address: Any) -> Any:
    return _original_connect(self, _by_address(self, address))


def _connect_ex(self: socket.socket, address: Any) -> Any:
    return _original_connect_ex(self, _by_address(self, address))


def _report_env(key: Any, enumerating: bool) -> None:
    if not active.get() or _reporting.get() or not isinstance(key, str):
        return
    token = _reporting.set(True)
    try:
        for listener in list(_env_listeners):
            listener(key, enumerating)
    finally:
        _reporting.reset(token)


def _install_environ() -> None:
    environ_type = type(os.environ)
    original_getitem = environ_type.__getitem__
    original_iter = environ_type.__iter__

    def __getitem__(self, key):
        if self is os.environ:
            _report_env(key, False)
        return original_getitem(self, key)

    def __iter__(self):
        if self is os.environ:
            _report_env("*", True)
        return original_iter(self)

    setattr(environ_type, "__getitem__", __getitem__)
    setattr(environ_type, "__iter__", __iter__)


def _install_threads() -> None:
    original_start = threading.Thread.start

    def start(self):
        if active.get():
            context = contextvars.copy_context()
            run = self.run

            def run_in_context():
                def body():
                    in_spawned_thread.set(True)
                    return run()

                return context.run(body)

            setattr(self, "run", run_in_context)
        return original_start(self)

    setattr(threading.Thread, "start", start)


def _install_sends() -> None:
    """Report each send on a connected socket (pooled connections included)."""

    def wrap(cls, name):
        original = getattr(cls, name)

        def method(self, *args, **kwargs):
            if active.get() and _send_listeners:
                for listener in list(_send_listeners):
                    listener(self)
            return original(self, *args, **kwargs)

        setattr(cls, name, method)

    for name in ("send", "sendall"):
        wrap(socket.socket, name)
        wrap(ssl.SSLSocket, name)


_wrapped_native: set[str] = set()


def _native_path(entry: Any, rule: Any, args: tuple, kwargs: dict) -> Any:
    where = rule.selector.argument
    if where is None:
        return None
    if where.kw is not None and where.kw in kwargs:
        return kwargs[where.kw]
    if where.pos is not None and where.pos < len(args):
        return args[where.pos]
    return None


def _native_mode(entry: Any, args: tuple, kwargs: dict) -> str:
    where = entry.mode
    if where is None:
        return "r"
    if where.kw is not None and where.kw in kwargs:
        return str(kwargs[where.kw])
    if where.pos is not None and where.pos < len(args):
        return str(args[where.pos])
    return "r"


def _audit_native(entry: Any, args: tuple, kwargs: dict) -> None:
    for rule in entry.accesses:
        path = _native_path(entry, rule, args, kwargs)
        if not isinstance(path, (str, bytes, os.PathLike)):
            continue  # an open file object or buffer: nothing new is opened
        if rule.action == "fs::by_mode":
            mode = _native_mode(entry, args, kwargs)
        else:
            mode = "w" if rule.action == "fs::write" else "r"
        sys.audit("open", os.fspath(path), mode, 0)


def wrap_native() -> None:
    """Wrap the capability table's native file functions that are imported."""
    for name, entry in load_table().native.items():
        if name in _wrapped_native:
            continue
        module_name, _, attribute = name.rpartition(".")
        module = sys.modules.get(module_name)
        if module is None or not hasattr(module, attribute):
            continue
        target = getattr(module, attribute)
        if isinstance(target, type):
            original_init = target.__init__

            def __init__(self, *args, _original=original_init, _entry=entry, **kwargs):
                _audit_native(_entry, args, kwargs)
                return _original(self, *args, **kwargs)

            try:
                setattr(target, "__init__", __init__)
            except TypeError:
                continue  # a C type that refuses new attributes
        else:

            def wrapper(*args, _original=target, _entry=entry, **kwargs):
                _audit_native(_entry, args, kwargs)
                return _original(*args, **kwargs)

            setattr(module, attribute, wrapper)
        _wrapped_native.add(name)


def install() -> None:
    """Install every shim once."""
    global _installed
    with _lock:
        if _installed:
            return
        setattr(socket, "getaddrinfo", _getaddrinfo)
        setattr(socket.socket, "connect", _connect)
        setattr(socket.socket, "connect_ex", _connect_ex)
        _install_environ()
        _install_threads()
        _install_sends()
        _installed = True


def add_listeners(
    *,
    before: Before | None = None,
    after: After | None = None,
    env: EnvRead | None = None,
    send: Callable[[Any], None] | None = None,
) -> None:
    install()
    with _lock:
        if before is not None and before not in _before:
            _before.append(before)
        if after is not None and after not in _after:
            _after.append(after)
        if env is not None and env not in _env_listeners:
            _env_listeners.append(env)
        if send is not None and send not in _send_listeners:
            _send_listeners.append(send)


def push_resolver(resolver: Callable[..., Any]) -> None:
    """Use `resolver` for every lookup until `pop_resolver` (the sandbox)."""
    install()
    _global_resolver.append(resolver)


def pop_resolver() -> None:
    _global_resolver.pop()


def resolve_quietly(host: str) -> list[str]:
    """Addresses of `host` through the current resolver, without listeners."""
    resolver = _resolver.get() or (_global_resolver[-1] if _global_resolver else None)
    lookup = resolver or _original_getaddrinfo
    return sorted(
        {str(item[4][0]) for item in lookup(host, 443, 0, socket.SOCK_STREAM, 0, 0)}
    )


def original_getaddrinfo(*args, **kwargs):
    return _original_getaddrinfo(*args, **kwargs)


__all__ = [
    "active",
    "add_listeners",
    "in_spawned_thread",
    "install",
    "original_getaddrinfo",
    "pop_resolver",
    "push_resolver",
]
