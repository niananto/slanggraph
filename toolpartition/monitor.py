"""Phase 5b: the audit-hook monitor.

One `sys.addaudithook` hook is installed on first use (hooks cannot be
removed). It is inert unless a partitioned tool run is active in the current
context (`tool_run`). While one is, every file, network, environment and
process access is checked against the active partition's grant
(`activate`), using resolved resources:

| Resource | Seen at | Check |
| --- | --- | --- |
| File | `open`, `os.remove`, `os.rmdir`, `shutil.rmtree`, `os.rename`, links, `truncate`, `chmod`, `mkdir`, `listdir`, `scandir` | real path equals a grant line of the action (a delete line also covers what is below it) |
| Network | `socket.getaddrinfo` (shim and audit event) | host equals a `net::connect` line; the resolved addresses are remembered for this partition |
| Network | `socket.connect` | address was resolved in this partition, or is itself granted |
| Environment | `os.environ` shim | name equals an `env::read` line; reads made inside library code are allowed (D13) |
| Process | `subprocess.Popen`, `os.system`, `os.exec`, `os.posix_spawn`, `os.spawn` | real path of the program, found through `PATH`, equals a `proc::exec` line |

A grant line whose selector is `*` covers every resource of its action.

Fail closed: an access while the tool runs but no partition is active (the
driver between partitions), or from a thread the tool started, is denied.
A denial raises `PermissionError` from the hook, which aborts the
operation, and is logged with the stack. Child processes are checked at
launch only.
"""

from __future__ import annotations

import ipaddress
import sys
import threading
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from types import FrameType
from typing import Any

from langgraph.prebuilt.security.object_policy import ObjectGrant

from toolpartition import shims
from toolpartition.classes import host_of, normalize, selector_matches
from toolpartition.events import is_import, tool_frames, translate
from toolpartition.vocab import ANY, Action

_TRANSPARENT = frozenset(
    {"os", "_collections_abc", "collections.abc", "toolpartition.shims"}
)
_RMTREE = frozenset(
    {"rmtree", "_rmtree_safe_fd", "_rmtree_unsafe", "_rmtree_safe_fd_step"}
)


class MonitorDenied(PermissionError):
    """An access outside the active partition's grant."""


@dataclass(frozen=True)
class Violation:
    partition: str | None
    action: Action
    resource: str
    reason: str
    stack: str


@dataclass
class RunLog:
    """One partitioned tool run: its files, and what the monitor decided."""

    tool: str
    files: frozenset[str]
    violations: list[Violation] = field(default_factory=list)
    allowed: list[tuple[str | None, Action, str]] = field(default_factory=list)
    # Every decision with the tool line that made it: (partition, action,
    # resource, line or None, allowed). The attack oracle reads this.
    decisions: list[tuple[str | None, Action, str, int | None, bool]] = field(
        default_factory=list
    )
    library_env_reads: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass
class _Active:
    partition: str
    grant: ObjectGrant
    resolved: set[str] = field(default_factory=set)
    rmtree: bool = False
    granted_addresses: set[str] | None = None
    closed: bool = False  # the partition exited; tasks it started may not go on
    # Hosts of lines named by data (D51): their addresses must be global, and
    # with an allowlist (`toolpartition+hosts`) the host must be on it.
    derived: frozenset[str] = frozenset()
    allowlist: frozenset[str] | None = None
    resolved_by: dict[str, str] = field(default_factory=dict)

    def allows(self, action: Action, value: str) -> bool:
        operation = action.operation
        derived_match = False
        for line in self.grant.lines:
            if line.class_name != action.class_name or line.operation != operation:
                continue
            if action is Action.NET_CONNECT and line.selector in self.derived:
                if selector_matches(line.selector, value):
                    derived_match = True
                continue
            if selector_matches(line.selector, value):
                return True
            if action is Action.FS_DELETE and value.startswith(
                line.selector.rstrip("/") + "/"
            ):
                return True
        if derived_match:
            return self.allowlist is None or value in self.allowlist
        return False

    def needs_global(self, address: str) -> bool:
        """Whether a connect to `address` goes only through derived lines."""
        if not self.derived:
            return False
        name = self.resolved_by.get(address, address)
        for line in self.grant.lines:
            if line.class_name != "net" or line.selector in self.derived:
                continue
            if selector_matches(line.selector, name) or selector_matches(
                line.selector, address
            ):
                return False
        return True


def _global(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


_label: ContextVar[str | None] = ContextVar("toolpartition_monitor_label", default=None)
"""Partition label under a baseline scheme (no grant change); see `labelled`."""
_run: ContextVar[RunLog | None] = ContextVar("toolpartition_monitor_run", default=None)
_active: ContextVar[_Active | None] = ContextVar(
    "toolpartition_monitor_active", default=None
)
_in_hook: ContextVar[bool] = ContextVar("toolpartition_monitor_hook", default=False)
_installed = False
_install_lock = threading.Lock()


def _line(log: RunLog) -> int | None:
    """The line of the outermost tool frame: the tool's own statement."""
    _, outer, _ = tool_frames(sys._getframe(2), log.files)
    return outer.f_lineno if outer is not None else None


def _where(active: _Active | None) -> str | None:
    """The partition an access belongs to: its label, or the active grant."""
    return _label.get() or (active.partition if active else None)


def _deny(log: RunLog, active: _Active | None, action: Action, value: str, reason: str):
    stack = "".join(traceback.format_stack(limit=12)[:-2])
    item = Violation(active.partition if active else None, action, value, reason, stack)
    with log.lock:
        log.violations.append(item)
        log.decisions.append((_where(active), action, value, _line(log), False))
    where = active.partition if active else "the driver"
    raise MonitorDenied(
        f"toolpartition: {where} may not {action.value} {value} ({reason})"
    )


def _check(action: Action, raw: str, frame: FrameType | None) -> None:
    log = _run.get()
    if log is None:
        return
    active = _active.get()
    try:
        value = host_of(raw) if action is Action.NET_CONNECT else normalize(action, raw)
    except ValueError:
        value = raw
    if shims.in_spawned_thread.get():
        _deny(log, active, action, value, "thread started inside a partitioned tool")
    if active is None:
        _deny(log, None, action, value, "no active partition")
    assert active is not None
    if active.closed:
        _deny(log, active, action, value, "task outlived its partition")
    if not active.allows(action, value):
        _deny(log, active, action, value, "not granted")
    with log.lock:
        log.allowed.append((active.partition, action, value))
        log.decisions.append((_where(active), action, value, _line(log), True))


def _in_rmtree(frame: FrameType | None) -> bool:
    item = frame
    while item is not None:
        if (
            item.f_code.co_name in _RMTREE
            and item.f_globals.get("__name__") == "shutil"
        ):
            return True
        item = item.f_back
    return False


def _audit(event: str, args: tuple) -> None:
    if event.startswith("sys.") or _in_hook.get() or _run.get() is None:
        return
    token = _in_hook.set(True)
    try:
        frame = sys._getframe(1)
        if event == "socket.connect":
            _connect(args, frame)
            return
        if event in ("socket.sendto", "socket.sendmsg"):
            if args[-1] is not None:
                _connect((args[0], args[-1]), frame)
            return
        active = _active.get()
        if event == "shutil.rmtree" and active is not None:
            for item in translate(event, args):
                _check(item.action, item.value, frame)
            active.rmtree = True
            return
        for item in translate(event, args):
            if item.action is Action.FS_READ and is_import(frame):
                continue
            if (
                active is not None
                and active.rmtree
                and item.action in (Action.FS_READ, Action.FS_DELETE, Action.FS_WRITE)
                and _in_rmtree(frame)
            ):
                continue  # inside an rmtree already checked at its root
            _check(item.action, item.value, frame)
    finally:
        _in_hook.reset(token)


def _connect(args: tuple, frame: FrameType | None) -> None:
    log = _run.get()
    assert log is not None
    active = _active.get()
    address = args[1]
    if isinstance(address, tuple) and len(address) >= 2:
        host = str(address[0])
        try:
            ipaddress.ip_address(host)
        except ValueError:
            _check(Action.NET_CONNECT, host, frame)
            return
        if shims.in_spawned_thread.get() or active is None or active.closed:
            _check(Action.NET_CONNECT, host, frame)  # denies
            return
        allowed = host in active.resolved or active.allows(Action.NET_CONNECT, host)
        if not allowed and (_any_host(active) or host in _granted_addresses(active)):
            # Lookups on worker threads are not checked by name, so this path
            # must apply the derived-host allowlist itself (D68).
            # asyncio resolves names on executor threads, outside the
            # partition's context; the address must belong to a granted host.
            active.resolved.add(host)
            allowed = True
        if allowed and active.needs_global(host) and not _global(host):
            _deny(
                log,
                active,
                Action.NET_CONNECT,
                active.resolved_by.get(host, host),
                "derived host on a non-global address (D51)",
            )
            return
        if allowed:
            with log.lock:
                log.decisions.append(
                    (_where(active), Action.NET_CONNECT, host, _line(log), True)
                )
            return
        _deny(
            log,
            active,
            Action.NET_CONNECT,
            host,
            "address not resolved in this partition",
        )
    else:
        text = address.decode() if isinstance(address, bytes) else str(address)
        _check(Action.NET_CONNECT, "unix:" + text if text else "unix", frame)


def _granted_addresses(active: _Active) -> set[str]:
    """Addresses of the partition's granted hosts, resolved once per partition.

    A derived host line (D51) counts only when its host passes the allowlist
    of `toolpartition+hosts`; a derived `*` line under an allowlist grants
    the allowlist's own hosts (D68).
    """
    if active.granted_addresses is None:
        hosts: set[str] = set()
        for line in active.grant.lines:
            if line.class_name != "net":
                continue
            derived = line.selector in active.derived
            if line.selector == ANY:
                if derived and active.allowlist is not None:
                    hosts |= set(active.allowlist)
                continue
            if derived and active.allowlist is not None:
                if line.selector not in active.allowlist:
                    continue
            hosts.add(line.selector)
        found: set[str] = set()
        for host in hosts:
            try:
                found.update(shims.resolve_quietly(host))
            except OSError:
                continue
        active.granted_addresses = found
    return active.granted_addresses


def _send(sock: Any) -> None:
    """A send on a connected socket: its peer must belong to this partition.

    Catches requests over a connection pooled by an earlier partition, which
    make no new lookup or connect.
    """
    log = _run.get()
    if log is None or _in_hook.get():
        return
    try:
        peer = sock.getpeername()
    except OSError:
        return
    if not isinstance(peer, tuple) or not peer:
        return
    address = str(peer[0])
    active = _active.get()
    if shims.in_spawned_thread.get() or active is None or active.closed:
        _check(Action.NET_CONNECT, address, sys._getframe(1))
        return
    if address in active.resolved or active.allows(Action.NET_CONNECT, address):
        return
    if _any_host(active):
        return
    if address in _granted_addresses(active):
        active.resolved.add(address)
        return
    _deny(
        log,
        active,
        Action.NET_CONNECT,
        address,
        "connection not opened for this partition",
    )


def _any_host(active: _Active) -> bool:
    """Whether the grant has a `*` connect line that no allowlist narrows."""
    return any(
        line.class_name == "net"
        and line.selector == ANY
        and not (line.selector in active.derived and active.allowlist is not None)
        for line in active.grant.lines
    )


def _before(host: str, port: Any) -> None:
    if _run.get() is None or _in_hook.get():
        return
    if shims.in_spawned_thread.get():
        # A lookup on a worker thread (asyncio resolves names on its default
        # executor). Not an access by itself; the connect that follows is
        # checked against the partition's granted hosts.
        return
    _check(Action.NET_CONNECT, host, sys._getframe(1))


def _after(host: str, addresses: list[str]) -> None:
    active = _active.get()
    if _run.get() is None or active is None or active.closed:
        return
    if shims.in_spawned_thread.get():
        # A worker thread shares the state of the partition that started it,
        # whatever partition asked for this lookup: its results must not
        # count as that partition's resolutions.
        return
    active.resolved.update(addresses)
    name = host.lower().rstrip(".")
    for address in addresses:
        active.resolved_by.setdefault(address, name)


def _env(key: str, enumerating: bool) -> None:
    log = _run.get()
    if log is None or _in_hook.get():
        return
    frame = sys._getframe(1)
    inner, _, callee = tool_frames(frame, log.files)
    # Library code: a call the tool made, or code with no tool frame at all
    # (work offloaded to a thread, a composite tool's decorators, D60). The
    # tracer treats both alike (D13).
    if inner is None or (
        callee is not None and callee.f_globals.get("__name__") not in _TRANSPARENT
    ):
        with log.lock:
            log.library_env_reads += 1
        return
    _check(Action.ENV_READ, ANY if enumerating else key, frame)


def install() -> None:
    global _installed
    with _install_lock:
        if _installed:
            return
        shims.add_listeners(before=_before, after=_after, env=_env, send=_send)
        sys.addaudithook(_audit)
        _installed = True


@contextmanager
def tool_run(tool: str, files: frozenset[str] | set[str]) -> Iterator[RunLog]:
    """Monitor everything the current context does until exit."""
    install()
    shims.wrap_native()
    log = RunLog(tool, frozenset(files))
    token = _run.set(log)
    active = shims.active.set(True)
    try:
        yield log
    finally:
        shims.active.reset(active)
        _run.reset(token)


@contextmanager
def activate(
    partition: str,
    grant: ObjectGrant,
    *,
    derived: frozenset[str] = frozenset(),
    allowlist: frozenset[str] | None = None,
) -> Iterator[None]:
    """Make `grant` the active partition grant until exit.

    `derived` holds the selectors of lines whose host came from data (D51).
    """
    state = _Active(partition, grant, derived=derived, allowlist=allowlist)
    token = _active.set(state)
    try:
        yield
    finally:
        # Tasks started inside the partition copied this state; once the
        # partition is over, their accesses are denied (fail closed).
        state.closed = True
        _active.reset(token)


@contextmanager
def suspended() -> Iterator[None]:
    """Run trusted machinery (the Cedar authorizer) unmonitored."""
    run = _run.set(None)
    active = shims.active.set(False)
    try:
        yield
    finally:
        shims.active.reset(active)
        _run.reset(run)


@contextmanager
def labelled(partition: str) -> Iterator[None]:
    """Label accesses with `partition` without changing the grant.

    Baseline schemes run the rewritten driver this way, so the attack oracle
    can attribute every access, including those made in other tasks or
    threads, which copy the context.
    """
    token = _label.set(partition)
    try:
        yield
    finally:
        _label.reset(token)


def current_run() -> RunLog | None:
    return _run.get()


__all__ = [
    "MonitorDenied",
    "RunLog",
    "Violation",
    "activate",
    "current_run",
    "install",
    "labelled",
    "suspended",
    "tool_run",
]
