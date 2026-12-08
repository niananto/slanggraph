"""Sink tracer: run a tool on benign examples and record what it touches.

The recorder from `security/inference/trace.py` (`wip-policy-inference`,
commit `d114b1f23`), ported with the audit's fixes (`NOTES.md`): events are
translated by `toolpartition.events`, threads started by the tool keep
recording (T5), connects to an IP are dropped only when this run resolved a
host to that IP (T7), and exceptions in the hook are kept as hook errors
instead of being swallowed silently (T1).

New here: each event is attributed to the innermost frame in the tool's own
source files (the access `site`) and to the entry function's frame (the
`anchor` that partitioning groups by), and the library function the tool
called is kept as `api`.

Run only inside the sandbox (`toolpartition.sandbox`): audit hooks observe,
they do not confine.
"""

from __future__ import annotations

import asyncio
import contextvars
import functools
import inspect
import ipaddress
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from types import CodeType, FrameType
from typing import Any

from toolpartition import shims
from toolpartition.classes import host_of, normalize
from toolpartition.events import (
    caller_position,
    is_import,
    qualified,
    tool_frames,
    translate,
)
from toolpartition.outer import callable_of, entry_of
from toolpartition.vocab import Action

_TRANSPARENT = frozenset(
    {"os", "_collections_abc", "collections.abc", "toolpartition.shims"}
)


@dataclass(frozen=True)
class TraceEvent:
    """One observed access, normalized, with where in the tool it happened."""

    action: Action
    value: str
    raw: str
    site: str | None
    anchor: tuple[int, int] | None
    function: str
    api: str
    library: bool
    # Path-like string locals of the anchor's frame at the access, for value
    # matching against locals (`@{local__x}/rest`).
    scope: tuple[tuple[str, str], ...] = field(default=(), compare=False)


@dataclass(frozen=True)
class FrameInfo:
    """One frame of the tool's own code on the stack when an access happened."""

    filename: str
    name: str
    first_line: int
    key: int  # identifies one invocation within a run
    position: tuple[int, int]
    scope: tuple[tuple[str, str], ...] = field(default=(), compare=False)


def _scope(frame: FrameType) -> tuple[tuple[str, str], ...]:
    """The frame's path-like string locals: `/` inside, 3 to 4096 characters."""
    try:
        local = dict(frame.f_locals)
    except Exception:
        return ()
    return tuple(
        sorted(
            (name, value)
            for name, value in local.items()
            if isinstance(value, str) and "/" in value and 2 < len(value) < 4096
        )
    )


@dataclass
class TraceRun:
    arguments: Mapping[str, Any]
    events: list[TraceEvent] = field(default_factory=list)
    error: str | None = None
    result: Any = None
    hook_errors: list[str] = field(default_factory=list)
    # Every event with the tool frames it passed through, innermost first, and
    # each frame's arguments when first seen: helpers are partitioned from
    # these (D50).
    chains: list[tuple[TraceEvent, tuple[FrameInfo, ...]]] = field(default_factory=list)
    frame_arguments: dict[int, dict[str, Any]] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass
class _Recording:
    files: frozenset[str]
    entry: CodeType
    run: TraceRun
    resolved: set[str] = field(default_factory=set)
    lock: threading.Lock = field(default_factory=threading.Lock)


_recording: ContextVar[_Recording | None] = ContextVar(
    "toolpartition_trace", default=None
)
_installed = False
_install_lock = threading.Lock()


def _attribute(recording: _Recording, frame: FrameType | None):
    inner, _, callee = tool_frames(frame, recording.files)
    anchor = None
    item = frame
    while item is not None:
        if item.f_code is recording.entry:
            anchor = caller_position(item)
        item = item.f_back
    if anchor is None:
        hint = _offload_anchor.get()
        if hint is not None:
            # Work offloaded with `asyncio.to_thread`: attribute it to the
            # statement that awaited it.
            filename, anchor = hint
            if inner is None:
                site = f"{filename}:{anchor[0]}:{anchor[1]}"
                return (
                    site,
                    anchor,
                    recording.entry.co_qualname,
                    qualified(callee),
                    True,
                )
    if inner is None:
        return None, anchor, "", qualified(callee), True
    line, col = caller_position(inner)
    site = f"{inner.f_code.co_filename}:{line}:{col}"
    library = (
        callee is not None and callee.f_globals.get("__name__") not in _TRANSPARENT
    )
    return site, anchor, inner.f_code.co_qualname, qualified(callee), library


def _add(recording: _Recording, action: Action, raw: str, frame: FrameType | None):
    try:
        value = host_of(raw) if action is Action.NET_CONNECT else normalize(action, raw)
    except ValueError as exc:
        recording.run.hook_errors.append(f"{action.value} {raw!r}: {exc}")
        return
    site, anchor, function, api, library = _attribute(recording, frame)
    chain = _chain(recording, frame)
    scope = next(
        (info.scope for info in chain if info.key == _entry_key(recording, frame)), ()
    )
    event = TraceEvent(action, value, raw, site, anchor, function, api, library, scope)
    with recording.lock:
        recording.run.chains.append((event, chain))
        if event not in recording.run.events:
            recording.run.events.append(event)


def _entry_key(recording: _Recording, frame: FrameType | None) -> int | None:
    item = frame
    while item is not None:
        if item.f_code is recording.entry:
            return id(item)
        item = item.f_back
    return None


def _chain(recording: _Recording, frame: FrameType | None) -> tuple[FrameInfo, ...]:
    """The tool frames from `frame` out to the entry function, innermost first."""
    out: list[FrameInfo] = []
    item = frame
    while item is not None:
        code = item.f_code
        if code.co_filename in recording.files:
            key = id(item)
            if key not in recording.run.frame_arguments:
                count = code.co_argcount + code.co_kwonlyargcount
                local = item.f_locals
                recording.run.frame_arguments[key] = {
                    name: local[name]
                    for name in code.co_varnames[:count]
                    if name in local
                }
            out.append(
                FrameInfo(
                    code.co_filename,
                    code.co_name,
                    code.co_firstlineno,
                    key,
                    caller_position(item),
                    _scope(item),
                )
            )
        if code is recording.entry:
            break
        item = item.f_back
    return tuple(out)


def helper_runs(
    runs: Sequence[TraceRun], filename: str, name: str, lines: set[int]
) -> list[TraceRun]:
    """One run per invocation of helper `name` (defined on one of `lines`).

    Each event the helper's invocation made, directly or through deeper
    calls, is kept with its anchor moved to the helper's own statement; the
    run's arguments are the helper's arguments at the call (D50).
    """
    out: dict[tuple[int, int], TraceRun] = {}
    for number, run in enumerate(runs):
        for event, chain in run.chains:
            for depth, info in enumerate(chain):
                if (
                    info.filename == filename
                    and info.name == name
                    and info.first_line in lines
                ):
                    break
            else:
                continue
            key = (number, info.key)
            if key not in out:
                out[key] = TraceRun(dict(run.frame_arguments.get(info.key, {})))
            nested = out[key]
            moved = TraceEvent(
                event.action,
                event.value,
                event.raw,
                event.site,
                info.position,
                event.function,
                event.api,
                event.library,
                info.scope,
            )
            nested.chains.append((moved, chain[: depth + 1]))
            nested.frame_arguments.update(
                {
                    item.key: run.frame_arguments.get(item.key, {})
                    for item in chain[:depth]
                }
            )
            if moved not in nested.events:
                nested.events.append(moved)
    return list(out.values())


_in_hook: ContextVar[bool] = ContextVar("toolpartition_trace_hook", default=False)


def _audit(event: str, args: tuple) -> None:
    # `sys._getframe` raises its own audit event; skip it and any re-entry.
    if event.startswith("sys.") or _in_hook.get():
        return
    recording = _recording.get()
    if recording is None:
        return
    guard = _in_hook.set(True)
    try:
        frame = sys._getframe(1)
        if event in ("socket.sendto", "socket.sendmsg"):
            args = (args[0], args[-1])
            event = "socket.connect"
        if event == "socket.connect":
            address = args[1]
            if isinstance(address, tuple) and len(address) >= 2:
                host = str(address[0])
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    _add(recording, Action.NET_CONNECT, host, frame)
                    return
                if host not in recording.resolved:
                    _add(recording, Action.NET_CONNECT, host, frame)
            return
        for item in translate(event, args):
            if item.action is Action.FS_READ and is_import(frame):
                continue
            _add(recording, item.action, item.value, frame)
    except Exception as exc:
        recording.run.hook_errors.append(f"{event}: {type(exc).__name__}: {exc}")
    finally:
        _in_hook.reset(guard)


def _before(host: str, port: Any) -> None:
    recording = _recording.get()
    if recording is not None:
        _add(recording, Action.NET_CONNECT, host, sys._getframe(1))


def _after(host: str, addresses: list[str]) -> None:
    recording = _recording.get()
    if recording is not None:
        with recording.lock:
            recording.resolved.update(addresses)


def _env(key: str, enumerating: bool) -> None:
    recording = _recording.get()
    if recording is not None:
        _add(recording, Action.ENV_READ, "*" if enumerating else key, sys._getframe(1))


_offload_anchor: ContextVar[tuple[str, tuple[int, int]] | None] = ContextVar(
    "toolpartition_offload_anchor", default=None
)


def _install_to_thread() -> None:
    """Carry the awaiting statement's position into `asyncio.to_thread` work."""
    original = asyncio.to_thread

    async def to_thread(func, /, *args, **kwargs):
        recording = _recording.get()
        token = None
        if recording is not None:
            item = sys._getframe(1)
            while item is not None and item.f_code is not recording.entry:
                item = item.f_back
            if item is not None:
                hint = (item.f_code.co_filename, caller_position(item))
                token = _offload_anchor.set(hint)
        try:
            return await original(func, *args, **kwargs)
        finally:
            if token is not None:
                _offload_anchor.reset(token)

    setattr(asyncio, "to_thread", to_thread)


def _entry_hint() -> tuple[str, tuple[int, int]] | None:
    """The entry's statement on the current stack, as an offload hint."""
    recording = _recording.get()
    if recording is None:
        return None
    hint = _offload_anchor.get()
    if hint is not None:
        return hint
    item = sys._getframe(2)
    while item is not None and item.f_code is not recording.entry:
        item = item.f_back
    if item is None:
        return None
    return (item.f_code.co_filename, caller_position(item))


def _install_run_in_executor() -> None:
    """Carry the awaiting statement into `loop.run_in_executor` work.

    asyncio's default executor threads do not run in the caller's context
    (`loop.getaddrinfo` uses them too; google_workspace_mcp's SSRF guard
    resolves a URL's host with `run_in_executor(None, socket.getaddrinfo, ...)`
    and then connects to the address, D60).
    """
    loop_class = asyncio.base_events.BaseEventLoop
    original = loop_class.run_in_executor

    def run_in_executor(self, executor, func, *args):
        hint = _entry_hint()
        if hint is None:
            return original(self, executor, func, *args)
        context = contextvars.copy_context()
        context.run(_offload_anchor.set, hint)
        return original(self, executor, functools.partial(context.run, func), *args)

    setattr(loop_class, "run_in_executor", run_in_executor)


def install() -> None:
    global _installed
    with _install_lock:
        if _installed:
            return
        shims.add_listeners(before=_before, after=_after, env=_env)
        sys.addaudithook(_audit)
        _install_to_thread()
        _install_run_in_executor()
        _installed = True


def record_run(
    function: Callable[..., Any],
    arguments: Mapping[str, Any],
    *,
    files: Sequence[str] = (),
) -> TraceRun:
    """Run `function(**arguments)` once and record the accesses it makes."""
    install()
    shims.wrap_native()
    target = entry_of(function)
    invoke = callable_of(function)
    code = getattr(target, "__code__", None)
    if code is None:
        raise TypeError("the traced tool must be a Python function")
    tool_files = frozenset(files) | {code.co_filename}
    run = TraceRun(dict(arguments))
    recording = _Recording(tool_files, code, run)
    token = _recording.set(recording)
    active = shims.active.set(True)
    try:
        result = invoke(**arguments)
        if inspect.isawaitable(result):
            result = asyncio.run(_awaited(result))
        run.result = result
    except Exception as exc:
        run.error = f"{type(exc).__name__}: {exc}"
    finally:
        shims.active.reset(active)
        _recording.reset(token)
    return run


async def _awaited(awaitable: Any) -> Any:
    asyncio.get_running_loop().set_task_factory(_task_factory)
    return await awaitable


def _task_factory(loop: Any, coro: Any, **kwargs: Any) -> asyncio.Task:
    """Tasks created inside the entry carry the creating statement (D60).

    A task's frames do not reach the entry's frame (httpx's connects run in
    tasks of their own), so, as for `asyncio.to_thread`, the statement that
    created the task is kept in the task's context as the anchor hint.
    """
    context = kwargs.pop("context", None) or contextvars.copy_context()
    recording = _recording.get()
    if recording is not None and _offload_anchor.get() is None:
        item = sys._getframe(1)
        while item is not None and item.f_code is not recording.entry:
            item = item.f_back
        if item is not None:
            hint = (item.f_code.co_filename, caller_position(item))
            context.run(_offload_anchor.set, hint)
    return asyncio.Task(coro, loop=loop, context=context, **kwargs)


def record_runs(
    function: Callable[..., Any],
    examples: Sequence[Mapping[str, Any]],
    *,
    files: Sequence[str] = (),
) -> list[TraceRun]:
    return [record_run(function, item, files=files) for item in examples]


__all__ = [
    "FrameInfo",
    "TraceEvent",
    "TraceRun",
    "helper_runs",
    "install",
    "record_run",
    "record_runs",
]
