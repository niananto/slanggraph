"""Runtime support imported by rewritten tools.

`partition(id, inputs)` brackets one partition's call in the driver. With no
partitioned tool run active (for example in differential testing with
policies off) it only records the entry. Under a run it authorizes the
partition like a child tool call and installs its grant (Phase 5).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any


class _Unset:
    __slots__ = ()

    def __repr__(self) -> str:
        return "UNSET"


UNSET: Any = _Unset()
"""Marks a variable that is unbound where a partition starts or ends."""


def value(read: Callable[[], Any]) -> Any:
    """`read()`, or `UNSET` if the variable it reads is unbound."""
    try:
        return read()
    except NameError:
        return UNSET


_entered: ContextVar[list[str] | None] = ContextVar(
    "toolpartition_entered", default=None
)


@contextmanager
def recording_entries() -> Iterator[list[str]]:
    """Collect the ids of partitions entered in this context."""
    entries: list[str] = []
    token = _entered.set(entries)
    try:
        yield entries
    finally:
        _entered.reset(token)


_enter_hook: ContextVar[Callable[[str, Mapping[str, Any]], Any] | None] = ContextVar(
    "toolpartition_enter_hook", default=None
)


@contextmanager
def partition(pid: str, inputs: Mapping[str, Any] | None = None) -> Iterator[None]:
    """Run the enclosed partition call under partition `pid`'s grant."""
    entries = _entered.get()
    if entries is not None:
        entries.append(pid)
    hook = _enter_hook.get()
    if hook is None:
        yield
        return
    with hook(pid, dict(inputs or {})):
        yield


__all__ = ["UNSET", "partition", "recording_entries", "value"]
