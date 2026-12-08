"""The tool's own decorators as one more partition (D60).

Some tools are reached only through decorators from their own repository
that do real work before and after the body: google_workspace_mcp's
`require_google_service` reads the stored OAuth token, may refresh it over
the network, may start a browser for consent, and passes the resulting
`service` object into the body. Those accesses are the tool's, so every
scheme must see them, but the decorator is not the function being
partitioned (it is shared by every tool of the repository and its body is a
closure around the tool).

`decorated(call, inner)` is the tool as its framework calls it: `call` is the
decorated callable (public arguments in, result out) and `inner` the body
being partitioned. The result runs `call` under partition
`{inner}__p0_mixed` (reason `decorator`). Inner partitions take over while
they run and give the grant back when they return, so p0's grant covers
exactly what the decorator itself does. The tracer records with `inner` as
entry and calls the composite; accesses made outside `inner` are p0's
(`pipeline.locate`).
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any

from toolpartition import runtime

ENTRY = "__tp_entry__"
"""Attribute naming the partitioned body on a composite tool."""


def entry_of(function: Callable[..., Any]) -> Any:
    """The function that is partitioned: the body behind a composite."""
    inner = getattr(function, ENTRY, None)
    return inner if inner is not None else inspect.unwrap(function)


def callable_of(function: Callable[..., Any]) -> Callable[..., Any]:
    """What a run calls: the composite itself, else the unwrapped function."""
    return function if hasattr(function, ENTRY) else inspect.unwrap(function)


def outer_id(entry: str) -> str:
    return f"{entry}__p0_mixed"


def decorated(call: Callable[..., Any], inner: Any) -> Any:
    """`call` run under the decorator partition of `inner` (see module doc)."""
    pid = outer_id(inner.__name__)

    async def tool(**arguments: Any) -> Any:
        inputs = {f"arg__{name}": value for name, value in arguments.items()}
        with runtime.partition(pid, inputs):
            result = call(**arguments)
            if inspect.isawaitable(result):
                result = await result
            return result

    tool.__name__ = inner.__name__
    tool.__qualname__ = inner.__qualname__
    setattr(tool, ENTRY, inner)
    return tool


__all__ = ["ENTRY", "callable_of", "decorated", "entry_of", "outer_id"]
