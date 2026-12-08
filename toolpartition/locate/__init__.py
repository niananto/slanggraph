"""Locating resource accesses: static locator, sink tracer, and their merge."""

from __future__ import annotations

from dataclasses import dataclass

from toolpartition.vocab import ResourceAccess


@dataclass(frozen=True)
class Located:
    """An access plus where it happens in the tool's own function.

    `anchor` is the `(line, col)` of the expression in the entry function
    that performs the access, directly or through a helper call. Partitioning
    works on statements of the entry function, so it groups by anchor.
    """

    access: ResourceAccess
    anchor: tuple[int, int]

    @property
    def line(self) -> int:
        return self.anchor[0]


__all__ = ["Located"]
