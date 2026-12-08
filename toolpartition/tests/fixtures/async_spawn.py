"""Fixture: a task started in one partition that reads after it has ended."""

import asyncio
import os


async def _late_read(path: str) -> str:
    await asyncio.sleep(0.02)
    with open(path) as handle:
        return handle.read()


async def async_spawn(name: str) -> str:
    """Start a read of document `name`, wait, then collect it."""
    task = asyncio.create_task(_late_read(os.path.expanduser("~/docs/" + name)))
    await asyncio.sleep(0.05)
    try:
        return await task
    except PermissionError as exc:
        return f"denied: {exc}"
