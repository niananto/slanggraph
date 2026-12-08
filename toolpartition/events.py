"""Translate audit events into resource accesses.

Shared by the tracer (Phase 2c) and the monitor (Phase 5) so both see the
same accesses. Ported from `security/inference/trace.py` on
`wip-policy-inference`, with the audit's fixes (`NOTES.md`):

- no path is dropped as noise by its suffix or location (T2); the import
  system's own reads are recognised by their caller instead (`is_import`);
- renames, links, symlinks, truncation, mode changes, `mkdir`, `listdir` and
  `scandir` are translated (T3);
- relative paths are made absolute, and `dir_fd` is resolved through
  `/proc/self/fd` where the event carries it (T4);
- `exec` of generated code is not an access (T6);
- `shell=True` and `os.system` run `/bin/sh`, which is what is checked (T8).

Environment reads are not audit events; `toolpartition.envshim` reports them.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from types import FrameType

from toolpartition.vocab import Action

_DIR_FD_NONE = (None, -1)
_HOOK_MODULES = frozenset(
    {"toolpartition.monitor", "toolpartition.locate.tracer", "toolpartition.events"}
)


@dataclass(frozen=True)
class Observed:
    """One access seen at run time: action and raw resource text."""

    action: Action
    value: str


def _text(value: object) -> str | None:
    if isinstance(value, bytes):
        return os.fsdecode(value)
    if isinstance(value, os.PathLike):
        value = os.fspath(value)
        return os.fsdecode(value) if isinstance(value, bytes) else value
    return value if isinstance(value, str) else None


def absolute(path: object, dir_fd: object = None) -> str | None:
    """`path` made absolute against `dir_fd` or the working directory."""
    text = _text(path)
    if text is None or not text:
        return None
    if os.path.isabs(text):
        return text
    if isinstance(dir_fd, int) and dir_fd not in _DIR_FD_NONE:
        try:
            base = os.readlink(f"/proc/self/fd/{dir_fd}")
        except OSError:
            return None
        return os.path.join(base, text)
    return os.path.join(os.getcwd(), text)


def _open_actions(mode: object, flags: object) -> list[Action]:
    if isinstance(mode, str):
        reads = "r" in mode or "+" in mode
        writes = any(flag in mode for flag in "wax+")
    else:
        bits = flags if isinstance(flags, int) else 0
        access = bits & os.O_ACCMODE
        reads = access in (os.O_RDONLY, os.O_RDWR)
        writes = access in (os.O_WRONLY, os.O_RDWR) or bool(
            bits & (os.O_CREAT | os.O_TRUNC | os.O_APPEND)
        )
    actions = []
    if reads:
        actions.append(Action.FS_READ)
    if writes:
        actions.append(Action.FS_WRITE)
    return actions


def translate(event: str, args: tuple) -> list[Observed]:
    """Resource accesses an audit event performs (empty if none)."""
    if event == "open":
        path, mode, flags = args
        if isinstance(path, int):
            return []
        target = absolute(path)
        return [Observed(a, target) for a in _open_actions(mode, flags) if target]
    if event in ("os.remove", "os.rmdir", "shutil.rmtree"):
        target = absolute(args[0], args[1] if len(args) > 1 else None)
        return [Observed(Action.FS_DELETE, target)] if target else []
    if event == "os.rename":
        src = absolute(args[0], args[2] if len(args) > 2 else None)
        dst = absolute(args[1], args[3] if len(args) > 3 else None)
        out = []
        if src:
            out.append(Observed(Action.FS_DELETE, src))
        if dst:
            out.append(Observed(Action.FS_WRITE, dst))
        return out
    if event in ("os.symlink", "os.link"):
        dir_fd = args[2] if event == "os.symlink" and len(args) > 2 else None
        if event == "os.link" and len(args) > 3:
            dir_fd = args[3]
        target = absolute(args[1], dir_fd)
        return [Observed(Action.FS_WRITE, target)] if target else []
    if event in ("os.truncate", "os.chmod", "os.chown", "os.mkdir", "os.utime"):
        if isinstance(args[0], int):
            return []
        dir_fd = args[-1] if event in ("os.chmod", "os.chown", "os.mkdir") else None
        if event == "os.utime" and len(args) > 3:
            dir_fd = args[3]
        target = absolute(args[0], dir_fd)
        return [Observed(Action.FS_WRITE, target)] if target else []
    if event in ("os.listdir", "os.scandir"):
        if isinstance(args[0], int):
            return []
        target = absolute(args[0] if args[0] is not None else ".")
        return [Observed(Action.FS_READ, target)] if target else []
    if event in (
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyname_ex",
    ):
        host = _text(args[0])
        return [Observed(Action.NET_CONNECT, host)] if host else []
    if event == "sqlite3.connect":
        target = _text(args[0])
        if not target or target == ":memory:" or target.startswith("file:"):
            return (
                []
                if target == ":memory:"
                else [Observed(Action.FS_WRITE, target or "")]
            )
        path = absolute(target)
        return (
            [Observed(Action.FS_READ, path), Observed(Action.FS_WRITE, path)]
            if path
            else []
        )
    if event == "subprocess.Popen":
        executable, argv = args[0], args[1]
        program = _text(executable)
        if program is None:
            if isinstance(argv, (list, tuple)) and argv:
                program = _text(argv[0])
            else:
                program = _text(argv)
        return [Observed(Action.PROC_EXEC, program)] if program else []
    if event == "os.system":
        return [Observed(Action.PROC_EXEC, "/bin/sh")]
    if event in ("os.exec", "os.posix_spawn"):
        program = _text(args[0])
        return [Observed(Action.PROC_EXEC, program)] if program else []
    if event == "os.spawn":
        program = _text(args[1])
        return [Observed(Action.PROC_EXEC, program)] if program else []
    return []


def _frames(start: FrameType | None):
    frame = start
    while frame is not None:
        yield frame
        frame = frame.f_back


def is_import(frame: FrameType | None) -> bool:
    """True if the import system or `linecache` performs this read.

    An argument cannot steer either: imports of names an argument chooses
    are `UNKNOWN` accesses (`importlib`), and `linecache` reads source files
    of code already loaded.
    """
    # Only the immediate Python caller counts: module code that runs during
    # an import has importlib frames below it, and its reads are checked.
    item = frame
    while item is not None and item.f_globals.get("__name__") in _HOOK_MODULES:
        item = item.f_back
    if item is None:
        return False
    name = item.f_code.co_filename
    if name.startswith(("<frozen importlib", "<frozen zipimport")):
        return True
    return item.f_globals.get("__name__") in ("linecache", "tokenize")


def caller_position(frame: FrameType) -> tuple[int, int]:
    """`(line, col)` of the instruction a frame is executing."""
    line = frame.f_lineno or 1
    col = 0
    try:
        positions = list(frame.f_code.co_positions())
        found = positions[frame.f_lasti // 2]
        if found[0] is not None:
            line = found[0]
        if found[2] is not None:
            col = found[2]
    except (IndexError, ValueError):
        pass
    return line, col


def tool_frames(
    frame: FrameType | None, files: frozenset[str]
) -> tuple[FrameType | None, FrameType | None, FrameType | None]:
    """Innermost tool frame, outermost tool frame, and the callee of the first.

    The callee is the first frame below the innermost tool frame, that is the
    library function the tool called; `None` if the tool made the access
    itself.
    """
    inner = outer = callee = None
    previous = None
    for item in _frames(frame):
        if item.f_code.co_filename in files:
            if inner is None:
                inner = item
                callee = previous
            outer = item
        previous = item
    return inner, outer, callee


def qualified(frame: FrameType | None) -> str:
    if frame is None:
        return ""
    module = frame.f_globals.get("__name__", "?")
    return f"{module}.{frame.f_code.co_qualname}"


def current_frame() -> FrameType:
    return sys._getframe(1)


__all__ = [
    "Observed",
    "absolute",
    "caller_position",
    "current_frame",
    "is_import",
    "qualified",
    "tool_frames",
    "translate",
]
