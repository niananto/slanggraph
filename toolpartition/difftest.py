"""Phase 7: differential testing of a rewrite against the original tool.

Each example runs twice, original and rewrite, each in a fresh sandbox built
from the same description, under the recorder with policies off. They must
agree on:

- the return value, or the exception type and message;
- the ordered `(action, resolved resource)` accesses, consecutive repeats
  collapsed, library environment reads left out (D13);
- the requests the mock servers received, bodies and headers included;
- the files left in the sandbox home.

Every run uses the same sandbox root, wiped and rebuilt first, so values a
module computes at import time (`Path.home()`) stay valid; the rewritten
module is imported inside the sandbox too. Sandbox paths are replaced by
`<root>` before comparing. On a mismatch the
plan is coarsened (`partition.build_plan(coarsen=...)`) and the test rerun,
up to 3 times; then the tool is `failed_preservation`.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import inspect
import json
import re
import shutil
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from toolpartition.locate.merge import MergeResult
from toolpartition.locate.tracer import record_run
from toolpartition.outer import callable_of, entry_of
from toolpartition.partition import Plan, build_plan
from toolpartition.pipeline import load
from toolpartition.rewrite import RewriteError, rewrite_plan
from toolpartition.sandbox import Sandbox
from toolpartition.vocab import Action

SandboxFactory = Callable[[Path], Sandbox]
MAX_RETRIES = 3


@dataclass
class Observation:
    value: str
    error: str | None
    accesses: list[tuple[str, str]]
    requests: list[tuple[str, str, str, str]]
    files: dict[str, str]


@dataclass
class DiffResult:
    tool: str
    status: str  # "preserved" | "coarsened" | "failed_preservation"
    level: int
    plan: Plan | None = None
    rewritten: str = ""
    mismatches: list[str] = field(default_factory=list)
    history: list[tuple[int, list[str]]] = field(default_factory=list)
    driver: Callable[..., Any] | None = None  # the rewritten tool, loaded
    driver_file: str = ""


def _scrub(text: str, root: Path) -> str:
    return text.replace(str(root.resolve()), "<root>").replace(str(root), "<root>")


def _tree(home: Path, root: Path, volatile: Sequence[str] = ()) -> dict[str, str]:
    out = {}
    for path in sorted(home.rglob("*")):
        if ".git" in path.parts and path.name == "index":
            continue  # git's index caches stat data (inode, ns times)
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            if volatile:  # a tool's volatile values in text files (a token's expiry)
                try:
                    data = _volatile(data.decode("utf-8"), volatile).encode()
                except UnicodeDecodeError:
                    pass
            digest = hashlib.sha256(data).hexdigest()[:16]
            out[_scrub(str(path), root)] = digest
    return out


def observe(
    function: Callable[..., Any],
    arguments: Mapping[str, Any],
    factory: SandboxFactory,
    *,
    root: Path,
    files: Sequence[str] = (),
    volatile: Sequence[str] = (),
) -> Observation:
    """Run once in a fresh sandbox at `root` and record what the run did."""
    shutil.rmtree(root, ignore_errors=True)
    with factory(root) as box:
        run = record_run(function, arguments, files=files)
        accesses: list[tuple[str, str]] = []
        # Every event in order: `run.events` drops repeats of an identical
        # event, which hides a second connect made from the same statement.
        for event in (event for event, _ in run.chains):
            if event.action is Action.ENV_READ and event.library:
                continue
            item = (event.action.value, _volatile(_scrub(event.value, root), volatile))
            if not accesses or accesses[-1] != item:
                accesses.append(item)
        requests = [
            (
                r.host,
                r.method,
                r.path,
                hashlib.sha256(
                    _volatile(_body_view(r.body) + repr(r.headers), volatile).encode()
                ).hexdigest()[:16],
            )
            for r in box.requests
        ]
        tree = _tree(box.home, root, volatile)
    if volatile:
        tree = {_volatile(path, volatile): digest for path, digest in tree.items()}
    value = _volatile(_scrub(repr(run.result), root) if run.ok else "", volatile)
    error = _volatile(_scrub(run.error, root), volatile) if run.error else None
    return Observation(value, error, accesses, requests, tree)


def _body_view(body: bytes) -> str:
    """A request body as text, with a base64url MIME message decoded.

    The Gmail API takes the message as `{"raw": base64url(MIME)}`, or nested
    as `{"message": {"raw": ...}}` for drafts; decoding it lets a tool's
    volatile patterns scrub the boundary, Message-ID and Date.
    """
    text = body.decode("utf-8", errors="replace")
    try:
        data = json.loads(text)
    except ValueError:
        return text
    holder = data
    if isinstance(data, dict) and isinstance(data.get("message"), dict):
        holder = data["message"]
    if isinstance(holder, dict) and isinstance(holder.get("raw"), str):
        raw = holder["raw"]
        try:
            mime = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        except ValueError:
            return text
        if holder is data:
            rest_data = {k: v for k, v in data.items() if k != "raw"}
        else:
            message = {k: v for k, v in holder.items() if k != "raw"}
            rest_data = {**data, "message": message}
        rest = json.dumps(rest_data, sort_keys=True)
        return rest + "\n" + mime.decode("utf-8", errors="replace")
    return text


def _volatile(text: str, patterns: Sequence[str]) -> str:
    """Scrub a tool's declared volatile values (timings, timestamped names)."""
    for pattern in patterns:
        text = re.sub(pattern, "<volatile>", text)
    return text


def compare(a: Observation, b: Observation) -> list[str]:
    out = []
    for name in ("value", "error", "accesses", "requests", "files"):
        left, right = getattr(a, name), getattr(b, name)
        if left != right:
            out.append(f"{name}: original {left!r} != rewrite {right!r}")
    return out


def compare_functions(
    original: Callable[..., Any],
    candidate: Callable[..., Any],
    examples: Sequence[Mapping[str, Any]],
    factory: SandboxFactory,
    *,
    root: Path,
    candidate_files: Sequence[str] = (),
    volatile: Sequence[str] = (),
) -> list[str]:
    """Mismatches between two implementations over `examples`."""
    mismatches = []
    for index, example in enumerate(examples):
        a = observe(original, example, factory, root=root, volatile=volatile)
        b = observe(
            candidate,
            example,
            factory,
            root=root,
            files=candidate_files,
            volatile=volatile,
        )
        mismatches.extend(f"example {index}: {item}" for item in compare(a, b))
    return mismatches


def difftest(
    function: Callable[..., Any],
    examples: Sequence[Mapping[str, Any]],
    merged: MergeResult,
    factory: SandboxFactory,
    *,
    out: Path,
    root: Path | None = None,
    package: str | None = None,
    getter: Callable[[Any], Callable[..., Any]] | None = None,
    volatile: Sequence[str] = (),
) -> DiffResult:
    """Rewrite, compare, and coarsen on mismatch (up to `MAX_RETRIES`).

    `root` is the sandbox root every run uses (default `out/box`). With
    `package`, the rewrite is written next to the original and imported as
    `{package}.{module}__tp_l{level}`, so its relative imports resolve.
    """
    root = root or out / "box"
    target = entry_of(function)
    entry = target.__name__
    path = inspect.getsourcefile(target)
    assert path is not None
    source = Path(path).read_text(encoding="utf-8")
    history: list[tuple[int, list[str]]] = []
    for level in range(MAX_RETRIES + 1):
        plan = build_plan(
            source,
            entry,
            merged.accesses,
            filename=path,
            coarsen=level,
            nested=merged.nested_accesses(),
            outer=merged.outer,
        )
        try:
            rewritten = rewrite_plan(source, plan)
        except RewriteError as exc:
            history.append((level, [f"rewrite: {exc}"]))
            continue
        shutil.rmtree(root, ignore_errors=True)
        with factory(root):
            if package is not None:
                module = _load_in_package(rewritten, Path(path), package, level)
            else:
                module = load(rewritten, f"{entry}__tp_l{level}", out)
            candidate = getter(module) if getter else _function(getattr(module, entry))
        mismatches = compare_functions(
            callable_of(function),
            candidate,
            examples,
            factory,
            root=root,
            candidate_files=[module.__file__ or ""],
            volatile=volatile,
        )
        history.append((level, mismatches))
        if not mismatches:
            status = "preserved" if level == 0 else "coarsened"
            return DiffResult(
                entry, status, level, plan, rewritten, [], history,
                candidate, module.__file__ or "",
            )  # fmt: skip
    return DiffResult(
        entry, "failed_preservation", MAX_RETRIES, None, "", history[-1][1], history
    )


def _load_in_package(source: str, original: Path, package: str, level: int) -> Any:

    stem = f"{original.stem}__tp_l{level}"
    (original.parent / f"{stem}.py").write_text(source, encoding="utf-8")
    name = f"{package}.{stem}" if package else stem
    importlib.invalidate_caches()
    return importlib.import_module(name)


def _function(value: Any) -> Callable[..., Any]:
    """The plain function behind a decorated driver (`@tool` keeps `.func`)."""
    for attribute in ("func", "fn", "_func"):
        inner = getattr(value, attribute, None)
        if inspect.isfunction(inner):
            return inner
    return value


__all__ = [
    "DiffResult",
    "Observation",
    "compare",
    "compare_functions",
    "difftest",
    "observe",
]
