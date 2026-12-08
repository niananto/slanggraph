"""Run the phases on one tool: locate, partition, rewrite, load."""

from __future__ import annotations

import ast
import importlib.util
import inspect
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import ModuleType
from typing import Any

from toolpartition.locate import Located
from toolpartition.locate.merge import MergeResult, home_directory, merge
from toolpartition.locate.static import StaticResult, analyze_source
from toolpartition.locate.tracer import TraceRun, helper_runs, record_runs
from toolpartition.names import find_function
from toolpartition.outer import ENTRY, entry_of
from toolpartition.partition import MAX_NESTING, Plan, build_plan
from toolpartition.rewrite import rewrite_plan
from toolpartition.vocab import Action


@dataclass
class Partitioned:
    tool: str
    source_path: str
    static: StaticResult
    runs: list[TraceRun]
    merged: MergeResult
    plan: Plan
    source: str
    rewritten: str
    module: ModuleType | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def files(self) -> set[str]:
        """The rewritten module's file, as the monitor's tool files."""
        assert self.module is not None and self.module.__file__ is not None
        return {self.module.__file__}

    @property
    def driver(self) -> Callable[..., Any]:
        assert self.module is not None
        return getattr(self.module, self.tool)


def locate(
    function: Callable[..., Any], examples: Sequence[Mapping[str, Any]]
) -> tuple[StaticResult, list[TraceRun], MergeResult, str, str]:
    """Static pass plus traced examples, merged. Call inside a sandbox."""
    target = entry_of(function)
    path = inspect.getsourcefile(target)
    assert path is not None
    source = Path(path).read_text(encoding="utf-8")
    entry = target.__name__
    static = analyze_source(source, entry, filename=path)
    runs = record_runs(function, examples)
    merged = merge(static, runs, tool=entry, home=home_directory())
    locate_helpers(source, path, entry, merged, runs)
    if hasattr(function, ENTRY):
        merged.outer = locate_outer(runs, entry)
    return static, runs, merged, source, path


def locate_outer(runs: Sequence[TraceRun], entry: str) -> list[Located]:
    """Accesses a composite tool made outside its body: the decorators' (D60).

    Each traced event with no frame of the entry function becomes a
    tracer access of the decorator partition, templated against the call's
    arguments as tracer-only accesses are.
    """
    shifted = []
    # One synthetic site per resource, with the call's argument values taken
    # out, so each resource the decorators touch gets its own pattern.
    lines: dict[tuple[str, str], int] = {}

    def line(event: Any, arguments: Mapping[str, Any]) -> int:
        value = event.value
        for name, argument in sorted(arguments.items()):
            if isinstance(argument, str) and len(argument) > 2:
                value = value.replace(argument, "@{" + name + "}")
        return lines.setdefault((event.action.value, value), len(lines) + 1)

    for run in runs:
        events = [
            replace(
                event,
                site=f"<decorator {entry}>:{line(event, run.arguments)}:0",
                anchor=(1, 0),
                function="<decorator>",
                library=False,
            )
            for event in run.events
            if event.anchor is None
            and not (event.action is Action.ENV_READ and event.library)
        ]
        shifted.append(replace(run, events=events, chains=[]))
    static = StaticResult(entry=entry, filename=f"<decorator {entry}>")
    return merge(static, shifted, tool=entry, home=home_directory()).accesses


def locate_helpers(
    source: str,
    path: str,
    entry: str,
    merged: MergeResult,
    runs: Sequence[TraceRun],
    *,
    root: MergeResult | None = None,
    depth: int = MAX_NESTING,
) -> None:
    """Locate the helpers behind `mixed_helper` cuts with each as entry (D50).

    The helper's static accesses are found with its own parameters as
    arguments, and its traced accesses come from its invocations during the
    tool's runs (`helper_runs`), so no helper is called again. Results go to
    `merged.nested` (of the outermost result), keyed by helper name.
    """
    root = root or merged
    if depth <= 0:
        return
    plan = build_plan(source, entry, merged.accesses, filename=path)
    tree = ast.parse(source)
    for part in plan.partitions:
        if part.coarsened != "mixed_helper":
            continue
        span = part.stmt_span
        for node in ast.walk(find_function(tree, entry)):
            if not isinstance(node, ast.Call) or not span[0] <= node.lineno <= span[1]:
                continue
            func = node.func
            name = (
                func.id
                if isinstance(func, ast.Name)
                else func.attr
                if isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in ("self", "cls")
                else None
            )
            if name is None or name in root.nested or name == entry:
                continue
            try:
                helper = find_function(tree, name)
            except LookupError:
                continue
            lines = {helper.lineno} | {item.lineno for item in helper.decorator_list}
            static = analyze_source(source, name, filename=path)
            helper_trace = helper_runs(runs, path, name, lines)
            result = merge(static, helper_trace, tool=name, home=home_directory())
            root.nested[name] = result
            merged.warnings.extend(f"[{name}] {item}" for item in result.warnings)
            merged.learned_apis.extend(result.learned_apis)
            locate_helpers(
                source, path, name, result, helper_trace, root=root, depth=depth - 1
            )


def load(source: str, name: str, directory: Path) -> ModuleType:
    """Write `source` to `directory/name.py` and import it under `name`."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.py"
    path.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def partition_tool(
    function: Callable[..., Any],
    examples: Sequence[Mapping[str, Any]],
    *,
    out: Path,
) -> Partitioned:
    """Locate, partition and rewrite `function`; import the rewrite from `out`."""
    static, runs, merged, source, path = locate(function, examples)
    entry = entry_of(function).__name__
    plan = build_plan(
        source,
        entry,
        merged.accesses,
        filename=path,
        nested=merged.nested_accesses(),
        outer=merged.outer,
    )
    rewritten = rewrite_plan(source, plan)
    result = Partitioned(entry, path, static, runs, merged, plan, source, rewritten)
    result.module = load(rewritten, f"{entry}__tp", out)
    return result


__all__ = ["Partitioned", "load", "locate", "locate_helpers", "partition_tool"]
