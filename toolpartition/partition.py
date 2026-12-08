"""Phase 3: form privilege partitions from located accesses.

- Each statement of the entry function (statements sharing a line count as
  one) gets the grants of the accesses anchored in it.
- A statement with several grants is descended into when it is an `if`,
  `for`, `while`, `with` or `try` whose header makes no access and whose
  bodies can be cut safely; otherwise it becomes a `mixed` partition (D7),
  with reason `mixed_helper` when the accesses come from a helper.
- Runs of statements merge only with the same single grant, or when neither
  makes an access (`_none`).
- The whole tool is one `mixed` partition when cutting it is unsafe:
  generators (async ones included), `global`/`nonlocal`, and nested functions
  or lambdas that make accesses. `async def` tools are cut like any other
  (D31): their partitions are `async def`, awaited by the driver.
- A `mixed_helper` cut that calls one helper (a same-module function or a
  `self` method) whose accesses were located with the helper as entry is
  partitioned inside the helper instead (D50): the helper gets its own plan
  (`Plan.nested`), and the outer partition keeps only the cut's own accesses.
- A `local__x` parameter becomes `p{k}__x` for the latest earlier partition
  that assigns `x`; it stays `local__x` when the driver itself assigns `x`
  (a loop target, say). If the partition itself assigns `x`, the value at
  entry is not the one used, so the pattern widens to `*`.
"""

from __future__ import annotations

import ast
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from toolpartition.locate import Located
from toolpartition.names import find_function, writes
from toolpartition.vocab import (
    ANY,
    KINDS,
    Action,
    Partition,
    ResourceAccess,
    ResourcePattern,
    manifest_parameters,
    parameter_name,
    partition_id,
    partition_suffix,
    prefix_before,
    split_parameter_name,
)

MAX_NESTING = 3
"""How many helper levels a `mixed_helper` cut is partitioned into (D50)."""

_COMPOUND = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    ast.TryStar,
)


@dataclass
class Unit:
    """Statements (by first line) that run as one partition."""

    partition: Partition
    lines: list[int]
    body: tuple[tuple[int, str], ...]  # path to the body holding the statements


@dataclass
class Descend:
    """A compound statement kept in the driver, with partitioned bodies."""

    line: int
    kind: str
    bodies: dict[str, list[Unit | Descend]]
    body: tuple[tuple[int, str], ...]


Node = Unit | Descend


@dataclass
class Plan:
    tool: str
    filename: str
    nodes: list[Node]
    partitions: list[Partition]
    whole: str | None = None  # reason the tool is one mixed partition
    coarsen: int = 0
    warnings: list[str] = field(default_factory=list)
    entry: str = ""  # the function this plan partitions
    # Helpers partitioned in place of a `mixed_helper` cut (D50), with the id
    # of the outer partition that calls each. `partitions` holds theirs too.
    nested: list[tuple[str, Plan]] = field(default_factory=list)
    # The tool-level accesses before any helper was partitioned: the call-time
    # baselines (`per_tool`, `per_requirement`) see the tool, not its helpers.
    call_accesses: list[ResourceAccess] = field(default_factory=list)

    def plans(self) -> list[Plan]:
        """This plan and every nested plan, outermost first, each helper once.

        A helper reached from several places has one plan (its partitions are
        named after the tool and the helper, not the call chain), so it is
        rewritten once.
        """
        out = [self]
        seen = {self.entry}
        for _, sub in self.nested:
            for item in sub.plans():
                if item.entry not in seen:
                    seen.add(item.entry)
                    out.append(item)
        return out

    def to_json(self) -> dict:
        def pattern(item: ResourcePattern | None):
            if item is None:
                return None
            return {
                "kind": item.kind,
                "manifest": item.manifest,
                "cedar_like": item.cedar_like,
                "arg_bound": item.arg_bound,
            }

        def access(item: ResourceAccess) -> dict:
            return {
                "site": item.site,
                "function": item.function,
                "action": item.action.value,
                "pattern": pattern(item.pattern),
                "source": item.source,
                "inputs_used": list(item.inputs_used),
            }

        return {
            "tool": self.tool,
            "filename": self.filename,
            "whole": self.whole,
            "coarsen": self.coarsen,
            "warnings": self.warnings,
            "nested": [
                {"inside": inside, "helper": sub.entry, "tool": sub.tool}
                for plan in self.plans()
                for inside, sub in plan.nested
            ],
            "partitions": [
                {
                    "id": part.id,
                    "index": part.index,
                    "action": part.action.value if part.action else None,
                    "pattern": pattern(part.pattern),
                    "stmt_span": list(part.stmt_span),
                    "coarsened": part.coarsened,
                    "accesses": [access(item) for item in part.accesses],
                }
                for part in self.partitions
            ],
            "call_accesses": [access(item) for item in self.call_accesses],
        }

    def write(self, directory: Path) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{self.tool}.json"
        path.write_text(json.dumps(self.to_json(), indent=2) + "\n", encoding="utf-8")
        return path


# Safety checks -------------------------------------------------------------


def _walk_no_nested(node: ast.AST):
    """Walk `node` without entering nested functions, lambdas or classes."""
    stack = [node]
    while stack:
        item = stack.pop()
        yield item
        for child in ast.iter_child_nodes(item):
            if not isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
            ):
                stack.append(child)


def _whole_reason(
    function: ast.FunctionDef | ast.AsyncFunctionDef, accesses
) -> str | None:
    # `async def` and `await` are cut like any other code (D31): partitions of
    # an async tool are `async def`, awaited by the driver in the same task.
    for node in _walk_no_nested(function):
        if node is function:
            continue
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return "generator"
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            return "global"
    lines = {item.line for item in accesses}
    for node in ast.walk(function):
        if node is function:
            continue
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
        ):
            end = getattr(node, "end_lineno", node.lineno)
            if any(node.lineno <= line <= end for line in lines):
                return "nested_function"
    return None


def _escapes(statements: Sequence[ast.stmt]) -> bool:
    """`break`/`continue` that would leave a cut (not inside a loop in it)."""

    def visit(node: ast.AST, in_loop: bool) -> bool:
        if isinstance(node, (ast.Break, ast.Continue)) and not in_loop:
            return True
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
        ):
            return False
        inner = in_loop or isinstance(node, (ast.For, ast.AsyncFor, ast.While))
        for child in ast.iter_child_nodes(node):
            if (
                isinstance(node, (ast.For, ast.AsyncFor, ast.While))
                and child in node.orelse
            ):
                if visit(child, in_loop):
                    return True
            elif visit(child, inner):
                return True
        return False

    return any(visit(statement, False) for statement in statements)


def _header_lines(node: ast.stmt) -> set[int]:
    """Lines of a compound statement's header expressions."""
    exprs: list[ast.AST] = []
    if isinstance(node, (ast.If, ast.While)):
        exprs = [node.test]
    elif isinstance(node, (ast.For, ast.AsyncFor)):
        exprs = [node.iter, node.target]
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        exprs = [item for item in node.items]
    elif isinstance(node, (ast.Try, ast.TryStar)):
        exprs = [handler.type for handler in node.handlers if handler.type is not None]
    lines: set[int] = set()
    for expr in exprs:
        for item in ast.walk(expr):
            start = getattr(item, "lineno", None)
            if isinstance(start, int):
                end = getattr(item, "end_lineno", None)
                lines.update(range(start, (end if isinstance(end, int) else start) + 1))
    return lines


def _bodies(node: ast.stmt) -> dict[str, list[ast.stmt]]:
    if isinstance(node, ast.If):
        return {"body": node.body, "orelse": node.orelse}
    if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
        return {"body": node.body, "orelse": node.orelse}
    if isinstance(node, (ast.With, ast.AsyncWith)):
        return {"body": node.body}
    if isinstance(node, (ast.Try, ast.TryStar)):
        out = {"body": node.body, "orelse": node.orelse, "finalbody": node.finalbody}
        for index, handler in enumerate(node.handlers):
            out[f"handlers.{index}"] = handler.body
        return out
    return {}


# Partitioning --------------------------------------------------------------


@dataclass
class _Atom:
    statements: list[ast.stmt]

    @property
    def first(self) -> int:
        return self.statements[0].lineno

    @property
    def last(self) -> int:
        return max(getattr(s, "end_lineno", s.lineno) for s in self.statements)


def _atoms(statements: Sequence[ast.stmt]) -> list[_Atom]:
    atoms: list[_Atom] = []
    for statement in statements:
        if atoms and atoms[-1].last >= statement.lineno:
            atoms[-1].statements.append(statement)
        else:
            atoms.append(_Atom([statement]))
    return atoms


class _Builder:
    def __init__(
        self, tool: str, entry: str, accesses: list[Located], coarsen: int = 0
    ) -> None:
        self.coarsen = coarsen
        self.tool = tool
        self.entry = entry
        self.accesses = accesses
        self.pending: list[tuple[list[Located], list[int], tuple, tuple[int, int]]] = []
        self.order: list[Unit | None] = []

    def within(self, first: int, last: int) -> list[Located]:
        return [item for item in self.accesses if first <= item.line <= last]

    def build(self, statements: Sequence[ast.stmt], path: tuple) -> list[Node]:
        nodes: list[Node] = []
        run: list[_Atom] = []
        run_grants: frozenset | None = None

        def flush() -> None:
            nonlocal run, run_grants
            if run:
                nodes.append(self.unit(run, path))
            run, run_grants = [], None

        for atom in _atoms(statements):
            found = self.within(atom.first, atom.last)
            grants = frozenset(item.access.grant for item in found)
            statement = atom.statements[0]
            if (
                self.coarsen < 1
                and len(grants) > 1
                and len(atom.statements) == 1
                and isinstance(statement, _COMPOUND)
                and not (_header_lines(statement) & {item.line for item in found})
                and not any(_escapes(body) for body in _bodies(statement).values())
            ):
                flush()
                position = statements.index(statement)
                nodes.append(
                    Descend(
                        statement.lineno,
                        type(statement).__name__,
                        {
                            name: self.build(body, path + ((position, name),))
                            for name, body in _bodies(statement).items()
                            if body
                        },
                        path,
                    )
                )
                continue
            if run and grants == run_grants and len(grants) <= 1:
                run.append(atom)
                continue
            if self.coarsen >= 2 and run and (not grants or not run_grants):
                # Level 2: statements without accesses join their neighbours.
                run.append(atom)
                run_grants = run_grants or grants
                continue
            flush()
            run, run_grants = [atom], grants
        flush()
        return nodes

    def unit(self, atoms: list[_Atom], path: tuple) -> Unit:
        first, last = atoms[0].first, atoms[-1].last
        found = self.within(first, last)
        lines = [atom.first for atom in atoms]
        unit = Unit(
            Partition(partition_id(self.tool, 1, "none"), 1, None, None, (first, last)),
            lines,
            path,
        )
        self.pending.append((found, lines, path, (first, last)))
        self.order.append(unit)
        return unit


def _assigned_names(statements: Sequence[ast.stmt]) -> set[str]:
    return writes(statements)


def build_plan(
    source: str,
    entry: str,
    accesses: Sequence[Located],
    *,
    tool: str | None = None,
    filename: str = "<tool>",
    coarsen: int = 0,
    nested: Mapping[str, Sequence[Located]] | None = None,
    depth: int = MAX_NESTING,
    outer: Sequence[Located] = (),
    root: str | None = None,
) -> Plan:
    """Partition function `entry` (see `_build_plan`); with `outer`, the tool's
    own decorators get partition 0 (reason `decorator`, D60)."""
    plan = _build_plan(
        source, entry, accesses, tool=tool, filename=filename, coarsen=coarsen,
        nested=nested, depth=depth, root=root,
    )  # fmt: skip
    if outer:
        items = [item.access for item in outer]
        part = _make_partition(plan.tool, 0, items, (0, 0), "mixed", "decorator")
        plan.partitions.insert(0, part)
        plan.call_accesses = items + plan.call_accesses
    return plan


def _build_plan(
    source: str,
    entry: str,
    accesses: Sequence[Located],
    *,
    tool: str | None = None,
    filename: str = "<tool>",
    coarsen: int = 0,
    nested: Mapping[str, Sequence[Located]] | None = None,
    depth: int = MAX_NESTING,
    root: str | None = None,
) -> Plan:
    """Partition function `entry` of `source` given its located accesses.

    `coarsen` is used by differential testing after a mismatch: 1 stops
    descending into compound statements and helpers, 2 also folds statements
    without accesses into a neighbouring partition, 3 makes the tool one
    partition.

    `nested` maps helper names to their own located accesses, found with the
    helper as entry (`pipeline.locate`). A `mixed_helper` cut that calls
    exactly one of them is partitioned inside the helper instead, to `depth`
    levels (D50).
    """
    tree = ast.parse(source)
    function = find_function(tree, entry)
    tool = tool or entry
    accesses = list(accesses)
    body = list(function.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
    ):
        if isinstance(body[0].value.value, str):
            body = body[1:]  # the docstring stays with the driver
    whole = _whole_reason(function, accesses) or ("difftest" if coarsen >= 3 else None)
    warnings: list[str] = []
    if whole is not None or not body:
        items = [item.access for item in accesses]
        suffix = partition_suffix(items)
        first = body[0].lineno if body else function.lineno
        last = function.end_lineno or first
        part = _make_partition(tool, 1, items, (first, last), suffix, whole or "empty")
        unit = Unit(part, [s.lineno for s in body], ())
        return Plan(
            tool,
            filename,
            [unit],
            [part],
            whole=whole,
            warnings=warnings,
            coarsen=coarsen,
            entry=entry,
            call_accesses=list(items),
        )
    builder = _Builder(tool, entry, accesses, coarsen)
    nodes = builder.build(body, ())
    # Number partitions in source order and resolve `local__` parameters.
    statements_by_line: dict[int, ast.stmt] = {}
    for node in ast.walk(function):
        if isinstance(node, ast.stmt):
            statements_by_line.setdefault(node.lineno, node)
    assigned: list[tuple[int, set[str]]] = []
    partitions: list[Partition] = []
    units = [unit for unit in builder.order if unit is not None]
    units.sort(key=lambda unit: unit.partition.stmt_span[0])
    pending = {id(unit): data for unit, data in zip(builder.order, builder.pending)}
    for index, unit in enumerate(units, start=1):
        found, lines, _, span = pending[id(unit)]
        own = _assigned_names(
            [s for line, s in statements_by_line.items() if span[0] <= line <= span[1]]
        )
        items = []
        for item in found:
            access = _resolve_locals(item.access, own, assigned, warnings)
            items.append(access)
        suffix = partition_suffix(items)
        reason = None
        if suffix == "mixed":
            helpers = any(item.function.rpartition(".")[2] != entry for item in items)
            reason = "mixed_helper" if helpers else "one_statement"
        part = _make_partition(tool, index, items, span, suffix, reason)
        unit.partition = part
        partitions.append(part)
        assigned.append((index, own))
    plan = Plan(
        tool,
        filename,
        nodes,
        partitions,
        whole=None,
        warnings=warnings,
        coarsen=coarsen,
        entry=entry,
    )
    plan.call_accesses = [a for part in partitions for a in part.accesses]
    if nested and coarsen < 1 and depth > 0:
        _descend_helpers(
            plan,
            tree,
            function,
            source,
            statements_by_line,
            nested,
            depth,
            root or plan.tool,
        )
    return plan


def _descend_helpers(
    plan: Plan,
    tree: ast.Module,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    source: str,
    statements_by_line: dict[int, ast.stmt],
    nested: Mapping[str, Sequence[Located]],
    depth: int,
    root: str,
) -> None:
    """Partition inside the one helper a `mixed_helper` cut calls (D50).

    The helper's partitions are named `{root}__{helper}__p{m}` whatever the
    call chain, so a helper reached from several places is one plan.
    """
    units = {unit.partition.id: unit for unit in iter_units(plan.nodes)}
    added: list[Partition] = []
    for position, part in enumerate(list(plan.partitions)):
        if part.coarsened != "mixed_helper":
            continue
        span = part.stmt_span
        statements = [
            s for line, s in statements_by_line.items() if span[0] <= line <= span[1]
        ]
        helper, why = _single_helper(tree, function, statements, nested)
        if helper is None:
            plan.warnings.append(f"{part.id}: helper kept whole ({why})")
            continue
        sub = build_plan(
            source,
            helper,
            nested[helper],
            tool=f"{root}__{helper}",
            filename=plan.filename,
            nested=nested,
            depth=depth - 1,
            root=root,
        )
        if sub.whole is not None:
            plan.warnings.append(f"{part.id}: helper {helper} kept whole ({sub.whole})")
            continue
        # Everything the cut reached that no nested partition holds stays
        # with the calling statement: its own accesses, and any made by other
        # calls in the same statements (e.g. a loop that also calls
        # `asyncio.to_thread(searcher.search, ...)`), which would otherwise
        # be dropped from every grant.
        inside = {
            (access.site, access.action)
            for nested_part in sub.partitions
            for access in nested_part.accesses
        }
        own = [
            access
            for access in part.accesses
            if (access.site, access.action) not in inside
        ]
        offloaded = [a for a in own if a.source == "tracer"]
        if offloaded:
            # Traced at the calling statement because the work ran on another
            # thread or task (`run_in_executor`, D60): made inside the helper,
            # but not placed in any of its statements. Keep the helper whole.
            plan.warnings.append(
                f"{part.id}: helper {helper} kept whole (offloaded accesses: "
                + ", ".join(f"{a.action.value} {a.site}" for a in offloaded)
                + ")"
            )
            continue
        suffix = partition_suffix(own)
        outer = _make_partition(
            plan.tool,
            part.index,
            own,
            span,
            suffix,
            "one_statement" if suffix == "mixed" else None,
        )
        units[part.id].partition = outer
        plan.partitions[position] = outer
        plan.nested.append((outer.id, sub))
        plan.warnings.append(
            f"{part.id}: partitioned inside helper {helper} as {outer.id} "
            f"with {len(sub.partitions)} nested partitions"
        )
        plan.warnings.extend(sub.warnings)
        added.extend(sub.partitions)
    known = {part.id for part in plan.partitions}
    for part in added:
        if part.id not in known:
            known.add(part.id)
            plan.partitions.append(part)


def _single_helper(
    tree: ast.Module,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    statements: Sequence[ast.stmt],
    nested: Mapping[str, Sequence[Located]],
) -> tuple[str | None, str]:
    """The one located helper `statements` call, or `None` and why not."""
    names: set[str] = set()
    for statement in statements:
        for node in _walk_no_nested(statement):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in nested:
                names.add(func.id)
            elif (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in ("self", "cls")
                and func.attr in nested
            ):
                names.add(func.attr)
    if not names:
        return None, "no located helper is called"
    if len(names) > 1:
        return None, "several helpers: " + ", ".join(sorted(names))
    name = names.pop()
    try:
        helper = find_function(tree, name)
    except LookupError as exc:
        return None, str(exc)
    for node in ast.walk(helper):
        if isinstance(node, ast.Name) and node.id in ("super", "__class__"):
            return None, "uses super() or __class__"
        if isinstance(node, ast.Call):
            func = node.func
            called = (
                func.id
                if isinstance(func, ast.Name)
                else func.attr
                if isinstance(func, ast.Attribute)
                else None
            )
            if called in (name, function.name):
                return None, "recursive"
    return name, ""


def _resolve_locals(
    access: ResourceAccess,
    own: set[str],
    assigned: list[tuple[int, set[str]]],
    warnings: list[str],
) -> ResourceAccess:
    pattern = access.pattern
    renames: dict[str, str] = {}
    widen = False
    for name in access.inputs_used:
        source, var = split_parameter_name(name)
        if source != "local":
            continue
        if var in own:
            widen = True
            continue
        producer = next((k for k, names in reversed(assigned) if var in names), None)
        renames[name] = parameter_name(f"p{producer}", var) if producer else name
    inputs = tuple(sorted({renames.get(name, name) for name in access.inputs_used}))
    if pattern is not None:
        if widen and pattern.parameters:
            own_names = {
                name
                for name in access.inputs_used
                if split_parameter_name(name)[0] == "local"
                and split_parameter_name(name)[1] in own
            }
            prefix = None
            if pattern.kind == "path":
                prefix = prefix_before(pattern.manifest, own_names)
                if prefix is None and access.expanded is not None:
                    own_names = {
                        name
                        for name in manifest_parameters(access.expanded)
                        if split_parameter_name(name)[0] == "local"
                        and split_parameter_name(name)[1] in own
                    }
                    prefix = prefix_before(access.expanded, own_names)
                    for name in manifest_parameters(prefix or ""):
                        source, var = split_parameter_name(name)
                        if source == "local" and name not in renames:
                            producer = next(
                                (k for k, names in reversed(assigned) if var in names),
                                None,
                            )
                            renames[name] = (
                                parameter_name(f"p{producer}", var)
                                if producer
                                else name
                            )
            if prefix is not None:
                for old, new in renames.items():
                    prefix = prefix.replace("@{" + old + "}", "@{" + new + "}")
            warnings.append(
                f"{access.site}: {access.action.value} uses a value its own partition "
                f"assigns; pattern widened to {prefix or ANY}"
            )
            pattern = ResourcePattern.of(
                KINDS[access.action.class_name or ""],
                prefix or ANY,
                arg_bound=pattern.arg_bound,
            )
            if prefix is not None:
                inputs = tuple(sorted(pattern.parameters))
        else:
            text = pattern.manifest
            for old, new in renames.items():
                text = text.replace("@{" + old + "}", "@{" + new + "}")
            pattern = ResourcePattern.of(
                pattern.kind, text, arg_bound=pattern.arg_bound
            )
    return replace(access, pattern=pattern, inputs_used=inputs)


def _make_partition(
    tool: str,
    index: int,
    accesses: list[ResourceAccess],
    span: tuple[int, int],
    suffix: str,
    reason: str | None,
) -> Partition:
    if suffix in ("none", "mixed"):
        action = pattern = None
    else:
        action, pattern = accesses[0].grant
    if suffix != "mixed":
        reason = None if suffix == "none" or reason in (None, "empty") else reason
    return Partition(
        partition_id(tool, index, suffix),
        index,
        action if isinstance(action, Action) else None,
        pattern,
        span,
        list(accesses),
        coarsened=reason if suffix == "mixed" else None,
    )


def iter_units(nodes: Sequence[Node]):
    for node in nodes:
        if isinstance(node, Unit):
            yield node
        else:
            for body in node.bodies.values():
                yield from iter_units(body)


__all__ = ["Descend", "Plan", "Unit", "build_plan", "iter_units"]
