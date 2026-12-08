"""Phase 4: rewrite a tool into partition functions plus a driver (LibCST).

Each partition becomes a module-level function `{tool}__p{k}_{action}`
whose parameters are its inputs, named `{source}__{var}`. It starts by
binding each parameter to the original variable name, runs the original
statements unchanged except for `return`, and ends by returning
`(status, value, *outputs)`: status 1 means the original code returned
`value`. The driver keeps the tool's name, signature, decorators and
docstring, calls each partition inside `partition(id, inputs)`, returns when
a partition returned, and copies outputs back.

Liveness is computed on names: a partition's inputs are the function's local
names it reads; its outputs are local names it assigns that are read
anywhere else in the function. A variable unbound at a cut travels as
`UNSET` and stays unbound on the other side.

Labels: an input `x` is `p{k}__x` for the latest earlier partition that
assigns it, `arg__x` for a tool parameter not yet reassigned, and
`local__x` for a value only the driver assigns (a loop target, say). These
match the names in the partition's manifest patterns (`partition.py`); the
rewrite checks it.

Generators are not rewritten (`RewriteError`). Originals are never
modified; the output is deterministic.
"""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass

import libcst as cst
from libcst.metadata import MetadataWrapper, PositionProvider

from toolpartition.names import SCOPES as _SCOPES
from toolpartition.names import find_function
from toolpartition.names import walk_scope as _walk_scope
from toolpartition.names import writes as _writes
from toolpartition.partition import Descend, Plan, Unit, iter_units
from toolpartition.vocab import parameter_name, split_parameter_name

PRELUDE = (
    "from toolpartition.runtime import UNSET as __tp_UNSET\n"
    "from toolpartition.runtime import partition as __tp_partition\n"
    "from toolpartition.runtime import value as __tp_value\n"
)


class RewriteError(ValueError):
    """The tool cannot be rewritten safely."""


@dataclass
class _UnitInfo:
    unit: Unit
    statements: list[ast.stmt]
    inputs: list[str]
    outputs: list[str]
    labels: dict[str, str]
    returns: bool
    bindings: dict[str, str]  # manifest parameter -> driver variable


def _reads(statements: Sequence[ast.AST]) -> list[tuple[str, int]]:
    out = []
    for statement in statements:
        for node in ast.walk(statement):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Load, ast.Del)):
                out.append((node.id, node.lineno))
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                out.append((node.target.id, node.target.lineno))
    return out


def _has_return(statements: Sequence[ast.stmt]) -> bool:
    return any(
        isinstance(node, ast.Return) for s in statements for node in _walk_scope(s)
    )


def _bodies_of(function: ast.AST) -> list[list[ast.stmt]]:
    bodies = []
    for node in _walk_scope(function):
        for name in ("body", "orelse", "finalbody"):
            value = getattr(node, name, None)
            if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                if node is function or not isinstance(node, _SCOPES):
                    bodies.append(value)
        if isinstance(node, ast.ExceptHandler):
            bodies.append(node.body)
    return bodies


def _driver_assigned(function: ast.AST, before: int) -> set[str]:
    """Names bound by compound-statement headers kept in the driver."""
    names: set[str] = set()
    for node in _walk_scope(function):
        line = getattr(node, "lineno", 0)
        if line >= before:
            continue
        targets: list[ast.AST] = []
        if isinstance(node, (ast.For, ast.AsyncFor)):
            targets = [node.target]
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            targets = [item.optional_vars for item in node.items if item.optional_vars]
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        for target in targets:
            for item in ast.walk(target):
                if isinstance(item, ast.Name):
                    names.add(item.id)
    return names


def _analyze(
    function: ast.FunctionDef | ast.AsyncFunctionDef, plan: Plan
) -> list[_UnitInfo]:
    params = {
        arg.arg
        for arg in (
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
            *([function.args.vararg] if function.args.vararg else []),
            *([function.args.kwarg] if function.args.kwarg else []),
        )
    }
    local_names = params | _writes(function.body)
    by_line: dict[int, list[ast.stmt]] = {}
    for body in _bodies_of(function):
        for statement in body:
            by_line.setdefault(statement.lineno, body)
    all_reads = _reads(function.body)
    infos: list[_UnitInfo] = []
    assigned: list[tuple[int, set[str]]] = []
    units = sorted(iter_units(plan.nodes), key=lambda item: item.partition.stmt_span)
    for unit in units:
        index = unit.partition.index
        first, last = unit.partition.stmt_span
        if plan.whole is not None:
            body = [s for s in function.body if not _is_docstring(s, function)]
        else:
            body = by_line.get(unit.lines[0])
            if body is None:
                raise RewriteError(f"no statement at line {unit.lines[0]}")
            body = [s for s in body if first <= s.lineno <= last]
        reads = {name for name, _ in _reads(body)} & local_names
        writes = _writes(body) & local_names
        elsewhere = {name for name, line in all_reads if not first <= line <= last}
        outputs = sorted(writes & elsewhere)
        inputs = sorted(reads | (writes & params & elsewhere) - {""})
        driver = _driver_assigned(function, first)
        labels = {}
        for var in inputs:
            producer = next(
                (k for k, names in reversed(assigned) if var in names), None
            )
            if producer is not None:
                labels[var] = parameter_name(f"p{producer}", var)
            elif var in params and var not in driver:
                labels[var] = parameter_name("arg", var)
            else:
                labels[var] = parameter_name("local", var)
        # Binding inputs come from the manifest patterns themselves: the
        # locator may inline a variable (`path`) as the values it was built
        # from (`~/docs/@{arg__name}`), which the partition never reads.
        bindings: dict[str, str] = {}
        for access in unit.partition.accesses:
            if access.pattern is None:
                continue
            for name in access.pattern.parameters:
                source, var = split_parameter_name(name)
                if source == "arg" and var not in params:
                    raise RewriteError(
                        f"{unit.partition.id}: {name} is not a parameter"
                    )
                bindings[name] = var
        infos.append(
            _UnitInfo(unit, body, inputs, outputs, labels, _has_return(body), bindings)
        )
        assigned.append((index, writes))
    return infos


def _is_docstring(statement: ast.stmt, function: ast.AST) -> bool:
    body = getattr(function, "body", [])
    return (
        bool(body)
        and statement is body[0]
        and isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and isinstance(statement.value.value, str)
    )


class _Returns(cst.CSTTransformer):
    """`return x` becomes `return (1, x)` outside nested scopes."""

    def __init__(self) -> None:
        self.depth = 0

    def visit_FunctionDef(self, node: cst.FunctionDef) -> bool:
        self.depth += 1
        return True

    def leave_FunctionDef(
        self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
    ) -> cst.BaseStatement:
        self.depth -= 1
        return updated_node

    def visit_Lambda(self, node: cst.Lambda) -> bool:
        return False

    def visit_ClassDef(self, node: cst.ClassDef) -> bool:
        return False

    def leave_Return(
        self, original_node: cst.Return, updated_node: cst.Return
    ) -> cst.Return:
        if self.depth:
            return updated_node
        value = (
            updated_node.value if updated_node.value is not None else cst.Name("None")
        )
        if isinstance(value, cst.Tuple) and not value.lpar:
            # `return a, b` returns one tuple: keep it one element.
            value = value.with_changes(lpar=[cst.LeftParen()], rpar=[cst.RightParen()])
        return updated_node.with_changes(
            value=cst.Tuple(
                [cst.Element(cst.Integer("1")), cst.Element(value)],
                lpar=[cst.LeftParen()],
                rpar=[cst.RightParen()],
            )
        )


def _partition_function(
    info: _UnitInfo, statements: list[cst.CSTNode], is_async: bool
) -> cst.FunctionDef:
    ordered = sorted(info.inputs, key=lambda var: info.labels[var])
    params = ", ".join(info.labels[var] for var in ordered)
    prologue = []
    for var in ordered:
        label = info.labels[var]
        if label.startswith("arg__"):
            prologue.append(f"{var} = {label}")
        else:
            prologue.append(f"if {label} is not __tp_UNSET:\n    {var} = {label}")
    outputs = "".join(f", __tp_value(lambda: {var})" for var in info.outputs)
    head = "async def" if is_async else "def"
    text = f"{head} {info.unit.partition.id}({params}):\n    pass\n"
    template = cst.parse_statement(text)
    assert isinstance(template, cst.FunctionDef)
    body: list[cst.BaseStatement] = [
        cst.parse_statement(line + "\n") for line in prologue
    ]
    transformer = _Returns()
    for statement in statements:
        visited = statement.visit(transformer)
        assert isinstance(visited, cst.BaseStatement)
        body.append(visited)
    if not (info.statements and isinstance(info.statements[-1], ast.Return)):
        body.append(cst.parse_statement(f"return (0, None{outputs})\n"))
    return template.with_changes(
        body=cst.IndentedBlock(body=body),
        leading_lines=[cst.EmptyLine(), cst.EmptyLine()],
    )


def _driver_snippet(info: _UnitInfo, is_async: bool) -> list[cst.BaseStatement]:
    entries = []
    for var in sorted(info.inputs, key=lambda var: info.labels[var]):
        label = info.labels[var]
        if label.startswith("arg__"):
            entries.append(f'"{label}": {var}')
        else:
            entries.append(f'"{label}": __tp_value(lambda: {var})')
    pid = info.unit.partition.id
    call = f"await {pid}(**__tp_in)" if is_async else f"{pid}(**__tp_in)"
    extra = []
    for name, var in sorted(info.bindings.items()):
        if name in info.labels.values():
            continue
        value = var if name.startswith("arg__") else f"__tp_value(lambda: {var})"
        extra.append(f'"{name}": {value}')
    bound = "{**__tp_in, " + ", ".join(extra) + "}" if extra else "__tp_in"
    lines = [
        "__tp_in = {" + ", ".join(entries) + "}",
        f'with __tp_partition("{pid}", {bound}):\n    __tp_out = {call}',
    ]
    if info.returns:
        lines.append("if __tp_out[0]:\n    return __tp_out[1]")
    for position, var in enumerate(info.outputs, start=2):
        lines.append(
            f"if __tp_out[{position}] is not __tp_UNSET:\n    {var} = __tp_out[{position}]"
        )
    return [cst.parse_statement(line + "\n") for line in lines]


class _Rewriter:
    def __init__(
        self, wrapper: MetadataWrapper, infos: list[_UnitInfo], is_async: bool
    ):
        self.positions = wrapper.resolve(PositionProvider)
        self.infos = infos
        self.is_async = is_async
        self.by_unit_line = {info.unit.lines[0]: info for info in infos}
        self.spans = [(info.unit.partition.stmt_span, info) for info in infos]
        self.extracted: dict[str, list[cst.CSTNode]] = {}

    def line(self, node: cst.CSTNode) -> int:
        return self.positions[node].start.line

    def unit_of(self, line: int) -> _UnitInfo | None:
        for (first, last), info in self.spans:
            if first <= line <= last:
                return info
        return None

    def body(
        self, statements: Sequence[cst.BaseStatement], descends: dict[int, Descend]
    ):
        out: list[cst.BaseStatement] = []
        for statement in statements:
            line = self.line(statement)
            if line in descends:
                out.append(self.descend(statement, descends[line]))
                continue
            info = self.unit_of(line)
            if info is None:
                out.append(statement)
                continue
            pid = info.unit.partition.id
            if pid not in self.extracted:
                self.extracted[pid] = []
                out.extend(_driver_snippet(info, self.is_async))
            self.extracted[pid].append(statement)
        return out

    def block(self, block, node: Descend, name: str):
        children = {
            child.line: child
            for child in node.bodies.get(name, [])
            if isinstance(child, Descend)
        }
        if not isinstance(block, cst.IndentedBlock):
            raise RewriteError("single-line compound statements are not supported")
        return block.with_changes(body=self.body(block.body, children))

    def descend(self, statement: cst.BaseStatement, node: Descend) -> cst.BaseStatement:
        if isinstance(statement, cst.If):
            return self._if(statement, node)
        if isinstance(statement, (cst.For, cst.While)):
            orelse = statement.orelse
            if orelse is not None:
                orelse = orelse.with_changes(
                    body=self.block(orelse.body, node, "orelse")
                )
            return statement.with_changes(
                body=self.block(statement.body, node, "body"), orelse=orelse
            )
        if isinstance(statement, cst.With):
            return statement.with_changes(body=self.block(statement.body, node, "body"))
        if isinstance(statement, (cst.Try, cst.TryStar)):
            handlers = [
                handler.with_changes(
                    body=self.block(handler.body, node, f"handlers.{i}")
                )
                for i, handler in enumerate(statement.handlers)
            ]
            orelse = statement.orelse
            if orelse is not None:
                orelse = orelse.with_changes(
                    body=self.block(orelse.body, node, "orelse")
                )
            final = statement.finalbody
            if final is not None:
                final = final.with_changes(
                    body=self.block(final.body, node, "finalbody")
                )
            return statement.with_changes(
                body=self.block(statement.body, node, "body"),
                handlers=handlers,
                orelse=orelse,
                finalbody=final,
            )
        raise RewriteError(f"cannot descend into {type(statement).__name__}")

    def _if(self, statement: cst.If, node: Descend) -> cst.If:
        body = self.block(statement.body, node, "body")
        orelse = statement.orelse
        if isinstance(orelse, cst.Else):
            orelse = orelse.with_changes(body=self.block(orelse.body, node, "orelse"))
        elif isinstance(orelse, cst.If):
            children = node.bodies.get("orelse", [])
            inner = next(
                (
                    c
                    for c in children
                    if isinstance(c, Descend) and c.line == self.line(orelse)
                ),
                None,
            )
            if inner is not None:
                orelse = self._if(orelse, inner)
            elif self.unit_of(self.line(orelse)) is not None:
                # An `elif` that is a whole partition: becomes `else:` + call.
                info = self.unit_of(self.line(orelse))
                assert info is not None
                pid = info.unit.partition.id
                self.extracted.setdefault(pid, []).append(orelse)
                orelse = cst.Else(
                    body=cst.IndentedBlock(body=_driver_snippet(info, self.is_async))
                )
        return statement.with_changes(body=body, orelse=orelse)


def rewrite_plan(source: str, plan: Plan) -> str:
    """The rewritten module for `plan` and every helper plan nested in it.

    Functions are rewritten from the last in the file to the first, so each
    rewrite leaves the lines of the ones still to come unchanged; the prelude
    is added once, at the end (D50).
    """
    tree = ast.parse(source)
    plans = plan.plans()
    order = sorted(
        plans, key=lambda item: find_function(tree, item.entry).lineno, reverse=True
    )
    for index, item in enumerate(order):
        source = rewrite(source, item, item.entry, prelude=index == len(order) - 1)
    return source


def rewrite(source: str, plan: Plan, entry: str, *, prelude: bool = True) -> str:
    """The rewritten module source for `plan`."""
    tree = ast.parse(source)
    function = find_function(tree, entry)
    if plan.whole == "generator":
        raise RewriteError("generator tools are not rewritten")
    is_async = isinstance(function, ast.AsyncFunctionDef)
    infos = _analyze(function, plan)
    module = cst.parse_module(source)
    wrapper = MetadataWrapper(module)
    module = wrapper.module
    rewriter = _Rewriter(wrapper, infos, is_async)
    top_level = function in tree.body
    # A method: partition functions cannot live in the class body (a method's
    # code does not see class-scope names), so they are hoisted to the scope
    # enclosing the class, right after it.
    owner = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef) and function in node.body
        ),
        None,
    )
    if owner is not None:
        _check_hoistable(function)
    hoisted: list[cst.BaseStatement] = []
    replaced: list[bool] = []

    def replacement(statement: cst.FunctionDef) -> list[cst.BaseStatement]:
        block = statement.body
        assert isinstance(block, cst.IndentedBlock)
        statements = list(block.body)
        docstring = []
        if statements and _is_cst_docstring(statements[0]):
            docstring = [statements.pop(0)]
        top = {node.line: node for node in plan.nodes if isinstance(node, Descend)}
        if plan.whole is not None:
            info = infos[0]
            rewriter.extracted[info.unit.partition.id] = list(statements)
            driver_body = docstring + _driver_snippet(info, is_async)
        else:
            driver_body = docstring + rewriter.body(statements, top)
        spacing = [cst.EmptyLine(), cst.EmptyLine()] if top_level else [cst.EmptyLine()]
        outer = owner is not None and owner in tree.body
        part_spacing = (
            [cst.EmptyLine(), cst.EmptyLine()]
            if outer or (owner is None and top_level)
            else [cst.EmptyLine()]
        )
        parts: list[cst.BaseStatement] = []
        for info in infos:
            pid = info.unit.partition.id
            node = _partition_function(info, rewriter.extracted.get(pid, []), is_async)
            parts.append(node.with_changes(leading_lines=part_spacing))
        driver = statement.with_changes(
            body=block.with_changes(body=driver_body),
            leading_lines=statement.leading_lines if owner is not None else spacing,
        )
        replaced.append(True)
        if owner is not None:
            hoisted.extend(parts)
            return [driver]
        return [*parts, driver]

    class _Replace(cst.CSTTransformer):
        def leave_FunctionDef(
            self, original_node: cst.FunctionDef, updated_node: cst.FunctionDef
        ) -> cst.BaseStatement | cst.FlattenSentinel[cst.BaseStatement]:
            if original_node.name.value != entry or replaced:
                return updated_node
            if rewriter.positions[original_node].start.line > function.lineno or (
                rewriter.positions[original_node].end.line < function.lineno
            ):
                return updated_node
            # Rebuild from the original node: the rewriter keys statements by
            # their original positions.
            return cst.FlattenSentinel(replacement(original_node))

        def leave_ClassDef(
            self, original_node: cst.ClassDef, updated_node: cst.ClassDef
        ) -> cst.BaseStatement | cst.FlattenSentinel[cst.BaseStatement]:
            if not hoisted:
                return updated_node
            moved = list(hoisted)
            hoisted.clear()
            # Inside a class body `__tp_x` is name-mangled to `_Class__tp_x`;
            # alias the runtime helpers under the mangled names.
            mangled = "_" + original_node.name.value.lstrip("_")
            aliases = cst.parse_module(
                "".join(
                    f"{mangled}__tp_{name} = __tp_{name}\n"
                    for name in ("UNSET", "partition", "value")
                )
            ).body
            return cst.FlattenSentinel([updated_node, *moved, *aliases])

    module = module.visit(_Replace())
    if not replaced:
        raise RewriteError(f"function {entry} not found in the source")
    if not prelude:
        return module.code
    new_body: list[cst.CSTNode] = []
    inserted = False
    for index, statement in enumerate(module.body):
        if not inserted and not _is_preamble(statement, index):
            new_body.extend(cst.parse_module(PRELUDE).body)
            inserted = True
        new_body.append(statement)
    return module.with_changes(body=new_body).code


def _check_hoistable(function: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    """Refuse a method whose code depends on being inside its class body."""
    for node in ast.walk(function):
        if isinstance(node, ast.Name) and node.id in ("super", "__class__"):
            raise RewriteError("method uses super() or __class__")
        name = (
            node.attr
            if isinstance(node, ast.Attribute)
            else node.id
            if isinstance(node, ast.Name)
            else ""
        )
        if name.startswith("__") and not name.endswith("__"):
            raise RewriteError(f"method uses the class-private name {name}")


def _is_cst_docstring(statement: cst.CSTNode) -> bool:
    return (
        isinstance(statement, cst.SimpleStatementLine)
        and len(statement.body) == 1
        and isinstance(statement.body[0], cst.Expr)
        and isinstance(
            statement.body[0].value, (cst.SimpleString, cst.ConcatenatedString)
        )
    )


def _is_preamble(statement: cst.CSTNode, index: int) -> bool:
    if index == 0 and _is_cst_docstring(statement):
        return True
    return (
        isinstance(statement, cst.SimpleStatementLine)
        and len(statement.body) == 1
        and isinstance(statement.body[0], cst.ImportFrom)
        and isinstance(statement.body[0].module, cst.Name)
        and statement.body[0].module.value == "__future__"
    )


__all__ = ["PRELUDE", "RewriteError", "rewrite", "rewrite_plan"]
