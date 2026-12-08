"""Static locator: find resource accesses in a tool's source, without running it.

Ported from `security/taint_manifest/static.py` on `wip-taint-manifest`
(audited in `NOTES.md`). Changes from that version:

- sinks come from `captable.yaml` rather than hard-coded sets, which adds
  HTTP client and session methods, sockets, `os.rename`/`replace`, `shutil`
  copies and moves, `os.exec*`/`spawn*`/`posix_spawn` and asyncio processes;
- every access carries `file:line:col` and the anchor expression in the entry
  function (`Located`), so partitioning can group by statement;
- a value that the entry function holds in a local variable, and that is not
  a single literal-and-argument value, becomes the parameter `local__{name}`,
  to be bound when the partition is entered;
- each value tracks the parameters it reads directly (`refs`) and the tool
  arguments that influence it transitively (`args`), so derived resources
  keep their link to the arguments that steer them;
- `getattr` with a literal name is an attribute read, not dynamic code.

Values are tuples of parts: `("lit", text)`, `("arg", name)`,
`("local", name)` and `("unknown", why)`.
"""

from __future__ import annotations

import ast
import builtins
import re
import string
from collections.abc import Sequence
from dataclasses import dataclass, field

from toolpartition.captable import BY_MODE, Argument, Entry, Table, load_table
from toolpartition.locate import Located
from toolpartition.names import find_function, writes
from toolpartition.vocab import (
    ANY,
    PREFIX,
    Action,
    ResourceAccess,
    ResourcePattern,
    parameter_name,
)

Part = tuple[str, str]
MAX_DEPTH = 3
MAX_ALTERNATIVES = 8
_BUILTINS = frozenset(dir(builtins))
_KIND = {"fs": "path", "net": "host", "env": "variable", "proc": "program"}
_PATH_RETURNING = frozenset(
    {"joinpath", "with_name", "with_suffix", "with_stem", "expanduser", "absolute"}
)


@dataclass(frozen=True)
class V:
    """One possible value: its parts, the parameters it reads, its arguments."""

    parts: tuple[Part, ...]
    refs: frozenset[str] = frozenset()
    args: frozenset[str] = frozenset()

    @property
    def expressible(self) -> bool:
        return bool(self.parts) and all(
            kind != "unknown"
            and (
                kind != "lit"
                or not any(ch.isspace() or ord(ch) < 32 for ch in text)
                and "@{" not in text
                and "}" not in text
            )
            for kind, text in self.parts
        )

    @property
    def static(self) -> bool:
        """Only literal text and tool arguments: safe to inline at a use."""
        return self.expressible and all(k in ("lit", "arg") for k, _ in self.parts)


def lit(text: str) -> V:
    return V((("lit", text),) if text else ())


def unknown(why: str, *sources: V) -> V:
    refs = frozenset().union(*(item.refs for item in sources))
    args = frozenset().union(*(item.args for item in sources))
    return V((("unknown", why),), refs, args)


def concat(values: Sequence[V]) -> V:
    parts: list[Part] = []
    for value in values:
        for kind, text in value.parts:
            if parts and kind == "lit" and parts[-1][0] == "lit":
                parts[-1] = ("lit", parts[-1][1] + text)
            else:
                parts.append((kind, text))
    return V(
        tuple(parts),
        frozenset().union(*(item.refs for item in values)),
        frozenset().union(*(item.args for item in values)),
    )


def manifest_text(value: V) -> str:
    out = []
    for kind, text in value.parts:
        out.append(text if kind == "lit" else "@{" + parameter_name(kind, text) + "}")
    return "".join(out)


@dataclass
class StaticResult:
    """Accesses reachable from one entry function, plus notes."""

    entry: str
    filename: str
    parameters: tuple[str, ...] = ()
    accesses: list[Located] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    is_async: bool = False


class _Module:
    def __init__(self, tree: ast.Module, table: Table, filename: str) -> None:
        self.table = table
        self.filename = filename
        self.aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        self.aliases[alias.asname] = alias.name
                    else:
                        root = alias.name.split(".")[0]
                        self.aliases[root] = root
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    self.aliases[alias.asname or alias.name] = (
                        f"{node.module}.{alias.name}"
                    )
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.constants: dict[str, list[ast.expr]] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[node.name] = node
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.constants.setdefault(target.id, []).append(node.value)
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.value is not None
            ):
                self.constants.setdefault(node.target.id, []).append(node.value)
        self.result: StaticResult | None = None
        self.resolving: set[str] = set()
        self.enclosing: set[str] = set()
        # The class whose method is the entry (D42): its other methods are
        # helpers reached through `self.m(...)`, its class-level constants are
        # values of `self.NAME`, and `self.x = Ctor()` gives `self.x` a type.
        self.methods: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.class_constants: dict[str, list[ast.expr]] = {}
        self.attribute_types: dict[str, str] = {}

    def set_owner(self, owner: ast.ClassDef) -> None:
        for node in owner.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.methods[node.name] = node
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.class_constants.setdefault(target.id, []).append(
                            node.value
                        )
        probe = _Scope(self, "<class>", {}, {}, depth=MAX_DEPTH, anchor=None)
        for method in self.methods.values():
            receiver = _receiver_name(method)
            if receiver is None:
                continue
            for node in ast.walk(method):
                if not (
                    isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                ):
                    continue
                for target in node.targets:
                    if (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == receiver
                    ):
                        kind = probe.type_of(node.value)
                        if kind != "opaque":
                            self.attribute_types[target.attr] = kind


class _Scope:
    def __init__(
        self,
        module: _Module,
        function: str,
        env: dict[str, list[V]],
        types: dict[str, str],
        *,
        depth: int,
        anchor: ast.AST | None,
    ) -> None:
        self.module = module
        self.function = function
        self.env = env
        self.types = types
        self.depth = depth
        self.anchor = anchor
        self.returns: list[V] = []
        self.params: set[str] = set()
        self.receiver: str | None = None  # `self` in a method of the owner class

    def is_receiver(self, node: ast.expr) -> bool:
        return (
            self.receiver is not None
            and isinstance(node, ast.Name)
            and node.id == self.receiver
        )

    # Names ---------------------------------------------------------------

    def dotted(self, node: ast.expr) -> str | None:
        """Canonical dotted name of a module-level reference, or `None`."""
        if isinstance(node, ast.Name):
            if node.id in self.env:
                return None
            if node.id in self.module.aliases:
                return self.module.aliases[node.id]
            if node.id in self.module.functions or node.id in self.module.constants:
                return node.id
            if node.id in _BUILTINS:
                return f"builtins.{node.id}"
            return node.id
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def is_module_name(self, node: ast.expr) -> bool:
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        return (
            isinstance(root, ast.Name)
            and root.id not in self.env
            and root.id in self.module.aliases
        )

    def type_of(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return self.types.get(node.id, "opaque")
        if isinstance(node, ast.Await):
            return self.type_of(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return "path" if self.type_of(node.left) == "path" else "opaque"
        if isinstance(node, ast.Attribute) and node.attr in ("parent",):
            return self.type_of(node.value)
        if isinstance(node, ast.Attribute) and self.is_receiver(node.value):
            return self.module.attribute_types.get(node.attr, "opaque")
        if isinstance(node, ast.Call):
            name = self.dotted(node.func)
            if name is not None:
                if self.module.table.passthrough.get(
                    name
                ) == "join" and name.startswith("pathlib"):
                    return "path"
                entry = self.module.table.call(name)
                if entry is not None:
                    return entry.returns
            if isinstance(node.func, ast.Attribute):
                receiver = self.type_of(node.func.value)
                if receiver == "path" and node.func.attr in _PATH_RETURNING | {
                    "resolve"
                }:
                    return "path"
        return "opaque"

    # Accesses --------------------------------------------------------------

    def record(
        self, action: Action, values: list[V], node: ast.AST, *, url: bool = False
    ) -> None:
        result = self.module.result
        assert result is not None
        if self.function == "<module>":
            return  # runs at import, not when the tool is called
        anchor = self.anchor or node
        site = (
            f"{self.module.filename}:{getattr(node, 'lineno', 1)}:"
            f"{getattr(node, 'col_offset', 0)}"
        )
        if action is Action.UNKNOWN:
            values = [V(())]
        for value in self.limit(values):
            pattern = None
            refs: frozenset[str] = value.refs
            if action is not Action.UNKNOWN:
                kind = _KIND[action.class_name or ""]
                text = manifest_text(value) if value.expressible else ANY
                if text == ANY and url:
                    text = _literal_origin(value) or ANY
                if text == ANY and kind == "path":
                    text = _path_prefix(value) or ANY
                pattern = ResourcePattern.of(
                    kind, text, arg_bound=bool(value.args) or _has_arg(value)
                )
                refs = refs | frozenset(pattern.parameters)
            expanded = None
            if pattern is not None and pattern.kind == "path" and value.expressible:
                wide = self.expand_locals(value)
                if wide is not value and wide.expressible:
                    expanded = manifest_text(wide)
            access = ResourceAccess(
                site=site,
                function=self.function,
                action=action,
                pattern=pattern,
                source="table" if action is not Action.UNKNOWN else "unknown",
                inputs_used=tuple(sorted(refs)),
                expanded=expanded,
            )
            item = Located(
                access,
                (getattr(anchor, "lineno", 1), getattr(anchor, "col_offset", 0)),
            )
            if item not in result.accesses:
                result.accesses.append(item)

    def expand_locals(self, value: V, depth: int = MAX_DEPTH) -> V:
        """`value` with locals that hold one known value replaced by it."""
        if depth == 0 or not any(kind == "local" for kind, _ in value.parts):
            return value
        pieces: list[V] = []
        changed = False
        for kind, text in value.parts:
            held = self.env.get(text) if kind == "local" else None
            if held is not None and len(held) == 1 and held[0].expressible:
                pieces.append(self.expand_locals(held[0], depth - 1))
                changed = True
            else:
                pieces.append(V(((kind, text),)))
        return concat(pieces) if changed else value

    def note(self, what: str, node: ast.AST) -> None:
        result = self.module.result
        assert result is not None
        item = f"line {getattr(node, 'lineno', 0)}: {what}"
        if item not in result.notes:
            result.notes.append(item)

    # Expressions -----------------------------------------------------------

    def values(self, node: ast.expr | None) -> list[V]:
        """Every value `node` may evaluate to; records accesses it reaches."""
        if node is None:
            return [unknown("missing value")]
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, int, float)) and not isinstance(
                node.value, bool
            ):
                return [lit(str(node.value))]
            return [unknown("non-text constant")]
        if isinstance(node, ast.Name):
            return self.name(node)
        if isinstance(node, ast.JoinedStr):
            parts: list[list[V]] = []
            for item in node.values:
                if isinstance(item, ast.Constant):
                    parts.append([lit(str(item.value))])
                elif isinstance(item, ast.FormattedValue):
                    inner = self.values(item.value)
                    if item.format_spec is not None or item.conversion not in (
                        -1,
                        ord("s"),
                    ):
                        inner = [unknown("formatted value", *inner)]
                    parts.append(inner)
            return self.product(parts)
        if isinstance(node, ast.BinOp):
            left, right = self.values(node.left), self.values(node.right)
            if isinstance(node.op, ast.Add):
                return self.product([left, right])
            if isinstance(node.op, ast.Div) and self.type_of(node.left) == "path":
                return self.path_join([left, right])
            return [unknown("arithmetic or % formatting", *left, *right)]
        if isinstance(node, ast.IfExp):
            self.values(node.test)
            return self.limit(self.values(node.body) + self.values(node.orelse))
        if isinstance(node, ast.Await):
            return self.values(node.value)
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.Subscript):
            return self.subscript(node)
        if isinstance(node, ast.Attribute):
            if self.is_receiver(node.value):
                exprs = self.module.class_constants.get(node.attr)
                if exprs is not None and len(exprs) == 1:
                    scope = _Scope(
                        self.module, "<class>", {}, {}, depth=MAX_DEPTH, anchor=None
                    )
                    return scope.values(exprs[0])
            if self.dotted(node) is None:
                inner = self.values(node.value)
                return [unknown(f"attribute .{node.attr}", *inner)]
            return [unknown(f"attribute {self.dotted(node)}")]
        if isinstance(
            node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
        ):
            self.comprehension(node)
            return [unknown("collection")]
        if isinstance(node, ast.Lambda):
            self.nested(node.args, [ast.Return(node.body, lineno=node.lineno)])
            return [unknown("function value")]
        found: list[V] = []
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                found.extend(self.values(child))
        return [unknown(type(node).__name__.lower(), *found)]

    def name(self, node: ast.Name) -> list[V]:
        if node.id in self.env:
            values = self.env[node.id]
            if self.depth == 0 and not (len(values) == 1 and values[0].static):
                # A local of the entry function: bound at partition entry.
                args = frozenset().union(*(item.args for item in values))
                return [
                    V(
                        (("local", node.id),),
                        frozenset({parameter_name("local", node.id)}),
                        args,
                    )
                ]
            return list(values)
        if self.depth == 0 and node.id in self.module.enclosing:
            # A variable of an enclosing factory function: the driver reads
            # it through the closure, so it is bound at partition entry.
            return [
                V(
                    (("local", node.id),),
                    frozenset({parameter_name("local", node.id)}),
                    frozenset(),
                )
            ]
        exprs = self.module.constants.get(node.id)
        if exprs is not None and node.id not in self.module.resolving:
            if len(exprs) != 1:
                return [unknown(f"module name {node.id} assigned more than once")]
            self.module.resolving.add(node.id)
            try:
                scope = _Scope(
                    self.module, "<module>", {}, {}, depth=MAX_DEPTH, anchor=None
                )
                return scope.values(exprs[0])
            finally:
                self.module.resolving.discard(node.id)
        return [unknown(f"unresolved name {node.id}")]

    @staticmethod
    def limit(values: list[V]) -> list[V]:
        unique = list(dict.fromkeys(values))
        if len(unique) > MAX_ALTERNATIVES:
            return [unknown("too many alternatives", *unique)]
        return unique

    def product(self, parts: list[list[V]]) -> list[V]:
        results: list[V] = [V(())]
        for options in parts:
            results = [concat([left, right]) for left in results for right in options]
            if len(results) > MAX_ALTERNATIVES:
                return [unknown("too many alternatives", *results)]
        return self.limit(results)

    def path_join(self, args: list[list[V]]) -> list[V]:
        parts: list[list[V]] = []
        for index, options in enumerate(args):
            absolute = [
                value
                for value in options
                if value.parts
                and value.parts[0][0] == "lit"
                and value.parts[0][1].startswith(("/", "~"))
            ]
            if index and absolute and len(absolute) == len(options):
                parts = [options]
                continue
            if index:
                parts.append([lit("/")])
            parts.append(options)
        return self.product(parts)

    @staticmethod
    def argument(node: ast.Call, where: Argument | None) -> ast.expr | None:
        if where is None:
            return None
        if where.kw is not None:
            for item in node.keywords:
                if item.arg == where.kw:
                    return item.value
        if (
            where.pos is not None
            and where.pos < len(node.args)
            and not any(
                isinstance(arg, ast.Starred) for arg in node.args[: where.pos + 1]
            )
        ):
            return node.args[where.pos]
        return None

    def call(self, node: ast.Call) -> list[V]:
        table = self.module.table
        name = self.dotted(node.func)
        offloaded = self.offloaded(node, name)
        if offloaded is not None:
            # `to_thread(f, *args)` runs `f(*args)` on a worker thread: the
            # accesses are `f`'s, made at this statement.
            self.values(node.func)
            return self.call(offloaded)
        if name == "builtins.getattr" and len(node.args) >= 2:
            attr = node.args[1]
            if isinstance(attr, ast.Constant) and isinstance(attr.value, str):
                inner = self.values(node.args[0])
                return [unknown(f"attribute .{attr.value}", *inner)]
        if name is not None and table.is_unknown_module(name):
            self.record(Action.UNKNOWN, [], node)
            for arg in node.args:
                self.values(arg)
            return [unknown("dynamic code")]
        entry = table.call(name) if name is not None else None
        if entry is not None:
            return self.apply(entry, node, receiver=None)
        arguments = [self.values(arg) for arg in node.args]
        keywords = {item.arg: self.values(item.value) for item in node.keywords}
        flat = [value for group in arguments for value in group] + [
            value for group in keywords.values() for value in group
        ]
        if name is None and isinstance(node.func, ast.Attribute):
            return self.method(node, node.func, arguments, keywords)
        if name is None:
            callee = self.values(node.func)
            return [unknown("call result", *callee, *flat)]
        mode = table.passthrough.get(name)
        if mode == "first":
            return arguments[0] if arguments else [lit(".")]
        if mode == "join":
            return self.path_join(arguments) if arguments else [lit(".")]
        if name in self.module.functions:
            return self.helper(node, self.module.functions[name])
        return [unknown(f"result of {name}", *flat)]

    @staticmethod
    def offloaded(node: ast.Call, name: str | None) -> ast.Call | None:
        """The call a thread-offloading helper makes, as a plain call node."""
        args = list(node.args)
        if any(isinstance(item, ast.Starred) for item in args[:2]):
            return None
        if name in ("asyncio.to_thread", "anyio.to_thread.run_sync") and args:
            keywords = node.keywords if name == "asyncio.to_thread" else []
            target = ast.Call(func=args[0], args=args[1:], keywords=keywords)
        elif (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "run_in_executor"
            and len(args) >= 2
        ):
            target = ast.Call(func=args[1], args=args[2:], keywords=[])
        else:
            return None
        return ast.copy_location(target, node)

    def apply(self, entry: Entry, node: ast.Call, receiver: list[V] | None) -> list[V]:
        """Record the accesses a table entry describes; return its result."""
        seen: list[V] = []
        for item in node.args:
            seen.extend(self.values(item))
        for item in node.keywords:
            seen.extend(self.values(item.value))
        inputs: list[V] = list(seen) + list(receiver or [])
        for rule in entry.accesses:
            action_name = rule.action
            if action_name == Action.UNKNOWN.value:
                self.record(Action.UNKNOWN, [], node)
                continue
            values = self.select(rule.selector, node, receiver)
            inputs.extend(values)
            if entry.shell is not None and self.shell(node, entry.shell):
                values = [lit("/bin/sh")]
            if action_name == BY_MODE:
                for action in self.modes(node, entry.mode):
                    self.record(action, values, node, url=rule.url)
            else:
                self.record(Action(action_name), values, node, url=rule.url)
        if entry.passes is not None:
            expr = self.argument(node, entry.passes)
            return self.values(expr) if expr is not None else [unknown("no url")]
        return [unknown(f"result of {entry.name}", *inputs)]

    def select(self, selector, node: ast.Call, receiver: list[V] | None) -> list[V]:
        if selector.kind == "receiver":
            return receiver or [unknown("receiver")]
        if selector.kind == "fixed":
            return [lit(selector.fixed or "")]
        if selector.kind == "all":
            return [unknown("every resource")]
        expr = self.argument(node, selector.argument)
        if expr is None:
            default = selector.argument.default if selector.argument else None
            return [lit(default)] if default else [unknown("missing argument")]
        if selector.kind == "argv0":
            if isinstance(expr, (ast.List, ast.Tuple)) and expr.elts:
                if isinstance(expr.elts[0], ast.Starred):
                    return [unknown("starred argv")]
                return self.values(expr.elts[0])
            if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
                words = expr.value.split()
                return [lit(words[0])] if words else [unknown("empty command")]
            return [unknown("program in a computed argv", *self.values(expr))]
        if selector.kind == "sockaddr":
            if isinstance(expr, ast.Tuple) and expr.elts:
                return self.values(expr.elts[0])
            return [unknown("socket address", *self.values(expr))]
        return self.values(expr)

    @staticmethod
    def shell(node: ast.Call, keyword: str) -> bool:
        for item in node.keywords:
            if item.arg == keyword:
                return not (
                    isinstance(item.value, ast.Constant) and not item.value.value
                )
        return False

    def modes(self, node: ast.Call, where: Argument | None) -> list[Action]:
        expr = self.argument(node, where)
        if expr is None:
            mode = "r"
        elif isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            mode = expr.value
        else:
            return [Action.FS_READ, Action.FS_WRITE]
        actions = []
        if "+" in mode or not any(flag in mode for flag in "wax"):
            actions.append(Action.FS_READ)
        if any(flag in mode for flag in "wax+"):
            actions.append(Action.FS_WRITE)
        return actions

    def method(
        self,
        node: ast.Call,
        func: ast.Attribute,
        arguments: list[list[V]],
        keywords: dict[str | None, list[V]],
    ) -> list[V]:
        flat = [value for group in arguments for value in group]
        if self.is_receiver(func.value) and func.attr in self.module.methods:
            target = self.module.methods[func.attr]
            receiver_values = None if _is_static(target) else self.values(func.value)
            return self.helper(node, target, receiver=receiver_values)
        if self.is_module_name(func.value):
            return [unknown("call result", *flat)]
        receiver_type = self.type_of(func.value)
        receiver = self.values(func.value)
        entry = self.module.table.methods.get(func.attr)
        if entry is not None and entry.receiver in ("any", receiver_type):
            return self.apply(entry, node, receiver)
        if func.attr == "joinpath":
            return self.path_join([receiver, *arguments])
        if func.attr in _PATH_RETURNING and receiver_type == "path":
            return [unknown(f"path .{func.attr}()", *receiver, *flat)]
        if func.attr == "format" and isinstance(func.value, ast.Constant):
            return self.format(str(func.value.value), arguments, keywords)
        return [unknown(f"transform .{func.attr}()", *receiver, *flat)]

    def format(
        self,
        template: str,
        arguments: list[list[V]],
        keywords: dict[str | None, list[V]],
    ) -> list[V]:
        parts: list[list[V]] = []
        auto = 0
        try:
            fields = list(string.Formatter().parse(template))
        except ValueError:
            return [unknown("format string")]
        for text, field_name, spec, conversion in fields:
            parts.append([lit(text)])
            if field_name is None:
                continue
            if spec or conversion not in (None, "s"):
                parts.append([unknown("formatted value")])
            elif field_name == "":
                parts.append(
                    arguments[auto] if auto < len(arguments) else [unknown("field")]
                )
                auto += 1
            elif field_name.isdigit() and int(field_name) < len(arguments):
                parts.append(arguments[int(field_name)])
            elif field_name in keywords:
                parts.append(keywords[field_name])
            else:
                parts.append([unknown("format field")])
        return self.product(parts)

    def subscript(self, node: ast.Subscript) -> list[V]:
        if self.dotted(node.value) == "os.environ":
            self.record(Action.ENV_READ, self.values(node.slice), node)
            return [unknown("environment value")]
        inner = self.values(node.value) + self.values(node.slice)
        return [unknown("container lookup", *inner)]

    def helper(
        self,
        node: ast.Call,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        *,
        receiver: list[V] | None = None,
    ) -> list[V]:
        if self.depth >= MAX_DEPTH:
            self.note(f"call depth limit at {function.name}", node)
            return [unknown(f"call depth limit at {function.name}")]
        env = bind(self, function, node, receiver=receiver)
        scope = _Scope(
            self.module,
            function.name,
            env,
            {},
            depth=self.depth + 1,
            anchor=self.anchor or node,
        )
        if receiver is not None:
            scope.receiver = _receiver_name(function)
        scope.block(function.body)
        flat = [value for group in env.values() for value in group]
        if not scope.returns:
            return [unknown("no value", *flat)]
        return self.limit(scope.returns)

    # Statements --------------------------------------------------------------

    def comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp
    ) -> None:
        saved = self.env
        self.env = dict(saved)
        for generator in node.generators:
            source = self.values(generator.iter)
            self.assign(generator.target, [unknown("loop variable", *source)])
            for condition in generator.ifs:
                self.values(condition)
        if isinstance(node, ast.DictComp):
            self.values(node.key)
            self.values(node.value)
        else:
            self.values(node.elt)
        self.env = saved

    def nested(self, args: ast.arguments, body: list[ast.stmt]) -> None:
        """Analyze a nested function or lambda as code that may run."""
        saved = self.env, self.returns
        self.env = dict(saved[0])
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
            self.env[arg.arg] = [unknown("nested function parameter")]
        for extra in (args.vararg, args.kwarg):
            if extra is not None:
                self.env[extra.arg] = [unknown("variadic arguments")]
        self.returns = []
        self.block(body)
        self.env, self.returns = saved

    def assign(self, target: ast.expr, values: list[V], kind: str = "opaque") -> None:
        if isinstance(target, ast.Name):
            self.env[target.id] = values
            if kind != "opaque":
                self.types[target.id] = kind
            else:
                self.types.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.assign(item, [unknown("unpacked value", *values)])
        elif isinstance(target, ast.Starred):
            self.assign(target.value, [unknown("starred value", *values)])
        else:
            self.values(target)

    def branch(self, bodies: list[list[ast.stmt]]) -> None:
        """Run each body from the same state; merge the variables afterwards."""
        start = {key: list(value) for key, value in self.env.items()}
        start_types = dict(self.types)
        ends: list[dict[str, list[V]]] = []
        for body in bodies:
            self.env = {key: list(value) for key, value in start.items()}
            self.types = dict(start_types)
            self.block(body)
            if not (body and isinstance(body[-1], (ast.Return, ast.Raise))):
                ends.append(self.env)
        merged: dict[str, list[V]] = {}
        for end in ends:
            for key, value in end.items():
                merged[key] = self.limit(merged.get(key, []) + value)
        for key in merged:
            if any(key not in end for end in ends):
                merged[key] = self.limit(merged[key] + [unknown("maybe unassigned")])
        self.env = merged if ends else start
        self.types = start_types

    def block(self, body: Sequence[ast.stmt]) -> None:
        for statement in body:
            self.statement(statement)

    def statement(self, node: ast.stmt) -> None:
        if isinstance(node, ast.Assign):
            values = self.values(node.value)
            kind = self.type_of(node.value)
            for target in node.targets:
                self.assign(target, values, kind)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self.assign(
                    node.target, self.values(node.value), self.type_of(node.value)
                )
        elif isinstance(node, ast.AugAssign):
            current = self.values(node.target)
            added = self.values(node.value)
            if isinstance(node.op, ast.Add):
                self.assign(node.target, self.product([current, added]))
            else:
                self.assign(node.target, [unknown("arithmetic", *current, *added)])
        elif isinstance(node, ast.Expr):
            self.values(node.value)
        elif isinstance(node, ast.Return):
            if node.value is not None:
                self.returns.extend(self.values(node.value))
        elif isinstance(node, ast.Raise):
            if node.exc is not None:
                self.values(node.exc)
        elif isinstance(node, ast.If):
            self.values(node.test)
            self.branch([node.body, node.orelse])
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            source = self.values(node.iter)
            self.assign(node.target, [unknown("loop variable", *source)])
            self.branch([node.body + node.orelse, []])
        elif isinstance(node, ast.While):
            self.values(node.test)
            self.branch([node.body + node.orelse, []])
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                values = self.values(item.context_expr)
                if item.optional_vars is not None:
                    self.assign(
                        item.optional_vars, values, self.type_of(item.context_expr)
                    )
            self.block(node.body)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            bodies = [node.body + node.orelse]
            bodies += [handler.body for handler in node.handlers]
            self.branch(bodies)
            self.branch([node.finalbody])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.nested(node.args, node.body)
            self.env[node.name] = [unknown("nested function")]
        elif isinstance(node, ast.ClassDef):
            self.note(f"nested class {node.name} is not analyzed", node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [alias.name for alias in node.names]
            module = getattr(node, "module", None)
            if any(
                self.module.table.is_unknown_module(module or name) for name in names
            ):
                self.record(Action.UNKNOWN, [], node)
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                self.env.pop(local, None)
                self.module.aliases.setdefault(
                    local, f"{module}.{alias.name}" if module else alias.name
                )
        elif isinstance(node, ast.Match):
            self.values(node.subject)
            self.branch([case.body for case in node.cases] + [[]])
        elif isinstance(node, (ast.Pass, ast.Break, ast.Continue)):
            return
        elif isinstance(node, (ast.Global, ast.Nonlocal, ast.Delete, ast.Assert)):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.values(child)
        else:
            self.note(f"unsupported statement {type(node).__name__}", node)


def _has_arg(value: V) -> bool:
    return any(kind == "arg" for kind, _ in value.parts)


def bind(
    caller: _Scope,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    node: ast.Call,
    *,
    receiver: list[V] | None = None,
) -> dict[str, list[V]]:
    """Bind a helper's parameters to the caller's argument values.

    `receiver`: the values of `self` for a method called as `self.m(...)`.
    """
    args = function.args
    names = [arg.arg for arg in (*args.posonlyargs, *args.args)]
    env: dict[str, list[V]] = {}
    if receiver is not None and names:
        env[names[0]] = receiver
        names = names[1:]
    elif _is_classmethod(function) and names:
        env[names[0]] = [unknown("class")]
        names = names[1:]
    for name, default in zip(names[len(names) - len(args.defaults) :], args.defaults):
        env[name] = caller.values(default)
    for item, default in zip(args.kwonlyargs, args.kw_defaults):
        if default is not None:
            env[item.arg] = caller.values(default)
    for name, value in zip(names, node.args):
        if isinstance(value, ast.Starred):
            break
        env[name] = caller.values(value)
    for item in node.keywords:
        if item.arg is not None:
            env[item.arg] = caller.values(item.value)
    for name in (*names, *(item.arg for item in args.kwonlyargs)):
        env.setdefault(name, [unknown(f"unbound parameter {name}")])
    if args.vararg:
        env[args.vararg.arg] = [unknown("variadic arguments")]
    if args.kwarg:
        env[args.kwarg.arg] = [unknown("variadic arguments")]
    return env


def _path_prefix(value: V) -> str | None:
    """`dir/*` when a path's leading known parts end in a directory (D49).

    The known parts before the first unknown one are cut back to their last
    `/`; a prefix of `/` alone names nothing and gives `None`. An absolute
    unknown rest after `os.path.join` resets the path, which the real-path
    check of the prefix catches at run time.
    """
    lead: list[Part] = []
    for kind, text in value.parts:
        if kind == "unknown":
            break
        lead.append((kind, text))
    else:
        return None
    while lead:
        kind, text = lead[-1]
        if kind == "lit" and "/" in text:
            lead[-1] = ("lit", text[: text.rfind("/") + 1])
            break
        lead.pop()
    known = V(tuple(lead))
    if not lead or not known.expressible:
        return None
    text = manifest_text(known)
    if not text.strip("/"):
        return None
    return text.rstrip("/") + PREFIX


def _literal_origin(value: V) -> str | None:
    """`scheme://host/` when a URL's literal prefix fixes its host.

    The host is all a `net::connect` pattern keeps, so an unknown path or
    query after a literal authority does not make the host unknown.
    """
    prefix = ""
    for kind, text in value.parts:
        if kind != "lit":
            break
        prefix += text
    match = re.match(r"[A-Za-z][A-Za-z0-9+.-]*://([^/?#@{}\s]+)[/?#]", prefix)
    return match.group(0)[:-1] + "/" if match else None


def _decorators(function: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    return {node.id for node in function.decorator_list if isinstance(node, ast.Name)}


def _is_static(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return "staticmethod" in _decorators(function)


def _is_classmethod(function: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return "classmethod" in _decorators(function)


def _receiver_name(function: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """The first parameter of an instance method (`self`), else `None`."""
    if _is_static(function) or _is_classmethod(function):
        return None
    args = [*function.args.posonlyargs, *function.args.args]
    return args[0].arg if args else None


def _annotation_type(scope: _Scope, annotation: ast.expr | None) -> str:
    if annotation is None:
        return "opaque"
    name = scope.dotted(annotation)
    return "path" if name in ("pathlib.Path", "pathlib.PurePath") else "opaque"


def _enclosing_names(tree: ast.AST, function: ast.AST) -> set[str]:
    """Parameters and assigned names of the functions that enclose `function`."""
    names: set[str] = set()

    def visit(node: ast.AST, chain: list[ast.AST]) -> bool:
        if node is function:
            for outer in chain:
                if not isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                args = outer.args
                for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
                    names.add(arg.arg)
                names.update(writes(outer.body))
            return True
        nested = (
            chain + [node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            else chain
        )
        return any(visit(child, nested) for child in ast.iter_child_nodes(node))

    visit(tree, [])
    names.discard(getattr(function, "name", ""))
    return names


def analyze_source(
    source: str,
    entry: str,
    *,
    filename: str = "<tool>",
    table: Table | None = None,
) -> StaticResult:
    """Find every resource access reachable from function `entry`."""
    result = StaticResult(entry, filename)
    try:
        tree = ast.parse(source)
    except SyntaxError as error:
        result.errors.append(f"syntax error: {error}")
        return result
    module = _Module(tree, table or load_table(), filename)
    module.result = result
    try:
        function = find_function(tree, entry)
    except LookupError as exc:
        result.errors.append(str(exc))
        return result
    result.is_async = isinstance(function, ast.AsyncFunctionDef)
    module.enclosing = _enclosing_names(tree, function)
    owner = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef) and function in node.body
        ),
        None,
    )
    if owner is not None:
        module.set_owner(owner)
    args = function.args
    parameters = [arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    result.parameters = tuple(parameters)
    env: dict[str, list[V]] = {
        name: [
            V(
                (("arg", name),),
                frozenset({parameter_name("arg", name)}),
                frozenset({parameter_name("arg", name)}),
            )
        ]
        for name in parameters
    }
    if args.vararg:
        env[args.vararg.arg] = [unknown("variadic arguments")]
    if args.kwarg:
        env[args.kwarg.arg] = [unknown("variadic arguments")]
    scope = _Scope(module, entry, env, {}, depth=0, anchor=None)
    if owner is not None:
        scope.receiver = _receiver_name(function)
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
        kind = _annotation_type(scope, arg.annotation)
        if kind != "opaque":
            scope.types[arg.arg] = kind
    scope.block(function.body)
    return result


def analyze_file(path: str, entry: str, *, table: Table | None = None) -> StaticResult:
    """`analyze_source` on a file; sites use the path as given."""
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    return analyze_source(source, entry, filename=path, table=table)


__all__ = ["StaticResult", "analyze_file", "analyze_source"]
