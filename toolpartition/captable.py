"""Load and validate the capability table (`captable.yaml`)."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from toolpartition.vocab import Action

TABLE_PATH = Path(__file__).with_name("captable.yaml")
RECEIVERS = frozenset({"any", "path", "client", "socket"})
RETURNS = frozenset({"path", "client", "socket", "url", "opaque"})
BY_MODE = "fs::by_mode"


@dataclass(frozen=True)
class Argument:
    """Where one call argument is: position, keyword, default text."""

    pos: int | None = None
    kw: str | None = None
    default: str | None = None


@dataclass(frozen=True)
class Selector:
    """How to find the resource of one access in a call."""

    kind: str  # "arg" | "receiver" | "fixed" | "argv0" | "sockaddr" | "all" | "none"
    argument: Argument | None = None
    fixed: str | None = None


@dataclass(frozen=True)
class AccessRule:
    action: str  # an `Action` value, or `fs::by_mode`
    selector: Selector
    url: bool = False


@dataclass(frozen=True)
class Entry:
    name: str
    accesses: tuple[AccessRule, ...] = ()
    receiver: str = "any"
    mode: Argument | None = None
    shell: str | None = None
    returns: str = "opaque"
    passes: Argument | None = None


@dataclass(frozen=True)
class Table:
    calls: dict[str, Entry] = field(default_factory=dict)
    methods: dict[str, Entry] = field(default_factory=dict)
    passthrough: dict[str, str] = field(default_factory=dict)
    unknown_modules: tuple[str, ...] = ()
    native: dict[str, Entry] = field(default_factory=dict)

    def call(self, name: str) -> Entry | None:
        return self.calls.get(name)

    def is_unknown_module(self, name: str) -> bool:
        root = name.split(".", 1)[0]
        return root in self.unknown_modules


def _argument(data: Any, where: str) -> Argument:
    if not isinstance(data, dict) or not set(data) <= {"pos", "kw", "default"}:
        raise ValueError(f"{where}: an argument is {{pos, kw, default}}")
    pos, kw, default = data.get("pos"), data.get("kw"), data.get("default")
    if pos is not None and (not isinstance(pos, int) or pos < 0):
        raise ValueError(f"{where}: pos must be a non-negative int")
    if kw is not None and not (isinstance(kw, str) and kw.isidentifier()):
        raise ValueError(f"{where}: kw must be an identifier")
    if pos is None and kw is None:
        raise ValueError(f"{where}: an argument needs pos or kw")
    return Argument(pos, kw, None if default is None else str(default))


def _selector(data: Any, where: str) -> Selector:
    if data is None:
        return Selector("none")
    if not isinstance(data, dict):
        raise ValueError(f"{where}: resource must be a mapping")
    if data.get("receiver") is True and len(data) == 1:
        return Selector("receiver")
    if data.get("all") is True and len(data) == 1:
        return Selector("all")
    if "fixed" in data and len(data) == 1:
        return Selector("fixed", fixed=str(data["fixed"]))
    for kind in ("argv0", "sockaddr"):
        if kind in data and len(data) == 1:
            return Selector(kind, _argument(data[kind], where))
    return Selector("arg", _argument(data, where))


def _entry(name: str, data: Any, *, method: bool) -> Entry:
    where = f"captable {name}"
    allowed = {"accesses", "mode", "shell", "returns", "passes"}
    if method:
        allowed.add("receiver")
    if not isinstance(data, dict) or not set(data) <= allowed:
        raise ValueError(f"{where}: unknown keys {sorted(set(data) - allowed)}")
    rules = []
    for item in data.get("accesses", []):
        action = item.get("action")
        if action != BY_MODE:
            Action(action)  # raises on an unknown action
        selector = _selector(item.get("resource"), where)
        if (action == Action.UNKNOWN.value) != (selector.kind == "none"):
            raise ValueError(f"{where}: only unknown accesses lack a resource")
        if not set(item) <= {"action", "resource", "url"}:
            raise ValueError(f"{where}: unknown access keys")
        rules.append(AccessRule(action, selector, bool(item.get("url", False))))
    if any(rule.action == BY_MODE for rule in rules) and "mode" not in data:
        raise ValueError(f"{where}: fs::by_mode needs a mode argument")
    receiver = data.get("receiver", "any")
    if receiver not in RECEIVERS:
        raise ValueError(f"{where}: unknown receiver {receiver!r}")
    returns = data.get("returns", "opaque")
    if returns not in RETURNS:
        raise ValueError(f"{where}: unknown return type {returns!r}")
    return Entry(
        name=name,
        accesses=tuple(rules),
        receiver=receiver,
        mode=_argument(data["mode"], where) if "mode" in data else None,
        shell=data.get("shell"),
        returns=returns,
        passes=_argument(data["passes"], where) if "passes" in data else None,
    )


def parse_table(data: Any) -> Table:
    """Validate a parsed YAML table."""
    if not isinstance(data, dict):
        raise ValueError("captable must be a mapping")
    calls = {
        name: _entry(name, item, method=False)
        for name, item in (data.get("calls") or {}).items()
    }
    methods = {
        name: _entry(name, item, method=True)
        for name, item in (data.get("methods") or {}).items()
    }
    http = data.get("http_modules") or {}
    for module in http.get("modules", []):
        for verb, position in http.get("verbs", {}).items():
            calls[f"{module}.{verb}"] = Entry(
                name=f"{module}.{verb}",
                accesses=(
                    AccessRule(
                        Action.NET_CONNECT.value,
                        Selector("arg", Argument(position, "url")),
                        url=True,
                    ),
                ),
            )
    passthrough = dict(data.get("passthrough") or {})
    if any(mode not in ("first", "join") for mode in passthrough.values()):
        raise ValueError("passthrough modes are 'first' or 'join'")
    native = {
        name: _entry(name, item, method=False)
        for name, item in (data.get("native") or {}).items()
    }
    calls.update(native)  # native calls are sinks for the static locator too
    return Table(
        calls, methods, passthrough, tuple(data.get("unknown_modules", [])), native
    )


@cache
def load_table(path: Path = TABLE_PATH) -> Table:
    """The capability table at `path` (the shipped one by default)."""
    return parse_table(yaml.safe_load(path.read_text(encoding="utf-8")))


__all__ = [
    "BY_MODE",
    "AccessRule",
    "Argument",
    "Entry",
    "Selector",
    "Table",
    "load_table",
    "parse_table",
]
