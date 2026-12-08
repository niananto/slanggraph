"""Phase 6: manifests and Cedar policies for three schemes, from one plan.

- `toolpartition`: one authorization unit per privileged partition. Its
  manifest lines use the partition's parameter names
  (`fs read ~/docs/@{arg__name} need`); its Cedar permits test
  `context.tool`, `context.partition` and `resource.selector like` the
  access's pattern. A `mixed` partition gets the union of its accesses;
  partitions without accesses get no lines and are not sent to Cedar.
- `per_tool`: the unpartitioned tool, one manifest with every line, and
  permits per action over the union of patterns, with no `requirement` or
  `partition` condition.
- `per_requirement`: the same manifest, but each line is authorized on its
  own, at call time, as unit `{tool}.r{i}`, and its permit allows only that
  line's pattern. The fork's `context.requirement` holds `need`/`want`, not a
  line identity, so the line label travels in `context.partition`
  (`DECISIONS.md`, D14). The surviving lines are unioned into one grant for
  the run.

For the two unpartitioned schemes a pattern that names values computed
inside the tool (`p{k}__x`, `local__x`) cannot be bound at call time, so the
line becomes `*`: a call-time check cannot know a derived resource.

Derived hosts (D51): a `net::connect` line of a partition whose host comes
from data (`@{p{k}__x}`, `@{local__x}` or `*`) is marked `derived`; the
monitor then requires the address it resolves to to be global (no
loopback, private, link-local or reserved ranges). The scheme
`toolpartition+hosts` is `toolpartition` plus a host allowlist for derived
lines: hosts seen in benign runs and hosts the tool's code names as
constants (`host_allowlist`).

Cedar `like` patterns are written in the normalizers' canonical space
(`classes.normalize_like`), so generate policies in the environment they
will run in (inside the sandbox for the evaluation).
"""

from __future__ import annotations

import ast
import os
import subprocess
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from langgraph.prebuilt.security.object_policy import (
    CedarObjectAuthorizer,
    CedarPolicySet,
    _trusted_tool_owner_policy,
)

from toolpartition.classes import (
    host_of,
    normalize_like,
    parse_manifest,
    registry,
    selector_matches,
)
from toolpartition.partition import Plan
from toolpartition.vocab import (
    ANY,
    KINDS,
    PREFIX,
    Action,
    ResourceAccess,
    ResourcePattern,
)

SCHEMES = ("toolpartition", "toolpartition+hosts", "per_tool", "per_requirement")
COARSE = ("coarse", "coarse+toolpartition")
"""The paper's coarse-policy run (Phase 15a): a loose tool policy (read and
write anything under the home directory, connect anywhere), alone and
intersected with the partition grants (plan §9: a partition keeps its own
pattern where the tool policy covers it)."""
PARTITIONED = ("toolpartition", "toolpartition+hosts", "coarse+toolpartition")
"""Schemes that authorize each partition on entry."""
_ENTITY = {
    "fs": "FsPath",
    "net": "NetHost",
    "env": "EnvVariable",
    "proc": "ProcProgram",
}


@dataclass(frozen=True)
class Line:
    """One manifest line: action, manifest pattern, canonical Cedar pattern."""

    action: Action
    manifest: str
    like: str
    derived: bool = False  # a host named by data, not by an argument (D51)

    def slp(self) -> str:
        return (
            f"  {self.action.class_name} {self.action.operation} {self.manifest} need"
        )


@dataclass
class SchemePolicy:
    scheme: str
    tool: str
    units: dict[str, list[Line]] = field(default_factory=dict)
    cedar: str = ""
    warnings: list[str] = field(default_factory=list)
    hosts: frozenset[str] | None = None  # allowlist for derived hosts (D51)

    def manifest_text(self, unit: str) -> str:
        lines = "\n".join(line.slp() for line in self.units.get(unit, []))
        return f"tool {self.tool} {{\n  runs inprocess\n{lines}\n}}\n"

    def authorizer(
        self, unit: str, *, executable: str = "cedar"
    ) -> CedarObjectAuthorizer:
        manifest = parse_manifest(
            self.manifest_text(unit), source=f"<{self.tool} {unit}>"
        )
        owner = _trusted_tool_owner_policy(manifest.tools[self.tool])
        return CedarObjectAuthorizer(
            manifest,
            CedarPolicySet({self.tool: owner}, self.cedar),
            executable=executable,
        )

    def all_lines(self) -> list[Line]:
        return [line for lines in self.units.values() for line in lines]


def _quote(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _line(access: ResourceAccess, *, call_time: bool) -> Line | None:
    pattern = access.pattern
    if pattern is None:
        return None
    manifest = pattern.manifest
    if call_time:
        if any(not name.startswith("arg__") for name in pattern.parameters):
            pattern = ResourcePattern.of(pattern.kind, ANY, arg_bound=pattern.arg_bound)
            manifest = ANY
        else:
            for name in pattern.parameters:
                manifest = manifest.replace("@{" + name + "}", "@{" + name[5:] + "}")
    like = normalize_like(pattern.kind, pattern.cedar_like)
    derived = (
        not call_time
        and access.action is Action.NET_CONNECT
        and (
            pattern.unnamed
            or any(not name.startswith("arg__") for name in pattern.parameters)
        )
    )
    return Line(access.action, manifest, like, derived)


def _permit(
    tool: str, action: Action, likes: Iterable[str], partition: str | None
) -> str:
    class_name = action.class_name or ""
    conditions = [f'context.tool == slangGraph::Tool::"{_quote(tool)}"']
    if partition is not None:
        conditions.append(f'context.partition == "{_quote(partition)}"')
    options = sorted(set(likes))
    if ANY not in options:
        alternatives = " || ".join(
            f'resource.selector like "{_quote(item)}"' for item in options
        )
        conditions.append(f"({alternatives})" if len(options) > 1 else alternatives)
    body = " &&\n  ".join(conditions)
    return (
        "permit (\n"
        "  principal,\n"
        f'  action == slangGraph::Action::"{action.value}",\n'
        f"  resource is slangGraph::{_ENTITY[class_name]}\n"
        f") when {{\n  {body}\n}};\n"
    )


def _call_permit(tool: str) -> str:
    return (
        "permit (\n"
        "  principal,\n"
        '  action == slangGraph::Action::"call",\n'
        f'  resource == slangGraph::Tool::"{_quote(tool)}"\n'
        ");\n"
    )


def _dedupe(lines: Iterable[Line]) -> list[Line]:
    return list(dict.fromkeys(lines))


def generate(
    plan: Plan, scheme: str, *, hosts: Iterable[str] | None = None
) -> SchemePolicy:
    """Manifest units and Cedar permits for `scheme`.

    `hosts` is the derived-host allowlist of `toolpartition+hosts` (D51).
    """
    if scheme not in SCHEMES + COARSE:
        raise ValueError(f"unknown scheme {scheme!r}")
    out = SchemePolicy(scheme, plan.tool)
    if scheme == "toolpartition+hosts":
        out.hosts = frozenset(host.lower().rstrip(".") for host in hosts or ())
    permits = [_call_permit(plan.tool)]
    accesses = [a for part in plan.partitions for a in part.accesses]
    unknown = [a for a in accesses if a.action is Action.UNKNOWN]
    if unknown:
        out.warnings.append(
            f"{len(unknown)} UNKNOWN access(es) have no grant: "
            + ", ".join(a.site for a in unknown)
        )
    if scheme == "coarse":
        lines = _coarse_lines()
        out.units[""] = lines
        for line in lines:
            permits.append(_permit(plan.tool, line.action, [line.like], None))
    elif scheme in PARTITIONED:
        for part in plan.partitions:
            lines = _dedupe(
                line
                for a in part.accesses
                if (line := _line(a, call_time=False)) is not None
            )
            if scheme == "coarse+toolpartition":
                lines = _within_coarse(lines, out.warnings, part.id)
            if not lines:
                continue
            out.units[part.id] = lines
            for action in dict.fromkeys(line.action for line in lines):
                likes = [line.like for line in lines if line.action is action]
                permits.append(_permit(plan.tool, action, likes, part.id))
    elif scheme == "per_tool":
        lines = _dedupe(
            line
            for a in plan.call_accesses or accesses
            if (line := _line(a, call_time=True)) is not None
        )
        if lines:
            out.units[""] = lines
        for action in dict.fromkeys(line.action for line in lines):
            likes = [line.like for line in lines if line.action is action]
            permits.append(_permit(plan.tool, action, likes, None))
    else:
        lines = _dedupe(
            line
            for a in plan.call_accesses or accesses
            if (line := _line(a, call_time=True)) is not None
        )
        for index, line in enumerate(lines, start=1):
            unit = f"{plan.tool}.r{index}"
            out.units[unit] = [line]
            permits.append(_permit(plan.tool, line.action, [line.like], unit))
    out.cedar = "\n".join(permits)
    return out


def _coarse_lines() -> list[Line]:
    """Read and write under the home directory, connect anywhere."""
    home = os.path.realpath(os.path.expanduser("~")) + PREFIX
    return [
        Line(Action.FS_READ, home, home),
        Line(Action.FS_WRITE, home, home),
        Line(Action.NET_CONNECT, ANY, ANY),
    ]


def _within_coarse(lines: list[Line], warnings: list[str], unit: str) -> list[Line]:
    """A partition's lines intersected with the coarse tool policy (plan §9)."""
    coarse = {line.action: line for line in _coarse_lines()}
    out = []
    for line in lines:
        bound = coarse.get(line.action)
        if bound is None:
            warnings.append(f"{unit}: {line.action.value} not in the coarse policy")
            continue
        if bound.like == ANY or (
            line.like != ANY and selector_matches(bound.like, line.like)
        ):
            out.append(line)
        else:
            warnings.append(f"broader_than_tool_policy: {unit} {line.manifest}")
            out.append(bound)
    return _dedupe(out)


def code_hosts(source: str) -> set[str]:
    """Hosts the tool's code names in string constants (`https://h/...`)."""
    out: set[str] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return out
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value.strip()
            if "://" in text and not any(ch.isspace() for ch in text):
                try:
                    out.add(host_of(text))
                except ValueError:
                    continue
    return out


def host_allowlist(plan: Plan, observed: Iterable[str], source: str = "") -> set[str]:
    """`toolpartition+hosts` allowlist: observed hosts, literal hosts, constants."""
    out = {host.lower().rstrip(".") for host in observed}
    for part in plan.partitions:
        for access in part.accesses:
            pattern = access.pattern
            if (
                access.action is Action.NET_CONNECT
                and pattern is not None
                and not pattern.unnamed
                and not pattern.parameters
            ):
                out.add(pattern.cedar_like)
    out |= code_hosts(source)
    return out


def validate(policy: SchemePolicy, *, executable: str = "cedar") -> None:
    """Validate the Cedar permits against the generated schema."""
    with tempfile.TemporaryDirectory(prefix="tp-validate-") as directory:
        root = Path(directory)
        (root / "schema.cedarschema").write_text(registry().cedar_schema())
        (root / "policy.cedar").write_text(policy.cedar)
        result = subprocess.run(
            [
                executable,
                "validate",
                "--policies",
                str(root / "policy.cedar"),
                "--schema",
                str(root / "schema.cedarschema"),
                "--schema-format",
                "cedar",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise ValueError(
                f"Cedar validation failed:\n{result.stdout}{result.stderr}"
            )


__all__ = [
    "KINDS",
    "COARSE",
    "PARTITIONED",
    "SCHEMES",
    "Line",
    "SchemePolicy",
    "code_hosts",
    "generate",
    "host_allowlist",
    "validate",
]
