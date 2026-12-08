"""Object classes for partitioned tools, enforced by the audit-hook monitor.

The fork's core `fs` class is not changed (`DECISIONS.md`, D10). A
partitioned tool gets its own registry in which `fs`, `net`, `env` and `proc`
are declared with `enforced_by monitor`, and the monitor is registered as the
enforcer of that kind, so `require_enforceable` passes.

The normalizers here are also what the monitor applies to each observed
access, so a grant line and an access are compared in the same canonical
form:

- `tp.path`: `os.path.realpath` after `~` expansion, without requiring the
  file to exist, so writes to new files can be granted;
- `tp.host`: the host name of a URL or `host[:port]`, lower-case, IDNA
  encoded, without brackets for IPv6;
- `tp.variable`: the variable name as given;
- `tp.program`: the real path of the program, found through `PATH` when it has
  no `/`.

Each normalizer maps `*` to `*`, the grant for any resource of its kind
(`DECISIONS.md`, D11).
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Iterable, Mapping
from types import MappingProxyType

from ada_url import URL
from langgraph.prebuilt.security.object_policy import (
    EnforcementKind,
    NormalizedObject,
    ObjectClass,
    ObjectClassRegistry,
    ObjectGrantLine,
    ObjectNormalizer,
    SecurityManifest,
    parse_security_manifest,
)

from toolpartition.vocab import ANY, KINDS, Action, is_prefix

_OPERATIONS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "fs": frozenset({"read", "write", "delete"}),
        "net": frozenset({"connect"}),
        "env": frozenset({"read"}),
        "proc": frozenset({"exec"}),
    }
)


def _checked(value: str, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{label} must not contain control characters")
    return value


def normalize_path(value: str) -> NormalizedObject:
    """Real path of `value`; the file need not exist."""
    _checked(value, "path")
    if value == ANY:
        return NormalizedObject(ANY)
    return NormalizedObject(os.path.realpath(os.path.expanduser(value)))


def host_of(value: str) -> str:
    """Host name of a URL (`https://a.example/x`) or of `host[:port]`."""
    _checked(value, "host")
    text = value.strip()
    if any(ch.isspace() for ch in text):
        raise ValueError("host must not contain whitespace")
    if "://" not in text:
        text = "http://" + text
    try:
        url = URL(text)
    except ValueError as exc:
        raise ValueError(f"cannot parse a host from {value!r}") from exc
    host = url.hostname.strip("[]").rstrip(".").lower()
    if not host:
        raise ValueError(f"no host in {value!r}")
    return host


def normalize_host(value: str) -> NormalizedObject:
    _checked(value, "host")
    if value == ANY:
        return NormalizedObject(ANY)
    return NormalizedObject(host_of(value))


def normalize_variable(value: str) -> NormalizedObject:
    _checked(value, "environment variable")
    if "=" in value or "\x00" in value:
        raise ValueError("environment variable names cannot contain '=' or NUL")
    return NormalizedObject(value)


def program_path(value: str, path: str | None = None) -> str:
    """Real path of a program; a bare name is looked up on `PATH`."""
    _checked(value, "program")
    if os.sep not in value:
        found = shutil.which(value, path=path)
        if found is None:
            return value
        value = found
    return os.path.realpath(value)


def normalize_program(value: str) -> NormalizedObject:
    _checked(value, "program")
    if value == ANY:
        return NormalizedObject(ANY)
    return NormalizedObject(program_path(value))


NORMALIZERS: Mapping[str, ObjectNormalizer] = MappingProxyType(
    {
        "tp.path": normalize_path,
        "tp.host": normalize_host,
        "tp.variable": normalize_variable,
        "tp.program": normalize_program,
    }
)

_NORMALIZER_OF_CLASS = {
    "fs": "tp.path",
    "net": "tp.host",
    "env": "tp.variable",
    "proc": "tp.program",
}

CLASSES: tuple[ObjectClass, ...] = tuple(
    ObjectClass(
        name=name,
        operations=_OPERATIONS[name],
        object_kind=KINDS[name],
        normalizer=_NORMALIZER_OF_CLASS[name],
        enforced_by=EnforcementKind.MONITOR,
    )
    for name in ("fs", "net", "env", "proc")
)


def normalize(action: Action, value: str) -> str:
    """Canonical selector of `value` for `action`, as grant lines hold it."""
    if action.class_name is None:
        raise ValueError("an UNKNOWN action has no resource")
    return NORMALIZERS[_NORMALIZER_OF_CLASS[action.class_name]](value).selector


def normalize_like(kind: str, like: str) -> str:
    """A Cedar `like` pattern rewritten into the normalizers' canonical space.

    Paths expand `~` and take the real path of the literal directory before
    the first `*`; whole literal programs are resolved like `tp.program`;
    hosts are lower-cased. `*` stays `*`.
    """
    if like == ANY:
        return ANY
    if kind == "path":
        text = os.path.expanduser(like) if like.startswith("~") else like
        star = text.find("*")
        ups = len(re.findall(r"/\.\.(?=/|$)", text[star:])) if star >= 0 else 0
        if ups:
            # `..` after an unknown part (`@{arg__f}/../*`) may climb out of
            # it, so only the literal directories it cannot reach stay (D49).
            directory = text[:star].rpartition("/")[0]
            if not text.startswith("/"):
                return ANY
            for _ in range(ups):
                directory = os.path.dirname(directory)
            return os.path.realpath(directory or "/").rstrip("/") + "/*"
        if star < 0:
            return os.path.realpath(text)
        head, rest = text[:star], text[star:]
        directory, _, partial = head.rpartition("/")
        if not directory and not head.startswith("/"):
            return text
        return os.path.realpath(directory or "/").rstrip("/") + "/" + partial + rest
    if kind == "program":
        return like if "*" in like else program_path(like)
    if kind == "host":
        return like.lower()
    return like


def selector_matches(selector: str, value: str) -> bool:
    """Whether a grant line's selector covers a normalized resource.

    `*` covers everything; a prefix selector `dir/*` (D49) covers the real
    paths strictly beneath `dir`; anything else must be equal.
    """
    if selector == ANY or selector == value:
        return True
    return is_prefix(selector) and value.startswith(selector[:-1])


def like_matches(pattern: str, value: str) -> bool:
    """Cedar `like` semantics: `*` matches any run of characters."""

    regex = ".*".join(re.escape(part) for part in pattern.split("*"))
    return re.fullmatch(regex, value, flags=re.DOTALL) is not None


class MonitorEnforcer:
    """Registry entry for the audit-hook monitor (`toolpartition.monitor`)."""

    enforcer_id = "toolpartition-monitor"

    def supports(self, object_class: ObjectClass, line: ObjectGrantLine) -> bool:
        return (
            object_class.enforced_by is EnforcementKind.MONITOR
            and object_class.name in _OPERATIONS
            and line.operation in _OPERATIONS[object_class.name]
        )


def class_declarations(names: Iterable[str] | None = None) -> str:
    """`.slp` class blocks for the given classes (all four by default)."""
    wanted = set(_OPERATIONS) if names is None else set(names)
    blocks = []
    for item in CLASSES:
        if item.name not in wanted:
            continue
        blocks.append(
            "\n".join(
                [
                    f"class {item.name} {{",
                    "  operations  " + " ".join(sorted(item.operations)),
                    f"  object      {item.object_kind}",
                    f"  normalizer  {item.normalizer}",
                    "  attrs",
                    f"  enforced_by {item.enforced_by.value}",
                    "}",
                ]
            )
        )
    return "\n\n".join(blocks)


def registry() -> ObjectClassRegistry:
    """A registry holding the four monitored classes and the monitor."""
    return ObjectClassRegistry(
        normalizers=NORMALIZERS,
        enforcers={EnforcementKind.MONITOR: MonitorEnforcer()},
        classes=CLASSES,
    )


def parse_manifest(text: str, *, source: str = "<toolpartition>") -> SecurityManifest:
    """Parse `.slp` tool blocks against the monitored classes.

    `text` holds only `tool` blocks; the class blocks are pre-registered.
    """
    return parse_security_manifest(
        text,
        source=source,
        normalizers=NORMALIZERS,
        enforcers={EnforcementKind.MONITOR: MonitorEnforcer()},
        classes=CLASSES,
    )


__all__ = [
    "CLASSES",
    "NORMALIZERS",
    "MonitorEnforcer",
    "class_declarations",
    "host_of",
    "like_matches",
    "normalize",
    "normalize_like",
    "parse_manifest",
    "program_path",
    "registry",
    "selector_matches",
]
