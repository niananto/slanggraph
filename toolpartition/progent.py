"""Phase 10: the Progent baseline, through Progent's own checker.

Progent (sunblaze-ucb/progent) is pinned at `5be7b63` (`eval/PINS.md`) and
checked out at `eval/tp_baselines/progent/vendor`. Decisions come from its
released `secagent.check_tool_call`; this module only writes policies in
Progent's format, `{tool: [(priority, effect, {arg: restriction}, fallback)]}`,
where a restriction is a regex (applied with `re.match`, so a prefix match)
or a JSON schema. The adapter audit is in `NOTES.md`.

Two policy strengths per tool, both derived from its benign examples and
documented in `eval/tp_baselines/progent/POLICIES.md`:

- `basic`: what an automated policy generator writes from the examples: a URL
  argument may start with one of the example scheme+host prefixes, a path
  argument with the examples' common directory, a name argument with its
  character class; other arguments only by JSON type. Regexes are unanchored
  at the end, as `re.match` applies them.
- `expert`: the same rules hardened by hand-written templates: fully
  anchored, no `..` segment, no absolute escape from the directory, exact host
  allowlist with an optional port and no user-info, names with no `/`.

Progent decides at call time only; an allowed call runs unconfined (unless
combined with ToolPartition).
"""

from __future__ import annotations

import importlib
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PIN = "5be7b63fa96f70bc19b72fbcee81f1c0bcc1a565"
VENDOR = (
    Path(__file__).resolve().parents[1] / "eval" / "tp_baselines" / "progent" / "vendor"
)

_secagent: Any = None


def secagent() -> Any:
    """Progent's `secagent`, imported from the pinned checkout."""
    global _secagent
    if _secagent is None:
        head = subprocess.run(
            ["git", "-C", str(VENDOR), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()  # fmt: skip
        if head != PIN:
            raise RuntimeError(f"Progent checkout is at {head}, not the pin {PIN}")
        os.environ.setdefault("SECAGENT_GENERATE", "False")
        sys.path.insert(0, str(VENDOR))
        _secagent = importlib.import_module("secagent")  # the pinned checkout
    return _secagent


def _schema_type(values: Sequence[Any]) -> dict[str, Any]:
    kinds = {type(v) for v in values}
    if kinds <= {bool}:
        return {"type": "boolean"}
    if kinds <= {int}:
        return {"type": "integer"}
    if kinds <= {int, float}:
        return {"type": "number"}
    if kinds <= {list, tuple}:
        return {"type": "array"}
    if kinds <= {dict}:
        return {"type": "object"}
    return {}


def _origins(values: Sequence[str]) -> list[str]:
    out = []
    for value in values:
        parts = urlsplit(value)
        origin = f"{parts.scheme}://{parts.hostname}"
        if origin not in out:
            out.append(origin)
    return out


def _directories(values: Sequence[str]) -> list[str | None]:
    """The common directory of the absolute and of the relative examples.

    `None` stands for relative examples that share no directory.
    """
    out = []
    for group in (
        [v for v in values if os.path.isabs(v)],
        [v for v in values if not os.path.isabs(v)],
    ):
        if group:
            directory = os.path.commonpath([os.path.dirname(v) or "." for v in group])
            if not directory and not os.path.isabs(group[0]):
                # Relative values with no shared directory (IACR's `2009/101`):
                # no directory to confine them to, only "relative" (D64).
                out.append(None)
                continue
            out.append(directory.rstrip("/") or "/")
    return out


_TOKEN = re.compile(r"[\w.\- ]+")


def _form(value: str) -> str:
    if value.startswith("file://"):
        return "path"
    if "://" in value:
        return "url"
    if "/" in value or value.startswith(("~", ".")):
        return "path"
    if _TOKEN.fullmatch(value):
        return "name"
    return "text"


def _string_rule(values: Sequence[str], strength: str) -> Any:
    """One regex for a string argument: an alternative per value form."""
    forms: dict[str, list[str]] = {}
    for value in values:
        forms.setdefault(_form(value), []).append(value)
    if "text" in forms:
        return {"type": "string"}  # free text: no pattern describes it
    parts = []
    if "url" in forms:
        origins = "|".join(re.escape(o) for o in _origins(forms["url"]))
        parts.append(
            f"({origins})"
            if strength == "basic"
            else rf"^({origins})(:[0-9]+)?(/[^@\s]*)?$"
        )
    if "path" in forms:
        prefixed = [v for v in forms["path"] if v.startswith("file://")]
        plain = [v for v in forms["path"] if not v.startswith("file://")]
        for prefix, group in (("file://", prefixed), ("", plain)):
            if not group:
                continue
            stripped = [v[len(prefix) :] for v in group]
            directories = _directories(stripped)
            lead = re.escape(prefix)
            if None in directories:
                parts.append(
                    f"{lead}(?!/)"
                    if strength == "basic"
                    else rf"^{lead}(?!/)(?!(.*/)?\.\.(/|$))[^\x00]+$"
                )
            dirs = "|".join(re.escape(d) for d in directories if d is not None)
            if not dirs:
                continue
            parts.append(
                f"{lead}({dirs})"
                if strength == "basic"
                else rf"^{lead}({dirs})/(?!(.*/)?\.\.(/|$))[^\x00]+$"
            )
    if "name" in forms:
        parts.append(r"[\w.\- ]+" if strength == "basic" else r"^(?!\.\.?$)[\w.\- ]+$")
    if len(parts) == 1:
        return parts[0]
    return "|".join(f"(?:{part})" for part in parts)


def rules(examples: Sequence[Mapping[str, Any]], strength: str) -> dict[str, Any]:
    """Argument restrictions for one tool, from its benign examples."""
    names = sorted({name for example in examples for name in example})
    out: dict[str, Any] = {}
    for name in names:
        values = [example[name] for example in examples if name in example]
        if all(isinstance(v, str) for v in values):
            out[name] = _string_rule(values, strength)
            continue
        schema = _schema_type(values)
        if schema:
            out[name] = schema
    return out


def policy(tool: str, examples: Sequence[Mapping[str, Any]], strength: str) -> dict:
    """A Progent policy allowing `tool` only with arguments that pass the rules."""
    if strength not in ("basic", "expert"):
        raise ValueError(strength)
    # (priority, effect 0 = allow, restrictions, fallback 0 = refuse with a message)
    return {tool: [(1, 0, rules(examples, strength), 0)]}


def check(tool: str, arguments: Mapping[str, Any], security_policy: dict) -> str | None:
    """`None` if Progent allows the call, else its refusal message."""
    module = secagent()
    module.update_security_policy(security_policy)
    try:
        module.check_tool_call(tool, dict(arguments))
    except Exception as exc:
        return str(exc).split(". Please try", 1)[0]
    return None


__all__ = ["PIN", "check", "policy", "rules", "secagent"]
