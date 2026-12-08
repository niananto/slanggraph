"""Merge static accesses with traced ones.

- Static accesses are primary.
- A traced access at the same statement (anchor line) and action confirms a
  static one when its resource fits the static pattern. One that does not
  fit widens that pattern to `*` and logs a warning, except for hosts: when
  every run that reaches the statement sees the same extra hosts (redirect
  hops to a fixed host), each becomes a literal host access beside the static
  one (D43).
- A traced access with no static counterpart becomes `source="tracer"`. Its
  pattern comes from matching the run's argument values in the observed
  resource; if runs disagree, the pattern is `*`. Hosts again: a site that
  sees the same set of literal hosts in every run gets one access per host. The library function
  behind it is listed in `learned_apis`.
- Environment reads made inside library code are not accesses of the tool
  (`DECISIONS.md`, D13). They are counted, not turned into grants.
"""

from __future__ import annotations

import csv
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from toolpartition.classes import (
    NORMALIZERS,
    host_of,
    like_matches,
    normalize_like,
    selector_matches,
)
from toolpartition.locate import Located
from toolpartition.locate.static import StaticResult
from toolpartition.locate.tracer import TraceEvent, TraceRun
from toolpartition.vocab import (
    ANY,
    KINDS,
    Action,
    ResourceAccess,
    ResourcePattern,
    parameter_name,
)


@dataclass
class MergeResult:
    accesses: list[Located] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    learned_apis: list[tuple[str, str, str]] = field(default_factory=list)
    confirmed: int = 0
    library_env_reads: int = 0
    unattributed: int = 0
    # Helpers located with the helper as entry, by name (D50).
    nested: dict[str, MergeResult] = field(default_factory=dict)
    # Accesses made outside the entry by the tool's own decorators (D60).
    outer: list[Located] = field(default_factory=list)

    def nested_accesses(self) -> dict[str, list[Located]]:
        return {name: result.accesses for name, result in self.nested.items()}


def _bind(pattern: ResourcePattern, arguments: Mapping[str, object]) -> str | None:
    """The pattern's manifest with argument values bound, or `None`."""
    text = pattern.manifest
    for name in pattern.parameters:
        source, _, var = name.partition("__")
        if source != "arg" or var not in arguments:
            return None
        text = text.replace("@{" + name + "}", str(arguments[var]))
    return text


def fits(pattern: ResourcePattern, value: str, arguments: Mapping[str, object]) -> bool:
    """Whether an observed, normalized resource fits a static pattern."""
    if pattern.unnamed:
        return True
    action_kind = pattern.kind
    bound = _bind(pattern, arguments)
    if bound is not None:
        try:
            normalizer = {
                "path": "tp.path",
                "host": "tp.host",
                "variable": "tp.variable",
                "program": "tp.program",
            }[action_kind]
            return selector_matches(NORMALIZERS[normalizer](bound).selector, value)
        except ValueError:
            return False
    return like_matches(normalize_like(action_kind, pattern.cedar_like), value)


def template(
    action: Action, event: TraceEvent, arguments: Mapping[str, object], home: str
) -> str:
    """A manifest pattern for a traced resource, from value matching."""
    value = event.value
    names = sorted(
        (
            (str(v), k)
            for k, v in arguments.items()
            if isinstance(v, str) and len(v) > 1
        ),
        key=lambda item: -len(item[0]),
    )
    if action is Action.NET_CONNECT:
        for text, name in names:
            try:
                if host_of(text) == value:
                    return "@{" + parameter_name("arg", name) + "}"
            except ValueError:
                continue
        return value
    if (
        action.kind == "path"
        and home
        and (value == home or value.startswith(home + "/"))
    ):
        value = "~" + value[len(home) :]
    for text, name in names:
        if text in value:
            value = value.replace(text, "@{" + parameter_name("arg", name) + "}")
    if action.kind == "path" and "@{" not in value:
        local = _local_prefix(event.value, event.scope, arguments)
        if local is not None:
            return local
    return value


def _local_prefix(
    value: str,
    scope: Sequence[tuple[str, str]],
    arguments: Mapping[str, object] = {},
) -> str | None:
    """`@{local__x}/rest` when a path local of the access's frame starts `value`.

    Only a whole leading directory matches, longest local first, so a short
    local cannot match by accident inside a name (D49). A local that still
    holds the call's argument of the same name is that argument (`arg__x`).
    """
    for name, text in sorted(scope, key=lambda item: -len(item[1])):
        if not name.isidentifier():
            continue
        try:
            real = NORMALIZERS["tp.path"](text).selector
        except ValueError:
            continue
        if real.strip("/") == "":
            continue
        source = "arg" if arguments.get(name) == text else "local"
        token = "@{" + parameter_name(source, name) + "}"
        if value == real:
            return token
        if value.startswith(real.rstrip("/") + "/"):
            return token + value[len(real.rstrip("/")) :]
    return None


def merge(
    static: StaticResult,
    runs: Sequence[TraceRun],
    *,
    tool: str,
    home: str = "",
) -> MergeResult:
    out = MergeResult(accesses=list(static.accesses))
    tracer_only: dict[tuple[int, Action, str], list[tuple[str, TraceEvent]]] = {}
    tracer_runs: dict[tuple[int, Action, str], dict[int, set[str]]] = {}
    # Hosts outside a static net pattern, per static access and run.
    extra_hosts: dict[int, dict[int, set[str]]] = {}
    reached: dict[int, set[int]] = {}
    # Paths traced at a static `*` site, and at tracer-only path sites, per run.
    unnamed_paths: dict[int, dict[int, list[str]]] = {}
    tracer_paths: dict[tuple[int, Action, str], dict[int, list[str]]] = {}
    scopes: dict[int, dict[str, str]] = {}
    for number, run in enumerate(runs):
        for event in run.events:
            scopes.setdefault(number, {}).update(event.scope)
            if event.site is None or event.anchor is None:
                out.unattributed += 1
                continue
            if event.action is Action.ENV_READ and event.library:
                out.library_env_reads += 1
                continue
            line = event.anchor[0]
            matches = [
                index
                for index, item in enumerate(out.accesses)
                if item.line == line and item.access.action is event.action
            ]
            if (
                matches
                and _offloaded(event)
                and not any(
                    _same_line(out.accesses[i].access.site, event.site) for i in matches
                )
            ):
                # Work run on another thread (`asyncio.to_thread`) is placed at
                # the awaiting statement. It confirms nothing a helper called
                # from that statement does: the table access lives in the
                # helper's own statements, and descending into the helper
                # (D50) would leave the thread's access with no grant.
                matches = []
            if matches:
                for index in matches:
                    reached.setdefault(index, set()).add(number)
                patterns = [out.accesses[i].access.pattern for i in matches]
                if any(
                    pattern is not None and fits(pattern, event.value, run.arguments)
                    for pattern in patterns
                ):
                    out.confirmed += 1
                    for index in matches:
                        pattern = out.accesses[index].access.pattern
                        if (
                            pattern is not None
                            and pattern.kind == "path"
                            and pattern.unnamed
                        ):
                            unnamed_paths.setdefault(index, {}).setdefault(
                                number, []
                            ).append(event.value)
                    continue
                index = matches[0]
                if event.action is Action.NET_CONNECT:
                    extra_hosts.setdefault(index, {}).setdefault(number, set()).add(
                        event.value
                    )
                    continue
                item = out.accesses[index]
                old = item.access.pattern
                assert old is not None
                kind = KINDS[event.action.class_name or ""]
                wide = ResourcePattern.of(kind, ANY, arg_bound=old.arg_bound)
                out.accesses[index] = replace(
                    item, access=replace(item.access, pattern=wide)
                )
                out.warnings.append(
                    f"{item.access.site}: traced {event.action.value} {event.value} "
                    f"is outside {old.manifest}; widened to *"
                )
                continue
            key = (line, event.action, event.site)
            text = template(event.action, event, run.arguments, home)
            tracer_only.setdefault(key, []).append((text, event))
            tracer_runs.setdefault(key, {}).setdefault(number, set()).add(text)
            if event.action.kind == "path":
                tracer_paths.setdefault(key, {}).setdefault(number, []).append(
                    event.value
                )
    for index, per_run in unnamed_paths.items():
        item = out.accesses[index]
        manifest = _anchored(per_run, reached.get(index, set()), runs, scopes)
        if manifest is None:
            continue
        old = item.access.pattern
        assert old is not None
        narrow = ResourcePattern.of("path", manifest, arg_bound=True)
        out.accesses[index] = replace(
            item,
            access=replace(
                item.access,
                pattern=narrow,
                inputs_used=narrow.parameters,
            ),
        )
        out.warnings.append(
            f"{item.access.site}: every traced path lies under {manifest}; "
            "narrowed from * (D49)"
        )
    for index, per_run in extra_hosts.items():
        item = out.accesses[index]
        hosts = _fixed_hosts(per_run, reached.get(index, set()))
        if hosts is None:
            old = item.access.pattern
            assert old is not None
            wide = ResourcePattern.of("host", ANY, arg_bound=old.arg_bound)
            out.accesses[index] = replace(
                item, access=replace(item.access, pattern=wide)
            )
            out.warnings.append(
                f"{item.access.site}: traced hosts {sorted(set().union(*per_run.values()))} "
                f"vary across runs, outside {old.manifest}; widened to *"
            )
            continue
        for host in hosts:
            access = replace(
                item.access,
                pattern=ResourcePattern.of("host", host),
                source="tracer",
                inputs_used=(),
            )
            out.accesses.append(Located(access, item.anchor))
        out.warnings.append(
            f"{item.access.site}: every run also reached {', '.join(hosts)} "
            "(redirect hops); added as literal hosts"
        )
    for (line, action, site), seen in tracer_only.items():
        texts = {text for text, _ in seen}
        manifests = [texts.pop()] if len(texts) == 1 else [ANY]
        if manifests == [ANY] and (line, action, site) in tracer_paths:
            per_run = tracer_paths[(line, action, site)]
            anchored = _anchored(per_run, set(per_run), runs, scopes)
            if anchored is not None:
                manifests = [anchored]
        if action is Action.NET_CONNECT and len(texts) > 1:
            hosts = _fixed_hosts(tracer_runs[(line, action, site)], None)
            if hosts is not None and not any("@{" in host for host in hosts):
                manifests = hosts
        event = seen[0][1]
        kind = KINDS[action.class_name or ""]
        for manifest in manifests:
            try:
                pattern = ResourcePattern.of(kind, manifest)
            except ValueError:
                pattern = ResourcePattern.of(kind, ANY)
            access = ResourceAccess(
                site=site,
                function=event.function or static.entry,
                action=action,
                pattern=pattern,
                source="tracer",
                inputs_used=pattern.parameters,
            )
            anchor = event.anchor or (line, 0)
            out.accesses.append(Located(access, anchor))
        out.learned_apis.append((tool, event.api or "<tool>", action.value))
        out.warnings.append(f"{site}: {action.value} found by the tracer only")
    out.accesses.sort(key=lambda item: (item.anchor, item.access.site))
    return out


def _offloaded(event: TraceEvent) -> bool:
    """Whether the event is placed at its anchor statement itself.

    True for an access made by the statement's own call, and for work the
    statement offloaded to a thread (`asyncio.to_thread`, D61), not for one
    made inside a helper the statement calls.
    """
    if event.site is None or event.anchor is None:
        return False
    return event.site.endswith(f":{event.anchor[0]}:{event.anchor[1]}")


def _same_line(site: str, other: str | None) -> bool:
    """Whether two `FILE:LINE:COL` sites are on the same line of one file."""
    if other is None:
        return False
    return site.rsplit(":", 1)[0] == other.rsplit(":", 1)[0]


def _anchored(
    per_run: Mapping[int, list[str]],
    reached: set[int],
    runs: Sequence[TraceRun],
    scopes: Mapping[int, Mapping[str, str]] | None = None,
) -> str | None:
    """A prefix pattern anchored on a path argument that covers every traced path.

    Tries `@{arg__x}` itself, `@{arg__x}/*`, and `@{arg__x}/../*` (the
    directory holding the argument's file) for each string argument, then the
    same for the path locals of the access's frame (`@{local__x}`), and
    keeps the narrowest one whose bound real path holds every path each run
    traced (D49). Only
    argument anchors are tried: a literal common directory of the benign runs
    would fit the examples, not the tool.
    """
    numbers = sorted(reached | set(per_run))
    if not numbers or any(not per_run.get(number) for number in numbers):
        return None
    scopes = scopes or {}

    def values(source: str, number: int) -> Mapping[str, Any]:
        if source == "arg":
            return runs[number].arguments
        return scopes.get(number, {})

    best: tuple[int, str] | None = None
    candidates = [("arg", name) for name in sorted(runs[numbers[0]].arguments)]
    candidates += [
        ("local", name)
        for name, text in sorted(scopes.get(numbers[0], {}).items())
        if runs[numbers[0]].arguments.get(name) != text
    ]
    for source, name in candidates:
        if not isinstance(values(source, numbers[0]).get(name), str):
            continue
        if not name.isidentifier():
            continue
        for suffix in ("", "/*", "/../*"):
            manifest = "@{" + parameter_name(source, name) + "}" + suffix
            widths = []
            for number in numbers:
                value = values(source, number).get(name)
                if not isinstance(value, str) or not value:
                    break
                try:
                    selector = NORMALIZERS["tp.path"](value + suffix).selector
                except ValueError:
                    break
                if selector.strip("/*") == "" or not all(
                    selector_matches(selector, path) for path in per_run[number]
                ):
                    break
                widths.append(len(selector))
            else:
                if best is None or min(widths) > best[0]:
                    best = (min(widths), manifest)
    return best[1] if best else None


def _fixed_hosts(
    per_run: Mapping[int, set[str]], reached: set[int] | None
) -> list[str] | None:
    """The hosts every run saw, if every run saw the same ones; else `None`."""
    runs = reached if reached is not None else set(per_run)
    sets = [frozenset(per_run.get(number, set())) for number in sorted(runs)]
    if not sets or not sets[0] or any(item != sets[0] for item in sets):
        return None
    return sorted(sets[0])


def write_learned_apis(rows: Sequence[tuple[str, str, str]], path: Path) -> None:
    """Append `(tool, api, action)` rows to the tracer-learned APIs CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        if new:
            writer.writerow(["tool", "api", "action"])
        writer.writerows(sorted(set(rows)))


def home_directory() -> str:
    return os.path.realpath(os.path.expanduser("~"))


__all__ = ["MergeResult", "fits", "merge", "template", "write_learned_apis"]
