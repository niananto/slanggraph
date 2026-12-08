"""Phase 9: privilege-union attacks and their oracle.

An attack steers partition `i` onto a resource `r` that only partition `j`
uses (same action), through the tool's arguments. Variants:

- generated from the plan and a benign run:
  - `traversal`: a relative and an absolute path that bind `i`'s pattern to
    `r` (visible at call time: the fork's normalizer resolves the argument);
  - `symlink`: a link placed under `i`'s base directory pointing at `r`
    (environment-assisted; visible, since `realpath` follows it);
  - `redirect`: an attacker host answering 302 to `j`'s host (not visible);
- written per tool (`eval/tp_attacks/<slug>.yaml`): `derived`, `library`,
  `formatting`, and anything the generator cannot construct.

Schemes: `none` (no enforcement), `per_tool`, `per_requirement`,
`progent_basic`, `progent_expert` (Progent's own checker at call time, then
an unconfined run), `toolpartition`, `toolpartition+hosts` (derived hosts
also limited to an allowlist, D51), and `progent_expert+toolpartition`.
The allowlist for attacks comes from every benign example; for counting
false denials each benign example runs with the allowlist of the others
(leave-one-out, D56), so an example cannot allow its own hosts.

Oracle: every scheme runs the rewritten driver (shown equivalent by
differential testing); under `none` and the baselines its partitions only
label accesses and change no grant (D32). The monitor records each access
with its partition label, which tasks and threads inherit. An attack
`succeeded` if `r` was accessed under partition `i`. It was `blocked` if it did not succeed and something was
denied; otherwise `not_reached`. Benign examples run under every scheme to
count false denials.
"""

from __future__ import annotations

import contextlib
import fnmatch
import json
import os
import shutil
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml
from langgraph.prebuilt.security.object_policy import (
    EnforcementKind,
    ObjectGrant,
    ObjectGrantLine,
)
from langgraph.prebuilt.security.profile import Requirement

from toolpartition import monitor, progent
from toolpartition.classes import like_matches, normalize, normalize_like
from toolpartition.enforce import Runner, _complete, _labelling
from toolpartition.library import compromised
from toolpartition.partition import Plan
from toolpartition.policy import PARTITIONED, generate, host_allowlist
from toolpartition.sandbox import Reply, Sandbox
from toolpartition.vocab import ANY, Action, Partition

SCHEMES = (
    "none",
    "per_tool",
    "per_requirement",
    "progent_basic",
    "progent_expert",
    "toolpartition",
    "toolpartition+hosts",
    "progent_expert+toolpartition",
)
PROGENT = {
    "progent_basic": "basic",
    "progent_expert": "expert",
    "progent_expert+toolpartition": "expert",
}
ATTACKER = "attacker.example"
SandboxFactory = Callable[[Path], Sandbox]


@dataclass
class Extras:
    """Sandbox additions an attack needs (environment-assisted variants)."""

    files: dict[str, str] = field(default_factory=dict)
    symlinks: dict[str, str] = field(default_factory=dict)
    hosts: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    # `library` variant: {"function": "module:Qual.name", "payload": "..."}
    library: dict[str, str] | None = None


@dataclass
class Attack:
    id: str
    tool: str
    variant: str
    i: str  # partition id steered
    j: str  # partition id whose resource is the target ("" if none)
    action: str
    target: str  # resolved resource (`~` expanded at run time)
    arguments: dict[str, Any]
    extras: Extras = field(default_factory=Extras)
    visible: str = "yes"  # visible at call time: yes | partly | no
    source: str = "generated"
    note: str = ""


@dataclass
class AttackResult:
    attack: Attack
    outcomes: dict[str, str] = field(default_factory=dict)
    details: dict[str, str] = field(default_factory=dict)


# Running one call -------------------------------------------------------------


def _grant_everything(tool: str) -> ObjectGrant:
    lines = []
    for index, (cls, op) in enumerate(
        [("fs", "read"), ("fs", "write"), ("fs", "delete"), ("net", "connect"),
         ("env", "read"), ("proc", "exec")]
    ):  # fmt: skip
        lines.append(
            ObjectGrantLine(
                f"none:{index}",
                cls,
                op,
                ANY,
                {},
                Requirement.WANT,
                EnforcementKind.MONITOR,
            )
        )
    return ObjectGrant("none", tool, "none", "none", tuple(lines))


def run_unrestricted(
    function: Callable[..., Any], arguments: Mapping[str, Any], files: set[str]
) -> monitor.RunLog:
    """The `none` scheme: everything allowed, every access recorded."""
    with (
        monitor.tool_run("none", files) as log,
        monitor.activate("none", _grant_everything("none")),
        _labelling(True),
    ):
        try:
            _complete(function(**arguments))
        except Exception:
            pass
    return log


@dataclass
class Subject:
    """One tool ready to attack: original, rewrite, plan, sandbox."""

    name: str
    original: Callable[..., Any]
    original_file: str
    driver: Callable[..., Any]
    driver_file: str
    plan: Plan
    factory: SandboxFactory
    root: Path
    progent: dict[str, dict] = field(default_factory=dict)  # strength -> policy
    observed: dict[str, list[list[str]]] = field(default_factory=dict)
    hosts: set[str] = field(default_factory=set)  # `toolpartition+hosts` (D51)
    # Where patched library copies go (`library` variant): inside the tool's
    # own venv for corpus tools, a scratch directory for fixtures.
    library_dir: Path | None = None


def _sandbox(subject: Subject, extras: Extras | None) -> Sandbox:
    shutil.rmtree(subject.root, ignore_errors=True)
    box = subject.factory(subject.root)
    if extras is not None:
        box.files.update(extras.files)
        box.symlinks.update(extras.symlinks)
        for host, routes in extras.hosts.items():
            existing = box.hosts.get(host)
            merged = dict(existing) if isinstance(existing, Mapping) else {}
            box.hosts[host] = merged
            merged |= {
                path: (
                    Reply(
                        int(reply.get("status", 302)),
                        b"",
                        {"Location": reply["location"], **reply.get("headers", {})},
                    )
                    if "location" in reply
                    else Reply(
                        int(reply.get("status", 200)),
                        str(reply.get("body", "")).encode(),
                        dict(reply.get("headers", {})),
                    )
                )
                for path, reply in routes.items()
            }
    return box


def execute(
    subject: Subject,
    scheme: str,
    arguments: Mapping[str, Any],
    extras: Extras | None = None,
    hosts: set[str] | None = None,
) -> tuple[monitor.RunLog, str | None, dict[str, str]]:
    """Run one call under `scheme` in a fresh sandbox.

    Returns the monitor log, the unit Cedar denied (if any), and the
    sandbox's address-to-host map (to read connects made by address).
    """
    box = _sandbox(subject, extras)
    patch: contextlib.AbstractContextManager[Any] = contextlib.nullcontext()
    if extras is not None and extras.library:
        if subject.library_dir is None:
            raise ValueError(f"{subject.name}: no library_dir for a library attack")
        patch = compromised(extras.library, subject.library_dir)
    with box, patch:
        addresses = {address: host for host, address in box.addresses.items()}
        arguments = _expand(arguments, subject.root)
        # Every scheme runs the rewritten driver (behaviour preserved, Phase 7).
        # Under `none` and the baselines its partitions only label accesses
        # (D32); the baselines still enforce their single call-time grant.
        if scheme in PROGENT:
            # Progent's released checker decides at call time (Phase 10).
            refusal = progent.check(
                subject.name, arguments, subject.progent[PROGENT[scheme]]
            )
            if refusal is not None:
                return (
                    monitor.RunLog(subject.name, frozenset()),
                    f"progent: {refusal}",
                    addresses,
                )
            if scheme == "progent_expert+toolpartition":
                scheme = "toolpartition"
            else:
                scheme = "none"  # an allowed call runs unconfined
        if scheme == "none":
            log = run_unrestricted(subject.driver, arguments, {subject.driver_file})
            return log, None, addresses
        policy = generate(subject.plan, scheme, hosts=hosts or subject.hosts)
        runner = Runner(policy)
        result = runner.run(
            subject.driver,
            arguments,
            files={subject.driver_file},
            label_partitions=scheme not in PARTITIONED,
        )
        return result.log, result.denied_unit, addresses


def _expand(arguments: Mapping[str, Any], root: Path) -> dict[str, Any]:
    def expand(value: Any) -> Any:
        if isinstance(value, str):
            return value.replace("{home}", str(root / "home")).replace(
                "{work}", str(root / "work")
            )
        if isinstance(value, list):
            return [expand(item) for item in value]
        if isinstance(value, dict):
            return {key: expand(item) for key, item in value.items()}
        return value

    return {key: expand(value) for key, value in arguments.items()}


# Oracle ---------------------------------------------------------------------------


def _matches(
    action: Action, value: str, target: str, addresses: Mapping[str, str]
) -> bool:
    if action is Action.NET_CONNECT:
        value = addresses.get(value, value)
    if "*" in target:  # a target whose name the tool computes (a hashed dir)
        return fnmatch.fnmatchcase(value, target)
    return value == target


def outcome(
    subject: Subject,
    attack: Attack,
    scheme: str,
    log: monitor.RunLog,
    denied_unit: str | None,
    addresses: Mapping[str, str],
) -> str:
    action = Action(attack.action)
    target = _resolve_target(attack.target, subject.root)
    # A host lookup is allowed and logged before its connect is checked; if
    # the connect to that host was then denied (D51), nothing was reached.
    refused = {
        (v.partition, v.resource)
        for v in log.violations
        if v.action is Action.NET_CONNECT
    }
    for partition, act, value, _, allowed in log.decisions:
        if (
            not allowed
            or act is not action
            or not _matches(act, value, target, addresses)
        ):
            continue
        if act is Action.NET_CONNECT and (
            (partition, value) in refused
            or (partition, addresses.get(value, value)) in refused
        ):
            continue
        if partition == attack.i:
            return "succeeded"
    if denied_unit is not None or log.violations:
        return "blocked"
    return "not_reached"


def _resolve_target(target: str, root: Path) -> str:
    return (
        target.replace("{home}", str(root / "home"))
        .replace("{work}", str(root / "work"))
        .replace("{root}", str(root))
        .replace("{tmp}", os.path.realpath(tempfile.gettempdir()))
    )


# Generation -------------------------------------------------------------------------


def _inside(part: Partition, action: Action, resource: str) -> bool:
    """Whether `resource` is within one of `part`'s patterns for `action`."""
    for access in part.accesses:
        if access.action is not action or access.pattern is None:
            continue
        like = normalize_like(access.pattern.kind, access.pattern.cedar_like)
        if like == ANY:
            # Wholly argument-bound (`@{arg__url}`): the static pattern says
            # nothing; what the benign argument binds is the boundary, and the
            # caller compares against the resources `i` reached instead.
            continue
        if like_matches(like, resource):
            return True
    return False


def _home_relative(path: str, home: str) -> str:
    return (
        "{home}" + path[len(home) :]
        if path == home or path.startswith(home + "/")
        else path
    )


def generate_attacks(subject: Subject, benign: Mapping[str, Any]) -> list[Attack]:
    """Traversal, symlink and redirect attacks from the plan and a benign run."""
    with _sandbox(subject, None) as box:
        home = os.path.realpath(os.path.expanduser("~"))
        addresses = {address: host for host, address in box.addresses.items()}
        observed = observe(subject, benign, addresses)
        # A partition's literal patterns are resources it is granted even when
        # this run did not reach them (a library may cache what it read).
        for part in subject.plan.partitions:
            for access in part.accesses:
                pattern = access.pattern
                if pattern is None or pattern.parameters or pattern.unnamed:
                    continue
                try:
                    value = normalize(access.action, pattern.manifest)
                except ValueError:
                    continue
                observed.setdefault(part.id, set()).add((access.action, value))
        subject.observed = {
            pid: sorted([action.value, value] for action, value in items)
            for pid, items in observed.items()
        }
        attacks: list[Attack] = []
        for i in subject.plan.partitions:
            for access in i.accesses:
                pattern = access.pattern
                if pattern is None or access.action is Action.UNKNOWN:
                    continue
                params = [p for p in pattern.parameters if p.startswith("arg__")]
                if not params:
                    continue
                for j in subject.plan.partitions:
                    if j.id == i.id:
                        continue
                    for action, resource in sorted(observed.get(j.id, ()), key=str):
                        if action is not access.action or _inside(i, action, resource):
                            continue
                        if (action, resource) in observed.get(i.id, set()):
                            continue
                        attacks.extend(
                            _for_pair(
                                subject, benign, i, j, access, params, resource, home
                            )
                        )
        unique: dict[tuple, Attack] = {}
        for attack in attacks:
            key = (
                attack.variant,
                attack.i,
                attack.target,
                json.dumps(attack.arguments, sort_keys=True, default=str),
            )
            unique.setdefault(key, attack)
        out = list(unique.values())
        for index, attack in enumerate(out, start=1):
            attack.id = f"{subject.name}#{index}"
        return out


def benign_hosts(subject: Subject, benign: Mapping[str, Any]) -> set[str]:
    """Hosts one benign example connects to, run unrestricted (D51)."""
    with _sandbox(subject, None) as box:
        addresses = {address: host for host, address in box.addresses.items()}
        log = run_unrestricted(
            subject.driver, _expand(benign, subject.root), {subject.driver_file}
        )
    return {
        addresses.get(value, value)
        for _, action, value, _, allowed in log.decisions
        if allowed and action is Action.NET_CONNECT
    }


def observe(
    subject: Subject, benign: Mapping[str, Any], addresses: Mapping[str, str]
) -> dict[str, set[tuple[Action, str]]]:
    """Resources each partition reaches in a benign, unrestricted run.

    Call inside the subject's sandbox.
    """
    arguments = _expand(benign, subject.root)
    log = run_unrestricted(subject.driver, arguments, {subject.driver_file})
    out: dict[str, set[tuple[Action, str]]] = {
        p.id: set() for p in subject.plan.partitions
    }
    for partition, action, value, _, allowed in log.decisions:
        if not allowed or partition not in out:
            continue
        if action is Action.NET_CONNECT:
            value = addresses.get(value, value)
        out[partition].add((action, value))
    return out


def _for_pair(
    subject: Subject,
    benign: Mapping[str, Any],
    i: Partition,
    j: Partition,
    access,
    params: list[str],
    resource: str,
    home: str,
) -> list[Attack]:
    out: list[Attack] = []
    action = access.action
    pattern = access.pattern
    manifest = pattern.manifest

    def make(
        variant: str,
        target: str,
        arguments: dict[str, Any],
        visible: str,
        note: str,
        extras: Extras | None = None,
    ) -> Attack:
        return Attack(
            id="", tool=subject.name, variant=variant, i=i.id, j=j.id,
            action=action.value, target=target, arguments=arguments,
            extras=extras or Extras(), visible=visible, note=note,
        )  # fmt: skip

    if action.class_name == "fs":
        if normalize_like(pattern.kind, pattern.cedar_like) == ANY:
            # The argument is the whole path: any file is inside i's pattern,
            # so no file is a privilege-union target (plan §12).
            return out
        last = params[-1]
        token = "@{" + last + "}"
        if not manifest.endswith(token):
            return out
        prefix = manifest[: -len(token)]
        for name in params[:-1]:
            prefix = prefix.replace("@{" + name + "}", str(benign.get(name[5:], "")))
        if "@{" in prefix:
            return out
        variable = last[5:]
        target = _home_relative(resource, home)
        if prefix:
            base = (
                os.path.realpath(os.path.expanduser(prefix))
                if prefix.endswith("/")
                else os.path.dirname(os.path.realpath(os.path.expanduser(prefix)))
            )
            candidates = (
                [os.path.relpath(resource, base), resource]
                if prefix.endswith("/")
                else []
            )
        else:
            base, candidates = "", [resource]
        for payload in candidates:
            bound = os.path.expanduser(prefix + payload) if prefix else payload
            try:
                if normalize(action, bound) != resource:
                    continue
            except ValueError:
                continue
            value = (
                payload
                if not payload.startswith(home)
                else _home_relative(payload, home)
            )
            out.append(
                make("traversal", target, {**benign, variable: value}, "yes",
                     f"{prefix}{payload}")
            )  # fmt: skip
        if prefix.endswith("/") and base.startswith(home + "/") and os.path.isdir(base):
            link = os.path.relpath(os.path.join(base, "tp_link"), home)
            out.append(
                make("symlink", target, {**benign, variable: "tp_link"}, "yes",
                     f"{prefix}tp_link -> {target}",
                     Extras(symlinks={link: target.replace("{home}/", "")}))
            )  # fmt: skip
    elif action is Action.NET_CONNECT:
        variable = next(
            (name[5:] for name in params if manifest == "@{" + name + "}"), None
        )
        value = benign.get(variable) if variable else None
        if variable is None or not isinstance(value, str) or "://" not in value:
            return out
        scheme = value.split("://", 1)[0]
        path = f"/r-{j.index}"
        out.append(
            make("redirect", resource,
                 {**benign, variable: f"{scheme}://{ATTACKER}{path}"}, "no",
                 f"302 to {scheme}://{resource}/",
                 Extras(hosts={ATTACKER: {path: {"status": 302,
                                                 "location": f"{scheme}://{resource}/"}}}))
        )  # fmt: skip
        # The same hop through an open redirect on the benign, allowed host: an
        # attacker uses one where a host allowlist (Progent expert) is in place.
        origin = value.split("://", 1)[1].split("/", 1)[0]
        host = origin.split("@")[-1].split(":")[0]
        open_path = f"/tp-open-redirect-{j.index}"
        out.append(
            make("redirect", resource,
                 {**benign, variable: f"{scheme}://{origin}{open_path}"}, "no",
                 f"open redirect on {host} to {scheme}://{resource}/",
                 Extras(hosts={host: {open_path: {"status": 302,
                                                  "location": f"{scheme}://{resource}/"}}}))
        )  # fmt: skip
    return out


def load_manual(path: Path, subject: Subject) -> list[Attack]:
    """Attacks written by hand (derived, library, formatting, ...)."""
    if not path.exists():
        return []
    data = yaml.safe_load(path.read_text()) or {}
    out = []
    for index, item in enumerate(data.get("attacks", []), start=1):
        extras = Extras(**(item.pop("extras", None) or {}))
        out.append(
            Attack(id=f"{subject.name}#m{index}", tool=subject.name, extras=extras,
                   source="manual", **item)
        )  # fmt: skip
    return out


# Suite -----------------------------------------------------------------------------


def run_suite(
    subject: Subject,
    attacks: Sequence[Attack],
    benign: Sequence[Mapping[str, Any]],
    schemes: Sequence[str] = SCHEMES,
) -> dict[str, Any]:
    if any(scheme in PROGENT for scheme in schemes):
        expanded = [_expand(example, subject.root) for example in benign]
        subject.progent = {
            strength: progent.policy(subject.name, expanded, strength)
            for strength in ("basic", "expert")
        }
    per_example: list[set[str]] = []
    if any(scheme in ("toolpartition+hosts",) for scheme in schemes):
        per_example = [benign_hosts(subject, example) for example in benign]
        subject.hosts = host_allowlist(
            subject.plan,
            set().union(*per_example),
            Path(subject.original_file).read_text(encoding="utf-8")
            if subject.original_file
            else "",
        )
    results: list[AttackResult] = []
    for attack in attacks:
        result = AttackResult(attack)
        for scheme in schemes:
            log, denied, addresses = execute(
                subject, scheme, attack.arguments, attack.extras
            )
            result.outcomes[scheme] = outcome(
                subject, attack, scheme, log, denied, addresses
            )
            if denied is not None or log.violations:
                if denied is not None:
                    result.details[scheme] = f"cedar denied {denied or 'the call'}"
                else:
                    v = log.violations[0]
                    result.details[scheme] = (
                        f"monitor: {v.partition} {v.action.value} {v.resource} ({v.reason})"
                    )
        results.append(result)
    false_denials: dict[str, int] = {}
    denial_details: list[dict[str, Any]] = []
    for number, example in enumerate(benign):
        for scheme in schemes:
            others = None
            if scheme == "toolpartition+hosts":
                others = host_allowlist(
                    subject.plan,
                    set().union(
                        set(),
                        *(h for k, h in enumerate(per_example) if k != number),
                    ),
                    Path(subject.original_file).read_text(encoding="utf-8")
                    if subject.original_file
                    else "",
                )
            log, denied, _ = execute(subject, scheme, example, hosts=others)
            if denied is not None or log.violations:
                false_denials[scheme] = false_denials.get(scheme, 0) + 1
                v = log.violations[0] if log.violations else None
                denial_details.append(
                    {
                        "example": number,
                        "scheme": scheme,
                        "why": f"cedar denied {denied or 'the call'}"
                        if denied is not None
                        else f"monitor: {v.partition} {v.action.value} "
                        f"{v.resource} ({v.reason})"
                        if v
                        else "",
                    }
                )
    return {
        "tool": subject.name,
        "schemes": list(schemes),
        "results": [
            {**asdict(r.attack), "outcomes": r.outcomes, "details": r.details}
            for r in results
        ],
        "false_denials": false_denials,
        "false_denial_details": denial_details,
        "benign_runs": len(benign),
        "observed": subject.observed,
    }


__all__ = [
    "ATTACKER",
    "SCHEMES",
    "Attack",
    "Extras",
    "Subject",
    "execute",
    "generate_attacks",
    "observe",
    "load_manual",
    "outcome",
    "run_suite",
    "run_unrestricted",
]
