"""Phase 5a: authorize partitions on entry and run tools under the monitor.

`Runner.run` executes one call under a scheme:

- `toolpartition`: the rewritten driver runs; each `partition(id, inputs)`
  binds the partition's manifest lines to `inputs`, authorizes them through
  the fork's `CedarObjectAuthorizer` with `context.partition` set, and
  installs the surviving lines as the active grant. A denial raises before
  any of the partition's code runs.
- `per_tool` and `per_requirement`: the original tool runs with one grant
  authorized at call time (all lines at once, or each line on its own) and
  enforced by the same monitor for the whole run.

Decisions are cached per process on `(unit, expanded lines, policy)`, so a
partition entered in a loop runs Cedar once per distinct binding. Raw and
cached authorizations are counted separately, as are Cedar processes.

Backends (D52, Phase 13): `cli` (the fork's `CedarObjectAuthorizer`, one
Cedar process per request; the default), `cedarpy` (`BatchedCedarAuthorizer`,
in process, one batch per policy set), and `shadow` (both; the CLI decides and
every comparison is appended to `$TP_CEDAR_SHADOW_LOG`). `TP_CEDAR_BACKEND`
sets the default.
"""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import inspect
import json
import os
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from langgraph.prebuilt.security.object_policy import (
    CedarObjectAuthorizer,
    ObjectGrant,
    ObjectGrantLine,
    ObjectPolicyDenied,
)

from toolpartition import monitor, runtime
from toolpartition.classes import normalize
from toolpartition.outer import callable_of, entry_of
from toolpartition.policy import PARTITIONED, SchemePolicy
from toolpartition.vocab import ANY, Action, manifest_parameters

BACKENDS = ("cli", "cedarpy", "shadow")
# Read once at import: sandboxes replace the environment while tools run.
_settings = {
    "backend": os.environ.get("TP_CEDAR_BACKEND", "cli"),
    "shadow_log": os.environ.get("TP_CEDAR_SHADOW_LOG", ""),
}


def configure(*, backend: str | None = None, shadow_log: str | None = None) -> None:
    """Set the default Cedar backend and the shadow log (tests, benchmarks)."""
    if backend is not None:
        if backend not in BACKENDS:
            raise ValueError(f"unknown Cedar backend {backend!r}")
        _settings["backend"] = backend
    if shadow_log is not None:
        _settings["shadow_log"] = shadow_log


def _outcome(call: Callable[[], ObjectGrant]) -> tuple[Any, Any]:
    """`(comparable decision, grant or exception)` of one authorization."""
    try:
        grant = call()
    except ObjectPolicyDenied as exc:
        return ["deny", str(exc)], exc
    return ["allow", sorted(line.line_id for line in grant.lines)], grant


def _shadow_log(
    policy: SchemePolicy,
    unit: str,
    request: Mapping[str, Any],
    cli: Any,
    fast: Any,
    same: bool,
) -> None:
    path = _settings["shadow_log"]
    if not path:
        return
    record = {
        "tool": policy.tool,
        "scheme": policy.scheme,
        "unit": unit,
        "arguments": {k: repr(v)[:200] for k, v in request["arguments"].items()},
        "cli": cli,
        "cedarpy": fast,
        "same": same,
    }
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


class PartitionDenied(PermissionError):
    """Cedar denied a partition (or a call-time unit) before it ran."""


@dataclass
class Stats:
    authorizations: int = 0
    cache_hits: int = 0
    cedar_processes: int = 0
    cedar_calls: int = 0  # in-process `cedarpy` batch calls
    cedar_requests: int = 0  # requests those calls carried
    shadow_compared: int = 0
    shadow_differences: int = 0
    authorize_seconds: list[float] = field(default_factory=list)
    cached_seconds: list[float] = field(default_factory=list)


@dataclass
class RunResult:
    value: Any = None
    error: BaseException | None = None
    log: monitor.RunLog = field(default_factory=lambda: monitor.RunLog("", frozenset()))
    entered: list[str] = field(default_factory=list)
    denied_unit: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def blocked(self) -> bool:
        return self.denied_unit is not None or bool(self.log.violations)


@dataclass(frozen=True)
class Caller:
    principal_id: str = "alice"
    roles: tuple[str, ...] = ("user",)
    owner: str = "application"


class Runner:
    def __init__(
        self,
        policy: SchemePolicy,
        *,
        executable: str = "cedar",
        cache: bool = True,
        caller: Caller = Caller(),
        backend: str | None = None,
    ) -> None:
        self.backend = backend or _settings["backend"]
        if self.backend not in BACKENDS:
            raise ValueError(f"unknown Cedar backend {self.backend!r}")
        self.policy = policy
        self.executable = executable
        self.use_cache = cache
        self.caller = caller
        self.stats = Stats()
        self._authorizers: dict[str, CedarObjectAuthorizer] = {}
        self._batched: dict[str, Any] = {}
        self._cache: dict[str, tuple[ObjectGrantLine, ...]] = {}
        self._digest = hashlib.sha256(
            (policy.cedar + json.dumps(sorted(policy.units))).encode()
        ).hexdigest()

    # Authorization -------------------------------------------------------

    def _authorizer(self, unit: str) -> CedarObjectAuthorizer:
        found = self._authorizers.get(unit)
        if found is None:
            found = self.policy.authorizer(unit, executable=self.executable)
            original = found._run

            def counting(*args, _original=original):
                self.stats.cedar_processes += 1
                return _original(*args)

            setattr(found, "_run", counting)
            self._authorizers[unit] = found
        return found

    def _batched_authorizer(self, unit: str) -> Any:
        found = self._batched.get(unit)
        if found is None:
            # Lazy: cedarpy is optional (the CLI backend needs none of it).
            from toolpartition.cedar_backend import (  # noqa: PLC0415
                BatchedCedarAuthorizer,
            )

            cli = self._authorizer(unit)
            found = BatchedCedarAuthorizer(
                cli.manifest, cli.policies, executable=self.executable
            )
            self._batched[unit] = found
        return found

    def _decide(self, unit: str, **request: Any) -> ObjectGrant:
        """One authorization through the configured backend."""
        if self.backend == "cli":
            return self._authorizer(unit).authorize(**request)
        batched = self._batched_authorizer(unit)
        before = (batched.batch_stats.calls, batched.batch_stats.requests)
        try:
            if self.backend == "cedarpy":
                return batched.authorize(**request)
            cli = _outcome(lambda: self._authorizer(unit).authorize(**request))
            fast = _outcome(lambda: batched.authorize(**request))
            self.stats.shadow_compared += 1
            same = cli[0] == fast[0]
            if not same:
                self.stats.shadow_differences += 1
            _shadow_log(self.policy, unit, request, cli[0], fast[0], same)
            if isinstance(cli[1], BaseException):
                raise cli[1]
            return cli[1]
        finally:
            self.stats.cedar_calls += batched.batch_stats.calls - before[0]
            self.stats.cedar_requests += batched.batch_stats.requests - before[1]

    def authorize(
        self, unit: str, arguments: Mapping[str, Any], call_id: str
    ) -> ObjectGrant:
        """The grant for `unit` bound to `arguments`, or `PartitionDenied`.

        The authorizer is trusted: it runs with the monitor suspended.
        """
        with monitor.suspended():
            return self._authorize(unit, arguments, call_id)

    def _authorize(
        self, unit: str, arguments: Mapping[str, Any], call_id: str
    ) -> ObjectGrant:
        tool = self.policy.tool
        if unit not in self.policy.units:
            return ObjectGrant(
                self.caller.principal_id, tool, call_id, self._digest, ()
            )
        authorizer = self._authorizer(unit)
        start = time.perf_counter()
        try:
            candidates = authorizer.manifest.expand(tool, arguments)
        except ObjectPolicyDenied as exc:
            raise PartitionDenied(f"{unit}: {exc}") from exc
        caller = [
            self.caller.principal_id,
            sorted(self.caller.roles),
            self.caller.owner,
        ]
        key = json.dumps(
            [unit, self._digest, caller, [_canonical(line) for line in candidates]],
            sort_keys=True,
        )
        if self.use_cache and key in self._cache:
            self.stats.cache_hits += 1
            lines = self._cache[key]
            self.stats.cached_seconds.append(time.perf_counter() - start)
            return ObjectGrant(
                self.caller.principal_id, tool, call_id, self._digest, lines
            )
        self.stats.authorizations += 1
        try:
            grant = self._decide(
                unit,
                principal_id=self.caller.principal_id,
                roles=self.caller.roles,
                tool_name=tool,
                tool_owner=self.caller.owner,
                call_id=call_id,
                arguments=arguments,
                partition=unit,
            )
        except ObjectPolicyDenied as exc:
            raise PartitionDenied(f"{unit}: {exc}") from exc
        finally:
            self.stats.authorize_seconds.append(time.perf_counter() - start)
        if self.use_cache:
            self._cache[key] = grant.lines
        return grant

    # Running ---------------------------------------------------------------

    def run(
        self,
        function: Callable[..., Any],
        arguments: Mapping[str, Any],
        *,
        files: set[str] | frozenset[str] = frozenset(),
        label_partitions: bool = False,
    ) -> RunResult:
        """Run one call of `function` under this runner's scheme."""
        call_id = uuid.uuid4().hex
        target = entry_of(function)
        invoke = callable_of(function)
        tool_files = set(files) | {target.__code__.co_filename}
        result = RunResult()
        with (
            monitor.tool_run(self.policy.tool, tool_files) as log,
            runtime.recording_entries() as entered,
        ):
            result.log = log
            try:
                if self.policy.scheme in PARTITIONED:
                    with self._entering(call_id, result):
                        result.value = _complete(invoke(**arguments))
                else:
                    grant = self._call_time_grant(
                        _with_defaults(target, arguments), call_id, result
                    )
                    with (
                        monitor.activate(
                            f"{self.policy.tool}:{self.policy.scheme}", grant
                        ),
                        _labelling(label_partitions),
                    ):
                        result.value = _complete(invoke(**arguments))
            except BaseException as exc:
                result.error = exc
            result.entered = list(entered)
        return result

    def _derived(self, unit: str, inputs: Mapping[str, Any]) -> frozenset[str]:
        """Selectors of `unit`'s derived host lines bound to `inputs` (D51)."""
        out: set[str] = set()
        for line in self.policy.units.get(unit, []):
            if not line.derived:
                continue
            if line.manifest == ANY:
                out.add(ANY)
                continue
            text = line.manifest
            for name in manifest_parameters(text):
                text = text.replace("@{" + name + "}", str(inputs.get(name, "")))
            try:
                out.add(normalize(Action.NET_CONNECT, text))
            except ValueError:
                continue
        return frozenset(out)

    def _call_time_grant(
        self, arguments: Mapping[str, Any], call_id: str, result: RunResult
    ) -> ObjectGrant:
        lines: list[ObjectGrantLine] = []
        for unit in self.policy.units:
            try:
                grant = self.authorize(unit, arguments, call_id)
            except PartitionDenied:
                result.denied_unit = unit
                raise
            lines.extend(grant.lines)
        return ObjectGrant(
            self.caller.principal_id,
            self.policy.tool,
            call_id,
            self._digest,
            tuple(lines),
        )

    @contextmanager
    def _entering(self, call_id: str, result: RunResult) -> Iterator[None]:
        @contextmanager
        def enter(pid: str, inputs: Mapping[str, Any]) -> Iterator[None]:
            try:
                grant = self.authorize(pid, inputs, call_id)
            except PartitionDenied:
                result.denied_unit = pid
                raise
            with monitor.activate(
                pid,
                grant,
                derived=self._derived(pid, inputs),
                allowlist=self.policy.hosts,
            ):
                yield

        token = runtime._enter_hook.set(enter)
        try:
            yield
        finally:
            runtime._enter_hook.reset(token)


@contextmanager
def _labelling(enabled: bool) -> Iterator[None]:
    """Under a baseline, let a rewritten driver's partitions only label accesses."""
    if not enabled:
        yield
        return

    @contextmanager
    def enter(pid: str, inputs: Mapping[str, Any]) -> Iterator[None]:
        with monitor.labelled(pid):
            yield

    token = runtime._enter_hook.set(enter)
    try:
        yield
    finally:
        runtime._enter_hook.reset(token)


def _with_defaults(
    function: Callable[..., Any], arguments: Mapping[str, Any]
) -> dict[str, Any]:
    """`arguments` plus the signature's defaults for the ones left out.

    A call-time check binds manifest lines to the call's arguments; a line
    naming a defaulted parameter must see the default the call will use.
    """
    try:
        bound = inspect.signature(function).bind_partial(**arguments)
    except (TypeError, ValueError):
        return dict(arguments)
    bound.apply_defaults()
    return dict(bound.arguments)


def _complete(value: Any) -> Any:
    """Run an async tool's coroutine to completion in this context."""
    if inspect.isawaitable(value):

        async def wait() -> Any:
            return await value

        # The event loop is trusted machinery: create and close it with the
        # monitor suspended; the tool's coroutine runs in the monitored context.
        context = contextvars.copy_context()
        with monitor.suspended(), asyncio.Runner() as runner:
            return runner.run(wait(), context=context)
    return value


def _canonical(line: ObjectGrantLine) -> dict:
    data = dict(line.canonical())
    data.pop("line_id", None)
    return data


__all__ = ["Caller", "PartitionDenied", "RunResult", "Runner", "Stats"]
