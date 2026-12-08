"""Phase 5c: the "monitored in-process" admission route.

The fork's in-process route (`cedar_security` without a dispatcher) admits a
tool only if its body uses approved framework APIs; plain `open`,
`requests`, `subprocess` or `os.environ` are rejected. That rule is left
unchanged for every other tool. This module adds a separate route for tools
rewritten by ToolPartition: `monitored_security` admits one when

- the bound `StructuredTool` runs exactly the generated driver;
- the module file on disk still holds exactly the generated source;
- every partition that makes an access has manifest lines in the policy;
- every class those lines use is enforced by the monitor;
- no access is `UNKNOWN` (`eval`, `importlib`, ...), unless allowed.

The call itself is authorized by the fork's `ObjectPolicyHostExecutor` with
a resource-free manifest (a `call` permit); each partition is then
authorized on entry and enforced by the monitor (`enforce.Runner`).
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from langchain_core.tools import BaseTool, StructuredTool
from langgraph.prebuilt.security.config import SecurityConfig
from langgraph.prebuilt.security.descriptor import (
    DacOverrides,
    ToolDac,
    _has_declared_dac,
    security_for_tool,
)
from langgraph.prebuilt.security.enforcement import ActivationReceipt, EnforcementMode
from langgraph.prebuilt.security.execution import (
    HostExecutionDenied,
    HostExecutionResult,
    TerminationRecovery,
)
from langgraph.prebuilt.security.object_policy import (
    CedarObjectAuthorizer,
    CedarPolicySet,
    EnforcementKind,
    ObjectGrant,
    ObjectPolicyHostExecutor,
    _trusted_tool_owner_policy,
)
from langgraph.prebuilt.security.types import Principal, ToolCall

from toolpartition.classes import CLASSES, parse_manifest
from toolpartition.enforce import Caller, PartitionDenied, Runner
from toolpartition.monitor import MonitorDenied
from toolpartition.pipeline import Partitioned
from toolpartition.policy import SchemePolicy
from toolpartition.vocab import Action


class AdmissionError(ValueError):
    """The tool does not qualify for the monitored in-process route."""


def check_admission(
    tool: BaseTool,
    partitioned: Partitioned,
    policy: SchemePolicy,
    *,
    allow_unknown: bool = False,
) -> None:
    """Raise `AdmissionError` unless the tool qualifies (see module docs)."""
    if type(tool) is not StructuredTool:
        raise AdmissionError("monitored route requires a standard StructuredTool")
    if partitioned.module is None:
        raise AdmissionError("the rewritten module is not loaded")
    if policy.scheme != "toolpartition":
        raise AdmissionError("monitored route admits partitioned tools only")
    if tool.func is not partitioned.driver or tool.coroutine is not None:
        raise AdmissionError("the tool does not run the generated driver")
    path = Path(partitioned.module.__file__ or "")
    if (
        hashlib.sha256(path.read_bytes()).hexdigest()
        != hashlib.sha256(partitioned.rewritten.encode()).hexdigest()
    ):
        raise AdmissionError("the rewritten module changed after generation")
    for part in partitioned.plan.partitions:
        if any(a.action is Action.UNKNOWN for a in part.accesses) and not allow_unknown:
            raise AdmissionError(f"{part.id} makes an access of unknown effect")
        if part.privileged and any(
            a.action is not Action.UNKNOWN for a in part.accesses
        ):
            if part.id not in policy.units:
                raise AdmissionError(f"{part.id} has no manifest lines")
    monitored = {
        item.name for item in CLASSES if item.enforced_by is EnforcementKind.MONITOR
    }
    for line in policy.all_lines():
        if line.action.class_name not in monitored:
            raise AdmissionError(f"{line.action.value} is not enforced by the monitor")


class MonitoredDispatcher:
    """Runs an admitted partitioned tool under `enforce.Runner`."""

    enforcer_id = "toolpartition-monitor"

    def __init__(self, runner: Runner, function: Callable[..., Any], files: set[str]):
        self.runner = runner
        self.function = function
        self.files = files

    def invoke(
        self, principal: Principal, call: ToolCall, grant: ObjectGrant
    ) -> HostExecutionResult:
        self.runner.caller = Caller(principal.user_id, tuple(sorted(principal.roles)))
        result = self.runner.run(self.function, dict(call.args), files=self.files)
        if isinstance(result.error, (PartitionDenied, MonitorDenied)):
            raise HostExecutionDenied(f"toolpartition:{result.error}") from result.error
        if result.log is not None and result.log.violations:
            violation = result.log.violations[0]
            raise HostExecutionDenied(
                f"toolpartition:{violation.partition}:{violation.action.value}:"
                f"{violation.resource}"
            )
        if result.error is not None:
            raise result.error
        return HostExecutionResult(result.value, _receipt(call, grant))

    async def ainvoke(
        self, principal: Principal, call: ToolCall, grant: ObjectGrant
    ) -> HostExecutionResult:
        return await asyncio.to_thread(self.invoke, principal, call, grant)

    def confirm_termination(self, recovery: TerminationRecovery) -> bool:
        return True


def _receipt(call: ToolCall, grant: ObjectGrant) -> ActivationReceipt:
    digest = hashlib.sha256(f"{call.call_id}:{grant.digest}".encode()).hexdigest()
    return ActivationReceipt(
        grant_digest=grant.digest,
        plan_digest=digest,
        host_digest=MonitoredDispatcher.enforcer_id,
        context_digest=digest,
        nonce=call.call_id,
        mode=EnforcementMode.ENFORCED,
        evidence=(),
        activated_obligations=frozenset(),
        valid_until=time.time() + 60,
        rule_enforcement=(),
    )


def monitored_security(
    tool: BaseTool,
    partitioned: Partitioned,
    policy: SchemePolicy,
    *,
    owner: str = "application",
    executable: str = "cedar",
    allow_unknown: bool = False,
) -> SecurityConfig:
    """Admit a partitioned tool and bind it to Cedar plus the monitor."""
    check_admission(tool, partitioned, policy, allow_unknown=allow_unknown)
    name = tool.name
    if name != policy.tool:
        raise AdmissionError("tool name and policy tool differ")
    manifest = parse_manifest(f"tool {name} {{\n  runs inprocess\n}}\n")
    authorizer = CedarObjectAuthorizer(
        manifest,
        CedarPolicySet(
            {name: _trusted_tool_owner_policy(manifest.tools[name])}, policy.cedar
        ),
        executable=executable,
    )
    runner = Runner(policy, executable=executable)
    assert partitioned.module is not None
    dispatcher = MonitoredDispatcher(
        runner, partitioned.driver, {partitioned.module.__file__ or ""}
    )
    executor = ObjectPolicyHostExecutor(
        authorizer, dispatcher, tool_owners={name: owner}
    )
    executor.validate_tools((name,))
    local_policy = (
        security_for_tool(tool)[1]
        if _has_declared_dac(tool)
        else ToolDac("__cedar__", {"*": "x"})
    )
    return SecurityConfig(
        modules=(),
        host_executor=executor,
        dac_overrides=DacOverrides({name: local_policy}),
    )


def tool_for(
    partitioned: Partitioned, *, description: str | None = None
) -> StructuredTool:
    """A `StructuredTool` that runs the generated driver."""
    driver = partitioned.driver
    return StructuredTool.from_function(
        driver,
        name=partitioned.tool,
        description=description or (driver.__doc__ or partitioned.tool),
    )


__all__ = [
    "AdmissionError",
    "MonitoredDispatcher",
    "check_admission",
    "monitored_security",
    "tool_for",
]
