"""Phase 13 (D52): a `cedarpy` authorizer that batches a partition's lines.

`BatchedCedarAuthorizer` makes the same decisions as the fork's
`CedarObjectAuthorizer` with the same requests, policies and entities, but
evaluates them in process with `cedarpy` instead of one Cedar CLI process per
request:

- the owner, envelope and MAC policy texts are validated once per process
  (cached by text and schema), not on every authorization;
- the call-level checks and the owner and envelope checks of every manifest
  line each go to Cedar in one `is_authorized_batch` call per policy set; the
  MAC check of a line uses a policy set of its own (`_candidate_permit` names
  the line), so those are evaluated one by one, still in process;
- the decisions are then applied in the fork's order (line by line: owner,
  envelope, MAC), so a `need` line raises the same denial as the CLI path and
  a `want` line is dropped the same way.

Requests are evaluated without a schema, as the CLI's `authorize` is. The
CLI stays the fork's default (D52); `toolpartition.enforce.Runner` picks the
backend (`cli`, `cedarpy`, or `shadow`, which runs both and records any
difference). The fork's code is only read: its private request builders are
imported, not changed.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import cedarpy
from langgraph.prebuilt.security.mac import runtime_mac_forbids
from langgraph.prebuilt.security.object_policy import (
    CedarObjectAuthorizer,
    ObjectGrant,
    ObjectGrantLine,
    ObjectPolicyDenied,
    Requirement,
    _call_permit,
    _call_request,
    _candidate_permit,
    _entities,
    _request,
)

CEDARPY_VERSION = "4.12.2"
"""The pinned `cedarpy` release (`DECISIONS.md`, D52)."""

_validated: dict[str, bool] = {}
_validated_lock = threading.Lock()


@dataclass
class BatchStats:
    """Counts for RQ5: in-process Cedar calls and requests they carried."""

    calls: int = 0
    requests: int = 0
    validations: int = 0
    seen: list[str] = field(default_factory=list)


def _context(request: Mapping[str, object]) -> dict[str, Any]:
    out: dict[str, Any] = dict(request)
    context: Any = request.get("context") or {}
    out["context"] = dict(context)
    return out


class BatchedCedarAuthorizer(CedarObjectAuthorizer):
    """`CedarObjectAuthorizer` with every decision made by `cedarpy`."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.batch_stats = BatchStats()

    # Cedar calls -------------------------------------------------------------

    def _validate_text(self, schema: str, name: str, source: str) -> None:
        key = hashlib.sha256((schema + "\0" + source).encode()).hexdigest()
        with _validated_lock:
            known = _validated.get(key)
        if known is None:
            self.batch_stats.validations += 1
            result = cedarpy.validate_policies(source, schema)
            known = bool(result.validation_passed)
            with _validated_lock:
                _validated[key] = known
        if not known:
            raise ObjectPolicyDenied(f"cedar:validation:{name}")

    def _batch(
        self,
        name: str,
        source: str,
        entities: Sequence[Mapping[str, object]],
        requests: Sequence[Mapping[str, object]],
    ) -> list[bool]:
        if not requests:
            return []
        self.batch_stats.calls += 1
        self.batch_stats.requests += len(requests)
        results = cedarpy.is_authorized_batch(
            [_context(request) for request in requests],
            source,
            json.dumps(list(entities)),
        )
        out = []
        for result in results:
            decision = getattr(result, "decision", None)
            if decision not in (cedarpy.Decision.Allow, cedarpy.Decision.Deny):
                raise ObjectPolicyDenied(f"cedar:evaluation:{name}")
            out.append(decision == cedarpy.Decision.Allow)
        return out

    # Authorization -------------------------------------------------------------

    def authorize(
        self,
        *,
        principal_id: str,
        roles: Iterable[str],
        tool_name: str,
        tool_owner: str,
        call_id: str,
        arguments: Mapping[str, object],
        labels: Mapping[tuple[str, str], Mapping[str, str]] | None = None,
        partition: str = "",
    ) -> ObjectGrant:
        operator_forbids = runtime_mac_forbids()
        mandatory_forbids = "\n".join((operator_forbids, self.policies.mac_forbids))
        candidates = self.manifest.expand(tool_name, arguments, labels=labels)
        owner_policy = self.policies.owner_permits.get(tool_name)
        if owner_policy is None:
            raise ObjectPolicyDenied(f"cedar:owner_policy_missing:{tool_name}")
        schema = self.manifest.registry.cedar_schema()
        entities = _entities(
            self.manifest.registry,
            principal_id,
            roles,
            tool_name,
            tool_owner,
            candidates,
        )
        envelope_policy = "\n".join(
            value
            for value in (self.policies.principal_permits, self.policies.share_permits)
            if value.strip()
        )
        parts = {
            "owner": owner_policy,
            "envelope": envelope_policy,
            "mac": self.policies.mac_forbids,
        }
        for name, source in parts.items():
            if not source.strip() and name == "mac":
                continue
            self._validate_text(schema, name, source)
        if operator_forbids:
            try:
                cedarpy.PolicySet.from_str(operator_forbids)
            except Exception as exc:
                raise ObjectPolicyDenied("cedar:validation:operator-mac") from exc
        call_request = _call_request(principal_id, tool_name)
        (owner_call,) = self._batch(
            "owner-call", owner_policy, entities, [call_request]
        )
        if not owner_call:
            raise ObjectPolicyDenied(f"dac:call:{tool_name}")
        if not candidates:
            (envelope_call,) = self._batch(
                "envelope-call",
                self.policies.principal_permits,
                entities,
                [call_request],
            )
            if not envelope_call:
                raise ObjectPolicyDenied(f"dac:envelope_call:{tool_name}")
        if mandatory_forbids.strip():
            (mac_call,) = self._batch(
                "mac-call",
                _call_permit(principal_id, tool_name) + mandatory_forbids,
                entities,
                [call_request],
            )
            if not mac_call:
                raise ObjectPolicyDenied(f"mac:call:{tool_name}")
        requests = [
            _request(self.manifest.registry, principal_id, tool_name, line, partition)
            for line in candidates
        ]
        owner = self._batch("owner", owner_policy, entities, requests)
        envelope = self._batch("envelope", envelope_policy, entities, requests)
        retained: list[ObjectGrantLine] = []
        for index, line in enumerate(candidates):
            need = line.requirement is Requirement.NEED
            if not owner[index]:
                if need:
                    raise ObjectPolicyDenied(f"dac:owner:{line.line_id}")
                continue
            if not envelope[index]:
                if need:
                    raise ObjectPolicyDenied(f"dac:envelope:{line.line_id}")
                continue
            (mac,) = self._batch(
                "mac-eval",
                _candidate_permit(principal_id, line) + mandatory_forbids,
                entities,
                [requests[index]],
            )
            if not mac:
                if need:
                    raise ObjectPolicyDenied(f"mac:forbid:{line.line_id}")
                continue
            retained.append(line)
        if candidates and not retained:
            raise ObjectPolicyDenied(f"dac:no_manifest_access:{tool_name}")
        waived_lines: dict[str, str] = {}
        for line in retained:
            if self.manifest.registry.defers_to_lowering(line):
                continue
            if self.manifest.registry.supports(line):
                continue
            reason = self.enforcement_waivers.get(line.class_name)
            if reason is None:
                object_class = self.manifest.registry.classes[line.class_name]
                raise ObjectPolicyDenied(
                    f"unsupported:{line.class_name}:{line.operation}:"
                    f"{object_class.enforced_by.value}"
                )
            waived_lines[line.line_id] = reason
        return ObjectGrant(
            principal_id,
            tool_name,
            call_id,
            (
                hashlib.sha256(
                    (self.policies.digest + operator_forbids).encode()
                ).hexdigest()
                if operator_forbids
                else self.policies.digest
            ),
            tuple(retained),
            waived_lines,
        )


__all__ = ["CEDARPY_VERSION", "BatchStats", "BatchedCedarAuthorizer"]
