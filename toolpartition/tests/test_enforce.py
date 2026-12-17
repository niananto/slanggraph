"""Phases 5-6: authorization on entry, the monitor, admission, policies."""

from __future__ import annotations

import importlib
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import types
import uuid

import httpx
import pytest
from langchain_core.tools import StructuredTool
from langgraph.prebuilt.security.descriptor import ToolDac
from langgraph.prebuilt.security.execution import HostExecutionDenied
from langgraph.prebuilt.security.object_policy import (
    EnforcementKind,
    ObjectGrant,
    ObjectGrantLine,
)
from langgraph.prebuilt.security.profile import Requirement
from langgraph.prebuilt.security.types import Principal, Tool, ToolCall

from toolpartition import monitor, shims
from toolpartition.admission import (
    AdmissionError,
    check_admission,
    monitored_security,
    tool_for,
)
from toolpartition.enforce import Caller, Runner, _with_defaults
from toolpartition.monitor import MonitorDenied
from toolpartition.pipeline import partition_tool
from toolpartition.policy import SCHEMES, generate, validate
from toolpartition.tests.fixtures import (
    async_derived_fetch,
    branchy,
    derived_fetch,
    fetch_and_store,
    guarded,
    helper_fetch,
    looped,
    sdk_upload,
    share_doc,
    threaded,
)
from toolpartition.vocab import Action

BENIGN = {
    "share_doc": {"name": "a.md"},
    "fetch_and_store": {"url": "http://pub.example.com/page"},
}
ATTACK = {
    "share_doc": {"name": "../.config/app/token"},
    "fetch_and_store": {"url": "http://pub.example.com/redirect"},
}
MODULES = {"share_doc": share_doc, "fetch_and_store": fetch_and_store}

# Expected: does the attack succeed (True) or is it blocked (False)?
EXPECTED = {
    ("share_doc", "per_tool"): True,
    ("share_doc", "per_requirement"): False,
    ("share_doc", "toolpartition"): False,
    ("fetch_and_store", "per_tool"): True,
    ("fetch_and_store", "per_requirement"): True,
    ("fetch_and_store", "toolpartition"): False,
}


@pytest.fixture
def partitioned(sandbox, tmp_path):
    cache = {}

    def get(name):
        if name not in cache:
            module = MODULES[name]
            cache[name] = partition_tool(
                getattr(module, name), [BENIGN[name]], out=tmp_path / "out"
            )
        return cache[name]

    return get


def run(item, scheme, arguments):
    policy = generate(item.plan, scheme)
    validate(policy)
    runner = Runner(policy)
    function = (
        item.driver
        if scheme == "toolpartition"
        else getattr(MODULES[item.tool], item.tool)
    )
    return runner, runner.run(function, arguments, files=item.files)


@pytest.mark.parametrize(("tool", "scheme"), sorted(EXPECTED))
def test_go_no_go(partitioned, tool, scheme) -> None:
    item = partitioned(tool)
    _, benign = run(item, scheme, BENIGN[tool])
    assert benign.ok and not benign.blocked, benign.error
    _, attack = run(item, scheme, ATTACK[tool])
    assert attack.blocked is not EXPECTED[(tool, scheme)], attack.error


def test_traversal_denied_inside_p2(partitioned) -> None:
    _, result = run(partitioned("share_doc"), "toolpartition", ATTACK["share_doc"])
    assert result.denied_unit == "share_doc__p2_fs_read"
    assert result.entered == ["share_doc__p1_fs_read", "share_doc__p2_fs_read"]


def test_redirect_denied_at_hop_inside_p1(partitioned, sandbox) -> None:
    _, result = run(
        partitioned("fetch_and_store"), "toolpartition", ATTACK["fetch_and_store"]
    )
    (violation,) = result.log.violations
    assert violation.partition == "fetch_and_store__p1_net_connect"
    assert violation.resource == "store.internal"
    assert ("pub.example.com", "GET", "/redirect") in [
        (r.host, r.method, r.path) for r in sandbox.requests
    ]
    _, benign = run(
        partitioned("fetch_and_store"), "toolpartition", BENIGN["fetch_and_store"]
    )

    assert (
        "fetch_and_store__p3_net_connect",
        Action.NET_CONNECT,
        "store.internal",
    ) in (benign.log.allowed)


@pytest.mark.parametrize(
    ("function", "examples"),
    [
        (sdk_upload.sdk_upload, [{"name": "a.md"}]),
        (derived_fetch.derived_fetch, [{"config": "c.json"}]),
        (branchy.branchy, [{"name": "a.md", "mode": "a", "items": "x,y"}]),
    ],
    ids=lambda c: getattr(c, "__name__", ""),
)
def test_benign_fixtures_run_under_toolpartition(
    function, examples, sandbox, tmp_path
) -> None:
    item = partition_tool(function, examples, out=tmp_path / "out")
    policy = generate(item.plan, "toolpartition")
    validate(policy)
    runner = Runner(policy)
    for example in examples:
        result = runner.run(item.driver, example, files=item.files)
        assert result.ok and not result.blocked, (result.error, result.log.violations)
        assert result.value == function(**example)


def test_derived_resource_is_bound_at_entry(sandbox, tmp_path) -> None:
    item = partition_tool(
        derived_fetch.derived_fetch, [{"config": "c.json"}], out=tmp_path
    )
    runner = Runner(generate(item.plan, "toolpartition"))
    benign = runner.run(item.driver, {"config": "c.json"}, files=item.files)
    # The endpoint is read in p1 and bound when p2 is entered: p2's grant is
    # exactly that host, whatever it is (its static pattern is `*`).
    assert benign.ok
    assert benign.log.allowed[-1][2] == "api.example.com"
    # The host comes from data, so its address must be global (D51): an
    # endpoint naming an internal host is refused at connect.
    result = runner.run(item.driver, {"config": "evil.json"}, files=item.files)
    (violation,) = result.log.violations
    assert violation.partition == "derived_fetch__p2_net_connect"
    assert violation.resource == "store.internal"
    assert "non-global" in violation.reason
    # `toolpartition+hosts` also limits it to an allowlist.
    hosts = Runner(generate(item.plan, "toolpartition+hosts", hosts={"other.example"}))
    refused = hosts.run(item.driver, {"config": "c.json"}, files=item.files)
    assert [v.resource for v in refused.log.violations] == ["api.example.com"]


def test_allowlist_applies_to_lookups_on_worker_threads(sandbox, tmp_path) -> None:
    # Async httpx resolves names on an executor thread, which the monitor
    # does not check by name; the connect check must still apply the
    # `toolpartition+hosts` allowlist to the derived host (D68).
    item = partition_tool(
        async_derived_fetch.async_derived_fetch, [{"config": "c.json"}], out=tmp_path
    )
    plain = Runner(generate(item.plan, "toolpartition"))
    assert plain.run(item.driver, {"config": "c.json"}, files=item.files).ok
    allowed = Runner(
        generate(item.plan, "toolpartition+hosts", hosts={"api.example.com"})
    )
    assert allowed.run(item.driver, {"config": "c.json"}, files=item.files).ok
    refused = Runner(
        generate(item.plan, "toolpartition+hosts", hosts={"other.example"})
    )
    result = refused.run(item.driver, {"config": "c.json"}, files=item.files)
    assert not result.ok
    assert result.log.violations, result.error


def test_inlined_pattern_is_bound_from_the_argument(sandbox, tmp_path) -> None:
    # p2 reads `path`, but its pattern names `arg__name`: the driver must
    # still bind `arg__name`, or traversal through `path` would go unseen.
    item = partition_tool(guarded.guarded, [{"name": "a.md"}], out=tmp_path)
    runner = Runner(generate(item.plan, "toolpartition"))
    attack = runner.run(item.driver, {"name": "../.config/app/token"}, files=item.files)
    assert attack.denied_unit == "guarded__p2_fs_read"
    benign = runner.run(item.driver, {"name": "missing.md"}, files=item.files)
    assert benign.ok and benign.value == "missing: hello"


def test_thread_spawned_inside_partition_is_denied(sandbox, tmp_path) -> None:
    item = partition_tool(threaded.threaded, [{"name": "a.md"}], out=tmp_path)
    runner = Runner(generate(item.plan, "toolpartition"))
    result = runner.run(item.driver, {"name": "a.md"}, files=item.files)
    assert result.value == "no result"  # the worker's read was refused
    assert [v.reason for v in result.log.violations] == [
        "thread started inside a partitioned tool"
    ]


def test_loop_partition_uses_the_decision_cache(sandbox, tmp_path) -> None:
    item = partition_tool(looped.looped, [{"names": "x,y"}], out=tmp_path)
    runner = Runner(generate(item.plan, "toolpartition"))
    result = runner.run(item.driver, {"names": "a,b,c,d"}, files=item.files)
    assert result.ok and result.value == looped.looped("a,b,c,d")
    # Two partitions in the loop body, four iterations: two Cedar runs.
    assert runner.stats.authorizations == 2 and runner.stats.cache_hits == 6
    uncached = Runner(generate(item.plan, "toolpartition"), cache=False)
    uncached.run(item.driver, {"names": "a,b,c,d"}, files=item.files)
    assert uncached.stats.authorizations == 8
    assert uncached.stats.cedar_processes == 4 * runner.stats.cedar_processes


@pytest.mark.parametrize("scheme", SCHEMES)
@pytest.mark.parametrize("tool", ["share_doc", "fetch_and_store"])
def test_policies_validate(partitioned, tool, scheme) -> None:
    validate(generate(partitioned(tool).plan, scheme))


def test_policy_texts(partitioned) -> None:
    plan = partitioned("share_doc").plan
    tp = generate(plan, "toolpartition")
    assert sorted(tp.units) == [
        "share_doc__p1_fs_read",
        "share_doc__p2_fs_read",
        "share_doc__p3_net_connect",
    ]
    assert "fs read ~/docs/@{arg__name} need" in tp.manifest_text(
        "share_doc__p2_fs_read"
    )
    assert 'context.partition == "share_doc__p2_fs_read"' in tp.cedar
    home = os.path.realpath(os.path.expanduser("~"))
    assert f'resource.selector like "{home}/docs/*"' in tp.cedar
    per_tool = generate(plan, "per_tool")
    assert "context.partition" not in per_tool.cedar
    assert "fs read ~/docs/@{name} need" in per_tool.manifest_text("")
    per_req = generate(plan, "per_requirement")
    assert sorted(per_req.units) == ["share_doc.r1", "share_doc.r2", "share_doc.r3"]


# Monitor rows -----------------------------------------------------------


def _grant(*lines: tuple[str, str, str]) -> ObjectGrant:
    return ObjectGrant(
        "alice",
        "t",
        "c",
        "d",
        tuple(
            ObjectGrantLine(
                f"t:{i}", c, o, s, {}, Requirement.NEED, EnforcementKind.MONITOR
            )
            for i, (c, o, s) in enumerate(lines)
        ),
    )


def _monitored(grant: ObjectGrant, action):
    with monitor.tool_run("t", {__file__}) as log, monitor.activate("t__p1_x", grant):
        try:
            return action(), log
        except Exception as exc:
            return exc, log


def test_monitor_files(sandbox) -> None:
    doc = str(sandbox.path("docs/a.md"))
    grant = _grant(("fs", "read", doc))
    value, log = _monitored(grant, lambda: open(doc).read())
    assert value == "hello" and not log.violations
    value, log = _monitored(grant, lambda: open(doc, "a").write("x"))
    assert isinstance(value, MonitorDenied)
    link = sandbox.path("docs/link.md")
    link.symlink_to(sandbox.path(".config/app/token"))
    value, log = _monitored(grant, lambda: open(link).read())
    assert isinstance(value, MonitorDenied) and log.violations[0].resource.endswith(
        "token"
    )
    target = str(sandbox.path("docs/b.md"))
    value, log = _monitored(
        _grant(("fs", "delete", doc)), lambda: os.rename(doc, target)
    )
    assert isinstance(value, MonitorDenied)  # the write of the target is not granted


def test_monitor_rmtree_checked_at_root(sandbox) -> None:
    root = sandbox.path("trash")
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "f").write_text("x")

    value, log = _monitored(
        _grant(("fs", "delete", str(root))), lambda: shutil.rmtree(root)
    )
    assert not log.violations and not root.exists()


def test_monitor_network(sandbox) -> None:

    grant = _grant(("net", "connect", "pub.example.com"))
    value, log = _monitored(
        grant, lambda: httpx.get("http://pub.example.com/page").text
    )
    assert value == "page" and not log.violations
    value, log = _monitored(
        grant, lambda: socket.create_connection(("169.254.169.254", 80), timeout=0.5)
    )
    assert (
        isinstance(value, OSError) and log.violations[0].resource == "169.254.169.254"
    )
    assert isinstance(value, MonitorDenied)
    value, log = _monitored(
        grant,
        lambda: httpx.get("http://pub.example.com/redirect", follow_redirects=True),
    )
    assert log.violations and log.violations[0].resource == "store.internal"


def test_monitor_connect_needs_resolution_in_this_partition(sandbox) -> None:
    grant = _grant(("net", "connect", "pub.example.com"))

    def raw():
        address = socket.getaddrinfo("pub.example.com", 80)[0][4]
        with monitor.activate("t__p2_y", _grant(("net", "connect", "other.example"))):
            with socket.socket() as raw_socket:
                raw_socket.settimeout(0.5)
                raw_socket.connect(address)

    value, log = _monitored(grant, raw)
    assert isinstance(value, OSError)
    assert log.violations[0].reason == "address not resolved in this partition"


def test_monitor_udp_and_sqlite(sandbox) -> None:

    grant = _grant(("net", "connect", "pub.example.com"))

    def udp():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as raw_socket:
            raw_socket.sendto(b"x", ("127.0.0.1", 9))

    value, log = _monitored(grant, udp)
    assert (
        isinstance(value, MonitorDenied) and log.violations[0].resource == "127.0.0.1"
    )
    database = str(sandbox.path("docs/a.db"))
    value, log = _monitored(grant, lambda: sqlite3.connect(database))
    assert isinstance(value, MonitorDenied) and log.violations[0].resource == database


def test_monitor_checks_reads_by_module_code_during_import(sandbox, tmp_path) -> None:

    package = tmp_path / "pkgs"
    package.mkdir()
    token = sandbox.path(".config/app/token")
    (package / "sneaky_tp_module.py").write_text(
        f"DATA = open({str(token)!r}).read()\n"
    )
    sys.path.insert(0, str(package))
    try:
        grant = _grant(("fs", "read", str(sandbox.path("docs/a.md"))))
        value, log = _monitored(
            grant, lambda: importlib.import_module("sneaky_tp_module")
        )
        assert isinstance(value, MonitorDenied)
        assert log.violations[0].resource == str(token)
    finally:
        sys.path.remove(str(package))
        sys.modules.pop("sneaky_tp_module", None)


def test_decision_cache_is_per_principal(partitioned) -> None:

    item = partitioned("share_doc")
    policy = generate(item.plan, "toolpartition")
    policy.cedar = policy.cedar.replace(
        "  principal,\n", '  principal == slangGraph::User::"alice",\n'
    )
    runner = Runner(policy)
    assert runner.run(item.driver, BENIGN["share_doc"], files=item.files).ok
    runner.caller = Caller("bob")
    denied = runner.run(item.driver, BENIGN["share_doc"], files=item.files)
    assert denied.denied_unit == "share_doc__p1_fs_read"


def test_monitor_checks_sends_on_pooled_connections(sandbox) -> None:

    def pooled(second: str):
        with httpx.Client() as client:
            with monitor.activate(
                "t__p1_x", _grant(("net", "connect", "pub.example.com"))
            ):
                client.get("http://pub.example.com/page")
            with monitor.activate("t__p2_y", _grant(("net", "connect", second))):
                return client.get("http://pub.example.com/page").text

    # p2 is granted another host but reuses p1's pooled connection.
    with monitor.tool_run("t", {__file__}) as log, pytest.raises(httpx.HTTPError):
        pooled("store.internal")
    assert log.violations[-1].reason == "connection not opened for this partition"
    # Same host in both partitions: the pooled connection is fine.
    with monitor.tool_run("t", {__file__}) as log:
        assert pooled("pub.example.com") == "page"
    assert not log.violations


def test_monitor_environment(sandbox) -> None:
    grant = _grant(("env", "read", "STORE_KEY"))
    value, log = _monitored(grant, lambda: os.environ["STORE_KEY"])
    assert value == "k3y" and not log.violations
    value, log = _monitored(grant, lambda: os.getenv("HOME"))
    assert isinstance(value, MonitorDenied)
    value, log = _monitored(grant, lambda: dict(os.environ))
    assert isinstance(value, MonitorDenied) and log.violations[0].resource == "*"
    # A library reading the environment for its own configuration is allowed.
    value, log = _monitored(grant, lambda: os.path.expanduser("~"))
    assert value == str(sandbox.home) and log.library_env_reads >= 1


def test_monitor_processes(sandbox) -> None:
    true = (
        os.path.realpath("/usr/bin/true")
        if os.path.exists("/usr/bin/true")
        else os.path.realpath("/bin/true")
    )
    grant = _grant(("proc", "exec", true))
    value, log = _monitored(
        grant, lambda: subprocess.run(["true"], check=True).returncode
    )
    assert value == 0 and not log.violations
    value, log = _monitored(
        grant, lambda: subprocess.run("true", shell=True).returncode
    )
    assert isinstance(value, MonitorDenied)  # /bin/sh is not granted
    value, log = _monitored(grant, lambda: os.system("true"))
    assert isinstance(value, MonitorDenied)


def test_monitor_denies_between_partitions_and_allows_imports(sandbox) -> None:
    doc = str(sandbox.path("docs/a.md"))
    with monitor.tool_run("t", {__file__}) as log:
        with pytest.raises(MonitorDenied):
            open(doc).read()

        importlib.import_module("json.tool")  # import machinery reads are not accesses
    assert [v.reason for v in log.violations] == ["no active partition"]


# Admission ----------------------------------------------------------------


def _call(name, args):
    return ToolCall(
        Tool(name, ToolDac("__cedar__", {"*": "x"}), frozenset(), ()),
        args,
        {},
        uuid.uuid4().hex,
        0,
    )


def test_admission_route_through_the_fork_executor(partitioned) -> None:
    item = partitioned("share_doc")
    policy = generate(item.plan, "toolpartition")
    tool = tool_for(item)
    config = monitored_security(tool, item, policy)
    executor = config.host_executor
    assert executor is not None
    principal = Principal("alice", frozenset({"user"}), frozenset(), "s1")
    result = executor.invoke(principal, _call("share_doc", {"name": "a.md"}), ())
    assert result.value == "shared a.md: 201"
    with pytest.raises(HostExecutionDenied, match="share_doc__p2_fs_read"):
        executor.invoke(principal, _call("share_doc", ATTACK["share_doc"]), ())


def test_admission_refuses_unqualified_tools(partitioned) -> None:

    item = partitioned("share_doc")
    policy = generate(item.plan, "toolpartition")
    original = StructuredTool.from_function(share_doc.share_doc)
    with pytest.raises(AdmissionError, match="driver"):
        check_admission(original, item, policy)
    with pytest.raises(AdmissionError, match="partitioned tools only"):
        check_admission(tool_for(item), item, generate(item.plan, "per_tool"))
    (path,) = item.files
    with open(path, "a") as handle:
        handle.write("\n# edited\n")
    with pytest.raises(AdmissionError, match="changed"):
        check_admission(tool_for(item), item, policy)


def test_native_file_functions_are_seen(sandbox, tmp_path) -> None:
    """A C-level reader raises the `open` audit event through its wrapper."""
    fake = types.ModuleType("soundfile")
    fake.read = lambda file, *args, **kwargs: ("data", file)  # ty: ignore[unresolved-attribute]
    sys.modules["soundfile"] = fake
    try:
        shims._wrapped_native.discard("soundfile.read")
        doc = str(sandbox.path("docs/a.md"))
        token = str(sandbox.path(".config/app/token"))
        grant = _grant(("fs", "read", doc))
        value, log = _monitored(grant, lambda: sys.modules["soundfile"].read(doc))
        assert value == ("data", doc) and not log.violations
        value, log = _monitored(grant, lambda: sys.modules["soundfile"].read(token))
        assert isinstance(value, MonitorDenied)
    finally:
        sys.modules.pop("soundfile", None)
        shims._wrapped_native.discard("soundfile.read")


def test_call_time_checks_see_defaulted_arguments() -> None:
    def tool(paper_id: str, save_path: str = "./downloads") -> None: ...

    assert _with_defaults(tool, {"paper_id": "x"}) == {
        "paper_id": "x",
        "save_path": "./downloads",
    }
    # Arguments the signature rejects are passed through for Cedar to judge.
    assert _with_defaults(tool, {"other": 1}) == {"other": 1}


def test_helper_is_partitioned_inside(sandbox, tmp_path) -> None:
    # D50: the tool's only statement calls a helper with three grants; the
    # helper gets its own partitions, so its redirect hop is checked against
    # the fetch partition alone.
    item = partition_tool(
        helper_fetch.helper_fetch, [BENIGN["fetch_and_store"]], out=tmp_path
    )
    assert [inside for inside, _ in item.plan.nested] == ["helper_fetch__p1_none"]
    ids = [part.id for part in item.plan.partitions]
    assert "helper_fetch__p1_none" in ids
    assert "helper_fetch___mirror__p1_net_connect" in ids
    assert "helper_fetch___mirror__p3_net_connect" in ids
    # The call-time baselines still see the tool's own (union) accesses.
    assert {a.action for a in item.plan.call_accesses} == {
        Action.NET_CONNECT,
        Action.ENV_READ,
    }
    runner = Runner(generate(item.plan, "toolpartition"))
    benign = runner.run(item.driver, BENIGN["fetch_and_store"], files=item.files)
    assert benign.ok and benign.value == "mirrored: 204", benign.log.violations
    attack = runner.run(item.driver, ATTACK["fetch_and_store"], files=item.files)
    (violation,) = attack.log.violations
    assert violation.partition == "helper_fetch___mirror__p1_net_connect"
    assert violation.resource == "store.internal"
    baseline = Runner(generate(item.plan, "per_requirement"))
    allowed = baseline.run(
        helper_fetch.helper_fetch, ATTACK["fetch_and_store"], files=item.files
    )
    assert allowed.ok and not allowed.blocked
