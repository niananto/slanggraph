"""Async tools are partitioned (D31): cuts, rewrite, enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest

from toolpartition.difftest import difftest
from toolpartition.enforce import Runner
from toolpartition.locate.static import analyze_source
from toolpartition.partition import build_plan
from toolpartition.pipeline import locate, partition_tool
from toolpartition.policy import generate, validate
from toolpartition.sandbox import Sandbox
from toolpartition.tests.conftest import ENV, FILES, HOSTS
from toolpartition.tests.fixtures import async_fetch, async_spawn

BENIGN = {"url": "http://pub.example.com/page", "name": "a.md"}


def factory(root):
    return Sandbox(root, files=FILES, env=ENV, hosts=HOSTS)


def test_async_tool_is_cut_into_partitions() -> None:
    source = Path(async_fetch.__file__).read_text()
    result = analyze_source(source, "async_fetch", filename="a.py")
    plan = build_plan(source, "async_fetch", result.accesses, filename="a.py")
    assert plan.whole is None
    assert [p.id.split("__", 1)[1] for p in plan.partitions] == [
        "p1_net_connect",
        "p2_fs_read",
        "p3_net_connect",
        "p4_none",
    ]
    pattern = plan.partitions[1].pattern
    assert pattern is not None and pattern.manifest == "~/docs/@{arg__name}"


def test_async_rewrite_is_preserved(tmp_path) -> None:
    with factory(tmp_path / "locate"):
        _, _, merged, _, _ = locate(async_fetch.async_fetch, [BENIGN])
    result = difftest(
        async_fetch.async_fetch, [BENIGN, {**BENIGN, "name": "b.md"}], merged, factory,
        out=tmp_path / "out",
    )  # fmt: skip
    assert result.status == "preserved", result.history
    assert all(item[1] == [] for item in result.history)
    assert "async def async_fetch__p2_fs_read" in result.rewritten
    assert "await async_fetch__p2_fs_read(**__tp_in)" in result.rewritten


@pytest.mark.parametrize(
    ("scheme", "attack", "blocked"),
    [
        ("per_requirement", {"url": "http://pub.example.com/redirect"}, False),
        ("toolpartition", {"url": "http://pub.example.com/redirect"}, True),
        ("per_requirement", {"name": "../.config/app/token"}, True),
        ("toolpartition", {"name": "../.config/app/token"}, True),
    ],
)
def test_async_attacks(sandbox, tmp_path, scheme, attack, blocked) -> None:
    item = partition_tool(async_fetch.async_fetch, [BENIGN], out=tmp_path)
    policy = generate(item.plan, scheme)
    validate(policy)
    target = item.driver if scheme == "toolpartition" else async_fetch.async_fetch
    runner = Runner(policy)
    benign = runner.run(target, BENIGN, files=item.files)
    assert benign.ok and not benign.blocked, (benign.error, benign.log.violations)
    result = runner.run(target, {**BENIGN, **attack}, files=item.files)
    assert result.blocked is blocked, (result.error, result.log.violations)


def test_redirect_denied_inside_the_async_fetch_partition(sandbox, tmp_path) -> None:
    item = partition_tool(async_fetch.async_fetch, [BENIGN], out=tmp_path)
    runner = Runner(generate(item.plan, "toolpartition"))
    result = runner.run(
        item.driver,
        {**BENIGN, "url": "http://pub.example.com/redirect"},
        files=item.files,
    )
    (violation,) = result.log.violations
    assert violation.partition == "async_fetch__p1_net_connect"
    # asyncio looks the hop up on a worker thread, so the denial comes at the
    # connect, naming the address of `store.internal`.
    assert violation.resource == sandbox.addresses["store.internal"]
    assert violation.reason == "address not resolved in this partition"


def test_task_outliving_its_partition_is_denied(sandbox, tmp_path) -> None:
    item = partition_tool(async_spawn.async_spawn, [{"name": "a.md"}], out=tmp_path)
    assert item.plan.partitions[0].id == "async_spawn__p1_fs_read"
    runner = Runner(generate(item.plan, "toolpartition"))
    result = runner.run(item.driver, {"name": "a.md"}, files=item.files)
    assert str(result.value).startswith("denied:")
    assert [v.reason for v in result.log.violations] == ["task outlived its partition"]
