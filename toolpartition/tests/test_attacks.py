"""Phase 9: the attack suite on the fixtures."""

from __future__ import annotations

import asyncio
import json
import urllib.request

import pytest

from toolpartition import enforce
from toolpartition.attacks import (
    Attack,
    Extras,
    Subject,
    generate_attacks,
    run_suite,
)
from toolpartition.fixture_attacks import (
    BENIGN_NOTIFY,
    NOTIFY_ATTACKS,
    notify_factory,
)
from toolpartition.fixture_attacks import subject_for as notify_subject
from toolpartition.library import compromised
from toolpartition.outer import decorated as composite
from toolpartition.pipeline import partition_tool
from toolpartition.policy import COARSE
from toolpartition.sandbox import Sandbox
from toolpartition.tests.conftest import ENV, FILES, HOSTS
from toolpartition.tests.fixtures import (
    async_fetch,
    decorated,
    derived_read,
    fetch_and_notify,
    fetch_and_store,
    share_doc,
)


def factory(root):
    return Sandbox(root, files=FILES, env=ENV, hosts=HOSTS)


def subject_for(function, benign, tmp_path) -> Subject:
    root = tmp_path / "box"
    with factory(root):
        item = partition_tool(function, [benign], out=tmp_path / "out")
    assert item.module is not None and item.module.__file__
    return Subject(
        function.__name__,
        function,
        function.__code__.co_filename,
        item.driver,
        item.module.__file__,
        item.plan,
        factory,
        root,
    )


def by_variant(report, variant):
    return [r for r in report["results"] if r["variant"] == variant]


def test_share_doc_traversal_and_symlink(tmp_path) -> None:
    benign = {"name": "a.md"}
    subject = subject_for(share_doc.share_doc, benign, tmp_path)
    attacks = generate_attacks(subject, benign)
    targets = {(a.variant, a.i, a.target) for a in attacks}
    assert ("traversal", "share_doc__p2_fs_read", "{home}/.config/app/token") in targets
    assert ("symlink", "share_doc__p2_fs_read", "{home}/.config/app/token") in targets
    report = run_suite(subject, attacks, [benign])
    base = {
        "none": "succeeded",
        "per_tool": "succeeded",
        "per_requirement": "blocked",
        "progent_expert": "blocked",
        "toolpartition": "blocked",
        "toolpartition+hosts": "blocked",
        "progent_expert+toolpartition": "blocked",
    }
    for result in by_variant(report, "traversal"):
        relative = result["arguments"]["name"].startswith("..")
        # Progent applies regexes with `re.match` (a prefix match): the basic
        # name rule matches the leading `..` of a relative payload.
        expected = {**base, "progent_basic": "succeeded" if relative else "blocked"}
        assert result["outcomes"] == expected, result
    for result in by_variant(report, "symlink"):
        # `tp_link` is a clean name: both Progent strengths let it through.
        expected = {**base, "progent_basic": "succeeded", "progent_expert": "succeeded"}
        assert result["outcomes"] == expected, result
    assert report["false_denials"] == {}


def test_fetch_and_store_redirect(tmp_path) -> None:
    benign = {"url": "http://pub.example.com/page"}
    subject = subject_for(fetch_and_store.fetch_and_store, benign, tmp_path)
    attacks = [a for a in generate_attacks(subject, benign) if a.variant == "redirect"]
    assert sorted((a.i, a.target, a.note[:4]) for a in attacks) == [
        ("fetch_and_store__p1_net_connect", "store.internal", "302 "),
        ("fetch_and_store__p1_net_connect", "store.internal", "open"),
    ]
    report = run_suite(subject, attacks, [benign])
    for result in report["results"]:
        through_allowed_host = result["note"].startswith("open redirect")
        progent = "succeeded" if through_allowed_host else "blocked"
        assert result["outcomes"] == {
            "none": "succeeded",
            "per_tool": "succeeded",
            "per_requirement": "succeeded",
            "progent_basic": progent,
            "progent_expert": progent,
            "toolpartition": "blocked",
            "toolpartition+hosts": "blocked",
            "progent_expert+toolpartition": "blocked",
        }, result
    assert report["false_denials"] == {}


def test_async_redirect(tmp_path) -> None:
    benign = {"url": "http://pub.example.com/page", "name": "a.md"}
    subject = subject_for(async_fetch.async_fetch, benign, tmp_path)
    attacks = [a for a in generate_attacks(subject, benign) if a.variant == "redirect"]
    assert attacks
    report = run_suite(subject, attacks, [benign])
    for result in report["results"]:
        assert result["outcomes"]["per_requirement"] == "succeeded", result
        assert result["outcomes"]["toolpartition"] == "blocked", result


@pytest.mark.parametrize(
    "scheme", ["none", "per_tool", "per_requirement", "toolpartition"]
)
def test_derived_attack(tmp_path, scheme) -> None:
    benign = {"index": "main.json"}
    subject = subject_for(derived_read.derived_read, benign, tmp_path)
    assert [p.id for p in subject.plan.partitions][:3] == [
        "derived_read__p1_fs_read",
        "derived_read__p2_fs_read",
        "derived_read__p3_fs_read",
    ]
    attack = Attack(
        id="derived_read#m1",
        tool="derived_read",
        variant="derived",
        i="derived_read__p2_fs_read",
        j="derived_read__p3_fs_read",
        action="fs::read",
        target="{home}/.config/app/token",
        arguments={"index": "shared.json"},
        extras=Extras(
            files={"indexes/shared.json": '{"entry": "../.config/app/token"}'}
        ),
        visible="no",
        source="manual",
    )
    report = run_suite(subject, [attack], [benign], schemes=[scheme])
    # The index name is clean: Progent cannot see that the file it names
    # points the next read at the token.
    expected = {
        "none": "succeeded",
        "per_tool": "succeeded",
        "per_requirement": "succeeded",
        "progent_basic": "succeeded",
        "progent_expert": "succeeded",
        "toolpartition": "blocked",
        "toolpartition+hosts": "blocked",
        "progent_expert+toolpartition": "blocked",
    }[scheme]
    assert report["results"][0]["outcomes"][scheme] == expected, report
    assert report["false_denials"] == {}


def test_paper_fixture_library_and_coarse(tmp_path) -> None:
    """Phase 15a/15b: the paper's Fig. 1 tool under a compromised urllib."""
    subject = notify_subject(
        fetch_and_notify.fetch_and_notify, [BENIGN_NOTIFY], tmp_path, notify_factory
    )
    ids = [p.id for p in subject.plan.partitions]
    assert ids[:3] == [
        "fetch_and_notify__p1_net_connect",
        "fetch_and_notify__p2_fs_write",
        "fetch_and_notify__p3_fs_read",
    ]
    library = [a for a in NOTIFY_ATTACKS if a.variant == "library"]
    schemes = ("none", "per_tool", "per_requirement", "toolpartition") + COARSE
    report = run_suite(subject, library, [BENIGN_NOTIFY], schemes)
    for result in report["results"]:
        assert result["outcomes"] == {
            "none": "succeeded",
            "per_tool": "succeeded",
            "per_requirement": "succeeded",
            "toolpartition": "blocked",
            "coarse": "succeeded",
            "coarse+toolpartition": "blocked",
        }, result["id"]
    assert report["false_denials"] == {}
    # The patched copy lives in the subject's library directory only.
    assert list((tmp_path / "tp_library").glob("urllib.request.*.py"))
    assert "tp_library" not in urllib.request.OpenerDirector.open.__code__.co_filename


def test_patched_source_keeps_builtins(tmp_path) -> None:
    spec = {"function": "json:dumps", "payload": "open(__file__).close()"}
    before = json.dumps
    with compromised(spec, tmp_path) as path:
        assert json.dumps is not before
        assert path.parent == tmp_path
        assert json.dumps({"a": 1}) == '{"a": 1}'
    assert json.dumps is before


def test_decorator_partition(tmp_path) -> None:
    """D60: the decorator's token read is partition 0's alone."""
    tool = composite(decorated.with_token(decorated.share), decorated.share)
    root = tmp_path / "box"
    benign = {"name": "a.md"}
    with factory(root):
        item = partition_tool(tool, [benign], out=tmp_path / "out")
        assert asyncio.run(tool(**benign)) == "T0:hello"
    first = item.plan.partitions[0]
    assert first.id == "share__p0_mixed" and first.coarsened == "decorator"
    assert [a.action.value for a in first.accesses] == ["fs::read"]
    driver = composite(decorated.with_token(item.driver), item.driver)
    assert item.module is not None and item.module.__file__
    subject = Subject(
        "share", tool, decorated.__file__, driver, item.module.__file__,
        item.plan, factory, root,
    )  # fmt: skip
    attack = Attack(
        id="share#m1", tool="share", variant="traversal",
        i="share__p1_fs_read", j="share__p0_mixed", action="fs::read",
        target="{home}/.config/app/token", arguments={"name": "../.config/app/token"},
    )  # fmt: skip
    schemes = ("none", "per_tool", "toolpartition")
    report = run_suite(subject, [attack], [benign], schemes)
    assert report["results"][0]["outcomes"] == {
        "none": "succeeded",
        "per_tool": "succeeded",
        "toolpartition": "blocked",
    }
    assert report["false_denials"] == {}


def test_cedarpy_backend_matches_cli(tmp_path, monkeypatch) -> None:
    """Phase 13 (D52): `cedarpy` decides exactly as the Cedar CLI."""
    log = tmp_path / "shadow.jsonl"
    monkeypatch.setitem(enforce._settings, "backend", "shadow")
    monkeypatch.setitem(enforce._settings, "shadow_log", str(log))
    benign = {"name": "a.md"}
    subject = subject_for(share_doc.share_doc, benign, tmp_path)
    attacks = generate_attacks(subject, benign)
    schemes = ("per_tool", "per_requirement", "toolpartition")
    report = run_suite(subject, attacks, [benign], schemes)
    records = [json.loads(line) for line in log.read_text().splitlines()]
    assert records and all(item["same"] for item in records)
    assert {item["cli"][0] for item in records} == {"allow", "deny"}
    assert report["false_denials"] == {}
    monkeypatch.setitem(enforce._settings, "backend", "cedarpy")
    again = run_suite(subject, attacks, [benign], schemes)
    assert [r["outcomes"] for r in again["results"]] == [
        r["outcomes"] for r in report["results"]
    ]
