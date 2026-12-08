"""Phase 7: differential testing."""

from __future__ import annotations

import subprocess

import pytest

import toolpartition.difftest as difftest_module
from toolpartition.difftest import compare_functions, difftest
from toolpartition.pipeline import load, locate
from toolpartition.sandbox import Sandbox
from toolpartition.tests.conftest import ENV, FILES, HOSTS
from toolpartition.tests.fixtures import (
    branchy,
    derived_fetch,
    fetch_and_store,
    guarded,
    looped,
    sdk_upload,
    share_doc,
)


def factory(root):
    return Sandbox(
        root, files=FILES, env=ENV, hosts=HOSTS, programs={"stub": "echo stub"}
    )


CASES = [
    (share_doc.share_doc, [{"name": "a.md"}, {"name": "b.md"}]),
    (fetch_and_store.fetch_and_store, [{"url": "http://pub.example.com/page"}]),
    (sdk_upload.sdk_upload, [{"name": "a.md"}]),
    (derived_fetch.derived_fetch, [{"config": "c.json"}]),
    (guarded.guarded, [{"name": "a.md"}, {"name": "missing.md"}]),
    (looped.looped, [{"names": "a,b"}]),
    (
        branchy.branchy,
        [
            {"name": "a.md", "mode": "a", "items": "x,yy"},
            {"name": "b.md", "mode": "b", "items": ""},
        ],
    ),
]


def merged_for(function, examples, tmp_path):
    with factory(tmp_path / "locate"):
        _, _, merged, _, _ = locate(function, examples)
    return merged


@pytest.mark.parametrize(
    ("function", "examples"), CASES, ids=lambda c: getattr(c, "__name__", "")
)
def test_fixtures_are_preserved(function, examples, tmp_path) -> None:
    merged = merged_for(function, examples, tmp_path)
    result = difftest(function, examples, merged, factory, out=tmp_path / "out")
    assert result.status == "preserved", result.history


def test_broken_rewrite_is_caught(tmp_path) -> None:
    examples = [{"name": "a.md"}]
    merged = merged_for(share_doc.share_doc, examples, tmp_path)
    result = difftest(
        share_doc.share_doc, examples, merged, factory, out=tmp_path / "out"
    )
    # Break it: the driver no longer copies the token out of partition 1.
    broken = result.rewritten.replace(
        "    if __tp_out[2] is not __tp_UNSET:\n        token = __tp_out[2]\n",
        "    token = 'stale'\n",
        1,
    )
    assert broken != result.rewritten
    module = load(broken, "share_doc__broken", tmp_path / "out")
    mismatches = compare_functions(
        share_doc.share_doc,
        module.share_doc,
        examples,
        factory,
        root=tmp_path / "box",
        candidate_files=[module.__file__ or ""],
    )
    assert any("requests" in item for item in mismatches), mismatches


def test_coarsening_after_a_mismatch(tmp_path, monkeypatch) -> None:

    examples = [{"name": "a.md"}]
    merged = merged_for(share_doc.share_doc, examples, tmp_path)
    calls = []
    original = difftest_module.compare_functions

    def flaky(*args, **kwargs):
        calls.append(1)
        return ["forced mismatch"] if len(calls) == 1 else original(*args, **kwargs)

    monkeypatch.setattr(difftest_module, "compare_functions", flaky)
    result = difftest(
        share_doc.share_doc, examples, merged, factory, out=tmp_path / "out"
    )
    assert result.status == "coarsened" and result.level == 1
    monkeypatch.setattr(
        difftest_module, "compare_functions", lambda *a, **k: ["always"]
    )
    failed = difftest(
        share_doc.share_doc, examples, merged, factory, out=tmp_path / "o2"
    )
    assert failed.status == "failed_preservation" and len(failed.history) == 4


def test_subprocess_stub(tmp_path) -> None:

    with factory(tmp_path):
        assert (
            subprocess.run(["stub"], capture_output=True, text=True).stdout == "stub\n"
        )
