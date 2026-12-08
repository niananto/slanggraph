"""Phase 11: the RQ aggregation (pure functions over result files)."""

from __future__ import annotations

from toolpartition import rq


def _access(action: str, manifest: str | None, source: str = "table") -> dict:
    pattern = None if manifest is None else {"manifest": manifest}
    site = f"t.py:{manifest}".replace("/", "|")
    return {"site": site, "action": action, "pattern": pattern,
            "source": source}  # fmt: skip


def _plan(*partitions: list[dict]) -> dict:
    return {
        "tool": "t",
        "partitions": [
            {"id": f"t__p{i}", "accesses": accesses}
            for i, accesses in enumerate(partitions, 1)
        ],
    }


def test_reduction_counts_grants_per_partition_and_tool() -> None:
    plan = _plan(
        [_access("fs::read", "~/token")],
        [_access("fs::read", "~/docs/@{arg__name}")],
        [],
        [_access("net::connect", "share.example.com"), _access("fs::write", "*")],
    )
    result = rq.reduction(plan)
    assert result["grants"] == 4
    assert (result["privileged_partitions"], result["unprivileged_partitions"]) == (
        3,
        1,
    )
    by_site = {row["site"]: row for row in result["accesses"]}
    token = by_site["t.py:~|token"]
    assert (token["per_tool"], token["per_requirement"], token["toolpartition"]) == (
        4,
        4,
        1,
    )
    assert token["reduction"] == 0.75
    assert token["same_action_tool"] == 2 and token["same_action_partition"] == 1
    mixed = by_site["t.py:*"]
    assert mixed["toolpartition"] == 2 and mixed["reduction"] == 0.5
    assert mixed["wildcard"]


def test_identical_grants_and_unknown_accesses() -> None:
    plan = _plan(
        [_access("fs::read", "/a")],
        [_access("fs::read", "/a")],  # same grant in two partitions
        [_access("unknown", None)],
    )
    result = rq.reduction(plan)
    assert result["grants"] == 1
    rows = result["accesses"]
    assert [r["reduction"] for r in rows] == [0.0, 0.0, 1.0]
    assert rows[2]["unknown"] and rows[2]["toolpartition"] == 0


def test_attack_counts_by_variant_and_scheme() -> None:
    suite = {
        "benign_runs": 2,
        "false_denials": {"per_requirement": 1},
        "results": [
            {"variant": "redirect",
             "outcomes": {"per_tool": "succeeded", "toolpartition": "blocked"}},
            {"variant": "traversal",
             "outcomes": {"per_tool": "succeeded", "toolpartition": "blocked",
                          "per_requirement": "blocked"}},
        ],
    }  # fmt: skip
    counts = rq._attack_counts([suite])
    assert counts["attacks"] == 2
    assert counts["blocked"]["toolpartition"] == 2
    assert counts["blocked"]["per_requirement"] == 1
    assert counts["succeeded"]["per_tool"] == 2
    assert counts["false_denials"]["per_requirement"] == 1
    assert counts["false_denials"]["toolpartition"] == 0
    assert counts["outcomes"]["redirect"]["toolpartition"] == {"blocked": 1}


def test_latex_escaping_and_table() -> None:
    assert rq.esc("a_b & 50% ~#") == r"a\_b \& 50\% \textasciitilde{}\#"
    text = rq._table("lr", ["A", "B"], [["x", 1], [r"\midrule"], ["y", 2]], "Cap.")
    assert "x & 1 \\\\" in text and text.count(r"\midrule") == 2
