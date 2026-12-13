#!/bin/sh
# Phase 13 (D52): decision equivalence of the Cedar CLI and cedarpy.
# Runs the fixture and corpus attack suites with TP_CEDAR_BACKEND=shadow:
# every authorization goes to both backends, the CLI decides, and each
# comparison is appended to eval/tp_results/cedar_equivalence/*.jsonl.
# Then writes eval/tp_results/cedar_equivalence.json (any difference is listed).
set -eu
cd "$(dirname "$0")/.."
OUT=eval/tp_results/cedar_equivalence
rm -rf "$OUT"; mkdir -p "$OUT"
export PYTHONPATH=. TMPDIR=/scratch/.tmp PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1
export TP_CEDAR_BACKEND=shadow
TP_CEDAR_SHADOW_LOG="$PWD/$OUT/fixtures.jsonl" unshare --user --map-root-user --net \
  toolpartition/netns.sh libs/prebuilt/.venv/bin/python -m toolpartition.fixture_attacks
TP_CEDAR_SHADOW_LOG="$PWD/$OUT/corpus.jsonl" eval/tp_corpus/run.sh
libs/prebuilt/.venv/bin/python - "$OUT" <<'PY'
import json, sys
from pathlib import Path
out = Path(sys.argv[1])
summary = {"backends": ["cli (Cedar CLI 4.14.1)", "cedarpy 4.12.2"], "groups": {}}
for path in sorted(out.glob("*.jsonl")):
    rows = [json.loads(line) for line in path.read_text().splitlines() if line]
    diff = [r for r in rows if not r["same"]]
    summary["groups"][path.stem] = {
        "requests": len(rows),
        "allow": sum(r["cli"][0] == "allow" for r in rows),
        "deny": sum(r["cli"][0] == "deny" for r in rows),
        "differences": len(diff),
        "tools": len({r["tool"] for r in rows}),
        "schemes": sorted({r["scheme"] for r in rows}),
        "first_differences": diff[:20],
    }
summary["equivalent"] = all(g["differences"] == 0 for g in summary["groups"].values())
(out.parent / "cedar_equivalence.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps({k: {x: v[x] for x in ("requests", "allow", "deny", "differences", "tools")} for k, v in summary["groups"].items()}))
print("equivalent:", summary["equivalent"])
PY
