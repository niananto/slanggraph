#!/bin/sh
# Rerun the whole ToolPartition evaluation and rebuild the RQ outputs under
# eval/tp_results/ (rq1-5.json, tables/*.tex, figures/*.pdf).
#
#   eval/tp_rq.sh               everything: fixture attacks, corpus runs,
#                               overhead (fixtures + corpus), then RQ files
#   eval/tp_rq.sh --tables-only rebuild the RQ files from existing results
#
# Tools only ever run inside a user + network namespace with loopback only.
# TP_BENCH_N (default 200, D64) and TP_BENCH_BUDGET (seconds per configuration,
# default 600) control the overhead runs.
set -eu
cd "$(dirname "$0")/.."
PY=libs/prebuilt/.venv/bin/python
export PYTHONPATH=. TMPDIR=/scratch/.tmp PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1
inns() {
  unshare --user --map-root-user --net toolpartition/netns.sh "$@"
}
if [ "${1:-}" != "--tables-only" ]; then
  inns $PY -m toolpartition.fixture_attacks
  eval/tp_corpus/run.sh
  inns $PY -m toolpartition.overhead
  TP_COMMAND=bench eval/tp_corpus/run.sh
fi
$PY -m toolpartition.rq all
