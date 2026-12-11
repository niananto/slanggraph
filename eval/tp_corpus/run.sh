#!/bin/sh
# Run corpus tools, each in its own process and its repository's own venv,
# inside a user + network namespace (toolpartition/netns.sh: loopback and the
# mock hosts' local routes, D55, no route out): no tool or child process
# can reach the real network. Build venvs first (needs network):
#   eval/tp_corpus/.venv/bin/python -m toolpartition.corpus setup ID
# Usage: eval/tp_corpus/run.sh [ID ...]   (no IDs: every tool)
# TP_COMMAND=bench measures RQ5 overhead instead of the full run.
set -eu
cd "$(dirname "$0")/../.."
HOST=eval/tp_corpus/.venv/bin/python
COMMAND=${TP_COMMAND:-run}
export PYTHONPATH=. PYTHONHASHSEED=0 TMPDIR=/scratch/.tmp PYTHONDONTWRITEBYTECODE=1
$HOST -m toolpartition.corpus list | while read -r id venv; do
  if [ $# -gt 0 ]; then
    case " $* " in *" $id "*) ;; *) continue ;; esac
  fi
  echo "== $id"
  unshare --user --map-root-user --net sh -c \
    "exec toolpartition/netns.sh $venv/bin/python -m toolpartition.corpus $COMMAND '$id'" \
    || echo "!! $id exited $?"
done
[ "$COMMAND" = run ] && $HOST -m toolpartition.corpus summary || true
