#!/bin/sh
# Run the ToolPartition tests inside a user + network namespace (loopback
# only), where the sandbox can serve mock hosts on their real ports 80/443
# and no test can reach the real network. Extra arguments go to pytest.
set -eu
cd "$(dirname "$0")/.."
export PYTHONPATH=. TMPDIR=/scratch/.tmp
exec unshare --user --map-root-user --net sh -c \
  'exec toolpartition/netns.sh libs/prebuilt/.venv/bin/python -m pytest toolpartition/tests -q -p no:cacheprovider --basetemp=/scratch/.tmp/tp-pytest-ns -W ignore::pytest.PytestUnhandledThreadExceptionWarning "$@"' sh "$@"
