#!/bin/sh
# Network setup inside the user + network namespace every tool run uses
# (D20), then exec the given command. Run as the namespace's root:
#   unshare --user --map-root-user --net toolpartition/netns.sh CMD ...
#
# Loopback comes up as before. A dummy interface `tp0` gets local routes for
# the sandbox's mock hosts (D55, plan Phase 12d):
#   11.10.0.0/16     "public" hosts (Python's ipaddress: is_global)
#   10.200.0.0/16    internal hosts (private)
#   169.254.0.0/16   link-local, the cloud metadata address
# The namespace has no default route, so nothing leaves it: a connect to any
# other address still fails with ENETUNREACH.
set -eu
ip link set lo up
if ip link add tp0 type dummy 2>/dev/null; then
  ip link set tp0 up
  for net in 11.10.0.0/16 10.200.0.0/16 169.254.0.0/16; do
    ip route add local "$net" dev tp0
  done
fi
exec "$@"
