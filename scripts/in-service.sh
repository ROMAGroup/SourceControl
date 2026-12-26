#!/bin/sh
# For CI: runs tests in a service whose part of the control groups is its own,
# as that of the runner is (docs/runs.md):
#   sh scripts/in-service.sh TEST-PROGRAM ARGS...
# They start a runner with SC_TEST_GROUP before it, which is this file again:
# it gets a group of its own beside theirs, since one that has groups below it
# may hold no programs.
set -e
if [ "$1" = own ]; then
    its=$(mktemp -d "$2/started.XXXXXX")
    echo $$ > "$its/cgroup.procs"
    shift 2
    exec "$@"
fi
top=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
mkdir "$top/tests"
echo $$ > "$top/tests/cgroup.procs"
echo "+memory +pids" > "$top/cgroup.subtree_control"
export SC_TEST_GROUP="sh $0 own $top"
exec "$@"
