#!/bin/bash
# volatile-tripwire self-test driver -- PLUMBING VALIDATION ONLY.
#
# See the long comment at the top of selftest.py. In short: this proves the
# eBPF plumbing and the coverage accounting work end to end. It is not a tuning
# fixture, and the detector contains no reference to it.
#
# Why a shell script rather than one Python process doing all three:
#
#   Real live-response collection is a script orchestrating short-lived child
#   tools. Each probe below therefore runs as its own child process, so the
#   thing being validated is not merely the coverage arithmetic but the LINEAGE
#   ATTRIBUTION path -- three separate pids, each living a few seconds, all of
#   whose evidence must land on this shell as the single lineage root.
#
#   If attribution were broken, each child would score below every threshold on
#   its own and nothing would fire. That is the failure mode this shape catches.
#
# Everything here is read-only.
#
# Usage:
#     sudo ./selftest.sh              # cheap run: self-mem, proc, net
#     sudo ./selftest.sh --full       # also reads all of kcore's RAM extent
#     sudo ./selftest.sh --memory-only

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
PY=python3
MODE="${1:---quick}"

# Prefer the installed command if there is one, so the instructions printed
# below are the ones that will actually work on this box.
if command -v volatile-tripwire >/dev/null 2>&1; then
    TRIPWIRE="volatile-tripwire"
else
    TRIPWIRE="$PY $HERE/tripwire.py"
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "selftest: must run as root (sudo $0)" >&2
    exit 1
fi

echo "==============================================================="
echo " volatile-tripwire self-test"
echo " driver pid $$  (this is the lineage root all evidence should"
echo " be attributed to -- not the child pids below)"
echo "==============================================================="
echo
echo "Make sure the tripwire is already running in another terminal:"
echo "    sudo $TRIPWIRE --foreground"
echo
sleep 2

run() {
    echo "---------------------------------------------------------------"
    echo ">>> $*"
    "$@"
    echo "<<< exit $?"
    echo
}

case "$MODE" in
    --full)
        run $PY "$HERE/selftest.py" mem-kcore --fraction 1.0
        run $PY "$HERE/selftest.py" proc
        run $PY "$HERE/selftest.py" net
        ;;
    --memory-only)
        run $PY "$HERE/selftest.py" mem-kcore --fraction 1.0
        ;;
    *)
        run $PY "$HERE/selftest.py" mem-self
        run $PY "$HERE/selftest.py" proc
        run $PY "$HERE/selftest.py" net
        ;;
esac

echo "==============================================================="
echo " self-test complete."
echo
echo " The tripwire evaluates on a 1s tick, so give it a moment, then:"
echo "     sudo $TRIPWIRE --tail"
echo
echo " Expect ONE record whose actor.root_pid is $$ (this script), listing"
echo " each child above under actor.leaves against the namespace it hit."
echo " Separate records per child would mean lineage attribution is broken."
echo " No record at all usually means the tripwire was not running BEFORE"
echo " this script started -- it cannot score reads it never saw."
echo "==============================================================="
