#!/bin/bash
# Concatenate all source into one markdown file, so the whole implementation
# can be handed to a chat assistant as a single upload.
#
#   ./docs/make-code-bundle.sh
#
# Re-run after changing the code to refresh it.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/docs/CODE-BUNDLE.md"
cd "$ROOT/volatile-tripwire"

{
  echo "# volatile-tripwire — complete source"
  echo
  echo "Generated $(date -u +%Y-%m-%dT%H:%M:%SZ) by docs/make-code-bundle.sh."
  echo "Read \`docs/PROJECT-BRIEFING.md\` first — it explains the design, the"
  echo "test results, and the known gaps. This file is only the implementation."
  echo
  echo "## Contents"
  echo
  for f in bpf/probes.c tripwire/constants.py tripwire/intervals.py \
           tripwire/extents.py tripwire/config.py tripwire/lineage.py \
           tripwire/namespaces.py tripwire/engine.py tripwire/response.py \
           tripwire.py selftest.py selftest.sh tests/test_logic.py; do
    printf -- "- \`%s\` (%s lines)\n" "$f" "$(wc -l < "$f" | tr -d ' ')"
  done
  echo

  emit () {
    local f="$1" lang="$2" note="$3"
    echo
    echo "---"
    echo
    echo "## \`$f\`"
    echo
    echo "*$note*"
    echo
    echo '```'"$lang"
    cat "$f"
    echo '```'
  }

  emit bpf/probes.c c "The eBPF programs. Observe kernel interfaces and report facts; make no judgements."
  emit tripwire/constants.py python "Values mirrored by hand from probes.c. A unit test checks they still agree."
  emit tripwire/intervals.py python "Merged byte-interval set. The coverage-counting core."
  emit tripwire/extents.py python "Works out the TRUE size of each memory target, including the /proc/kcore layout puzzle."
  emit tripwire/config.py python "Thresholds, each stored alongside its written rationale."
  emit tripwire/lineage.py python "Actor attribution: which session a process belongs to."
  emit tripwire/namespaces.py python "Per-category evidence accumulation and the scoring rules."
  emit tripwire/engine.py python "Sliding window, trigger decision, event record construction."
  emit tripwire/response.py python "The pluggable response hook. Log-only by default, never destructive."
  emit tripwire.py python "Entry point: flags, prerequisite checks, BPF loading, main loop."
  emit selftest.py python "Exercises each category to validate the plumbing. NOT a tuning fixture."
  emit selftest.sh bash "Runs the probes as separate child processes, so attribution is exercised too."
  emit tests/test_logic.py python "Tests of the pure logic, including the false-positive cases the thresholds exist to exclude."
} > "$OUT"

echo "wrote $OUT ($(wc -l < "$OUT" | tr -d ' ') lines, $(du -h "$OUT" | cut -f1))"
