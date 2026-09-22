#!/bin/bash
# Generate a complete source/deployment snapshot for sharing. Run from any cwd.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/docs/CODE-BUNDLE.md"
cd "$ROOT/volatile-tripwire"

# One manifest drives both contents and emitted blocks to prevent drift.
FILES=(
  bpf/probes.c
  tripwire/__init__.py
  tripwire/constants.py
  tripwire/intervals.py
  tripwire/extents.py
  tripwire/config.py
  tripwire/lineage.py
  tripwire/identity.py
  tripwire/throttle.py
  tripwire/trajectory.py
  tripwire/namespaces.py
  tripwire/engine.py
  tripwire/response.py
  tripwire.py
  selftest.py
  selftest.sh
  tests/test_logic.py
  tripwire.conf.example
  install.sh
  packaging/build-deb.sh
  packaging/volatile-tripwire.service
  packaging/volatile-tripwire.logrotate
  README.md
)

{
  echo '# volatile-tripwire — complete source and deployment snapshot'
  echo
  echo "Generated $(date -u +%Y-%m-%dT%H:%M:%SZ) by docs/make-code-bundle.sh."
  echo 'Read docs/PROJECT-BRIEFING.md and docs/SOURCE-AUDIT.md for current behavior and limits.'
  echo 'Regenerate after source changes; archives and bytecode are excluded.'
  echo
  echo '## Contents'
  echo
  for f in "${FILES[@]}"; do
    printf -- '- `%s` (%s lines)\n' "$f" "$(wc -l < "$f" | tr -d ' ')"
  done
  for f in "${FILES[@]}"; do
    case "$f" in
      *.py) lang=python ;;
      *.c) lang=c ;;
      *.sh) lang=bash ;;
      *.example) lang=json ;;
      *.md) lang=markdown ;;
      *) lang=text ;;
    esac
    printf '\n---\n\n## `%s`\n\n' "$f"
    # Four backticks safely contain README's triple-backtick examples.
    printf '````%s\n' "$lang"
    cat "$f"
    printf '\n````\n'
  done
} > "$OUT"

echo "wrote $OUT ($(wc -l < "$OUT" | tr -d ' ') lines)"
