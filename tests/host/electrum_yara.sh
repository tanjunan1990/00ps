#!/usr/bin/env bash
# Run the private YARA anchors over a memory image and report the result.
# The rule file is secret-equivalent and lives outside the repository.
#
# Usage: bash tests/host/electrum_yara.sh <anchors.yar> <image>

set -u

RULES="${1:?usage: electrum_yara.sh <anchors.yar> <image>}"
IMAGE="${2:?usage: electrum_yara.sh <anchors.yar> <image>}"

if ! command -v yara >/dev/null 2>&1; then
    echo "yara not found on PATH" >&2
    exit 2
fi

# Rule names only. Never pass -s: it prints the matched secret bytes.
hits="$(yara "$RULES" "$IMAGE")"

count="$(printf '%s\n' "$hits" | sed '/^[[:space:]]*$/d' | wc -l)"
printf '%s\n' "$hits"
echo "found $count anchors"

# Exit 0 (pass) only when no anchor is present.
[ "$count" -eq 0 ]
