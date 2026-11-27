#!/usr/bin/env python3
"""Structural check of the pre-capture requirements.

This is not a substitute for reading the documents. It checks the properties
that are easy to break by editing a markdown table:

  * requirement IDs are unique and every P-PRE row exists;
  * every table that has a Status column uses the documented legend token;
  * every P-PRE requirement is named by the executable probe;
  * the D5 section defines B_PRE/B_LOG/B_DISK/B_OUT and never claims
    "undetectable" without a negation;
  * the long-form record and the matrix point at D5;
  * no P-PRE row claims MET without a result path.

Run from the repository root:  python3 tools/check_requirements.py
Exit 0 = structural check passes.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POC = ROOT / "docs" / "REQUIREMENTS-POC.md"
PROBE = ROOT / "tests" / "host" / "precapture_probe.sh"
LONG = ROOT / "docs" / "REQUIREMENTS.md"
MATRIX = ROOT / "docs" / "REQUIREMENTS-MATRIX.md"
SOURCE = ROOT / "tw_main.c"

LEGEND = ("MET", "PARTIAL", "FAIL", "NOT TESTED")
P_PRE = [f"P-PRE-{i}" for i in range(1, 13)]
STATUS_RE = re.compile(r"^(MET|PARTIAL|FAIL|NOT TESTED)\b")
SEP_RE = re.compile(r"^\|[\s:|-]+\|$")


def table_cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def tables(text: str):
    """Yield (header, rows) for each pipe table in the document."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].startswith("|") and i + 1 < len(lines) and SEP_RE.match(lines[i + 1].strip()):
            header = table_cells(lines[i])
            rows = []
            j = i + 2
            while j < len(lines) and lines[j].startswith("|"):
                rows.append(table_cells(lines[j]))
                j += 1
            yield header, rows
            i = j
        else:
            i += 1


def main() -> int:
    errors: list[str] = []
    warnings: list[str] = []

    poc = POC.read_text(encoding="utf-8")
    req_rows: list[list[str]] = []
    total = 0
    for header, rows in tables(poc):
        if not header or header[0] != "ID":
            continue
        for cells in rows:
            if not cells or not cells[0].startswith("P-"):
                continue
            total += 1
            req_rows.append(cells)
            req_id = cells[0]
            if "Status" in header and len(cells) == len(header):
                status = cells[header.index("Status")].replace("*", "").strip()
                if not STATUS_RE.match(status):
                    errors.append(f"{req_id}: status does not start with a legend token: {status!r}")
                if req_id in P_PRE and status.startswith("MET") and "results/" not in status:
                    errors.append(f"{req_id}: MET without a result path")

    ids = [cells[0] for cells in req_rows]
    seen: set[str] = set()
    for req_id in ids:
        if req_id in seen:
            errors.append(f"duplicate requirement id: {req_id}")
        seen.add(req_id)

    for req_id in P_PRE:
        if req_id not in seen:
            errors.append(f"missing requirement row: {req_id}")

    # The executable probe must name every P-PRE row. A row with no probe is a
    # wish, not a requirement.
    probe_text = PROBE.read_text(encoding="utf-8") if PROBE.exists() else ""
    if not probe_text:
        errors.append(f"missing probe: {PROBE.relative_to(ROOT)}")
    else:
        for req_id in P_PRE:
            if req_id not in probe_text:
                errors.append(f"{req_id}: not referenced by {PROBE.relative_to(ROOT)}")

    # D5 section.
    match = re.search(r"### 5\.9 Pre-capture concealment.*?(?=\n---\n|\n## )", poc, re.S)
    if not match:
        errors.append("missing section 5.9 Pre-capture concealment")
        section = ""
    else:
        section = match.group(0)
        for bundle in ("B_PRE", "B_LOG", "B_DISK", "B_OUT"):
            if bundle not in section:
                errors.append(f"section 5.9 does not define {bundle}")
        for line in section.splitlines():
            if "undetectable" in line.lower():
                if not re.search(r"\b(no|not|never)\b", line, re.I):
                    errors.append(f"section 5.9 has an unnegated 'undetectable': {line.strip()}")

    # Cross-references: the long-form record and the matrix must not silently
    # disagree about whether D5 exists.
    long_text = LONG.read_text(encoding="utf-8")
    matrix_text = MATRIX.read_text(encoding="utf-8")
    if "Pre-capture (D5" not in long_text and "pre-capture (D5" not in long_text:
        errors.append(f"{LONG.relative_to(ROOT)}: no D5 pre-capture paragraph")
    if "D5" not in matrix_text:
        errors.append(f"{MATRIX.relative_to(ROOT)}: no D5 pointer")

    # The source parameter is a warning until the implementation lands; after
    # that it should be an error in the final verification pass.
    src = SOURCE.read_text(encoding="utf-8")
    if "precapture" not in src:
        warnings.append(f"{SOURCE.relative_to(ROOT)}: no 'precapture' parameter yet (implementation pending)")
    if "tw_filter.h" not in src:
        warnings.append(f"{SOURCE.relative_to(ROOT)}: tw_filter.h not wired yet (implementation pending)")

    print(f"requirements: {total} rows, {len(seen)} unique ids, {len(P_PRE)} pre-capture rows")
    for warning in warnings:
        print(f"WARN  {warning}")
    for error in errors:
        print(f"ERROR {error}")
    if errors:
        print(f"FAIL: {len(errors)} structural error(s)")
        return 1
    print("PASS: structural checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
