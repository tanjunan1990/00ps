# Final matrix on the export-response tree

**Date:** 2026-11-15.
**Tree:** commit `03bb1eb` (export deception, `deceive`, `loud`, non-zero junk
default, C9 added). Transferred by `scp` of the changed sources onto the host.
**Host:** `7.0.0-1014-gcp`.

| Check | Result |
|---|---|
| Build, both modules | green |
| Policy unit tests | 39/39 |
| Host case matrix | **27 passed, 0 failed, 0 skipped** (exit 0) |
| New case C9 | containment with its own control: control file contains the marker, deceived file does not, same size |

Artifact: `matrix-final.log`.

This supersedes `matrix.log` (the `75397c0` reproduction, 21/21) for the
current tree. C9's control is the mechanism check; the LiME runs in
`../2026-11-15-lime/` are the end-to-end check.
