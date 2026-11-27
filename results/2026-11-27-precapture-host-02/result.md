# Pre-capture host run 02 — 27 November 2026

**Build.** `precapture=1 conceal=1 untaint=1` on `7.0.0-1014-gcp`, **8 KiB
compaction** build (precursor; the final build uses a 256 KiB buffer and
message-preserving `/dev/kmsg` filtering).

**Observed.** B_PRE **16 pass, 0 fail** (`matrix.txt`). Journal `-b 0` loader
lines: 2. The 8 KiB build left two blank `dmesg` lines from loader records
split across chunks; that is why the buffer was enlarged. This run is retained
as evidence of the tell; it is **not** part of the ten current-build runs.

**Limits.** Precursor only. The module unlinks itself; a reboot is required.
