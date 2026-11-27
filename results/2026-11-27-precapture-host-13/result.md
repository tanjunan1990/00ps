# Pre-capture host run 13 — 27 November 2026

**Build.** `precapture=1 conceal=1 untaint=1` on `7.0.0-1014-gcp`,
message-blank filter (the 02 run is the earlier 8 KiB compaction build).

**Observed.** B_PRE **16 pass, 0 fail** (`matrix.txt`). Journal
`-b 0` loader lines:        2. Residuals are in `run.out`; the claim is `B_PRE`,
not "undetectable".

**Limits.** One run in the ten-run set; the module unlinks itself and a reboot
is required. `/tmp` is tmpfs, so raw surface files for runs 06 and 07 were
cleared by the next reboot; their probe output is retained in `run.out`.
