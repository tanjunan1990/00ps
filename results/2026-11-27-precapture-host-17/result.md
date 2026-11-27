# Pre-capture host run 17 — 27 November 2026

**Build.** Final build: `precapture=1 conceal=1 untaint=1` on
`7.0.0-1014-gcp`; 256 KiB filter buffer, message-preserving `/dev/kmsg`
filter, `available_filter_functions` covered.

**Observed.** B_PRE **17 pass, 0 fail** (`matrix.txt`). Journal
`-b 0` loader lines: not saved (tmpfs cleared on reboot). Residuals in `run.out`; raw surface files lost to tmpfs on the next reboot; probe output retained in run.out. The claim is
`B_PRE`, not "undetectable".

**Limits.** One of the ten final-build runs; the module unlinks itself and a
reboot is required for the next run.
