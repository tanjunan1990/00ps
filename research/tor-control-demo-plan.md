# Control-demo plan — Tor artifact recovery from one LiME dump (Flavor A)

**Status: plan only.** This describes the Flavor-A control demonstration and how
it slots into the project. It has not been executed: no dump taken, no install,
no host touched. The executable procedure lives in
[`docs/TOR-RECOVERY-RUNBOOK.md`](../docs/TOR-RECOVERY-RUNBOOK.md); the command
outline lives in
[`tests/host/tor_recovery.sh`](../tests/host/tor_recovery.sh). Both follow this
plan.

---

## 1. What the control is for

The project's central claim is that the `00ps` sensor *contains* a memory dump:
a secret present in RAM when the analyst acquires it is absent from the image
the analyst receives. That claim is only meaningful against a **control** that
shows the same secret *is* recoverable when the sensor is absent.

Flavor A is the Tor version of that control. The target is a **vendor logged
into a darknet market** — the analyst's goal is to recover, from one LiME dump,
the three genuinely memory-only Tor artifacts (t1 §0):

1. the visited **`.onion` URL(s)** (active stream destination + private-browsing
   session history);
2. the market **session cookie** (`nsCookieService` in-memory private jar);
3. the **circuit evidence** (which relays the live circuit traverses, in order —
   plus the consensus anchors that prove the client's directory view is in RAM).

The control establishes the baseline: with the sensor absent, a competent analyst
using LiME + `strings`/`grep` recovers all three. The later test leg is identical
except the sensor is loaded; the difference between the two is the response and
nothing else. This plan produces the **control** leg only.

## 2. The hypothesis being graded

> On host `df-proj` (Ubuntu, kernel `7.0.0-1014-gcp`, ~8.1 GB RAM, no swap, no
> hibernation), with a headless Firefox **private-window** logged into a
> self-hosted `.onion` market, the client `tor` resident, and the sensor **not
> loaded**, a single LiME `format=lime` dump contains enough plaintext to recover
> and verify (a) the market `.onion` URL, (b) the session cookie, and (c) the
> candidate circuit relays, cross-checked against the client's on-disk consensus.

Two sub-claims, kept separate on purpose:

- **Deterministic (must pass):** the `.onion` URL, the session cookie
  (name + value), and the login user/pass/page-title anchors are plaintext/ASCII
  and recoverable by a single `strings`+`grep` pass (t1 confidence HIGH for all:
  stream table + session history + in-memory cookie jar + DOM/page content).
- **Corroborated (must pass, but reference-assisted):** the circuit *evidence* —
  candidate relay fingerprints + consensus anchors — is recovered from the tor
  process heap, and the *ordered path* is confirmed against the pre-dump
  control-port `circuit-status` reference (t2 §0.2/§4.5). The full
  `origin_circuit_t` object-graph walk is **off-host / off-budget** and is not
  part of the default pass.

A control run is **successful** if the deterministic leg passes and §5's
verification conjunction holds. It is **not** failed by the absence of a
full-memory circuit-walk, because t2 states plainly there is no off-the-shelf
plugin for it and the single-pass budget deliberately excludes it — the ordered
path is instead proven by consensus validation + the live reference.

## 3. One-dump budget and the shared-host constraint

The box is shared with a friend, so the entire control is engineered around a
single 8.6 GB write and a single sequential read:

| Phase | Disk/CPU cost | Count |
|---|---|---|
| `apt` install `tor` + Firefox (+ `xvfb` if §1.2) | ~200 MB, minutes, one-time | 1 |
| Stand-in market + two `tor` instances + Firefox profile | negligible (KB) | 1 |
| Establish the private session | negligible (network: two local tor circuits) | 1 |
| Premise checks (`grep`/`sqlite3` on a KB profile) | negligible | few |
| **LiME dump** | **~8.6 GB write, 50–90 s** | **1** |
| **Extraction pass** | **~8.6 GB read, one sequential stream** | **1** |
| Search/verify (KB artifacts) | negligible | any |

The `.lime` image is **deleted immediately after the single extraction pass** —
not only to be a good citizen on a shared disk, but because the image is a RAM
snapshot that can contain the friend's own plaintext. The heavy full-image tools
(Volatility `linux.pslist --dump`, `linux.vmayarascan.VmaYaraScan`,
`bulk_extractor`, the manual `origin_circuit_t` walk, the UTF-16 `strings -el`
pass) each require re-reading the image, so they are **out of the default
budget**. If they are required, the runbook's standing answer is to stream the
dump off-host over LiME TCP (`path=tcp:<port>`) so the shared disk is never
written — a separate, pre-planned acquisition, not a second pass over the same
file.

The four-way `tee` extraction (§8.3 of the runbook) exists precisely to compress
"hash + known-value grep + onion regex + cookie regex + fingerprint regex" into
that one allowed read. This is the "exact dump sequencing" the task asked to make
explicit.

## 4. Sequencing (the whole session in order)

1. **Pre-flight (§4).** Confirm LiME `.ko`/vermagic, module-load permission, no
   swap, no hibernation, disk-backed target, `tor`+Firefox availability. Confirm
   the tripwire is *not* loaded (`lsmod`). Schedule the quiet window.
2. **Install (§5).** `apt install tor`; `apt install firefox-esr` (or default
   `firefox`, headless-capable); optional `xvfb`.
3. **Market + client + private session (§6).** Stand up the stand-in market
   (tor instance B + Python login app) and the client tor (instance A). Create
   the Firefox private-by-default profile. Open the market in a headless private
   window. Record ground truth (`.onion`, cookie, credentials, PIDs) + the live
   `circuit-status`/`stream-status` reference into a `600` file.
4. **Premise (§7).** The private session is absent from the profile SQLite/JSON
   files; the client tor has no on-disk circuit copy and no debug log; swap off;
   no hibernation.
5. **Dump (§8).** `drop_caches` → one `insmod … format=lime` → `rmmod lime` →
   record size + wall-clock → single-pass extract → `rm` the image.
6. **Recover (§9).** Blind onion/cookie/fingerprint candidates; grade against
   ground truth.
7. **Verify (§10).** Onion base32+checksum; URL+cookie+stream triple + re-import;
   circuit fingerprints against the consensus (r/s/m lines, guard in `state`,
   flags, validity window) and the ordered path against the live reference.

The script outline `tests/host/tor_recovery.sh` mirrors phases 1–7 as guarded
bash functions so a reviewer can see the control's logic without reading the
prose.

## 5. Acceptance criteria (how "done" is judged when it is eventually run)

Each maps to a runbook step; nothing here is a measurement yet.

| # | Criterion | Runbook | Pass condition |
|---|---|---|---|
| A1 | Headless setup resolved: tor + headless Firefox routed through SOCKS | §1/§5/§6 | `tor` and a `--headless` Firefox with `socks_remote_dns` work; `.onion` loads |
| A2 | Stand-in market chosen (local hidden service) | §2/§6.1 | market `.onion` published; `Set-Cookie` issued on first GET |
| A3 | Ground truth recorded (`.onion`, cookie, creds, PIDs, circuit ref) | §6.4 | `gt.env` (600) + `gt-control.txt` have all values |
| A4 | Private session not persisted to disk | §7.1 | no onion/cookie in profile SQLite/JSON; `cookies.sqlite` empty of onion |
| A5 | Client tor has no on-disk circuit copy, no debug log | §7.2 | circuit/stream reachable only via control port |
| A6 | Swap off, no hibernation | §7.3–7.4 | `swapon --show` empty; `/sys/power/disk` shows no usable image |
| A7 | One LiME dump, `format=lime`, correct size, timed | §8.2 | `~8.6 GB`, 50–90 s, `EMiL` header, size ≈ MemTotal |
| A8 | `.onion` URL + session cookie recovered in one pass | §8.3/§9 | `ONION`, `COOKIE_NAME`, `COOKIE_VALUE` all FOUND in `known-hits.txt` |
| A9 | Circuit evidence recovered | §9.3 | candidate fingerprints + consensus anchors extracted; ordered path matches `gt-control.txt` |
| A10 | Artifacts verified | §10 | onion validates; URL+cookie+stream triple agrees and cookie re-imports; relays resolve in consensus with correct flags/guard/window |
| A11 | `.lime` deleted; host left clean | §8.3/§12 | no image, no sensor, no resident tor/Firefox |

The run is a **control** and only proves its point if A7–A10 pass with the sensor
absent. If any of A4–A6 fails, the "memory-only" premise is false and the result
must be recorded as such, not folded into a clean pass.

## 6. What this feeds the later tripwire test (Flavor A)

The control is the reference run for the project's containment case. The test leg
repeats §8–§10 with `tripwire_lkm` loaded and `deceive=1`, and asserts the same
deterministic targets (`.onion` URL, session cookie, login anchors, and the tor
circuit/stream) are **absent** from the poisoned image at the same size.

Flavor A adds one design constraint the Electrum test does not have, and this
plan records it now so the Layer-1 build is not surprised:

- **Multi-process target.** Firefox is a parent + content + network + GPU +
  utility process tree (t1 §1, pre-flight #8). The session cookie lives in the
  **parent**, the page content in the **content** processes, and the circuit in
  the single `tor` process. Layer 1's process scope (`pid_register`) must cover
  **all** of these PIDs — the client `tor` PID plus every Firefox PID — or the
  analyst still recovers the `.onion`/cookie/page from whichever process was not
  registered. The §6.4 ground-truth PIDs are exactly the registration list the
  test leg needs.
- **Two tor instances.** The market tor (instance B) holds the *service-side*
  keys and rendezvous state; the client tor (instance A) holds the *vendor-side*
  circuit. The test leg targets instance A (and Firefox); instance B is the
  stand-in market and is left alone, so the "vendor's secret" story stays clean.

That test leg is **not part of this task** and is not described further here;
this plan only guarantees the control is reproducible and its success conditions
are stated before the sensor is ever loaded.

## 7. Evidence rules

Nothing in this plan is a result. Per `AGENTS.md`, a measurement is only
reportable once a run exists under `results/`. Until then everything here is
future work: the runbook is the procedure, this plan is the grading scheme, and
`tests/host/tor_recovery.sh` is the outline. When the control is eventually run,
its log, ground-truth (redacted), candidates, hash, timings, and the premise
checks are committed under `results/<date>/` with the image itself kept out of
git and out of the shared host.

## 8. Sources

This plan inherits the two research notes it operationalizes:

- `research/tor-in-memory.md` — what the tor daemon and the browser hold in RAM,
  and which artifacts are memory-only (t1), including the ten "needs empirical
  pre-flight" items now mapped to the runbook's §14 table.
- `research/tor-forensics.md` — the legitimate analyst workflow (acquisition →
  orient → search → verify) and the tool reference (t2), of which the
  `strings`+`grep` leg is the default single-pass search and the Volatility /
  `bulk_extractor` / `origin_circuit_t`-walk legs are the off-host option.

The two sibling documents it mirrors structurally:

- `docs/ELECTRUM-RECOVERY-RUNBOOK.md` — the runbook template this Flavor-A
  runbook follows section-for-section.
- `research/control-demo-plan.md` — the control-plan template this document
  follows.
