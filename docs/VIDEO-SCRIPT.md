# Video script — 5 to 10 minutes

**Status:** draft, 2026-11-03. Record after P5, when the numbers are frozen.
**Requirements:** 1920×1080 minimum, subtitles (burned in or a sidecar), no
unlicensed music. Record in a lab VM or an EC2 instance you own; blur hostnames
and public IPs.

**Getting the footage.** One command produces the control-and-test take with the
numbers on screen:

```sh
sudo bash tests/host/demo.sh          # prints control 6 copies, test 0
KEEP=1 sudo bash tests/host/demo.sh   # keeps the two images if you want to show them
```

It asserts the four facts the segment claims: control has the secret, test does
not, sizes match, both headers are `EMiL`. If it exits non-zero, do not record
the segment as a success.

The video has one job: show the claim **and** the control that makes it causal.
Everything else is supporting.

---

## Timing (target 8:30, hard ceiling 9:45)

| Time | Section | Shot |
|---|---|---|
| 0:00–0:35 | The problem | terminal + text card |
| 0:35–1:25 | What the tool does | diagram, voice-over |
| 1:25–2:15 | How it works | architecture + canary |
| 2:15–3:30 | Demo 1: path reader | live terminal |
| 3:30–5:15 | Demo 2: LiME, with control | live terminal, split |
| 5:15–6:00 | Negative control | `ps`, `top`, package install |
| 6:00–7:00 | Results | table on screen |
| 7:00–8:00 | Limits | text card + voice |
| 8:00–8:30 | Close | title card |

---

## Script

### 0:00–0:35 — The problem

**Visual:** a terminal, `uname -r`; then a text card: *"LiME was not caught."*

**Voice:** "Volatile data is the most perishable evidence on a machine. On
Linux, the standard way to take it is a tool like LiME or AVML. In earlier work
this project built a detector that watched the usual memory interfaces. It
caught AVML. It did not catch LiME — because LiME copies memory inside the
kernel and never touches a watched path. That gap is where this project
starts."

**On-screen:** the two tool names, and the words *kernel-mode acquisition*.

### 0:35–1:25 — What the tool does

**Visual:** three bullets appearing, one per sentence.

**Voice:** "Volatile Tripwire is a loadable kernel module. It treats acquisition
as a set of routes rather than a list of tools, because tools change and routes
do not. When a covered route is used, the acquisition is allowed to succeed —
but the bytes are replaced with data that is consistent with itself and
worthless to the examiner. At the same time the attempt is recorded, with the
task and session that made it. And when concealment is enabled, nothing on the
host tells the examiner to try again by a different route."

**On-screen:** *routes, not tools* · *deceive, don't block* · *record the attempt*.

### 1:25–2:15 — How it works

**Visual:** the architecture diagram (hooks → attribution → policy → response →
evidence), then a zoom on the export path.

**Voice:** "Four layers. The hooks only observe; every decision lives in one
policy file, which is also unit-tested off the host. A canary — 32 random bytes
planted in kernel memory at load — is the only thing that can confirm that what
is leaving is host memory. And the rewrite happens at the page-copy primitive,
not at the write wrapper, because LiME hashes what it is about to write. Rewrite
later and its own digest proves the image was tampered with; rewrite earlier and
its digest matches the junk."

**On-screen:** the digest ordering, as two arrows: *real bytes → hash → write*
versus *real bytes → rewrite → hash → write*.

### 2:15–3:30 — Demo 1: a path reader

**Visual:** terminal, large font. `dd if=/proc/kcore of=/tmp/dd.img bs=1M count=8`.

**Voice:** "First the simplest route: a program reading a memory channel
directly. The open succeeds. The read returns. The file is full size, and its
header is intact."

**Visual:** `strings /tmp/dd.img | head` — no host data; then the `dmesg` record
for the open and reads.

**Voice:** "The sensor recorded the open and the reads, with the task and
session. No error was returned to the collector."

**Do not** narrate junk content as "random" if the decoy corpus is in use; say
"structurally plausible pages".

### 3:30–5:15 — Demo 2: LiME, with the control

**Visual:** split screen or sequential. Left: **control, sensor unloaded.**
Right: **test, sensor loaded.**

**Voice:** "This is the case the project exists for. On the left, the sensor is
unloaded. A known 64-byte secret is in memory, LiME runs, and the dump contains
the secret. On the right, the same secret, the same LiME command, but the sensor
is loaded."

**Visual:** `grep -a -c "$SECRET" control.lime` → 1; `grep -a -c "$SECRET"
poisoned.lime` → 0. Then `ls -l` both files, sizes adjacent.

**Voice:** "The dump is the same size. It parses. The secret is not there. And
the control run is what proves the sensor caused that — not a broken LiME
build, not a secret that never made it into memory."

**Visual:** the `dmesg` record with `confirmed=1, kind=success, content=present`
and the attribution line.

**This is the shot that matters.** Do not cut it for time.

### 5:15–6:00 — Negative control

**Visual:** `ps aux`, `top -bn1`, `apt-get install --reinstall coreutils`.

**Voice:** "The host still works. Ordinary process listing, ordinary
administration, no alert. A sensor that breaks the machine is worse than no
sensor, and the evaluation counts these as false positives."

### 6:00–7:00 — Results

**Visual:** the evaluation table, one row per tool, columns detection and
containment. Numbers from `results/`, not from memory.

**Voice:** "Across the covered routes: LiME was contained in three of three
paired runs and AVML in three of three; the controls found the planted secret
every time. Overhead is nine and a half percent on an open-heavy workload, one
and a half percent on writes, and under one percent on CPU — the open-heavy
number misses our own five percent target and is reported as a miss.
Compressed LiME is recorded as an attempt, not a success: its pages are
deflated before they cross the boundary, so the canary cannot confirm them."

### 7:00–8:00 — Limits

**Visual:** text card, four lines.

**Voice:** "What this does not do. An examiner who plants a known string and
greps the dump will see that it is missing — they will know the image was
altered, though they will not recover the real memory. DMA, hypervisor
snapshots, firmware and cold boot happen below this module and are out of
scope. A collector that copies the direct map in an inlined loop calls nothing
that can be hooked. And root can unload the sensor. These are stated because a
security tool that hides its limits is not usable."

### 8:00–8:30 — Close

**Visual:** title card: *Volatile Tripwire — GitHub link*.

**Voice:** "Source, the evaluation logs and the manual are in the repository.
The control run, the failures and the limits are in the report."

---

## Subtitles

- Write them from the script **before** recording, then adjust timing.
- One line at a time, max 42 characters per line, max two lines.
- Burned-in is safest for submission; a `.srt` sidecar is a backup.
- Spell out symbols when spoken: "proc k-core", "kernel write", "E-VIL" only if
  the error is shown on screen.

## Recording checklist

- [ ] 1920×1080, 30 fps, H.264; screen recording at 100% scaling.
- [ ] Font size ≥ 18 pt in the terminal; dark background, high contrast.
- [ ] Audio recorded separately; no music, or a licensed track with credit.
- [ ] Every command visible long enough to read; slow down for `grep` results.
- [ ] No real hostnames, public IPs, usernames or secrets on screen.
- [ ] The control run recorded in the same session as the test run.
- [ ] Watch the whole cut once with sound off, reading only the subtitles.

## Fallback

If the live LiME run fails on recording day, do **not** substitute a different
result. Record the failure, show the fixture case instead, and say on camera
that the LiME run failed and why. A recorded failure is honest; a patched
demo is not.
