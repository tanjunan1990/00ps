# P1 — Detection Core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give `tripwire_lkm` a real detection core — four-question attribution and a
signal-accumulating classifier — and prove it catches a kernel module exporting host
memory, and does not fire on anything else.

**Architecture:** Three layers, in the order the design fixes. Hooks **observe only**
and produce a `struct tw_signals`. Attribution fills a `struct tw_attrib` answering
the four questions the baseline never asks. A single classifier — the only place
policy lives — turns those two into a verdict. The whole policy layer is written as
pure C that compiles in *both* kernel and user space, so the decision rules are
unit-tested on the development laptop instead of only on a live kernel.

P1 is **detect-only**: it adds no poisoning. The existing poison engine is untouched.

**Tech Stack:** C99. Out-of-tree Linux kbuild (`obj-m`) against Ubuntu kernel headers.
`kprobes`/`kretprobes`, `sprint_symbol`, audit identity, PID namespaces. Tests: a
20-line dependency-free assertion header plus a shell harness on the host.

**Spec:** [`docs/superpowers/specs/2026-09-25-tripwire-lkm-design.md`](../specs/2026-09-25-tripwire-lkm-design.md)
— §4 (hooking substrate), §5 (attribution), §6 (classification), §15 (the P1–P6
decomposition this plan is stage 1 of). Read it alongside this plan.

---

## Scope decision this plan makes, and why

The spec's §15 table scopes P1 to "§5 attribution, §6 classification, §4's split of
observation from policy, **on the existing kprobe paths**". Taken literally that gives
P1 a classifier with no signal to classify: the canary is the only signal that can
*confirm* (§6), and nothing in the baseline watches an export primitive, so the canary
would never be checked.

So P1 also adds **one read-only observation probe on `__kernel_write`**. Justification:

- §15 assigns P2 = "§7's two hooks **and the entry rewrite**" — the *response*. The
  observation half of §7 is what makes §6's classifier meaningful, and it is
  detect-only, which is P1's whole posture.
- `REQUIREMENTS.md` calls kernel-mode acquisition detection "the substance of the
  design" and marks it **unmet**. A P1 that could not detect a module exporting memory
  would deliver nothing the requirements ask for.
- It is one kprobe whose measured effect is bounded and removable: it is the first
  thing to drop if the host says it costs too much.

Everything else in §7 (the `kernel_sendmsg` hook, and both entry rewrites) and
all of §8 stays in P2/P3.

**Second decision:** P1 changes **no hook mechanism**. §4's per-hook table moves the
syscall hooks from kprobes to tracepoints, but the spec's P1 row keeps P1 "on the
existing kprobe paths", and moving the mechanism while also restructuring the layers
would change two variables at the same time. The tracepoint migration is priced
separately, after P1 is measured on the host.

---

## Global Constraints

Copied from the spec. Every task's requirements implicitly include this section.

- **Target platform: x86_64 Ubuntu on EC2.** No arm64. No exceptions.
- **Kernel floor: Ubuntu 22.04's 5.15.** P1 uses `current->start_boottime` (5.5+),
  `copy_from_kernel_nofault` (5.8+), and `audit_get_loginuid()` /
  `audit_get_sessionid()`. Record the exact `uname -r` in every test run.
- **`confirmed` means exactly this and nothing weaker** (§4): the classifier returned
  positive under the accumulating-signal rule, and the record carries which signals
  fired. Never a suspicion, a single signal, or a volume threshold.
- **Poison acts only on a confirmed classification.** Detect-only is a first-class
  mode, not a debugging aid. **P1 is detect-only end to end** — it adds no poisoning,
  and the policy layer must be able to say "never deny, never poison" as a value, not
  as an `if` in a hook.
- **The hook layer observes; it never decides.** All policy sits in `tw_policy.h`.
- **Every probe attaches independently and reports its own failure.** One probe
  failing must not take the sensor down, and must be recorded.
- **Success is read at return, never at entry** — two documented exceptions, the open
  hook and the export rewrite (§7). P1 adds no new entry-time decision.
- **Unknown is recorded as unknown.** Never guessed, never left blank, never filled
  with a plausible-looking value.
- **The existing poison engine is kept unchanged**: `poison`, `keep_bytes`,
  `junk_random`, `junkify()`, and the read/pread64/close hooks all behave exactly as
  they do in v0.4. P1 is an addition and a restructuring, not a rewrite of the
  response.
- **`tracepoints first; kprobes only where there is no alternative`** (§4 rule 1) is
  the standing rule, but **P1 changes no hook mechanism** (see Scope, above).
- **No `arm64`, no userspace sensor, no eBPF sensor.** eBPF is a *detection target*
  (§8), not a mechanism. `REQUIREMENTS.md`: "'eBPF was used by the previous POC' is
  not a reason to use it here."

---

## Review Focus

Inputs and conditions the spec implies but no task's own tests exercise, most likely
to bite a person using this software. Each line names where its test lives.

1. **A collector that exports memory in chunks smaller than the canary.** Two 16-byte
   writes carry one 32-byte marker between them. Scanning each buffer alone finds
   nothing and the confirm signal silently never fires — a false negative that looks
   exactly like a clean host. *Test: `test_canary_split_across_two_buffers` (Task 1),
   host case C6 `chunk=16` (Task 8).*
2. **A buffer the sensor cannot read must record `unreadable`, never `absent`.** A
   failed `copy_from_kernel_nofault` and "the canary is genuinely not here" are the
   same value if the tri-state collapses, and the spec's §13 requires a visibility
   limitation to be reported rather than presented as a clean result. *Test:
   `test_content_unreadable_is_not_absent` (Task 1).*
3. **`current` at the export hook is a kworker.** §5 names this as the baseline's
   error: a workqueue-initiated export would be attributed to `kworker/0:1`, which is
   not the actor and not a task at all. Expected: recorded as **unknown**, with the
   kworker's `comm` kept as context. *Test: host case C2, `delay_s=5` (Task 8).*
4. **A module exporting memory during its own `init_module`.** `REQUIREMENTS.md`
   specifically demands init-time capture, and §5 complication 3 says the module's
   name may not resolve yet. Expected: attributed if `sprint_symbol` can resolve
   it, otherwise recorded as unknown *with the reason*, never as vmlinux. *Test: host
   cases C1 (`delay_s=0`) versus C2 (`delay_s=5`) (Task 8).*
5. **`auid` is unset (4294967295) for kernel-initiated and systemd-initiated actions**
   — the common case, not an edge case. Expected: recorded as `unknown`, never as `0`
   and never as a real ID that was never there. *Test: host case C2 asserts `AUID=unset`
   (Task 8).*

---

## File Structure

| File | Status | Responsibility |
|---|---|---|
| `tw_policy.h` | **Create** | §4 rule 3 + §6 + the pure half of §5. Path classification, the canary scan, the context thresholds, the confirmation rule. The **only** place policy lives. Compiles in kernel and user space. |
| `tw_attrib.h` / `tw_attrib.c` | **Create** | §5 — the four questions, collected from kernel state into a `struct tw_attrib`. The kernel half; the decisions it informs live in `tw_policy.h`. |
| `tw_canary.h` / `tw_canary.c` | **Create** | §6 signal 1 — plant and locate the synthetic marker in kernel memory. |
| `tw_main.c` | **Rename** from `tripwire_lkm.c` | Module init/exit, probe arming, the hook handlers. Everything the baseline already does, plus the observe→decide→record wiring. |
| `Makefile` | **Create** | Out-of-tree kbuild (`obj-m`) plus the `check` target for the userspace unit tests. |
| `tests/tap.h` | **Create** | Assertion macro. No dependency to install — the EC2 host may not reach a package mirror. |
| `tests/test_policy.c` | **Create** | Unit tests for every policy rule. Runs on the development laptop. |
| `tests/host/run.sh` | **Create** | The on-host case matrix. Loads the module, runs a case, asserts against `dmesg`. |
| `tools/tw_fixture.c` | **Create** | Ground-truth collector. `REQUIREMENTS.md` requires one; per the spec it is the primary fixture and LiME is only external confirmation. |
| `.gitignore` | **Create** | kbuild artifacts. |

**Why `tripwire_lkm.c` is renamed.** kbuild will not let a module's main object share
a name with one of its sources, so a multi-file module needs `tripwire_lkm-y :=
tw_main.o tw_attrib.o tw_canary.o` built from files that are *not* `tripwire_lkm.c`.
The module name stays `tripwire_lkm.ko`, so `lsmod`, `/sys/module/tripwire_lkm/`, and
`MODULE_VERSION` are unchanged and nothing user-visible moves.

**Why `tw_policy.h` is a separate header at all.** It is the only way to get the
decision rules under test without a Linux host, which is what the project currently
lacks. It also makes §4 rule 3 ("the hook layer observes; it never decides")
mechanically checkable rather than a convention: policy exists in exactly one file,
so "did policy leak into a hook?" is a grep.

---

### Task 1: The policy layer, unit-tested on the development laptop

Everything the sensor *decides*, in one header, provable without a kernel.

**Files:**
- Create: `tw_policy.h`
- Create: `tests/tap.h`
- Create: `tests/test_policy.c`
- Create: `Makefile`
- Create: `.gitignore`

**Interfaces:**
- Consumes: nothing.
- Produces: `struct tw_attrib`, `struct tw_signals`, `struct tw_decision`,
  `enum tw_owner`, `enum tw_task`, `enum tw_kind`, `enum tw_open_class`,
  `enum tw_content`, the `TW_NS_*` and `TW_SIG_*` bit macros, and the functions
  `tw_path_class()`, `tw_net_table_bit()`, `tw_is_meta()`, `tw_popcount8()`,
  `tw_context_bits()`, `tw_canary_scan()`, `tw_canary_scan_stream()`,
  `tw_policy_decide()`, `tw_policy_deny_open()`. Every later task names these.

- [ ] **Step 1: Make the workspace a git repository**

The workspace is not under version control, which is why the deletions recorded in
`docs/README.md` could not be undone. Every step below ends in a commit, so this comes
first.

```bash
cd "/Users/junan/Library/Mobile Documents/com~apple~CloudDocs/SIT/Year-3/Tri1/forensics/assignment/wf-poc"
git init
git add -A
git commit -m "chore: import workspace as found, before P1"
```

- [ ] **Step 2: Write `.gitignore`**

kbuild leaves a lot of clutter next to the sources. Ignore it now, or every later
commit needs `-a` surgery.

```gitignore
# kbuild artifacts (out-of-tree module build)
*.o
*.ko
*.mod
*.mod.c
*.symvers
*.order
.*.cmd
.tmp_versions/
Module.symvers
modules.order

# userspace test binaries
tests/test_policy

# fixture output
*.img
```

- [ ] **Step 3: Write the assertion harness**

```c
/* tests/tap.h — assertion helpers for the policy unit tests.
 *
 * Deliberately dependency-free: the EC2 host may have no reachable package
 * mirror, and a test harness that needs installing is a test harness that
 * does not get run.
 */
#ifndef TW_TAP_H
#define TW_TAP_H

#include <stdio.h>

static int tw_tap_run;
static int tw_tap_fail;

#define TW_CHECK(cond, ...) do {                          \
	tw_tap_run++;                                     \
	if (!(cond)) {                                    \
		tw_tap_fail++;                            \
		printf("not ok %d - ", tw_tap_run);       \
		printf(__VA_ARGS__);                      \
		printf("  (%s:%d)\n", __FILE__, __LINE__);\
	} else {                                          \
		printf("ok %d\n", tw_tap_run);            \
	}                                                 \
} while (0)

#define TW_DONE() do {                                            \
	printf("1..%d\n", tw_tap_run);                            \
	printf("# failed %d of %d\n", tw_tap_fail, tw_tap_run);   \
	return tw_tap_fail ? 1 : 0;                               \
} while (0)

#endif /* TW_TAP_H */
```

- [ ] **Step 4: Write the failing test**

Two rules carry the whole design: content confirms and nothing else does; the sensor's
own activity is never acquisition. Write both, plus the path parser, which is the
trickiest code the baseline already has and has never been tested.

```c
/* tests/test_policy.c — unit tests for tw_policy.h.
 *
 * These run on any host with a C compiler. That is the point: the decision
 * rules are the part most likely to be wrong, and they must not need a live
 * kernel to check.
 */
#include <string.h>
#include <stdio.h>

#include "../tw_policy.h"
#include "tap.h"

static struct tw_attrib att_user(void)
{
	struct tw_attrib a;

	memset(&a, 0, sizeof(a));
	a.owner = TW_OWNER_MODULE;
	strcpy(a.module, "tw_fixture");
	a.task_kind = TW_TASK_USER;
	a.tgid = 1234;
	a.tgid_known = true;
	strcpy(a.comm, "insmod");
	a.auid_set = false;          /* 4294967295 == unset */
	a.auid = 4294967295u;
	return a;
}

static void test_content_alone_confirms(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	memset(&s, 0, sizeof(s));
	s.content = TW_CONTENT_PRESENT;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(d.confirmed, "content alone must confirm");
	TW_CHECK(d.kind == TW_KIND_SUCCESS, "content is a success, not an attempt");
	TW_CHECK(d.fired & TW_SIG_CONTENT, "the record must carry which signal fired");
}

static void test_boundary_alone_does_not_confirm(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	memset(&s, 0, sizeof(s));
	s.boundary = true;
	s.buffer_is_memory = true;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(!d.confirmed,
		 "an export primitive entered by a module is not proof of memory: "
		 "the third conjunct of signal 2 needs P2's region test");
	TW_CHECK(d.kind == TW_KIND_ATTEMPT, "recorded as an attempt");
	TW_CHECK(!(d.fired & TW_SIG_CONTENT), "no content signal fired");
}

static void test_context_never_confirms(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	/* The inherited 2-of-3 rule, satisfied exactly. */
	memset(&s, 0, sizeof(s));
	s.context_ns_bits = TW_NS_MEM | TW_NS_PROC;
	s.context_hits = 500;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(!d.confirmed,
		 "the inherited 2-of-3 rule must never confirm — it is the rule "
		 "the design demoted to context");
}

static void test_weak_signals_do_not_add_up(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	/* The trap §6 rejects: two weak signals treated as one strong one. */
	memset(&s, 0, sizeof(s));
	s.boundary = true;
	s.buffer_is_memory = true;
	s.context_ns_bits = TW_NS_MEM | TW_NS_PROC | TW_NS_NET;
	s.context_hits = 100000;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(!d.confirmed,
		 "boundary + context must not confirm: that is same-dimension "
		 "threshold tuning, which §6 rules out");
	TW_CHECK((d.fired & TW_SIG_BOUNDARY) && (d.fired & TW_SIG_CONTEXT),
		 "both signals are still recorded even though neither confirms");
}

static void test_self_is_never_acquisition(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	a.owner = TW_OWNER_SELF;
	memset(&s, 0, sizeof(s));
	s.content = TW_CONTENT_PRESENT;
	s.boundary = true;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(!d.confirmed, "the sensor's own export must never confirm");
	TW_CHECK(d.fired == 0, "and must not be recorded as an attempt either");
}

static void test_unknown_owner_does_not_suppress_content(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	a.owner = TW_OWNER_UNKNOWN;
	memset(&s, 0, sizeof(s));
	s.content = TW_CONTENT_PRESENT;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(d.confirmed,
		 "unknown attribution is recorded as unknown, it does not "
		 "suppress content evidence (§5)");
}

static void test_path_class(void)
{
	TW_CHECK(tw_path_class("/dev/mem", 1234) == TW_OPEN_MEM_DEV, "/dev/mem");
	TW_CHECK(tw_path_class("/proc/kcore", 1234) == TW_OPEN_MEM_DEV, "/proc/kcore");
	TW_CHECK(tw_path_class("/proc/9/mem", 1234) == TW_OPEN_MEM_DEV, "other proc mem");
	TW_CHECK(tw_path_class("/proc/1234/mem", 1234) == TW_OPEN_OTHER,
		 "reading its own mem is not acquisition");
	TW_CHECK(tw_path_class("/proc/self/mem", 1234) == TW_OPEN_OTHER, "/proc/self");
	TW_CHECK(tw_path_class("/proc/thread-self/mem", 1234) == TW_OPEN_OTHER,
		 "/proc/thread-self");
	TW_CHECK(tw_path_class("/proc/9/maps", 1234) == TW_OPEN_PROC_META, "meta");
	TW_CHECK(tw_path_class("/proc/9/fd/3", 1234) == TW_OPEN_PROC_META, "fd");
	TW_CHECK(tw_path_class("/proc/net/tcp", 1234) == TW_OPEN_PROC_NET, "net");
	TW_CHECK(tw_path_class("/proc/99999999999/maps", 1234) == TW_OPEN_OTHER,
		 "a pid too long to be a pid is not a pid");
	TW_CHECK(tw_path_class("/etc/passwd", 1234) == TW_OPEN_OTHER, "not proc");
	TW_CHECK(tw_path_class("/proc/self", 1234) == TW_OPEN_OTHER, "bare self");
}

static void test_context_bits(void)
{
	TW_CHECK(tw_context_bits(49, 0) == 0, "below the meta threshold");
	TW_CHECK(tw_context_bits(50, 0) == TW_NS_PROC, "at the meta threshold");
	TW_CHECK(tw_context_bits(0, 0x03) == 0, "two net tables is below threshold");
	TW_CHECK(tw_context_bits(0, 0x07) == TW_NS_NET, "three net tables is not");
}

static u8 fixed_canary[TW_CANARY_LEN];

static void canary_fixture(void)
{
	int i;

	for (i = 0; i < TW_CANARY_LEN; i++)
		fixed_canary[i] = (u8)(0xA0 + i);
}

static void test_canary_found_whole(void)
{
	struct tw_canary_state st;
	u8 buf[512];

	canary_fixture();
	tw_canary_state_init(&st);

	memset(buf, 0, sizeof(buf));
	memcpy(buf + 100, fixed_canary, TW_CANARY_LEN);

	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, buf, sizeof(buf), true)
		 == TW_CONTENT_PRESENT, "a whole canary in one buffer is found");
}

static void test_canary_split_across_two_buffers(void)
{
	struct tw_canary_state st;
	u8 first[16], second[16];

	canary_fixture();
	tw_canary_state_init(&st);

	/* 16 + 16 = 32: the marker exists only across the join. Scanning either
	 * buffer alone finds nothing, and this is exactly how a chunked
	 * collector would slip past — a false negative indistinguishable from a
	 * clean host. */
	memcpy(first, fixed_canary, 16);
	memcpy(second, fixed_canary + 16, 16);

	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, first, sizeof(first), true)
		 == TW_CONTENT_ABSENT, "the first half alone is not the canary");
	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, second, sizeof(second), true)
		 == TW_CONTENT_PRESENT, "the join across the two buffers is");
}

static void test_canary_split_across_many_small_buffers(void)
{
	struct tw_canary_state st;
	size_t off;
	bool found = false;

	canary_fixture();
	tw_canary_state_init(&st);

	/* One byte at a time. Nothing may be missed and nothing may crash. */
	for (off = 0; off < TW_CANARY_LEN; off++) {
		if (tw_canary_scan_stream(fixed_canary, &st,
					  fixed_canary + off, 1, true)
		    == TW_CONTENT_PRESENT) {
			found = true;
			break;
		}
	}
	TW_CHECK(found, "a canary delivered one byte at a time is still found");
}

static void test_canary_absent_is_absent(void)
{
	struct tw_canary_state st;
	u8 buf[512];

	canary_fixture();
	tw_canary_state_init(&st);
	memset(buf, 0x5A, sizeof(buf));

	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, buf, sizeof(buf), true)
		 == TW_CONTENT_ABSENT, "an ordinary buffer carries no canary");
}

static void test_content_unreadable_is_not_absent(void)
{
	struct tw_canary_state st;

	canary_fixture();
	tw_canary_state_init(&st);

	/* §13: a scan that could not be performed must not be reported as a
	 * clean result. These two values must never be equal. */
	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, NULL, 0, false)
		 == TW_CONTENT_UNREADABLE,
		 "an unreadable buffer is unreadable, not absent");
	TW_CHECK(TW_CONTENT_UNREADABLE != TW_CONTENT_ABSENT,
		 "the tri-state must not collapse");
}

int main(void)
{
	/* No hand-maintained test count: TW_DONE() prints the plan line from
	 * what actually ran, so adding a case cannot leave a stale number
	 * behind. */
	test_content_alone_confirms();
	test_boundary_alone_does_not_confirm();
	test_context_never_confirms();
	test_weak_signals_do_not_add_up();
	test_self_is_never_acquisition();
	test_unknown_owner_does_not_suppress_content();
	test_path_class();
	test_context_bits();
	test_canary_found_whole();
	test_canary_split_across_two_buffers();
	test_canary_split_across_many_small_buffers();
	test_canary_absent_is_absent();
	test_content_unreadable_is_not_absent();

	TW_DONE();
}
```

The canary cases are here rather than in Task 2 because they test `tw_policy.h`, which
this task creates. Task 2 adds no policy; it plants the marker the scanner looks for.
- [ ] **Step 5: Run it, and watch it fail**

```bash
cd "/Users/junan/Library/Mobile Documents/com~apple~CloudDocs/SIT/Year-3/Tri1/forensics/assignment/wf-poc"
cc -std=c99 -Wall -Wextra -I. -o tests/test_policy tests/test_policy.c
```

Expected: `fatal error: '../tw_policy.h' file not found`. The header does not exist yet.

- [ ] **Step 6: Write `tw_policy.h`**

```c
/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tw_policy.h — the only place policy lives (design §4 rule 3).
 *
 * Compiles unchanged in kernel and user space. No kernel headers, no
 * allocation, no locking, no I/O, no printk: pure functions over plain
 * structs, so the decision rules can be unit-tested on a development host
 * instead of only against a live kernel.
 *
 * If a decision appears anywhere else in this project, that is the bug this
 * file exists to prevent.
 */
#ifndef TW_POLICY_H
#define TW_POLICY_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t  s32;
#endif

#define TW_COMM_LEN    16   /* TASK_COMM_LEN */
#define TW_MODULE_LEN  64   /* MODULE_NAME_LEN */
#define TW_CANARY_LEN  32

/* §6 — the three namespaces the inherited rule counted, now demoted to
 * context bits that carry a record and never raise an alert. */
#define TW_NS_MEM   0x1
#define TW_NS_PROC  0x2
#define TW_NS_NET   0x4

/* §6 — which signals fired. */
#define TW_SIG_CONTENT   0x01
#define TW_SIG_BOUNDARY  0x02
#define TW_SIG_CONTEXT   0x04
#define TW_SIG_STRIDE    0x08   /* §8; not produced in P1 */

#define TW_META_THRESHOLD 50
#define TW_NET_THRESHOLD  3

/* ------------------------------------------------------------------ */
/* §5 — attribution: four questions, each answered or explicitly       */
/* unknown. Never guessed.                                             */
/* ------------------------------------------------------------------ */

/* Q1: whose code ran? */
enum tw_owner {
	TW_OWNER_VMLINUX = 0,   /* no module owns the IP: core kernel */
	TW_OWNER_MODULE,        /* a module owns the IP — kernel-mode */
	TW_OWNER_SELF,          /* this sensor's own code */
	TW_OWNER_UNKNOWN,       /* the lookup could not be performed or resolved */
};

/* Q2: which task, after the corrections §5 demands. */
enum tw_task {
	TW_TASK_USER = 0,       /* an ordinary user task: `current` is the actor */
	TW_TASK_KTHREAD,        /* PF_KTHREAD: no user task — record unknown */
	TW_TASK_IO_WORKER,      /* PF_IO_WORKER: io_uring; the actor is req->task */
	TW_TASK_USER_WORKER,    /* PF_USER_WORKER: a worker acting for some task */
};

struct tw_attrib {
	/* 1. whose code ran */
	enum tw_owner owner;
	char          module[TW_MODULE_LEN];  /* valid iff owner == TW_OWNER_MODULE */

	/* 2. which task */
	enum tw_task  task_kind;
	s32           tgid;            /* global (init-ns) tgid */
	s32           tgid_ns;         /* tgid in the task's own PID namespace */
	char          comm[TW_COMM_LEN];
	u64           start_boottime_ns; /* PID-recycle guard (§5 complication 6) */
	bool          tgid_known;      /* false => recorded as unknown */

	/* 3. which login session */
	u32           auid;            /* 4294967295 == unset */
	u32           ses;
	bool          auid_set;

	/* 4. which namespace */
	u32           pidns_inum;
	u32           mntns_inum;
	u32           netns_inum;
	u32           ipcns_inum;
};

/* ------------------------------------------------------------------ */
/* §6 — the signals. None alerts on its own; only content confirms.    */
/* ------------------------------------------------------------------ */

enum tw_content {
	TW_CONTENT_ABSENT = 0,   /* scanned, and the canary is not there */
	TW_CONTENT_PRESENT,      /* scanned, and it is */
	TW_CONTENT_UNREADABLE,   /* the scan could not be performed at all */
};

struct tw_signals {
	enum tw_content content;  /* signal 1 — near-conclusive */
	bool            boundary; /* signal 2 — an export primitive was entered */
	bool            buffer_is_memory; /* signal 2's third conjunct */
	u8              context_ns_bits;  /* signal 3 — carries, never alerts */
	u32             context_hits;
	bool            stride_2mib;      /* §8, reserved so P3 does not renumber */
};

/* §6 — attempt, success and inferred acquisition are recorded separately. */
enum tw_kind {
	TW_KIND_ATTEMPT = 0,
	TW_KIND_SUCCESS,
	TW_KIND_INFERRED,
};

struct tw_decision {
	bool          confirmed;
	u8            fired;   /* TW_SIG_* bits */
	enum tw_kind  kind;
};

/* ------------------------------------------------------------------ */
/* §4 — path classification. The baseline's trickiest code, extracted  */
/* so it can be tested without a kernel.                               */
/* ------------------------------------------------------------------ */

enum tw_open_class {
	TW_OPEN_OTHER = 0,
	TW_OPEN_MEM_DEV,     /* /dev/mem, /dev/crash, /proc/kcore, /proc/<pid>/mem */
	TW_OPEN_PROC_META,   /* another process's /proc/<pid>/{maps,environ,...} */
	TW_OPEN_PROC_NET,    /* /proc/net/<table>, /proc/<pid>/net/<table> */
};

static inline bool tw_is_meta(const char *s)
{
	return !strcmp(s, "maps")    || !strcmp(s, "smaps")   ||
	       !strcmp(s, "environ") || !strcmp(s, "cmdline") ||
	       !strcmp(s, "status")  || !strcmp(s, "stat")    ||
	       !strcmp(s, "statm")   || !strcmp(s, "fd")      ||
	       !strncmp(s, "fd/", 3);
}

static inline u8 tw_net_table_bit(const char *t)
{
	if (!strcmp(t, "tcp"))  return 0x01;
	if (!strcmp(t, "tcp6")) return 0x02;
	if (!strcmp(t, "udp"))  return 0x04;
	if (!strcmp(t, "udp6")) return 0x08;
	if (!strcmp(t, "unix")) return 0x10;
	if (!strcmp(t, "raw"))  return 0x20;
	if (!strcmp(t, "raw6")) return 0x40;
	return 0;
}

/*
 * Classify an open path. `caller_tgid` is the caller's global tgid, needed
 * because reading one's own memory is not acquisition.
 *
 * Kept byte-for-byte faithful to the baseline's tw_classify() so that P1
 * changes where decisions are made, not what they are.
 */
static inline enum tw_open_class tw_path_class(const char *path, s32 caller_tgid)
{
	const char *p;
	long tpid = 0;
	int nd = 0;

	if (!strcmp(path, "/dev/mem")   ||
	    !strcmp(path, "/dev/crash") ||
	    !strcmp(path, "/proc/kcore"))
		return TW_OPEN_MEM_DEV;

	if (!strncmp(path, "/proc/net/", 10))
		return tw_net_table_bit(path + 10) ? TW_OPEN_PROC_NET : TW_OPEN_OTHER;

	if (strncmp(path, "/proc/", 6))
		return TW_OPEN_OTHER;

	p = path + 6;
	if (!strncmp(p, "self/", 5) || !strncmp(p, "thread-self/", 12))
		return TW_OPEN_OTHER;

	while (*p >= '0' && *p <= '9' && nd < 7) {
		tpid = tpid * 10 + (*p - '0');
		p++;
		nd++;
	}
	if (!nd || *p != '/')
		return TW_OPEN_OTHER;
	p++;

	if (tpid == caller_tgid)
		return TW_OPEN_OTHER;

	if (!strcmp(p, "mem"))
		return TW_OPEN_MEM_DEV;
	if (!strncmp(p, "net/", 4))
		return TW_OPEN_PROC_NET;
	if (tw_is_meta(p))
		return TW_OPEN_PROC_META;
	return TW_OPEN_OTHER;
}

static inline u8 tw_popcount8(u8 v)
{
	u8 n = 0;

	while (v) {
		n += v & 1;
		v >>= 1;
	}
	return n;
}

/*
 * §6 signal 3 — the inherited measures. They now produce context bits and
 * nothing else; the alert they used to raise is gone by design.
 */
static inline u8 tw_context_bits(unsigned int meta, u8 netmask)
{
	u8 bits = 0;

	if (meta >= TW_META_THRESHOLD)
		bits |= TW_NS_PROC;
	if (tw_popcount8(netmask) >= TW_NET_THRESHOLD)
		bits |= TW_NS_NET;
	return bits;
}

/* ------------------------------------------------------------------ */
/* §6 signal 1 — the canary                                            */
/* ------------------------------------------------------------------ */

static inline bool tw_memcmp_eq(const u8 *a, const u8 *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return false;
	return true;
}

/*
 * Streaming matcher state. A collector may export memory in chunks smaller
 * than the canary, splitting one marker across two buffers; scanning each
 * buffer alone would miss it and look exactly like a clean host. Callers
 * keep one of these per CPU and hand it to every scan.
 */
struct tw_canary_state {
	u8     tail[TW_CANARY_LEN > 1 ? TW_CANARY_LEN - 1 : 1];
	size_t taillen;
};

static inline void tw_canary_state_init(struct tw_canary_state *st)
{
	st->taillen = 0;
	memset(st->tail, 0, sizeof(st->tail));
}

/*
 * Does this buffer carry the canary, alone or joined to the previous one?
 *
 * `buf` may be NULL when the caller could not read it — that returns
 * TW_CONTENT_UNREADABLE, which is deliberately a different value from
 * TW_CONTENT_ABSENT. A failed read must never be reported as a clean result
 * (design §13).
 */
static inline enum tw_content
tw_canary_scan_stream(const u8 *canary, struct tw_canary_state *st,
		      const void *buf, size_t len, bool readable)
{
	const u8 *p = buf;
	size_t i, carried;

	if (!canary || !st)
		return TW_CONTENT_ABSENT;
	if (!readable || !buf)
		return TW_CONTENT_UNREADABLE;

	/* 1. A match that spans the boundary between the previous buffer's
	 *    tail and this one's head. */
	carried = st->taillen;
	if (carried) {
		size_t need = TW_CANARY_LEN - carried;
		u8 joined[TW_CANARY_LEN];

		if (len >= need) {
			memcpy(joined, st->tail, carried);
			memcpy(joined + carried, p, need);
			if (tw_memcmp_eq(joined, canary, TW_CANARY_LEN))
				return TW_CONTENT_PRESENT;
		}
	}

	/* 2. A match wholly inside this buffer. First byte checked first, so
	 *    the no-hit case — every ordinary kernel write — stays cheap. */
	for (i = 0; i + TW_CANARY_LEN <= len; i++) {
		if (p[i] != canary[0])
			continue;
		if (tw_memcmp_eq(p + i, canary, TW_CANARY_LEN))
			return TW_CONTENT_PRESENT;
	}

	/* 3. Carry the last bytes forward, so the next call can join to them.
	 *    A buffer at least as long as the window simply supplies the whole
	 *    tail; a shorter one is appended to what was carried, which is why
	 *    the join in step 1 works for chunks of any size, down to one byte. */
	{
		const size_t keep = TW_CANARY_LEN - 1;

		if (len >= keep) {
			memcpy(st->tail, p + len - keep, keep);
			st->taillen = keep;
		} else {
			/* At most (keep - 1) carried plus (keep - 1) here. */
			u8 combined[2 * (TW_CANARY_LEN - 1)];
			size_t total = carried + len;

			if (carried)
				memcpy(combined, st->tail, carried);
			memcpy(combined + carried, p, len);

			if (total > keep) {
				memcpy(st->tail, combined + total - keep, keep);
				st->taillen = keep;
			} else {
				memcpy(st->tail, combined, total);
				st->taillen = total;
			}
		}
	}

	return TW_CONTENT_ABSENT;
}

/* ------------------------------------------------------------------ */
/* §6 — the confirmation rule, stated once                             */
/* ------------------------------------------------------------------ */

/*
 *   content alone CONFIRMS. It proves host memory left the host. It is
 *   content, not volume, so it does not inherit the base-rate problem.
 *
 *   boundary alone does NOT confirm. §6's signal 2 is categorical only with
 *   all three conjuncts: an export primitive, entered by non-self kernel
 *   code, with a buffer that is memory. In P1 the third conjunct comes from
 *   the canary, so a boundary without content is an incomplete boundary and
 *   is recorded as an attempt. P2 adds the region test that lets boundary
 *   stand on its own.
 *
 *   context alone NEVER confirms, and context does not combine with boundary
 *   to confirm. Two weak signals are not one strong one — that is precisely
 *   the same-dimension threshold tuning §6 rules out.
 *
 *   stride (§8) is not produced in P1. It is carried so P3 can add it
 *   without renumbering P1's verdicts.
 */
static inline struct tw_decision
tw_policy_decide(const struct tw_attrib *a, const struct tw_signals *s)
{
	struct tw_decision d = { .confirmed = false, .fired = 0,
				 .kind = TW_KIND_ATTEMPT };

	if (s->content != TW_CONTENT_ABSENT)
		d.fired |= TW_SIG_CONTENT;
	if (s->boundary)
		d.fired |= TW_SIG_BOUNDARY;
	if (s->context_ns_bits || s->context_hits)
		d.fired |= TW_SIG_CONTEXT;
	if (s->stride_2mib)
		d.fired |= TW_SIG_STRIDE;

	/* §4 self-check first: the sensor's own activity is never acquisition,
	 * and is not recorded as an attempt either — it would be noise in
	 * every record the sensor writes. */
	if (a->owner == TW_OWNER_SELF)
		return (struct tw_decision){ .confirmed = false, .fired = 0,
					     .kind = TW_KIND_ATTEMPT };

	/* Signal 1 is the only confirming signal. */
	if (s->content == TW_CONTENT_PRESENT) {
		d.confirmed = true;
		d.kind = TW_KIND_SUCCESS;
		return d;
	}

	if (s->stride_2mib)
		d.kind = TW_KIND_INFERRED;   /* §8's pattern is inference, not proof */

	return d;
}

/*
 * §4 — the open response. A separate function because it answers a
 * different question: not "is this acquisition" but "may this open
 * proceed". Detect-only is a value here so that it can be tested as one.
 */
static inline bool tw_policy_deny_open(enum tw_open_class cls, bool poison_mode,
				       bool detect_only)
{
	if (detect_only)
		return false;
	if (cls != TW_OPEN_MEM_DEV)
		return false;
	return !poison_mode;   /* block mode denies; poison mode lets it through */
}

#endif /* TW_POLICY_H */
```

- [ ] **Step 7: Run the tests and watch them pass**

```bash
cd "/Users/junan/Library/Mobile Documents/com~apple~CloudDocs/SIT/Year-3/Tri1/forensics/assignment/wf-poc"
cc -std=c99 -Wall -Wextra -I. -o tests/test_policy tests/test_policy.c && ./tests/test_policy
```

Expected: every line `ok`, ending `1..N` and `# failed 0 of N`. Exit code 0. `N` is
whatever `TW_DONE()` counted — 34 at the time of writing, and it does not matter if it
has moved.

If `test_path_class` fails on `/proc/99999999999/maps`: the baseline caps the pid at
7 digits and then requires a `/`, so 11 digits leaves `p` pointing at a digit and the
function returns `TW_OPEN_OTHER`. That is the baseline's behaviour and P1 keeps it —
fix the *test* if it disagrees, not the header.

- [ ] **Step 8: Add the `check` target to the Makefile**

```make
# Out-of-tree kbuild for tripwire_lkm.ko, plus the userspace policy tests.
#
# `make`        — build the module. Requires Linux kernel headers; run on the host.
# `make check`  — run the policy unit tests. Runs anywhere with a C compiler.

obj-m := tripwire_lkm.o
tripwire_lkm-y := tw_main.o tw_attrib.o tw_canary.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

CC       ?= cc
CFLAGS   ?= -std=c99 -Wall -Wextra -O2
TEST_BIN := tests/test_policy

.PHONY: all check clean

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

check: $(TEST_BIN)
	./$(TEST_BIN)

$(TEST_BIN): tests/test_policy.c tw_policy.h tests/tap.h
	$(CC) $(CFLAGS) -I. -o $@ tests/test_policy.c

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f $(TEST_BIN) /tmp/tw-out.bin

# P1 renames tripwire_lkm.c -> tw_main.c (kbuild forbids a module sharing a
# name with one of its sources). `make` will not work until Task 4 does that;
# `make check` works from now on.
```

- [ ] **Step 9: Run `make check`**

```bash
cd "/Users/junan/Library/Mobile Documents/com~apple~CloudDocs/SIT/Year-3/Tri1/forensics/assignment/wf-poc"
make check
```

Expected: every test passes, exit code 0. This target must keep passing for the rest of
the plan.

- [ ] **Step 10: Commit**

```bash
git add tw_policy.h tests/tap.h tests/test_policy.c Makefile .gitignore
git commit -m "feat(policy): extract the decision layer into a testable header

All policy moves to tw_policy.h, which compiles in kernel and user space, so
the confirmation rule and the path classifier are unit-tested without a Linux
host. Content confirms; boundary and context never do."
```

---

### Task 2: The canary — planting the marker the scanner looks for

Task 1 built the scanner and proved it works. This task puts a marker in kernel memory
for it to find. There is no new policy here and no new decision: only the plant.

**Files:**
- Create: `tw_canary.h`, `tw_canary.c`

**Interfaces:**
- Consumes: `tw_policy.h` — `TW_CANARY_LEN`, `enum tw_content`,
  `tw_canary_scan_stream()`, `struct tw_canary_state`.
- Produces: `struct tw_canary`; `tw_canary_init(struct tw_canary *)` → 0 or `-errno`;
  `tw_canary_exit(struct tw_canary *)`; `tw_canary_match(const struct tw_canary *,
  struct tw_canary_state *, const void *buf, size_t len, bool readable)` →
  `enum tw_content`. Task 6 calls `tw_canary_match()` from the export hook.

- [ ] **Step 1: Write `tw_canary.h`**

```c
/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tw_canary.h — §6 signal 1, the synthetic marker.
 *
 * A marker planted in kernel memory at load time. If bytes leaving through an
 * export primitive carry it, those bytes are host memory: content evidence,
 * near-conclusive, and content rather than volume, so it does not inherit the
 * base-rate problem the inherited 2-of-3 rule suffers from.
 *
 * Limits, which must be reported alongside any result: it proves memory was
 * exported, not that anyone meant harm; a knowing adversary can strip or plant
 * it; the mechanism is prior art.
 */
#ifndef TW_CANARY_H
#define TW_CANARY_H

#include "tw_policy.h"

struct tw_canary {
	void  *page;   /* the marker's own page; held for the module's lifetime */
	size_t len;
	u8     magic[TW_CANARY_LEN];
};

int  tw_canary_init(struct tw_canary *c);
void tw_canary_exit(struct tw_canary *c);

/* Scan one buffer, alone or joined to the previous one. */
enum tw_content tw_canary_match(const struct tw_canary *c,
				struct tw_canary_state *st,
				const void *buf, size_t len, bool readable);

#endif /* TW_CANARY_H */
```

- [ ] **Step 2: Write `tw_canary.c`**

```c
// SPDX-License-Identifier: GPL-2.0
/*
 * tw_canary.c — plant and locate the §6 signal 1 marker.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/random.h>
#include <linux/string.h>

#include "tw_canary.h"

int tw_canary_init(struct tw_canary *c)
{
	c->len = PAGE_SIZE;
	c->page = (void *)__get_free_page(GFP_KERNEL);
	if (!c->page)
		return -ENOMEM;

	/* Random per load. A fixed magic would be a known string in every
	 * image, and the property being tested is "this host's RAM", not
	 * "some build of this module". */
	get_random_bytes(c->magic, TW_CANARY_LEN);
	memcpy(c->page, c->magic, TW_CANARY_LEN);

	/* The address is printed for the test fixture to read (Task 7). It is
	 * concealment-relevant and P4 (§9) removes this line. P1 is not
	 * concealed, and a canary whose location the *test* cannot learn is a
	 * canary that cannot be tested. */
	pr_info("tripwire: canary planted at %px len %zu\n", c->page, c->len);
	return 0;
}

void tw_canary_exit(struct tw_canary *c)
{
	if (c->page) {
		free_page((unsigned long)c->page);
		c->page = NULL;
	}
}

enum tw_content tw_canary_match(const struct tw_canary *c,
				struct tw_canary_state *st,
				const void *buf, size_t len, bool readable)
{
	return tw_canary_scan_stream(c->magic, st, buf, len, readable);
}
```

- [ ] **Step 3: Build on the host, and confirm the marker is planted**

A canary that is planted but never read, or that the page allocator hands back, is a
canary that silently confirms nothing. The end-to-end proof is Task 6's positive case,
where the fixture copies the marker out and the sensor confirms it — there is no useful
way to test the plant before something reads it. What this step establishes is that the
module builds and the plant runs.

```bash
cd /path/to/wf-poc
make
sudo insmod tripwire_lkm.ko
sudo dmesg | grep 'canary planted'
sudo rmmod tripwire_lkm
```

Expected: the module builds, and dmesg shows
`tripwire: canary planted at <addr> len 4096`. Note the address — Task 6 Step 4 and
Task 7 both read it back out of dmesg.

- [ ] **Step 4: Commit**

```bash
git add tw_canary.h tw_canary.c
git commit -m "feat(canary): plant the §6 content marker in kernel memory

Random per load, so what its presence proves is that this host's RAM was
exported, not that some build of this module ran. The address is printed for
the test fixture; P4 (§9) removes that line."
```

---

### Task 3: Attribution — the four questions

**Files:**
- Create: `tw_attrib.h`, `tw_attrib.c`
- Modify: `Makefile` — add `tw_attrib.o` to `tripwire_lkm-y` (Step 3)

**Interfaces:**
- Consumes: `tw_policy.h` — `struct tw_attrib`, `enum tw_owner`, `enum tw_task`.
- Produces: `void tw_attrib_fill(struct tw_attrib *a, unsigned long ip)` — fills every
  field, setting `tgid_known = false` and `auid_set = false` where the answer is
  genuinely unknown. Tasks 4 and 6 call it from their hooks.

- [ ] **Step 1: Write `tw_attrib.h`**

```c
/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tw_attrib.h — §5, the kernel half. Collects the four answers into a
 * struct tw_attrib. Decides nothing; the decisions live in tw_policy.h.
 */
#ifndef TW_ATTRIB_H
#define TW_ATTRIB_H

#include "tw_policy.h"

/*
 * Fill every field of `a`. `ip` is the instruction pointer at the event, used
 * to answer "whose code ran".
 *
 * Fields the kernel cannot answer are marked unknown rather than left as
 * zero: tgid_known = false, auid_set = false. A zero tgid and an unknown tgid
 * are different facts and must not print the same.
 */
void tw_attrib_fill(struct tw_attrib *a, unsigned long ip);

/* One line for the record: owner, module, task, ids, namespaces. */
void tw_attrib_format(char *out, size_t outlen, const struct tw_attrib *a);

#endif /* TW_ATTRIB_H */
```

- [ ] **Step 2: Write `tw_attrib.c`**

```c
// SPDX-License-Identifier: GPL-2.0
/*
 * tw_attrib.c — §5: four questions, each answered or explicitly recorded as
 * unknown. Never guessed.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/audit.h>
#include <linux/uidgid.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/mnt_namespace.h>
#include <linux/ns_common.h>
#include <linux/ipc_namespace.h>
#include <net/net_namespace.h>
#include <linux/kallsyms.h>
#include <linux/string.h>

#include "tw_attrib.h"

/* Q1 — whose code ran.
 *
 * sprint_symbol() is the one owner lookup the kernel still exports. Verified
 * against the source in 5.15, 6.12 and 7.0: EXPORT_SYMBOL_GPL in all three,
 * and byte-identical output in all three --
 *     "<func>+<off>/<size>"                core-kernel code
 *     "<func>+<off>/<size> [<modname>]"    module code
 * so the trailing bracket is the whole answer. The same call also yields the
 * name of the function *inside* the module ("lime_write"). P1 discards it --
 * the record carries the module name only -- but it is recorded here for
 * P2/P3, when the record format is revisited: naming the module's own
 * function is stronger evidence than naming the module alone, and it costs
 * one more field.
 *
 * Why not __module_address(): it is in kallsyms on 7.0 but NOT in
 * Module.symvers, so it does not fail at runtime -- it fails at *load*, with
 * "Unknown symbol __module_address (err -2)", the exact failure LKRG hit.
 * Not one line of this file would run, so no fallback here could catch it.
 * Measured on the target, 2026-09-25.
 *
 * Context safety: the module lookup behind sprint_symbol() never sleeps. In
 * 7.0 it takes an RCU read lock (kernel/module/kallsyms.c,
 * module_address_lookup() -> guard(rcu)); in 5.15 the same function takes
 * preempt_disable(). A kprobe already runs with preemption disabled, so both
 * are legal. Only module_kallsyms_on_each_symbol() takes module_mutex, and
 * this path does not reach it.
 */
static void tw_attrib_owner(struct tw_attrib *a, unsigned long ip)
{
	char buf[KSYM_SYMBOL_LEN];
	size_t len;
	char *open;

	a->owner = TW_OWNER_UNKNOWN;
	if (!ip)
		return;

	sprint_symbol(buf, ip);
	len = strlen(buf);

	/* Unresolvable: sprint_symbol() writes the bare address, "0x...". */
	if (len < 2 || (buf[0] == '0' && buf[1] == 'x'))
		return;

	/* The module annotation is always the final thing written, so a
	 * string not ending in ']' resolved to the core kernel. */
	if (buf[len - 1] != ']') {
		a->owner = TW_OWNER_VMLINUX;
		return;
	}
	open = strrchr(buf, '[');
	if (!open) {
		a->owner = TW_OWNER_VMLINUX;
		return;
	}
	buf[len - 1] = '\0';

	if (strcmp(open + 1, THIS_MODULE->name) == 0) {
		a->owner = TW_OWNER_SELF;
	} else {
		a->owner = TW_OWNER_MODULE;
		strscpy(a->module, open + 1, sizeof(a->module));
	}
}

/* Q2 — which task, with the corrections §5 names. */
static void tw_attrib_task(struct tw_attrib *a)
{
	a->tgid = -1;
	a->tgid_ns = -1;
	a->tgid_known = false;
	a->start_boottime_ns = 0;
	strscpy(a->comm, current->comm, sizeof(a->comm));

	if (current->flags & PF_KTHREAD) {
		/* PF_KTHREAD alone means "no user task", but the flag is also
		 * set on workers that ARE acting for a task. Distinguish them,
		 * because "a worker acting for someone we cannot name" and "a
		 * kernel thread with no user behind it" are different records. */
#ifdef PF_USER_WORKER
		if (current->flags & PF_USER_WORKER) {
			a->task_kind = TW_TASK_USER_WORKER;
			return;   /* tgid stays unknown */
		}
#endif
#ifdef PF_IO_WORKER
		if (current->flags & PF_IO_WORKER) {
			/* io_uring: the actor is req->task. Reaching it needs the
			 * io_kiocb, which is not available at these hook points.
			 * Recorded as unknown rather than attributed to the
			 * worker — the baseline's bug, fixed by not repeating it. */
			a->task_kind = TW_TASK_IO_WORKER;
			return;
		}
#endif
		a->task_kind = TW_TASK_KTHREAD;
		return;
	}

	a->task_kind = TW_TASK_USER;
	a->tgid = task_tgid_nr(current);
	a->tgid_ns = task_tgid_nr_ns(current, task_active_pid_ns(current));
	a->tgid_known = true;
	/* PID-recycle guard (§5 complication 6): the id alone is ambiguous
	 * across time; the process start time disambiguates it. */
	a->start_boottime_ns = current->start_boottime;
}

/* Q3 — which login session. Survives su and sudo; unset for kernel work. */
static void tw_attrib_audit(struct tw_attrib *a)
{
	kuid_t auid = audit_get_loginuid(current);

	if (uid_valid(auid) && from_kuid(&init_user_ns, auid) != (u32)-1) {
		a->auid = from_kuid(&init_user_ns, auid);
		a->auid_set = true;
	} else {
		/* 4294967295 means unset. Recorded as unknown — never as 0, and
		 * never as a real id that was never there. This is the common
		 * case for kernel-initiated and systemd-initiated actions. */
		a->auid = 4294967295u;
		a->auid_set = false;
	}
	a->ses = audit_get_sessionid(current);
}

/* The mount namespace's inode number, read through the public ns_common.
 *
 * `struct mnt_namespace` is deliberately not visible to modules: its
 * definition is in fs/mount.h, which nothing outside the tree may include, and
 * linux/mnt_namespace.h carries only a forward declaration. But its FIRST
 * member is `struct ns_common ns` -- verified in 5.15, 6.12 and 7.0 -- and
 * ns_common.h is public, so the inode number is reachable through the public
 * struct by casting to it. Reading a later member would be undefined; reading
 * the first is exact.
 *
 * 7.0's to_ns_common() macro encodes the same layout assumption, but it
 * expands to _Generic(... &(__ns)->ns ...), which needs the complete type and
 * so is no more usable from a module than the field access it replaces.
 */
static u32 tw_mntns_inum(const struct mnt_namespace *mnt_ns)
{
	return ((const struct ns_common *)mnt_ns)->inum;
}

/* Q4 — which namespace. task_tgid_nr() gives a *global* pid, which is the
 * wrong identifier for an examiner inside a namespace, so record the
 * namespace inode numbers too: these are what the /proc/<pid>/ns entries report.
 *
 * pid, net and ipc need no special handling -- struct pid_namespace, struct
 * net and struct ipc_namespace are each defined in a public header, so
 * `.ns.inum` is a plain field read. Only the mount namespace is hidden; see
 * above.
 *
 * These four fields are diagnostic. No rule in tw_policy.h reads them, so a
 * layout change upstream degrades a recorded identifier, never a verdict.
 */
static void tw_attrib_namespaces(struct tw_attrib *a)
{
	struct pid_namespace *pidns = task_active_pid_ns(current);

	a->pidns_inum = pidns ? pidns->ns.inum : 0;

	if (!current->nsproxy)
		return;
	if (current->nsproxy->mnt_ns)
		a->mntns_inum = tw_mntns_inum(current->nsproxy->mnt_ns);
	if (current->nsproxy->net_ns)
		a->netns_inum = current->nsproxy->net_ns->ns.inum;
	if (current->nsproxy->ipc_ns)
		a->ipcns_inum = current->nsproxy->ipc_ns->ns.inum;
}

void tw_attrib_fill(struct tw_attrib *a, unsigned long ip)
{
	memset(a, 0, sizeof(*a));

	tw_attrib_owner(a, ip);
	/* No else-branch for a->module: the owner lookup writes it only when
	 * the owner IS a module, and the memset above has already emptied it
	 * otherwise. The invariant is documented on the field. */

	tw_attrib_task(a);
	tw_attrib_audit(a);
	tw_attrib_namespaces(a);
}

static const char *tw_owner_name(enum tw_owner o)
{
	switch (o) {
	case TW_OWNER_MODULE: return "module";
	case TW_OWNER_SELF:   return "self";
	case TW_OWNER_UNKNOWN:return "unknown";
	default:              return "vmlinux";
	}
}

static const char *tw_task_name(enum tw_task t)
{
	switch (t) {
	case TW_TASK_KTHREAD:     return "kthread";
	case TW_TASK_IO_WORKER:   return "io_worker";
	case TW_TASK_USER_WORKER: return "user_worker";
	default:                  return "user";
	}
}

void tw_attrib_format(char *out, size_t outlen, const struct tw_attrib *a)
{
	char owner[TW_MODULE_LEN + 16];
	char task[96];
	char auid[24];

	if (a->owner == TW_OWNER_MODULE)
		snprintf(owner, sizeof(owner), "module:%s", a->module);
	else
		snprintf(owner, sizeof(owner), "%s", tw_owner_name(a->owner));

	if (a->tgid_known)
		snprintf(task, sizeof(task), "%s:%d(%s) ns:%d",
			 tw_task_name(a->task_kind), a->tgid, a->comm, a->tgid_ns);
	else
		snprintf(task, sizeof(task), "%s:- (%s)",
			 tw_task_name(a->task_kind), a->comm);

	if (a->auid_set)
		snprintf(auid, sizeof(auid), "%u", a->auid);
	else
		snprintf(auid, sizeof(auid), "unset");

	snprintf(out, outlen,
		 "owner=%s task=%s auid=%s ses=%u ns=%u/%u/%u/%u",
		 owner, task, auid, a->ses,
		 a->pidns_inum, a->mntns_inum, a->netns_inum, a->ipcns_inum);
}
```

- [ ] **Step 3: Add the new object to the module in the Makefile**

kbuild compiles **only** the objects named in `<module>-y`. A source file that is
not listed is never compiled at all, so the next step's `make` would report success
without having looked at this file — the step would pass vacuously, which is worse
than failing. Task 2 needed the same wiring for the same reason.

```make
tripwire_lkm-y := tw_main.o tw_canary.o tw_attrib.o
```

- [ ] **Step 4: Check it compiles against the target kernel**

Everything above is version-sensitive, so this is the step that finds out. Run on the
EC2 host:

```bash
cd /path/to/wf-poc
make
```

Expected: `tripwire_lkm.ko` built. Likely failures and what they mean:

- `sprint_symbol` implicit declaration → `#include <linux/kallsyms.h>` is required
  and is already listed above; if this fires, the include list was truncated.
- `Unknown symbol <name> (err -2)` at **insmod**, before any of this file runs →
  a symbol this module *references* is unexported on this kernel. Check it
  against `Module.symvers`; see REQUIREMENTS.md § Portability, and prefer an
  exported symbol over a kprobe-resolved one whenever a choice exists.
- `current->start_boottime` missing → kernel older than 5.5; the host is below the
  kernel floor in Global Constraints.
- `audit_get_loginuid` undefined → `CONFIG_AUDIT` is off. Record it and fall back to
  `a->auid_set = false` unconditionally; do not synthesise a value.
- `PF_USER_WORKER` / `PF_IO_WORKER` undefined → correct, the `#ifdef`s handle it. The
  corresponding task kinds simply never appear on that kernel; record that as a
  coverage limitation.

- [ ] **Step 5: Commit**

```bash
git add tw_attrib.h tw_attrib.c Makefile
git commit -m "feat(attrib): four-question attribution (§5)

sprint_symbol answers whose code ran, which the baseline never asked.
PF_KTHREAD, PF_USER_WORKER and PF_IO_WORKER corrections stop a workqueue
export being attributed to kworker. auid/ses survive su and sudo; unset is
recorded as unknown, not as zero."
```

---

### Task 4: Split observation from policy in the existing hooks

The §4 restructuring. Same behaviour, different shape: `tw_classify()` stops deciding
and starts reporting.

**Files:**
- Modify: `tw_main.c` (renamed from `tripwire_lkm.c` in Step 1)

**Interfaces:**
- Consumes: `tw_policy.h`, `tw_attrib.h`, `tw_canary.h`.
- Produces: `tw_observe_open()`, `tw_context_add()`, `tw_record()`. Task 6 reuses
  `tw_record()`.

- [ ] **Step 1: Rename the file and commit the rename alone**

```bash
cd "/Users/junan/Library/Mobile Documents/com~apple~CloudDocs/SIT/Year-3/Tri1/forensics/assignment/wf-poc"
git mv tripwire_lkm.c tw_main.c
git commit -m "refactor: rename tripwire_lkm.c to tw_main.c

kbuild forbids a module sharing a name with one of its sources, and P1 makes
this a multi-file module. The module itself is still tripwire_lkm.ko."
```

Then update the two documents that name the old path:

```bash
grep -rn "tripwire_lkm\.c" docs/ *.md 2>/dev/null
```

Expected hits: `docs/superpowers/specs/2026-09-25-tripwire-lkm-design.md` (§2's
"prototype is `../../../tripwire_lkm.c`", and §4's "`tripwire_lkm.c:679`"), and
`docs/IMPLEMENTATION-BASELINE.md`, and `docs/README.md`'s table. Change each to
`tw_main.c` (the file), leaving `tripwire_lkm.ko` (the module) alone. Line numbers
shift after this task, so prefer "the `do_init_module` kprobe in `tw_main.c`" over a
line reference.

- [ ] **Step 2: Replace the scoring half of the baseline**

Delete `tw_score()` and the two alerting blocks inside `tw_classify()` — the `/proc/net/`
one and the meta-sweep one. Replace with a context accumulator that records and never
alerts. `tw_classify()` becomes `tw_observe_open()` and returns through a parameter.

```c
/* ------------------------------------------------------------------ */
/* §6 signal 3 — context. The inherited 2-of-3 measures, demoted.      */
/*                                                                     */
/* This function used to raise the acquisition alert. It no longer     */
/* can: it accumulates, and the classifier in tw_policy.h decides.     */
/* ------------------------------------------------------------------ */

static void tw_context_add(pid_t tgid, u8 ns_bit, unsigned int meta, u8 netmask)
{
	unsigned long now = jiffies, flags;
	struct actor *a = &actors[(u32)tgid % ACTOR_SLOTS];

	spin_lock_irqsave(&actors_lock, flags);
	if (a->pid != tgid || time_after(now, a->start + WINDOW)) {
		a->pid = tgid;
		a->start = now;
		a->meta = 0;
		a->netmask = 0;
		a->ns = 0;
		a->alerted = 0;
	}
	a->meta = meta;
	a->netmask = netmask;
	a->ns = tw_context_bits(a->meta, a->netmask) | (ns_bit & ~(TW_NS_PROC | TW_NS_NET));
	a->alerted = 0;   /* §6: context never alerts, so nothing to suppress */
	spin_unlock_irqrestore(&actors_lock, flags);
}

static void tw_context_read(pid_t tgid, u8 *bits, u32 *hits)
{
	unsigned long flags;
	struct actor *a = &actors[(u32)tgid % ACTOR_SLOTS];

	spin_lock_irqsave(&actors_lock, flags);
	*bits = a->ns;
	*hits = a->meta;
	spin_unlock_irqrestore(&actors_lock, flags);
}
```

- [ ] **Step 3: Turn `tw_classify()` into `tw_observe_open()`**

```c
/*
 * §4 rule 3 — observe, do not decide.
 *
 * The baseline's tw_classify() fused observation, policy and response. It now
 * reports what it saw into `s` and returns only the one thing a caller cannot
 * derive from signals: whether this open must be stopped before it happens
 * (§4 rule 4's first documented exception). The decision that produced it
 * lives in tw_policy_deny_open().
 */
static bool tw_observe_open(const char *path, u64 open_flags,
			    struct tw_signals *s)
{
	enum tw_open_class cls;
	pid_t me = task_tgid_nr(current);
	u8 bits = 0;
	u32 hits = 0;

	memset(s, 0, sizeof(*s));

	if ((open_flags & O_ACCMODE) == O_WRONLY)
		return false;			/* writes are not acquisition */

	cls = tw_path_class(path, (s32)me);

	switch (cls) {
	case TW_OPEN_MEM_DEV:
		s->context_ns_bits |= TW_NS_MEM;
		break;
	case TW_OPEN_PROC_META:
		tw_context_add(me, 0, tw_meta_inc(me), 0);
		break;
	case TW_OPEN_PROC_NET:
		tw_context_add(me, 0, 0, tw_netmask_inc(me, path));
		break;
	case TW_OPEN_OTHER:
	default:
		return false;
	}

	tw_context_read(me, &bits, &hits);
	s->context_ns_bits |= bits;
	s->context_hits = hits;

	/* The one response P1 keeps, unchanged from v0.4. Whether it survives
	 * is Open item 6; it is not P1's to decide. */
	if (cls == TW_OPEN_MEM_DEV && tw_policy_deny_open(cls, poison, false))
		return true;

	if (cls == TW_OPEN_MEM_DEV && poison)
		poison_mark_pending(me);   /* existing behaviour, untouched */

	s->boundary = false;   /* an open is not an export primitive */
	return false;
}
```

Add the two tiny counters the switch needs, next to `tw_context_add()`:

```c
/* Per-actor counters the observation layer needs but does not interpret.
 * Bumping and reading them is bookkeeping; tw_context_bits() in tw_policy.h
 * is what gives them meaning. */
static unsigned int tw_meta_inc(pid_t tgid)
{
	unsigned long flags;
	struct actor *a = &actors[(u32)tgid % ACTOR_SLOTS];
	unsigned int v;

	spin_lock_irqsave(&actors_lock, flags);
	v = ++a->meta;
	spin_unlock_irqrestore(&actors_lock, flags);
	return v;
}

static u8 tw_netmask_inc(pid_t tgid, const char *path)
{
	unsigned long flags;
	struct actor *a = &actors[(u32)tgid % ACTOR_SLOTS];
	u8 bit = 0, v;

	if (!strncmp(path, "/proc/net/", 10))
		bit = tw_net_table_bit(path + 10);
	spin_lock_irqsave(&actors_lock, flags);
	a->netmask |= bit;
	v = a->netmask;
	spin_unlock_irqrestore(&actors_lock, flags);
	return v;
}
```

- [ ] **Step 4: Add `tw_record()` and wire the open hook through the layers**

```c
/* §10's record shape, written to dmesg for P1. P5 replaces this sink with the
 * in-memory ring buffer and the authenticated status channel; the fields do
 * not change when it does. */
static void tw_record(const char *where, const struct tw_attrib *a,
		      const struct tw_signals *s, const struct tw_decision *d)
{
	char attrib[256];
	static const char * const kind[] = { "attempt", "success", "inferred" };
	static const char * const content[] = { "absent", "present", "unreadable" };

	tw_attrib_format(attrib, sizeof(attrib), a);

	pr_warn("tripwire: %s [%s] confirmed=%d kind=%s sig=0x%02x "
		"content=%s boundary=%d ctx=%u(0x%x) %s\n",
		where, d->kind < 3 ? kind[d->kind] : "?", d->confirmed,
		d->kind < 3 ? kind[d->kind] : "?", d->fired,
		content[s->content <= TW_CONTENT_UNREADABLE ? s->content : 0],
		s->boundary, s->context_hits, s->context_ns_bits, attrib);
}
```

Then in `tw_pre_open()`, after the path is copied:

```c
	struct tw_signals s;
	struct tw_attrib a;
	struct tw_decision d;
	bool deny;

	tw_attrib_fill(&a, regs->ip);                 /* §5 */
	deny = tw_observe_open(path, flags, &s);      /* observe only — §4 rule 3 */
	d = tw_policy_decide(&a, &s);                 /* the only place policy lives */

	/* Record every open this layer classifies. Rate-limited by tw_rs so a
	 * /proc sweep cannot flood dmesg — event loss is itself reportable
	 * (§13) and this is P1's known source of it. */
	if (s.context_ns_bits || d.fired)
		tw_record("open", &a, &s, &d);

	if (deny) {
		regs->ip = (unsigned long)deny_open_ret;
		return 1;
	}
	return 0;
```

- [ ] **Step 5: Build and smoke-test on the host**

```bash
cd /path/to/wf-poc
make && sudo insmod tripwire_lkm.ko poison=1
sudo dmesg -C
cat /proc/kcore | head -c 1000000 > /dev/null
sudo dmesg | grep tripwire
sudo rmmod tripwire_lkm
```

Expected: a `tripwire: open [...] confirmed=0 kind=attempt ... owner=vmlinux`
record for `/proc/kcore`, and **no** `ACQUISITION-LIKE ACTIVITY` line — that message
no longer exists anywhere in the source.

```bash
grep -c "ACQUISITION-LIKE" tw_main.c
```

Expected: `0`.

- [ ] **Step 6: Verify the poison path is unregressed**

The constraint is that v0.4's response is untouched, so prove it.

```bash
sudo insmod tripwire_lkm.ko poison=1
sudo dmesg -C
sudo head -c 200000 /proc/kcore > /tmp/kcore-copy 2>/dev/null
sudo dmesg | grep -c "poisoning reads on fd"
sudo rmmod tripwire_lkm
```

Expected: at least `1`. The read returned real bytes for the first `keep_bytes` and
zeros after — same as v0.4.

- [ ] **Step 7: Commit**

```bash
git add tw_main.c
git commit -m "refactor(main): the hook layer observes, the classifier decides (§4)

tw_classify() becomes tw_observe_open() and reports into tw_signals. The
inherited 2-of-3 rule stops alerting and becomes context. Policy_deny_open()
carries the one response P1 keeps, so detect-only is a value the tests can
set rather than an if a hook remembers to check."
```

---

### Task 5: The fixture collector — ground truth

`REQUIREMENTS.md` requires a controlled collector that bypasses every watched
interface, and the spec makes it the primary fixture with LiME only as external
confirmation. This is its smallest useful version.

**Files:**
- Create: `tools/tw_fixture.c`
- Create: `tools/Makefile`

**Interfaces:**
- Consumes: nothing from the sensor. That independence is the point.
- Produces: `tw_fixture.ko` with parameters `mode` (0 = canary from `ptr`,
  1 = noise, 2 = canary from `ptr` via workqueue), `ptr` (hex kernel VA),
  `len` (default 4096), `chunk` (0 = one write), `file`, `delay_s`.

- [ ] **Step 1: Write the fixture**

```c
// SPDX-License-Identifier: GPL-2.0
/*
 * tw_fixture.c — a controlled memory collector, for ground truth.
 *
 * REQUIREMENTS.md demands "a controlled collector that bypasses every watched
 * interface". This is it: it copies bytes out of kernel memory and exports
 * them with __kernel_write, with no userspace read of /dev/mem, /proc/kcore or
 * any other watched path. It does not know the sensor exists.
 *
 * Parameters:
 *   mode=0  canary  copy `len` bytes from kernel address `ptr`, export them
 *   mode=1  noise   export a buffer of unrelated bytes (negative control)
 *   mode=2  canary  as mode 0, but from a workqueue (delayed / kworker)
 *   ptr=<hex>       kernel virtual address to copy from
 *   len=<bytes>     how many bytes to export (default 4096)
 *   chunk=<bytes>   split into writes of this size (0 = one write)
 *   delay_s=<sec>   if non-zero, schedule instead of running in init
 *   file=<path>     export destination (default /tmp/tw-out.bin)
 *
 * The 2x2 this gives the test suite:
 *                    delay_s=0 (insmod's task)   delay_s=5 (kworker)
 *   mode=0 canary    positive, init-time         positive, delayed
 *   mode=1 noise     negative, boundary only     negative, boundary + kworker
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/workqueue.h>
#include <linux/string.h>
#include <linux/delay.h>

static int  mode = 0;
static unsigned long ptr;
static unsigned int len = 4096;
static unsigned int chunk;
static unsigned int delay_s;
static char *file = "/tmp/tw-out.bin";

module_param(mode, int, 0444);
module_param(ptr, ulong, 0444);
module_param(len, uint, 0444);
module_param(chunk, uint, 0444);
module_param(delay_s, uint, 0444);
module_param(file, charp, 0444);

static struct work_struct tw_work;
static struct delayed_work tw_dwork;
static u8 *tw_buf;

/* Export the buffer, in one write or in `chunk`-sized pieces. */
static int tw_export(void)
{
	struct file *f;
	loff_t pos = 0;
	ssize_t n;
	unsigned int off = 0;

	f = filp_open(file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(f)) {
		pr_err("tw_fixture: cannot open %s (%ld)\n", file, PTR_ERR(f));
		return PTR_ERR(f);
	}

	if (!chunk) {
		n = __kernel_write(f, tw_buf, len, &pos);
		pr_info("tw_fixture: exported %u bytes in one write (%zd)\n", len, n);
	} else {
		while (off < len) {
			unsigned int c = min(chunk, len - off);

			n = __kernel_write(f, tw_buf + off, c, &pos);
			if (n < 0)
				break;
			off += c;
		}
		pr_info("tw_fixture: exported %u bytes in %u-byte chunks\n",
			len, chunk);
	}

	filp_close(f, NULL);
	return 0;
}

static void tw_fill_buffer(void)
{
	if (!tw_buf)
		return;

	if (mode == 1) {
		/* Negative control: an export through the very same primitive,
		 * carrying bytes that are not host memory. If the sensor
		 * confirms this, it is confirming on the primitive rather than
		 * on the content, which §6 forbids. */
		get_random_bytes(tw_buf, len);
		return;
	}

	/* Copy out of kernel memory. copy_from_kernel_nofault, not memcpy: a
	 * bad pointer must fail loudly here rather than oops the host. */
	if (!ptr) {
		pr_err("tw_fixture: mode=%d needs ptr=<kernel VA>\n", mode);
		memset(tw_buf, 0, len);
		return;
	}
	if (copy_from_kernel_nofault(tw_buf, (const void *)ptr, len)) {
		pr_err("tw_fixture: cannot read %u bytes from %px\n", len, (void *)ptr);
		memset(tw_buf, 0, len);
		return;
	}
	pr_info("tw_fixture: copied %u bytes from %px\n", len, (void *)ptr);
}

static void tw_work_fn(struct work_struct *w)
{
	pr_info("tw_fixture: exporting from %s context (comm=%s)\n",
		in_interrupt() ? "interrupt" : "process", current->comm);
	tw_fill_buffer();
	tw_export();
}

static int __init tw_fixture_init(void)
{
	tw_buf = kzalloc(len, GFP_KERNEL);
	if (!tw_buf)
		return -ENOMEM;

	pr_info("tw_fixture: loaded (mode=%d ptr=%px len=%u chunk=%u delay_s=%u)\n",
		mode, (void *)ptr, len, chunk, delay_s);

	if (delay_s) {
		INIT_DELAYED_WORK(&tw_dwork, tw_work_fn);
		schedule_delayed_work(&tw_dwork, delay_s * HZ);
		pr_info("tw_fixture: capture scheduled in %u s (workqueue)\n", delay_s);
		return 0;
	}

	tw_fill_buffer();
	tw_export();
	return 0;
}

static void __exit tw_fixture_exit(void)
{
	if (delay_s) {
		cancel_delayed_work_sync(&tw_dwork);
	}
	kfree(tw_buf);
	pr_info("tw_fixture: unloaded\n");
}

module_init(tw_fixture_init);
module_exit(tw_fixture_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Controlled memory collector for tripwire ground truth");
MODULE_VERSION("0.1");
```

`INIT_WORK` for `tw_work` is unused — delete the declaration if the compiler warns.

- [ ] **Step 2: Write `tools/Makefile`**

```make
obj-m := tw_fixture.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

.PHONY: all clean

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
```

- [ ] **Step 3: Prove the fixture exports without the sensor loaded**

Ground truth must be established independently of the alert, so this runs with nothing
watching.

```bash
cd /path/to/wf-poc/tools
make
sudo insmod tw_fixture.ko mode=1 len=65536 delay_s=0
ls -l /tmp/tw-out.bin
sudo rmmod tw_fixture
```

Expected: `/tmp/tw-out.bin` is 65536 bytes. Nothing else needs to be true — the fixture
exports whether or not anything detects it, which is what makes it usable as ground
truth.

- [ ] **Step 4: Commit**

```bash
git add tools/
git commit -m "feat(fixture): controlled collector for ground truth

Exports kernel memory through __kernel_write with no watched userspace path
involved, in one write or in chunk-sized pieces, from init or from a
workqueue. mode=1 is the negative control that should never confirm."
```

---

### Task 6: The export-boundary observation hook

P1's one new probe: `__kernel_write`, read-only, detect-only.

**Files:**
- Modify: `tw_main.c`
- Modify: `Makefile` (no change expected — `tw_main.o` already lists)

**Interfaces:**
- Consumes: `tw_attrib_fill()` (Task 3), `tw_canary_match()` (Task 2),
  `tw_policy_decide()`, `tw_record()` (Task 4).
- Produces: `tw_pre_kernel_write()` and its kprobe registration in `tw_init()`.

- [ ] **Step 1: Add the per-CPU scan state**

```c
/* ------------------------------------------------------------------ */
/* §7, observation half — the export boundary                          */
/*                                                                     */
/* __kernel_write is the inner function: kernel_write() calls it, so    */
/* hooking the wrapper would be bypassable by calling the inner one     */
/* directly. LiME's write_vaddr_disk() reaches exactly this.            */
/*                                                                     */
/* kprobes resolve symbols from kallsyms, not from the export table, so */
/* an unexported inner function is still hookable.                      */
/*                                                                     */
/* Detect-only in P1: this hook records and never rewrites. The entry   */
/* rewrite is P2.                                                       */
/* ------------------------------------------------------------------ */

static DEFINE_PER_CPU(struct tw_canary_state, tw_canary_st);
```

- [ ] **Step 2: Write the hook**

```c
/* ssize_t __kernel_write(struct file *file, const void *buf, size_t count,
 *                        loff_t *pos)  -- rdi, rsi, rdx, rcx on x86_64. */
static int tw_pre_kernel_write(struct kprobe *p, struct pt_regs *regs)
{
	const void *buf = (const void *)regs->si;
	size_t count = (size_t)regs->dx;
	struct tw_canary_state *st;
	struct tw_signals s;
	struct tw_attrib a;
	struct tw_decision d;
	u8 stack[TW_SCAN_CHUNK];
	size_t off = 0;
	bool scan = false;

	tw_attrib_fill(&a, regs->ip);

	/* §4 rule 3 and the hot-path budget in one line. __kernel_write is
	 * every kernel log line and every filesystem metadata update, so the
	 * expensive part must not run for ordinary kernel traffic. Boundary is
	 * the gate; content is the confirmer. */
	if (a.owner != TW_OWNER_VMLINUX)
		scan = true;

	memset(&s, 0, sizeof(s));
	s.boundary = scan;             /* an export primitive, entered */
	s.buffer_is_memory = false;    /* P2's region test fills this */

	if (scan && count) {
		st = this_cpu_ptr(&tw_canary_st);

		/* Read the collector's buffer in stack-sized pieces. A chunk
		 * that cannot be read is UNREADABLE, which is recorded as
		 * itself — never folded into "no canary" (§13). */
		while (off < count) {
			size_t c = min((size_t)TW_SCAN_CHUNK, count - off);
			bool ok = !copy_from_kernel_nofault(stack, (const u8 *)buf + off, c);

			s.content = tw_canary_match(&tw_canary, st, stack, c, ok);
			if (s.content != TW_CONTENT_ABSENT)
				break;
			off += c;
		}
	}

	d = tw_policy_decide(&a, &s);

	/* Record only what the policy layer had an opinion about, so ordinary
	 * kernel traffic does not print. */
	if (s.boundary || d.confirmed)
		tw_record("__kernel_write", &a, &s, &d);

	/* Detect-only: no rewrite. P2 adds it behind d.confirmed. */
	return 0;
}

static struct kprobe tw_kp_kernel_write = {
	.symbol_name = "__kernel_write",
	.pre_handler = tw_pre_kernel_write,
};
```

with, near the top of `tw_main.c`:

```c
#define TW_SCAN_CHUNK 256
static struct tw_canary tw_canary;
static bool tw_canary_ok;
static bool tw_kwrite_armed;
```

- [ ] **Step 3: Arm it in `tw_init()`, independently**

```c
	/* §4 rule 2: every probe attaches independently and reports its own
	 * failure. This one failing must not take the sensor down, and must be
	 * recorded — a concealed sensor that failed to attach is otherwise
	 * indistinguishable from a clean host (§13). */
	if (tw_canary_ok) {
		ret = register_kprobe(&tw_kp_kernel_write);
		if (ret) {
			pr_warn("tripwire: __kernel_write unprobeable (%d) -- "
				"export-boundary detection DISABLED\n", ret);
		} else {
			tw_kwrite_armed = true;
			pr_info("tripwire: export-boundary hook armed on __kernel_write\n");
		}
	} else {
		pr_warn("tripwire: no canary -- export-boundary detection DISABLED "
			"(content is the only confirming signal)\n");
	}
```

and, before it:

```c
	if (tw_canary_init(&tw_canary) == 0)
		tw_canary_ok = true;
	else
		pr_warn("tripwire: cannot plant canary\n");
```

In `tw_exit()`, unregister in the reverse order and release the canary:

```c
	if (tw_kwrite_armed)
		unregister_kprobe(&tw_kp_kernel_write);
	if (tw_canary_ok)
		tw_canary_exit(&tw_canary);
```

- [ ] **Step 4: Run the positive case on the host**

```bash
cd /path/to/wf-poc
make && sudo insmod tripwire_lkm.ko
sudo dmesg -C
CANARY=$(sudo dmesg | grep -o 'canary planted at [0-9a-f]*' | awk '{print $4}')
echo "canary at $CANARY"
sudo dmesg -C
sudo insmod tools/tw_fixture.ko mode=0 ptr=0x$CANARY len=4096 delay_s=0
sudo dmesg | grep tripwire
sudo rmmod tw_fixture
sudo rmmod tripwire_lkm
```

Expected, in the sensor's output:

```
tripwire: __kernel_write [success] confirmed=1 kind=success sig=0x03
          content=present boundary=1 ctx=... owner=module:tw_fixture
          task=user:NNNN(insmod) ns:... auid=... ses=... ns=...
```

All three of these must hold, and each is a design claim rather than a detail:

- `confirmed=1` — this is `REQUIREMENTS.md`'s unmet requirement, demonstrated.
- `owner=module:tw_fixture` — §5 question 1, which the baseline could not answer.
- `sig=0x03` — content and boundary both fired.

If `owner=vmlinux` instead: `sprint_symbol()` did not resolve the fixture during
its own `init_module`. That is Review Focus item 4. Confirm by re-running with
`delay_s=5`, where the address is certainly resolvable, and record the init-time
result as a **limitation with a reason** — not as a clean miss, and not as vmlinux.

- [ ] **Step 5: Run the negative case**

```bash
sudo insmod tripwire_lkm.ko
sudo dmesg -C
sudo insmod tools/tw_fixture.ko mode=1 len=65536 delay_s=0
sudo dmesg | grep tripwire
sudo rmmod tw_fixture; sudo rmmod tripwire_lkm
```

Expected: exactly one `__kernel_write` record, with `confirmed=0 kind=attempt
content=absent boundary=1`. **If this confirms, stop and fix the classifier** — it is
confirming on the primitive rather than the content, which is the rule §6 exists to
state.

- [ ] **Step 6: Commit**

```bash
git add tw_main.c
git commit -m "feat(hook): observe the export boundary at __kernel_write (§7, detect-only)

The inner function, not the wrapper: kernel_write() calls it, so hooking the
wrapper is bypassable. Boundary gates the expensive content scan, so ordinary
kernel traffic — every log line, every metadata update — exits in a few ns."
```

---

### Task 7: The host case matrix

**Files:**
- Create: `tests/host/run.sh`

**Interfaces:**
- Consumes: `tripwire_lkm.ko`, `tools/tw_fixture.ko`.
- Produces: a pass/fail summary, exit code 0 only if every case passed. This is the
  artifact P6's evaluation harness grows out of.

- [ ] **Step 1: Write the harness**

```bash
#!/usr/bin/env bash
# tests/host/run.sh — the P1 case matrix.
#
# Every case states what it expects BEFORE it looks, and asserts against the
# sensor's own record. Ground truth is the fixture's behaviour, never the
# alert: a case that expects no alert passes because the export happened, not
# because nothing ran.
#
# Run as root on the target host. Records `uname -r` in the summary, because
# every result in this project is kernel-specific.
set -u

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PASS=0; FAIL=0

say()  { printf '\n=== %s\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '  ok   - %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL - %s\n' "$*"; }

cleanup() {
	sudo rmmod tw_fixture 2>/dev/null
	sudo rmmod tripwire_lkm 2>/dev/null
}
trap cleanup EXIT

# Assert that the tripwire records exactly N blocks in which $2 appears.
expect_count() {
	local n="$1" pat="$2" desc="$3" got

	got=$(sudo dmesg | grep -c "tripwire:.*$pat")
	if [ "$got" -eq "$n" ]; then
		ok "$desc (found $got)"
	else
		bad "$desc (expected $n, found $got)"
		sudo dmesg | grep tripwire | tail -5 | sed 's/^/       /'
	fi
}

expect_absent() {
	local pat="$1" desc="$2"

	if sudo dmesg | grep -q "tripwire:.*$pat"; then
		bad "$desc"
		sudo dmesg | grep tripwire | tail -5 | sed 's/^/       /'
	else
		ok "$desc"
	fi
}

canary_addr() {
	sudo dmesg | grep -o 'canary planted at [0-9a-f]*' | tail -1 | awk '{print $4}'
}

printf 'tripwire P1 case matrix\nkernel: %s\nfixture: %s\n' \
	"$(uname -r)" "$(uname -v)"

# ---------------------------------------------------------------- C1
say "C1  init-time module capture — the requirement this stage exists for"
cleanup; sudo dmesg -C
sudo insmod "$ROOT/tripwire_lkm.ko" || { bad "sensor load"; exit 1; }
sudo dmesg -C
CANARY=$(canary_addr)
if [ -z "$CANARY" ]; then
	bad "no canary address in dmesg — cannot run the positive cases"
else
	sudo insmod "$ROOT/tools/tw_fixture.ko" mode=0 ptr="0x$CANARY" len=4096 delay_s=0
	expect_count 1 "confirmed=1" "a module exporting host memory is confirmed"
	expect_count 1 "owner=module:tw_fixture" "attributed to the exporting module"
	expect_count 1 "content=present" "the content signal fired"
	sudo rmmod tw_fixture
fi

# ---------------------------------------------------------------- C2
say "C2  delayed capture from a workqueue — attribution must not name the worker"
sudo dmesg -C
sudo insmod "$ROOT/tools/tw_fixture.ko" mode=0 ptr="0x$CANARY" len=4096 delay_s=5
sleep 8
expect_count 1 "confirmed=1" "delayed capture is confirmed"
expect_count 1 "task=kthread" "the worker is recorded, not blamed"
expect_count 1 "auid=unset" "an unset auid is unknown, not zero"
expect_absent   "task=user:.*kworker" "kworker is never presented as the actor"
sudo rmmod tw_fixture

# ---------------------------------------------------------------- C3
say "C3  negative — an export of non-memory through the same primitive"
sudo dmesg -C
sudo insmod "$ROOT/tools/tw_fixture.ko" mode=1 len=65536 delay_s=0
expect_count 1 "kind=attempt" "the boundary is recorded as an attempt"
expect_count 1 "content=absent" "and is positively recorded as content-free"
expect_absent  "confirmed=1" "an export of non-memory is never confirmed"
sudo rmmod tw_fixture

# ---------------------------------------------------------------- C4
say "C4  negative — ordinary kernel and userspace activity"
sudo dmesg -C
for i in $(seq 1 200); do logger -t twtest "ordinary line $i"; done
dd if=/dev/zero of=/tmp/tw-bulk bs=1M count=10 status=none
sync; lsmod > /dev/null; cat /proc/meminfo > /dev/null
expect_absent "confirmed=1" "ordinary activity never confirms"
expect_count  0 "boundary=1" "ordinary kernel writes do not even reach the hook"
rm -f /tmp/tw-bulk

# ---------------------------------------------------------------- C5
say "C5  userspace acquisition — context only, never a confirmation"
sudo dmesg -C
head -c 1000000 /proc/kcore > /dev/null 2>&1
expect_absent "confirmed=1" "a userspace /proc/kcore read is not a kernel export"
expect_count  1 "owner=vmlinux" "attributed to the syscall path, as it should be"

# ---------------------------------------------------------------- C6
say "C6  chunked export — the canary split across many small writes"
sudo dmesg -C
sudo insmod "$ROOT/tools/tw_fixture.ko" mode=0 ptr="0x$CANARY" len=4096 \
	chunk=16 delay_s=0
expect_count 1 "confirmed=1" "a canary split across 16-byte writes is still found"
sudo rmmod tw_fixture

# ---------------------------------------------------------------- C7
say "C7  negative — a failed module load"
sudo dmesg -C
sudo insmod /tmp/does-not-exist.ko 2>/dev/null
expect_absent "confirmed=1" "a failed load is not an acquisition"

# ---------------------------------------------------------------- C8
say "C8  self-check — the sensor never records itself"
sudo dmesg -C
sudo rmmod tripwire_lkm
expect_absent "owner=self" "the sensor's own activity never reaches a record"

# ----------------------------------------------------------------
cleanup
say "summary  kernel $(uname -r)"
printf '  passed %d, failed %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
```

- [ ] **Step 2: Run the matrix**

```bash
cd /path/to/wf-poc
chmod +x tests/host/run.sh
sudo tests/host/run.sh
```

Expected, with C1 and C2 the ones that matter:

- **C1, C2**: pass. These are `REQUIREMENTS.md`'s unmet requirement met.
- **C3**: pass. `confirmed=0` while `boundary=1` is the rule §6 exists to state.
- **C6**: pass. If it fails, the streaming matcher is broken, and the failure is
  exactly the false negative Review Focus item 1 names.
- **C4**: `boundary=1` absent. If ordinary `logger` traffic trips the hook, the
  `owner != TW_OWNER_VMLINUX` gate in Task 6 Step 2 is not doing its job.
- **C8**: pass. If `owner=self` appears, `THIS_MODULE` comparison is failing and the
  sensor is recording itself on every write.

Record the full output verbatim in `docs/`. A case matrix that is not retained is not
evidence.

- [ ] **Step 3: Commit**

```bash
git add tests/host/run.sh
git commit -m "test(host): P1 case matrix — 8 cases, ground truth independent of the alert

C1/C2 are the requirement this stage exists for: a module exporting host
memory is confirmed and attributed. C3 is the negative that keeps the
confirmation rule honest — same primitive, non-memory content, no confirm."
```

---

### Task 8: Documentation reconciliation

The standing instruction is that the docs move with the work. Four files go stale the
moment P1 lands.

**Files:**
- Modify: `docs/REQUIREMENTS.md`
- Modify: `docs/DESIGN-NOTES.md`
- Modify: `docs/IMPLEMENTATION-BASELINE.md`
- Modify: `docs/README.md`

**Interfaces:**
- Consumes: the P1 test output from Task 7.
- Produces: nothing programmatic.

- [ ] **Step 1: Update the coverage table in `REQUIREMENTS.md`**

The kernel-export row changes from `detect + poison` to distinguish the two halves,
because P1 ships detection and not the response:

```
| module to `__kernel_write` (also reached by `kernel_write`) | kernel export | **detect: implemented, P1**; poison: P2 |
| module to `kernel_sendmsg` | kernel export | detect + poison, P2. Audit on 7.0.0-1012-aws confirmed `kernel_sendmsg_locked` does **not exist** — hook the wrapper. |
```

- [ ] **Step 2: Update the status paragraph, with the experiment's numbers**

Replace "**Current status: unmet**" with the measured state — not with an assertion.
The paragraph must say: detection of `__kernel_write` export exists and was exercised
by the P1 matrix on kernel `<uname -r>` on `<date>`; poisoning on that route does not
exist yet; and the eBPF route (§8) is still uncovered, so the requirement is
**partially** met and the unmet part is named.

Do not write "met". Half the covered surface has a response and one major route has
nothing.

- [ ] **Step 3: Add the P1 record to `DESIGN-NOTES.md`**

A new section, in the same shape as the eight existing ones: what shipped, what the
host said, what surprised us. The surprises worth recording, because each is a design
input rather than a bug:

- Whether `sprint_symbol()` resolves a module during its own `init_module` (Review
  Focus item 4) — either answer changes §5's complication 3.
- The measured cost of the `__kernel_write` hook, since §7 flags hot-path cost as
  unmeasured and it is on the path of every kernel log line.

- [ ] **Step 4: Fix the baseline document's file references**

`docs/IMPLEMENTATION-BASELINE.md` describes `tripwire_lkm.c` v0.4. It is a record of
what v0.4 does, so it stays accurate as history — but it must say so, and name where
v0.4's source went.

```
`tripwire_lkm.c` v0.4 is now `tw_main.c`, changed by P1. This document describes the
source as it stood before P1; where it and the current file disagree, this document is
history and the file is current.
```

- [ ] **Step 5: Update `docs/README.md`**

Add the plan and the test output to the "Read these (current)" table, and note P1's
status in the kernel-module row.

- [ ] **Step 6: Commit**

```bash
git add docs/
git commit -m "docs: record P1's results and reconcile the file rename

REQUIREMENTS.md moves from 'unmet' to partially met with the specific remaining
gap named — the response is P2 and the eBPF route is P3. The baseline document
is labelled history, because it now describes a file that no longer exists."
```

---

## Self-Review

**1. Spec coverage.**

| Spec section | Where it lands |
|---|---|
| §4 rule 1 (tracepoints first) | Global Constraints — deliberately deferred, with the reason stated |
| §4 rule 2 (independent attach) | Task 6 Step 3 |
| §4 rule 3 (observe, never decide) | Task 1 (`tw_policy.h` is the only policy), Task 4 Step 3 |
| §4 rule 4 (success at return) | Task 4 keeps the open exception; Task 6 adds no entry decision |
| §4 rule 5 (export boundary) | Task 6 |
| §4 "confirmed" definition | Task 1 Step 6, the comment block above `tw_policy_decide()` |
| §5 Q1–Q4 | Task 3, tests in Task 6 Step 4 |
| §5 complications 2, 4, 6, 7 | Task 3 (`start_boottime_ns`, `tgid_known`, `tgid_ns`) |
| §5 complications 1, 5 | **Not in P1.** Session grouping is P5 (it is a sink feature); the per-CPU recursion guard needs a sink that recurses, which P5 introduces |
| §6 signal 1 (canary) | Task 2, Task 6 |
| §6 signal 2 (boundary) | Task 6 — with signal 2's third conjunct **explicitly left to P2**, stated in the code and tested in Task 1 |
| §6 signal 3 (context, demoted) | Task 4 Step 2 |
| §6 "signals accumulate" | Task 1, `test_weak_signals_do_not_add_up` |
| §6 kind separation | Task 1, `enum tw_kind` |
| §7 (export boundary) | Task 6, **observation only**; rewrites are P2 |
| §13 degradation | Task 1 (`TW_CONTENT_UNREADABLE` and its tri-state test), Task 6 Step 3 (`UNREADABLE` at the hook) |
| §15 P1 scope | This plan |

**Gaps, stated rather than implied covered:** §5's session grouping and recursion
guard, §7's rewrites and the `kernel_sendmsg` hook, §8 entirely, §9 entirely,
§10 entirely, §11 entirely. All are assigned to P2–P6 by §15.

**2. Placeholder scan.** No `TBD`, no "add error handling", no "similar to Task N".
Every code step carries the code. The one deliberately open item is Review Focus item
4 (does `sprint_symbol` resolve a module during its own init) — that is an
experiment whose answer Task 6 Step 4 records, not a placeholder in the plan.

**3. Type consistency.** Checked across tasks: `struct tw_attrib`, `struct tw_signals`,
`struct tw_decision`, `struct tw_canary`, `struct tw_canary_state`, `enum tw_owner`,
`enum tw_task`, `enum tw_kind`, `enum tw_content`, `enum tw_open_class`, `TW_NS_*`,
`TW_SIG_*`, `TW_CANARY_LEN`, `TW_SCAN_CHUNK`, and the functions `tw_path_class`,
`tw_net_table_bit`, `tw_is_meta`, `tw_popcount8`, `tw_context_bits`,
`tw_canary_scan_stream`, `tw_canary_state_init`, `tw_canary_match`, `tw_canary_init`,
`tw_canary_exit`, `tw_attrib_fill`, `tw_attrib_format`, `tw_policy_decide`,
`tw_policy_deny_open`, `tw_observe_open`, `tw_context_add`, `tw_context_read`,
`tw_meta_inc`, `tw_netmask_inc`, `tw_record` — each defined in exactly one task and
used with the same signature where later tasks consume it. `s32` replaces `pid_t`
throughout the policy header so it compiles in user space, and every kernel-side call
site casts explicitly.

**4. Review Focus.** All five lines have a test: 1 → Task 1, the two split cases, plus
Task 7 C6; 2 → Task 1, `test_content_unreadable_is_not_absent`; 3 → Task 7 C2;
4 → Task 7 C1 vs C2; 5 → Task 7 C2.

---

## Execution Handoff

See the message accompanying this plan.
