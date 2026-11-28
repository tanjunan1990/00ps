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
	    !strcmp(path, "/dev/fmem")  ||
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

	/* /proc/<pid>/task/<tid>/<file> reaches the same files through a
	 * thread.  This is not cosmetic: gcore opens the mem file this way,
	 * so without it the path response never binds the descriptor gcore
	 * actually reads, and the secret survives. */
	if (!strncmp(p, "task/", 5)) {
		const char *q = p + 5;
		long tid = 0;
		int nd2 = 0;

		while (*q >= '0' && *q <= '9' && nd2 < 7) {
			tid = tid * 10 + (*q - '0');
			q++;
			nd2++;
		}
		if (!nd2 || *q != '/')
			return TW_OPEN_OTHER;
		if (tid == caller_tgid)
			return TW_OPEN_OTHER;
		p = q + 1;
	}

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
	 *    tail and this one's head.
	 *
	 *    Every alignment in the joined window is checked, not only the one
	 *    that begins exactly at the boundary. The marker can start part-way
	 *    into the tail with unrelated bytes in front of it, because a
	 *    collector's write chunks cut wherever its buffer size puts them.
	 *    Joining only the bytes needed to complete the marker tests a single
	 *    alignment, which finds the boundary case and silently misses the
	 *    rest -- a false negative in the one signal that is allowed to
	 *    confirm (§6). */
	carried = st->taillen;
	if (carried) {
		/* Only the first (TW_CANARY_LEN - 1) bytes of this buffer can
		 * complete a marker that began in the tail. */
		size_t head = len < TW_CANARY_LEN - 1 ? len : TW_CANARY_LEN - 1;
		u8 joined[2 * TW_CANARY_LEN];
		size_t total = carried + head;
		size_t j;

		memcpy(joined, st->tail, carried);
		memcpy(joined + carried, p, head);

		for (j = 0; j + TW_CANARY_LEN <= total; j++) {
			if (joined[j] != canary[0])
				continue;
			if (tw_memcmp_eq(joined + j, canary, TW_CANARY_LEN))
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

/*
 * §7 — must this export be scanned?
 *
 * Every write, including one shorter than the marker. A 16-byte write cannot
 * hold a 32-byte marker by itself, so skipping short writes looks like a free
 * optimisation. It is not one: consecutive writes form the marker between
 * them, and the streaming state above is what carries the pieces across.
 * Skipping a short write drops the bytes the match needed, so the cost of the
 * shortcut is a false negative rather than a check that did not run -- the
 * wrong way to fail, and invisible in any test that only looks for alerts.
 *
 * This is why the hot-path budget on the export hook is not a length filter.
 * It is the bounded scan chunk and the per-CPU state: the work is capped, but
 * no write is ever ignored.
 */
static inline bool tw_policy_scan_write(size_t count)
{
	return count != 0;
}

/*
 * §7 — the source-side response, for a page copied into a collector's
 * bounce buffer before it is hashed or compressed.
 *
 * The copy itself is not an export and does not confirm.  It is the right
 * place to act because it is upstream of the collector's own digest and
 * deflate: a page replaced here stays consistent through both.  Rewrite when
 * the actor is already marked (the module-load pre-arm) or when the copied
 * page carries the canary (content confirmation).  An unreadable scan is not
 * a licence to rewrite: it is recorded as unreadable, never as a match.
 */
static inline bool tw_policy_sanitize_copy(bool actor_marked,
					   enum tw_content content)
{
	return actor_marked || content == TW_CONTENT_PRESENT;
}

/* ------------------------------------------------------------------ */
/* §7.3 — the plausible filler: what to do with a contained block      */
/*                                                                     */
/* A real Linux image is mostly blank pages plus ordinary data.  The   */
/* old response replaced every block with uniform random bytes, which  */
/* is statistically obvious.  The filler keeps an all-zero block as it */
/* is (it carries no information, and preserving it reproduces the     */
/* real zero map) and replaces a non-zero block with plausible content.*/
/*                                                                     */
/* The decision is here; the byte generation is in tw_fill.h, because  */
/* it must stay a pure, seedable function for the unit tests.          */
/* ------------------------------------------------------------------ */

enum tw_fill_class {
	TW_FILL_PASS = 0,	/* all-zero: pass through unchanged */
	TW_FILL_DECOY,		/* non-zero: replace with plausible content */
};

static inline bool tw_bytes_all_zero(const u8 *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (p[i])
			return false;
	return true;
}

static inline enum tw_fill_class tw_policy_fill_class(const u8 *p, size_t n)
{
	return tw_bytes_all_zero(p, n) ? TW_FILL_PASS : TW_FILL_DECOY;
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

/*
 * §4 — the bypass response. Two routes read a channel without ever filling a
 * user buffer: mmap() installs page tables that point at the channel's own
 * pages, and splice()/sendfile()/copy_file_range() move pages inside the
 * kernel. The path response poisons reads by overwriting the caller's buffer;
 * with no buffer, there is nothing to overwrite. Refusing the call is the
 * only response that is honest about what the sensor can do.
 *
 * The decision is here like every other: the observation layer may know which
 * fds are bound, but it does not get to say what that means. An unbound fd is
 * an ordinary file — refusing it would break every mmap and splice on the
 * host, which is why the rule is about the channel, not about the syscall.
 */
static inline bool tw_policy_deny_redirect(bool fd_is_bound)
{
	return fd_is_bound;
}

/* ------------------------------------------------------------------ */
/* §10 — universal coverage: which REGION a response may touch.        */
/* "Sensitive data" is not a semantic predicate; universality means    */
/* REGION coverage, not finding a secret inside an arbitrary binary.   */
/* ------------------------------------------------------------------ */

enum tw_layer {
	TW_LAYER_VALUE = 0,   /* Layer 0 — named value / page identity (shipped) */
	TW_LAYER_PROCESS,     /* Layer 1 — every resident page of a PID/comm      */
	TW_LAYER_ALL_USER,    /* Layer 2 — every anonymous user page              */
};

/* Per-copy category inputs.  tw_main.c computes these in the kretprobe
 * (kernel-only); this header only combines them so the semantics stay
 * unit-testable like the rest of policy. */
struct tw_layer_in {
	enum tw_layer layer;
	bool pid_in_set;       /* Layer 1: page's PFN is in the registered set    */
	bool anon_user_page;   /* Layer 2: PageAnon(page) && !PageReserved(page)  */
};

/* Deceive: should the *copy* of this page be rewritten at this layer?
 * Layer 0 is deliberately NOT answered here — it keeps the shipped
 * identity/content path and is not a region test. */
static inline bool tw_policy_layer_redact(const struct tw_layer_in *in)
{
	switch (in->layer) {
	case TW_LAYER_ALL_USER:
		return in->anon_user_page;
	case TW_LAYER_PROCESS:
		return in->pid_in_set;
	case TW_LAYER_VALUE:
	default:
		return false;
	}
}

/* Destroy scope (Layer 1 nuke, deferred one-pass only).  The 12-rule filter
 * from research/universal-destroy.md, with the R3 correction: do NOT reject a
 * VMA on vm_file alone — a COW'd private-file page is anon and holds the
 * secret.  The per-page tests (present_write, anon, mapcount_one) select it;
 * the still-shared page-cache page fails `anon`/`present_write`. */
struct tw_destroy_in {
	bool file_backed;      /* vma->vm_file != NULL   (NOT a rejection by itself) */
	bool shared;           /* VM_SHARED                                        */
	bool writable;         /* VM_WRITE                                          */
	bool present_write;    /* pte_present && pte_write                          */
	bool anon;             /* PageAnon(page)                                    */
	bool mapcount_one;     /* page_mapcount(page) == 1                          */
	bool thp;              /* PageTransCompound / PageTransHuge                 */
	bool zero_page;        /* vm_normal_page() returned NULL (zero/special)     */
};

static inline bool tw_policy_destroy_scope(const struct tw_destroy_in *in)
{
	return in->present_write &&
	       !in->shared &&
	       in->writable &&
	       in->anon &&
	       in->mapcount_one &&
	       !in->thp &&
	       !in->zero_page;
	/* NOTE: file_backed is deliberately absent from the conjunction — a
	 * COW'd private-file page is anonymous and must be IN scope (R3 fix). */
}

/* PID-recycle guard: the id alone is ambiguous across time; the process start
 * time disambiguates it (same fields tw_attrib_task() already records). */
static inline bool tw_policy_pid_match(s32 reg_tgid, u64 reg_start_boottime,
				       s32 cur_tgid, u64 cur_start_boottime)
{
	return reg_tgid == cur_tgid &&
	       reg_start_boottime == cur_start_boottime;
}

/* Nuke trigger: run the STOP→SCRUB→KILL pass exactly once, only when the
 * operator armed a PID and an acquisition is confirmed. */
struct tw_nuke_in {
	bool acquisition_confirmed;
	bool pid_armed;
	bool already_nuked;
};

static inline bool tw_policy_nuke(const struct tw_nuke_in *in)
{
	return in->acquisition_confirmed && in->pid_armed && !in->already_nuked;
}

#endif /* TW_POLICY_H */
