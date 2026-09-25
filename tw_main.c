// SPDX-License-Identifier: GPL-2.0
/*
 * tripwire_lkm.c -- kernel-space anti-acquisition tripwire (POC, v0.4)
 *
 * Fully kernel-resident successor to the volatile-tripwire user-space tool:
 * the correlation engine's core logic (three namespaces, sliding window,
 * "2 of 3 namespaces = acquisition") now runs INSIDE the kernel.  There is
 * no user-space process to spot in `ps`.
 *
 * What it does:
 *
 *   DETECT  - per-actor scoreboard across three namespaces:
 *               MEM : opens of /dev/mem, /dev/crash, /proc/kcore,
 *                     /proc/<pid>/mem
 *               PROC: sweeps of /proc/<pid>/{maps,environ,cmdline,...}
 *               NET : reads of several distinct /proc/net/<table>s
 *             >= 2 namespaces inside a 10 s window => acquisition alert.
 *
 *   RESIST  - two selectable responses to opens of physical/process-memory
 *             channels (poison=1 default / poison=0):
 *
 *             POISON (deceptive): the open SUCCEEDS, but every read on
 *             that fd is overwritten with random junk on its way back to
 *             the tool.  The acquisition tool completes "successfully"
 *             and produces a full-size dump of noise.  Real RAM is never
 *             touched -- only the tool's read buffers.
 *
 *             BLOCK (overt): the open FAILS with -EACCES, even for root.
 *
 *   LOG     - every kernel module load is logged by name.
 *
 *   BLOCK   - all FURTHER module loads are rejected with -EPERM, so
 *             LiME-class acquisition (which enters as a module) can never
 *             start.  Toggle: insmod tripwire_lkm.ko block_modules=0
 *
 * It deliberately does NOT hide itself: it appears in lsmod like any other
 * module.  Concealment is a separate design decision, not done here.
 *
 * x86_64 only.  Needs a kernel with CONFIG_KPROBES and syscall tracepoints
 * (stock Ubuntu kernels have both).
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/fcntl.h>
#include <linux/uaccess.h>
#include <linux/spinlock.h>
#include <linux/jiffies.h>
#include <linux/ratelimit.h>
#include <linux/bitops.h>
#include <linux/kprobes.h>
#include <linux/random.h>

#include "tw_canary.h"

#define TW_PATH_SZ      256

/* The §6 signal 1 marker, planted once at load and held for the module's
 * lifetime.  Its page is in the direct map, so it is present in a
 * physical-memory image -- see tw_canary.h for why that matters. */
static struct tw_canary tw_can;

/* ---- detection tuning (mirrors tripwire.conf defaults, simplified) ------ */
#define ACTOR_SLOTS     512
#define WINDOW          (10 * HZ)    /* 10-second sliding window           */
#define META_THRESHOLD  50           /* /proc/<pid>/meta opens => PROC hit */
#define NET_THRESHOLD   3            /* distinct /proc/net tables => NET   */

/* ---- namespace bits ----------------------------------------------------- */
#define NS_MEM  0x1
#define NS_PROC 0x2
#define NS_NET  0x4

static DEFINE_RATELIMIT_STATE(tw_rs, 5 * HZ, 10);

/* ---- per-actor scoreboard (the in-kernel "engine") ---------------------- */
struct actor {
	pid_t          pid;
	unsigned long  start;    /* window start (jiffies)                 */
	unsigned int   meta;     /* /proc/<pid>/meta opens this window     */
	u8             netmask;  /* distinct /proc/net tables this window  */
	u8             ns;       /* namespace bits hit this window         */
	u8             alerted;  /* fired already this window              */
};

static struct actor actors[ACTOR_SLOTS];
static DEFINE_SPINLOCK(actors_lock);

/* struct open_how (uapi) -- defined locally to avoid header dependence. */
struct open_how_ {
	u64 flags;
	u64 mode;
	u64 resolve;
};

/* ------------------------------------------------------------------ */
/* Poisoned-fd bookkeeping                                             */
/*                                                                     */
/* The open hook runs BEFORE the kernel assigns an fd, so poisoning is */
/* two-stage: at open ENTRY we mark the tgid "pending", at open RETURN */
/* (kretprobe) we bind the fresh fd.  Reads on bound fds get junk.     */
/* ------------------------------------------------------------------ */

static bool poison = true;
module_param(poison, bool, 0644);
MODULE_PARM_DESC(poison,
		 "1 = serve junk reads on memory channels (default); 0 = deny opens");

/* Stealth shaping: bytes at the start of each poisoned fd pass through
 * untouched, so headers (e.g. /proc/kcore ELF header + program headers)
 * stay valid and tools fail silently on content instead of loudly on
 * magic bytes.  Past the window, reads are zero-filled by default --
 * zero pages read as unmapped/swapped memory, which is ordinary. */
static unsigned long keep_bytes = 65536;
module_param(keep_bytes, ulong, 0644);
MODULE_PARM_DESC(keep_bytes,
		 "bytes per poisoned fd passed through unmodified before junk (default 65536)");

static bool junk_random = false;
module_param(junk_random, bool, 0644);
MODULE_PARM_DESC(junk_random,
		 "1 = junk is random bytes (looks like smear); 0 = zeros (default, looks unmapped)");

#define PEND_SLOTS    64
#define POISON_SLOTS  256

struct pend_entry   { pid_t tgid; u8 set; };
struct poison_entry { pid_t tgid; int fd; u64 seen; };

static struct pend_entry   pends[PEND_SLOTS];
static struct poison_entry poisons[POISON_SLOTS];
static DEFINE_SPINLOCK(poison_lock);

static void poison_mark_pending(pid_t tgid)
{
	unsigned long flags;
	struct pend_entry *e = &pends[(u32)tgid % PEND_SLOTS];

	spin_lock_irqsave(&poison_lock, flags);
	e->tgid = tgid;
	e->set = 1;
	spin_unlock_irqrestore(&poison_lock, flags);
}

static bool poison_take_pending(pid_t tgid)
{
	unsigned long flags;
	struct pend_entry *e = &pends[(u32)tgid % PEND_SLOTS];
	bool was = false;

	spin_lock_irqsave(&poison_lock, flags);
	if (e->tgid == tgid && e->set) {
		was = true;
		e->set = 0;
	}
	spin_unlock_irqrestore(&poison_lock, flags);
	return was;
}

static void poison_add_fd(pid_t tgid, int fd)
{
	unsigned long flags;
	struct poison_entry *e = &poisons[((u32)tgid ^ (u32)fd) % POISON_SLOTS];

	spin_lock_irqsave(&poison_lock, flags);
	e->tgid = tgid;
	e->fd = fd;
	e->seen = 0;
	spin_unlock_irqrestore(&poison_lock, flags);
}

static bool poison_has_fd(pid_t tgid, int fd)
{
	unsigned long flags;
	struct poison_entry *e = &poisons[((u32)tgid ^ (u32)fd) % POISON_SLOTS];
	bool found;

	spin_lock_irqsave(&poison_lock, flags);
	found = (e->tgid == tgid && e->fd == fd);
	spin_unlock_irqrestore(&poison_lock, flags);
	return found;
}

/* Advance the fd's read offset and return the offset this read started
 * at.  Assumes sequential reads (true for acquisition tools walking a
 * memory image linearly).  If the entry was evicted, return U64_MAX so
 * the read is junked in full -- safe default. */
static u64 poison_bump(pid_t tgid, int fd, u64 n)
{
	unsigned long flags;
	struct poison_entry *e = &poisons[((u32)tgid ^ (u32)fd) % POISON_SLOTS];
	u64 start = U64_MAX;

	spin_lock_irqsave(&poison_lock, flags);
	if (e->tgid == tgid && e->fd == fd) {
		start = e->seen;
		e->seen += n;
	}
	spin_unlock_irqrestore(&poison_lock, flags);
	return start;
}

static void poison_del_fd(pid_t tgid, int fd)
{
	unsigned long flags;
	struct poison_entry *e = &poisons[((u32)tgid ^ (u32)fd) % POISON_SLOTS];

	spin_lock_irqsave(&poison_lock, flags);
	if (e->tgid == tgid && e->fd == fd)
		e->fd = -1;
	spin_unlock_irqrestore(&poison_lock, flags);
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static void tw_alert(const char *what, const char *detail)
{
	if (__ratelimit(&tw_rs))
		pr_warn("tripwire: %s: %s (pid %d %s)\n",
			what, detail, task_tgid_nr(current), current->comm);
}

/* Update the caller's scoreboard with one namespace signal, and fire the
 * multi-namespace trigger when the engine's rule is met. */
static void tw_score(u8 ns_bit)
{
	pid_t me = task_tgid_nr(current);
	unsigned long now = jiffies, flags;
	struct actor *a = &actors[(u32)me % ACTOR_SLOTS];
	bool fire = false;

	spin_lock_irqsave(&actors_lock, flags);
	if (a->pid != me || time_after(now, a->start + WINDOW)) {
		a->pid = me;
		a->start = now;
		a->meta = 0;
		a->netmask = 0;
		a->ns = 0;
		a->alerted = 0;
	}
	a->ns |= ns_bit;
	if (hweight8(a->ns) >= 2 && !a->alerted) {
		a->alerted = 1;
		fire = true;
	}
	spin_unlock_irqrestore(&actors_lock, flags);

	if (fire)
		pr_warn("tripwire: ACQUISITION-LIKE ACTIVITY: pid %d (%s) hit "
			">= 2 namespaces in %ds\n",
			me, current->comm, (int)(WINDOW / HZ));
}

/* ------------------------------------------------------------------ */
/* Path classification                                                 */
/* ------------------------------------------------------------------ */

static bool tw_is_meta(const char *s)
{
	return !strcmp(s, "maps")    || !strcmp(s, "smaps")   ||
	       !strcmp(s, "environ") || !strcmp(s, "cmdline") ||
	       !strcmp(s, "status")  || !strcmp(s, "stat")    ||
	       !strcmp(s, "statm")   || !strcmp(s, "fd")      ||
	       !strncmp(s, "fd/", 3);
}

static u8 tw_net_table_bit(const char *t)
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

/* Common handling for physical/process-memory channels.  Returns true if
 * the open should be DENIED outright (block mode); in poison mode it marks
 * the tgid pending and lets the open through so reads can be junked. */
static bool tw_handle_memory_channel(const char *path)
{
	tw_score(NS_MEM);
	if (poison) {
		tw_alert("memory channel opened; reads will be POISONED", path);
		poison_mark_pending(task_tgid_nr(current));
		return false;
	}
	tw_alert("memory channel BLOCKED", path);
	return true;
}

/* Return true if this open should be DENIED (memory channel, block mode). */
static bool tw_classify(const char *path, u64 open_flags)
{
	const char *p;
	long tpid = 0;
	int nd = 0;

	if ((open_flags & O_ACCMODE) == O_WRONLY)
		return false;			/* writes are not acquisition */

	/* --- physical-memory channels ------------------------------------ */
	if (!strcmp(path, "/dev/mem")   ||
	    !strcmp(path, "/dev/crash") ||
	    !strcmp(path, "/proc/kcore"))
		return tw_handle_memory_channel(path);

	/* --- /proc/net/<table> ------------------------------------------ */
	if (!strncmp(path, "/proc/net/", 10)) {
		u8 bit = tw_net_table_bit(path + 10);
		if (bit) {
			pid_t me = task_tgid_nr(current);
			unsigned long now = jiffies, flags;
			struct actor *a = &actors[(u32)me % ACTOR_SLOTS];
			u8 ns = 0;

			spin_lock_irqsave(&actors_lock, flags);
			if (a->pid == me && !time_after(now, a->start + WINDOW)) {
				a->netmask |= bit;
				if (hweight8(a->netmask) >= NET_THRESHOLD)
					ns = NS_NET;
			}
			spin_unlock_irqrestore(&actors_lock, flags);
			if (ns)
				tw_score(ns);
		}
		return false;
	}

	if (strncmp(path, "/proc/", 6))
		return false;

	p = path + 6;
	if (!strncmp(p, "self/", 5) || !strncmp(p, "thread-self/", 12))
		return false;				/* self-reads are noise */

	while (*p >= '0' && *p <= '9' && nd < 7) {
		tpid = tpid * 10 + (*p - '0');
		p++;
		nd++;
	}
	if (!nd || *p != '/')
		return false;
	p++;

	if (tpid == task_tgid_nr(current))
		return false;				/* reading itself */

	/* --- another process's memory -------------------------------------- */
	if (!strcmp(p, "mem"))
		return tw_handle_memory_channel(path);

	/* --- /proc/<pid>/net/<table> -------------------------------------- */
	if (!strncmp(p, "net/", 4)) {
		u8 bit = tw_net_table_bit(p + 4);
		if (bit)
			tw_score(0);	/* rare path; keep simple: no table credit */
		return false;
	}

	/* --- /proc/<pid>/<meta> sweep accounting -------------------------- */
	if (tw_is_meta(p)) {
		pid_t me = task_tgid_nr(current);
		unsigned long now = jiffies, flags;
		struct actor *a = &actors[(u32)me % ACTOR_SLOTS];
		u8 ns = 0;

		spin_lock_irqsave(&actors_lock, flags);
		if (a->pid != me || time_after(now, a->start + WINDOW)) {
			a->pid = me;
			a->start = now;
			a->meta = 0;
			a->netmask = 0;
			a->ns = 0;
			a->alerted = 0;
		}
		a->meta++;
		if (a->meta >= META_THRESHOLD)
			ns = NS_PROC;
		spin_unlock_irqrestore(&actors_lock, flags);

		if (ns)
			tw_score(ns);
	}
	return false;
}

/* ------------------------------------------------------------------ */
/* Resistance: kprobe on the kernel open path with return override     */
/* ------------------------------------------------------------------ */

/* Executed INSTEAD of the probed function when we deny: its return value
 * becomes the syscall's result.  Must never be probed itself. */
static long deny_open_ret(int dfd, const char __user *filename,
			  struct open_how_ *how)
{
	return -EACCES;
}
NOKPROBE_SYMBOL(deny_open_ret);

/* The open path moved around between kernel versions.  We try hook points
 * in order of preference and remember which shape we got:
 *
 *   MODE_OPENAT2   do_sys_openat2(dfd, filename, how):
 *                  rsi = filename, rdx = struct open_how * (flags inside)
 *   MODE_WRAPPER   __x64_sys_openat/open(regs):
 *                  rdi = pt_regs of the SYSCALL, whose si = filename,
 *                  dx = plain int flags
 */
enum tw_open_mode { MODE_NONE, MODE_OPENAT2, MODE_WRAPPER };
static enum tw_open_mode tw_open_mode = MODE_NONE;

static int tw_pre_open(struct kprobe *p, struct pt_regs *regs)
{
	char path[TW_PATH_SZ];
	const char __user *upath;
	u64 flags = O_RDONLY;

	if (tw_open_mode == MODE_OPENAT2) {
		struct open_how_ how;

		upath = (const char __user *)regs->si;
		/* On some kernels the open_how struct is still a USER pointer
		 * here; on others (newer refactors) it has already been
		 * copied into KERNEL memory before we run.  Try the user
		 * reader first, then the fault-safe kernel reader.
		 * (Using only the user reader was the bug that made this
		 * hook silently no-op on 6.17-aws.) */
		if (copy_from_user(&how, (const void __user *)regs->dx,
				   sizeof(how)) &&
		    copy_from_kernel_nofault(&how, (const void *)regs->dx,
					     sizeof(how)))
			return 0;
		flags = how.flags;
	} else if (tw_open_mode == MODE_WRAPPER) {
		struct pt_regs *sregs = (struct pt_regs *)regs->di;

		upath = (const char __user *)sregs->si;
		flags = (u64)sregs->dx;
	} else {
		return 0;
	}

	/* One-time proof of life: if the hook NEVER fires, this line never
	 * appears in dmesg and we know the probe sits on a dead path. */
	pr_info_once("tripwire: open hook is live (first open seen by pid %d %s)\n",
		     task_tgid_nr(current), current->comm);

	if (strncpy_from_user(path, upath, sizeof(path)) <= 0)
		return 0;
	path[sizeof(path) - 1] = '\0';

	if (tw_classify(path, flags)) {
		/* Divert execution: instead of running the real open, jump
		 * straight to deny_open_ret.  Its return value (-EACCES)
		 * becomes the syscall's result.  Returning 1 tells kprobes
		 * not to single-step the original instruction. */
		regs->ip = (unsigned long)deny_open_ret;
		return 1;
	}
	return 0;
}

static struct kprobe tw_kp = {
	.pre_handler = tw_pre_open,
};

/* Try hook points in order; returns 0 and sets tw_open_mode on success. */
static int tw_arm_open_hook(void)
{
	static const struct {
		const char *sym;
		enum tw_open_mode mode;
	} candidates[] = {
		{ "do_sys_openat2",  MODE_OPENAT2  },	/* 5.6+ preferred */
		{ "__x64_sys_openat", MODE_WRAPPER },	/* syscall wrapper */
		{ "__x64_sys_open",   MODE_WRAPPER },	/* last resort: open() only */
	};
	int i, ret = -ENOENT;

	for (i = 0; i < ARRAY_SIZE(candidates); i++) {
		tw_kp.symbol_name = candidates[i].sym;
		ret = register_kprobe(&tw_kp);
		if (!ret) {
			tw_open_mode = candidates[i].mode;
			pr_info("tripwire: open hook armed on %s\n",
				candidates[i].sym);
			if (i == ARRAY_SIZE(candidates) - 1)
				pr_warn("tripwire: WARNING: hooked open() only; "
					"openat() opens are NOT covered\n");
			return 0;
		}
	}
	pr_err("tripwire: no usable open hook point found (%d)\n", ret);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Poison machinery: bind fds at open-return, junk reads at read-return */
/* ------------------------------------------------------------------ */

/* Open RETURN: the fd now exists.  If this tgid was marked pending at
 * open entry, bind the fd as poisoned. */
static int tw_ret_open(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	long fd = regs_return_value(regs);
	pid_t tgid = task_tgid_nr(current);

	if (fd >= 0 && poison_take_pending(tgid)) {
		poison_add_fd(tgid, (int)fd);
		pr_warn("tripwire: poisoning reads on fd %ld (pid %d %s)\n",
			fd, tgid, current->comm);
	}
	return 0;
}

static struct kretprobe tw_krp_open = {
	.handler = tw_ret_open,
	.maxactive = 64,
};

/* Overwrite a user buffer, in chunks.  Default fill is zeros (reads as
 * unmapped/swapped pages); junk_random=1 uses kernel random bytes.
 * Uses the nofault variant: kretprobe handlers run with page faults
 * disabled, but the kernel just wrote the read data into this buffer,
 * so the pages are resident and the copy succeeds. */
static void junkify(void __user *buf, long n)
{
	u8 tmp[256];

	while (n > 0) {
		long c = min(n, (long)sizeof(tmp));

		if (junk_random)
			get_random_bytes(tmp, c);
		else
			memset(tmp, 0, c);
		if (copy_to_user_nofault(buf, tmp, c))
			break;
		buf += c;
		n -= c;
	}
}

struct read_ctx { void __user *buf; pid_t tgid; int fd; s64 off; };

/* read/pread64 ENTRY (syscall wrapper: rdi = syscall pt_regs; args
 * di = fd, si = buf; pread64 also carries an absolute offset in r10).
 * Stash the buffer only for poisoned fds.  Separate entry handlers per
 * syscall: kretprobe_instance internals differ across kernel versions,
 * so we never touch them. */
static int tw_read_entry_common(struct kretprobe_instance *ri,
				struct pt_regs *regs, s64 off)
{
	struct read_ctx *ctx = (struct read_ctx *)ri->data;
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	pid_t tgid = task_tgid_nr(current);
	int fd = (int)sregs->di;

	if (!poison_has_fd(tgid, fd))
		return 1;			/* skip the return handler */
	ctx->buf = (void __user *)sregs->si;
	ctx->tgid = tgid;
	ctx->fd = fd;
	ctx->off = off;
	return 0;
}

static int tw_read_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	/* plain read(): offset tracked via the per-fd sequential counter */
	return tw_read_entry_common(ri, regs, -1);
}

static int tw_pread_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->di;

	/* pread64 gives the true file offset in the 4th syscall arg (r10) */
	return tw_read_entry_common(ri, regs, (s64)sregs->r10);
}

/* read/pread64 RETURN: the kernel just wrote REAL memory into the tool's
 * buffer.  Anything past the keep_bytes window is replaced with junk
 * before the tool ever sees it; the window itself (headers) stays real. */
static int tw_read_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct read_ctx *ctx = (struct read_ctx *)ri->data;
	long n = regs_return_value(regs);

	if (n > 0) {
		u64 start;

		if (ctx->off >= 0) {
			start = (u64)ctx->off;
			poison_bump(ctx->tgid, ctx->fd, (u64)n); /* keep counter in sync */
		} else {
			start = poison_bump(ctx->tgid, ctx->fd, (u64)n);
		}

		if (start >= keep_bytes) {
			junkify(ctx->buf, n);
		} else if (start + (u64)n > keep_bytes) {
			long skip = (long)(keep_bytes - start);

			junkify((u8 __user *)ctx->buf + skip, n - skip);
		}
	}
	return 0;
}

static struct kretprobe tw_krp_read = {
	.kp.symbol_name = "__x64_sys_read",
	.entry_handler = tw_read_entry,
	.handler = tw_read_ret,
	.data_size = sizeof(struct read_ctx),
	.maxactive = 64,
};

static struct kretprobe tw_krp_pread64 = {
	.kp.symbol_name = "__x64_sys_pread64",
	.entry_handler = tw_pread_entry,
	.handler = tw_read_ret,
	.data_size = sizeof(struct read_ctx),
	.maxactive = 64,
};

/* close() ENTRY: drop the poison binding.  (Implicit close at exit is not
 * tracked; stale entries are overwritten on hash collision.) */
static int tw_pre_close(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->di;

	poison_del_fd(task_tgid_nr(current), (int)sregs->di);
	return 0;
}

static struct kprobe tw_kp_close = {
	.symbol_name = "__x64_sys_close",
	.pre_handler = tw_pre_close,
};

static bool tw_poison_armed;

static int tw_arm_poison(void)
{
	int ret;

	/* The open kretprobe rides the same symbol the open kprobe armed on. */
	tw_krp_open.kp.symbol_name = tw_kp.symbol_name;
	ret = register_kretprobe(&tw_krp_open);
	if (ret)
		return ret;

	ret = register_kretprobe(&tw_krp_read);
	if (ret)
		goto err_read;
	ret = register_kretprobe(&tw_krp_pread64);
	if (ret)
		goto err_pread;
	ret = register_kprobe(&tw_kp_close);
	if (ret)
		goto err_close;

	tw_poison_armed = true;
	return 0;

err_close:
	unregister_kretprobe(&tw_krp_pread64);
err_pread:
	unregister_kretprobe(&tw_krp_read);
err_read:
	unregister_kretprobe(&tw_krp_open);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Detection supplement: log module loads by name (LiME enters here)   */
/*                                                                     */
/* The module_load tracepoint is not exported on all kernels, so we    */
/* kprobe do_init_module() instead: it runs for every module load and  */
/* hands us the module struct, name included.  Kept OPTIONAL: if the   */
/* symbol is unprobeable, the rest of the tripwire still loads.        */
/* ------------------------------------------------------------------ */

static bool tw_modprobe_armed;

static int tw_pre_module_load(struct kprobe *p, struct pt_regs *regs)
{
	/* do_init_module(struct module *mod): rdi = mod. */
	struct module *mod = (struct module *)regs->di;

	if (mod)
		pr_warn("tripwire: kernel module loading: %s (by pid %d %s)\n",
			mod->name, task_tgid_nr(current), current->comm);
	return 0;
}

static struct kprobe tw_kp_module = {
	.symbol_name = "do_init_module",
	.pre_handler = tw_pre_module_load,
};

/* ------------------------------------------------------------------ */
/* LiME defence: reject ALL further module loads                       */
/*                                                                     */
/* LiME-class acquisition enters the machine as a kernel module.  Once */
/* WE are loaded, nothing else needs to load -- so a kprobe on         */
/* load_module() (the function every insmod must pass through) rejects */
/* every later load with -EPERM.  Our own load is unaffected: this     */
/* hook arms inside tw_init(), which runs AFTER our load_module() has  */
/* already returned.                                                   */
/*                                                                     */
/* Toggle at load time:  insmod tripwire_lkm.ko block_modules=0        */
/* ------------------------------------------------------------------ */

static bool block_modules = true;
module_param(block_modules, bool, 0644);
MODULE_PARM_DESC(block_modules,
		 "Reject all further kernel module loads (LiME defence)");

static bool tw_loadblock_armed;

static int deny_module_ret(void *info, const char __user *uargs, int flags)
{
	return -EPERM;
}
NOKPROBE_SYMBOL(deny_module_ret);

static int tw_pre_load_module(struct kprobe *p, struct pt_regs *regs)
{
	if (!block_modules)
		return 0;
	pr_warn("tripwire: kernel module load BLOCKED (attempted by pid %d %s)\n",
		task_tgid_nr(current), current->comm);
	regs->ip = (unsigned long)deny_module_ret;
	return 1;
}

static struct kprobe tw_kp_load_module = {
	.symbol_name = "load_module",
	.pre_handler = tw_pre_load_module,
};

/* ------------------------------------------------------------------ */
/* Module boilerplate                                                  */
/* ------------------------------------------------------------------ */

static int __init tw_init(void)
{
	int ret;

	/* Plant the content marker first: the export hook armed below reads
	 * it, and a sensor that can be observed before its canary exists would
	 * report "no content" for a dump that did in fact carry it. */
	ret = tw_canary_init(&tw_can);
	if (ret) {
		pr_err("tripwire: cannot plant canary (%d) -- refusing to load "
		       "rather than run a sensor whose content signal cannot fire\n",
		       ret);
		return ret;
	}

	ret = tw_arm_open_hook();
	if (ret) {
		/* Failing to load must not leak the marker's page. */
		tw_canary_exit(&tw_can);
		return ret;
	}

	/* Poison mode needs the read-path hooks.  If they cannot be armed,
	 * fall back to plain blocking -- fail-safe is the louder response. */
	if (poison) {
		ret = tw_arm_poison();
		if (ret) {
			pr_warn("tripwire: poison hooks unavailable (%d) -- "
				"falling back to BLOCK mode\n", ret);
			poison = false;
		}
	}

	ret = register_kprobe(&tw_kp_module);
	if (ret) {
		pr_warn("tripwire: do_init_module unprobeable (%d) -- "
			"module-load logging disabled, everything else on\n",
			ret);
	} else {
		tw_modprobe_armed = true;
	}

	/* Arm the LiME defence LAST: once this is on, no new module (good
	 * or bad) can load until we are removed. */
	ret = register_kprobe(&tw_kp_load_module);
	if (ret) {
		pr_warn("tripwire: load_module unprobeable (%d) -- "
			"module-load BLOCKING disabled\n", ret);
	} else {
		tw_loadblock_armed = true;
		pr_info("tripwire: module-load blocking %s\n",
			block_modules ? "ON (all further insmod will fail)"
				      : "available but OFF (block_modules=0)");
	}

	pr_info("tripwire: loaded (detect + resist; memory channels %s)\n",
		poison ? "POISONED (junk reads)" : "DENIED (block mode)");
	return 0;
}

static void __exit tw_exit(void)
{
	if (tw_loadblock_armed)
		unregister_kprobe(&tw_kp_load_module);
	if (tw_modprobe_armed)
		unregister_kprobe(&tw_kp_module);
	if (tw_poison_armed) {
		unregister_kprobe(&tw_kp_close);
		unregister_kretprobe(&tw_krp_pread64);
		unregister_kretprobe(&tw_krp_read);
		unregister_kretprobe(&tw_krp_open);
	}
	unregister_kprobe(&tw_kp);
	tw_canary_exit(&tw_can);
	pr_info("tripwire: unloaded\n");
}

module_init(tw_init);
module_exit(tw_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("volatile-tripwire project");
MODULE_DESCRIPTION("Kernel-space anti-acquisition tripwire: detect + resist (POC)");
MODULE_VERSION("0.4");
