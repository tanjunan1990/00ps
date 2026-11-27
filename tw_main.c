// SPDX-License-Identifier: GPL-2.0
/*
 * tw_main.c -- kernel-space anti-acquisition tripwire (POC)
 *
 * Fully kernel-resident successor to the volatile-tripwire user-space tool.
 * There is no user-space process to spot in `ps`.
 *
 * This file is the OBSERVATION layer (design §4 rule 3): it watches, fills a
 * struct tw_signals, and records.  Every decision lives in tw_policy.h, which
 * compiles in user space too and is unit-tested on a development host.
 *
 * What it does:
 *
 *   OBSERVE - per-actor context across three namespaces:
 *               MEM : opens of /dev/mem, /dev/crash, /proc/kcore,
 *                     /proc/<pid>/mem
 *               PROC: sweeps of /proc/<pid>/{maps,environ,cmdline,...}
 *               NET : reads of several distinct /proc/net/<table>s
 *             This is CONTEXT and nothing more.  It used to fire an
 *             ">= 2 namespaces => acquisition" alert; that rule is
 *             same-dimension threshold tuning and §6 rules it out, so it
 *             is now a recorded measure that can never confirm.
 *
 *   ATTRIBUTE - every record carries the four §5 answers: whose code ran,
 *             which task, which login session, which namespaces.  A question
 *             the kernel cannot answer is recorded as unknown, never guessed.
 *
 *   CONFIRM - the §6 signal 1 canary, planted in kernel memory at load.  If
 *             bytes leaving through an export primitive carry it, those bytes
 *             are host memory.  Content is the only signal that confirms.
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
 *   BLOCK   - OPTIONAL and OFF by default.  The shipped posture is
 *             poison-only: LiME is allowed to load, and its output is
 *             poisoned.  block_modules=1 restores the overt refusal of
 *             every later module load (loud, and it stops the lab fixture
 *             too); it is kept for comparison, not for the default.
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
#include <linux/uio.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/magic.h>
#include <linux/fdtable.h>
#include <linux/rcupdate.h>
#include <linux/atomic.h>
#include <linux/ptrace.h>

/* The installed headers omit <linux/tainted.h> on 7.0, but struct module
 * carries the same bits as /proc/sys/kernel/tainted, and the numbering is the
 * kernel's documented taint list.  Verified on the target host: a module
 * loaded out of tree and unsigned leaves tainted=12288, which is exactly
 * BIT(12) | BIT(13). */
#ifndef TAINT_OOT_MODULE
#define TAINT_OOT_MODULE 12
#endif
#ifndef TAINT_UNSIGNED_MODULE
#define TAINT_UNSIGNED_MODULE 13
#endif
#include <linux/spinlock.h>
#include <linux/jiffies.h>
#include <linux/ratelimit.h>
#include <linux/bitops.h>
#include <linux/minmax.h>
#include <linux/kprobes.h>
#include <linux/random.h>
#include <linux/kobject.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/kstrtox.h>

#include "tw_policy.h"
#include "tw_fill.h"
#include "tw_filter.h"
#include "tw_canary.h"
#include "tw_attrib.h"

#define TW_PATH_SZ      256

/* §7's scan piece. The caller's buffer is read into stack-sized pieces so
 * that a large export does not need a large on-stack buffer, and so that an
 * unreadable page is detected per piece rather than failing the whole scan. */
#define TW_SCAN_CHUNK   256

/* The §6 signal 1 marker, planted once at load and held for the module's
 * lifetime.  Its page is in the direct map, so it is present in a
 * physical-memory image -- see tw_canary.h for why that matters. */
static struct tw_canary tw_can;

/* ---- detection tuning --------------------------------------------------- */
#define ACTOR_SLOTS     512
#define WINDOW          (10 * HZ)    /* 10-second sliding window           */

/* The namespace bits and the two thresholds that read them now live in
 * tw_policy.h, next to the rule that interprets them: TW_NS_*, TW_META_THRESHOLD
 * and TW_NET_THRESHOLD.  A second copy here is how the two drift apart. */

/* ---- per-actor scoreboard (the in-kernel "engine") ---------------------- */
struct actor {
	pid_t          pid;
	unsigned long  start;    /* window start (jiffies)                 */
	unsigned int   meta;     /* /proc/<pid>/meta opens this window     */
	u8             netmask;  /* distinct /proc/net tables this window  */
	u8             ns;       /* namespace bits hit this window         */
	u8             alerted;  /* §6: context never alerts, so always 0  */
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
/* Poisoned-channel bookkeeping                                        */
/*                                                                     */
/* The open hook runs BEFORE the kernel assigns an fd, so poisoning is */
/* two-stage: at open ENTRY the kretprobe entry handler classifies     */
/* *this* invocation and records whether it is a memory channel; at    */
/* open RETURN the handler binds the file the fresh fd points at, but  */
/* only when that same invocation was classified as a channel.         */
/*                                                                     */
/* The decision is per open, not per process.  A decoy open in another */
/* thread of the same process cannot consume the channel's mark.       */
/*                                                                     */
/* The binding is keyed by the open file, not by (tgid, fd).  fork()   */
/* copies the fd table, so a child holds the same file under a new     */
/* tgid: keyed by process, the child was invisible and its reads were  */
/* real.  Keyed by the file, a child, a dup, and an fd passed over a   */
/* unix socket are all the same binding.                               */
/*                                                                     */
/* The table holds no reference: an entry is a hint, matched by the     */
/* same file address and inode. The lookup pins the file for the        */
/* duration of the check, so a concurrent close cannot free it while    */
/* the module is reading it.                                           */
/* ------------------------------------------------------------------ */

static bool poison = true;
module_param(poison, bool, 0644);
MODULE_PARM_DESC(poison,
		 "1 = serve junk reads on memory channels (default); 0 = deny opens");

/* Stealth shaping: bytes at the start of /proc/kcore pass through untouched,
 * so its ELF header + program headers stay valid and tools fail silently on
 * content instead of loudly on magic bytes.  Raw channels (/dev/mem,
 * /dev/crash, /dev/fmem) and /proc/<pid>/mem have no header, so they are
 * junked from byte 0 (see tw_keep_bytes()). */
static unsigned long keep_bytes = 65536;
module_param(keep_bytes, ulong, 0644);
MODULE_PARM_DESC(keep_bytes,
		 "bytes of /proc/kcore passed through before junk (default 65536); raw devices junk from byte 0");

static bool junk_random = true;
module_param(junk_random, bool, 0644);
MODULE_PARM_DESC(junk_random,
		 "1 = random bytes (default; some collectors elide all-zero blocks); 0 = zeros");
/* Test-only: bypass the printk rate limiter.  The limiter is correct for a
 * deployment and wrong for a harness that counts records, because a chunked
 * export can spend the whole 10-per-5-seconds budget before the record the
 * test is waiting for is printed.  It stays off by default. */
static bool loud;
module_param(loud, bool, 0644);
MODULE_PARM_DESC(loud, "1 = print every record without rate limiting (test only)");

/* Opt-in concealment (S1.1).  Default off: the shipped build is visible and
 * every measured claim is against that build.  With conceal=1 the module
 * unlinks itself from /proc/modules and removes /sys/module/tripwire_lkm, and
 * all manifest/record prints are suppressed.  rmmod then stops working; the
 * build is only shippable if every ordinary surface is closed (P-STL-2). */
static bool conceal;
/* Shared with tw_canary.c: suppress the visible build's canary-address print
 * only when the concealed build is requested.  The fixture reads that line. */
bool tw_quiet;
module_param(conceal, bool, 0644);
MODULE_PARM_DESC(conceal,
		 "1 = unlink from /proc/modules and /sys/module and silence the manifest (experimental; rmmod stops working; default 0)");
#define tw_info(fmt, ...) do { if (!conceal) pr_info(fmt, ##__VA_ARGS__); } while (0)

/* D5 — pre-capture live-text concealment.  Default off.  precapture=1 implies
 * conceal=1 (the module list/sysfs hide is part of the same all-or-none), and
 * the load fails if a required text surface cannot be resolved.  It is a
 * B_PRE-only experiment: journald/auditd/the serial console keep their copy of
 * the load event, which the module cannot retract.  See
 * docs/PRECAPTURE-ANALYST-RESEARCH.md and REQUIREMENTS-POC.md §5.9. */
static bool precapture;
module_param(precapture, bool, 0644);
MODULE_PARM_DESC(precapture,
		 "D5: filter /proc/kallsyms, the kprobe list, dmesg/kmsg and the taint read; requires conceal; default 0");

/* Optional stronger mode: clear TAINT_OOT_MODULE/TAINT_UNSIGNED_MODULE in the
 * kernel's tainted_mask.  Needs the tainted_mask address (module parameter)
 * and is off by default.  The read filter clears the same bits in the text
 * even when this is 0, so the text bundle does not depend on the address. */
static bool untaint;
module_param(untaint, bool, 0644);
MODULE_PARM_DESC(untaint,
		 "D5: clear taint bits 12/13 at taint_addr (needs the address; default 0)");

static unsigned long taint_addr;
module_param(taint_addr, ulong, 0644);
MODULE_PARM_DESC(taint_addr,
		 "D5: address of tainted_mask for untaint=1 (0 = read filter only)");

/* §7.3 plausible filler.  On by default: uniform random bytes are the
 * measurable tell (entropy 8.0 vs ~1.2-3.0, 0.4% zeros vs 40-90%, and a
 * compressed dump 2.2x the control).  plausible=0 keeps the old random
 * response for a control run. */
static bool plausible = true;
module_param(plausible, bool, 0644);
MODULE_PARM_DESC(plausible,
		 "1 = fill contained blocks with plausible memory content (default); 0 = random");

/* One seed per load, advanced per block so pages differ but the stream is
 * reproducible from the load seed for a given run. */
static u64 tw_fill_seed;
static atomic_t tw_fill_seq = ATOMIC_INIT(0);

static u64 tw_fill_seed_next(void)
{
	u64 n = (u64)atomic_inc_return(&tw_fill_seq);

	return tw_fill_seed ^ (n * 0x9E3779B97F4A7C15ULL);
}

/* ------------------------------------------------------------------ */
/* §7.4 source scrub -- D2, default off                                */
/*                                                                     */
/* The registered-page form is the only defensible one: the process    */
/* that owns the page writes "addr:len" to the scrub_register          */
/* parameter, so the store runs in that process's context and          */
/* pin_user_pages_fast() pins the page it actually owns.  The copy     */
/* hook then scrubs only that struct page, matched by identity at      */
/* copy time.  A content scan plus page-flag heuristics cannot prove   */
/* a page is anon or alive; the pin does.                              */
/*                                                                     */
/* The scrub runs after the copy, so the canary scan that confirmed    */
/* this actor still sees the real page; the current dump is cleaned by */
/* the destination rewrite (tw_rewrite) as before, and the source page */
/* is cleaned for every later acquisition.                             */
/* ------------------------------------------------------------------ */

static bool scrub;
module_param(scrub, bool, 0644);
MODULE_PARM_DESC(scrub,
		 "1 = also scrub a registered source page at copy time (default 0)");

struct tw_scrub_reg {
	struct page *page;
	unsigned long offset;
	size_t len;
	bool valid;
};
static struct tw_scrub_reg tw_scrub_reg;
static DEFINE_SPINLOCK(tw_scrub_lock);

/* Write "addr:len" (addr in hex, len decimal) to register; "0" to clear.
 * The store runs in the writer's context, so the writer must be the process
 * that owns the page. */
static int tw_scrub_register_set(const char *val, const struct kernel_param *kp)
{
	char buf[64];
	unsigned long addr, len, flags;
	struct page *page = NULL, *old = NULL;
	char *sep;
	size_t n;
	int ret;

	if (!val)
		return -EINVAL;
	n = strlen(val);
	if (n >= sizeof(buf))
		return -EINVAL;
	memcpy(buf, val, n + 1);
	if (n && buf[n - 1] == '\n')
		buf[n - 1] = '\0';

	if (buf[0] == '0' && buf[1] == '\0') {
		spin_lock_irqsave(&tw_scrub_lock, flags);
		old = tw_scrub_reg.page;
		tw_scrub_reg.page = NULL;
		tw_scrub_reg.valid = false;
		spin_unlock_irqrestore(&tw_scrub_lock, flags);
		if (old)
			unpin_user_page(old);
		return 0;
	}

	sep = strchr(buf, ':');
	if (!sep)
		return -EINVAL;
	*sep = '\0';
	if (kstrtoul(buf, 16, &addr) || kstrtoul(sep + 1, 0, &len))
		return -EINVAL;
	if (!len || len > PAGE_SIZE ||
	    (addr & ~PAGE_MASK) + len > PAGE_SIZE)
		return -EINVAL;

	ret = pin_user_pages_fast(addr & PAGE_MASK, 1, FOLL_WRITE, &page);
	if (ret != 1)
		return ret < 0 ? ret : -EFAULT;

	spin_lock_irqsave(&tw_scrub_lock, flags);
	old = tw_scrub_reg.page;
	tw_scrub_reg.page = page;
	tw_scrub_reg.offset = addr & ~PAGE_MASK;
	tw_scrub_reg.len = len;
	tw_scrub_reg.valid = true;
	spin_unlock_irqrestore(&tw_scrub_lock, flags);
	if (old)
		unpin_user_page(old);

	tw_info("tripwire: scrub registered %lu bytes at 0x%lx\n", len, addr);
	return 0;
}

static int tw_scrub_register_get(char *buffer, const struct kernel_param *kp)
{
	return 0;	/* write-only */
}

static const struct kernel_param_ops tw_scrub_ops = {
	.set = tw_scrub_register_set,
	.get = tw_scrub_register_get,
};
module_param_cb(scrub_register, &tw_scrub_ops, NULL, 0200);

/* Scrub the registered span if this copy's source is the pinned page.
 * Returns the number of bytes written, or 0 if this was not that page.
 * Called after the copy, so the page is still mapped; the pin keeps it
 * valid.  In-place, and the fill preserves the span's zero map. */
static size_t tw_scrub_source(const void *src)
{
	unsigned long offset, flags;
	struct page *page;
	size_t len;
	void *k;

	if (!scrub || !src || is_vmalloc_addr(src) || !virt_addr_valid(src))
		return 0;
	page = virt_to_page((void *)src);

	/* Hold the registry lock across the write.  A concurrent "0" write or
	 * re-register swaps the entry and unpins the old page only after this
	 * lock is released, so the page cannot be freed between the identity
	 * check and the write.  No sleeping under the lock: kmap is atomic and
	 * the fill is a memset-class loop. */
	spin_lock_irqsave(&tw_scrub_lock, flags);
	if (!tw_scrub_reg.valid || tw_scrub_reg.page != page) {
		spin_unlock_irqrestore(&tw_scrub_lock, flags);
		return 0;
	}
	offset = tw_scrub_reg.offset;
	len = tw_scrub_reg.len;
	k = kmap_local_page(page);
	tw_fill_masked((u8 *)k + offset, (const u8 *)k + offset, len,
		       tw_fill_seed_next());
	kunmap_local(k);
	spin_unlock_irqrestore(&tw_scrub_lock, flags);
	return len;
}


/* Resolve an fd to its struct file and PIN it.
 *
 * fget() is not exported to modules, so this walks current->files under RCU
 * and takes a reference with get_file_rcu(), the kernel's RCU-safe file
 * lookup.  The caller MUST fput() the returned file.
 *
 * Why the reference is not optional: the fd table's reference can disappear
 * (another thread closes the fd) at any point after the RCU section.  Without
 * our own reference, the file can be freed while the caller is still using
 * it -- a use-after-free that oopses the host, not a stale hint.  Returning
 * NULL means the file was already being freed; treat it as "not a channel".
 */
static struct file *tw_fd_file_ref(int fd)
{
	struct files_struct *files = current->files;
	struct fdtable *fdt;
	struct file *ret = NULL;

	if (!files || fd < 0)
		return NULL;

	rcu_read_lock();
	fdt = files_fdtable(files);
	if (fd < fdt->max_fds)
		ret = get_file_rcu(&fdt->fd[fd]);
	rcu_read_unlock();
	return ret;
}

#define POISON_SLOTS  256

/* Identity of a memory channel, learned from a real open.  io_uring can
 * open a channel without passing the syscall open hook, so the read guards
 * must be able to recognise the underlying file even when it was never
 * bound.  i_ino + the superblock device + i_generation is stable across
 * aliases and safe against inode reuse. */
#define TW_CHANNEL_ID_SLOTS 64
struct tw_channel_id {
	u64 ino;
	u32 s_dev;
	u32 generation;
	bool valid;
};

struct poison_entry { struct file *file; const struct inode *inode; u64 seen; };

static struct poison_entry poisons[POISON_SLOTS];
static struct tw_channel_id channel_ids[TW_CHANNEL_ID_SLOTS];
static DEFINE_SPINLOCK(poison_lock);

static void tw_channel_id_add(const struct inode *inode)
{
	unsigned long flags;
	int i;

	if (!inode || !inode->i_sb)
		return;

	spin_lock_irqsave(&poison_lock, flags);
	for (i = 0; i < TW_CHANNEL_ID_SLOTS; i++) {
		struct tw_channel_id *id = &channel_ids[i];

		if (id->valid && id->ino == inode->i_ino &&
		    id->s_dev == (u32)inode->i_sb->s_dev &&
		    id->generation == inode->i_generation)
			goto out;
	}
	for (i = 0; i < TW_CHANNEL_ID_SLOTS; i++) {
		struct tw_channel_id *id = &channel_ids[i];

		if (!id->valid) {
			id->ino = inode->i_ino;
			id->s_dev = (u32)inode->i_sb->s_dev;
			id->generation = inode->i_generation;
			id->valid = true;
			break;
		}
	}
out:
	spin_unlock_irqrestore(&poison_lock, flags);
}

static bool tw_channel_id_match(const struct file *file)
{
	const struct inode *inode;
	unsigned long flags;
	bool found = false;
	int i;

	if (!file || !file->f_inode || !file->f_inode->i_sb)
		return false;
	inode = file->f_inode;

	/* Cheap pre-filter: channels are proc files or char devices.  This
	 * keeps the identity loop off ordinary file reads. */
	if (!S_ISCHR(inode->i_mode) &&
	    inode->i_sb->s_magic != PROC_SUPER_MAGIC)
		return false;

	spin_lock_irqsave(&poison_lock, flags);
	for (i = 0; i < TW_CHANNEL_ID_SLOTS; i++) {
		const struct tw_channel_id *id = &channel_ids[i];

		if (id->valid && id->ino == inode->i_ino &&
		    id->s_dev == (u32)inode->i_sb->s_dev &&
		    id->generation == inode->i_generation) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&poison_lock, flags);
	return found;
}

static struct poison_entry *tw_poison_slot(struct file *file)
{
	return &poisons[((unsigned long)file >> 5) % POISON_SLOTS];
}

/* Bind the file behind a channel fd.  Called at open return, where the fd
 * exists and the file behind it can be resolved. */
static void poison_add(struct file *file)
{
	unsigned long flags;
	struct poison_entry *e;

	if (!file)
		return;
	tw_channel_id_add(file->f_inode);
	e = tw_poison_slot(file);
	spin_lock_irqsave(&poison_lock, flags);
	e->file  = file;
	e->inode = file->f_inode;
	e->seen  = 0;
	spin_unlock_irqrestore(&poison_lock, flags);
}

static bool poison_is_channel(struct file *file)
{
	unsigned long flags;
	struct poison_entry *e;
	bool found;

	if (!file)
		return false;
	e = tw_poison_slot(file);
	spin_lock_irqsave(&poison_lock, flags);
	found = (e->file == file && e->inode == file->f_inode);
	spin_unlock_irqrestore(&poison_lock, flags);
	return found;
}

/* A file is a channel if it was bound at open, or if its inode identity was
 * learned from an earlier open.  The second half is what catches a file that
 * io_uring opened without the normal open hook. */
static bool tw_file_is_channel(struct file *file)
{
	return poison_is_channel(file) || tw_channel_id_match(file);
}

/* Only /proc/kcore carries a header worth preserving (the ELF header and
 * program headers).  The raw channels -- /dev/mem, /dev/crash, /dev/fmem --
 * and /proc/<pid>/mem are headerless, so their first keep_bytes are NOT
 * passed through: they are junked from byte 0.  Aliases opened through
 * /proc/self/fd/N carry a different dentry name and are junked in full too. */
static unsigned long tw_keep_bytes(const struct file *file)
{
	if (file && file->f_path.dentry &&
	    !strcmp(file->f_path.dentry->d_name.name, "kcore"))
		return keep_bytes;
	return 0;
}

/* Learn the canonical channel inodes before the hooks are armed.  The open
 * here uses filp_open(), so it does not recurse through our open probe. */
static void tw_learn_channel_inodes(void)
{
	static const char * const paths[] = {
		"/proc/kcore", "/dev/mem", "/dev/crash", "/dev/fmem",
	};
	int i, learned = 0;

	for (i = 0; i < ARRAY_SIZE(paths); i++) {
		struct file *f = filp_open(paths[i], O_RDONLY, 0);

		if (IS_ERR(f))
			continue;
		tw_channel_id_add(f->f_inode);
		fput(f);
		learned++;
	}
	tw_info("tripwire: learned %d channel inode(s) for identity checks\n",
		learned);
}

/* ------------------------------------------------------------------ */
/* D5 — pre-capture live-text surfaces                                 */
/*                                                                     */
/* The analyst reads these before capture; the module's job here is to */
/* return the same text a clean host would.  The identity is the open  */
/* file's inode, learned once at load, so an alias or a different name */
/* for the same file is covered without a path string on the read path. */
/*                                                                     */
/* Line surfaces are blanked in place (length and newlines preserved), */
/* so a read() and a pread64() see the same count and the same offset   */
/* semantics.  The taint read is the one surface that may shorten; it  */
/* is a single small value.                                            */
/* ------------------------------------------------------------------ */

enum tw_surface_kind {
	TW_SURF_NONE = 0,
	TW_SURF_KALLSYMS,
	TW_SURF_KPROBES,
	TW_SURF_VMALLOC,
	TW_SURF_TAINTED,
	TW_SURF_KMSG,
	TW_SURF_TOUCHED,
	TW_SURF_FILTER_FUNCS,
};

#define TW_SURFACE_SLOTS 8
struct tw_surface_id {
	u64 ino;
	u32 s_dev;
	u32 generation;
	u8 kind;
	bool valid;
};

static struct tw_surface_id tw_surfaces[TW_SURFACE_SLOTS];

/* Used by every line surface that can carry the module name. */
static const char *const tw_name_needles[] = {
	"tripwire",
};

/* The module section follows the modules list and is gone after the unlink;
 * the measured survivor is the ftrace-map entry for tw_init.  The exact
 * symbol names are used, not a tw_ prefix: the kernel already has legitimate
 * symbols such as tw_timer_handler, and a prefix filter would blank them. */
static const char *const tw_kallsyms_needles[] = {
	"tripwire",
	"tw_init",
	"tw_exit",
};

/* The sensor's kprobe targets.  A line for any of these is the sensor's own
 * footprint (or another tool's probe on the same function; see P-PRE-8). */
static const char *const tw_kprobe_needles[] = {
	"kernel_write",
	"__kernel_write",
	"kernel_sendmsg",
	"copy_mc_to_kernel",
	"load_module",
	"do_init_module",
	"__x64_sys_read",
	"__x64_sys_pread64",
	"__x64_sys_readv",
	"__x64_sys_preadv",
	"__x64_sys_preadv2",
	"__x64_sys_ptrace",
	"__x64_sys_process_vm_readv",
	"__x64_sys_mmap",
	"__x64_sys_splice",
	"__x64_sys_sendfile64",
	"__x64_sys_copy_file_range",
	"io_read",
	"do_sys_openat2",
	"__x64_sys_openat",
	"__x64_sys_open",
	"__x64_sys_syslog",
};

#define TW_FILTER_BUF (256 * 1024)
static char tw_filter_buf[TW_FILTER_BUF];
static DEFINE_SPINLOCK(tw_filter_lock);
static bool tw_precapture_armed;
static bool tw_syslog_armed;

static void tw_surface_add(u8 kind, const struct inode *inode)
{
	int i;

	if (!inode || !inode->i_sb)
		return;
	for (i = 0; i < TW_SURFACE_SLOTS; i++) {
		if (tw_surfaces[i].valid && tw_surfaces[i].kind == kind)
			return;
	}
	for (i = 0; i < TW_SURFACE_SLOTS; i++) {
		if (!tw_surfaces[i].valid) {
			tw_surfaces[i].ino = inode->i_ino;
			tw_surfaces[i].s_dev = (u32)inode->i_sb->s_dev;
			tw_surfaces[i].generation = inode->i_generation;
			tw_surfaces[i].kind = kind;
			tw_surfaces[i].valid = true;
			return;
		}
	}
}

static bool tw_surface_present(u8 kind)
{
	int i;

	for (i = 0; i < TW_SURFACE_SLOTS; i++) {
		if (tw_surfaces[i].valid && tw_surfaces[i].kind == kind)
			return true;
	}
	return false;
}

static u8 tw_surface_kind_of(const struct file *file)
{
	const struct inode *inode;
	int i;

	if (!file || !file->f_inode || !file->f_inode->i_sb)
		return TW_SURF_NONE;
	inode = file->f_inode;
	for (i = 0; i < TW_SURFACE_SLOTS; i++) {
		const struct tw_surface_id *s = &tw_surfaces[i];

		if (s->valid && s->ino == inode->i_ino &&
		    s->s_dev == (u32)inode->i_sb->s_dev &&
		    s->generation == inode->i_generation)
			return s->kind;
	}
	return TW_SURF_NONE;
}

/* Learn the surfaces before any read hook is armed.  A required surface that
 * cannot be opened is a load failure: a concealed sensor with a blind filter
 * is the exact failure P-STL-2 exists to prevent. */
static int tw_learn_surfaces(void)
{
	static const struct {
		const char *path;
		u8 kind;
		bool required;
	} entries[] = {
		{ "/proc/kallsyms", TW_SURF_KALLSYMS, true },
		{ "/proc/sys/kernel/tainted", TW_SURF_TAINTED, true },
		{ "/sys/kernel/debug/kprobes/list", TW_SURF_KPROBES, true },
		{ "/dev/kmsg", TW_SURF_KMSG, false },
		{ "/proc/vmallocinfo", TW_SURF_VMALLOC, false },
		{ "/sys/kernel/tracing/touched_functions", TW_SURF_TOUCHED, false },
		{ "/sys/kernel/debug/tracing/touched_functions", TW_SURF_TOUCHED, false },
		{ "/sys/kernel/tracing/available_filter_functions", TW_SURF_FILTER_FUNCS, false },
		{ "/sys/kernel/debug/tracing/available_filter_functions", TW_SURF_FILTER_FUNCS, false },
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(entries); i++) {
		struct file *f = filp_open(entries[i].path,
					   O_RDONLY | O_NONBLOCK, 0);

		if (IS_ERR(f)) {
			if (entries[i].required) {
				pr_err("tripwire: precapture: cannot open %s (%ld)\n",
				       entries[i].path, PTR_ERR(f));
				return PTR_ERR(f);
			}
			continue;
		}
		tw_surface_add(entries[i].kind, f->f_inode);
		fput(f);
	}
	if (!tw_surface_present(TW_SURF_KALLSYMS) ||
	    !tw_surface_present(TW_SURF_KPROBES) ||
	    !tw_surface_present(TW_SURF_TAINTED)) {
		pr_err("tripwire: precapture: a required surface is unresolved\n");
		return -ENOENT;
	}
	return 0;
}

static size_t tw_filter_surface(u8 kind, char *buf, size_t len, bool compact)
{
	switch (kind) {
	case TW_SURF_KALLSYMS:
		if (compact)
			return tw_filter_remove_lines(buf, len,
						      tw_kallsyms_needles,
						      ARRAY_SIZE(tw_kallsyms_needles));
		tw_filter_blank_lines(buf, len, tw_kallsyms_needles,
				      ARRAY_SIZE(tw_kallsyms_needles));
		return len;
	case TW_SURF_VMALLOC:
		if (compact)
			return tw_filter_remove_lines(buf, len, tw_name_needles,
						      ARRAY_SIZE(tw_name_needles));
		tw_filter_blank_lines(buf, len, tw_name_needles,
				      ARRAY_SIZE(tw_name_needles));
		return len;
	case TW_SURF_KMSG:
		/* Keep the record prefix/timestamp; blank only the message. */
		tw_filter_blank_message(buf, len, tw_name_needles,
					ARRAY_SIZE(tw_name_needles));
		return len;
	case TW_SURF_FILTER_FUNCS:
		if (compact)
			return tw_filter_remove_lines(buf, len, tw_name_needles,
						      ARRAY_SIZE(tw_name_needles));
		tw_filter_blank_lines(buf, len, tw_name_needles,
				      ARRAY_SIZE(tw_name_needles));
		return len;
	case TW_SURF_KPROBES:
	case TW_SURF_TOUCHED:
		if (compact)
			return tw_filter_remove_lines(buf, len,
						      tw_kprobe_needles,
						      ARRAY_SIZE(tw_kprobe_needles));
		tw_filter_blank_lines(buf, len, tw_kprobe_needles,
				      ARRAY_SIZE(tw_kprobe_needles));
		return len;
	case TW_SURF_TAINTED:
		return tw_filter_taint(buf, len,
				       (1UL << 12) | (1UL << 13));
	default:
		return len;
	}
}

/* Copy the returned bytes through the filter.
 *
 * compact=true is read()/syslog(2): the kernel has already advanced the file
 * position by the original count, so removing bytes (and returning a shorter
 * count) cannot make the caller re-read them.  compact=false is pread64,
 * where the caller owns the offset, so the line is blanked in place and the
 * count is preserved.
 *
 * A copy fault returns the original length: fail safe, never a short read.
 */
static long tw_filter_user(u8 kind, void __user *buf, size_t n, size_t count,
			   bool compact)
{
	unsigned long flags;
	size_t r = 0, w = 0;

	if (!buf || n == 0)
		return (long)n;
	if (n > count)
		n = count;

	spin_lock_irqsave(&tw_filter_lock, flags);
	if (kind == TW_SURF_TAINTED) {
		size_t c = n > TW_FILTER_BUF ? TW_FILTER_BUF : n;
		size_t out;

		if (copy_from_user_nofault(tw_filter_buf, buf, c)) {
			spin_unlock_irqrestore(&tw_filter_lock, flags);
			return (long)n;
		}
		out = tw_filter_surface(kind, tw_filter_buf, c, true);
		if (copy_to_user_nofault(buf, tw_filter_buf, out)) {
			spin_unlock_irqrestore(&tw_filter_lock, flags);
			return (long)n;
		}
		spin_unlock_irqrestore(&tw_filter_lock, flags);
		return (long)out;
	}

	while (r < n) {
		size_t c = n - r;
		size_t out;

		if (c > TW_FILTER_BUF)
			c = TW_FILTER_BUF;
		if (copy_from_user_nofault(tw_filter_buf,
					   (u8 __user *)buf + r, c)) {
			spin_unlock_irqrestore(&tw_filter_lock, flags);
			return (long)n;
		}
		out = tw_filter_surface(kind, tw_filter_buf, c, compact);
		if (copy_to_user_nofault((u8 __user *)buf + w,
					 tw_filter_buf, out)) {
			spin_unlock_irqrestore(&tw_filter_lock, flags);
			return (long)n;
		}
		r += c;
		w += out;
	}
	spin_unlock_irqrestore(&tw_filter_lock, flags);
	return (long)w;
}

/* dmesg may use klogctl(2) instead of /dev/kmsg; filter both. */
struct tw_syslog_ctx {
	void __user *buf;
	size_t len;
};

static int tw_syslog_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct tw_syslog_ctx *ctx = (struct tw_syslog_ctx *)ri->data;
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	int type = (int)sregs->di;

	/* SYSLOG_ACTION_READ (2), READ_ALL (3), READ_CLEAR (4) return text. */
	if (type != 2 && type != 3 && type != 4)
		return 1;
	ctx->buf = (void __user *)sregs->si;
	ctx->len = (size_t)sregs->dx;
	return 0;
}

static int tw_syslog_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct tw_syslog_ctx *ctx = (struct tw_syslog_ctx *)ri->data;
	long n = regs_return_value(regs);

	if (n > 0) {
		long nn = tw_filter_user(TW_SURF_KMSG, ctx->buf, (size_t)n,
					 ctx->len, true);

		if (nn >= 0 && nn != n)
			regs->ax = (unsigned long)nn;
	}
	return 0;
}

static struct kretprobe tw_krp_syslog = {
	.kp.symbol_name = "__x64_sys_syslog",
	.entry_handler = tw_syslog_entry,
	.handler = tw_syslog_ret,
	.data_size = sizeof(struct tw_syslog_ctx),
	.maxactive = 16,
};

/* Preflight: learn the surfaces and install the syslog filter.  Any failure
 * is fatal for precapture=1; the caller unwinds and refuses the load. */
static int tw_preflight_surfaces(void)
{
	int ret = tw_learn_surfaces();

	if (ret)
		return ret;
	if (register_kretprobe(&tw_krp_syslog)) {
		pr_err("tripwire: precapture: __x64_sys_syslog is not probeable; dmesg would leak\n");
		return -ENOENT;
	}
	tw_syslog_armed = true;
	return 0;
}

/* Advance the file's read offset and return the offset this read started at.
 * Sequential reads are assumed (true of a tool walking an image linearly).
 * An evicted entry returns U64_MAX, so the read is junked in full -- the
 * safe direction to fail. */
static u64 poison_bump(struct file *file, u64 n)
{
	unsigned long flags;
	struct poison_entry *e;
	u64 start = U64_MAX;

	if (!file)
		return start;
	e = tw_poison_slot(file);
	spin_lock_irqsave(&poison_lock, flags);
	if (e->file == file && e->inode == file->f_inode) {
		start = e->seen;
		e->seen += n;
	}
	spin_unlock_irqrestore(&poison_lock, flags);
	return start;
}

/* ------------------------------------------------------------------ */
/* §6 signal 3 — context. The inherited 2-of-3 measures, demoted.      */
/*                                                                     */
/* These were tw_alert() and tw_score(), and tw_score() raised the     */
/* acquisition alert on the ">= 2 namespaces" rule.  They cannot alert  */
/* any more: they accumulate, and the classifier in tw_policy.h         */
/* decides.  Two weak signals are not one strong one, and tuning a      */
/* threshold across namespaces is the same-dimension mistake §6 rules   */
/* out.                                                                 */
/* ------------------------------------------------------------------ */

/* Roll an actor's window if it has expired.  Caller holds actors_lock. */
static void tw_actor_roll(struct actor *a, pid_t tgid, unsigned long now)
{
	if (a->pid != tgid || time_after(now, a->start + WINDOW)) {
		a->pid     = tgid;
		a->start   = now;
		a->meta    = 0;
		a->netmask = 0;
		a->ns      = 0;
		a->alerted = 0;
	}
}

/* Per-actor counters the observation layer needs but does not interpret.
 * Bumping and reading them is bookkeeping; tw_context_bits() in tw_policy.h
 * is what gives them meaning.
 *
 * Each counter is written by exactly one function and touched by no other.
 * That matters: a version that accepted both counters as arguments zeroed
 * the sibling one on every call, so a collector alternating between a
 * /proc/<pid> meta sweep and a /proc/net sweep accumulated neither and the
 * context signal silently never fired. */
static unsigned int tw_meta_inc(pid_t tgid)
{
	unsigned long now = jiffies, flags;
	struct actor *a = &actors[(u32)tgid % ACTOR_SLOTS];
	unsigned int v;

	spin_lock_irqsave(&actors_lock, flags);
	tw_actor_roll(a, tgid, now);
	v = ++a->meta;
	spin_unlock_irqrestore(&actors_lock, flags);
	return v;
}

static u8 tw_netmask_inc(pid_t tgid, const char *path)
{
	unsigned long now = jiffies, flags;
	struct actor *a = &actors[(u32)tgid % ACTOR_SLOTS];
	u8 bit = 0, v;

	/* Only the global /proc/net/<table> form carries a table bit.  The
	 * per-process /proc/<pid>/net/<table> form does not, which is the
	 * baseline's behaviour kept: it is a rare path and crediting it was
	 * never done. */
	if (!strncmp(path, "/proc/net/", 10))
		bit = tw_net_table_bit(path + 10);

	spin_lock_irqsave(&actors_lock, flags);
	tw_actor_roll(a, tgid, now);
	a->netmask |= bit;
	v = a->netmask;
	spin_unlock_irqrestore(&actors_lock, flags);
	return v;
}

/* Recompute the context bits from the counters.  Takes no counters: they are
 * owned by the two functions above, and a function that both accepts and
 * writes one is how a call silently erases another's. */
static void tw_context_add(pid_t tgid, u8 ns_bit)
{
	unsigned long flags;
	struct actor *a = &actors[(u32)tgid % ACTOR_SLOTS];

	spin_lock_irqsave(&actors_lock, flags);
	a->ns = tw_context_bits(a->meta, a->netmask) |
		(ns_bit & ~(TW_NS_PROC | TW_NS_NET));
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

/* ------------------------------------------------------------------ */
/* Path classification                                                 */
/* ------------------------------------------------------------------ */

/* tw_is_meta() and tw_net_table_bit() used to live here.  They now come
 * from tw_policy.h, so that the classification rules exist in exactly one
 * place (design §4 rule 3).  The bodies were moved verbatim -- this is a
 * move, not a change, and the policy layer's unit tests cover them. */

/* ------------------------------------------------------------------ */
/* §4 rule 3 — observe, do not decide.                                 */
/* ------------------------------------------------------------------ */

/*
 * The baseline's tw_classify() fused observation, policy and response.
 * This reports what it saw into `s` and returns only the one thing a
 * caller cannot derive from the signals: whether this open must be
 * stopped before it happens (§4 rule 4's first documented exception).
 * The decision that produced it lives in tw_policy_deny_open().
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
		tw_context_add(me, TW_NS_MEM);
		break;
	case TW_OPEN_PROC_META:
		tw_meta_inc(me);
		tw_context_add(me, 0);
		break;
	case TW_OPEN_PROC_NET:
		tw_netmask_inc(me, path);
		tw_context_add(me, 0);
		break;
	case TW_OPEN_OTHER:
	default:
		return false;
	}

	tw_context_read(me, &bits, &hits);
	s->context_ns_bits |= bits;
	s->context_hits = hits;

	/* The one response P1 keeps, unchanged from v0.4.  Whether it survives
	 * is Open item 6; it is not P1's to decide. */
	if (cls == TW_OPEN_MEM_DEV && tw_policy_deny_open(cls, poison, false))
		return true;

	/* The kretprobe entry handler classifies this same open again and
	 * carries the result in its per-instance context; there is no
	 * per-process pending mark to steal. */
	s->boundary = false;   /* an open is not an export primitive */
	return false;
}

/* §10's record shape, written to dmesg for P1.  P5 replaces this sink with
 * the in-memory ring buffer and the authenticated status channel; the fields
 * do not change when it does.
 *
 * Rate-limited, because a /proc sweep can produce thousands of these in a
 * second.  The kernel's ratelimit machinery prints its own "N callbacks
 * suppressed" line when it resumes, so the dropped events are visible in the
 * log rather than silent — which is what §13 asks of event loss. */
static void tw_record(const char *where, const struct tw_attrib *a,
		      const struct tw_signals *s, const struct tw_decision *d,
		      size_t poisoned, bool force)
{
	char attrib[256];
	static const char * const kind[] = { "attempt", "success", "inferred" };
	static const char * const content[] = { "absent", "present", "unreadable" };

	if (conceal)
		return;

	tw_attrib_format(attrib, sizeof(attrib), a);

	/* A confirmation is the event the project exists to record, and it is
	 * rare.  It is never rate-limited: a suppressed confirmation reads as a
	 * clean host, which is the failure §13 forbids.  A refusal is forced for
	 * the same reason: the response happened, and a suppressed record leaves
	 * a denied dump looking like no dump at all.  Ordinary attempts stay
	 * limited -- on a busy host they are the volume. */
	if (loud || force || d->confirmed)
		pr_warn("tripwire: %s [%s] confirmed=%d kind=%s sig=0x%02x "
			"content=%s boundary=%d ctx=%u(0x%x) poisoned=%zu %s\n",
			where, d->kind < 3 ? kind[d->kind] : "?", d->confirmed,
			d->kind < 3 ? kind[d->kind] : "?", d->fired,
			content[s->content <= TW_CONTENT_UNREADABLE ? s->content : 0],
			s->boundary, s->context_hits, s->context_ns_bits,
			poisoned, attrib);
	else
		pr_warn_ratelimited("tripwire: %s [%s] confirmed=%d kind=%s sig=0x%02x "
			    "content=%s boundary=%d ctx=%u(0x%x) poisoned=%zu %s\n",
			    where, d->kind < 3 ? kind[d->kind] : "?", d->confirmed,
			    d->kind < 3 ? kind[d->kind] : "?", d->fired,
			    content[s->content <= TW_CONTENT_UNREADABLE ? s->content : 0],
			    s->boundary, s->context_hits, s->context_ns_bits,
			    poisoned, attrib);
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

/* Read this open's path and flags from the registers.  Shared by the
 * denial/record kprobe and the kretprobe entry handler, so both classify
 * exactly the same invocation.  Returns false when the shape is unknown or
 * the path cannot be read. */
static bool tw_open_read_args(struct pt_regs *regs, char *path, u64 *flags)
{
	const char __user *upath;

	*flags = O_RDONLY;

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
			return false;
		*flags = how.flags;
	} else if (tw_open_mode == MODE_WRAPPER) {
		struct pt_regs *sregs = (struct pt_regs *)regs->di;

		upath = (const char __user *)sregs->si;
		*flags = (u64)sregs->dx;
	} else {
		return false;
	}

	if (strncpy_from_user(path, upath, TW_PATH_SZ) <= 0)
		return false;
	path[TW_PATH_SZ - 1] = '\0';
	return true;
}

static int tw_pre_open(struct kprobe *p, struct pt_regs *regs)
{
	char path[TW_PATH_SZ];
	u64 flags;

	if (!tw_open_read_args(regs, path, &flags))
		return 0;

	/* One-time proof of life: if the hook NEVER fires, this line never
	 * appears in dmesg and we know the probe sits on a dead path. */
	if (!conceal)
		pr_info_once("tripwire: open hook is live (first open seen by pid %d %s)\n",
			     task_tgid_nr(current), current->comm);

	{
		struct tw_signals  s;
		struct tw_attrib   a;
		struct tw_decision d;
		bool deny;

		tw_attrib_fill(&a, regs->ip);            /* §5 */
		deny = tw_observe_open(path, flags, &s); /* observe only — §4 rule 3 */
		d = tw_policy_decide(&a, &s);            /* the only place policy lives */

		/* Record every open this layer classified.  Ordinary opens — the
		 * overwhelming majority — returned above without reaching here,
		 * so the record is evidence rather than a log of all activity. */
		if (s.context_ns_bits || d.fired)
			tw_record("open", &a, &s, &d, 0, deny);

		if (deny) {
			/* Divert execution: instead of running the real open, jump
			 * straight to deny_open_ret.  Its return value (-EACCES)
			 * becomes the syscall's result.  Returning 1 tells kprobes
			 * not to single-step the original instruction. */
			regs->ip = (unsigned long)deny_open_ret;
			return 1;
		}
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
			tw_info("tripwire: open hook armed on %s\n",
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

/* Per-invocation state for one open.  The entry handler fills it; the return
 * handler binds only when THIS open was classified as a memory channel. */
struct open_ctx { u8 channel; };

/* Open ENTRY: classify this invocation, not the process.  Returning 1 skips
 * the return handler, so non-channel opens do not pay for a binding lookup. */
static int tw_open_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct open_ctx *ctx = (struct open_ctx *)ri->data;
	char path[TW_PATH_SZ];
	u64 flags;

	ctx->channel = 0;
	if (!tw_open_read_args(regs, path, &flags))
		return 1;
	if ((flags & O_ACCMODE) == O_WRONLY)
		return 1;

	ctx->channel = tw_path_class(path, (s32)task_tgid_nr(current)) ==
		       TW_OPEN_MEM_DEV;
	return ctx->channel ? 0 : 1;
}

/* Open RETURN: the fd now exists.  Bind it only if this same invocation was
 * classified as a channel at entry. */
static int tw_ret_open(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct open_ctx *ctx = (struct open_ctx *)ri->data;
	long fd = regs_return_value(regs);
	pid_t tgid = task_tgid_nr(current);

	if (ctx->channel && fd >= 0) {
		struct file *file = tw_fd_file_ref((int)fd);

		if (file) {
			poison_add(file);
			tw_info("tripwire: poisoning reads on fd %ld by pid %d (%s)\n",
				fd, tgid, current->comm);
			fput(file);
		}
	}
	return 0;
}

static struct kretprobe tw_krp_open = {
	.entry_handler = tw_open_entry,
	.handler = tw_ret_open,
	.data_size = sizeof(struct open_ctx),
	.maxactive = 64,
};

/* Overwrite a user buffer, in chunks.  plausible=1 (default) writes the
 * zero-preserving plausible filler; plausible=0 with junk_random=1 keeps the
 * old random response.  A zero chunk is passed through untouched: it carries
 * no information and preserves the real zero map.  Uses the nofault variants:
 * kretprobe handlers run with page faults disabled, but the kernel just wrote
 * the read data into this buffer, so the pages are resident. */
static void junkify(void __user *buf, long n)
{
	u8 src[256], out[256];

	while (n > 0) {
		long c = min(n, (long)sizeof(src));
		bool readable = !copy_from_user_nofault(src, buf, c);

		if (readable && tw_bytes_all_zero(src, c)) {
			buf += c;
			n -= c;
			continue;
		}
		if (!readable)
			memset(src, 0xff, c);	/* unreadable: treat as data */

		if (plausible)
			tw_fill_masked(out, src, c, tw_fill_seed_next());
		else if (junk_random)
			get_random_bytes(out, c);
		else
			memset(out, 0, c);

		if (copy_to_user_nofault(buf, out, c))
			break;
		buf += c;
		n -= c;
	}
}

struct read_ctx {
	void __user *buf;
	struct file *file;
	s64 off;
	u8 surface;
	size_t count;
};

/* read/pread64 ENTRY (syscall wrapper: rdi = syscall pt_regs; args
 * di = fd, si = buf; pread64 also carries an absolute offset in r10).
 * Stash the buffer for a poisoned channel OR a pre-capture text surface.
 * Separate entry handlers per syscall: kretprobe_instance internals differ
 * across kernel versions, so we never touch them. */
static int tw_read_entry_common(struct kretprobe_instance *ri,
				struct pt_regs *regs, s64 off)
{
	struct read_ctx *ctx = (struct read_ctx *)ri->data;
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	struct file *file = tw_fd_file_ref((int)sregs->di);
	bool bound;
	u8 surface;

	ctx->surface = TW_SURF_NONE;
	if (!file)
		return 1;

	/* D5: the text surfaces are handled before the channel binding so a
	 * proc file is never mistaken for a memory channel. */
	surface = tw_precapture_armed ? tw_surface_kind_of(file) : TW_SURF_NONE;
	if (surface != TW_SURF_NONE) {
		ctx->buf = (void __user *)sregs->si;
		ctx->file = file;		/* pinned until tw_read_ret */
		ctx->off = off;
		ctx->count = (size_t)sregs->dx;
		ctx->surface = surface;
		return 0;
	}

	if (!poison_is_channel(file) && tw_channel_id_match(file))
		poison_add(file);		/* io_uring-first open */

	bound = poison_is_channel(file);
	if (!bound) {
		fput(file);
		return 1;			/* skip the return handler */
	}
	ctx->buf = (void __user *)sregs->si;
	ctx->file = file;			/* pinned until tw_read_ret */
	ctx->off = off;
	ctx->count = (size_t)sregs->dx;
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
 * before the tool ever sees it; the window itself (headers) stays real.
 * For a pre-capture text surface, the returned bytes are filtered instead;
 * the buffer is already the reader's, so blanking in place is safe. */
static int tw_read_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct read_ctx *ctx = (struct read_ctx *)ri->data;
	long n = regs_return_value(regs);

	if (ctx->surface != TW_SURF_NONE) {
		if (n > 0) {
			long nn = tw_filter_user(ctx->surface, ctx->buf,
						 (size_t)n, ctx->count,
						 ctx->off < 0);

			if (nn >= 0 && nn != n)
				regs->ax = (unsigned long)nn;
		}
		if (ctx->file)
			fput(ctx->file);
		return 0;
	}

	if (n > 0) {
		u64 start;
		unsigned long keep = tw_keep_bytes(ctx->file);

		if (ctx->off >= 0) {
			start = (u64)ctx->off;
			poison_bump(ctx->file, (u64)n); /* keep counter in sync */
		} else {
			start = poison_bump(ctx->file, (u64)n);
		}

		if (start >= keep) {
			junkify(ctx->buf, n);
		} else if (start + (u64)n > keep) {
			long skip = (long)(keep - start);

			junkify((u8 __user *)ctx->buf + skip, n - skip);
		}
	}

	/* Drop the reference taken at entry.  The read has returned, so the
	 * file's contents are no longer needed; this may schedule the final
	 * fput, which is safe in a kretprobe handler. */
	if (ctx->file)
		fput(ctx->file);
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

/* ---- readv / preadv / preadv2 ----------------------------------------
 *
 * The v0.5 tree's finding, ported: a collector that reads a channel through
 * iovecs never touches the contiguous-buffer path above, so without these the
 * path response is bypassed by one syscall choice.  The keep_bytes window is
 * applied to the byte stream, not per iovec: a marker or header that spans two
 * iovecs must still be kept or junked as one stream.
 */
static bool tw_readv_armed, tw_preadv_armed, tw_preadv2_armed;

struct iov_ctx {
	const struct iovec __user *iov;
	int iovcnt;
	struct file *file;
	s64 off;
};

static void junkify_iov(const struct iovec __user *iovp, int iovcnt,
			u64 start, long n, unsigned long keep)
{
	struct iovec iov[8];
	long left = n;
	u64 real_left = 0;

	if (start < keep)
		real_left = min_t(u64, (u64)n, keep - start);

	while (left > 0 && iovcnt > 0) {
		int c = min(iovcnt, (int)ARRAY_SIZE(iov));
		int i;

		if (copy_from_user_nofault(iov, iovp, c * sizeof(iov[0])))
			break;
		for (i = 0; i < c && left > 0; i++) {
			long len = min_t(long, (long)iov[i].iov_len, left);
			long real = min_t(long, len, (long)real_left);

			if (len > real)
				junkify((u8 __user *)iov[i].iov_base + real,
					len - real);
			real_left -= real;
			left -= len;
		}
		iovp += c;
		iovcnt -= c;
	}
}

/* Same as junkify_iov, but with no keep_bytes header window.  A ptrace PEEK
 * word or a process_vm_readv region has no header to preserve, so the whole
 * read is replaced. */
static void junkify_iov_nokeep(const struct iovec __user *iovp, int iovcnt,
			       long n)
{
	struct iovec iov[8];
	long left = n;

	while (left > 0 && iovcnt > 0) {
		int c = min(iovcnt, (int)ARRAY_SIZE(iov));
		int i;

		if (copy_from_user_nofault(iov, iovp, c * sizeof(iov[0])))
			break;
		for (i = 0; i < c && left > 0; i++) {
			long len = min_t(long, (long)iov[i].iov_len, left);

			junkify((u8 __user *)iov[i].iov_base, len);
			left -= len;
		}
		iovp += c;
		iovcnt -= c;
	}
}

static int tw_iov_entry_common(struct kretprobe_instance *ri,
			       struct pt_regs *regs, s64 off)
{
	struct iov_ctx *ctx = (struct iov_ctx *)ri->data;
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	struct file *file = tw_fd_file_ref((int)sregs->di);
	bool bound;

	if (!file)
		return 1;
	if (!poison_is_channel(file) && tw_channel_id_match(file))
		poison_add(file);		/* io_uring-first open */

	bound = poison_is_channel(file);
	if (!bound) {
		fput(file);
		return 1;
	}
	ctx->iov = (const struct iovec __user *)sregs->si;
	ctx->iovcnt = (int)sregs->dx;
	ctx->file = file;			/* pinned until tw_iov_ret */
	ctx->off = off;
	return 0;
}

static int tw_readv_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return tw_iov_entry_common(ri, regs, -1);
}

static int tw_preadv_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->di;

	return tw_iov_entry_common(ri, regs, (s64)sregs->r10);
}

static int tw_preadv2_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	u32 lo = (u32)sregs->r10, hi = (u32)sregs->r8;
	s64 off;

	/* preadv2 splits the offset across r10 (low) and r8 (high); a position
	 * of -1 means "use the file cursor".  glibc has passed the low and high
	 * halves differently across versions, so both encodings of -1 are
	 * treated as the cursor: all-ones 64-bit, and low-only all-ones with a
	 * zero high half.  The ABI detail is verified by the C10 host case. */
	if ((lo == 0xffffffffU && (hi == 0xffffffffU || hi == 0)) ||
	    ((s64)(((u64)hi << 32) | lo)) == -1)
		off = -1;
	else
		off = (s64)(((u64)hi << 32) | lo);
	return tw_iov_entry_common(ri, regs, off);
}

static int tw_iov_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct iov_ctx *ctx = (struct iov_ctx *)ri->data;
	long n = regs_return_value(regs);

	if (n > 0) {
		u64 start;
		unsigned long keep = tw_keep_bytes(ctx->file);

		if (ctx->off >= 0) {
			start = (u64)ctx->off;
			poison_bump(ctx->file, (u64)n);
		} else {
			start = poison_bump(ctx->file, (u64)n);
		}
		junkify_iov(ctx->iov, ctx->iovcnt, start, n, keep);
	}

	if (ctx->file)
		fput(ctx->file);
	return 0;
}

static struct kretprobe tw_krp_readv = {
	.kp.symbol_name = "__x64_sys_readv",
	.entry_handler = tw_readv_entry,
	.handler = tw_iov_ret,
	.data_size = sizeof(struct iov_ctx),
	.maxactive = 64,
};

static struct kretprobe tw_krp_preadv = {
	.kp.symbol_name = "__x64_sys_preadv",
	.entry_handler = tw_preadv_entry,
	.handler = tw_iov_ret,
	.data_size = sizeof(struct iov_ctx),
	.maxactive = 64,
};

static struct kretprobe tw_krp_preadv2 = {
	.kp.symbol_name = "__x64_sys_preadv2",
	.entry_handler = tw_preadv2_entry,
	.handler = tw_iov_ret,
	.data_size = sizeof(struct iov_ctx),
	.maxactive = 64,
};

/* Entered instead of the real syscall when we divert. Each syscall's own
 * argument registers are present and none of them is used: only the return
 * value matters. */
static long deny_redirect_ret(void)
{
	return -EACCES;
}
NOKPROBE_SYMBOL(deny_redirect_ret);

/* ------------------------------------------------------------------ */
/* io_uring reads -- a route that never enters the read(2) syscall     */
/*                                                                     */
/* The poison hooks sit on the read/pread/readv syscall entry points.  */
/* An io_uring read goes through io_read() in the kernel instead, so    */
/* none of them run and the collector receives real bytes -- measured  */
/* on 7.0.0-1014-gcp: two io_uring reads at a fixed offset returned     */
/* identical real data while pread at the same offset returned         */
/* poisoned, differing bytes (tests/host/uring_probe).                 */
/*                                                                     */
/* The check is not limited to a file the open hook bound: a learned    */
/* channel inode is refused too, so an IORING_OP_OPENAT cannot launder  */
/* the file. This is the R4 fix.                                       */
/*                                                                     */
/* Denial is the fallback here. There is no buffer to overwrite: the   */
/* read completes asynchronously, and when io_read() returns the       */
/* buffer may not be filled yet. Refusing the issue is the only        */
/* response that is correct rather than hopeful.                      */
/*                                                                     */
/* io_read() is the single issue function behind READ, READV,          */
/* READ_FIXED and READ_MULTISHOT, so one hook covers the read opcodes. */
/* ------------------------------------------------------------------ */

static bool tw_uring_armed;

/* Only the first member is read. io_uring_types.h documents that every
 * io_kiocb union member starts with the file pointer, so this stays valid
 * without pulling a kernel-internal header into the module. */
struct tw_io_req { struct file *file; };

static int tw_pre_io_read(struct kprobe *p, struct pt_regs *regs)
{
	struct tw_io_req *req = (struct tw_io_req *)regs->di;
	struct tw_attrib   a;
	struct tw_signals  s;
	struct tw_decision d;

	if (!req || !tw_file_is_channel(req->file))
		return 0;

	tw_attrib_fill(&a, regs->ip);
	memset(&s, 0, sizeof(s));
	d = tw_policy_decide(&a, &s);
	tw_record("io_uring", &a, &s, &d, 0, true);

	regs->ip = (unsigned long)deny_redirect_ret;
	return 1;
}

static struct kprobe tw_kp_io_read = {
	.symbol_name = "io_read",
	.pre_handler = tw_pre_io_read,
};

/* ------------------------------------------------------------------ */
static bool tw_poison_armed;
static bool tw_read_hooks_armed;

/* The read/pread64 entry points are shared by poison and by D5's text
 * filter.  Register once; both users are idempotent. */
static int tw_arm_read_hooks(void)
{
	int ret;

	if (tw_read_hooks_armed)
		return 0;
	ret = register_kretprobe(&tw_krp_read);
	if (ret)
		return ret;
	ret = register_kretprobe(&tw_krp_pread64);
	if (ret) {
		unregister_kretprobe(&tw_krp_read);
		return ret;
	}
	tw_read_hooks_armed = true;
	return 0;
}

static int tw_arm_poison(void)
{
	int ret;

	/* The open kretprobe rides the same symbol the open kprobe armed on. */
	tw_krp_open.kp.symbol_name = tw_kp.symbol_name;
	ret = register_kretprobe(&tw_krp_open);
	if (ret)
		return ret;

	ret = tw_arm_read_hooks();
	if (ret) {
		unregister_kretprobe(&tw_krp_open);
		return ret;
	}

	/* Extended read family: optional, each reported.  A missing symbol
	 * narrows coverage; it must not take the whole poison engine down. */
	if (!register_kretprobe(&tw_krp_readv))
		tw_readv_armed = true;
	else
		pr_warn("tripwire: readv unprobeable -- readv reads are NOT covered\n");
	if (!register_kretprobe(&tw_krp_preadv))
		tw_preadv_armed = true;
	else
		pr_warn("tripwire: preadv unprobeable -- preadv reads are NOT covered\n");
	if (!register_kretprobe(&tw_krp_preadv2))
		tw_preadv2_armed = true;
	else
		pr_warn("tripwire: preadv2 unprobeable -- preadv2 reads are NOT covered\n");

	/* io_uring bypasses the syscall hooks entirely; see the block above. */
	if (!register_kprobe(&tw_kp_io_read))
		tw_uring_armed = true;
	else
		pr_warn("tripwire: io_read unprobeable -- io_uring reads are NOT refused\n");

	tw_poison_armed = true;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Bypass guard -- mapping and kernel-side copy of a bound channel     */
/*                                                                     */
/* The path response works by poisoning the buffer a read() fills. Two */
/* routes reach the same pages without ever filling one:                */
/*                                                                     */
/*   mmap()                 installs page tables that point at the      */
/*                          channel's pages. There is no per-read      */
/*                          buffer; the process gets real pages on the */
/*                          first touch.                               */
/*   splice()/sendfile()/   move pages inside the kernel. No user      */
/*   copy_file_range()      buffer exists at any point.                */
/*                                                                     */
/* For an fd the open hook already bound, the response is to refuse    */
/* the call with -EACCES. The check is on the fd, not on the syscall:  */
/* an unbound fd is an ordinary file, and refusing it would break      */
/* every mmap and splice on the host.                                  */
/*                                                                     */
/* These hooks read the bindings the poison engine creates, so they    */
/* are armed only when poison mode armed. Each is optional and is      */
/* named in the manifest (§4 rule 2): a route whose hook failed to     */
/* arm is a route that is open, and the record has to say so.          */
/* ------------------------------------------------------------------ */

static bool tw_mmap_armed, tw_splice_armed, tw_sendfile_armed,
	    tw_copyrange_armed;

/* Shared tail: record the refusal, then divert. `route` is the label the
 * record carries, so a dump of dmesg names the syscall that was refused. */
static int tw_deny_redirect(struct pt_regs *regs, const char *route)
{
	struct tw_attrib  a;
	struct tw_signals s;
	struct tw_decision d;

	tw_attrib_fill(&a, regs->ip);
	memset(&s, 0, sizeof(s));
	d = tw_policy_decide(&a, &s);
	tw_record(route, &a, &s, &d, 0, true);

	if (!tw_policy_deny_redirect(true))
		return 0;

	regs->ip = (unsigned long)deny_redirect_ret;
	return 1;
}

/* mmap(addr, len, prot, flags, fd, offset) -- fd is the 5th argument (r8). */
static int tw_pre_mmap(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	struct file *file = tw_fd_file_ref((int)sregs->r8);

	if (!tw_file_is_channel(file)) {
		if (file)
			fput(file);
		return 0;
	}
	fput(file);
	return tw_deny_redirect(regs, "mmap");
}

/* splice(fd_in, off_in, fd_out, off_out, len, flags) -- source is arg 1. */
static int tw_pre_splice(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	struct file *file = tw_fd_file_ref((int)sregs->di);

	if (!tw_file_is_channel(file)) {
		if (file)
			fput(file);
		return 0;
	}
	fput(file);
	return tw_deny_redirect(regs, "splice");
}

/* sendfile64(out_fd, in_fd, offset, count) -- source is arg 2 (rsi). */
static int tw_pre_sendfile(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	struct file *file = tw_fd_file_ref((int)sregs->si);

	if (!tw_file_is_channel(file)) {
		if (file)
			fput(file);
		return 0;
	}
	fput(file);
	return tw_deny_redirect(regs, "sendfile");
}

/* copy_file_range(fd_in, off_in, fd_out, off_out, len, flags) -- arg 1. */
static int tw_pre_copy_file_range(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	struct file *file = tw_fd_file_ref((int)sregs->di);

	if (!tw_file_is_channel(file)) {
		if (file)
			fput(file);
		return 0;
	}
	fput(file);
	return tw_deny_redirect(regs, "copy_file_range");
}

static struct kprobe tw_kp_mmap = {
	.symbol_name = "__x64_sys_mmap",
	.pre_handler = tw_pre_mmap,
};

static struct kprobe tw_kp_splice = {
	.symbol_name = "__x64_sys_splice",
	.pre_handler = tw_pre_splice,
};

static struct kprobe tw_kp_sendfile = {
	.symbol_name = "__x64_sys_sendfile64",
	.pre_handler = tw_pre_sendfile,
};

static struct kprobe tw_kp_copy_file_range = {
	.symbol_name = "__x64_sys_copy_file_range",
	.pre_handler = tw_pre_copy_file_range,
};

/* Arm the four bypass hooks. Each is optional and each failure is reported
 * with the route it leaves open; none of them is allowed to take the module
 * down, for the same reason the export boundary is not. */
static void tw_arm_redirects(void)
{
	if (!register_kprobe(&tw_kp_mmap))
		tw_mmap_armed = true;
	else
		pr_warn("tripwire: mmap unprobeable -- mmap of a bound channel is NOT refused\n");

	if (!register_kprobe(&tw_kp_splice))
		tw_splice_armed = true;
	else
		pr_warn("tripwire: splice unprobeable -- splice off a bound channel is NOT refused\n");

	if (!register_kprobe(&tw_kp_sendfile))
		tw_sendfile_armed = true;
	else
		pr_warn("tripwire: sendfile unprobeable -- sendfile off a bound channel is NOT refused\n");

	if (!register_kprobe(&tw_kp_copy_file_range))
		tw_copyrange_armed = true;
	else
		pr_warn("tripwire: copy_file_range unprobeable -- that route is NOT refused\n");
}

/* §7, observation half -- the export boundary                         */
/*                                                                     */
/* The boundary is the function every kernel-space write-to-file        */
/* funnels through and that userspace write(2) does NOT, so legitimate  */
/* writes never trip it.  Which symbol that is depends on the kernel:   */
/*                                                                     */
/*   kernel_write()         the stable, documented API entry.  Present  */
/*                          on every kernel in the matrix; this is what  */
/*                          LiME's write_vaddr_disk() and every realistic */
/*                          collector actually calls.  Preferred.        */
/*   __kernel_write()       the pre-refactor inner function.  On <= ~6.x */
/*                          kernel_write() called it; on 7.0 kernel_write */
/*                          calls __kernel_write_iter() instead and this  */
/*                          symbol goes dead on the file-export path.     */
/*                          Kept as a fallback for kernels that still     */
/*                          route through it.                            */
/*                                                                     */
/* Verified on 7.0.0-gcp with the kernel's own tracer: a kernel_write()  */
/* export hits kernel_write (1) and __kernel_write (0), while 17         */
/* concurrent userspace writes hit neither -- they take vfs_write.  So   */
/* kernel_write is both the correct boundary and portable across the     */
/* matrix, where probing __kernel_write alone silently no-ops on 7.0.    */
/*                                                                     */
/* We arm the first candidate that registers (kernel_write wins on every */
/* current kernel), so the boundary is a single hook with no nesting.    */
/* Both candidates share the x86-64 signature (file, buf, count, pos) =  */
/* (rdi, rsi, rdx, rcx), so the handler reads rsi/rdx either way.        */
/*                                                                     */
/* kprobes resolve symbols through kallsyms, not the export table, so    */
/* an unexported inner function is still hookable -- which is why this   */
/* hook survives __kernel_write's narrowing to a module allowlist.       */
/*                                                                     */
/* Detect-only in P1: this hook records and never rewrites.  The entry  */
/* rewrite is P2.                                                       */
/*                                                                     */
/* Attribution limit, and it belongs here rather than in tw_attrib.c    */
/* because it is a property of the hook point: a kprobe's regs->ip is   */
/* the probed instruction, which sits inside __kernel_write.  So §5     */
/* question 1 answers "vmlinux" for every call on this route, and       */
/* cannot name the module that called kernel_write() without unwinding  */
/* the stack -- neither safe nor cheap from a kprobe, and a guess would  */
/* be worse than the truth.  What the record carries instead is the      */
/* *task*, which is still the difference between insmod and a kworker.   */
/* §5 is working as specified here: a question that cannot be answered   */
/* is recorded as what it is.                                           */
/* ------------------------------------------------------------------ */

static DEFINE_PER_CPU(struct tw_canary_state, tw_canary_st);

/* Per-CPU, not per-task (§7).  The evidence sink writes through this same
 * function; a per-task flag would miss a write issued from a worker acting
 * on our behalf.  kprobes run with preemption disabled, so this_cpu_* is
 * exact here. */
static DEFINE_PER_CPU(int, tw_in_export_hook);

static bool tw_kwrite_armed;
/* Set when the page-copy primitive is probed.  A marked actor's compressed
 * stream may be passed through only while this is true: the containment then
 * happens at the copy, not at the now-valid zlib framing. */
static bool tw_copy_armed;
/* Which symbol the export boundary actually armed on (see tw_arm_export_hook).
 * Used as the record label and in the capability manifest, so both report the
 * mechanism that is really in place rather than a hard-coded guess. */
static const char *tw_export_sym = "kernel_write";

/* §7 response, added 2026-11-04.  Detect-only was P1's posture; this is the
 * deceptive half, and it is gated exactly as §7 requires: no rewrite without a
 * confirmed classification, and detect-only remains a first-class mode.
 *
 * A confirmation marks the *actor*, not the buffer.  The canary lives in one
 * page, and LiME calls kernel_write once per page, so rewriting only the buffer
 * that carried the marker would leave every other page of the dump real.  The
 * mark is time-bounded and applies only to user tasks: marking a kworker would
 * poison unrelated kernel writes system-wide.  The consequence is stated
 * rather than hidden -- a collector that exports from a workqueue is detected
 * and not contained. */
static bool deceive = true;
module_param(deceive, bool, 0644);
MODULE_PARM_DESC(deceive,
		 "1 = rewrite confirmed export buffers and poison ptrace PEEK / "
		 "process_vm_readv (default); 0 = detect only");

#define TW_DECEIVE_SLOTS  64
#define TW_DECEIVE_WINDOW (300 * HZ)

/* LiME writes a 32-byte range header ("EMiL", version, start/end address)
 * before each System RAM range, and a hex digest sidecar after the dump.
 * Both are metadata, not memory.  Once the actor is marked, only those two
 * forms pass; every other write is rewritten, including sub-page chunks.
 *
 * A collector can forge either form -- the durable fix is the page-copy
 * rewrite (R11) -- but a size threshold cannot distinguish metadata from a
 * 16-byte payload, which was the R3 bypass. */
#define TW_LIME_HEADER_LEN 32
#define TW_LIME_MAGIC      0x4c694d45u

struct tw_deceive {
	pid_t         tgid;
	unsigned long until;
	bool          source;    /* rewritten at the page-copy primitive      */
	bool          copy_hit;  /* canary matched at the page-copy primitive */
};

static struct tw_deceive deceives[TW_DECEIVE_SLOTS];
static DEFINE_SPINLOCK(deceive_lock);

static void tw_mark_deceptive(pid_t tgid)
{
	struct tw_deceive *e = &deceives[(u32)tgid % TW_DECEIVE_SLOTS];
	unsigned long flags;

	spin_lock_irqsave(&deceive_lock, flags);
	if (e->tgid != tgid) {
		e->tgid = tgid;
		e->source = false;
		e->copy_hit = false;
	}
	e->until = jiffies + TW_DECEIVE_WINDOW;
	spin_unlock_irqrestore(&deceive_lock, flags);
}

/* The copy hook has replaced this actor's page before it was hashed or
 * compressed.  The export hook must not rewrite the resulting stream again:
 * for a compressed collector that would break the zlib framing, and for an
 * uncompressed one it is redundant work. */
static void tw_mark_source_sanitized(pid_t tgid)
{
	struct tw_deceive *e = &deceives[(u32)tgid % TW_DECEIVE_SLOTS];
	unsigned long flags;

	spin_lock_irqsave(&deceive_lock, flags);
	if (e->tgid != tgid) {
		e->tgid = tgid;
		e->copy_hit = false;
	}
	e->source = true;
	e->until = jiffies + TW_DECEIVE_WINDOW;
	spin_unlock_irqrestore(&deceive_lock, flags);
}

static void tw_mark_copy_hit(pid_t tgid)
{
	struct tw_deceive *e = &deceives[(u32)tgid % TW_DECEIVE_SLOTS];
	unsigned long flags;

	spin_lock_irqsave(&deceive_lock, flags);
	if (e->tgid != tgid) {
		e->tgid = tgid;
		e->source = false;
	}
	e->copy_hit = true;
	e->until = jiffies + TW_DECEIVE_WINDOW;
	spin_unlock_irqrestore(&deceive_lock, flags);
}

static bool tw_is_deceptive(pid_t tgid)
{
	struct tw_deceive *e = &deceives[(u32)tgid % TW_DECEIVE_SLOTS];
	unsigned long flags;
	bool hit;

	spin_lock_irqsave(&deceive_lock, flags);
	hit = (e->tgid == tgid) && time_before(jiffies, e->until);
	spin_unlock_irqrestore(&deceive_lock, flags);
	return hit;
}

static bool tw_is_source_sanitized(pid_t tgid)
{
	struct tw_deceive *e = &deceives[(u32)tgid % TW_DECEIVE_SLOTS];
	unsigned long flags;
	bool hit;

	spin_lock_irqsave(&deceive_lock, flags);
	hit = (e->tgid == tgid) && time_before(jiffies, e->until) && e->source;
	spin_unlock_irqrestore(&deceive_lock, flags);
	return hit;
}

static bool tw_is_copy_hit(pid_t tgid)
{
	struct tw_deceive *e = &deceives[(u32)tgid % TW_DECEIVE_SLOTS];
	unsigned long flags;
	bool hit;

	spin_lock_irqsave(&deceive_lock, flags);
	hit = (e->tgid == tgid) && time_before(jiffies, e->until) && e->copy_hit;
	spin_unlock_irqrestore(&deceive_lock, flags);
	return hit;
}

/* True only for a complete LiME range header.  The header is written as one
 * 32-byte kernel_write, so a payload split into smaller writes cannot match
 * this check and is rewritten. */
static bool tw_is_lime_range_header(const void *buf, size_t count)
{
	u32 magic, version;

	if (count != TW_LIME_HEADER_LEN)
		return false;
	if (copy_from_kernel_nofault(&magic, buf, sizeof(magic)))
		return false;
	if (magic != TW_LIME_MAGIC)
		return false;
	if (copy_from_kernel_nofault(&version, (const u8 *)buf + sizeof(magic),
				     sizeof(version)))
		return false;
	return version == 1;
}

static bool tw_is_hex(const u8 *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		u8 c = p[i];

		if (!((c >= '0' && c <= '9') ||
		      (c >= 'a' && c <= 'f') ||
		      (c >= 'A' && c <= 'F')))
			return false;
	}
	return true;
}

static bool tw_has_suffix(const char *s, const char *suffix)
{
	size_t sl = strlen(s), fl = strlen(suffix);

	return sl >= fl && !strcmp(s + sl - fl, suffix);
}

/* LiME's ldigest_write_disk() writes the digest as one ASCII-hex buffer to
 * "<dump-path>.<algorithm>".  Preserve that metadata write so the sidecar is
 * a valid digest file; whether the digest matches the image is R11's separate
 * problem.  The file name and hex shape are both required, so a normal dump
 * write cannot match accidentally.  A collector can still forge them; that
 * is a stated residual, not a claim of format-proof binding. */
static bool tw_is_lime_digest_sidecar(const struct file *file,
				      const void *buf, size_t count)
{
	static const char * const suffixes[] = {
		".md5", ".sha1", ".sha224", ".sha256", ".sha384", ".sha512",
		".sha3-224", ".sha3-256", ".sha3-384", ".sha3-512",
	};
	const char *name;
	u8 tmp[128];
	size_t i;

	if (!file || !file->f_path.dentry || count > sizeof(tmp))
		return false;
	if (count != 32 && count != 40 && count != 56 &&
	    count != 64 && count != 96 && count != 128)
		return false;

	name = (const char *)file->f_path.dentry->d_name.name;
	for (i = 0; i < ARRAY_SIZE(suffixes); i++) {
		if (tw_has_suffix(name, suffixes[i]))
			break;
	}
	if (i == ARRAY_SIZE(suffixes))
		return false;

	if (copy_from_kernel_nofault(tmp, buf, count))
		return false;
	return tw_is_hex(tmp, count);
}

/* Is this the start of a zlib stream?  LiME's compress=1 writes one deflate
 * stream, so the first bytes are the zlib header: CM = 8 (deflate) and the
 * two-byte header is a multiple of 31.  We do not decompress anything; the
 * point is only to recognise "this is a compressed export, do not overwrite
 * its framing".  Containment has already happened at the page copy. */
static bool tw_is_zlib_stream(const void *buf, size_t count)
{
	u8 h[2];

	if (count < sizeof(h))
		return false;
	if (copy_from_kernel_nofault(h, buf, sizeof(h)))
		return false;
	if ((h[0] & 0x0f) != 8)          /* CM: 8 = deflate */
		return false;
	if (h[1] & 0x20)                 /* FDICT: LiME does not preset one */
		return false;
	return ((((u16)h[0] << 8) | h[1]) % 31) == 0;
}

/* Fault-safe zero test for a kernel buffer.  The canary scan reads these
 * buffers with copy_from_kernel_nofault because an arbitrary kernel_write
 * caller may hand us an unreadable address; a direct byte read here would
 * fault.  An unreadable buffer is treated as non-zero, so it is filled rather
 * than passed through -- the safe direction, since passing an unreadable real
 * page through would leak it. */
static bool tw_kernel_is_zero(const void *buf, size_t n)
{
	u8 tmp[TW_SCAN_CHUNK];
	size_t off = 0;

	while (off < n) {
		size_t c = min_t(size_t, TW_SCAN_CHUNK, n - off);

		if (copy_from_kernel_nofault(tmp, (const u8 *)buf + off, c))
			return false;
		if (!tw_bytes_all_zero(tmp, c))
			return false;
		off += c;
	}
	return true;
}

/* Replace n bytes of the caller's buffer with the contained content.
 * plausible=1 (default) writes the plausible filler from tw_fill.h; plausible=0
 * keeps the old uniform-random response for a control run.  memcpy rather than
 * copy_to_kernel_nofault: the latter is not exported on 7.0, so linking it
 * would make the module refuse to load.  The destination is a collector's own
 * buffer on a path gated by a confirmed canary or by a time-bounded mark on the
 * same user task; a caller that passed a read-only mapping would fault, and no
 * such caller is in the evaluation set. */
static size_t tw_rewrite(void *buf, size_t n)
{
	u8 tmp[256];
	size_t off = 0;

	if (plausible) {
		tw_fill_masked((u8 *)buf, (const u8 *)buf, n,
			       tw_fill_seed_next());
		return n;
	}

	while (off < n) {
		size_t c = min(n - off, sizeof(tmp));

		get_random_bytes(tmp, c);
		memcpy((u8 *)buf + off, tmp, c);
		off += c;
	}
	return off;
}

/* ssize_t __kernel_write(struct file *file, const void *buf, size_t count,
 *                        loff_t *pos)  -- rdi, rsi, rdx, rcx on x86_64. */
static int tw_pre_kernel_write(struct kprobe *p, struct pt_regs *regs)
{
	struct file *file = (struct file *)regs->di;
	const void *buf = (const void *)regs->si;
	size_t count = (size_t)regs->dx;
	struct tw_canary_state *st;
	struct tw_signals s;
	struct tw_attrib a;
	struct tw_decision d;
	u8 stack[TW_SCAN_CHUNK];
	size_t off = 0;
	size_t poisoned = 0;
	bool marked, source_done, zpass;

	/* Step 1, recursion guard (§7). */
	if (this_cpu_read(tw_in_export_hook))
		return 0;

	/* A write shorter than the marker is NOT skipped, and the reason is the
	 * streaming state: consecutive writes form the marker between them, so
	 * ignoring a short one drops the bytes the match was waiting for.  The
	 * budget here is the bounded scan chunk below, not a length filter --
	 * see tw_policy_scan_write(), and case C6 in tests/host/run.sh. */
	if (!tw_policy_scan_write(count))
		return 0;

	this_cpu_write(tw_in_export_hook, 1);

	tw_attrib_fill(&a, regs->ip);               /* step 3, §5 */
	memset(&s, 0, sizeof(s));
	s.boundary = true;          /* an export primitive, entered */
	s.buffer_is_memory = false; /* P2's region test fills this */
	st = this_cpu_ptr(&tw_canary_st);

	marked = deceive && tw_is_deceptive(a.tgid);
	source_done = deceive && tw_is_source_sanitized(a.tgid);
	/* A marked actor's deflate framing must not be overwritten.  The page
	 * copy has already replaced the pages, so the stream is valid and its
	 * contents are fake; rewriting its header would only corrupt it.  This
	 * pass-through is allowed only while the copy hook is armed. */
	zpass = marked && tw_copy_armed && tw_is_zlib_stream(buf, count);

	/* Read the caller's buffer in stack-sized pieces.  A piece that cannot
	 * be read is UNREADABLE, which is recorded as itself and never folded
	 * into "no canary" (§13).  The scan state streams across pieces *and*
	 * across calls, so a collector that writes in pieces smaller than the
	 * marker is still caught.  There is nothing to find once the copy hook
	 * has already replaced the page, or in deflate framing. */
	if (!source_done && !zpass) {
		while (off < count) {
			size_t c = min((size_t)TW_SCAN_CHUNK, count - off);
			bool ok = !copy_from_kernel_nofault(stack,
							    (const u8 *)buf + off, c);

			s.content = tw_canary_match(&tw_can, st, stack, c, ok);
			if (s.content != TW_CONTENT_ABSENT)
				break;
			off += c;
		}
	}

	d = tw_policy_decide(&a, &s);               /* step 4, §6 */

	/* Step 5, the response.  Confirmed content marks the actor and rewrites
	 * this export; a marked actor keeps being rewritten, which is what
	 * contains a dump's later pages.  A kworker is never marked: the worker
	 * is not the actor and poisoning it would corrupt unrelated writes. */
	if (deceive && a.task_kind == TW_TASK_USER && a.tgid_known) {
		if (d.confirmed)
			tw_mark_deceptive(a.tgid);
		if (!source_done && !zpass &&
		    !tw_is_lime_range_header(buf, count) &&
		    !tw_is_lime_digest_sidecar(file, buf, count) &&
		    (d.confirmed || marked)) {
			/* A zero block carries no information.  Passing it
			 * through reproduces the real zero map instead of
			 * painting every page as one texture. */
			if (!tw_kernel_is_zero(buf, count))
				poisoned = tw_rewrite((void *)buf, count);
		}
	}

	/* Boundary fires on every call, so this always records: §6 gives
	 * boundary no confirming power, and the classifier is what decides.
	 * pr_warn_ratelimited bounds the volume, and the kernel prints its own
	 * "N callbacks suppressed" line, which is §13's record of a dropped
	 * event. */
	tw_record(tw_export_sym, &a, &s, &d, poisoned, false);

	this_cpu_write(tw_in_export_hook, 0);

	return 0;
}

static struct kprobe tw_kp_kernel_write = {
	.pre_handler = tw_pre_kernel_write,
};

/* Arm the export boundary on the first candidate that registers, preferring
 * the stable wrapper.  Returns 0 and records the armed symbol on success, or
 * the last register_kprobe() errno on failure.  See the block comment above
 * tw_pre_kernel_write for why kernel_write is preferred over __kernel_write. */
static int tw_arm_export_hook(void)
{
	static const char * const candidates[] = {
		"kernel_write",		/* all kernels; the API collectors call */
		"__kernel_write",	/* pre-refactor inner fn; dead on 7.0   */
	};
	int i, ret = -ENOENT;

	for (i = 0; i < ARRAY_SIZE(candidates); i++) {
		tw_kp_kernel_write.symbol_name = candidates[i];
		ret = register_kprobe(&tw_kp_kernel_write);
		if (!ret) {
			tw_export_sym = candidates[i];
			tw_kwrite_armed = true;
			tw_info("tripwire: export boundary armed on %s\n",
				candidates[i]);
			return 0;
		}
	}
	return ret;
}

/* ------------------------------------------------------------------ */
/* §7 source-side response: rewrite the page, not the encoded stream   */
/*                                                                     */
/* LiME copies each physical page into a one-page bounce buffer with   */
/* copy_mc_to_kernel() BEFORE it hashes, compresses or writes it.      */
/* Rewriting the export buffer is therefore too late for compress=1:  */
/* the bytes are deflate output, the canary is not searchable, and a   */
/* rewrite corrupts the zlib framing.  Rewriting the bounce buffer     */
/* here means LiME itself hashes and compresses the fake page, so the  */
/* stream stays valid, the digest stays self-consistent, and the       */
/* canary is gone from the decompressed image.                         */
/*                                                                     */
/* The gate is deliberately narrow: page-sized copy, user task, either */
/* the actor is already marked (the module-load pre-arm) or the copied */
/* page carries the canary.  Every other caller is left untouched.     */
/* ------------------------------------------------------------------ */

struct tw_copy_args {
	void  *dst;
	const void *src;
	size_t size;
};

static int tw_copy_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct tw_copy_args *args = (struct tw_copy_args *)ri->data;
	unsigned long size = (unsigned long)regs->dx;

	/* LiME copies exactly one page.  Anything else is not its bounce
	 * buffer and is not ours to touch. */
	if (size != PAGE_SIZE)
		return 1;

	args->dst = (void *)regs->di;
	args->src = (const void *)regs->si;
	args->size = PAGE_SIZE;
	return 0;
}

static int tw_copy_return(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct tw_copy_args *args = (struct tw_copy_args *)ri->data;
	struct tw_canary_state st;
	struct tw_signals s;
	struct tw_attrib a;
	struct tw_decision d;
	u8 stack[TW_SCAN_CHUNK];
	size_t good, off, poisoned = 0, scrubbed = 0;
	unsigned long left;
	bool marked, already;

	if (!deceive || !args->dst)
		return 0;

	/* copy_mc_to_kernel() returns the number of bytes it could not copy. */
	left = (unsigned long)regs->ax;
	if (left >= args->size)
		return 0;
	good = args->size - left;

	tw_attrib_fill(&a, regs->ip);
	if (a.task_kind != TW_TASK_USER || !a.tgid_known)
		return 0;

	marked = tw_is_deceptive(a.tgid);
	already = tw_is_source_sanitized(a.tgid);

	memset(&s, 0, sizeof(s));

	/* Scan the copied page until this actor's canary has been seen once.
	 * After that the actor is marked and every later page is rewritten
	 * without a scan. */
	if (!marked || !tw_is_copy_hit(a.tgid)) {
		tw_canary_state_init(&st);
		for (off = 0; off < good; off += TW_SCAN_CHUNK) {
			size_t c = min_t(size_t, TW_SCAN_CHUNK, good - off);
			bool ok = !copy_from_kernel_nofault(stack,
					(const u8 *)args->dst + off, c);

			s.content = tw_canary_match(&tw_can, &st, stack, c, ok);
			if (s.content != TW_CONTENT_ABSENT)
				break;
		}
	}

	d = tw_policy_decide(&a, &s);

	if (!tw_policy_sanitize_copy(marked, s.content))
		return 0;

	if (d.confirmed) {
		tw_mark_deceptive(a.tgid);
		tw_mark_copy_hit(a.tgid);
	}
	if (!tw_kernel_is_zero(args->dst, good))
		poisoned = tw_rewrite(args->dst, good);
	tw_mark_source_sanitized(a.tgid);

	/* D2: if this copy's source is the registered page, scrub the span in
	 * the live page too.  After the copy, so the confirmation above saw the
	 * real bytes; the current dump is already clean via the dst rewrite. */
	scrubbed = tw_scrub_source(args->src);

	/* One record when the actor starts being rewritten at the source, and
	 * one unratelimited record if the canary is later found in a page.
	 * The per-page repeats are the same event and are not forced. */
	if (!already || d.confirmed)
		tw_record("copy_mc_to_kernel", &a, &s, &d, poisoned,
			  d.confirmed);

	/* The scrub happened after the destination rewrite, so its record
	 * follows the copy record. */
	if (scrubbed)
		tw_record("scrub", &a, &s, &d, scrubbed, true);

	return 0;
}

static struct kretprobe tw_krp_copy = {
	.kp.symbol_name = "copy_mc_to_kernel",
	.entry_handler = tw_copy_entry,
	.handler = tw_copy_return,
	.data_size = sizeof(struct tw_copy_args),
	.maxactive = 64,
};

/* ------------------------------------------------------------------ */
/* §7 export boundary, network half -- kernel_sendmsg                  */
/*                                                                     */
/* LiME's tcp format (and any module that streams a dump) writes with  */
/* kernel_sendmsg(), not kernel_write(), so the file export hook never */
/* sees it.  Measured route: LiME src/tcp.c, one kvec per call.        */
/*                                                                     */
/* The response mirrors the path route rather than the file route: a   */
/* per-actor stream offset keeps the first keep_bytes (the LiME header */
/* among them) intact, and everything after it is replaced.  The       */
/* collector therefore receives a well-formed, full-size stream whose  */
/* memory pages are garbage.                                           */
/*                                                                     */
/* Only a user task is considered.  kernel_sendmsg is a kernel API     */
/* that subsystems also call from kworkers; scanning every kernel send */
/* would be a hot-path tax with no matching benefit, and the route     */
/* that matters runs in the loader's own task.                         */
/* ------------------------------------------------------------------ */

static bool tw_ksend_armed;
static DEFINE_PER_CPU(struct tw_canary_state, tw_send_state);
static DEFINE_PER_CPU(int, tw_in_send_hook);

#define TW_SEND_SLOTS 64
struct tw_send_mark { pid_t tgid; u64 sent; };

static struct tw_send_mark send_marks[TW_SEND_SLOTS];
static DEFINE_SPINLOCK(send_lock);

/* Bytes of this call that fall inside the actor's pass-through window, then
 * advance the stream offset by the whole call. */
static size_t tw_send_window(pid_t tgid, size_t n)
{
	unsigned long flags;
	struct tw_send_mark *e = &send_marks[(u32)tgid % TW_SEND_SLOTS];
	size_t keep = 0;

	spin_lock_irqsave(&send_lock, flags);
	if (e->tgid != tgid) {
		e->tgid = tgid;
		e->sent = 0;
	}
	if (e->sent < keep_bytes) {
		u64 room = keep_bytes - e->sent;

		keep = room < n ? (size_t)room : n;
	}
	e->sent += n;
	spin_unlock_irqrestore(&send_lock, flags);
	return keep;
}

/* int kernel_sendmsg(struct socket *sock, struct msghdr *msg,
 *                    struct kvec *vec, size_t num, size_t size)
 *   rdi, rsi, rdx=vec, rcx=num, r8=size
 */
static int tw_pre_kernel_sendmsg(struct kprobe *p, struct pt_regs *regs)
{
	struct kvec *vec = (struct kvec *)regs->dx;
	size_t num = (size_t)regs->cx;
	struct tw_canary_state *st;
	struct tw_signals s;
	struct tw_attrib a;
	struct tw_decision d;
	size_t i, off, poisoned = 0;
	bool marked, source_done, rewrote = false;

	if (this_cpu_read(tw_in_send_hook) || !vec || !num)
		return 0;
	if (num > 8)
		num = 8;

	tw_attrib_fill(&a, regs->ip);
	if (a.task_kind != TW_TASK_USER || !a.tgid_known)
		return 0;

	this_cpu_write(tw_in_send_hook, 1);
	marked = deceive && tw_is_deceptive(a.tgid);
	source_done = deceive && tw_is_source_sanitized(a.tgid);
	memset(&s, 0, sizeof(s));
	s.boundary = true;
	st = this_cpu_ptr(&tw_send_state);

	if (!marked && !source_done) {
		for (i = 0; i < num && s.content == TW_CONTENT_ABSENT; i++) {
			const u8 *base = (const u8 *)vec[i].iov_base;
			size_t len = vec[i].iov_len;

			for (off = 0; off < len; off += TW_SCAN_CHUNK) {
				size_t c = min_t(size_t, TW_SCAN_CHUNK, len - off);

				s.content = tw_canary_match(&tw_can, st, base + off,
							     c, true);
				if (s.content != TW_CONTENT_ABSENT)
					break;
			}
		}
	}

	d = tw_policy_decide(&a, &s);

	if (deceive && !source_done) {
		if (d.confirmed)
			tw_mark_deceptive(a.tgid);
		if (d.confirmed || marked) {
			for (i = 0; i < num; i++) {
				u8 *base = (u8 *)vec[i].iov_base;
				size_t len = vec[i].iov_len;
				size_t keep = tw_send_window(a.tgid, len);

				if (len > keep &&
				    !tw_kernel_is_zero(base + keep, len - keep))
					poisoned += tw_rewrite(base + keep, len - keep);
			}
			rewrote = true;
		}
	}

	/* A stream send is not an event worth recording unless it was rewritten
	 * or it confirmed; ordinary kernel sends are not. */
	if (d.confirmed || rewrote)
		tw_record("kernel_sendmsg", &a, &s, &d, poisoned, true);

	this_cpu_write(tw_in_send_hook, 0);
	return 0;
}

static struct kprobe tw_kp_kernel_sendmsg = {
	.symbol_name = "kernel_sendmsg",
	.pre_handler = tw_pre_kernel_sendmsg,
};

/* ------------------------------------------------------------------ */
/* Detection supplement: log module loads by name (LiME enters here)   */
/*                                                                     */
/* A module notifier, not a kprobe: register_module_notifier() is      */
/* exported, fires MODULE_STATE_COMING for every load, and adds        */
/* NOTHING to the kprobe list, ftrace enabled_functions or tracefs.    */
/* It removes the do_init_module kprobe that the visible build used,   */
/* so the module's probe count drops by one and the load event is not  */
/* enumerable from a hook list.  Kept OPTIONAL: if registration fails, */
/* the rest of the tripwire still loads.                              */
/* ------------------------------------------------------------------ */

static bool tw_modprobe_armed;

static int tw_module_notify(struct notifier_block *nb, unsigned long state,
			    void *ptr)
{
	struct module *mod = (struct module *)ptr;

	if (state != MODULE_STATE_COMING || !mod)
		return NOTIFY_DONE;

	if (mod)
		tw_info("tripwire: kernel module loading: %s (by pid %d %s)\n",
			mod->name, task_tgid_nr(current), current->comm);

	/* Module-route pre-arm, added 2026-11-15 after the repeats showed that
	 * content confirmation can arrive after the secret's pages.  A module
	 * that the kernel has already tainted as out-of-tree or unsigned is the
	 * shape every in-guest collector has, and the loader is the task whose
	 * kernel_write calls will carry the dump.  Marking it here rewrites
	 * from the first exported page instead of from the marker page.
	 *
	 * This is a heuristic, not a confirmation, and it is recorded as one:
	 * a legitimate out-of-tree module that writes through kernel_write
	 * during init would have that write replaced.  deceive=0 disables the
	 * whole response, including this pre-arm.  The alternative -- waiting
	 * for content -- measurably leaks the pages before the marker. */
	if (deceive && mod &&
	    (mod->taints & (BIT(TAINT_OOT_MODULE) | BIT(TAINT_UNSIGNED_MODULE)))) {
		tw_mark_deceptive(task_tgid_nr(current));
		tw_info("tripwire: out-of-tree module %s -- export response pre-armed for pid %d\n",
			mod->name, task_tgid_nr(current));
	}
	return 0;
}

static struct notifier_block tw_module_nb = {
	.notifier_call = tw_module_notify,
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

/* Prevention posture.  Denying the memory-channel open (poison=0) is not
 * enough on its own: a debugger whose /proc/<pid>/mem open fails falls back
 * to ptrace PEEK, and process_vm_readv needs no path at all.  This refuses
 * both.  It breaks every debugger and profiler on the host, which is why it
 * is a separate switch and off by default. */
static bool block_traces;
module_param(block_traces, bool, 0644);
MODULE_PARM_DESC(block_traces,
		 "1 = deny ptrace and process_vm_readv (breaks all debuggers)");

/* Overt prevention, kept behind an explicit opt-in.  The default posture is
 * poison-only: refusing the load is loud, and it also refuses the lab
 * fixture, so it is not the shipped behaviour. */
static bool block_modules;
module_param(block_modules, bool, 0644);
MODULE_PARM_DESC(block_modules,
		 "1 = reject all further module loads (overt; off by default)");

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

/* ------------------------------------------------------------------ */
/* Trace-based routes: ptrace and process_vm_readv                     */
/*                                                                     */
/* Neither opens a path, so the path response cannot see them.  Under  */
/* deceive=1 the RETURNED bytes are poisoned: a PEEK word is junked    */
/* before the tracer sees it, and process_vm_readv's local buffers are */
/* junked after the kernel fills them.  This is the same response as a */
/* read of /proc/<pid>/mem, just reached without a file.               */
/*                                                                     */
/* deceive=0 keeps detect-only.  block_traces=1 stays the overt        */
/* alternative: refuse the call outright.  Poisoning PEEK/PVM also     */
/* breaks debuggers/profilers that read memory through these routes -- */
/* that is the price of containing them, and `deceive` is the switch.  */
/* ------------------------------------------------------------------ */

static bool tw_ptrace_armed, tw_pvm_armed;
static bool tw_ptrace_ret_armed, tw_pvm_ret_armed;

/* Overt prevention only: refuse the call.  Deception happens in the
 * kretprobe, after the kernel has written the real bytes. */
static int tw_pre_ptrace(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	long req = (long)sregs->di;
	struct tw_attrib a;
	struct tw_signals s;
	struct tw_decision d;

	if (!block_traces)
		return 0;
	if (req != PTRACE_PEEKDATA && req != PTRACE_PEEKTEXT &&
	    req != PTRACE_POKEDATA && req != PTRACE_POKETEXT)
		return 0;

	tw_attrib_fill(&a, regs->ip);
	memset(&s, 0, sizeof(s));
	d = tw_policy_decide(&a, &s);
	tw_record("ptrace", &a, &s, &d, 0, false);

	regs->ip = (unsigned long)deny_redirect_ret;
	return 1;
}

static struct kprobe tw_kp_ptrace = {
	.symbol_name = "__x64_sys_ptrace",
	.pre_handler = tw_pre_ptrace,
};

struct ptrace_ctx {
	bool peek;
};

static int tw_ptrace_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ptrace_ctx *ctx = (struct ptrace_ctx *)ri->data;
	struct pt_regs *sregs = (struct pt_regs *)regs->di;
	long req = (long)sregs->di;

	ctx->peek = false;
	if (req != PTRACE_PEEKDATA && req != PTRACE_PEEKTEXT)
		return 1;              /* not a memory read */
	ctx->peek = true;
	return 0;
}

static int tw_ptrace_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ptrace_ctx *ctx = (struct ptrace_ctx *)ri->data;
	struct tw_attrib a;
	struct tw_signals s;
	struct tw_decision d;
	size_t poisoned = 0;

	if (!ctx->peek || block_traces)
		return 0;

	tw_attrib_fill(&a, regs->ip);
	memset(&s, 0, sizeof(s));
	d = tw_policy_decide(&a, &s);

	/* ptrace(PTRACE_PEEKDATA/TEXT) returns the read word as the syscall's
	 * RETURN VALUE (the `data` argument is not written on this glibc/kernel).
	 * Replace the word in the return register; a negative value is an error
	 * and is left alone. */
	if (deceive && (long)regs->ax >= 0) {
		u64 junk;

		get_random_bytes(&junk, sizeof(junk));
		regs->ax = (unsigned long)junk;
		poisoned = sizeof(long);
	}
	tw_record("ptrace", &a, &s, &d, poisoned, false);
	return 0;
}

static struct kretprobe tw_krp_ptrace = {
	.kp.symbol_name = "__x64_sys_ptrace",
	.entry_handler = tw_ptrace_entry,
	.handler = tw_ptrace_ret,
	.data_size = sizeof(struct ptrace_ctx),
	.maxactive = 64,
};

static int tw_pre_pvm_readv(struct kprobe *p, struct pt_regs *regs)
{
	struct tw_attrib a;
	struct tw_signals s;
	struct tw_decision d;

	if (!block_traces)
		return 0;

	tw_attrib_fill(&a, regs->ip);
	memset(&s, 0, sizeof(s));
	d = tw_policy_decide(&a, &s);
	tw_record("process_vm_readv", &a, &s, &d, 0, false);

	regs->ip = (unsigned long)deny_redirect_ret;
	return 1;
}

static struct kprobe tw_kp_pvm_readv = {
	.symbol_name = "__x64_sys_process_vm_readv",
	.pre_handler = tw_pre_pvm_readv,
};

struct pvm_ctx {
	const struct iovec __user *iov;
	int iovcnt;
};

static int tw_pvm_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pvm_ctx *ctx = (struct pvm_ctx *)ri->data;
	struct pt_regs *sregs = (struct pt_regs *)regs->di;

	ctx->iov = (const struct iovec __user *)sregs->si;
	ctx->iovcnt = (int)sregs->dx;
	return 0;
}

static int tw_pvm_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pvm_ctx *ctx = (struct pvm_ctx *)ri->data;
	struct tw_attrib a;
	struct tw_signals s;
	struct tw_decision d;
	long n = regs_return_value(regs);
	size_t poisoned = 0;

	if (block_traces)
		return 0;

	tw_attrib_fill(&a, regs->ip);
	memset(&s, 0, sizeof(s));
	d = tw_policy_decide(&a, &s);

	if (deceive && n > 0 && ctx->iov && ctx->iovcnt > 0) {
		junkify_iov_nokeep(ctx->iov, ctx->iovcnt, n);
		poisoned = (size_t)n;
	}
	tw_record("process_vm_readv", &a, &s, &d, poisoned, false);
	return 0;
}

static struct kretprobe tw_krp_pvm_readv = {
	.kp.symbol_name = "__x64_sys_process_vm_readv",
	.entry_handler = tw_pvm_entry,
	.handler = tw_pvm_ret,
	.data_size = sizeof(struct pvm_ctx),
	.maxactive = 64,
};

/* S1.1: unlink the module from the kernel's module list and remove its sysfs
 * directory.  Deliberately opt-in; rmmod cannot find an unlinked module, so
 * the only way back is a reboot. */
static void tw_conceal_live(void)
{
	if (!conceal)
		return;
	list_del_init(&THIS_MODULE->list);
	kobject_del(&THIS_MODULE->mkobj.kobj);
}

static int __init tw_init(void)
{
	int ret;

	/* D5 implies the module-list/sysfs hide: a text filter without it would
	 * leave the inventory surface open and be the half-hidden build P-STL-2
	 * rejects. */
	if (precapture)
		conceal = true;

	/* One filler seed per load; the per-block sequence advances from it so
	 * pages differ within a run and between loads. */
	tw_fill_seed = get_random_u64();
	tw_quiet = conceal;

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

	/* Learn the canonical channel identities before any hook is armed.
	 * io_uring can open a channel without the syscall open path; the read
	 * guard uses this table to recognise that file anyway. */
	tw_learn_channel_inodes();

	ret = tw_arm_open_hook();
	if (ret) {
		/* Failing to load must not leak the marker's page. */
		tw_canary_exit(&tw_can);
		return ret;
	}

	/* D5 preflight: learn the text surfaces and install the syslog filter
	 * before anything is hidden.  A required surface that cannot be
	 * resolved aborts the load; there is no partially concealed mode. */
	if (precapture) {
		ret = tw_preflight_surfaces();
		if (ret)
			goto err_precapture;
		ret = tw_arm_read_hooks();
		if (ret)
			goto err_precapture;
		/* From here the text filter is live; the remaining arming is
		 * non-fatal and must not leave an unfiltered window. */
		tw_precapture_armed = true;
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

	/* The bypass guard reads the bindings the poison engine creates, so it
	 * is armed only when those exist.  In block mode the open itself is
	 * refused and there is no fd to map or splice. */
	if (poison && tw_poison_armed)
		tw_arm_redirects();

	/* The export boundary. OPTIONAL, and deliberately so: it is the only
	 * hook that can confirm in P1, but taking the whole sensor down when
	 * one symbol is unprobeable would trade a partial sensor for none.
	 * §4 rule 2 has it report its own failure, and the manifest below
	 * makes the degradation visible -- a concealed sensor that failed to
	 * arm is otherwise indistinguishable from a clean host (§13). */
	ret = tw_arm_export_hook();
	if (ret) {
		/* Task 2 ruling: -ENOENT says no candidate symbol is in
		 * kallsyms, which is a different fact from any other failure,
		 * and the two must not be collapsed into one message. */
		if (ret == -ENOENT)
			pr_warn("tripwire: no export-boundary symbol in kallsyms "
				"(tried kernel_write, __kernel_write) -- "
				"export-boundary detection DISABLED\n");
		else
			pr_warn("tripwire: export boundary unprobeable (%d) -- "
				"export-boundary detection DISABLED\n", ret);
	}

	/* Source-side rewrite.  This is what keeps a compressed collector's
	 * stream valid: the page is replaced before LiME hashes and deflates
	 * it.  If it cannot be armed, say so -- the export hook will still
	 * refuse the compressed stream, but by corrupting its framing. */
	if (!register_kretprobe(&tw_krp_copy)) {
		tw_copy_armed = true;
		tw_info("tripwire: page-copy rewrite armed on copy_mc_to_kernel "
			"(compress=1 contained before deflate)\n");
	} else {
		pr_warn("tripwire: copy_mc_to_kernel unprobeable -- compressed "
			"exports are refused at the boundary (stream will be "
			"invalid), NOT rewritten at the source\n");
	}

	/* Network export: LiME's tcp format and any module that streams a
	 * dump. Optional and reported, like the file boundary. */
	if (!register_kprobe(&tw_kp_kernel_sendmsg))
		tw_ksend_armed = true;
	else
		pr_warn("tripwire: kernel_sendmsg unprobeable -- network export "
			"is NOT contained\n");

	ret = register_module_notifier(&tw_module_nb);
	if (ret) {
		pr_warn("tripwire: register_module_notifier failed (%d) -- "
			"module-load logging disabled, everything else on\n",
			ret);
	} else {
		tw_modprobe_armed = true;
	}

	/* Overt prevention is opt-in and armed last, so a default load never
	 * refuses the fixture or a later lab module.  The poison path above is
	 * the shipped response. */
	ret = register_kprobe(&tw_kp_load_module);
	if (ret) {
		pr_warn("tripwire: load_module unprobeable (%d) -- "
			"module-load blocking unavailable\n", ret);
	} else {
		tw_loadblock_armed = true;
		tw_info("tripwire: module-load blocking %s\n",
			block_modules ? "ON (all further insmod will fail)"
				      : "available but OFF (default)");
	}

	/* Trace-based routes.  Each has an overt-refuse kprobe (block_traces=1)
	 * and a kretprobe that records and, under deceive=1, poisons.  Both are
	 * optional and reported separately, like the export boundary. */
	if (!register_kprobe(&tw_kp_ptrace))
		tw_ptrace_armed = true;
	else
		pr_warn("tripwire: ptrace unprobeable -- ptrace refuse is OFF\n");
	if (!register_kretprobe(&tw_krp_ptrace))
		tw_ptrace_ret_armed = true;
	else
		pr_warn("tripwire: ptrace return unprobeable -- ptrace PEEK is NOT poisoned\n");
	if (!register_kprobe(&tw_kp_pvm_readv))
		tw_pvm_armed = true;
	else
		pr_warn("tripwire: process_vm_readv unprobeable -- refuse is OFF\n");
	if (!register_kretprobe(&tw_krp_pvm_readv))
		tw_pvm_ret_armed = true;
	else
		pr_warn("tripwire: process_vm_readv return unprobeable -- that route is NOT poisoned\n");

	/* Capability manifest (Task 2 ruling).  A concealed sensor that failed
	 * to arm looks exactly like a clean host, so what P1 armed is printed
	 * rather than left to be inferred. */
	if (tw_kwrite_armed)
		tw_info("tripwire: capability manifest -- export boundary "
			"(optional, the only confirming signal in P1): "
			"ARMED (%s)\n", tw_export_sym);
	else
		tw_info("tripwire: capability manifest -- export boundary "
			"(optional, the only confirming signal in P1): "
			"NOT ARMED\n");

	tw_info("tripwire: page-copy rewrite (compress=1): %s\n",
		tw_copy_armed ? "ARMED (copy_mc_to_kernel, before deflate)"
			      : "NOT ARMED (compressed stream refused, not valid)");
	tw_info("tripwire: network export: kernel_sendmsg %s\n",
		tw_ksend_armed ? "ARMED" : "NOT ARMED");
	tw_info("tripwire: trace routes: ptrace %s, process_vm_readv %s (%s)\n",
		tw_ptrace_ret_armed ? "armed" : "NOT ARMED",
		tw_pvm_ret_armed ? "armed" : "NOT ARMED",
		block_traces ? "DENIED"
			     : (deceive ? "poisoned" : "detect only"));
	tw_info("tripwire: read family: read pread64%s%s%s\n",
		tw_readv_armed ? " readv" : "",
		tw_preadv_armed ? " preadv" : "",
		tw_preadv2_armed ? " preadv2" : "");
	tw_info("tripwire: io_uring read: %s\n",
		tw_uring_armed ? "refused on a channel file" : "NOT ARMED");
	tw_info("tripwire: bypass guard (refuse on a bound fd): mmap %s, "
		"splice %s, sendfile %s, copy_file_range %s\n",
		tw_mmap_armed ? "armed" : "NOT ARMED",
		tw_splice_armed ? "armed" : "NOT ARMED",
		tw_sendfile_armed ? "armed" : "NOT ARMED",
		tw_copyrange_armed ? "armed" : "NOT ARMED");
	tw_info("tripwire: export response: %s\n",
		deceive ? "DECEIVE (confirmed actor, rewritten content)"
			: "DETECT ONLY (deceive=0)");
	tw_info("tripwire: filler: %s\n",
		plausible ? "PLAUSIBLE (zero-preserving decoy)"
			  : "random bytes");
	tw_info("tripwire: source scrub: %s\n",
		scrub ? "ON (registered page)" : "OFF");
	tw_info("tripwire: loaded (detect + resist; memory channels %s)\n",
		poison ? "POISONED (junk reads)" : "DENIED (block mode)");

	/* D5: the read filter is already live.  Clearing the kernel's taint
	 * bits is optional; the text read filter above does not depend on it. */
	if (precapture && untaint) {
		if (taint_addr) {
			clear_bit(TAINT_OOT_MODULE,
				  (unsigned long *)taint_addr);
			clear_bit(TAINT_UNSIGNED_MODULE,
				  (unsigned long *)taint_addr);
		} else {
			pr_warn("tripwire: precapture: untaint=1 without taint_addr; read filter only\n");
		}
	}

	tw_conceal_live();
	return 0;

err_precapture:
	if (tw_syslog_armed) {
		unregister_kretprobe(&tw_krp_syslog);
		tw_syslog_armed = false;
	}
	if (tw_read_hooks_armed) {
		unregister_kretprobe(&tw_krp_pread64);
		unregister_kretprobe(&tw_krp_read);
		tw_read_hooks_armed = false;
	}
	unregister_kprobe(&tw_kp);
	tw_canary_exit(&tw_can);
	return ret;
}

static void __exit tw_exit(void)
{
	if (tw_loadblock_armed)
		unregister_kprobe(&tw_kp_load_module);
	if (tw_modprobe_armed)
		unregister_module_notifier(&tw_module_nb);
	if (tw_ksend_armed)
		unregister_kprobe(&tw_kp_kernel_sendmsg);
	if (tw_copy_armed)
		unregister_kretprobe(&tw_krp_copy);
	if (tw_kwrite_armed)
		unregister_kprobe(&tw_kp_kernel_write);
	if (tw_pvm_ret_armed)
		unregister_kretprobe(&tw_krp_pvm_readv);
	if (tw_pvm_armed)
		unregister_kprobe(&tw_kp_pvm_readv);
	if (tw_ptrace_ret_armed)
		unregister_kretprobe(&tw_krp_ptrace);
	if (tw_ptrace_armed)
		unregister_kprobe(&tw_kp_ptrace);
	if (tw_copyrange_armed)
		unregister_kprobe(&tw_kp_copy_file_range);
	if (tw_sendfile_armed)
		unregister_kprobe(&tw_kp_sendfile);
	if (tw_splice_armed)
		unregister_kprobe(&tw_kp_splice);
	if (tw_mmap_armed)
		unregister_kprobe(&tw_kp_mmap);
	if (tw_uring_armed)
		unregister_kprobe(&tw_kp_io_read);
	if (tw_syslog_armed)
		unregister_kretprobe(&tw_krp_syslog);
	if (tw_read_hooks_armed) {
		unregister_kretprobe(&tw_krp_pread64);
		unregister_kretprobe(&tw_krp_read);
	}
	if (tw_poison_armed) {
		if (tw_preadv2_armed)
			unregister_kretprobe(&tw_krp_preadv2);
		if (tw_preadv_armed)
			unregister_kretprobe(&tw_krp_preadv);
		if (tw_readv_armed)
			unregister_kretprobe(&tw_krp_readv);
		unregister_kretprobe(&tw_krp_open);
	}
	unregister_kprobe(&tw_kp);
	tw_canary_exit(&tw_can);

	{
		unsigned long flags;
		struct page *page;

		spin_lock_irqsave(&tw_scrub_lock, flags);
		page = tw_scrub_reg.page;
		tw_scrub_reg.page = NULL;
		tw_scrub_reg.valid = false;
		spin_unlock_irqrestore(&tw_scrub_lock, flags);
		if (page)
			unpin_user_page(page);
	}

	tw_info("tripwire: unloaded\n");
}

module_init(tw_init);
module_exit(tw_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("volatile-tripwire project");
MODULE_DESCRIPTION("Kernel-space anti-acquisition tripwire: detect + resist (POC)");
MODULE_VERSION("0.4");
