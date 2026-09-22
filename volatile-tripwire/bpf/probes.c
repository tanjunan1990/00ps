/* ---------------------------------------------------------------------------
 * volatile-tripwire :: eBPF probes
 *
 * These programs observe the kernel interfaces through which volatile data can
 * be acquired from a live host.  They make NO judgement about what they see --
 * no thresholds, no scoring, no tool names.  They emit facts:
 *
 *      "lineage R, via leaf pid P, read bytes [off, off+len) of target T"
 *
 * All policy lives in userspace.  All attribution happens HERE, at event time,
 * because the leaf process may be gone milliseconds later.
 *
 * Design notes that matter:
 *
 *  - Paths are classified into a namespace "bucket" exactly once, at open()
 *    time, and the result is cached in a (tgid,fd) -> fdinfo map.  The read
 *    path therefore never touches a path string.
 *
 *  - Sequential reads are coalesced IN THE KERNEL into contiguous runs and
 *    flushed every FLUSH_BYTES.  Without this, a 4 GiB sequential dump in 4 KiB
 *    reads would be one million perf events.  With it, it is about a thousand.
 *
 *  - Everything is stamped with both the lineage root and the leaf pid.  See
 *    the design doc, section 3, for why per-pid attribution is useless here.
 * ------------------------------------------------------------------------- */

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

/* ---- namespace buckets -------------------------------------------------- */
#define B_NONE      0
#define B_DEVMEM    1   /* /dev/mem      -- offsets are physical addresses   */
#define B_CRASH     2   /* /dev/crash    -- offsets are physical addresses   */
#define B_KCORE     3   /* /proc/kcore   -- offsets are ELF file offsets     */
#define B_PIDMEM    4   /* /proc/<pid>/mem -- offsets are virtual addresses  */
#define B_PROCMETA  5   /* /proc/<pid>/<metadata artifact>                   */
#define B_NETTABLE  6   /* /proc/net/<table>                                 */

/* ---- per-pid metadata artifacts ----------------------------------------- */
/* Tiering is by VALUE: anything >= A_SENSITIVE_FROM makes a pid "deep".
 * Rationale lives in the design doc, section 5.2.  Note that cmdline is
 * deliberately routine -- plain `ps` reads it for every process on the box. */
#define A_STAT      0
#define A_STATM     1
#define A_STATUS    2
#define A_CMDLINE   3
#define A_SENSITIVE_FROM 4
#define A_ENVIRON   4
#define A_MAPS      5
#define A_SMAPS     6
#define A_FD        7
#define A_EXE       8

/* ---- /proc/net tables --------------------------------------------------- */
#define T_TCP   0
#define T_TCP6  1
#define T_UDP   2
#define T_UDP6  3
#define T_UNIX  4
#define T_RAW   5
#define T_RAW6  6

/* ---- event types -------------------------------------------------------- */
#define EV_MEM_READ   1
#define EV_MEM_MMAP   2
#define EV_PROC_META  3
#define EV_NET_TABLE  4
#define EV_SOCK_DIAG  5
#define EV_MODULE     6
#define EV_RARE_OPEN  7   /* a "rare door" was opened -- see below           */

/* The three whole-machine memory interfaces are RARE DOORS: unlike /proc or
 * /proc/net, essentially nothing on a normal system opens them at all. That
 * makes the open itself worth reporting IMMEDIATELY, before a single byte is
 * read, so userspace can decide whether it recognises the caller.
 *
 * Reported at open() rather than on first read deliberately. A full memory
 * dump completes in well under a second, and the existing read path does not
 * report until a coalesced run reaches FLUSH_BYTES -- far too late to be an
 * early signal. Measured open-to-userspace latency is ~0.08ms. */
#define IS_RARE_DOOR(b) ((b) == B_DEVMEM || (b) == B_CRASH || (b) == B_KCORE)

/* Flush a coalesced read run once it reaches this size.  Tunable trade-off
 * between event volume and how much of a run is lost if the process exits
 * without close() (implicit close at exit does not raise a close syscall). */
#define FLUSH_BYTES (4ULL << 20)

#define PATHBUF_SZ 256

#define O_ACCMODE_  0003
#define O_WRONLY_   0001

#define AF_NETLINK_        16
#define NETLINK_SOCK_DIAG_ 4
/* NLM_F_DUMP == NLM_F_ROOT|NLM_F_MATCH == 0x100|0x200 */
#define NLM_F_DUMP_ 0x300

struct event_t {
    u64 ts;
    u64 off;
    u64 len;
    u32 type;
    u32 root_pid;
    u32 leaf_pid;
    u32 leaf_tgid;
    u32 target_pid;
    u32 target_root_pid; /* known target lineage, zero if unavailable */
    u32 arg32;          /* bucket / artifact / table / dump-confirmed */
    char comm[TASK_COMM_LEN];
};

struct classify_t {
    u32 target_pid;
    u8  bucket;
    u8  artifact;
    u8  table;
    u8  rdonly;         /* 1 unless opened O_WRONLY */
};

struct fdinfo_t {
    u64 pos;            /* our shadow of the file position                   */
    u64 pend_start;     /* coalesced run currently being accumulated         */
    u64 pend_end;
    u32 target_pid;
    u8  bucket;
    u8  artifact;
    u8  table;
    u8  emitted;        /* B_NETTABLE: have we already reported this table?  */
    u8  rdonly;
};

struct rdctx_t {
    u64 off;            /* explicit offset, valid only if has_off            */
    int fd;
    u8  has_off;
};

struct pathbuf_t { char p[PATHBUF_SZ]; };

/* User-space struct layouts we reach into with bpf_probe_read_user(). */
struct u_iovec  { void *iov_base; unsigned long iov_len; };
struct u_msghdr { void *msg_name; int msg_namelen; struct u_iovec *msg_iov;
                  unsigned long msg_iovlen; };
struct nlmsghdr_ { u32 nlmsg_len; u16 nlmsg_type; u16 nlmsg_flags; };

/* The two fd-keyed maps are LRU so that entries belonging to a process which
 * exited without close() are eventually evicted -- an implicit close at exit
 * raises no close syscall, so nothing else would ever reap them.
 *
 * Declared with BPF_TABLE("lru_hash", ...) rather than the BPF_LRU_HASH()
 * shorthand: the shorthand is absent from some shipped bcc versions, and when
 * it is missing the line silently parses as an old-style function declaration
 * and produces a wall of confusing errors. BPF_TABLE is the primitive that
 * BPF_HASH itself is built on and is present everywhere.
 *
 * Argument order is (table type, key type, leaf type, NAME, max entries) --
 * note that the name comes fourth here, not first as in BPF_HASH. */
BPF_HASH(lineage, u32, u32, 65536);           /* tgid -> lineage root        */
BPF_TABLE("lru_hash", u64, struct fdinfo_t, fdinfo, 65536);
BPF_HASH(openscratch, u64, struct classify_t, 10240);
BPF_HASH(rdscratch, u64, struct rdctx_t, 10240);
BPF_HASH(sockscratch, u64, u8, 10240);
BPF_TABLE("lru_hash", u64, u8, diagfd, 8192); /* (tgid,fd) of SOCK_DIAG socks */
BPF_PERCPU_ARRAY(pbuf, struct pathbuf_t, 1);
BPF_PERF_OUTPUT(events);

#define FDKEY(tgid, fd) (((u64)(tgid) << 32) | (u32)(fd))

/* ===========================================================================
 * Path classification
 *
 * lit_eq() compares against a string literal.  Once inlined, both the length
 * and every character are compile-time constants, so the verifier sees a fully
 * unrolled bounded comparison with no variable-length loop.
 *
 * Every dynamic index into the path buffer is masked with & 63.  The longest
 * dynamic base we ever compute is "/proc/thread-self/" (18) plus a 16-byte
 * suffix copy, so 33 is the true maximum -- the mask is a proof aid for the
 * verifier, not a behavioural clamp.
 * ========================================================================= */

/* LIT_MAX bounds the unrolled comparison.  A literal LONGER than this would be
 * compared only up to LIT_MAX characters and could match a shorter path by
 * accident, so keep every literal passed to PFX/EXACT under it.  The longest
 * in use is "/proc/thread-self/" at 18. */
#define LIT_MAX 24

static __always_inline int lit_eq(const char *buf, const char *lit, int n)
{
#pragma unroll
    for (int i = 0; i < LIT_MAX; i++) {
        if (i >= n)
            break;
        if (buf[i] != lit[i])
            return 0;
    }
    return 1;
}
#define PFX(buf, s)   lit_eq((buf), (s), sizeof(s) - 1)
#define EXACT(buf, s) (lit_eq((buf), (s), sizeof(s) - 1) && (buf)[sizeof(s) - 1] == '\0')

static __always_inline int net_table_id(const char *t)
{
    if (EXACT(t, "tcp"))  return T_TCP;
    if (EXACT(t, "tcp6")) return T_TCP6;
    if (EXACT(t, "udp"))  return T_UDP;
    if (EXACT(t, "udp6")) return T_UDP6;
    if (EXACT(t, "unix")) return T_UNIX;
    if (EXACT(t, "raw"))  return T_RAW;
    if (EXACT(t, "raw6")) return T_RAW6;
    return -1;
}

static __always_inline void classify(const char *p, u32 cur_tgid,
                                     struct classify_t *out)
{
    out->bucket = B_NONE;
    out->artifact = 0;
    out->table = 0;
    out->target_pid = 0;

    if (p[0] != '/')
        return;

    /* Physical-memory device nodes. */
    if (EXACT(p, "/dev/mem"))   { out->bucket = B_DEVMEM; return; }
    if (EXACT(p, "/dev/crash")) { out->bucket = B_CRASH;  return; }

    if (!PFX(p, "/proc/"))
        return;

    if (EXACT(p, "/proc/kcore")) { out->bucket = B_KCORE; return; }

    /* /proc/net/<table> */
    if (PFX(p + 6, "net/")) {
        char t[8] = {};
#pragma unroll
        for (int i = 0; i < 8; i++)
            t[i] = p[(10 + i) & 63];
        int id = net_table_id(t);
        if (id >= 0) { out->bucket = B_NETTABLE; out->table = (u8)id; }
        return;
    }

    /* /proc/<pid|self|thread-self>/<suffix> -- find where <suffix> starts. */
    u32 target = 0, base = 0;

    if (PFX(p + 6, "self/")) {
        target = cur_tgid;
        base = 11;                          /* strlen("/proc/self/")         */
    } else if (PFX(p + 6, "thread-self/")) {
        target = cur_tgid;
        base = 18;                          /* strlen("/proc/thread-self/")  */
    } else {
        u32 nd = 0, v = 0;
#pragma unroll
        for (int i = 0; i < 7; i++) {
            char c = p[(6 + i) & 63];
            if (c < '0' || c > '9')
                break;
            v = v * 10 + (u32)(c - '0');
            nd++;
        }
        if (nd == 0 || p[(6 + nd) & 63] != '/')
            return;
        target = v;
        base = 6 + nd + 1;
    }

    char s[16] = {};
#pragma unroll
    for (int i = 0; i < 16; i++)
        s[i] = p[(base + i) & 63];

    out->target_pid = target;

    if (EXACT(s, "mem"))     { out->bucket = B_PIDMEM; return; }

    /* Some collectors read the per-process view of the network tables. */
    if (PFX(s, "net/")) {
        char t[8] = {};
#pragma unroll
        for (int i = 0; i < 8; i++)
            t[i] = p[(base + 4 + i) & 63];
        int id = net_table_id(t);
        if (id >= 0) { out->bucket = B_NETTABLE; out->table = (u8)id; }
        return;
    }

    out->bucket = B_PROCMETA;
    if      (EXACT(s, "environ")) out->artifact = A_ENVIRON;
    else if (EXACT(s, "maps"))    out->artifact = A_MAPS;
    else if (EXACT(s, "smaps"))   out->artifact = A_SMAPS;
    else if (EXACT(s, "exe"))     out->artifact = A_EXE;
    else if (EXACT(s, "fd") || PFX(s, "fd/")) out->artifact = A_FD;
    else if (EXACT(s, "cmdline")) out->artifact = A_CMDLINE;
    else if (EXACT(s, "status"))  out->artifact = A_STATUS;
    else if (EXACT(s, "statm"))   out->artifact = A_STATM;
    else if (EXACT(s, "stat"))    out->artifact = A_STAT;
    else                          out->bucket = B_NONE;   /* uninteresting */
}

/* ===========================================================================
 * Lineage
 * ========================================================================= */

static __always_inline u32 lineage_root(u32 tgid)
{
    u32 *r = lineage.lookup(&tgid);
    /* Unseeded pids become their own root.  Userspace seeds every live pid at
     * startup, so in practice this only fires for a pid that appeared in the
     * gap between the seed scan and probe attachment. */
    return r ? *r : tgid;
}

TRACEPOINT_PROBE(sched, sched_process_fork)
{
    u32 ptgid = bpf_get_current_pid_tgid() >> 32;
    u32 child = args->child_pid;
    u32 root = lineage_root(ptgid);
    lineage.update(&child, &root);
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_exit)
{
    u32 pid = args->pid;
    lineage.delete(&pid);
    return 0;
}

/* setsid() makes the caller a session leader, which by our definition starts a
 * NEW lineage.  Without this, every SSH login forked from the long-lived sshd
 * master would inherit sshd's root and all concurrent logins would merge into
 * one actor.  Attached from Python so a missing symbol degrades gracefully. */
int trace_setsid_ret(struct pt_regs *ctx)
{
    if ((long)PT_REGS_RC(ctx) < 0)
        return 0;
    u32 tgid = bpf_get_current_pid_tgid() >> 32;
    lineage.update(&tgid, &tgid);
    return 0;
}

/* ===========================================================================
 * Emission helpers
 * ========================================================================= */

static __always_inline void fill(struct event_t *e, u32 type, u32 tgid, u32 pid)
{
    e->ts = bpf_ktime_get_ns();
    e->type = type;
    e->root_pid = lineage_root(tgid);
    e->leaf_pid = pid;
    e->leaf_tgid = tgid;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

static __always_inline void flush_pending(void *ctx, struct fdinfo_t *fi,
                                          u32 tgid, u32 pid)
{
    if (fi->pend_end <= fi->pend_start)
        return;
    struct event_t e = {};
    fill(&e, EV_MEM_READ, tgid, pid);
    e.target_pid = fi->target_pid;
    u32 *target_root = lineage.lookup(&fi->target_pid);
    e.target_root_pid = target_root ? *target_root : 0;
    e.arg32 = fi->bucket;
    e.off = fi->pend_start;
    e.len = fi->pend_end - fi->pend_start;
    events.perf_submit(ctx, &e, sizeof(e));
    fi->pend_start = 0;
    fi->pend_end = 0;
}

static __always_inline void account_read(void *ctx, struct fdinfo_t *fi,
                                         u64 off, u64 len, u32 tgid, u32 pid)
{
    if (len == 0)
        return;
    /* Extend the current contiguous run, or flush it and start a new one. */
    if (fi->pend_end > fi->pend_start && fi->pend_end == off) {
        fi->pend_end = off + len;
    } else {
        flush_pending(ctx, fi, tgid, pid);
        fi->pend_start = off;
        fi->pend_end = off + len;
    }
    /* Small process reads must be visible even without an explicit close.
     * Whole-machine reads retain batching to limit event volume. */
    if (fi->bucket == B_PIDMEM || fi->pend_end - fi->pend_start >= FLUSH_BYTES)
        flush_pending(ctx, fi, tgid, pid);
}

/* ===========================================================================
 * open() -> bucket classification
 * ========================================================================= */

static __always_inline void open_enter(const char *filename, u64 flags)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;
    if (tgid == SELF_TGID)
        return;

    int zero = 0;
    struct pathbuf_t *b = pbuf.lookup(&zero);
    if (!b)
        return;
    if (bpf_probe_read_user_str(b->p, PATHBUF_SZ, (void *)filename) < 0)
        return;

    struct classify_t c = {};
    classify(b->p, tgid, &c);
    if (c.bucket == B_NONE)
        return;

    /* Writing to /dev/mem is not acquisition.  O_RDWR still counts -- some
     * tools open read-write out of habit -- but the flag is recorded. */
    c.rdonly = ((flags & O_ACCMODE_) == O_WRONLY_) ? 0 : 1;
    if (!c.rdonly)
        return;

    openscratch.update(&id, &c);
}

static __always_inline void open_exit(void *ctx, long ret)
{
    u64 id = bpf_get_current_pid_tgid();
    struct classify_t *c = openscratch.lookup(&id);
    if (!c)
        return;
    if (ret < 0) {
        openscratch.delete(&id);
        return;
    }
    u32 tgid = id >> 32, pid = id;

    /* Metadata reads are reported at open() time: the open IS the signal, and
     * tracking reads on hundreds of tiny procfs files would add volume without
     * adding information.  Self-reads are skipped -- a process reading its own
     * /proc entries says nothing about enumeration of OTHER processes, and
     * glibc does it constantly. */
    if (c->bucket == B_PROCMETA) {
        if (c->target_pid != tgid) {
            struct event_t e = {};
            fill(&e, EV_PROC_META, tgid, pid);
            e.target_pid = c->target_pid;
            e.arg32 = c->artifact;
            events.perf_submit(ctx, &e, sizeof(e));
        }
        openscratch.delete(&id);
        return;
    }

    struct fdinfo_t fi = {};
    fi.bucket = c->bucket;
    fi.artifact = c->artifact;
    fi.table = c->table;
    fi.target_pid = c->target_pid;
    fi.rdonly = c->rdonly;
    u64 key = FDKEY(tgid, ret);
    fdinfo.update(&key, &fi);

    /* Rare door: report the open at once. Still just a fact -- the kernel
     * side makes no judgement about whether this caller is legitimate. */
    if (IS_RARE_DOOR(c->bucket)) {
        struct event_t e = {};
        fill(&e, EV_RARE_OPEN, tgid, pid);
        e.arg32 = c->bucket;
        events.perf_submit(ctx, &e, sizeof(e));
    }
    openscratch.delete(&id);
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat)
{
    open_enter(args->filename, (u64)args->flags);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_openat)  { open_exit(args, args->ret); return 0; }

TRACEPOINT_PROBE(syscalls, sys_enter_open)
{
    open_enter(args->filename, (u64)args->flags);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_open)    { open_exit(args, args->ret); return 0; }

TRACEPOINT_PROBE(syscalls, sys_enter_openat2)
{
    /* struct open_how { __u64 flags; __u64 mode; __u64 resolve; } */
    u64 flags = 0;
    bpf_probe_read_user(&flags, sizeof(flags), (void *)args->how);
    open_enter(args->filename, flags);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_openat2) { open_exit(args, args->ret); return 0; }

/* readlink() is how /proc/<pid>/exe and /proc/<pid>/fd/N are actually read.
 * Without this probe, an `ls -l` sweep of every /proc/<pid>/exe is collection is invisible. */
static __always_inline void readlink_enter(void *ctx, const char *path)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32, pid = id;
    if (tgid == SELF_TGID)
        return;
    int zero = 0;
    struct pathbuf_t *b = pbuf.lookup(&zero);
    if (!b)
        return;
    if (bpf_probe_read_user_str(b->p, PATHBUF_SZ, (void *)path) < 0)
        return;
    struct classify_t c = {};
    classify(b->p, tgid, &c);
    if (c.bucket != B_PROCMETA || c.target_pid == tgid)
        return;
    struct event_t e = {};
    fill(&e, EV_PROC_META, tgid, pid);
    e.target_pid = c.target_pid;
    e.arg32 = c.artifact;
    events.perf_submit(ctx, &e, sizeof(e));
}

TRACEPOINT_PROBE(syscalls, sys_enter_readlinkat)
{
    readlink_enter(args, args->pathname);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_readlink)
{
    readlink_enter(args, args->path);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_close)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32, pid = id;
    u64 key = FDKEY(tgid, args->fd);
    struct fdinfo_t *fi = fdinfo.lookup(&key);
    if (fi) {
        flush_pending(args, fi, tgid, pid);
        fdinfo.delete(&key);
    }
    diagfd.delete(&key);
    return 0;
}

/* ===========================================================================
 * read accounting
 *
 * The syscall EXIT return value is used everywhere.  Using the requested count
 * would inflate coverage on every short read.
 * ========================================================================= */

static __always_inline void read_enter(int fd, u64 off, u8 has_off)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;
    if (tgid == SELF_TGID)
        return;
    u64 key = FDKEY(tgid, fd);
    if (!fdinfo.lookup(&key))
        return;                 /* untracked fd: cheapest possible rejection */
    struct rdctx_t rc = {};
    rc.fd = fd;
    rc.off = off;
    rc.has_off = has_off;
    rdscratch.update(&id, &rc);
}

static __always_inline void read_exit(void *ctx, long ret)
{
    u64 id = bpf_get_current_pid_tgid();
    struct rdctx_t *rc = rdscratch.lookup(&id);
    if (!rc)
        return;
    u32 tgid = id >> 32, pid = id;
    u64 key = FDKEY(tgid, rc->fd);
    struct fdinfo_t *fi = fdinfo.lookup(&key);
    if (fi && ret > 0) {
        if (fi->bucket == B_NETTABLE) {
            /* One report per table per fd: the table was read, that is all we
             * need.  Further reads of the same fd add nothing. */
            if (!fi->emitted) {
                fi->emitted = 1;
                struct event_t e = {};
                fill(&e, EV_NET_TABLE, tgid, pid);
                e.arg32 = fi->table;
                events.perf_submit(ctx, &e, sizeof(e));
            }
        } else {
            /* Sequential read() advances our shadow position; pread()/preadv()
             * carry an explicit offset and leave it alone. */
            u64 off = rc->has_off ? rc->off : fi->pos;
            account_read(ctx, fi, off, (u64)ret, tgid, pid);
            if (!rc->has_off)
                fi->pos = off + (u64)ret;
        }
    }
    rdscratch.delete(&id);
}

TRACEPOINT_PROBE(syscalls, sys_enter_read)
{
    read_enter(args->fd, 0, 0);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_read)    { read_exit(args, args->ret); return 0; }

TRACEPOINT_PROBE(syscalls, sys_enter_readv)
{
    read_enter(args->fd, 0, 0);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_readv)   { read_exit(args, args->ret); return 0; }

TRACEPOINT_PROBE(syscalls, sys_enter_pread64)
{
    read_enter(args->fd, (u64)args->pos, 1);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_pread64) { read_exit(args, args->ret); return 0; }

TRACEPOINT_PROBE(syscalls, sys_enter_preadv)
{
    /* preadv splits the offset across two longs. */
    u64 off = ((u64)args->pos_h << 32) | (u32)args->pos_l;
    read_enter(args->fd, off, 1);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_preadv)  { read_exit(args, args->ret); return 0; }

/* ---------------------------------------------------------------------------
 * splice / sendfile / copy_file_range
 *
 * These move bytes OUT of a tracked descriptor without issuing any read
 * syscall at all, so without these probes a dump written with splice() would
 * be completely invisible to the byte accounting -- and therefore to both the
 * completeness rule and the shape rule.  Same class of gap as sock_diag was
 * for the connection tables: a second, quieter door into the same data.
 *
 * All three take an OPTIONAL offset pointer.  When it is non-NULL the kernel
 * does not advance the file position, which is exactly pread() semantics -- so
 * the existing has_off path handles it and no new accounting logic is needed.
 * The exit return value is the count actually transferred, which is what
 * read_exit already uses.
 * ------------------------------------------------------------------------- */

static __always_inline void transfer_enter(int fd_in, void *off_ptr)
{
    u64 off = 0;
    u8 has_off = 0;
    if (off_ptr) {
        /* A bad pointer means the syscall is about to fail anyway; fall back
         * to the tracked position rather than inventing an offset. */
        if (bpf_probe_read_user(&off, sizeof(off), off_ptr) == 0)
            has_off = 1;
    }
    read_enter(fd_in, off, has_off);
}

TRACEPOINT_PROBE(syscalls, sys_enter_splice)
{
    transfer_enter(args->fd_in, (void *)args->off_in);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_splice)  { read_exit(args, args->ret); return 0; }

TRACEPOINT_PROBE(syscalls, sys_enter_sendfile64)
{
    transfer_enter(args->in_fd, (void *)args->offset);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_sendfile64) { read_exit(args, args->ret); return 0; }

TRACEPOINT_PROBE(syscalls, sys_enter_copy_file_range)
{
    transfer_enter(args->fd_in, (void *)args->off_in);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_copy_file_range) { read_exit(args, args->ret); return 0; }

/* lseek's return value IS the resulting absolute offset, so SEEK_CUR and
 * SEEK_END need no special handling.  A seek breaks the contiguous run. */
TRACEPOINT_PROBE(syscalls, sys_enter_lseek)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32;
    if (tgid == SELF_TGID)
        return 0;
    u64 key = FDKEY(tgid, args->fd);
    if (!fdinfo.lookup(&key))
        return 0;
    struct rdctx_t rc = {};
    rc.fd = args->fd;
    rdscratch.update(&id, &rc);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_lseek)
{
    u64 id = bpf_get_current_pid_tgid();
    struct rdctx_t *rc = rdscratch.lookup(&id);
    if (!rc)
        return 0;
    u32 tgid = id >> 32, pid = id;
    u64 key = FDKEY(tgid, rc->fd);
    struct fdinfo_t *fi = fdinfo.lookup(&key);
    if (fi && args->ret >= 0) {
        flush_pending(args, fi, tgid, pid);
        fi->pos = (u64)args->ret;
    }
    rdscratch.delete(&id);
    return 0;
}

/* mmap() of a tracked fd.  mmap(/dev/mem) + memcpy issues no read syscalls at
 * all and would otherwise be a silent hole.  This is deliberately optimistic:
 * we count the MAPPED extent, not the pages actually touched. */
TRACEPOINT_PROBE(syscalls, sys_enter_mmap)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32, pid = id;
    if (tgid == SELF_TGID)
        return 0;
    u64 key = FDKEY(tgid, args->fd);
    struct fdinfo_t *fi = fdinfo.lookup(&key);
    if (!fi || fi->bucket == B_NETTABLE)
        return 0;
    struct event_t e = {};
    fill(&e, EV_MEM_MMAP, tgid, pid);
    e.target_pid = fi->target_pid;
    u32 *target_root = lineage.lookup(&fi->target_pid);
    e.target_root_pid = target_root ? *target_root : 0;
    e.arg32 = fi->bucket;
    e.off = args->off;
    e.len = args->len;
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* ===========================================================================
 * sock_diag netlink
 *
 * This is the path modern ss-style tools use.  It never touches /proc/net, so
 * a /proc-only network detector would miss it entirely.
 * ========================================================================= */

TRACEPOINT_PROBE(syscalls, sys_enter_socket)
{
    u64 id = bpf_get_current_pid_tgid();
    if ((u32)(id >> 32) == SELF_TGID)
        return 0;
    if (args->family != AF_NETLINK_ || args->protocol != NETLINK_SOCK_DIAG_)
        return 0;
    u8 one = 1;
    sockscratch.update(&id, &one);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_socket)
{
    u64 id = bpf_get_current_pid_tgid();
    u8 *m = sockscratch.lookup(&id);
    if (!m)
        return 0;
    if (args->ret >= 0) {
        u64 key = FDKEY((u32)(id >> 32), args->ret);
        u8 one = 1;
        diagfd.update(&key, &one);
    }
    sockscratch.delete(&id);
    return 0;
}

/* A netlink socket opened specifically with the SOCK_DIAG protocol number has
 * essentially one purpose, so any send on it is reported.  Where the message
 * buffer is directly reachable we additionally confirm NLM_F_DUMP and say so
 * in the evidence; where it is not (sendmsg iovecs we cannot follow), the
 * event is still emitted with confirmed=0. */
static __always_inline void diag_send(void *ctx, int fd, void *buf)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32, pid = id;
    if (tgid == SELF_TGID)
        return;
    u64 key = FDKEY(tgid, fd);
    if (!diagfd.lookup(&key))
        return;

    u32 confirmed = 0;
    if (buf) {
        struct nlmsghdr_ nh = {};
        if (bpf_probe_read_user(&nh, sizeof(nh), buf) == 0 &&
            (nh.nlmsg_flags & NLM_F_DUMP_) == NLM_F_DUMP_)
            confirmed = 1;
    }
    struct event_t e = {};
    fill(&e, EV_SOCK_DIAG, tgid, pid);
    e.arg32 = confirmed;
    events.perf_submit(ctx, &e, sizeof(e));
}

TRACEPOINT_PROBE(syscalls, sys_enter_sendto)
{
    diag_send(args, args->fd, (void *)args->buff);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_write)
{
    diag_send(args, args->fd, (void *)args->buf);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_enter_sendmsg)
{
    /* Follow msghdr -> iov[0].iov_base to reach the nlmsghdr. */
    void *p = NULL;
    struct u_msghdr mh = {};
    if (bpf_probe_read_user(&mh, sizeof(mh), (void *)args->msg) == 0 &&
        mh.msg_iov && mh.msg_iovlen > 0) {
        struct u_iovec iov = {};
        if (bpf_probe_read_user(&iov, sizeof(iov), mh.msg_iov) == 0)
            p = iov.iov_base;
    }
    diag_send(args, args->fd, p);
    return 0;
}

/* ===========================================================================
 * Kernel module load -- SUPPLEMENTARY signal only
 *
 * LiME-style acquisition dumps physical RAM from kernel space and never issues
 * a userspace read against any device node, so the coverage signal cannot see
 * it.  This is a documented blind spot, not an oversight.  A module load is
 * logged as weak corroborating evidence; it is deliberately NOT sufficient to
 * constitute a namespace hit on its own, because driver and package installs
 * are entirely routine.
 * ========================================================================= */

static __always_inline void module_load(void *ctx)
{
    u64 id = bpf_get_current_pid_tgid();
    u32 tgid = id >> 32, pid = id;
    if (tgid == SELF_TGID)
        return;
    struct event_t e = {};
    fill(&e, EV_MODULE, tgid, pid);
    events.perf_submit(ctx, &e, sizeof(e));
}

TRACEPOINT_PROBE(syscalls, sys_enter_init_module)  { module_load(args); return 0; }
TRACEPOINT_PROBE(syscalls, sys_enter_finit_module) { module_load(args); return 0; }
