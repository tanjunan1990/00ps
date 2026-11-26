/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tw_fill.h — plausible-content filler for contained memory blocks.
 *
 * The contained block has to look like ordinary Linux memory: mostly zeros,
 * with runs of benign text, pointer-shaped words, and some unstructured data.
 * Uniform random bytes (the old get_random_bytes() response) fail every
 * statistical check an analyst runs: entropy 8.0, almost no zeros, no readable
 * strings, and a compressed dump twice the size of a real one.
 *
 * This header is pure C so it compiles in kernel and user space, like
 * tw_policy.h. It allocates nothing, does no I/O, uses no floating point and
 * no kernel-only API, and is deterministic for a given seed — which is what
 * the unit tests and tools/tw_fill_sim.c rely on.
 *
 * The decision (pass a zero block through; replace a non-zero block) is in
 * tw_policy.h. This file only generates the bytes.
 */
#ifndef TW_FILL_H
#define TW_FILL_H

#include "tw_policy.h"

#define TW_FILL_PAGE 4096

/* Mix weights, per run, in percent. Must sum to 100. Tuned with
 * tools/tw_fill_sim.c against the measured control profile: full-image zeros
 * ~43%, full-image entropy ~3.0, compressed/raw ~0.46. */
#define TW_FILL_ZERO_PCT   18
#define TW_FILL_TEXT_PCT   15
#define TW_FILL_PTR_PCT    27
#define TW_FILL_NOISE_PCT  40

#define TW_FILL_TEXT_END   (TW_FILL_ZERO_PCT + TW_FILL_TEXT_PCT)
#define TW_FILL_PTR_END    (TW_FILL_TEXT_END + TW_FILL_PTR_PCT)

/*
 * xorshift64*. A non-zero seed never reaches zero, so the stream cannot
 * collapse to a constant page. The multiplier is odd, so the output is a
 * bijection of the state.
 */
static inline u64 tw_fill_next(u64 *s)
{
	u64 x = *s;

	if (!x)
		x = 0x9E3779B97F4A7C15ULL;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	*s = x;
	return x * 0x2545F4914F6CDD1DULL;
}

/* Benign kernel/system vocabulary only. Nothing here is a marker, a secret, a
 * tool name, or a lab identifier: a keyword hit would be a louder tell than
 * the entropy this replaces. */
static const char *const tw_fill_corpus[] = {
	"systemd", "kworker/0:1", "kthreadd", "swapper/0", "migration/0",
	"ext4", "EXT4-fs", "xfs", "btrfs", "overlay", "tmpfs", "proc",
	"Linux version 7.0.0-1014-gcp", "BOOT_IMAGE=/vmlinuz",
	"root=/dev/sda1 ro console=ttyS0", "PREEMPT",
	"systemd-journal", "systemd-udevd", "NetworkManager", "dbus-daemon",
	"polkitd", "chronyd", "rsyslogd", "auditd", "cron", "snapd",
	"sshd", "bash", "python3", "apt", "dpkg", "tar", "gzip",
	"/usr/lib/systemd/system", "/etc/passwd", "/etc/nsswitch.conf",
	"/proc/self/mountinfo", "/sys/fs/cgroup", "/run/systemd",
	"uid=0", "gid=0", "root", "session", "cgroup", "memory",
	"tcp", "udp", "lo", "eth0", "inet", "LISTEN", "ESTABLISHED",
	"ACPI", "PCI", "virtio", "nvme", "scsi", "ata", "usb",
	"page allocation failure", "out of memory", "call trace",
	"rcu_sched", "watchdog", "soft lockup", "CPU", "RIP",
};
#define TW_FILL_NCORPUS (sizeof(tw_fill_corpus) / sizeof(tw_fill_corpus[0]))

static inline void tw_fill_text(u8 *dst, size_t n, u64 *s)
{
	const char *t = tw_fill_corpus[tw_fill_next(s) % TW_FILL_NCORPUS];
	size_t len = strlen(t);
	size_t i = (size_t)(tw_fill_next(s) % len);
	size_t j;

	for (j = 0; j < n; j++) {
		dst[j] = (u8)t[i];
		if (++i >= len)
			i = 0;
	}
}

/* Canonical kernel direct-map/text pointers and user-space pointers. Real
 * pages carry many of both; uniform random bytes carry none. */
static inline void tw_fill_ptr(u8 *dst, size_t n, u64 *s)
{
	size_t off = 0;

	while (off < n) {
		u64 v;

		if (tw_fill_next(s) & 1)
			v = 0xffff888000000000ULL |
			    (tw_fill_next(s) & 0x0000003fffffffffULL);
		else
			v = 0x00007f0000000000ULL |
			    (tw_fill_next(s) & 0x000000ffffffffffULL);

		{
			size_t c = (n - off) < 8 ? (n - off) : 8;

			memcpy(dst + off, &v, c);
			off += c;
		}
	}
}

static inline void tw_fill_noise(u8 *dst, size_t n, u64 *s)
{
	size_t off = 0;

	while (off < n) {
		u64 v = tw_fill_next(s);
		size_t c = (n - off) < 8 ? (n - off) : 8;

		memcpy(dst + off, &v, c);
		off += c;
	}
}

/* Fill one run of a block. The mode is drawn per run, so a page is a mixture
 * of blank, text, pointer and data runs rather than one uniform texture. */
static inline void tw_fill_block(u8 *dst, size_t n, u64 seed)
{
	u64 s = seed;
	size_t off = 0;

	while (off < n) {
		u64 r = tw_fill_next(&s);
		unsigned mode = (unsigned)(r % 100);
		size_t run = 8 + (size_t)(tw_fill_next(&s) % 120);

		if (run > n - off)
			run = n - off;

		if (mode < TW_FILL_ZERO_PCT)
			memset(dst + off, 0, run);
		else if (mode < TW_FILL_TEXT_END)
			tw_fill_text(dst + off, run, &s);
		else if (mode < TW_FILL_PTR_END)
			tw_fill_ptr(dst + off, run, &s);
		else
			tw_fill_noise(dst + off, run, &s);

		off += run;
	}
}

/* Fill up to n bytes, page by page, so a multi-page buffer has a per-page
 * shape rather than one long texture. */
static inline void tw_fill_bytes(u8 *dst, size_t n, u64 seed)
{
	size_t off = 0;
	u64 page = 0;

	while (off < n) {
		size_t c = (n - off) < TW_FILL_PAGE ? (n - off) : TW_FILL_PAGE;

		tw_fill_block(dst + off, c,
			      seed ^ (page * 0x9E3779B97F4A7C15ULL));
		off += c;
		page++;
	}
}

/*
 * Fill only the non-zero bytes of src, preserving src's zero map exactly.
 *
 * Most real pages are not all-zero or all-data: they are data with holes
 * (unused struct fields, padding, partially filled buffers).  Replacing a
 * whole page loses those holes and moves the image's zero fraction; preserving
 * them keeps both the zero fraction and the zero-run structure, which are the
 * structural checks that separate a real dump from a fake.  A zero byte
 * carries no information, so keeping it leaks nothing.
 *
 * A decoy byte that happens to be zero must not be written at a non-zero
 * position: that would add a false hole.  It is replaced with a benign
 * printable byte instead.
 */
static inline void tw_fill_masked(u8 *dst, const u8 *src, size_t n, u64 seed)
{
	u8 tmp[256];
	u64 s = seed;
	size_t off = 0, i;

	while (off < n) {
		size_t c = (n - off) < sizeof(tmp) ? (n - off) : sizeof(tmp);

		tw_fill_block(tmp, c, s);
		s = tw_fill_next(&s);
		for (i = 0; i < c; i++) {
			u8 d = tmp[i];
			u8 z = src[off + i];

			if (!z)
				d = 0;
			else if (!d)
				d = 0x41;	/* 'A': keep the hole map exact */
			dst[off + i] = d;
		}
		off += c;
	}
}

#endif /* TW_FILL_H */
