/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tw_filter.h — pure line/taint filtering for the pre-capture surfaces.
 *
 * The kernel hook must not contain a second copy of the filtering rule, and
 * the rule must be testable without a kernel. Like tw_policy.h and tw_fill.h
 * this header compiles in both spaces: no allocation, no I/O, no printk, no
 * sleeping lock. The caller owns the buffer.
 *
 * Line surfaces are **blanked in place**, not compacted. That keeps the read
 * return value and the file offset semantics unchanged, so a `pread64` caller
 * cannot be driven into re-reading the bytes that were removed, and a fully
 * filtered chunk can never look like EOF. A marker line becomes a line of
 * spaces; the newline is preserved.
 *
 * Known limitation (P-PRE-8 residual): a marker split across two read()
 * returns is not reconstructed. The tools that read these surfaces use large
 * chunks, and the unit tests document the boundary rather than hiding it.
 */
#ifndef TW_FILTER_H
#define TW_FILTER_H

#include "tw_policy.h"

/* Naive substring search; the needles are short and the inputs are page-sized
 * at most. Kept local so the header does not depend on memmem(). */
static inline bool tw_filter_contains(const char *buf, size_t len,
				      const char *needle)
{
	size_t n = 0, i;

	if (!needle)
		return false;
	while (needle[n])
		n++;
	if (n == 0 || n > len)
		return false;
	for (i = 0; i + n <= len; i++) {
		size_t j;

		for (j = 0; j < n; j++) {
			if (buf[i + j] != needle[j])
				break;
		}
		if (j == n)
			return true;
	}
	return false;
}

/*
 * Blank every complete line containing any needle. Returns the number of
 * lines blanked. The buffer length and every newline are preserved; a final
 * line without a newline is treated as a line. No-marker input is untouched.
 */
static inline size_t tw_filter_blank_lines(char *buf, size_t len,
					   const char *const *needles,
					   size_t nneedles)
{
	size_t r = 0, blanked = 0;

	while (r < len) {
		size_t e = r, line_len, i;
		bool hit = false;

		while (e < len && buf[e] != '\n')
			e++;
		line_len = e - r + (e < len ? 1 : 0);
		for (i = 0; i < nneedles; i++) {
			if (tw_filter_contains(buf + r, line_len, needles[i])) {
				hit = true;
				break;
			}
		}
		if (hit) {
			for (i = r; i < e; i++)
				buf[i] = ' ';
			blanked++;
		}
		r += line_len;
	}
	return blanked;
}

/*
 * Remove every complete line containing any needle. Returns the new length.
 * Used on read()/syslog(2), where the kernel has already advanced the file
 * position by the original count, so the dropped bytes are not re-read. A
 * fully removed chunk returns one newline, never 0 (which the reader would
 * mistake for EOF). A final line without a newline is treated as a line.
 */
static inline size_t tw_filter_remove_lines(char *buf, size_t len,
					    const char *const *needles,
					    size_t nneedles)
{
	size_t r = 0, w = 0;

	while (r < len) {
		size_t e = r, line_len, i;
		bool drop = false;

		while (e < len && buf[e] != '\n')
			e++;
		line_len = e - r + (e < len ? 1 : 0);
		for (i = 0; i < nneedles; i++) {
			if (tw_filter_contains(buf + r, line_len, needles[i])) {
				drop = true;
				break;
			}
		}
		if (!drop) {
			if (w != r)
				memmove(buf + w, buf + r, line_len);
			w += line_len;
		}
		r += line_len;
	}
	if (w == 0 && len > 0) {
		/* One space, not a newline: a /dev/kmsg read returns one record,
		 * so a blank line here would be visible as a line.  A space is
		 * still non-EOF, so the caller continues to the next record. */
		buf[0] = ' ';
		return 1;
	}
	return w;
}


/*
 * Blank only the message part of a kmsg/syslog line, preserving the record
 * prefix (the "priority,seq,time,flags;" header for /dev/kmsg, or the
 * "[timestamp]" for a syslog buffer).  Blanking the whole line destroys the
 * timestamp and makes dmesg print a zero-time empty record, which is a larger
 * anomaly than an empty message under the real timestamp.
 */
static inline size_t tw_filter_blank_message(char *buf, size_t len,
					     const char *const *needles,
					     size_t nneedles)
{
	size_t r = 0;

	while (r < len) {
		size_t e = r, line_len, content = 0, i;

		while (e < len && buf[e] != '\n')
			e++;
		line_len = e - r + (e < len ? 1 : 0);
		for (i = r; i < e; i++) {
			if (buf[i] == ';' || buf[i] == ']') {
				content = i + 1 - r;
				break;
			}
		}
		for (i = 0; i < nneedles; i++) {
			if (tw_filter_contains(buf + r + content,
					       line_len - content, needles[i])) {
				size_t j;

				for (j = r + content; j < e; j++)
					buf[j] = ' ';
				break;
			}
		}
		r += line_len;
	}
	return len;
}

/*
 * Clear bits from the first decimal number in the buffer, preserving the rest
 * (normally "\n"). Used for /proc/sys/kernel/tainted. Clearing bits can only
 * shorten the decimal representation, so the buffer never needs to grow.
 */
static inline size_t tw_filter_taint(char *buf, size_t len,
				     unsigned long clear_bits)
{
	unsigned long v = 0;
	size_t i = 0;
	bool any = false;
	char tmp[32];
	size_t n = 0, k;

	while (i < len && buf[i] >= '0' && buf[i] <= '9') {
		unsigned long nv = v * 10 + (unsigned long)(buf[i] - '0');

		if (nv < v)		/* overflow: leave the text alone */
			return len;
		v = nv;
		any = true;
		i++;
	}
	if (!any)
		return len;

	v &= ~clear_bits;
	do {
		tmp[n++] = (char)('0' + (v % 10));
		v /= 10;
	} while (v);
	for (k = 0; k < n / 2; k++) {
		char c = tmp[k];

		tmp[k] = tmp[n - 1 - k];
		tmp[n - 1 - k] = c;
	}
	if (n > i)			/* defensive: cannot happen */
		return len;
	for (k = 0; k < n; k++)
		buf[k] = tmp[k];
	if (n < i)
		memmove(buf + n, buf + i, len - i);
	return len - (i - n);
}

#endif /* TW_FILTER_H */
