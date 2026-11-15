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
 *
 * Why kernel memory and not a file: a userspace collector such as avml is
 * caught by the path it opens, but a kernel-level collector such as LiME
 * reads physical frames directly and never opens a path at all. Only a
 * marker that lives in real RAM is present in a physical-memory image, so
 * this page — not a page-cache page, not a file — is what a LiME dump will
 * contain.
 */
#ifndef TW_CANARY_H
#define TW_CANARY_H

#include "tw_policy.h"

/* One page is a single lottery ticket in physical-memory order.  A collector
 * walks frames in address order, so whether it meets the marker before or after
 * a given secret is a placement accident.  Measured 2026-11-15: with one page,
 * 2 of 3 LiME runs leaked 1-2 copies of a secret whose pages happened to sit
 * earlier.  Sixty-four pages make the first hit arrive much earlier; the cost
 * is 256 KiB held for the module's lifetime. */
#define TW_CANARY_PAGES 64

struct tw_canary {
	void  *pages[TW_CANARY_PAGES]; /* held for the module's lifetime */
	int    npages;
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
