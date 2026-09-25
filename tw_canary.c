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

/*
 * Plant the marker. Allocates one page rather than a small buffer on
 * purpose: a single order-0 page sits in the direct map, so it is present
 * in a physical-memory image and therefore visible to a kernel-level
 * collector such as LiME, not just to a collector that reads a path.
 */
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
