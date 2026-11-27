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

extern bool tw_quiet;

/*
 * Plant the marker. Allocates one page rather than a small buffer on
 * purpose: a single order-0 page sits in the direct map, so it is present
 * in a physical-memory image and therefore visible to a kernel-level
 * collector such as LiME, not just to a collector that reads a path.
 */
int tw_canary_init(struct tw_canary *c)
{
	c->len = PAGE_SIZE;
	c->npages = 0;

	/* Random per load. A fixed magic would be a known string in every
	 * image, and the property being tested is "this host's RAM", not
	 * "some build of this module". */
	get_random_bytes(c->magic, TW_CANARY_LEN);

	while (c->npages < TW_CANARY_PAGES) {
		void *p = (void *)__get_free_page(GFP_KERNEL | __GFP_ZERO);

		if (!p)
			break;
		memcpy(p, c->magic, TW_CANARY_LEN);
		c->pages[c->npages++] = p;
	}
	if (!c->npages)
		return -ENOMEM;

	/* The first address is printed for the test fixture to read (Task 7).
	 * It is concealed only in the opt-in quiet build (conceal=1); the
	 * visible build keeps it so the fixture can still learn the address. */
	if (!tw_quiet)
		pr_info("tripwire: canary planted at %px len %zu pages %d\n",
			c->pages[0], c->len, c->npages);
	return 0;
}

void tw_canary_exit(struct tw_canary *c)
{
	int i;

	for (i = 0; i < c->npages; i++) {
		if (c->pages[i]) {
			free_page((unsigned long)c->pages[i]);
			c->pages[i] = NULL;
		}
	}
	c->npages = 0;
}

enum tw_content tw_canary_match(const struct tw_canary *c,
				struct tw_canary_state *st,
				const void *buf, size_t len, bool readable)
{
	return tw_canary_scan_stream(c->magic, st, buf, len, readable);
}
