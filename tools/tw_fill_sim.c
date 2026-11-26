/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tools/tw_fill_sim.c — offline simulator for the plausible filler.
 *
 * Builds a synthetic image from tw_fill.h, optionally mixing in all-zero
 * pages the way a real dump does, and reports the same statistics the host
 * harness measures: zero fraction, entropy, zlib size and ratio. It exists so
 * the mix can be tuned in seconds instead of a 400 s LiME dump.
 *
 * Build: cc -std=c99 -O2 -I. -o tw_fill_sim tools/tw_fill_sim.c -lz
 * Usage: ./tw_fill_sim [pages] [zero-page-percent] [seed]
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include "../tw_fill.h"

static double entropy(const unsigned char *p, size_t n)
{
	double h = 0.0;
	size_t count[256];
	size_t i;

	memset(count, 0, sizeof(count));
	for (i = 0; i < n; i++)
		count[p[i]]++;
	for (i = 0; i < 256; i++) {
		if (count[i]) {
			double pr = (double)count[i] / (double)n;

			h -= pr * (log(pr) / log(2.0));
		}
	}
	return h;
}

static void report(const char *tag, const unsigned char *p, size_t n)
{
	uLongf clen = compressBound((uLong)n);
	unsigned char *c = malloc(clen);
	size_t zeros = 0, i;
	int rc;

	for (i = 0; i < n; i++)
		if (!p[i])
			zeros++;
	rc = compress2(c, &clen, p, (uLong)n, 6);
	printf("%-18s raw=%zu zeros=%.2f%% entropy=%.3f compressed=%lu ratio=%.4f%s\n",
	       tag, n, 100.0 * (double)zeros / (double)n, entropy(p, n),
	       (unsigned long)clen, (double)clen / (double)n,
	       rc == Z_OK ? "" : " (compress failed)");
	free(c);
}

int main(int argc, char **argv)
{
	size_t pages = argc > 1 ? (size_t)strtoul(argv[1], NULL, 0) : 16384;
	unsigned zero_pct = argc > 2 ? (unsigned)strtoul(argv[2], NULL, 0) : 29;
	u64 seed = argc > 3 ? strtoull(argv[3], NULL, 0) : 0x123456789abcdefULL;
	size_t n = pages * TW_FILL_PAGE;
	unsigned char *img = malloc(n);
	unsigned char *dec = malloc(n);
	size_t i, dec_n = 0;

	if (!img || !dec) {
		fprintf(stderr, "out of memory\n");
		return 1;
	}

	for (i = 0; i < pages; i++) {
		size_t off = i * TW_FILL_PAGE;
		u64 s = seed ^ ((u64)i * 0x9E3779B97F4A7C15ULL);

		/* Deterministic "is this an all-zero page": a real dump's zero
		 * pages are what the sensor passes through untouched. */
		if ((tw_fill_next(&s) % 100) < zero_pct) {
			memset(img + off, 0, TW_FILL_PAGE);
			continue;
		}
		tw_fill_bytes(img + off, TW_FILL_PAGE, s);
		tw_fill_bytes(dec + dec_n, TW_FILL_PAGE, s);
		dec_n += TW_FILL_PAGE;
	}

	printf("pages=%zu zero_pages=%u%% seed=0x%llx\n", pages, zero_pct,
	       (unsigned long long)seed);
	report("image", img, n);
	if (dec_n)
		report("decoy-only", dec, dec_n);

	free(img);
	free(dec);
	return 0;
}
