/* tests/tap.h — assertion helpers for the policy unit tests.
 *
 * Deliberately dependency-free: the EC2 host may have no reachable package
 * mirror, and a test harness that needs installing is a test harness that
 * does not get run.
 */
#ifndef TW_TAP_H
#define TW_TAP_H

#include <stdio.h>

static int tw_tap_run;
static int tw_tap_fail;

#define TW_CHECK(cond, ...) do {                          \
	tw_tap_run++;                                     \
	if (!(cond)) {                                    \
		tw_tap_fail++;                            \
		printf("not ok %d - ", tw_tap_run);       \
		printf(__VA_ARGS__);                      \
		printf("  (%s:%d)\n", __FILE__, __LINE__);\
	} else {                                          \
		printf("ok %d\n", tw_tap_run);            \
	}                                                 \
} while (0)

#define TW_DONE() do {                                            \
	printf("1..%d\n", tw_tap_run);                            \
	printf("# failed %d of %d\n", tw_tap_fail, tw_tap_run);   \
	return tw_tap_fail ? 1 : 0;                               \
} while (0)

#endif /* TW_TAP_H */
