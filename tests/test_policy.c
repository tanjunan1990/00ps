/* tests/test_policy.c — unit tests for tw_policy.h.
 *
 * These run on any host with a C compiler. That is the point: the decision
 * rules are the part most likely to be wrong, and they must not need a live
 * kernel to check.
 */
#include <string.h>
#include <stdio.h>

#include "../tw_policy.h"
#include "../tw_fill.h"
#include "tap.h"

static struct tw_attrib att_user(void)
{
	struct tw_attrib a;

	memset(&a, 0, sizeof(a));
	a.owner = TW_OWNER_MODULE;
	strcpy(a.module, "tw_fixture");
	a.task_kind = TW_TASK_USER;
	a.tgid = 1234;
	a.tgid_known = true;
	strcpy(a.comm, "insmod");
	a.auid_set = false;          /* 4294967295 == unset */
	a.auid = 4294967295u;
	return a;
}

static void test_content_alone_confirms(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	memset(&s, 0, sizeof(s));
	s.content = TW_CONTENT_PRESENT;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(d.confirmed, "content alone must confirm");
	TW_CHECK(d.kind == TW_KIND_SUCCESS, "content is a success, not an attempt");
	TW_CHECK(d.fired & TW_SIG_CONTENT, "the record must carry which signal fired");
}

static void test_boundary_alone_does_not_confirm(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	memset(&s, 0, sizeof(s));
	s.boundary = true;
	s.buffer_is_memory = true;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(!d.confirmed,
		 "an export primitive entered by a module is not proof of memory: "
		 "the third conjunct of signal 2 needs P2's region test");
	TW_CHECK(d.kind == TW_KIND_ATTEMPT, "recorded as an attempt");
	TW_CHECK(!(d.fired & TW_SIG_CONTENT), "no content signal fired");
}

static void test_context_never_confirms(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	/* The inherited 2-of-3 rule, satisfied exactly. */
	memset(&s, 0, sizeof(s));
	s.context_ns_bits = TW_NS_MEM | TW_NS_PROC;
	s.context_hits = 500;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(!d.confirmed,
		 "the inherited 2-of-3 rule must never confirm — it is the rule "
		 "the design demoted to context");
}

static void test_weak_signals_do_not_add_up(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	/* The trap §6 rejects: two weak signals treated as one strong one. */
	memset(&s, 0, sizeof(s));
	s.boundary = true;
	s.buffer_is_memory = true;
	s.context_ns_bits = TW_NS_MEM | TW_NS_PROC | TW_NS_NET;
	s.context_hits = 100000;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(!d.confirmed,
		 "boundary + context must not confirm: that is same-dimension "
		 "threshold tuning, which §6 rules out");
	TW_CHECK((d.fired & TW_SIG_BOUNDARY) && (d.fired & TW_SIG_CONTEXT),
		 "both signals are still recorded even though neither confirms");
}

static void test_self_is_never_acquisition(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	a.owner = TW_OWNER_SELF;
	memset(&s, 0, sizeof(s));
	s.content = TW_CONTENT_PRESENT;
	s.boundary = true;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(!d.confirmed, "the sensor's own export must never confirm");
	TW_CHECK(d.fired == 0, "and must not be recorded as an attempt either");
}

static void test_unknown_owner_does_not_suppress_content(void)
{
	struct tw_attrib a = att_user();
	struct tw_signals s;
	struct tw_decision d;

	a.owner = TW_OWNER_UNKNOWN;
	memset(&s, 0, sizeof(s));
	s.content = TW_CONTENT_PRESENT;

	d = tw_policy_decide(&a, &s);
	TW_CHECK(d.confirmed,
		 "unknown attribution is recorded as unknown, it does not "
		 "suppress content evidence (§5)");
}

static void test_path_class(void)
{
	TW_CHECK(tw_path_class("/dev/mem", 1234) == TW_OPEN_MEM_DEV, "/dev/mem");
	TW_CHECK(tw_path_class("/dev/fmem", 1234) == TW_OPEN_MEM_DEV, "/dev/fmem (fmem module)");
	TW_CHECK(tw_path_class("/proc/kcore", 1234) == TW_OPEN_MEM_DEV, "/proc/kcore");
	TW_CHECK(tw_path_class("/proc/9/mem", 1234) == TW_OPEN_MEM_DEV, "other proc mem");
	TW_CHECK(tw_path_class("/proc/9/task/10/mem", 1234) == TW_OPEN_MEM_DEV,
		 "mem through /task/<tid>");
	TW_CHECK(tw_path_class("/proc/9/task/10/maps", 1234) == TW_OPEN_PROC_META,
		 "meta through /task/<tid>");
	TW_CHECK(tw_path_class("/proc/9/task/x/mem", 1234) == TW_OPEN_OTHER,
		 "task segment must be numeric");
	TW_CHECK(tw_path_class("/proc/1234/task/1234/mem", 1234) == TW_OPEN_OTHER,
		 "own task mem is self");
	TW_CHECK(tw_path_class("/proc/1234/mem", 1234) == TW_OPEN_OTHER,
		 "reading its own mem is not acquisition");
	TW_CHECK(tw_path_class("/proc/self/mem", 1234) == TW_OPEN_OTHER, "/proc/self");
	TW_CHECK(tw_path_class("/proc/thread-self/mem", 1234) == TW_OPEN_OTHER,
		 "/proc/thread-self");
	TW_CHECK(tw_path_class("/proc/9/maps", 1234) == TW_OPEN_PROC_META, "meta");
	TW_CHECK(tw_path_class("/proc/9/fd/3", 1234) == TW_OPEN_PROC_META, "fd");
	TW_CHECK(tw_path_class("/proc/net/tcp", 1234) == TW_OPEN_PROC_NET, "net");
	TW_CHECK(tw_path_class("/proc/99999999999/maps", 1234) == TW_OPEN_OTHER,
		 "a pid too long to be a pid is not a pid");
	TW_CHECK(tw_path_class("/etc/passwd", 1234) == TW_OPEN_OTHER, "not proc");
	TW_CHECK(tw_path_class("/proc/self", 1234) == TW_OPEN_OTHER, "bare self");
}

static void test_context_bits(void)
{
	TW_CHECK(tw_context_bits(49, 0) == 0, "below the meta threshold");
	TW_CHECK(tw_context_bits(50, 0) == TW_NS_PROC, "at the meta threshold");
	TW_CHECK(tw_context_bits(0, 0x03) == 0, "two net tables is below threshold");
	TW_CHECK(tw_context_bits(0, 0x07) == TW_NS_NET, "three net tables is not");
}

/* A mapping or a kernel-side copy of a channel the open hook already bound
 * has no buffer to poison, so it is refused. The rule is about the channel,
 * not the syscall: an unbound fd is an ordinary file. */
static void test_deny_redirect(void)
{
	TW_CHECK(tw_policy_deny_redirect(true),
		 "a mapping or splice of a bound channel is refused");
	TW_CHECK(!tw_policy_deny_redirect(false),
		 "an unbound fd is an ordinary file and is not refused");
}

static u8 fixed_canary[TW_CANARY_LEN];

static void canary_fixture(void)
{
	int i;

	for (i = 0; i < TW_CANARY_LEN; i++)
		fixed_canary[i] = (u8)(0xA0 + i);
}

static void test_canary_found_whole(void)
{
	struct tw_canary_state st;
	u8 buf[512];

	canary_fixture();
	tw_canary_state_init(&st);

	memset(buf, 0, sizeof(buf));
	memcpy(buf + 100, fixed_canary, TW_CANARY_LEN);

	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, buf, sizeof(buf), true)
		 == TW_CONTENT_PRESENT, "a whole canary in one buffer is found");
}

static void test_canary_split_across_two_buffers(void)
{
	struct tw_canary_state st;
	u8 first[16], second[16];

	canary_fixture();
	tw_canary_state_init(&st);

	/* 16 + 16 = 32: the marker exists only across the join. Scanning either
	 * buffer alone finds nothing, and this is exactly how a chunked
	 * collector would slip past — a false negative indistinguishable from a
	 * clean host. */
	memcpy(first, fixed_canary, 16);
	memcpy(second, fixed_canary + 16, 16);

	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, first, sizeof(first), true)
		 == TW_CONTENT_ABSENT, "the first half alone is not the canary");
	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, second, sizeof(second), true)
		 == TW_CONTENT_PRESENT, "the join across the two buffers is");
}

static void test_canary_split_across_many_small_buffers(void)
{
	struct tw_canary_state st;
	size_t off;
	bool found = false;

	canary_fixture();
	tw_canary_state_init(&st);

	/* One byte at a time. Nothing may be missed and nothing may crash. */
	for (off = 0; off < TW_CANARY_LEN; off++) {
		if (tw_canary_scan_stream(fixed_canary, &st,
					  fixed_canary + off, 1, true)
		    == TW_CONTENT_PRESENT) {
			found = true;
			break;
		}
	}
	TW_CHECK(found, "a canary delivered one byte at a time is still found");
}

static void test_canary_absent_is_absent(void)
{
	struct tw_canary_state st;
	u8 buf[512];

	canary_fixture();
	tw_canary_state_init(&st);
	memset(buf, 0x5A, sizeof(buf));

	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, buf, sizeof(buf), true)
		 == TW_CONTENT_ABSENT, "an ordinary buffer carries no canary");
}

static void test_content_unreadable_is_not_absent(void)
{
	struct tw_canary_state st;

	canary_fixture();
	tw_canary_state_init(&st);

	/* §13: a scan that could not be performed must not be reported as a
	 * clean result. These two values must never be equal. */
	TW_CHECK(tw_canary_scan_stream(fixed_canary, &st, NULL, 0, false)
		 == TW_CONTENT_UNREADABLE,
		 "an unreadable buffer is unreadable, not absent");
	TW_CHECK(TW_CONTENT_UNREADABLE != TW_CONTENT_ABSENT,
		 "the tri-state must not collapse");
}

static void test_short_write_must_still_be_scanned(void)
{
	/* §7: every write is scanned, including one shorter than the marker.
	 *
	 * A 16-byte write cannot hold a 32-byte marker by itself, so skipping
	 * it looks like a free optimisation. It is not one. Consecutive writes
	 * form the marker between them, and the streaming state is exactly what
	 * carries the pieces across. Skipping the first short write drops the
	 * bytes the match needed, and the failure surfaces as a false negative
	 * rather than as a check that did not run.
	 *
	 * tests/host/run.sh case C6 is this scenario end to end. This is the
	 * rule that case depends on. */
	TW_CHECK(tw_policy_scan_write(16),
		 "a write shorter than the marker is scanned");
	TW_CHECK(tw_policy_scan_write(TW_CANARY_LEN),
		 "a write the length of the marker is scanned");
	TW_CHECK(!tw_policy_scan_write(0), "an empty write has nothing to scan");
}

/*
 * The marker does not have to begin at the start of a chunk.
 *
 * The existing split tests all deliver the marker from its first byte, at the
 * start of the first buffer, so the marker's start always coincides with a
 * chunk boundary. A collector's write chunks cut wherever its buffer size puts
 * them, and the marker can start part-way into one with unrelated bytes in
 * front of it. Joining the tail to only the bytes needed to complete the
 * marker, at one alignment, finds the boundary case and misses this one -- a
 * false negative in the only signal §6 lets confirm.
 */
static void test_canary_split_at_a_non_boundary_alignment(void)
{
	struct tw_canary_state st;
	u8 buf[64];
	size_t i;
	enum tw_content seen = TW_CONTENT_ABSENT;

	canary_fixture();
	tw_canary_state_init(&st);

	memset(buf, 0x41, sizeof(buf));
	memcpy(buf + 16, fixed_canary, TW_CANARY_LEN);   /* spans bytes 16..47 */

	/* 16-byte chunks, as the fixture's chunk=16 produces. Bytes 16..31 and
	 * 32..47 fall in different chunks, and neither chunk begins at 16. */
	for (i = 0; i < sizeof(buf) && seen == TW_CONTENT_ABSENT; i += 16)
		seen = tw_canary_scan_stream(fixed_canary, &st,
					     buf + i, 16, true);

	TW_CHECK(seen == TW_CONTENT_PRESENT,
		 "a marker starting part-way into a chunk is still found");
}

/*
 * The copy-time response (LiME compress=1 fix).
 *
 * The rewrite has to happen before the collector's own digest and deflate,
 * so the decision is made from the copied page, not from the export buffer.
 * A marked actor is rewritten whether or not the marker is in this page; an
 * unmarked actor is rewritten only on a content match.  An unreadable page is
 * never a match (design §13: unreadable is not absent, and neither is a
 * licence to rewrite).
 */
static void test_sanitize_copy(void)
{
	TW_CHECK(tw_policy_sanitize_copy(true, TW_CONTENT_ABSENT),
		 "a pre-marked actor's page is rewritten without a match");
	TW_CHECK(tw_policy_sanitize_copy(true, TW_CONTENT_UNREADABLE),
		 "a pre-marked actor's unreadable page is still rewritten");
	TW_CHECK(tw_policy_sanitize_copy(false, TW_CONTENT_PRESENT),
		 "a canary hit rewrites an unmarked actor's page");
	TW_CHECK(!tw_policy_sanitize_copy(false, TW_CONTENT_ABSENT),
		 "no mark and no match leaves the page alone");
	TW_CHECK(!tw_policy_sanitize_copy(false, TW_CONTENT_UNREADABLE),
		 "an unreadable page is not rewritten on its own");
}

static void test_zero_block_class(void)
{
	u8 b[128];

	memset(b, 0, sizeof(b));
	TW_CHECK(tw_bytes_all_zero(b, sizeof(b)), "an all-zero block is detected");
	TW_CHECK(tw_policy_fill_class(b, sizeof(b)) == TW_FILL_PASS,
		 "an all-zero block is passed through (it carries no information)");

	b[127] = 1;
	TW_CHECK(!tw_bytes_all_zero(b, sizeof(b)),
		 "one non-zero byte makes the block non-zero");
	TW_CHECK(tw_policy_fill_class(b, sizeof(b)) == TW_FILL_DECOY,
		 "a non-zero block is replaced with plausible content");
}

static void test_fill_deterministic_and_varied(void)
{
	u8 a[TW_FILL_PAGE], b[TW_FILL_PAGE];
	u8 buf[2 * TW_FILL_PAGE];

	tw_fill_bytes(a, sizeof(a), 0xabcULL);
	tw_fill_bytes(b, sizeof(b), 0xabcULL);
	TW_CHECK(!memcmp(a, b, sizeof(a)),
		 "the same seed produces the same bytes (testability)");

	tw_fill_bytes(b, sizeof(b), 0xabdULL);
	TW_CHECK(memcmp(a, b, sizeof(a)) != 0,
		 "a different seed produces different bytes (per-acquisition variation)");

	tw_fill_bytes(buf, sizeof(buf), 0xabcULL);
	TW_CHECK(memcmp(buf, buf + TW_FILL_PAGE, TW_FILL_PAGE) != 0,
		 "two adjacent pages are not identical");
}

static void test_fill_plausible_page(void)
{
	u8 a[TW_FILL_PAGE];
	size_t i, zeros = 0, ndistinct = 0;
	u8 seen[256];

	memset(seen, 0, sizeof(seen));
	tw_fill_bytes(a, sizeof(a), 0x1234ULL);
	for (i = 0; i < sizeof(a); i++) {
		if (!a[i])
			zeros++;
		seen[a[i]] = 1;
	}
	for (i = 0; i < 256; i++)
		ndistinct += seen[i] ? 1 : 0;

	TW_CHECK(zeros > (sizeof(a) * 7) / 100 &&
		 zeros < (sizeof(a) * 32) / 100,
		 "a decoy page has a plausible zero fraction, not uniform noise");
	TW_CHECK(ndistinct > 80,
		 "a decoy page uses many byte values, like real data");
}

/* The filler must never emit the sensor's marker: a generated canary in the
 * output would falsely confirm an acquisition and is a louder tell than the
 * entropy it replaces. */
static void test_fill_never_emits_banner(void)
{
	u8 page[TW_FILL_PAGE];
	size_t p, i, found = 0;

	for (p = 0; p < 2048; p++) {
		tw_fill_bytes(page, sizeof(page), 0x9000ULL + p);
		for (i = 0; i + 13 <= sizeof(page); i++)
			if (!memcmp(page + i, "Linux version", 13))
				found++;
	}
	TW_CHECK(found == 0, "no generated page contains the kernel banner");
}

static void test_fill_never_emits_a_marker(void)
{
	static const u8 marker[TW_CANARY_LEN] = {
		0x9b, 0x56, 0x94, 0xca, 0xef, 0x7a, 0x6b, 0x64,
		0x83, 0x74, 0xa0, 0xed, 0x58, 0xa4, 0xc8, 0xc1,
		0xbc, 0xe2, 0x78, 0x4e, 0x56, 0x57, 0xea, 0x1d,
		0x0d, 0x38, 0x59, 0x2b, 0xfa, 0x63, 0x0a, 0x85,
	};
	u8 page[TW_FILL_PAGE];
	size_t p, i, found = 0;

	for (p = 0; p < 2048; p++) {
		tw_fill_bytes(page, sizeof(page), 0x5000ULL + p);
		for (i = 0; i + TW_CANARY_LEN <= sizeof(page); i++)
			if (!memcmp(page + i, marker, TW_CANARY_LEN))
				found++;
	}
	TW_CHECK(found == 0, "no generated page contains a 32-byte marker");
}

/* A real page is data with holes, not one texture.  The masked fill must keep
 * the hole map exactly: a zero source byte stays zero, and a non-zero source
 * byte never becomes a zero (a false hole is a structural tell). */
static void test_masked_preserves_zero_map(void)
{
	u8 src[TW_FILL_PAGE], dst[TW_FILL_PAGE];
	size_t i, zeros = 0, bad_zero = 0, bad_data = 0;

	for (i = 0; i < sizeof(src); i++)
		src[i] = (i % 7 == 0) ? 0 : (u8)((i * 31 + 1) | 1);

	tw_fill_masked(dst, src, sizeof(src), 0x77ULL);
	for (i = 0; i < sizeof(src); i++) {
		if (!src[i]) {
			zeros++;
			if (dst[i])
				bad_zero++;
		} else if (!dst[i]) {
			bad_data++;
		}
	}
	TW_CHECK(zeros > 0, "the test page has zero holes");
	TW_CHECK(bad_zero == 0, "a zero source byte stays zero (hole map preserved)");
	TW_CHECK(bad_data == 0, "a non-zero source byte stays non-zero (no false holes)");
}

int main(void)
{
	/* No hand-maintained test count: TW_DONE() prints the plan line from
	 * what actually ran, so adding a case cannot leave a stale number
	 * behind. */
	test_content_alone_confirms();
	test_boundary_alone_does_not_confirm();
	test_context_never_confirms();
	test_weak_signals_do_not_add_up();
	test_self_is_never_acquisition();
	test_unknown_owner_does_not_suppress_content();
	test_path_class();
	test_context_bits();
	test_deny_redirect();
	test_canary_found_whole();
	test_canary_split_across_two_buffers();
	test_canary_split_across_many_small_buffers();
	test_canary_absent_is_absent();
	test_content_unreadable_is_not_absent();
	test_short_write_must_still_be_scanned();
	test_canary_split_at_a_non_boundary_alignment();
	test_sanitize_copy();
	test_zero_block_class();
	test_fill_deterministic_and_varied();
	test_fill_plausible_page();
	test_fill_never_emits_banner();
	test_fill_never_emits_a_marker();
	test_masked_preserves_zero_map();

	TW_DONE();
}
