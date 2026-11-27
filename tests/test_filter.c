/* tests/test_filter.c — unit tests for tw_filter.h.
 *
 * The pre-capture filter is the part that can corrupt a legitimate read, so it
 * is tested in user space before it is wired into a kretprobe. The tests
 * encode the safety properties: a no-marker read is byte-identical, a marker
 * line is blanked without changing the length, and every newline survives.
 */
#include <stdio.h>
#include <string.h>

#include "../tw_filter.h"
#include "tap.h"

static const char *const one[] = { "tripwire" };
static const char *const two[] = { "tripwire", "tw_" };

static void test_blank_marker_line(void)
{
	char buf[] = "a\nBAD tripwire\nb\n";
	size_t len = strlen(buf);

	TW_CHECK(tw_filter_blank_lines(buf, len, one, 1) == 1,
		 "one marker line is blanked");
	TW_CHECK(strlen(buf) == len, "length is unchanged");
	TW_CHECK(memcmp(buf, "a\n", 2) == 0, "the preceding line is kept");
	TW_CHECK(memcmp(buf + len - 2, "b\n", 2) == 0, "the following line is kept");
	TW_CHECK(strstr(buf, "tripwire") == NULL, "the marker is gone");
	TW_CHECK(buf[14] == '\n', "the marker line's newline survives");
	TW_CHECK(buf[2] == ' ' && buf[13] == ' ', "the line content is spaces");
}

static void test_no_marker_identical(void)
{
	char buf[] = "a\nb\nc\n";
	char orig[sizeof(buf)];

	memcpy(orig, buf, sizeof(buf));
	TW_CHECK(tw_filter_blank_lines(buf, sizeof(buf) - 1, one, 1) == 0,
		 "no marker: nothing blanked");
	TW_CHECK(memcmp(buf, orig, sizeof(buf)) == 0,
		 "no marker: bytes unchanged");
}

static void test_first_and_last(void)
{
	char buf[] = "tripwire\nmid\ntw_init\n";
	size_t len = strlen(buf);

	TW_CHECK(tw_filter_blank_lines(buf, len, two, 2) == 2,
		 "first and last marker lines are blanked");
	TW_CHECK(strlen(buf) == len, "length is unchanged");
	TW_CHECK(strstr(buf, "mid") != NULL, "middle line survives");
	TW_CHECK(strstr(buf, "tripwire") == NULL, "first marker is gone");
	TW_CHECK(strstr(buf, "tw_init") == NULL, "last marker is gone");
}

static void test_crlf(void)
{
	char buf[] = "a\r\ntripwire\r\nb\r\n";
	size_t len = strlen(buf);

	TW_CHECK(tw_filter_blank_lines(buf, len, one, 1) == 1,
		 "CRLF marker line is blanked");
	TW_CHECK(strlen(buf) == len, "CRLF length is unchanged");
	TW_CHECK(memcmp(buf, "a\r\n", 3) == 0, "CRLF predecessor is kept");
	TW_CHECK(memcmp(buf + len - 3, "b\r\n", 3) == 0, "CRLF successor is kept");
}

static void test_all_blanked_is_not_eof(void)
{
	char buf[] = "tripwire\n";
	size_t len = strlen(buf);

	TW_CHECK(tw_filter_blank_lines(buf, len, one, 1) == 1,
		 "a fully blanked chunk is not zero length");
	TW_CHECK(strlen(buf) == len, "fully blanked chunk keeps its length");
	TW_CHECK(buf[len - 1] == '\n', "the final newline survives");
}

static void test_split_line_is_a_known_limit(void)
{
	char a[] = "trip";
	char b[] = "wire_lkm\n";

	TW_CHECK(tw_filter_blank_lines(a, strlen(a), one, 1) == 0,
		 "split marker: first half is not a match (documented limit)");
	TW_CHECK(tw_filter_blank_lines(b, strlen(b), one, 1) == 0,
		 "split marker: second half is not a match (documented limit)");
}

static void test_contains(void)
{
	TW_CHECK(tw_filter_contains("abc", 3, "bc"), "substring found");
	TW_CHECK(!tw_filter_contains("abc", 3, "bd"), "absent substring");
	TW_CHECK(!tw_filter_contains("abc", 3, ""), "empty needle never matches");
	TW_CHECK(!tw_filter_contains("a", 1, "ab"), "needle longer than buffer");
}

static void test_taint_clear(void)
{
	char buf[] = "12288\n";
	char other[] = "12353\n";	/* 12288 + 64 + 1 */
	char plain[] = "0\n";
	char text[] = "not a number\n";
	char bare[] = "12288";

	TW_CHECK(tw_filter_taint(buf, strlen(buf), (1UL << 12) | (1UL << 13)) == 2,
		 "taint 12288 is shortened to 0 plus newline");
	TW_CHECK(memcmp(buf, "0\n", 2) == 0, "taint bits 12/13 are cleared");

	TW_CHECK(tw_filter_taint(other, strlen(other), (1UL << 12) | (1UL << 13)) == 3,
		 "other taint bits are preserved");
	TW_CHECK(memcmp(other, "65\n", 3) == 0, "only bits 12/13 are cleared");

	TW_CHECK(tw_filter_taint(plain, strlen(plain), (1UL << 12) | (1UL << 13)) == 2,
		 "zero taint is unchanged in length");
	TW_CHECK(memcmp(plain, "0\n", 2) == 0, "zero taint is unchanged");

	TW_CHECK(tw_filter_taint(text, strlen(text), (1UL << 12) | (1UL << 13)) == strlen(text),
		 "no decimal prefix: unchanged");
	TW_CHECK(memcmp(text, "not a number\n", strlen(text)) == 0,
		 "no decimal prefix: bytes unchanged");

	TW_CHECK(tw_filter_taint(bare, strlen(bare), (1UL << 12) | (1UL << 13)) == 1,
		 "no trailing newline still shortens");
	TW_CHECK(bare[0] == '0', "bare taint is cleared");
}


static void test_blank_message_preserves_prefix(void)
{
	char kmsg[] = "6,123,456,0;tripwire_lkm: loading out-of-tree module\n";
	char syslog[] = "[   12.345678] tripwire_lkm: verification failed\n";

	TW_CHECK(tw_filter_blank_message(kmsg, strlen(kmsg), one, 1) == strlen(kmsg),
		 "kmsg: length is preserved");
	TW_CHECK(strstr(kmsg, "tripwire") == NULL, "kmsg: marker is gone");
	TW_CHECK(memcmp(kmsg, "6,123,456,0;", 12) == 0, "kmsg: prefix is kept");
	TW_CHECK(tw_filter_blank_message(syslog, strlen(syslog), one, 1) == strlen(syslog),
		 "syslog: length is preserved");
	TW_CHECK(strstr(syslog, "tripwire") == NULL, "syslog: marker is gone");
	TW_CHECK(memcmp(syslog, "[   12.345678]", 14) == 0, "syslog: timestamp is kept");
}

static void test_remove_marker_line(void)
{
	char buf[] = "a\nBAD tripwire\nb\n";

	TW_CHECK(tw_filter_remove_lines(buf, strlen(buf), one, 1) == 4,
		 "remove: one marker line is removed");
	TW_CHECK(memcmp(buf, "a\nb\n", 4) == 0, "remove: neighbours are kept");
}

static void test_remove_no_marker_identical(void)
{
	char buf[] = "a\nb\nc\n";
	char orig[sizeof(buf)];

	memcpy(orig, buf, sizeof(buf));
	TW_CHECK(tw_filter_remove_lines(buf, sizeof(buf) - 1, one, 1) == sizeof(buf) - 1,
		 "remove: no marker leaves the length");
	TW_CHECK(memcmp(buf, orig, sizeof(buf)) == 0, "remove: no marker leaves bytes");
}

static void test_remove_all_is_not_eof(void)
{
	char buf[] = "tripwire\n";

	TW_CHECK(tw_filter_remove_lines(buf, strlen(buf), one, 1) == 1,
		 "remove: a fully removed chunk is one byte, not zero");
	TW_CHECK(buf[0] == ' ', "remove: the retained byte is a space, not a line");
}

static void test_remove_crlf(void)
{
	char buf[] = "a\r\ntripwire\r\nb\r\n";

	TW_CHECK(tw_filter_remove_lines(buf, strlen(buf), one, 1) == 6,
		 "remove: CRLF marker line is removed");
	TW_CHECK(memcmp(buf, "a\r\nb\r\n", 6) == 0, "remove: CRLF neighbours survive");
}

static void test_remove_first_and_last(void)
{
	char buf[] = "tripwire\nmid\ntw_init\n";

	TW_CHECK(tw_filter_remove_lines(buf, strlen(buf), two, 2) == 4,
		 "remove: first and last marker lines are removed");
	TW_CHECK(memcmp(buf, "mid\n", 4) == 0, "remove: middle line survives");
}

static void test_zero_length(void)
{
	char buf[1] = { 'x' };

	TW_CHECK(tw_filter_blank_lines(buf, 0, one, 1) == 0, "empty read stays empty");
	TW_CHECK(buf[0] == 'x', "empty read is not written");
	TW_CHECK(tw_filter_remove_lines(buf, 0, one, 1) == 0,
		 "empty remove stays empty");
	TW_CHECK(buf[0] == 'x', "empty remove is not written");
}

int main(void)
{
	test_blank_marker_line();
	test_no_marker_identical();
	test_first_and_last();
	test_crlf();
	test_all_blanked_is_not_eof();
	test_split_line_is_a_known_limit();
	test_contains();
	test_taint_clear();
	test_blank_message_preserves_prefix();
	test_remove_marker_line();
	test_remove_no_marker_identical();
	test_remove_all_is_not_eof();
	test_remove_crlf();
	test_remove_first_and_last();
	test_zero_length();
	TW_DONE();
}
