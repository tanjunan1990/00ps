// SPDX-License-Identifier: GPL-2.0
/*
 * klog_read.c — read the kernel log through syslog(2)/klogctl(3).
 *
 * `dmesg` may use klogctl or /dev/kmsg depending on the build; this helper
 * makes the syslog path explicit so the pre-capture probe measures both.
 *
 * Usage: klog_read [bytes]   (default 1 MiB)
 * Reads SYSLOG_ACTION_READ_ALL (3) and writes the result to stdout.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>

#ifndef SYSLOG_ACTION_READ_ALL
#define SYSLOG_ACTION_READ_ALL 3
#endif

int main(int argc, char **argv)
{
	long want = 1L << 20;
	char *buf;
	int n;

	if (argc > 1) {
		want = strtol(argv[1], NULL, 0);
		if (want <= 0 || want > (1L << 26)) {
			fprintf(stderr, "klog_read: bad size\n");
			return 2;
		}
	}
	buf = malloc((size_t)want);
	if (!buf) {
		fprintf(stderr, "klog_read: out of memory\n");
		return 2;
	}
	n = klogctl(SYSLOG_ACTION_READ_ALL, buf, (int)want);
	if (n < 0) {
		fprintf(stderr, "klog_read: klogctl: %s\n", strerror(errno));
		free(buf);
		return 1;
	}
	if (n > 0 && fwrite(buf, 1, (size_t)n, stdout) != (size_t)n) {
		fprintf(stderr, "klog_read: short write\n");
		free(buf);
		return 1;
	}
	free(buf);
	return 0;
}
