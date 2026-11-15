/*
 * tw_readv.c — a userspace reader that moves /proc/kcore through iovecs.
 *
 * The harness needs a collector that never calls read(2).  Two modes:
 *
 *   tw_readv <out> <offset>   offset >= 0: preadv() at that explicit offset.
 *                             The contiguous hooks cannot see this call; the
 *                             iovec hook must apply the keep window using the
 *                             explicit offset.
 *   tw_readv <out> -1         sequential readv(): two 64 KiB reads from the
 *                             start.  The first is inside the 64 KiB window and
 *                             is kept; the second is past it and must be junk,
 *                             which is what makes two runs differ.
 *
 * Build: cc -O2 -o tw_readv tw_readv.c
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHUNK 4096
#define IOVS  16			/* 16 * 4 KiB = 64 KiB per call */

static char seq_a[IOVS][CHUNK];
static char seq_b[IOVS][CHUNK];

int main(int argc, char **argv)
{
	char a[CHUNK], b[CHUNK];
	struct iovec iov[2] = { { a, sizeof(a) }, { b, sizeof(b) } };
	long long off;
	int fd, out, i;
	ssize_t n;

	if (argc != 3) {
		fprintf(stderr, "usage: %s <output> <offset|-1>\n", argv[0]);
		return 2;
	}

	fd = open("/proc/kcore", O_RDONLY);
	if (fd < 0) {
		perror("open /proc/kcore");
		return 1;
	}
	out = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (out < 0) {
		perror("open output");
		return 1;
	}

	off = strtoll(argv[2], NULL, 0);
	if (off >= 0) {
		n = preadv(fd, iov, 2, (off_t)off);
		if (n != (ssize_t)(sizeof(a) + sizeof(b))) {
			fprintf(stderr, "preadv returned %zd\n", n);
			return 1;
		}
		if (write(out, a, sizeof(a)) != (ssize_t)sizeof(a) ||
		    write(out, b, sizeof(b)) != (ssize_t)sizeof(b))
			return 1;
	} else {
		struct iovec iov_a[IOVS], iov_b[IOVS];

		if (lseek(fd, 0, SEEK_SET) < 0) {
			perror("lseek");
			return 1;
		}
		for (i = 0; i < IOVS; i++) {
			iov_a[i].iov_base = seq_a[i];
			iov_a[i].iov_len = CHUNK;
			iov_b[i].iov_base = seq_b[i];
			iov_b[i].iov_len = CHUNK;
		}
		n = readv(fd, iov_a, IOVS);
		if (n != (ssize_t)sizeof(seq_a)) {
			fprintf(stderr, "readv#1 returned %zd\n", n);
			return 1;
		}
		n = readv(fd, iov_b, IOVS);
		if (n != (ssize_t)sizeof(seq_b)) {
			fprintf(stderr, "readv#2 returned %zd\n", n);
			return 1;
		}
		if (write(out, seq_a, sizeof(seq_a)) != (ssize_t)sizeof(seq_a) ||
		    write(out, seq_b, sizeof(seq_b)) != (ssize_t)sizeof(seq_b))
			return 1;
	}

	close(out);
	close(fd);
	return 0;
}
