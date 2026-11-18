/* tests/host/uring_open_probe.c -- open AND read /proc/kcore through io_uring.
 *
 * Gap R4: the normal open hook never sees an IORING_OP_OPENAT, so the file is
 * never bound.  The io_read hook only refuses files that are already bound,
 * so the read succeeds with real memory.
 *
 * This probe opens /proc/kcore with io_uring, reads it with io_uring, and
 * then reads the same fd with ordinary pread.  The ordinary read is the
 * second half of the route: if the file was opened by io_uring, a normal
 * read(2) must not see real memory either.
 *
 * Usage:
 *   cc -O2 -std=gnu11 -Wall -Wextra -o uring_open_probe uring_open_probe.c -luring
 *   sudo ./uring_open_probe gap
 *   sudo ./uring_open_probe fixed
 *
 * Exit 0 when the observation matches the expectation; 1 otherwise; 77 if
 * /proc/kcore or io_uring is unavailable.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <liburing.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define OFF 65536
#define LEN 256

static int uring_openat(const char *path)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	int ret;

	if (io_uring_queue_init(8, &ring, 0) < 0)
		return -1;
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_openat(sqe, AT_FDCWD, path, O_RDONLY, 0);
	if (io_uring_submit(&ring) < 0) {
		io_uring_queue_exit(&ring);
		return -1;
	}
	if (io_uring_wait_cqe(&ring, &cqe) < 0) {
		io_uring_queue_exit(&ring);
		return -1;
	}
	ret = cqe->res;
	io_uring_cqe_seen(&ring, cqe);
	io_uring_queue_exit(&ring);
	return ret;
}

static int uring_read_fd(int fd, void *buf, unsigned int len,
			 unsigned long long off)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	int ret;

	if (io_uring_queue_init(8, &ring, 0) < 0)
		return -1;
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_read(sqe, fd, buf, len, off);
	if (io_uring_submit(&ring) < 0) {
		io_uring_queue_exit(&ring);
		return -1;
	}
	if (io_uring_wait_cqe(&ring, &cqe) < 0) {
		io_uring_queue_exit(&ring);
		return -1;
	}
	ret = cqe->res;
	io_uring_cqe_seen(&ring, cqe);
	io_uring_queue_exit(&ring);
	return ret;
}

int main(int argc, char **argv)
{
	const char *expect = argc > 1 ? argv[1] : "fixed";
	char a[LEN], b[LEN], c[LEN], d[LEN];
	int kfd, cfd, r1, r2, p1, p2, kstable, pstable, ctrl;

	kfd = uring_openat("/proc/kcore");
	if (kfd < 0 && kfd != -EACCES)
		return 77;

	printf("KCORE_OPEN=%d\n", kfd);
	if (kfd >= 0) {
		r1 = uring_read_fd(kfd, a, sizeof(a), OFF);
		r2 = uring_read_fd(kfd, b, sizeof(b), OFF);
		p1 = pread(kfd, c, sizeof(c), OFF);
		p2 = pread(kfd, d, sizeof(d), OFF);
		kstable = r1 == LEN && r2 == LEN && memcmp(a, b, sizeof(a)) == 0;
		pstable = p1 == LEN && p2 == LEN && memcmp(c, d, sizeof(c)) == 0;
		printf("URING_READ=%d/%d STABLE=%d\n", r1, r2, kstable);
		printf("PREAD=%d/%d STABLE=%d\n", p1, p2, pstable);
		close(kfd);
	} else {
		kstable = 0;
		pstable = 0;
		printf("KCORE_OPEN_REFUSED=%d\n", kfd);
	}

	cfd = uring_openat("/etc/os-release");
	ctrl = -1;
	if (cfd >= 0) {
		ctrl = uring_read_fd(cfd, a, 64, 0);
		close(cfd);
	}
	printf("CONTROL_OPEN=%d CONTROL_READ=%d\n", cfd, ctrl);

	if (strcmp(expect, "gap") == 0)
		return kstable && ctrl == 64 ? 0 : 1;
	if (strcmp(expect, "fixed") == 0)
		return !kstable && !pstable && ctrl == 64 ? 0 : 1;
	fprintf(stderr, "expect must be gap or fixed\n");
	return 2;
}
