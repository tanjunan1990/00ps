/* tests/host/uring_probe.c -- can io_uring read a channel the sensor has
 * bound, and does the read response see it?
 *
 * The read hooks sit on the read()/pread() syscall entry points, so an
 * io_uring read of the same open file never passes them. If the two io_uring
 * reads return identical bytes at a fixed offset, the sensor was bypassed:
 * poisoned reads are random and differ.
 *
 * Run as root with the module loaded in deception mode (junk_random=1), then
 * again with the module unloaded as the control.
 */
#define _GNU_SOURCE
#include <liburing.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define LEN 256
#define OFF 65536ULL

static int uring_read(int fd, void *buf, unsigned len, unsigned long long off)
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

int main(void)
{
	unsigned char a[LEN], b[LEN], c[LEN], d[LEN];
	int fd, ra, rb, rc, rd;

	fd = open("/proc/kcore", O_RDONLY);
	if (fd < 0) {
		perror("open /proc/kcore");
		return 2;
	}

	ra = uring_read(fd, a, LEN, OFF);
	rb = uring_read(fd, b, LEN, OFF);
	printf("io_uring channel: res=%d stable=%d%s\n", ra,
	       ra == LEN && rb == LEN && memcmp(a, b, LEN) == 0,
	       ra == -EACCES ? " (refused)" : "");

	rc = pread(fd, c, LEN, OFF);
	rd = pread(fd, d, LEN, OFF);
	printf("pread channel:    res=%d stable=%d\n", rc,
	       rc == LEN && rd == LEN && memcmp(c, d, LEN) == 0);

	printf("uring differs from pread: %d\n",
	       ra == LEN && rc == LEN && memcmp(a, c, LEN) != 0);
	close(fd);

	/* Control: an ordinary file must still be readable through io_uring. */
	fd = open("/etc/os-release", O_RDONLY);
	if (fd < 0) {
		perror("open control");
		return 2;
	}
	ra = uring_read(fd, a, 64, 0);
	printf("io_uring ordinary file: res=%d\n", ra);
	close(fd);
	return 0;
}
