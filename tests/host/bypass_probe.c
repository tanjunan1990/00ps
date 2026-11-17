/* tests/host/bypass_probe.c -- does the bypass guard refuse mmap and splice
 * on a channel the open hook already bound, and does the binding follow the
 * open file rather than the process that opened it?
 *
 * Run as root, with tripwire_lkm loaded in the default poison mode. Exits 0
 * only when every expectation holds.
 *
 * The controls run first: an ordinary file must still map, in the parent and
 * in a forked child. Without them, a broken mmap would look exactly like a
 * working guard.
 *
 * Notes on interpreting the failures:
 *   - /proc/kcore supports mmap, so an unguarded build returns real pages
 *     here rather than failing for its own reasons. EACCES is the guard.
 *   - splice off /proc/kcore may not be supported by the object itself, in
 *     which case an unguarded build returns EINVAL. The guard diverts before
 *     the syscall runs, so EACCES still means the hook fired; EINVAL means it
 *     did not.
 *   - the fork case is the binding test: fork() copies the fd table, so the
 *     child holds the same open file under a new tgid.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/mman.h>

static int failures;

static void expect_eacces(const char *what, int rc, int err)
{
	if (rc == -1 && err == EACCES) {
		printf("ok   %s: refused (EACCES)\n", what);
		return;
	}
	printf("FAIL %s: rc=%d errno=%d (%s)\n", what, rc, err, strerror(err));
	failures++;
}

/* Two reads at the same offset past the keep_bytes window. Poisoned reads
 * are random, so they differ; an unpoisoned read of the same kcore offset
 * returns the same bytes twice. Assumes the default keep_bytes=65536. */
static int read_differs(int fd)
{
	unsigned char a[256], b[256];
	ssize_t ra, rb;

	ra = pread(fd, a, sizeof(a), 65536);
	rb = pread(fd, b, sizeof(b), 65536);
	if (ra != (ssize_t)sizeof(a) || rb != (ssize_t)sizeof(b)) {
		printf("     (pread returned %zd/%zd bytes)\n", ra, rb);
		return 0;
	}
	return memcmp(a, b, sizeof(a)) != 0;
}

static int child_read_differs(int fd)
{
	pid_t child = fork();
	int st;

	if (child < 0)
		return 0;
	if (child == 0)
		_exit(read_differs(fd) ? 0 : 3);
	if (waitpid(child, &st, 0) != child || !WIFEXITED(st))
		return 0;
	return WEXITSTATUS(st) == 0;
}

/* Map `fd` in a child and report whether the child was refused.
 * Returns 1 when the child was refused with EACCES. */
static int child_mmap_refused(int fd)
{
	pid_t child = fork();
	int st;

	if (child < 0) {
		printf("FAIL fork: %s\n", strerror(errno));
		failures++;
		return 0;
	}
	if (child == 0) {
		void *q = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);

		_exit((q == MAP_FAILED && errno == EACCES) ? 0 : 3);
	}
	if (waitpid(child, &st, 0) != child || !WIFEXITED(st))
		return 0;
	return WEXITSTATUS(st) == 0;
}

int main(void)
{
	const char *channel = "/proc/kcore";
	int fd, rc, err, pfd[2];
	void *p;

	/* Control: an ordinary file must still be mappable, here and in a
	 * child that inherits it. */
	fd = open("/etc/os-release", O_RDONLY);
	if (fd < 0) {
		perror("open control");
		return 2;
	}
	p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	if (p == MAP_FAILED) {
		printf("FAIL control mmap: %s\n", strerror(errno));
		failures++;
	} else {
		printf("ok   control: ordinary file still maps\n");
		munmap(p, 4096);
	}
	if (child_mmap_refused(fd)) {
		printf("FAIL control: child was refused an ordinary file\n");
		failures++;
	} else {
		printf("ok   control: child maps the inherited ordinary file\n");
	}
	close(fd);

	/* The channel open must succeed in poison mode; the guard is on the
	 * operations that follow it, not on the open. */
	fd = open(channel, O_RDONLY);
	if (fd < 0) {
		perror("open channel");
		return 2;
	}
	printf("ok   open %s succeeded (poison mode)\n", channel);

	errno = 0;
	p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
	err = errno;
	if (p == MAP_FAILED) {
		expect_eacces("mmap of a bound channel", -1, err);
	} else {
		printf("FAIL mmap of a bound channel returned real pages\n");
		munmap(p, 4096);
		failures++;
	}

	errno = 0;
	rc = pipe(pfd);
	if (rc == 0) {
		rc = splice(fd, NULL, pfd[1], NULL, 4096, 0);
		err = errno;
		if (rc == -1) {
			expect_eacces("splice off a bound channel", rc, err);
		} else {
			printf("FAIL splice off a bound channel moved %d bytes\n", rc);
			failures++;
		}
		close(pfd[0]);
		close(pfd[1]);
	}

	/* Reads past the header window must still be poisoned, in the parent
	 * and in a child that inherited the fd. */
	if (read_differs(fd)) {
		printf("ok   read past the window is junk (two preads differ)\n");
	} else {
		printf("FAIL read past the window returned stable bytes\n");
		failures++;
	}
	if (child_read_differs(fd)) {
		printf("ok   fork: child read past the window is junk too\n");
	} else {
		printf("FAIL fork: child read past the window was not poisoned\n");
		failures++;
	}

	/* fork(): the child inherits the fd, not the parent's context. The
	 * binding is on the open file, so the child must still be refused. */
	if (child_mmap_refused(fd)) {
		printf("ok   fork: child mmap of the inherited channel refused\n");
	} else {
		printf("FAIL fork: child mmap of the inherited channel was not refused\n");
		failures++;
	}

	close(fd);

	if (failures)
		printf("# %d check(s) failed\n", failures);
	else
		printf("# all checks passed\n");
	return failures ? 1 : 0;
}
