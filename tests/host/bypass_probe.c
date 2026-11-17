/* tests/host/bypass_probe.c -- does the bypass guard refuse mmap and splice
 * on a channel the open hook already bound?
 *
 * Run as root, with tripwire_lkm loaded in the default poison mode. Exits 0
 * only when every expectation holds.
 *
 * The control runs first: an ordinary file must still map. Without it, a
 * broken mmap would look exactly like a working guard.
 *
 * Notes on interpreting the failures:
 *   - /proc/kcore supports mmap, so an unguarded build returns real pages
 *     here rather than failing for its own reasons. EACCES is the guard.
 *   - splice off /proc/kcore may not be supported by the object itself, in
 *     which case an unguarded build returns EINVAL. The guard diverts before
 *     the syscall runs, so EACCES still means the hook fired; EINVAL means it
 *     did not.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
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

int main(void)
{
	const char *channel = "/proc/kcore";
	int fd, rc, err, pfd[2];
	void *p;

	/* Control: an ordinary file must still be mappable. */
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

	close(fd);

	if (failures)
		printf("# %d check(s) failed\n", failures);
	else
		printf("# all checks passed\n");
	return failures ? 1 : 0;
}
