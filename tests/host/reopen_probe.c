/* tests/host/reopen_probe.c -- reopen a channel through an alias.
 *
 * Gap R5: the binding was keyed to one struct file.  Reopening the same
 * inode through /proc/self/fd/N or a bind mount creates a new struct file,
 * which the old binding did not match.
 *
 * Usage:
 *   sudo ./reopen_probe self gap|fixed
 *   sudo ./reopen_probe pid gap|fixed
 *   sudo ./reopen_probe bind /tmp/r5-bind gap|fixed
 *   sudo ./reopen_probe ordinary gap|fixed
 *
 * The verdict is on the alias's read: if two reads past keep_bytes are
 * identical, the alias is unprotected.  The ordinary-file control must
 * remain stable and readable.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define OFF 65536
#define LEN 256

static int read_stable(int fd, off_t off)
{
	char a[LEN], b[LEN];
	ssize_t ra = pread(fd, a, sizeof(a), off);
	ssize_t rb = pread(fd, b, sizeof(b), off);

	return ra == LEN && rb == LEN && memcmp(a, b, sizeof(a)) == 0;
}

static int mmap_errno(int fd, off_t off)
{
	void *p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, off);

	if (p == MAP_FAILED)
		return errno;
	munmap(p, 4096);
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "self";
	const char *expect;
	const char *bindpath = NULL;
	int canon = -1, alias = -1, ctrl = -1;
	int alias_stable = -1, ctrl_stable = -1, alias_mmap = -1;
	char path[256];

	if (strcmp(mode, "bind") == 0) {
		if (argc < 4)
			return 2;
		bindpath = argv[2];
		expect = argv[3];
	} else {
		expect = argc > 2 ? argv[2] : "fixed";
	}

	if (strcmp(mode, "ordinary") == 0) {
		ctrl = open("/etc/os-release", O_RDONLY);
		if (ctrl < 0)
			return 2;
		snprintf(path, sizeof(path), "/proc/self/fd/%d", ctrl);
		alias = open(path, O_RDONLY);
		ctrl_stable = read_stable(ctrl, 0);
		alias_stable = alias >= 0 ? read_stable(alias, 0) : -1;
		printf("MODE=ordinary CTRL_STABLE=%d ALIAS_STABLE=%d\n",
		       ctrl_stable, alias_stable);
		if (alias >= 0)
			close(alias);
		close(ctrl);
		return ctrl_stable == 1 && alias_stable == 1 ? 0 : 1;
	}

	if (strcmp(mode, "bind") == 0) {
		alias = open(bindpath, O_RDONLY);
		if (alias < 0) {
			perror("open bind path");
			return 2;
		}
		alias_stable = read_stable(alias, OFF);
		alias_mmap = mmap_errno(alias, OFF);
		printf("MODE=bind ALIAS_STABLE=%d ALIAS_MMAP_ERRNO=%d\n",
		       alias_stable, alias_mmap);
		close(alias);
		if (strcmp(expect, "gap") == 0)
			return alias_stable == 1 ? 0 : 1;
		if (strcmp(expect, "fixed") == 0)
			return alias_stable == 0 ? 0 : 1;
		return 2;
	}

	canon = open("/proc/kcore", O_RDONLY);
	if (canon < 0) {
		perror("open /proc/kcore");
		return 2;
	}
	if (strcmp(mode, "self") == 0)
		snprintf(path, sizeof(path), "/proc/self/fd/%d", canon);
	else if (strcmp(mode, "pid") == 0)
		snprintf(path, sizeof(path), "/proc/%d/fd/%d", getpid(), canon);
	else
		return 2;

	alias = open(path, O_RDONLY);
	if (alias < 0) {
		perror("open alias");
		close(canon);
		return 2;
	}
	alias_stable = read_stable(alias, OFF);
	alias_mmap = mmap_errno(alias, OFF);
	printf("MODE=%s CANON_MMAP_ERRNO=%d ALIAS_STABLE=%d ALIAS_MMAP_ERRNO=%d\n",
	       mode, mmap_errno(canon, OFF), alias_stable, alias_mmap);

	close(alias);
	close(canon);
	if (strcmp(expect, "gap") == 0)
		return alias_stable == 1 ? 0 : 1;
	if (strcmp(expect, "fixed") == 0)
		return alias_stable == 0 ? 0 : 1;
	return 2;
}
