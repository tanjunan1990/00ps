/*
 * tw_pvm.c — read another process's memory with process_vm_readv.
 *
 * Used to test the detect-only hook: the route never opens a path, so the
 * path response cannot see it.  The tool is deliberately minimal.
 *
 * Build: cc -O2 -o tw_pvm tw_pvm.c
 * Usage: tw_pvm <pid> <address> <length> <output>
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	char buf[8192];
	struct iovec local, remote;
	unsigned long addr;
	size_t len;
	ssize_t n;
	int fd;

	if (argc != 5) {
		fprintf(stderr, "usage: %s <pid> <address> <length> <output>\n",
			argv[0]);
		return 2;
	}

	addr = strtoul(argv[2], NULL, 0);
	len = strtoul(argv[3], NULL, 0);
	if (len == 0 || len > sizeof(buf)) {
		fprintf(stderr, "length out of range\n");
		return 2;
	}

	local.iov_base = buf;
	local.iov_len = len;
	remote.iov_base = (void *)addr;
	remote.iov_len = len;

	n = process_vm_readv((pid_t)atoi(argv[1]), &local, 1, &remote, 1, 0);
	if (n < 0) {
		perror("process_vm_readv");
		return 1;
	}

	fd = open(argv[4], O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror("open output");
		return 1;
	}
	if (write(fd, buf, n) != n) {
		perror("write");
		return 1;
	}
	close(fd);
	return 0;
}
