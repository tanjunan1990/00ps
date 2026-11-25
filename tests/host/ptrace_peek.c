/*
 * tests/host/ptrace_peek.c — read another process's memory with ptrace PEEK.
 *
 * Ground-truth probe for the ptrace-PEEK containment route. On this
 * kernel/glibc the read word is the RETURN VALUE of ptrace(), not a value
 * written through the `data` pointer, so this reads the return value and
 * writes its 8 bytes out. The sensor must replace that return word.
 *
 * Build: cc -O2 -o ptrace_peek ptrace_peek.c
 * Usage: ptrace_peek <pid> <address> <output>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	pid_t pid;
	unsigned long addr;
	long word;
	int fd;
	ssize_t n;

	if (argc != 4) {
		fprintf(stderr, "usage: %s <pid> <address> <output>\n", argv[0]);
		return 2;
	}
	pid = (pid_t)atoi(argv[1]);
	addr = strtoul(argv[2], NULL, 0);

	if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0) {
		perror("ptrace ATTACH");
		return 1;
	}
	waitpid(pid, NULL, 0);

	errno = 0;
	word = ptrace(PTRACE_PEEKDATA, pid, (void *)addr, NULL);
	if (word == -1 && errno) {
		perror("ptrace PEEKDATA");
		ptrace(PTRACE_DETACH, pid, NULL, NULL);
		return 1;
	}

	fd = open(argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror("open output");
		return 1;
	}
	n = write(fd, &word, sizeof(word));
	if (n < 0)
		perror("write");
	close(fd);

	ptrace(PTRACE_DETACH, pid, NULL, NULL);
	return 0;
}
