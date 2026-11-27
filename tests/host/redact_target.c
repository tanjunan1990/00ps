/* tests/host/redact_target.c -- hold a page with a session secret and
 * self-register it for the redact=1 copy hook (phase 1).
 *
 * The process that owns the page MUST write "addr:len" to scrub_register
 * itself: tw_scrub_register_set() runs pin_user_pages_fast(FOLL_WRITE) in the
 * WRITER's process context, so a shell `echo` pins the shell's (wrong/absent)
 * mapping and fails.  mmap() is page-aligned, so we register the whole 4096-byte
 * page (offset 0, len 4096); the secret sits at offset 0 inside that span.
 *
 * Build: cc -O2 -o redact_target redact_target.c
 * Run:   sudo ./redact_target '<SECRET>' > log &
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define SYSFS "/sys/module/tripwire_lkm/parameters/scrub_register"
#define PAGE  4096u

int main(int argc, char **argv)
{
	const char *secret = argc > 1 ? argv[1] : "REDACT-SECRET-default";
	size_t len = strlen(secret) + 1;          /* include NUL */
	char *reg, cmd[80];
	int fd, n, i;

	setvbuf(stdout, NULL, _IONBF, 0);
	reg = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (reg == MAP_FAILED) { perror("mmap"); return 1; }
	if (mlock(reg, PAGE)) perror("mlock");    /* belt-and-suspenders vs swap */
	memset(reg, 0, PAGE);
	memcpy(reg, secret, len);                 /* secret at offset 0 */

	printf("addr=%lx secret=%s len=%zu\n", (unsigned long)reg, secret, len);

	fd = open(SYSFS, O_WRONLY);
	if (fd < 0) {
		perror("open " SYSFS);
		printf("register=failed\n");
	} else {
		n = snprintf(cmd, sizeof(cmd), "%lx:%u", (unsigned long)reg, PAGE);
		if (write(fd, cmd, (size_t)n) == n)
			printf("register=ok span=0x%lx+%u\n", (unsigned long)reg, PAGE);
		else
			perror("write " SYSFS);
		close(fd);
	}

	for (i = 0; ; i++) {
		printf("live=%s t=%d\n", memcmp(reg, secret, len) ? "gone" : "present", i);
		sleep(2);
	}
	return 0;
}
