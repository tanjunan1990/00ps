/* tests/host/redact_scrub_target.c -- a user process holding a SECRET page and
 * a DECOY page, self-registering the secret page, and self-reporting both live
 * states every second.
 *
 * The "sensitive data" is a full page of a fixed marker byte (0x9A).  It is
 * written in place with memset(), never as a string/argv/file, so the only
 * place it exists in RAM is this registered anonymous page.  The decoy page is
 * filled with a different marker (0x1B) and is NOT registered: if a response
 * wipes the secret but leaves the decoy, that proves the response was
 * identity-gated (the registered page) rather than a content scan.
 *
 * The owner process must write scrub_register itself (pin_user_pages_fast runs
 * in the writer's own mm).
 *
 * Build: cc -O2 -o redact_scrub_target redact_scrub_target.c
 * Run:   ./redact_scrub_target > log &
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
#define SECRET_MARK 0x9A
#define DECOY_MARK  0x1B

int main(void)
{
	unsigned char *reg, *dec, cmd[80];
	int fd, n, t;

	setvbuf(stdout, NULL, _IONBF, 0);
	reg = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	dec = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (reg == MAP_FAILED || dec == MAP_FAILED) { perror("mmap"); return 1; }
	if (mlock(reg, PAGE)) perror("mlock");
	if (mlock(dec, PAGE)) perror("mlock");

	memset(reg, SECRET_MARK, PAGE);   /* the secret page */
	memset(dec, DECOY_MARK, PAGE);    /* the decoy page (not registered) */

	printf("addr=%lx decoy=%lx len=%u\n",
	       (unsigned long)reg, (unsigned long)dec, PAGE);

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

	for (t = 0; ; t++) {
		printf("secret=%s decoy=%s\n",
		       reg[0] == SECRET_MARK ? "present" : "gone",
		       dec[0] == DECOY_MARK ? "present" : "gone");
		sleep(1);
	}
	return 0;
}
