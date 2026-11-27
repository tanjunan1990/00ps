/* tests/host/redact_target.c -- hold one page filled with a distinctive in-place
 * pattern (0xDE 0xAD 0xBE 0xEF repeated) and self-register it for the redact=1
 * copy hook (phase 1).
 *
 * The pattern is written byte-by-byte with a loop, not a string literal and not
 * argv and not a file, so the ONLY place a 64-byte "DEADBEEF..." run exists in
 * RAM is this mmap'd anonymous page.  A streaming byte-scan of the dump then
 * answers unambiguously whether THIS page was redacted.
 *
 * The owner process must write "addr:len" to scrub_register itself (the pin
 * runs in the writer's own mm).
 *
 * Build: cc -O2 -o redact_target redact_target.c
 * Run:   sudo ./redact_target > log &
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define SYSFS "/sys/module/tripwire_lkm/parameters/scrub_register"
#define PAGE  4096u

int main(void)
{
	unsigned char *reg, cmd[80];
	int fd, n, i;

	setvbuf(stdout, NULL, _IONBF, 0);
	reg = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (reg == MAP_FAILED) { perror("mmap"); return 1; }
	if (mlock(reg, PAGE)) perror("mlock");
	for (i = 0; i < PAGE; i += 4) {          /* DE AD BE EF repeated */
		reg[i + 0] = 0xDE;
		reg[i + 1] = 0xAD;
		reg[i + 2] = 0xBE;
		reg[i + 3] = 0xEF;
	}

	printf("addr=%lx marker=deadbeef len=%u\n", (unsigned long)reg, PAGE);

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
		printf("live=%s t=%d\n", reg[0] == 0xDE ? "present" : "gone", i);
		sleep(2);
	}
	return 0;
}
