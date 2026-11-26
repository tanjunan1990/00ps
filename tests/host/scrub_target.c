/*
 * tests/host/scrub_target.c — hold a page with a secret and register it for
 * the source scrub (D2).
 *
 * The process that owns the page must write "addr:len" to the module's
 * scrub_register parameter itself: the store runs in the writer's context, so
 * pin_user_pages_fast() pins the page this process actually owns.
 *
 * Two pages: `reg` is registered; `dec` holds the same bytes and is not.  A
 * successful scrub leaves reg=gone and dec=present, which proves the identity
 * gate rather than a content scan.
 *
 * Build: cc -O2 -o scrub_target scrub_target.c
 * Usage: ./scrub_target > log &   (as root, with the sensor loaded)
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define SYSFS "/sys/module/tripwire_lkm/parameters/scrub_register"
#define OFF   128
static const char secret[] = "TW-SCRUB-SECRET-8f3c1d";

int main(void)
{
	size_t len = strlen(secret);
	char *reg, *dec, cmd[80];
	int fd;
	ssize_t n;

	setvbuf(stdout, NULL, _IONBF, 0);
	reg = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	dec = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (reg == MAP_FAILED || dec == MAP_FAILED) {
		perror("mmap");
		return 1;
	}
	memcpy(reg + OFF, secret, len);
	memcpy(dec + OFF, secret, len);

	printf("addr=%p decoy=%p len=%zu\n", reg + OFF, dec + OFF, len);

	fd = open(SYSFS, O_WRONLY);
	if (fd < 0) {
		perror("open " SYSFS);
		printf("register=failed\n");
	} else {
		n = snprintf(cmd, sizeof(cmd), "%lx:%zu",
			     (unsigned long)(reg + OFF), len);
		if (write(fd, cmd, (size_t)n) != n)
			perror("write " SYSFS);
		else
			printf("register=ok\n");
		close(fd);
	}

	for (;;) {
		printf("reg=%s dec=%s\n",
		       memcmp(reg + OFF, secret, len) ? "gone" : "present",
		       memcmp(dec + OFF, secret, len) ? "gone" : "present");
		sleep(1);
	}
	return 0;
}
