/* uaf_probe.c -- race a channel fd's last close against reads.
 *
 * The module used to resolve an fd to a struct file under RCU, drop the RCU
 * lock, and then dereference the file.  Another thread could close that fd (and
 * drop the last reference) in between, freeing the file under the module.
 *
 * This probe opens /proc/kcore, then has one thread read it while another
 * thread closes the old fd and opens a new one.  Repeating this gives the
 * close a chance to land in the module's lookup window.
 *
 * Run with the sensor loaded:
 *   cc -O2 -std=gnu11 -pthread -Wall -Wextra -o uaf_probe uaf_probe.c
 *   sudo ./uaf_probe 10
 *
 * Exit 0 = survived; 77 = /proc/kcore unavailable (skip).
 *
 * A normal kernel may not notice a short race.  For a real check, run the
 * same probe on a KASAN-built kernel: before the fix it reports a
 * use-after-free in the read path; after the fix, KASAN stays quiet.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fd = -1;
static int go;
static int stop;

static void *reader(void *arg)
{
	char buf[4096];

	(void)arg;
	while (!__atomic_load_n(&go, __ATOMIC_ACQUIRE))
		sched_yield();

	while (!__atomic_load_n(&stop, __ATOMIC_ACQUIRE)) {
		int f = __atomic_load_n(&fd, __ATOMIC_RELAXED);

		if (f >= 0)
			(void)pread(f, buf, sizeof(buf), 65536);
	}
	return NULL;
}

static void *closer(void *arg)
{
	(void)arg;
	while (!__atomic_load_n(&go, __ATOMIC_ACQUIRE))
		sched_yield();

	while (!__atomic_load_n(&stop, __ATOMIC_ACQUIRE)) {
		int old = __atomic_load_n(&fd, __ATOMIC_RELAXED);
		int nf = open("/proc/kcore", O_RDONLY);

		if (nf < 0) {
			sched_yield();
			continue;
		}
		__atomic_store_n(&fd, nf, __ATOMIC_RELAXED);
		if (old >= 0)
			close(old);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t r, c;
	int seconds = argc > 1 ? atoi(argv[1]) : 5;

	if (seconds < 1 || seconds > 60) {
		fprintf(stderr, "usage: %s [seconds 1..60]\n", argv[0]);
		return 2;
	}

	fd = open("/proc/kcore", O_RDONLY);
	if (fd < 0) {
		perror("open /proc/kcore");
		fprintf(stderr, "uaf_probe: skipped (needs root and CONFIG_PROC_KCORE)\n");
		return 77;
	}

	if (pthread_create(&r, NULL, reader, NULL) ||
	    pthread_create(&c, NULL, closer, NULL)) {
		perror("pthread_create");
		close(fd);
		return 1;
	}

	__atomic_store_n(&go, 1, __ATOMIC_RELEASE);
	sleep((unsigned int)seconds);
	__atomic_store_n(&stop, 1, __ATOMIC_RELEASE);

	pthread_join(r, NULL);
	pthread_join(c, NULL);
	if (fd >= 0)
		close(fd);

	printf("uaf_probe: %d s of open/close/read races, no crash\n", seconds);
	return 0;
}
