/* tests/host/open_race_probe.c -- does a decoy open steal a channel's bind?
 *
 * Gap R2: the old open hook marked the *tgid* pending at open entry, and any
 * open return in that tgid consumed the mark.  A decoy open in a sibling
 * thread could therefore take the channel's binding.
 *
 * This probe runs one channel open (/proc/kcore) and one decoy open (a
 * 256 KiB file of 0x41 bytes) in separate threads, synchronised per
 * iteration.  After both return it reads each fd past keep_bytes (64 KiB).
 *
 *   decoy reads differ  => the decoy's file was bound and poisoned
 *
 * That is a hit: the channel's mark was consumed by the wrong open.  The
 * channel's own reads are reported for context but are not the verdict,
 * because /proc/kcore can change under a live kernel.
 *
 * Run as root with the sensor loaded:
 *   cc -O2 -std=gnu11 -pthread -Wall -Wextra -o open_race_probe \
 *      tests/host/open_race_probe.c
 *   sudo ./open_race_probe gap 50000
 *   sudo ./open_race_probe fixed 50000
 *
 * Exit 0 when the observation matches the requested expectation; 1 otherwise;
 * 77 when /proc/kcore is unavailable.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define OFF 65536
#define LEN 256
#define DECOY "/tmp/tw-r2-decoy"
#define DECOY_SIZE (256 * 1024)
#define ITERS 50000

static pthread_barrier_t start, done, closed;
static atomic_int stop;
static atomic_int fd_channel = -1;
static atomic_int fd_decoy = -1;

static int make_decoy(void)
{
	char buf[4096];
	int fd, i;

	memset(buf, 0x41, sizeof(buf));
	fd = open(DECOY, O_CREAT | O_TRUNC | O_RDWR, 0600);
	if (fd < 0)
		return -1;
	for (i = 0; i < DECOY_SIZE / (int)sizeof(buf); i++) {
		if (write(fd, buf, sizeof(buf)) != (ssize_t)sizeof(buf)) {
			close(fd);
			return -1;
		}
	}
	close(fd);
	return 0;
}

static int changed(int fd)
{
	char a[LEN], b[LEN];
	ssize_t ra, rb;

	if (fd < 0)
		return 0;
	ra = pread(fd, a, sizeof(a), OFF);
	rb = pread(fd, b, sizeof(b), OFF);
	return ra == LEN && rb == LEN && memcmp(a, b, sizeof(a)) != 0;
}

static int stable(int fd)
{
	char a[LEN], b[LEN];
	ssize_t ra, rb;

	if (fd < 0)
		return 0;
	ra = pread(fd, a, sizeof(a), OFF);
	rb = pread(fd, b, sizeof(b), OFF);
	return ra == LEN && rb == LEN && memcmp(a, b, sizeof(a)) == 0;
}

static void pin_cpu(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	(void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

static void *channel_worker(void *arg)
{
	(void)arg;
	pin_cpu(0);
	for (;;) {
		int fd;

		pthread_barrier_wait(&start);
		if (atomic_load(&stop))
			break;
		fd = open("/proc/kcore", O_RDONLY);
		atomic_store(&fd_channel, fd);
		pthread_barrier_wait(&done);
		pthread_barrier_wait(&closed);
		if (fd >= 0)
			close(fd);
	}
	return NULL;
}

static void *decoy_worker(void *arg)
{
	(void)arg;
	pin_cpu(1);
	for (;;) {
		int fd;

		pthread_barrier_wait(&start);
		if (atomic_load(&stop))
			break;
		fd = open(DECOY, O_RDONLY);
		atomic_store(&fd_decoy, fd);
		pthread_barrier_wait(&done);
		pthread_barrier_wait(&closed);
		if (fd >= 0)
			close(fd);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	const char *expect = argc > 1 ? argv[1] : "fixed";
	int iters = argc > 2 ? atoi(argv[2]) : ITERS;
	pthread_t tc, td;
	int i, hits = 0, channel_changed = 0, decoy_bound = 0;
	int channel_stable = 0, neither = 0;

	if (iters < 1 || iters > 1000000) {
		fprintf(stderr, "usage: %s <gap|fixed> [iterations 1..1000000]\n",
			argv[0]);
		return 2;
	}
	if (make_decoy() < 0) {
		perror("make decoy");
		return 2;
	}
	if (access("/proc/kcore", R_OK) < 0) {
		perror("access /proc/kcore");
		return 77;
	}

	pthread_barrier_init(&start, NULL, 3);
	pthread_barrier_init(&done, NULL, 3);
	pthread_barrier_init(&closed, NULL, 3);
	pthread_create(&tc, NULL, channel_worker, NULL);
	pthread_create(&td, NULL, decoy_worker, NULL);

	for (i = 0; i < iters; i++) {
		int cfd, dfd;
		int c_changed, d_changed;

		atomic_store(&fd_channel, -1);
		atomic_store(&fd_decoy, -1);
		pthread_barrier_wait(&start);
		pthread_barrier_wait(&done);

		cfd = atomic_load(&fd_channel);
		dfd = atomic_load(&fd_decoy);
		c_changed = changed(cfd);
		d_changed = changed(dfd);

		if (c_changed)
			channel_changed++;
		if (stable(cfd))
			channel_stable++;
		if (d_changed)
			decoy_bound++;
		if (!c_changed && !d_changed)
			neither++;
		/* The decoy is a static 0x41 file.  If its reads are not stable,
		 * it was bound and poisoned.  That is the gap: the channel's
		 * mark was consumed by the wrong open.  The channel's own reads
		 * are not used as the verdict because /proc/kcore can change
		 * under a live kernel. */
		if (d_changed)
			hits++;

		pthread_barrier_wait(&closed);
	}

	atomic_store(&stop, 1);
	pthread_barrier_wait(&start); /* release both workers into the stop check */
	pthread_join(tc, NULL);
	pthread_join(td, NULL);
	pthread_barrier_destroy(&start);
	pthread_barrier_destroy(&done);
	pthread_barrier_destroy(&closed);
	unlink(DECOY);

	printf("open_race: iters=%d hits=%d channel_changed=%d channel_stable=%d "
	       "decoy_bound=%d neither=%d\n",
	       iters, hits, channel_changed, channel_stable, decoy_bound, neither);
	if (strcmp(expect, "gap") == 0)
		return hits > 0 ? 0 : 1;
	if (strcmp(expect, "fixed") == 0)
		return hits == 0 ? 0 : 1;
	fprintf(stderr, "expect must be gap or fixed\n");
	return 2;
}
