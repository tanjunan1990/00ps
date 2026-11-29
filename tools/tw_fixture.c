// SPDX-License-Identifier: GPL-2.0
/*
 * tw_fixture.c — a controlled memory collector, for ground truth.
 *
 * REQUIREMENTS.md demands "a controlled collector that bypasses every watched
 * interface". This is it: it copies bytes out of kernel memory and exports
 * them with __kernel_write, with no userspace read of /dev/mem, /proc/kcore or
 * any other watched path. It does not know the sensor exists.
 *
 * Ground truth is this module's behaviour, never the sensor's alert. That is
 * the whole point of it being separate: a case that expects "no alert" passes
 * because the export happened and was not detected, not because nothing ran.
 *
 * Parameters:
 *   mode=0  canary  copy `len` bytes from kernel address `ptr`, export them
 *   mode=1  noise   export a buffer of unrelated bytes (negative control)
 *   mode=2  canary  as mode 0, but from a workqueue (delayed / kworker)
 *   ptr=<hex>       kernel virtual address to copy from
 *   len=<bytes>     how many bytes to export (default 4096)
 *   chunk=<bytes>   split into writes of this size (0 = one write)
 *   pad=<bytes>     filler placed before the copied region in the buffer
 *   delay_s=<sec>   if non-zero, schedule instead of running in init
 *   file=<path>     export destination (default /tmp/tw-out.bin)
 *
 * The 2x2 this gives the test suite:
 *                    delay_s=0 (insmod's task)   delay_s=5 (kworker)
 *   mode=0 canary    positive, init-time         positive, delayed
 *   mode=1 noise     negative, boundary only     negative, boundary + kworker
 *
 * Scope limits, stated so they are not implied otherwise: this fixture exports
 * to a FILE only. The kernel-to-network route (kernel_sendmsg) is not covered
 * by P1 — the sensor has no hook on it yet, so a network mode here would
 * produce a case that could only ever fail. It belongs to P2, with the hook.
 *
 * kernel_write(), not __kernel_write(): __kernel_write has been narrowed to a
 * module allowlist (EXPORT_SYMBOL_FOR_MODULES), so a fixture linking it would
 * fail to load exactly where the sensor is most needed. kernel_write stays a
 * plain EXPORT_SYMBOL and calls __kernel_write internally, which is still the
 * symbol the sensor probes — so the export is caught on either kernel. This is
 * also what LiME does.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <linux/string.h>
#include <linux/delay.h>
#include <linux/random.h>
#include <linux/minmax.h>

static int  mode = 0;
static unsigned long ptr;
static unsigned int len = 4096;
static unsigned int chunk;
static unsigned int pad;
static unsigned int delay_s;
static int lime_header;
static char *file = "/tmp/tw-out.bin";

module_param(mode, int, 0444);
module_param(ptr, ulong, 0444);
module_param(len, uint, 0444);
module_param(chunk, uint, 0444);
module_param(pad, uint, 0444);
module_param(delay_s, uint, 0444);
module_param(lime_header, int, 0444);
module_param(file, charp, 0444);

struct tw_lime_hdr {
	u32 magic;
	u32 version;
	u64 s_addr;
	u64 e_addr;
	u8 reserved[8];
} __packed;

/* What actually leaves the machine: the optional LiME header, the filler and
 * the copied region. */
static unsigned int tw_total(void)
{
	return (lime_header ? sizeof(struct tw_lime_hdr) : 0) + pad + len;
}

static struct delayed_work tw_dwork;
static u8 *tw_buf;

/* Export the buffer, in one write or in `chunk`-sized pieces. */
static int tw_export(void)
{
	struct file *f;
	loff_t pos = 0;
	ssize_t n;
	unsigned int off = 0;

	f = filp_open(file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(f)) {
		pr_err("tw_fixture: cannot open %s (%ld)\n", file, PTR_ERR(f));
		return PTR_ERR(f);
	}

	if (lime_header) {
		n = kernel_write(f, tw_buf, sizeof(struct tw_lime_hdr), &pos);
		if (n < 0)
			goto out;
		off = sizeof(struct tw_lime_hdr);
	}

	if (!chunk) {
		n = kernel_write(f, tw_buf + off, tw_total() - off, &pos);
		pr_info("tw_fixture: exported %u bytes in one write (%zd)\n",
			tw_total() - off, n);
	} else {
		while (off < tw_total()) {
			unsigned int c = min(chunk, tw_total() - off);

			n = kernel_write(f, tw_buf + off, c, &pos);
			if (n < 0)
				break;
			off += c;
		}
		pr_info("tw_fixture: exported %u bytes in %u-byte chunks\n",
			tw_total() - (lime_header ? sizeof(struct tw_lime_hdr) : 0),
			chunk);
	}
out:

	filp_close(f, NULL);
	return 0;
}

static void tw_fill_buffer(void)
{
	unsigned int hdr = lime_header ? sizeof(struct tw_lime_hdr) : 0;

	if (!tw_buf)
		return;

	if (lime_header) {
		struct tw_lime_hdr *h = (struct tw_lime_hdr *)tw_buf;

		memset(h, 0, sizeof(*h));
		h->magic = 0x4c694d45;
		h->version = 1;
		h->s_addr = 0x1000;
		h->e_addr = 0x1fff;
	}

	/* The filler is never host memory, so a match inside it is impossible
	 * and its only job is to shift where the real bytes land. */
	if (pad)
		memset(tw_buf + hdr, 0x5a, pad);

	if (mode == 1) {
		/* Negative control: an export through the very same primitive,
		 * carrying bytes that are not host memory. If the sensor
		 * confirms this, it is confirming on the primitive rather than
		 * on the content, which §6 forbids. */
		get_random_bytes(tw_buf + hdr + pad, len);
		return;
	}

	/* Copy out of kernel memory. copy_from_kernel_nofault, not memcpy: a
	 * bad pointer must fail loudly here rather than oops the host. */
	if (!ptr) {
		pr_err("tw_fixture: mode=%d needs ptr=<kernel VA>\n", mode);
		memset(tw_buf + hdr + pad, 0, len);
		return;
	}
	if (copy_from_kernel_nofault(tw_buf + hdr + pad, (const void *)ptr, len)) {
		pr_err("tw_fixture: cannot read %u bytes from %px\n", len, (void *)ptr);
		memset(tw_buf + hdr + pad, 0, len);
		return;
	}
	pr_info("tw_fixture: copied %u bytes from %px at offset %u\n",
		len, (void *)ptr, hdr + pad);
}

static void tw_work_fn(struct work_struct *w)
{
	pr_info("tw_fixture: exporting from %s context (comm=%s)\n",
		in_interrupt() ? "interrupt" : "process", current->comm);
	tw_fill_buffer();
	tw_export();
}

static int __init tw_fixture_init(void)
{
	tw_buf = kzalloc(tw_total(), GFP_KERNEL);
	if (!tw_buf)
		return -ENOMEM;

	pr_info("tw_fixture: loaded (mode=%d ptr=%px len=%u chunk=%u pad=%u "
		"delay_s=%u)\n",
		mode, (void *)ptr, len, chunk, pad, delay_s);

	if (delay_s) {
		INIT_DELAYED_WORK(&tw_dwork, tw_work_fn);
		schedule_delayed_work(&tw_dwork, delay_s * HZ);
		pr_info("tw_fixture: capture scheduled in %u s (workqueue)\n", delay_s);
		return 0;
	}

	tw_fill_buffer();
	tw_export();
	return 0;
}

static void __exit tw_fixture_exit(void)
{
	if (delay_s)
		cancel_delayed_work_sync(&tw_dwork);
	kfree(tw_buf);
	pr_info("tw_fixture: unloaded\n");
}

module_init(tw_fixture_init);
module_exit(tw_fixture_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Controlled memory collector for tripwire ground truth");
MODULE_VERSION("0.1");
