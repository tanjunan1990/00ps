// SPDX-License-Identifier: GPL-2.0
/*
 * tw_attrib.c — §5: four questions, each answered or explicitly recorded as
 * unknown. Never guessed.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/audit.h>
#include <linux/uidgid.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/mnt_namespace.h>
#include <linux/ns_common.h>
#include <linux/ipc_namespace.h>
#include <net/net_namespace.h>
#include <linux/kallsyms.h>
#include <linux/string.h>

#include "tw_attrib.h"

/* Q1 — whose code ran.
 *
 * sprint_symbol() is the one owner lookup the kernel still exports. Verified
 * against the source in 5.15, 6.12 and 7.0: EXPORT_SYMBOL_GPL in all three,
 * and byte-identical output in all three --
 *     "<func>+<off>/<size>"                core-kernel code
 *     "<func>+<off>/<size> [<modname>]"    module code
 * so the trailing bracket is the whole answer. The same call also yields the
 * name of the function *inside* the module ("lime_write"). P1 discards it --
 * the record carries the module name only -- but it is recorded here for
 * P2/P3, when the record format is revisited: naming the module's own
 * function is stronger evidence than naming the module alone, and it costs
 * one more field.
 *
 * Why not __module_address(): it is in kallsyms on 7.0 but NOT in
 * Module.symvers, so it does not fail at runtime -- it fails at *load*, with
 * "Unknown symbol __module_address (err -2)", the exact failure LKRG hit.
 * Not one line of this file would run, so no fallback here could catch it.
 * Measured on the target, 2026-09-25.
 *
 * Context safety: the module lookup behind sprint_symbol() never sleeps. In
 * 7.0 it takes an RCU read lock (kernel/module/kallsyms.c,
 * module_address_lookup() -> guard(rcu)); in 5.15 the same function takes
 * preempt_disable(). A kprobe already runs with preemption disabled, so both
 * are legal. Only module_kallsyms_on_each_symbol() takes module_mutex, and
 * this path does not reach it.
 */
static void tw_attrib_owner(struct tw_attrib *a, unsigned long ip)
{
	char buf[KSYM_SYMBOL_LEN];
	size_t len;
	char *open;

	a->owner = TW_OWNER_UNKNOWN;
	if (!ip)
		return;

	sprint_symbol(buf, ip);
	len = strlen(buf);

	/* Unresolvable: sprint_symbol() writes the bare address, "0x...". */
	if (len < 2 || (buf[0] == '0' && buf[1] == 'x'))
		return;

	/* The module annotation is always the final thing written, so a
	 * string not ending in ']' resolved to the core kernel. */
	if (buf[len - 1] != ']') {
		a->owner = TW_OWNER_VMLINUX;
		return;
	}
	open = strrchr(buf, '[');
	if (!open) {
		a->owner = TW_OWNER_VMLINUX;
		return;
	}
	buf[len - 1] = '\0';

	if (strcmp(open + 1, THIS_MODULE->name) == 0) {
		a->owner = TW_OWNER_SELF;
	} else {
		a->owner = TW_OWNER_MODULE;
		strscpy(a->module, open + 1, sizeof(a->module));
	}
}

/* Q2 — which task, with the corrections §5 names. */
static void tw_attrib_task(struct tw_attrib *a)
{
	a->tgid = -1;
	a->tgid_ns = -1;
	a->tgid_known = false;
	a->start_boottime_ns = 0;
	strscpy(a->comm, current->comm, sizeof(a->comm));

	if (current->flags & PF_KTHREAD) {
		/* PF_KTHREAD alone means "no user task", but the flag is also
		 * set on workers that ARE acting for a task. Distinguish them,
		 * because "a worker acting for someone we cannot name" and "a
		 * kernel thread with no user behind it" are different records. */
#ifdef PF_USER_WORKER
		if (current->flags & PF_USER_WORKER) {
			a->task_kind = TW_TASK_USER_WORKER;
			return;   /* tgid stays unknown */
		}
#endif
#ifdef PF_IO_WORKER
		if (current->flags & PF_IO_WORKER) {
			/* io_uring: the actor is req->task. Reaching it needs the
			 * io_kiocb, which is not available at these hook points.
			 * Recorded as unknown rather than attributed to the
			 * worker — the baseline's bug, fixed by not repeating it. */
			a->task_kind = TW_TASK_IO_WORKER;
			return;
		}
#endif
		a->task_kind = TW_TASK_KTHREAD;
		return;
	}

	a->task_kind = TW_TASK_USER;
	a->tgid = task_tgid_nr(current);
	a->tgid_ns = task_tgid_nr_ns(current, task_active_pid_ns(current));
	a->tgid_known = true;
	/* PID-recycle guard (§5 complication 6): the id alone is ambiguous
	 * across time; the process start time disambiguates it. */
	a->start_boottime_ns = current->start_boottime;
}

/* Q3 — which login session. Survives su and sudo; unset for kernel work. */
static void tw_attrib_audit(struct tw_attrib *a)
{
	kuid_t auid = audit_get_loginuid(current);

	if (uid_valid(auid) && from_kuid(&init_user_ns, auid) != (u32)-1) {
		a->auid = from_kuid(&init_user_ns, auid);
		a->auid_set = true;
	} else {
		/* 4294967295 means unset. Recorded as unknown — never as 0, and
		 * never as a real id that was never there. This is the common
		 * case for kernel-initiated and systemd-initiated actions. */
		a->auid = 4294967295u;
		a->auid_set = false;
	}
	a->ses = audit_get_sessionid(current);
}

/* The mount namespace's inode number, read through the public ns_common.
 *
 * `struct mnt_namespace` is deliberately not visible to modules: its
 * definition is in fs/mount.h, which nothing outside the tree may include, and
 * linux/mnt_namespace.h carries only a forward declaration. But its FIRST
 * member is `struct ns_common ns` -- verified in 5.15, 6.12 and 7.0 -- and
 * ns_common.h is public, so the inode number is reachable through the public
 * struct by casting to it. Reading a later member would be undefined; reading
 * the first is exact.
 *
 * 7.0's to_ns_common() macro encodes the same layout assumption, but it
 * expands to _Generic(... &(__ns)->ns ...), which needs the complete type and
 * so is no more usable from a module than the field access it replaces.
 */
static u32 tw_mntns_inum(const struct mnt_namespace *mnt_ns)
{
	return ((const struct ns_common *)mnt_ns)->inum;
}

/* Q4 — which namespace. task_tgid_nr() gives a *global* pid, which is the
 * wrong identifier for an examiner inside a namespace, so record the
 * namespace inode numbers too: these are what the /proc/<pid>/ns entries report.
 *
 * pid, net and ipc need no special handling -- struct pid_namespace, struct
 * net and struct ipc_namespace are each defined in a public header, so
 * `.ns.inum` is a plain field read. Only the mount namespace is hidden; see
 * above.
 *
 * These four fields are diagnostic. No rule in tw_policy.h reads them, so a
 * layout change upstream degrades a recorded identifier, never a verdict.
 */
static void tw_attrib_namespaces(struct tw_attrib *a)
{
	struct pid_namespace *pidns = task_active_pid_ns(current);

	a->pidns_inum = pidns ? pidns->ns.inum : 0;

	if (!current->nsproxy)
		return;
	if (current->nsproxy->mnt_ns)
		a->mntns_inum = tw_mntns_inum(current->nsproxy->mnt_ns);
	if (current->nsproxy->net_ns)
		a->netns_inum = current->nsproxy->net_ns->ns.inum;
	if (current->nsproxy->ipc_ns)
		a->ipcns_inum = current->nsproxy->ipc_ns->ns.inum;
}

void tw_attrib_fill(struct tw_attrib *a, unsigned long ip)
{
	memset(a, 0, sizeof(*a));

	tw_attrib_owner(a, ip);
	/* No else-branch for a->module: the owner lookup writes it only when
	 * the owner IS a module, and the memset above has already emptied it
	 * otherwise. The invariant is documented on the field. */

	tw_attrib_task(a);
	tw_attrib_audit(a);
	tw_attrib_namespaces(a);
}

static const char *tw_owner_name(enum tw_owner o)
{
	switch (o) {
	case TW_OWNER_MODULE: return "module";
	case TW_OWNER_SELF:   return "self";
	case TW_OWNER_UNKNOWN:return "unknown";
	default:              return "vmlinux";
	}
}

static const char *tw_task_name(enum tw_task t)
{
	switch (t) {
	case TW_TASK_KTHREAD:     return "kthread";
	case TW_TASK_IO_WORKER:   return "io_worker";
	case TW_TASK_USER_WORKER: return "user_worker";
	default:                  return "user";
	}
}

void tw_attrib_format(char *out, size_t outlen, const struct tw_attrib *a)
{
	char owner[TW_MODULE_LEN + 16];
	char task[96];
	char auid[24];

	if (a->owner == TW_OWNER_MODULE)
		snprintf(owner, sizeof(owner), "module:%s", a->module);
	else
		snprintf(owner, sizeof(owner), "%s", tw_owner_name(a->owner));

	if (a->tgid_known)
		snprintf(task, sizeof(task), "%s:%d(%s) ns:%d",
			 tw_task_name(a->task_kind), a->tgid, a->comm, a->tgid_ns);
	else
		snprintf(task, sizeof(task), "%s:- (%s)",
			 tw_task_name(a->task_kind), a->comm);

	if (a->auid_set)
		snprintf(auid, sizeof(auid), "%u", a->auid);
	else
		snprintf(auid, sizeof(auid), "unset");

	snprintf(out, outlen,
		 "owner=%s task=%s auid=%s ses=%u ns=%u/%u/%u/%u",
		 owner, task, auid, a->ses,
		 a->pidns_inum, a->mntns_inum, a->netns_inum, a->ipcns_inum);
}
