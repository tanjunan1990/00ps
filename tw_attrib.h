/* SPDX-License-Identifier: GPL-2.0 */
/*
 * tw_attrib.h — §5, the kernel half. Collects the four answers into a
 * struct tw_attrib. Decides nothing; the decisions live in tw_policy.h.
 */
#ifndef TW_ATTRIB_H
#define TW_ATTRIB_H

#include "tw_policy.h"

/*
 * Fill every field of `a`. `ip` is the instruction pointer at the event, used
 * to answer "whose code ran".
 *
 * Fields the kernel cannot answer are marked unknown rather than left as
 * zero: tgid_known = false, auid_set = false. A zero tgid and an unknown tgid
 * are different facts and must not print the same.
 */
void tw_attrib_fill(struct tw_attrib *a, unsigned long ip);

/* One line for the record: owner, module, task, ids, namespaces. */
void tw_attrib_format(char *out, size_t outlen, const struct tw_attrib *a);

#endif /* TW_ATTRIB_H */
