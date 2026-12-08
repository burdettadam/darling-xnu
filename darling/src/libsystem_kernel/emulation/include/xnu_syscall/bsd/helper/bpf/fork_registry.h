/* Private BPF alias registry preflight. No fork or descriptor mutation. */
#ifndef DARLING_BPF_FORK_REGISTRY_H
#define DARLING_BPF_FORK_REGISTRY_H

#include <stddef.h>
#include <stdint.h>

#define DARLING_BPF_REGISTRY_CAPACITY 256

struct darling_bpf_fork_slot {
	int fd;
	uintptr_t description;
	uint64_t recorded_cookie;
	uint64_t observed_cookie;
	unsigned int references;
};

enum darling_bpf_fork_status {
	DARLING_BPF_FORK_READY = 0,
	DARLING_BPF_FORK_INVALID,
	DARLING_BPF_FORK_UNVERIFIED,
	DARLING_BPF_FORK_BUSY
};

/* Evaluate a bounded, caller-owned snapshot of occupied slots. The caller
 * must exclude registry mutations while gathering the snapshot; observed
 * cookies must come from the corresponding actual kernel descriptors.
 * Return the exact alias reference counts only if every slot and reference
 * is coherent. Missing cookies, reused descriptors, conflicting identities,
 * and transient references refuse; do not guess how to recover them.
 * This is a preflight, not authorization to fork: mutable description state,
 * unregistered aliases and private captures require their own boundary.
 * Output is unchanged on failure. The input and output must not overlap. */
static inline enum darling_bpf_fork_status darling_bpf_fork_plan(
	const struct darling_bpf_fork_slot* slots, size_t count,
	unsigned int* child_references)
{
	if (count > DARLING_BPF_REGISTRY_CAPACITY ||
		(count && (!slots || !child_references)))
		return DARLING_BPF_FORK_INVALID;
	unsigned int counts[DARLING_BPF_REGISTRY_CAPACITY];
	for (size_t i = 0; i < count; ++i) {
		const struct darling_bpf_fork_slot* slot = &slots[i];
		if (slot->fd < 0 || !slot->description)
			return DARLING_BPF_FORK_INVALID;
		if (!slot->recorded_cookie || !slot->observed_cookie ||
			slot->recorded_cookie != slot->observed_cookie)
			return DARLING_BPF_FORK_UNVERIFIED;
	}
	for (size_t i = 0; i < count; ++i) {
		const struct darling_bpf_fork_slot* slot = &slots[i];
		counts[i] = 0;
		for (size_t j = 0; j < count; ++j) {
			const struct darling_bpf_fork_slot* other = &slots[j];
			if (i != j && slot->fd == other->fd)
				return DARLING_BPF_FORK_INVALID;
			int same_description = slot->description == other->description;
			int same_cookie = slot->recorded_cookie == other->recorded_cookie;
			if (same_description != same_cookie)
				return DARLING_BPF_FORK_UNVERIFIED;
			if (same_description) {
				if (slot->references != other->references)
					return DARLING_BPF_FORK_BUSY;
				++counts[i];
			}
		}
		if (slot->references < counts[i])
			return DARLING_BPF_FORK_INVALID;
		if (slot->references != counts[i])
			return DARLING_BPF_FORK_BUSY;
	}
	for (size_t i = 0; i < count; ++i)
		child_references[i] = counts[i];
	return DARLING_BPF_FORK_READY;
}

#endif
