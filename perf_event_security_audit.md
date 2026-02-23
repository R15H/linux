# Linux Perf Event Infrastructure: Security Audit Report

**Date:** 2026-02-23
**Scope:** `kernel/events/core.c`, `kernel/events/ring_buffer.c`, `kernel/events/internal.h`, `include/linux/perf_event.h`

## Executive Summary

This report documents 6 security-relevant bugs discovered in the Linux kernel's
perf_event subsystem through static analysis. The bugs range from critical
use-after-free race conditions to information leaks that bypass kernel lockdown.

## Bug 1: TOCTOU Race in AUX Buffer Refcounting (Critical)

**Files:** `kernel/events/ring_buffer.c:395-407`, `kernel/events/core.c:7039-7057`

In `perf_aux_output_begin()`, the code performs a non-atomic check-then-act on
`aux_mmap_count` and `aux_refcount`:

```c
if (!refcount_read(&rb->aux_mmap_count))   // CHECK (line 403)
    goto err;
                                            // <--- RACE WINDOW
if (!refcount_inc_not_zero(&rb->aux_refcount))  // ACT (line 406)
    goto err;
```

Between the check and the increment, `perf_mmap_close()` can decrement
`aux_mmap_count` to zero and free AUX pages via `rb_free_aux()`. If another
holder keeps `aux_refcount` > 0, the increment at line 406 succeeds, but
`aux_priv` and `aux_pages` are already freed. Line 451 then returns
`handle->rb->aux_priv` which is NULL or points to freed memory.

**Impact:** Kernel heap use-after-free, exploitable for privilege escalation.

## Bug 2: Userpage Seqcount NMI Nesting Corruption (High)

**File:** `kernel/events/core.c:6828-6876`

The userpage update uses a hand-rolled seqcount protocol (++lock, barrier,
write, barrier, ++lock) rather than the kernel's `seqcount_t` infrastructure.
The comment at line 6824 explicitly notes: "We can not serialize this because
the arch code calls this from NMI context."

If an NMI arrives during the update (which runs with preemption disabled but
NMIs enabled), the nested NMI handler also calls `perf_event_update_userpage()`,
causing the seqcount to increment from odd (writing) to even (supposedly done)
while data is still inconsistent. Userspace observes an even seqcount and reads
torn values.

**Impact:** Information leak; incorrect timing/counter values; potential for
crafted side-channel attacks using manipulated counter offsets.

## Bug 3: Event Inheritance Without Permission Re-validation (High)

**File:** `kernel/events/core.c:14666-14755`

`inherit_event()` calls `perf_event_alloc(&parent_event->attr, ...)` at line
14695 without re-checking permissions for the child task. The `perf_event_open`
syscall checks `perf_allow_kernel()` at line 13799 for `exclude_kernel=0`
events, but `inherit_event` does not. A privileged parent creating a
kernel-profiling event with `inherit=1` passes these capabilities to child
processes that may subsequently drop privileges via setuid().

**Impact:** Unprivileged process retains kernel profiling capability inherited
from privileged parent. Kernel call chain and register data accessible after
privilege drop.

## Bug 4: Missing Spectre v1 Mitigation in vmalloc Page Lookup (Medium)

**File:** `kernel/events/ring_buffer.c:894-901`

The vmalloc variant of `__perf_mmap_to_page()` (under `CONFIG_PERF_USE_VMALLOC`)
does not use `array_index_nospec()` before computing `rb->user_page + pgoff *
PAGE_SIZE`. The AUX buffer path at line 969 correctly uses this mitigation. The
bounds check at line 897 (`if (pgoff > data_page_nr(rb))`) is speculatively
bypassed on vulnerable CPUs.

**Impact:** Spectre v1 gadget enabling side-channel read of adjacent kernel
vmalloc memory.

## Bug 5: Non-atomic Mmap Accounting (Limit Bypass) (Medium)

**File:** `kernel/events/core.c:7224-7264`

The limit check in `perf_mmap_calc_limits()` and the accounting in
`perf_mmap_account()` are not atomic. Multiple concurrent `perf_mmap()` calls
(from different perf event file descriptors) each hold their own
`event->mmap_mutex` but share `user->locked_vm`. All threads read the same
pre-update value, pass the limit check, then all update the counter, exceeding
`RLIMIT_MEMLOCK`.

**Impact:** Denial of service via memory exhaustion; unprivileged user can pin
more physical memory than RLIMIT_MEMLOCK allows.

## Bug 6: Missing Lockdown for Sensitive Sample Types (High)

**File:** `kernel/events/core.c:13824-13829`

Only `PERF_SAMPLE_REGS_INTR` triggers a `security_locked_down(LOCKDOWN_PERF)`
check. Other equally sensitive sample types that leak kernel addresses
(`PERF_SAMPLE_CALLCHAIN`, `PERF_SAMPLE_BRANCH_STACK`) or data
(`PERF_SAMPLE_STACK_USER`, `PERF_SAMPLE_RAW`, `PERF_SAMPLE_PHYS_ADDR`) have no
lockdown enforcement. They are only gated by `perf_allow_kernel()` which checks
the paranoid sysctl and CAP_PERFMON but NOT the lockdown policy.

**Impact:** KASLR bypass on lockdown-enforcing systems (Secure Boot). A process
with CAP_PERFMON can extract full kernel text layout via call chain sampling
despite lockdown being designed to prevent this.

## Recommendations

1. **Bug 1:** Add proper locking or use `refcount_dec_and_mutex_lock` pattern
   for the aux_mmap_count/aux_refcount interaction.
2. **Bug 2:** Disable NMIs around userpage updates or use a proper NMI-safe
   seqcount primitive.
3. **Bug 3:** Add `perf_allow_kernel()` and `security_locked_down()` checks
   in `inherit_event()` for the child task's credential context.
4. **Bug 4:** Add `array_index_nospec()` to the vmalloc variant of
   `__perf_mmap_to_page()`.
5. **Bug 5:** Use a per-user lock or atomic cmpxchg loop for the check+account
   operation.
6. **Bug 6:** Extend `security_locked_down(LOCKDOWN_PERF)` to all sample types
   that can leak kernel addresses or data.
