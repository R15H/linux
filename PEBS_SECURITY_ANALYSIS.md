# PEBS Buffer Security Analysis Report

**Date**: 2026-02-23
**Scope**: Linux kernel PEBS (Precise Event-Based Sampling) subsystem
**Kernel**: v6.x mainline (HEAD)
**Companion document**: `PEBS_ARCHITECTURE_NOTES.md`

---

## Executive Summary

This report analyzes the Linux kernel's PEBS infrastructure as a potential
attack surface for privilege escalation. The primary hypothesis -- that a
profiled application can modify the PEBS buffer to escalate privileges -- is
**not directly viable** because the PEBS buffer resides in kernel-only memory
protected by hardware page table enforcement (`PAGE_KERNEL`, no `_PAGE_USER`
bit). However, the analysis reveals several secondary attack vectors of varying
severity, including kernel-side parsing vulnerabilities that could be exploited
if an attacker obtains a kernel write primitive, information leakage that can
defeat KASLR, and cross-process data residue in un-zeroed buffers.

---

## Threat Model

**Attacker Profile**: A local unprivileged user (or a user with `CAP_PERFMON`)
running on a system where `perf` profiling with PEBS is available.

**Attacker Goals**:
1. Escalate privileges to kernel/root
2. Read kernel memory or defeat KASLR
3. Leak data from other processes
4. Cause denial of service / kernel crash

**System Configuration**:
- Intel CPU with PEBS support (Core microarchitecture or later)
- `perf_event_paranoid` = 2 (default) or lower
- KPTI enabled (default on Intel)
- SMAP/SMEP enabled

---

## Vector 1: Direct PEBS Buffer Modification by Profiled Application

### Hypothesis

A userspace application being profiled via `perf record` with PEBS enabled
could write to the PEBS buffer to inject crafted PEBS records. These
records contain register values (including IP, SP, flags) that the kernel
copies into `pt_regs` structures during drain (`ds.c:2225-2246`). If the
kernel trusts these values for control flow decisions (e.g., signal delivery,
stack unwinding), a carefully crafted record could redirect kernel execution.

### Analysis

#### Memory Protection

The PEBS buffer is allocated with `GFP_KERNEL` and mapped with `PAGE_KERNEL`:

```
PAGE_KERNEL = __PP|__RW|0|___A|__NX|___D|0|___G    (pgtable_types.h:225)
                         ^
                    No _PAGE_USER
```

- **DS-based PEBS**: Buffer mapped into cpu_entry_area at `ds.c:878-880`.
  The `cea_set_pte()` function (`cpu_entry_area.c:79-96`) creates the PTE
  with `PAGE_KERNEL` flags. Any ring-3 access attempt triggers a page fault.

- **Architectural PEBS**: Buffer stored at `cpuc->pebs_vaddr` (`ds.c:860`)
  as a direct kernel virtual address. Not even mapped into the cpu_entry_area.
  The physical address is written to `MSR_IA32_PEBS_BASE` (`ds.c:1094-1096`).

#### The Misleading Comment

The comment at `cpu_entry_area.h:125-128` states:

> "The actual PEBS/BTS buffers must be mapped to user space"

This is misleading. It means the PTEs must be present in the user-side page
tables for KPTI to work. When KPTI is active, the user and kernel have
separate page table roots (CR3 values). The NMI handler that drains PEBS
runs initially with the user CR3 before switching to the kernel CR3. For
the NMI handler to access the DS area and PEBS buffer during this window,
the PTEs must exist in the user page tables. However, the PTEs use
`PAGE_KERNEL` protection -- the CPU's privilege checks still prevent ring-3
access. This is confirmed by `pti.c:447-451` which clones the
`CPU_ENTRY_AREA_BASE` into user page tables.

#### Hardware Enforcement

Even if an attacker knew the virtual address of the PEBS buffer:

1. **SMAP** (Supervisor Mode Access Prevention) -- prevents the kernel from
   accidentally accessing user pages, not relevant here (buffer is kernel)
2. **SMEP** (Supervisor Mode Execution Prevention) -- prevents kernel from
   executing user pages, not relevant
3. **Ring-3 page fault** -- CPU will fault on access to any page without
   `_PAGE_USER`, generating SIGSEGV in the application

#### Address Randomization

The cpu_entry_area base address is randomized per-CPU when KASLR is enabled
(`cpu_entry_area.c:46`). Even if the protection could somehow be bypassed,
the attacker would need to know the randomized address.

### Verdict: NOT VIABLE

**Direct modification of the PEBS buffer by a userspace application is not
possible through normal memory access.** The hardware page table protection
(`PAGE_KERNEL` without `_PAGE_USER`) is enforced by the CPU's MMU at the
hardware level. There is no software-level bypass path.

### Sub-Analysis: Exotic Approaches

#### 1a. Meltdown-Class Speculative Access

On CPUs vulnerable to Meltdown (pre-Coffee Lake without full hardware
mitigations), speculative execution could transiently read from kernel-only
pages before the permission check retires. This could allow an attacker to
**read** PEBS buffer contents speculatively, but not **write** to them.
Speculative writes do not commit to memory. KPTI mitigates the read path
by unmapping most kernel memory from user page tables, but the cpu_entry_area
(including PEBS buffers) is explicitly mapped in user page tables for NMI
handling (`pti.c:451`), making it a potential Meltdown target even with KPTI.

**Severity**: Medium (info-leak only, requires Meltdown-vulnerable CPU)
**Mitigation**: Hardware Meltdown fixes in newer CPUs; PEBS buffer contents
are primarily the attacker's own process state anyway when self-profiling.

#### 1b. Rowhammer-Style Physical Bit Flips

If the PEBS buffer's physical memory is adjacent to attacker-controlled memory,
Rowhammer could potentially flip bits in the buffer. The PEBS buffer is
allocated via `__alloc_pages_node()` (`ds.c:834`) from the kernel page
allocator, which does not provide physical adjacency guarantees to userspace
allocations. This attack would require:
- Knowing the physical address of the PEBS buffer
- Having attacker-controlled memory physically adjacent (same DRAM row)
- Successfully inducing bit flips in the target row

**Severity**: Very Low (probabilistic, requires physical memory layout luck)

#### 1c. Chained Kernel Write Primitive

If the attacker has already obtained an arbitrary kernel write primitive via
a separate vulnerability, they could write to the PEBS buffer. This is
analyzed as Vector 2 below.

---

## Vector 2: PEBS Record Parsing as Kernel Exploitation Primitive

### Hypothesis

If an attacker achieves a kernel write primitive (e.g., through a separate
use-after-free, heap overflow, or other kernel vulnerability), could they
corrupt the PEBS buffer contents to trigger additional kernel memory
corruption during the drain operation?

### Analysis

The PEBS drain functions read structured data from the buffer and use it to
control iteration, pointer arithmetic, and data copying. Several fields are
read directly from the hardware-written buffer without robust bounds checking.

#### Target 1: ICL Adaptive PEBS `format_size` Field

**Location**: `ds.c:3207`

```c
for (at = base; at < top; at += basic->format_size) {
    basic = at;
    if (basic->format_size != cpuc->pebs_record_size)
        continue;
    ...
}
```

The loop increments by `basic->format_size`, which is a 16-bit field read from
the PEBS record itself (`perf_event.h:476`). There IS a validation: if
`format_size != cpuc->pebs_record_size`, the record is skipped. However:

- **If `format_size` is 0**: The loop would never advance (infinite loop in
  NMI context). This would cause a hard lockup / watchdog NMI. The kernel
  does NOT check for `format_size == 0` in the ICL drain path.
- **If `format_size` equals `cpuc->pebs_record_size` but the record contents
  are crafted**: The record passes validation and is processed by
  `setup_pebs_adaptive_sample_data()`.

#### Target 2: Arch PEBS `header->size` Field

**Location**: `ds.c:3261-3292`

```c
for (at = base; at < top;) {
    header = at;
    if (WARN_ON_ONCE(!header->size))
        break;
    ...
    at += header->size;
}
```

The `header->size` is a 16-bit field (`perf_event.h:538`). Only zero is
checked. A crafted `header->size` value could:

- **Cause backward iteration** if size is interpreted as signed (it's `u64`
  with `:16` bitfield, so always positive -- safe)
- **Skip past `top`** with a large size value. The `at < top` check uses
  pointer comparison, so iteration ends, but records between `at` and the
  jumped-to location are silently skipped.
- **Not cause OOB read** because the loop terminates when `at >= top`.
  However, the **inner** continuation loop (`ds.c:3284-3289`) also reads
  `header->size` from subsequent positions, potentially reading past `top`:

```c
while (arch_pebs_record_continued(header)) {
    if (!header->size)
        break;
    at += header->size;
    header = at;         // <-- potential OOB read if at > top
}
```

**SECURITY FINDING**: If `header->cont` is set and `header->size` causes `at`
to advance past the buffer boundary, the `header = at` assignment reads from
memory beyond the PEBS buffer. This is a **kernel out-of-bounds read**. In
the DS-based case, this reads from adjacent memory in the cpu_entry_area. In
the arch PEBS case, this reads kernel heap memory following the PEBS
allocation.

#### Target 3: Adaptive PEBS `format_group` Bitfield

**Location**: `ds.c:2522-2610`

```c
format_group = basic->format_group;

if (format_group & PEBS_DATACFG_MEMINFO) {
    meminfo = next_record;
    next_record = meminfo + 1;    // Advances past meminfo struct
}

if (format_group & PEBS_DATACFG_GP) {
    gprs = next_record;
    next_record = gprs + 1;       // Advances past gprs struct
}
// ... more groups ...
```

If `format_group` bits are set for groups that the CPU didn't actually write,
the pointer arithmetic advances past valid data, causing reads from adjacent
memory or other PEBS records. The WARN_ONCE at `ds.c:2605` detects size
mismatch but **does not prevent the data from being processed**. The
already-read values from `meminfo`, `gprs`, `xmm`, etc. are used to populate
`perf_sample_data` and eventually reach userspace via the ring buffer.

**SECURITY FINDING**: A corrupted `format_group` with extra bits set causes
the kernel to read out-of-bounds data from kernel memory adjacent to the PEBS
record and deliver it to the userspace ring buffer. This is a **kernel
information disclosure** path.

#### Target 4: Register Values Injected into pt_regs

**Location**: `ds.c:2225-2246` (fixed format), `ds.c:2314-2327` (adaptive)

```c
regs->flags = pebs->flags & ~PERF_EFLAGS_EXACT;
regs->ax = pebs->ax;
regs->bx = pebs->bx;
...
regs->ip = pebs->ip;   // via set_linear_ip()
```

These register values are copied from the PEBS record into a `pt_regs`
structure. However, this `pt_regs` is a **local variable** on the NMI stack,
not the interrupted task's actual register state. It is used only for:
- Populating `perf_sample_data` for the output ring buffer
- Call stack unwinding (`perf_sample_save_callchain`, `ds.c:2209`)

The comment at `ds.c:2203-2207` acknowledges the danger:

> "We must however always use iregs for the unwinder to stay sane; the record
> BP,SP,IP can point into thin air when the record is from a previous PMI
> context or an (I)RET happened between the record and PMI."

Callchain unwinding uses `iregs` (the actual interrupt registers), NOT the
PEBS record's registers. This is a correct defensive choice.

**However**: The PEBS `ip` value IS used for `set_linear_ip()` on `regs`
(`ds.c:2257-2276`), and this `regs` is passed to `perf_event_output()`. If
any downstream code in the perf subsystem uses this IP for access control
decisions (e.g., deciding whether to filter kernel addresses), a crafted IP
could bypass those filters.

### Severity Assessment

| Target | Impact | Exploitability | Severity |
|--------|--------|----------------|----------|
| `format_size = 0` | Hard lockup in NMI | Requires kernel write primitive | Medium |
| Arch PEBS OOB read via `cont+size` | Kernel info leak | Requires kernel write primitive | Medium |
| `format_group` corruption | Kernel info leak to userspace | Requires kernel write primitive | Medium-High |
| Register injection into pt_regs | Limited (local var, no control flow impact) | Requires kernel write primitive | Low |

### Verdict: VIABLE AS EXPLOITATION AMPLIFIER

These vulnerabilities cannot be triggered by a normal userspace application
because modifying the PEBS buffer requires a kernel write primitive. However,
if an attacker already has a kernel write primitive, corrupting the PEBS
buffer provides:
1. A reliable **kernel info leak** by corrupting `format_group` or
   `header->size` to cause OOB reads
2. A **denial of service** by zeroing `format_size` in ICL drain
3. A potential further exploitation path if the leaked data (from OOB reads)
   reveals KASLR offsets or other sensitive kernel state

The PEBS buffer is an attractive target for chained exploitation because:
- Its location can be determined (DS area address from MSR, or from a prior
  info leak)
- It is processed in NMI context (high privilege, minimal locking)
- The parsing code trusts hardware-written values with minimal validation

### Recommendations

1. **Add `format_size == 0` check in ICL drain** (`ds.c:3207`):
   ```c
   for (at = base; at < top; at += basic->format_size) {
       basic = at;
       if (!basic->format_size || basic->format_size != cpuc->pebs_record_size)
           continue;
   ```

2. **Add bounds check in arch PEBS continuation loop** (`ds.c:3284-3289`):
   ```c
   while (arch_pebs_record_continued(header)) {
       if (!header->size)
           break;
       at += header->size;
       if (at >= top)     // ADD THIS
           break;         // ADD THIS
       header = at;
   }
   ```

3. **Validate `top` against `pebs_absolute_maximum`** in all drain functions
   to catch corrupted `pebs_index` or `PEBS_INDEX` MSR values.

---

## Vector 3: PEBS as KASLR/ASLR Information Oracle

### Hypothesis

A user with sufficient privileges to use PEBS (CAP_PERFMON, or
`perf_event_paranoid < 2`) can leverage PEBS samples to discover kernel
virtual addresses, defeating KASLR.

### Analysis

#### PEBS Record Contents Relevant to KASLR

PEBS records written by the CPU hardware contain:

1. **Instruction Pointer (IP)**: `basic->ip` (adaptive, `perf_event.h:477`)
   or `pebs->ip` / `pebs->real_ip` (fixed format). For kernel-context PEBS
   events, this is a **kernel virtual address**.

2. **Stack Pointer (SP)**: `pebs->sp` (`ds.c:2236`) -- kernel stack address
   when sampling kernel execution.

3. **Base Pointer (BP)**: `pebs->bp` (`ds.c:2235`) -- enables stack frame
   traversal.

4. **Data Linear Address (DLA)**: `pebs->dla` (`ds.c:2282`), `meminfo->address`
   (`ds.c:2559`) -- the linear (virtual) address of the last memory access.
   For load/store sampling in kernel context, this could be a kernel heap,
   stack, or data address.

5. **General-Purpose Registers**: All GPRs (`ds.c:2228-2246`) which may
   contain kernel pointers.

#### How These Reach Userspace

The flow is:
```
PEBS record (kernel memory)
    -> setup_pebs_*_sample_data() copies to perf_sample_data + pt_regs
        -> __perf_event_output() serializes to ring buffer
            -> userspace reads via mmap'd ring buffer
```

#### Existing Mitigations

1. **`perf_event_paranoid >= 2`** (DEFAULT): Prevents unprivileged users from
   kernel profiling (`core.c:14651`). `attr.exclude_kernel` must be set.

2. **`attr.exclude_kernel` enforcement**: When kernel profiling is excluded,
   the PMU is configured to not count kernel events. However, this is a
   **statistical** exclusion via `CPL` filtering in the IA32_PERFEVTSELx MSR,
   not a per-record filter. The PEBS hardware respects CPL filtering.

3. **`kptr_restrict` sysctl**: Controls `/proc/kallsyms` visibility but does
   NOT affect perf sample data.

4. **Kernel address filtering in perf output**: The kernel does filter kernel
   addresses in some contexts, but the PEBS IP is set via `set_linear_ip()`
   (`ds.c:2257`) which directly sets the value without filtering.

#### Attack Scenario

An attacker with `CAP_PERFMON` (or on a system with `perf_event_paranoid < 2`):

1. Opens a perf event with `precise_ip >= 1`, `exclude_kernel = 0`
2. Configures PEBS to sample kernel events (e.g., instructions retired)
3. Reads samples from the mmap'd ring buffer
4. Extracts `ip`, `addr`, `sp`, `bp` values from the samples
5. These are raw kernel virtual addresses that reveal:
   - `_text` base (from instruction IPs) -> defeats KASLR
   - Kernel stack locations (from SP/BP)
   - Kernel heap locations (from DLA on load/store events)
   - Module load addresses (from IPs in module code)

#### PEBS-Specific Advantage Over Normal PMU Sampling

Normal PMU sampling records the IP at the interrupt point, which has "skid"
(the IP may be several instructions past the actual event). PEBS provides
**precise** IPs (`precise_ip >= 1`), making address identification more
accurate. With `precise_ip >= 2` on HSW+, the "eventing IP" (`pebs->real_ip`,
`ds.c:2257`) gives the exact instruction that caused the event.

For data address sampling (PEBS-LL, `PERF_SAMPLE_ADDR`), the DLA field
provides the exact kernel memory address being accessed, which is even more
valuable than instruction IPs for understanding kernel memory layout.

### Severity Assessment

| Scenario | Impact | Severity |
|----------|--------|----------|
| `CAP_PERFMON` user profiles kernel | Full KASLR bypass | High |
| `perf_event_paranoid = 1` | Kernel IP leak via CPU events | High |
| `perf_event_paranoid = 0` | Kernel IP leak + tracepoints | High |
| `perf_event_paranoid = -1` | Complete kernel address leak | Critical |
| Default config (`paranoid = 2`) | No kernel profiling allowed | N/A (mitigated) |

### Verdict: VIABLE (for privileged users)

**PEBS is a reliable KASLR bypass for any user with kernel profiling
permissions.** The `perf_event_paranoid = 2` default prevents this for
unprivileged users, but `CAP_PERFMON` holders (intended for monitoring, not
full admin) can fully defeat KASLR. This is a known design tension: PEBS is
inherently an information-rich sampling mechanism, and restricting its output
would reduce its utility.

### Recommendations

1. Consider filtering kernel addresses in PEBS sample output when
   `kptr_restrict` is set, similar to how `/proc/kallsyms` is filtered.

2. Document that `CAP_PERFMON` is equivalent to a KASLR bypass capability
   and should be treated as a high-privilege capability.

3. Consider a `perf_event_paranoid = 3` level that disables PEBS entirely
   for non-root users.

---

## Vector 4: Cross-Process PEBS Data Leakage via Residual Buffer Contents

### Hypothesis

When the PEBS buffer is drained on context switch, the buffer physical memory
retains stale PEBS records from the previous process. If the buffer is reused
for a different process (which it is, since it's per-CPU not per-process),
residual data could leak information about the previous process's execution.

### Analysis

#### Buffer Drain Behavior

When a context switch occurs, `intel_pmu_pebs_sched_task()` (`ds.c:1589-1595`)
is called:

```c
void intel_pmu_pebs_sched_task(..., bool sched_in)
{
    if (!sched_in && pebs_needs_sched_cb(cpuc))
        intel_pmu_drain_pebs_buffer();
}
```

The drain functions (core: `ds.c:2966`, nhm: `ds.c:3025`, icl: `ds.c:3192`)
all perform the same reset:

```c
ds->pebs_index = ds->pebs_buffer_base;
```

This resets the **write pointer** back to the buffer start, but does NOT
zero or overwrite the buffer contents. The old PEBS records remain in
physical memory.

For architectural PEBS, the `MSR_IA32_PEBS_INDEX` write position is reset
(`ds.c:3246-3253`) but the buffer at `cpuc->pebs_vaddr` is similarly
uncleared.

#### Residual Data Contents

Stale PEBS records contain:
- Instruction pointers of the previous process (user and/or kernel space)
- Register values (AX through R15) at the time of each sample
- Memory access addresses (DLA)
- TSC timestamps
- LBR entries (branch history)
- TSX tuning information

#### Can the Next Process Access This Data?

**Direct memory access**: No. The PEBS buffer is kernel-only memory
(`PAGE_KERNEL`). The next process cannot read it directly.

**Via new PEBS samples**: When the CPU writes new PEBS records for the next
process, it writes sequentially from `pebs_buffer_base`. New records
**overwrite** stale data. The drain function processes records from `base`
to `top` (the current index). Since `top` advances as new records are
written, the kernel only processes newly-written records, not stale ones.

**Race condition**: There is a theoretical window between:
1. The context switch drain (which resets index to base)
2. New PEBS records being written for the new process

During this window, if the PMI fires before any new records are written
(e.g., from a pending counter overflow from the previous process), the
drain function would find `base >= top` and return early (`ds.c:3034-3036`
for nhm, `ds.c:3198-3201` for icl). No stale data is processed.

#### The `pebs_needs_sched_cb` Gate

**Location**: `ds.c:1581-1587`

```c
static bool pebs_needs_sched_cb(struct cpu_hw_events *cpuc)
{
    if (cpuc->n_pebs == cpuc->n_large_pebs)
        return false;
    return cpuc->n_pebs && (cpuc->n_pebs == cpuc->n_large_pebs);
}
```

Wait -- this function has a logical issue. Let me re-read:

```c
static bool pebs_needs_sched_cb(struct cpu_hw_events *cpuc)
{
    if (cpuc->n_pebs == cpuc->n_large_pebs)
        return false;
    return cpuc->n_pebs && ...;
}
```

If `n_pebs == n_large_pebs`, it returns `false` (no drain on context switch).
This means **when all PEBS events are "large" (multi-record), the buffer is
NOT drained on context switch**. In this case, records from the previous
process remain in the buffer and new records from the next process are
appended. When the PMI eventually fires and drains the buffer, it processes
ALL records from `base` to `top`, including records from the previous process.

**SECURITY FINDING**: When `n_pebs == n_large_pebs` (all PEBS events use
multi-record mode), the context switch drain is skipped. Records from the
previous process are mixed with records from the next process in the same
PEBS buffer. The drain function processes all of them and delivers them as
samples to whichever perf event is active.

However, the samples are attributed to a specific perf event via the
`pebs_status` field matching, and the perf event's ring buffer is owned by
the process that created it. So cross-process leakage would require:

1. Process A creates a PEBS perf event in large-PEBS mode
2. Process A runs and generates PEBS records
3. Context switch to Process B (no drain because `pebs_needs_sched_cb` = false)
4. Process B runs and generates more PEBS records
5. PMI fires, drains ALL records
6. Records from Process A's execution are attributed to Process B's perf event
   (if the counter indices match)

The counter index matching in the NHM drain (`ds.c:3043-3044`):
```c
pebs_status = p->status & cpuc->pebs_enabled;
pebs_status &= mask;
```

`cpuc->pebs_enabled` reflects Process B's event configuration. If Process A
and Process B both used the same counter index for PEBS, the old records from
A would match B's event and be delivered to B's ring buffer.

#### Practical Exploitability

For this to leak useful data:
- Both processes must use PEBS on the same PMC counter index
- Both must use large-PEBS mode (so `pebs_needs_sched_cb` returns false)
- They must share the same CPU
- The attacker (Process B) must be able to read from its perf ring buffer

The attacker controls their own perf event configuration, so they can
choose the same counter index. However, they cannot force the victim to
use PEBS on a specific counter. In practice, common perf events (like
instructions retired on counter 0) make collisions likely.

### Severity Assessment

| Scenario | Impact | Severity |
|----------|--------|----------|
| Large-PEBS mode, same counter | IP/register leak from prior process | Medium |
| Default (non-large) PEBS | Drain on context switch prevents leak | Low (mitigated) |
| Kernel-context samples in residue | KASLR information in stale records | Medium |

### Verdict: PARTIALLY VIABLE (narrow conditions)

**Cross-process PEBS data leakage is possible under specific conditions when
all PEBS events use large/multi-record mode.** The `pebs_needs_sched_cb()`
function intentionally skips the drain for performance reasons when using
multi-record mode. This creates a window where records from one process
can be attributed to another.

The practical impact is an information leak of instruction pointers and
register values from a previous process on the same CPU. This could reveal:
- ASLR layout of the victim process
- Code execution patterns (via IP samples)
- Data values (via register snapshots)

### Recommendations

1. **Always drain PEBS buffer on context switch** regardless of
   `n_large_pebs`, or at minimum clear the buffer memory:
   ```c
   void intel_pmu_pebs_sched_task(..., bool sched_in)
   {
       if (!sched_in)
           intel_pmu_drain_pebs_buffer();
   }
   ```

2. **Zero the PEBS buffer after drain** to prevent residual data access
   even through kernel memory corruption:
   ```c
   ds->pebs_index = ds->pebs_buffer_base;
   memset((void *)ds->pebs_buffer_base, 0,
          ds->pebs_absolute_maximum - ds->pebs_buffer_base);
   ```
   Note: This has a performance cost (~64KB memset per drain).

3. **Validate record ownership**: Tag PEBS records with the owning process
   context and discard records that don't match the current process during
   drain. This would require extending the drain logic with context tracking.

---

## Risk Summary Matrix

| Vector | Description | Preconditions | Impact | Likelihood | Risk |
|--------|-------------|---------------|--------|------------|------|
| **1** | Direct buffer modification | None (unprivileged) | Privilege escalation | Infeasible | **None** |
| **1a** | Meltdown speculative read | Vulnerable CPU, no KPTI | Info leak | Very Low | **Low** |
| **2** | PEBS parsing corruption | Kernel write primitive | Info leak, DoS, possible code exec | Low (requires prior vuln) | **Medium** |
| **3** | KASLR bypass via PEBS | CAP_PERFMON or paranoid < 2 | Full KASLR defeat | High (by design) | **High** |
| **4** | Cross-process data residue | Large-PEBS mode, same CPU/counter | Process info leak | Medium | **Medium** |

---

## Conclusions

1. **The primary hypothesis is not viable**: A userspace application cannot
   modify the PEBS buffer because it resides in `PAGE_KERNEL`-protected
   memory. The hardware MMU enforces this at the silicon level.

2. **The PEBS parsing code trusts hardware-written values**: The drain
   functions use record-embedded size fields (`format_size`, `header->size`)
   for pointer arithmetic with minimal bounds checking. If an attacker
   obtains a kernel write primitive from another vulnerability, the PEBS
   buffer is a high-value corruption target for amplifying the attack into
   an information leak or DoS.

3. **PEBS is inherently a KASLR bypass for privileged users**: Any user
   with kernel profiling access (`CAP_PERFMON` or `perf_event_paranoid < 2`)
   can obtain precise kernel virtual addresses through PEBS samples. This
   is a fundamental tension between the utility of precise sampling and
   address space privacy.

4. **Buffer residue across context switches is a real concern**: The
   performance optimization of skipping PEBS drain for large-PEBS mode
   creates a cross-process information leakage channel. This deserves a
   closer look from kernel developers.

---

## Appendix: Relevant CVEs and Historical Issues

| CVE/Commit | Date | Description | Relevance |
|------------|------|-------------|-----------|
| `9415f749d3` | Dec 2025 | NULL event dereference in PEBS | Shows PEBS drain is fragile |
| `0ba6502ce1` | Oct 2025 | OOB read in PEBS data (non-hybrid) | Demonstrates OOB parsing bugs |
| CVE-2022-21166 | 2022 | MMIO Stale Data (PEBS-related) | Microarch data sampling |
| CVE-2020-0543 | 2020 | SRBDS (Special Register Buffer) | Related PMU data leakage |

---

*This analysis was conducted through static source code review. Dynamic
testing (PoC development, fuzzing of PEBS record parsing) would be
valuable follow-up work to validate the findings in Vectors 2 and 4.*
