# PEBS (Precise Event-Based Sampling) Architecture Reference

> Internal reference document for security auditing of the Linux kernel PEBS
> subsystem. All file paths are relative to the kernel source root. Line numbers
> reference the tree at the time of this audit (kernel v6.x mainline HEAD).

---

## 1. Data-Flow Overview

```
 +-----------+      perf_event_open()        +------------------+
 | Userspace |  ---------------------------> | kernel/events/   |
 | (perf)    |  syscall, attr.precise_ip > 0 | core.c:13767     |
 +-----------+                               +--------+---------+
                                                      |
                               access-control checks  |  perf_allow_kernel()
                               CAP_PERFMON / paranoid  |  core.c:14648
                                                      v
                                             +--------+---------+
                                             | x86_pmu_event_   |
                                             | init / enable     |
                                             | intel/core.c      |
                                             +--------+---------+
                                                      |
                          MSR_IA32_PEBS_ENABLE         |   MSR_IA32_DS_AREA
                          MSR_IA32_PEBS_BASE (arch)    |   (legacy)
                                                      v
                +----------------------------------------------------+
                |                    CPU Hardware                     |
                |                                                    |
                |  On counter overflow, CPU writes a PEBS record     |
                |  directly into the PEBS buffer (physical memory    |
                |  pointed to by DS_AREA or PEBS_BASE MSR).          |
                |                                                    |
                |  CPU increments pebs_index (DS) or PEBS_INDEX MSR. |
                |  When threshold reached, CPU raises PMI (NMI).     |
                +---------------------------+------------------------+
                                            |
                          NMI / PMI         |
                                            v
                                   +--------+---------+
                                   | intel_pmu_       |
                                   | handle_irq()     |
                                   | intel/core.c:3662|
                                   +--------+---------+
                                            |
                    handle_pmi_common()     |
                    intel/core.c:3500       |
                                            v
                              +-------------+--------------+
                              | drain_pebs()               |
                              | (via static_call)          |
                              |                            |
                              |  drain_pebs_core  :2949    |
                              |  drain_pebs_nhm   :3007    |
                              |  drain_pebs_icl   :3174    |
                              |  drain_arch_pebs  :3224    |
                              +-------------+--------------+
                                            |
                         setup_pebs_*_sample_data()
                         copies fields from PEBS record
                         into perf_sample_data / pt_regs
                                            |
                                            v
                                   +--------+---------+
                                   | perf_event_      |
                                   | output()         |
                                   | ring_buffer.c    |
                                   +--------+---------+
                                            |
                              mmap ring buffer (userspace)
                                            |
                                            v
                                   +--------+---------+
                                   | Userspace (perf) |
                                   | reads samples    |
                                   +------------------+
```

---

## 2. Key Data Structures

### 2.1 Debug Store (DS) Area

**File**: `arch/x86/include/asm/intel_ds.h:28-38`

```c
struct debug_store {
    u64  bts_buffer_base;            // +0x00
    u64  bts_index;                  // +0x08
    u64  bts_absolute_maximum;       // +0x10
    u64  bts_interrupt_threshold;    // +0x18
    u64  pebs_buffer_base;           // +0x20  -- kernel CEA virtual address
    u64  pebs_index;                 // +0x28  -- current write position
    u64  pebs_absolute_maximum;      // +0x30  -- buffer end
    u64  pebs_interrupt_threshold;   // +0x38  -- PMI trigger point
    u64  pebs_event_reset[MAX_PEBS_EVENTS + MAX_FIXED_PEBS_EVENTS]; // auto-reload
} __aligned(PAGE_SIZE);
```

- Allocated per-CPU in cpu_entry_area (`cpu_entry_area.h:124`)
- Physical address written to `MSR_IA32_DS_AREA` (0x600) at `ds.c:780`
- `pebs_index` is managed by hardware (incremented on each record write)

### 2.2 Debug Store Buffers

**File**: `arch/x86/include/asm/intel_ds.h:42-45`

```c
struct debug_store_buffers {
    char bts_buffer[BTS_BUFFER_SIZE];      // PAGE_SIZE << 4 = 64 KB
    char pebs_buffer[PEBS_BUFFER_SIZE];    // PAGE_SIZE << 4 = 64 KB
};
```

- `PEBS_BUFFER_SHIFT = 4` (`intel_ds.h:7`)
- `PEBS_BUFFER_SIZE = PAGE_SIZE << PEBS_BUFFER_SHIFT` = 65536 bytes (`intel_ds.h:8`)

### 2.3 PEBS Record Formats

#### Legacy Core Format
**File**: `arch/x86/events/perf_event.h` (struct pebs_record_core)

Fixed-size record containing: flags, ip, ax-di, sp, bp.

#### NHM/HSW/SKL Format
**File**: `arch/x86/events/perf_event.h` (struct pebs_record_nhm/hsw/skl)

Extended record adding: status, dla (data linear address), dse (data source),
lat (latency), real_ip (eventing IP, HSW+), tsx_tuning (SKL+), tsc.

#### Adaptive PEBS (ICL+) Format

**File**: `arch/x86/include/asm/perf_event.h:473-513`

Variable-length record composed of optional groups:

| Group | Structure | Size | Flag |
|-------|-----------|------|------|
| Basic (mandatory) | `pebs_basic` (`:473`) | 32 B | always |
| Memory Info | `pebs_meminfo` (`:482`) | 32 B | `PEBS_DATACFG_MEMINFO` |
| GP Registers | `pebs_gprs` (`:499`) | 144 B | `PEBS_DATACFG_GP` |
| XMM Registers | `pebs_xmm` (`:504`) | 256 B | `PEBS_DATACFG_XMMS` |
| LBR Entries | `lbr_entry[]` | variable | `PEBS_DATACFG_LBRS` |
| Counter Snapshot | `pebs_cntr_header` + counters (`:508`) | variable | `PEBS_DATACFG_CNTR` |

Record size stored in `basic->format_size` (`:476`).
Group presence encoded in `basic->format_group` (`:474`).

#### Architectural PEBS (Arrow Lake+) Format

**File**: `arch/x86/include/asm/perf_event.h:534-616`

New header-based format with per-record group indicators:

| Field | Structure | Reference |
|-------|-----------|-----------|
| Header | `arch_pebs_header` (`:534`) | 16 B, contains size + group bitmask |
| Basic | `arch_pebs_basic` (`:561`) | 48 B |
| Aux/MemInfo | `arch_pebs_aux` (`:572`) | 64 B |
| GP Registers | `arch_pebs_gprs` (`:586`) | 160 B (includes SSP) |
| XER Header | `arch_pebs_xer_header` (`:592`) | 16 B |
| LBR Header | `arch_pebs_lbr_header` (`:602`) | 48 B |
| Counter Header | `arch_pebs_cntr_header` (`:611`) | 16 B |

Record size stored in `header->size` (`:538`, 16-bit field).
Continuation bit in `header->cont` (`:541`).

---

## 3. Buffer Allocation

### 3.1 Legacy DS-based PEBS

**Function**: `alloc_pebs_buffer()` at `ds.c:844-885`

```
dsalloc_pages(bsiz, GFP_KERNEL, cpu)     // ds.c:855  -- kernel page alloc
    |
    v
cea = &get_cpu_entry_area(cpu)->cpu_debug_buffers.pebs_buffer   // ds.c:878
ds->pebs_buffer_base = (unsigned long) cea                      // ds.c:879
ds_update_cea(cea, buffer, bsiz, PAGE_KERNEL)                   // ds.c:880
    |
    v
cea_set_pte(cea, pa, PAGE_KERNEL)         // cpu_entry_area.c:79-96
    // PAGE_KERNEL = __PP|__RW|0|___A|__NX|___D|0|___G
    // NOTE: no _PAGE_USER bit -- ring-3 CANNOT access
```

### 3.2 Architectural PEBS

**Function**: `alloc_pebs_buffer()` at `ds.c:859-861`

```
dsalloc_pages(bsiz, GFP_KERNEL, cpu)     // ds.c:855
hwev->pebs_vaddr = buffer                // ds.c:860  -- just stores pointer
return 0                                 // ds.c:861  -- NO CEA mapping
```

**Function**: `init_arch_pebs_on_cpu()` at `ds.c:1074-1098`

```
arch_pebs_base = virt_to_phys(cpuc->pebs_vaddr) | PEBS_BUFFER_SHIFT  // ds.c:1094
wrmsr_on_cpu(cpu, MSR_IA32_PEBS_BASE, ...)                           // ds.c:1095
```

Physical address written directly to MSR. Buffer is pure kernel memory.

---

## 4. Buffer Drain Functions

### 4.1 Core Drain (`intel_pmu_drain_pebs_core`)

**Location**: `ds.c:2949-2985`

- Reads `ds->pebs_buffer_base` and `ds->pebs_index` (`:2960-2961`)
- Resets: `ds->pebs_index = ds->pebs_buffer_base` (`:2966`)
- Fixed record size, simple iteration

### 4.2 NHM Drain (`intel_pmu_drain_pebs_nhm`)

**Location**: `ds.c:3007-3121`

- Reads base/top from DS (`:3022-3023`)
- Resets index immediately (`:3025`)
- Iterates: `for (at = base; at < top; at += x86_pmu.pebs_record_size)` (`:3039`)
- Record size comes from kernel-computed `x86_pmu.pebs_record_size`, NOT from buffer

### 4.3 ICL/Adaptive Drain (`intel_pmu_drain_pebs_icl`)

**Location**: `ds.c:3174-3222`

- Reads base/top from DS (`:3189-3190`)
- Resets index (`:3192`)
- Iterates: `for (at = base; at < top; at += basic->format_size)` (`:3207`)
- **SECURITY NOTE**: `basic->format_size` comes FROM THE PEBS RECORD ITSELF
- Validates: `if (basic->format_size != cpuc->pebs_record_size) continue;` (`:3211`)

### 4.4 Architectural PEBS Drain (`intel_pmu_drain_arch_pebs`)

**Location**: `ds.c:3224-3298`

- Reads `MSR_IA32_PEBS_INDEX` (`:3236`)
- Computes top: `cpuc->pebs_vaddr + (index.wr << ARCH_PEBS_INDEX_WR_SHIFT)` (`:3244`)
- Iterates with per-record size: `header->size` (`:3273, 3287, 3292`)
- **SECURITY NOTE**: `header->size` comes FROM THE PEBS RECORD
- Only checks for zero: `if (WARN_ON_ONCE(!header->size)) break;` (`:3268`)
- No upper-bound validation on `header->size`

---

## 5. Sample Data Setup Functions

### 5.1 Fixed Format (`setup_pebs_fixed_sample_data`)

**Location**: `ds.c:2165-2309`

Key data copied from PEBS record to kernel structures:
- `pebs->flags` -> `regs->flags` (`:2225`)
- `pebs->ax..r15` -> `regs->ax..r15` (`:2228-2246`)
- `pebs->ip` or `pebs->real_ip` -> `regs->ip` via `set_linear_ip()` (`:2257-2276`)
- `pebs->dla` -> `data->addr` (`:2282`)
- `pebs->lat` -> `data->weight` (`:2191`)
- `pebs->dse` -> `data->data_src` via `get_data_src()` (`:2199`)

### 5.2 Adaptive Format (`setup_pebs_adaptive_sample_data`)

**Location**: `ds.c:2501-2610`

- Uses `basic->format_group` bitmask to determine which optional groups follow (`:2522`)
- Pointer arithmetic advances `next_record` through variable-length groups
- Groups parsed: MEMINFO (`:2539`), GP (`:2544`), MEMINFO processing (`:2551`),
  XMMS (`:2564`), LBRS (`:2571`), CNTR/METRICS (`:2583`)
- **SECURITY NOTE**: WARN_ONCE on size mismatch but continues (`:2605-2609`)

### 5.3 Arch PEBS Format (`setup_arch_pebs_sample_data`)

**Location**: `ds.c:2618-2730`

- Uses `header->basic`, `header->aux`, `header->gpr`, etc. bitfields (`:2646-2716`)
- Pointer arithmetic through record fragments
- Handles continuation records via `arch_pebs_record_continued()` (`:2612-2616`)

---

## 6. Memory Protection Analysis

### 6.1 PAGE_KERNEL Definition

**File**: `arch/x86/include/asm/pgtable_types.h:225`

```
__PAGE_KERNEL = __PP|__RW|0|___A|__NX|___D|0|___G
                                 ^
                                 |
                          NO _PAGE_USER (bit 2)
```

This means:
- Present, Read-Write, Not-Executable, Dirty, Global
- **NOT accessible from ring-3 (userspace)**

### 6.2 cpu_entry_area Mapping

**File**: `arch/x86/include/asm/cpu_entry_area.h:125-129`

```c
/*
 * The actual PEBS/BTS buffers must be mapped to user space
 * Reserve enough fixmap PTEs.
 */
struct debug_store_buffers cpu_debug_buffers;
```

**IMPORTANT**: The comment "mapped to user space" is MISLEADING. It means the
PTEs must be present in the user page tables (for KPTI), NOT that user-mode
code can access them. The PTEs use `PAGE_KERNEL` protection (no `_PAGE_USER`).

**KPTI cloning**: `pti.c:447-451` -- `pti_clone_user_shared()` clones the
`CPU_ENTRY_AREA_BASE` P4D into user page tables. This is required so that
NMI handlers can access DS/PEBS structures before switching to the kernel
CR3. But the `PAGE_KERNEL` PTE flags prevent ring-3 access.

**Comment in `cpu_entry_area.c:84-87`**:
```c
/*
 * The cpu_entry_area is shared between the user and kernel
 * page tables.  All of its ptes can safely be global.
 */
```

"Shared" = present in both page table hierarchies, NOT accessible from both
privilege levels.

### 6.3 CEA Address Randomization

**File**: `cpu_entry_area.c:28-57`

When KASLR is enabled, cpu_entry_area offsets are randomized per-CPU:
```c
cea = get_random_u32_below(max_cea);  // cpu_entry_area.c:46
```

This means the virtual address of the PEBS buffer is randomized.

---

## 7. MSR Configuration Chain

| MSR | Address | Purpose | Write Location |
|-----|---------|---------|----------------|
| `MSR_IA32_DS_AREA` | 0x600 | Points to `debug_store` struct | `ds.c:780` |
| `MSR_IA32_PEBS_ENABLE` | 0x3F1 | Per-counter PEBS enable mask | `ds.c:1986` |
| `MSR_IA32_PEBS_BASE` | 0x3F4 | Arch PEBS buffer phys addr | `ds.c:1095` |
| `MSR_IA32_PEBS_INDEX` | 0x3F5 | Arch PEBS write position | Read: `ds.c:3236`, Write: `ds.c:3253` |
| `MSR_PEBS_DATA_CFG` | 0x3F2 | Adaptive PEBS group config | `ds.c:1932` |

MSR definitions: `arch/x86/include/asm/msr-index.h:319-341`

---

## 8. Context Switch Handling

**Function**: `intel_pmu_pebs_sched_task()` at `ds.c:1589-1595`

```c
void intel_pmu_pebs_sched_task(..., bool sched_in)
{
    struct cpu_hw_events *cpuc = this_cpu_ptr(&cpu_hw_events);
    if (!sched_in && pebs_needs_sched_cb(cpuc))
        intel_pmu_drain_pebs_buffer();
}
```

Called from `__perf_event_task_sched_out()` (`kernel/events/core.c:3944-3961`).

**IMPORTANT**: Drain only resets the index pointer. Buffer contents (physical
memory) are NOT zeroed. The `ds->pebs_index` is set back to `ds->pebs_buffer_base`
(or `MSR_IA32_PEBS_INDEX` write position is reset for arch PEBS).

---

## 9. Access Control Chain

```
perf_event_open() syscall
    |
    +-- security_perf_event_open(PERF_SECURITY_OPEN)    // core.c:13794
    |
    +-- if (!attr.exclude_kernel):                       // core.c:13798
    |       perf_allow_kernel()                          // core.c:14648
    |           |
    |           +-- sysctl_perf_event_paranoid > 1       // core.c:14651
    |           |   && !perfmon_capable()
    |           |       |
    |           |       +-- capable(CAP_PERFMON)          // capability.h:191
    |           |       +-- capable(CAP_SYS_ADMIN)        // capability.h:191
    |           |
    |           +-- security_perf_event_open(PERF_SECURITY_KERNEL)
    |
    +-- perf_check_permission()                          // core.c:13727
            |
            +-- perfmon_capable() OR ptrace_may_access()
```

**Paranoid levels** (`core.c:490-495`):
- `-1`: Allow everything for everyone
- `0`:  Disallow raw tracepoint for unpriv
- `1`:  Disallow CPU events for unpriv
- `2`:  Disallow kernel profiling for unpriv (DEFAULT)
- `3+`: Disallow all unpriv perf_event_open

---

## 10. Recent Security-Relevant Commits

1. **NULL event dereference in PEBS** (Dec 2025, commit `9415f749d3`)
   - `intel/core.c`: `handle_pmi_common()` could deref NULL `cpuc->events[]`
   - Cause: interrupt throttling clears events during PEBS processing

2. **OOB read in PEBS data on non-hybrid** (Oct 2025, commit `0ba6502ce1`)
   - `intel/ds.c`: KASAN detected global-out-of-bounds in `cmt_latency_data()`
   - Cause: non-hybrid platform accessing hybrid PMU structure

---

## 11. Key File Index

| File | Lines | Purpose |
|------|-------|---------|
| `arch/x86/events/intel/ds.c` | ~3450 | PEBS buffer mgmt, allocation, drain, sample setup |
| `arch/x86/events/intel/core.c` | ~6300 | PMI handler, PEBS overflow, event init |
| `arch/x86/include/asm/intel_ds.h` | 47 | DS/PEBS structures, buffer sizes |
| `arch/x86/include/asm/perf_event.h` | ~650 | PEBS record structs, arch PEBS defs |
| `arch/x86/events/perf_event.h` | ~1200 | Internal x86 perf structs, record types |
| `arch/x86/include/asm/cpu_entry_area.h` | 134 | cpu_entry_area layout |
| `arch/x86/mm/cpu_entry_area.c` | ~200 | cea_set_pte, PTE management |
| `arch/x86/mm/pti.c` | ~500 | KPTI page table cloning |
| `arch/x86/include/asm/pgtable_types.h` | ~600 | PAGE_KERNEL and PTE flag definitions |
| `arch/x86/include/asm/msr-index.h` | ~1200 | MSR address definitions |
| `kernel/events/core.c` | ~14700 | perf_event_open, access controls, paranoid |
| `kernel/events/ring_buffer.c` | ~900 | perf output ring buffer to userspace |
