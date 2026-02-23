# Linux 7.0-rc1: Privilege Denial-of-Service Attack Vector Analysis

**Author**: Security Research (Automated Analysis)
**Kernel Version**: 7.0-rc1 (commit 6de23f81a5)
**Date**: 2026-02-23
**Scope**: Privilege denial-of-service -- preventing legitimate privileged
operations from succeeding via unprivileged user actions.

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Attack Vector Taxonomy](#attack-vector-taxonomy)
3. [Deep Dive 1: SIGPENDING Cross-Namespace Exhaustion](#deep-dive-1-sigpending-cross-namespace-exhaustion)
4. [Deep Dive 2: NPROC Deferred Check and Fork TOCTOU](#deep-dive-2-nproc-deferred-check-and-fork-toctou)
5. [Suggested Mitigations](#suggested-mitigations)

---

## Executive Summary

This analysis identifies 15+ privilege denial-of-service attack vectors in
the Linux 7.0-rc1 kernel, organized into five categories. Two vectors were
selected for deep analysis based on exploitability and impact:

1. **SIGPENDING Cross-Namespace Exhaustion**: Processes in a child user
   namespace can exhaust the parent namespace's per-UID signal queue budget,
   silently preventing RT signal delivery to legitimate parent-namespace
   processes (POSIX timers, service managers, AIO).

2. **NPROC Deferred Check + Fork TOCTOU**: The NPROC limit enforcement has
   two compounding weaknesses: a TOCTOU race in the fork path that allows
   exceeding the limit, and a deliberate deferral of setuid failure to
   execve that leaves privileged daemons in a broken intermediate state.

Both vulnerabilities are exploitable by unprivileged users under normal
kernel configurations and can disrupt critical system services.

---

## Attack Vector Taxonomy

### Category A: Hierarchical ucounts Resource Exhaustion

The kernel tracks per-UID resource consumption through `struct ucounts`
(include/linux/user_namespace.h:119). These counters propagate up the user
namespace hierarchy via `inc_rlimit_get_ucounts()` (kernel/ucount.c:295),
meaning child namespace resource usage counts against the parent. This
creates cross-namespace resource contention.

| ID | Vector | Risk | Key Code |
|----|--------|------|----------|
| A1 | SIGPENDING cross-namespace exhaustion | HIGH | kernel/signal.c:402, kernel/ucount.c:295 |
| A2 | NPROC cross-namespace exhaustion | HIGH | kernel/fork.c:2089, kernel/cred.c:319 |
| A3 | MEMLOCK cross-namespace exhaustion via SHM | MED-HIGH | mm/mlock.c:793-817 |
| A4 | MSGQUEUE cross-namespace exhaustion | MEDIUM | ipc/mqueue.c |

**How it works**: When a user creates a child user namespace (via
`unshare(CLONE_NEWUSER)`), the child inherits rlimit_max values from the
creator (kernel/user_namespace.c:142-145). Resource counters in the child
namespace are propagated up to the parent via the `iter->ns->ucounts` chain
in `inc_rlimit_get_ucounts()`. The parent-level counter tracks the SUM of
all resource usage by that UID across all namespaces.

### Category B: Credential Transition Weaknesses

| ID | Vector | Risk | Key Code |
|----|--------|------|----------|
| B1 | Deferred NPROC check in setuid+exec | HIGH | kernel/sys.c:536, fs/exec.c:1791 |
| B2 | NPROC TOCTOU in fork | HIGH | kernel/cred.c:319, kernel/fork.c:2089 |
| B3 | io_uring SQPOLL stale credential caching | MEDIUM | io_uring/sqpoll.c:221-239,475 |

**How it works**: The credential transition path (setuid/setgid) deliberately
does not fail when NPROC is exceeded (kernel/sys.c:536-553), deferring the
check to execve() (fs/exec.c:1791-1793). This is a backwards-compatibility
decision documented in comments. In the fork path, `inc_rlimit_ucounts()`
(kernel/cred.c:319) and `is_rlimit_overlimit()` (kernel/fork.c:2089) are
separate operations, creating a TOCTOU window acknowledged in comments at
kernel/fork.c:2096-2099.

### Category C: Per-UID Resource Quota Exhaustion

| ID | Vector | Risk | Key Code |
|----|--------|------|----------|
| C1 | Key quota exhaustion (200 keys/user) | MEDIUM | security/keys/key.c:26-28 |
| C2 | Inotify/fanotify watch exhaustion | MEDIUM | kernel/ucount.c (UCOUNT entries) |
| C3 | System-wide IPC limit exhaustion | LOW-MED | ipc/ |

**How it works**: The key management subsystem enforces per-UID quotas
(`key_quota_maxkeys = 200`, `key_quota_maxbytes = 20000` for non-root).
These quotas are shared across all processes of a given UID, including
across container boundaries. An attacker can exhaust the quota to prevent
legitimate services from creating cryptographic keys needed for
authentication or encryption (security/keys/internal.h:77-82).

### Category D: Signal and Scheduling DoS

| ID | Vector | Risk | Key Code |
|----|--------|------|----------|
| D1 | Futex PI priority inversion | MEDIUM | kernel/futex/pi.c |
| D2 | Futex hash table contention | LOW-MED | kernel/futex/core.c |
| D3 | SIGCONT session-level abuse | LOW | kernel/signal.c:817-825 |

**How it works**: PI (priority inheritance) futexes allow an unprivileged
task to hold a lock that a high-priority task waits on. If the unprivileged
task never releases the lock, the high-priority task is blocked indefinitely
(kernel/futex/pi.c:46-67). For SIGCONT, `check_kill_permission()` has a
special exception allowing SIGCONT to any process in the same session
regardless of UID (kernel/signal.c:817-825).

### Category E: BPF and io_uring Resource Exhaustion

| ID | Vector | Risk | Key Code |
|----|--------|------|----------|
| E1 | BPF map memory exhaustion | MEDIUM | kernel/bpf/ |
| E2 | io_uring registered buffer pinning | MEDIUM | io_uring/rsrc.c |

**How it works**: BPF maps and io_uring registered buffers consume memory
charged against RLIMIT_MEMLOCK. This limit is shared per-UID (same as A3).
Where unprivileged BPF is enabled (`sysctl_unprivileged_bpf_disabled = 0`),
a user can allocate BPF maps to exhaust the memlock budget.

---

## Deep Dive 1: SIGPENDING Cross-Namespace Exhaustion

### Overview

The hierarchical ucounts accounting for RLIMIT_SIGPENDING allows processes
inside a child user namespace to consume the signal queue budget of the
**same user's** processes in the parent namespace. RT signals (which are
individually queued, unlike standard signals) can be used to rapidly exhaust
the budget. Once exhausted, legitimate parent-namespace processes silently
lose the ability to receive queued signals.

### Affected Code Paths

#### 1. Signal Queuing Entry Point

File: `kernel/signal.c:1042-1087`

```c
static int __send_signal_locked(int sig, struct kernel_siginfo *info,
                                struct task_struct *t, enum pid_type type, bool force)
{
    // ...
    if (sig < SIGRTMIN)
        override_rlimit = (is_si_special(info) || info->si_code >= 0);
    else
        override_rlimit = 0;  // RT signals: NEVER override limits

    q = sigqueue_alloc(sig, t, GFP_ATOMIC, override_rlimit);
    // If q is NULL, signal info is lost (only signal bit is set)
```

**Key observation**: RT signals (>= SIGRTMIN) always have `override_rlimit = 0`,
meaning they are ALWAYS subject to the SIGPENDING resource limit. Standard
signals have `override_rlimit` set for kernel-generated signals, partially
bypassing limits.

#### 2. Resource Charging

File: `kernel/signal.c:402-427`

```c
static struct ucounts *sig_get_ucounts(struct task_struct *t, int sig,
                                       int override_rlimit)
{
    rcu_read_lock();
    ucounts = task_ucounts(t);  // Uses TARGET's ucounts, not sender's
    sigpending = inc_rlimit_get_ucounts(ucounts, UCOUNT_RLIMIT_SIGPENDING,
                                        override_rlimit);
    rcu_read_unlock();
    if (!sigpending)
        return NULL;

    if (unlikely(!override_rlimit && sigpending > task_rlimit(t, RLIMIT_SIGPENDING))) {
        dec_rlimit_put_ucounts(ucounts, UCOUNT_RLIMIT_SIGPENDING);
        print_dropped_signal(sig);  // Only kernel log, no userspace error
        return NULL;
    }
    // ...
}
```

**Key observation**: Signals are charged to the TARGET's ucounts, not the
sender's. This is correct for preventing a process from being overwhelmed by
signals, but it also means the sender can consume the target's (and by
extension, the target's UID's) signal budget.

#### 3. Hierarchical Counter Propagation

File: `kernel/ucount.c:295-326`

```c
long inc_rlimit_get_ucounts(struct ucounts *ucounts, enum rlimit_type type,
                            bool override_rlimit)
{
    struct ucounts *iter;
    long max = LONG_MAX;

    for (iter = ucounts; iter; iter = iter->ns->ucounts) {
        long new = atomic_long_add_return(1, &iter->rlimit[type]);
        if (new < 0 || new > max)
            goto dec_unwind;
        // ...
        if (!override_rlimit)
            max = get_userns_rlimit_max(iter->ns, type);
        // ...
    }
    return ret;
}
```

**Key observation**: The loop walks UP the namespace hierarchy via
`iter->ns->ucounts`. At each level, the rlimit counter is atomically
incremented. The counter at the parent level reflects the TOTAL usage across
all child namespaces plus direct usage at that level.

#### 4. Limit Inheritance at Namespace Creation

File: `kernel/user_namespace.c:142-145`

```c
set_userns_rlimit_max(ns, UCOUNT_RLIMIT_NPROC, enforced_nproc_rlimit());
set_userns_rlimit_max(ns, UCOUNT_RLIMIT_MSGQUEUE, rlimit(RLIMIT_MSGQUEUE));
set_userns_rlimit_max(ns, UCOUNT_RLIMIT_SIGPENDING, rlimit(RLIMIT_SIGPENDING));
set_userns_rlimit_max(ns, UCOUNT_RLIMIT_MEMLOCK, rlimit(RLIMIT_MEMLOCK));
```

The child namespace inherits the creator's current rlimit values as its
`rlimit_max`. This max is used by `inc_rlimit_get_ucounts()` to limit how
much the child can contribute to the parent's counter.

### Exploitation Mechanism

**Preconditions**:
- Attacker runs as unprivileged user (e.g., UID 1000)
- `CONFIG_USER_NS=y` (default on most distributions)
- `kernel.unprivileged_userns_clone = 1` (default on many distros)

**Attack steps**:

```
Step 1: Create user namespace
  unshare(CLONE_NEWUSER)
  // Attacker is now root (UID 0) inside child namespace
  // Mapped to UID 1000 in parent namespace
  // Child ns inherits RLIMIT_SIGPENDING (e.g., 4096)

Step 2: Fork multiple processes inside the namespace
  for (int i = 0; i < 50; i++) fork();
  // 50 processes inside child namespace

Step 3: Each process sends RT signals to others via sigqueue()
  // Using SIGRTMIN through SIGRTMAX (32 distinct RT signals)
  // Each process can have up to 32 distinct pending RT signals
  // 50 processes * ~32 RT signals = ~1600 pending signals
  // Repeat with more processes to reach the limit

Step 4: Signal budget exhaustion
  // Each signal increments:
  //   child_ucounts->rlimit[SIGPENDING] (child namespace counter)
  //   parent_ucounts->rlimit[SIGPENDING] (parent namespace counter for UID 1000)
  // When parent counter reaches ~4096, ALL new signals for UID 1000 fail
```

**Effect on parent namespace**:

```
Step 5: Legitimate process as UID 1000 in parent namespace
  timer_create(CLOCK_REALTIME, &sev, &timerid);
  // sev.sigev_notify = SIGEV_SIGNAL;
  // sev.sigev_signo = SIGRTMIN+1;
  timer_settime(timerid, ...);
  // Timer fires, kernel tries to send SIGRTMIN+1
  // sig_get_ucounts() → inc_rlimit_get_ucounts() → counter > limit
  // Signal SILENTLY DROPPED
  // print_dropped_signal() writes to kernel log only
  // Application never receives timer notification
```

### Impact Assessment

| Affected Subsystem | Impact |
|---|---|
| POSIX Timers (SIGEV_SIGNAL) | Timer notifications silently lost |
| POSIX AIO (aio_sigevent) | I/O completion notifications lost |
| mq_notify() | Message queue notifications lost |
| Application RT signals | Inter-process coordination broken |
| systemd user services | Service management signals dropped |

**Severity**: HIGH -- Signal drops are silent (no error returned to sender
in many paths), applications have no indication that notifications were lost,
and the attack is sustainable as long as the attacker maintains pending signals.

---

## Deep Dive 2: NPROC Deferred Check and Fork TOCTOU

### Overview

The NPROC limit enforcement has two compounding weaknesses that together
allow an attacker to (a) exceed the process limit via concurrent forks, and
(b) cause privileged daemons doing setuid+exec to fail at the exec stage,
leaving them in a broken intermediate state with changed credentials but no
executed program.

### Bug 2a: Fork TOCTOU

#### Affected Code

File: `kernel/cred.c:263-320`

```c
int copy_creds(struct task_struct *p, u64 clone_flags)
{
    // ...
    new = prepare_creds();
    // ...
    p->cred = p->real_cred = get_cred(new);
    inc_rlimit_ucounts(task_ucounts(p), UCOUNT_RLIMIT_NPROC, 1);
    //  ^^^ Return value NOT checked
    //  Counter is incremented regardless of whether it exceeds the limit
    // ...
}
```

File: `kernel/fork.c:2084-2103`

```c
copy_process()
{
    // ...
    retval = copy_creds(p, clone_flags);  // Increments NPROC counter
    if (retval < 0)
        goto bad_fork_free;

    retval = -EAGAIN;
    if (is_rlimit_overlimit(task_ucounts(p), UCOUNT_RLIMIT_NPROC,
                            rlimit(RLIMIT_NPROC))) {
        //  ^^^ SEPARATE check, not atomic with the increment above
        if (p->real_cred->user != INIT_USER &&
            !capable(CAP_SYS_RESOURCE) && !capable(CAP_SYS_ADMIN))
            goto bad_fork_cleanup_count;
    }
    current->flags &= ~PF_NPROC_EXCEEDED;

    /*
     * If multiple threads are within copy_process(), then this check
     * triggers too late. This doesn't hurt, the check is only there
     * to stop root fork bombs.
     */
```

**The race**: Between `inc_rlimit_ucounts()` (in `copy_creds`) and
`is_rlimit_overlimit()` (in `copy_process`), other threads can also
increment the counter. With N concurrent forks, the counter can reach
LIMIT + N before any individual fork sees the overlimit condition.

File: `kernel/ucount.c:247-262` (`inc_rlimit_ucounts`)

```c
long inc_rlimit_ucounts(struct ucounts *ucounts, enum rlimit_type type, long v)
{
    struct ucounts *iter;
    long max = LONG_MAX;
    long ret = 0;

    for (iter = ucounts; iter; iter = iter->ns->ucounts) {
        long new = atomic_long_add_return(v, &iter->rlimit[type]);
        if (new < 0 || new > max)
            ret = LONG_MAX;
        //  ^^^ Returns LONG_MAX on overflow, but does NOT undo the increment
        //  The counter stays incremented even when over limit
        // ...
    }
    return ret;
}
```

**Key observation**: `inc_rlimit_ucounts()` increments the counter even when
it exceeds the limit. It returns `LONG_MAX` to signal overflow, but the
caller in `copy_creds()` ignores the return value. The actual limit check
happens later in `is_rlimit_overlimit()`, which is a separate function call
subject to TOCTOU races.

### Bug 2b: Deferred setuid NPROC Check

#### Affected Code

File: `kernel/sys.c:536-553`

```c
static void flag_nproc_exceeded(struct cred *new)
{
    if (new->ucounts == current_ucounts())
        return;

    /*
     * We don't fail in case of NPROC limit excess here because too many
     * poorly written programs don't check set*uid() return code, assuming
     * it never fails if called by root.  We may still enforce NPROC limit
     * for programs doing set*uid()+execve() by harmlessly deferring the
     * failure to the execve() stage.
     */
    if (is_rlimit_overlimit(new->ucounts, UCOUNT_RLIMIT_NPROC,
                            rlimit(RLIMIT_NPROC)) &&
            new->user != INIT_USER)
        current->flags |= PF_NPROC_EXCEEDED;
    else
        current->flags &= ~PF_NPROC_EXCEEDED;
}
```

File: `fs/exec.c:1791-1797`

```c
    if ((current->flags & PF_NPROC_EXCEEDED) &&
        is_rlimit_overlimit(current_ucounts(), UCOUNT_RLIMIT_NPROC,
                            rlimit(RLIMIT_NPROC)))
        return -EAGAIN;

    /* We're below the limit (still or again), so we don't want to make
     * further execve() calls fail. */
    current->flags &= ~PF_NPROC_EXCEEDED;
```

**The design weakness**: `set*uid()` (setuid, setreuid, setresuid) all call
`flag_nproc_exceeded()` which sets a flag but does NOT fail the syscall.
The actual failure happens later at `execve()` time. This creates a window
where the process has changed its UID but cannot exec -- a broken state.

### Combined Exploitation

**Attack sequence**:

```
Attacker Goal: Prevent UID 1000 from logging in via SSH

1. Attacker has access as UID 1000 (or any co-tenant of that UID)

2. Fork storm to exhaust NPROC:
   for i in $(seq 1 4100); do
     sleep 9999 &
   done
   # With RLIMIT_NPROC = 4096 and the TOCTOU race,
   # actual count can reach 4096 + num_concurrent_forks

3. Victim tries to SSH in as user 1000:
   sshd (running as root):
     fork()                    → succeeds (root bypasses NPROC)
     child process:
       setuid(1000)            → SUCCEEDS (deferred check)
       flag_nproc_exceeded()   → sets PF_NPROC_EXCEEDED
       commit_creds()          → credential change committed
       execve("/bin/bash")     → FAILS with -EAGAIN
                                  (PF_NPROC_EXCEEDED is set AND
                                   is_rlimit_overlimit returns true)

4. Result: sshd child has UID 1000 credentials but failed to exec
   The SSH login fails. The child process likely exits, but the
   login attempt is denied.

5. The attack persists as long as the fork bomb maintains enough
   processes to keep the NPROC counter over the limit.
```

### Impact Assessment

| Service | Effect |
|---------|--------|
| SSH (sshd) | Login fails at exec stage after setuid succeeds |
| cron | Job execution fails for the targeted UID |
| su/sudo | Command execution fails after privilege transition |
| Container runtimes | Process start fails inside container |
| systemd user services | Service startup fails |

**Severity**: HIGH -- The attack is easy to mount (simple fork bomb), the
TOCTOU race is acknowledged in kernel comments as a known limitation, and
the deferred NPROC check is a deliberate design decision that creates an
exploitable gap between setuid and exec.

### The PF_NPROC_EXCEEDED Persistence Issue

The `PF_NPROC_EXCEEDED` flag is only cleared in two places:
1. `kernel/fork.c:2094` -- after successful NPROC check in fork
2. `fs/exec.c:1797` -- after successful NPROC check in execve

If a process has `PF_NPROC_EXCEEDED` set and attempts `execve()` while
the limit is still exceeded, the exec fails. The flag remains set. Even
if the NPROC count later drops below the limit, the flag prevents exec
until a NEW check at exec time confirms the count is below the limit
(exec.c:1792 re-checks `is_rlimit_overlimit`). This means the flag
functions correctly for re-checks, but the deferred nature of the check
means the setuid-to-exec window is the vulnerable period.

---

## Suggested Mitigations

### For SIGPENDING Cross-Namespace Exhaustion (A1)

1. **Per-namespace SIGPENDING isolation**: Enforce SIGPENDING limits
   independently at each namespace level rather than sharing the parent's
   counter. This would require separating the "own usage" counter from the
   "propagated usage" counter.

2. **Namespace-aware signal queuing priority**: When the parent-level
   counter is near the limit, prioritize signal delivery for parent-namespace
   processes over child-namespace processes.

3. **Sysctl for per-namespace SIGPENDING cap**: Add a sysctl like
   `kernel.userns_sigpending_max` that limits how much of the parent's
   SIGPENDING budget a single child namespace can consume.

### For NPROC Deferred Check + Fork TOCTOU (B1+B2)

1. **Atomic NPROC check in copy_creds**: Check the `inc_rlimit_ucounts()`
   return value in `copy_creds()` and fail early if the limit is exceeded,
   eliminating the TOCTOU between increment and check.

2. **Fail setuid on NPROC excess for root callers**: When `set*uid()` is
   called by a process with CAP_SETUID (not just root), fail with -EAGAIN
   if the target UID's NPROC is exceeded. This eliminates the deferred check
   gap. The backwards-compatibility concern (poorly written programs not
   checking setuid return) could be addressed with a sysctl toggle.

3. **Use try-and-check pattern**: Replace the increment-then-check with an
   atomic try_inc_rlimit_ucounts() that only increments if below the limit.

---

## References

- `include/linux/user_namespace.h:119-127` - struct ucounts definition
- `kernel/ucount.c:247-326` - ucounts rlimit accounting functions
- `kernel/signal.c:402-427` - sig_get_ucounts signal resource charging
- `kernel/signal.c:1042-1087` - __send_signal_locked signal queuing
- `kernel/user_namespace.c:83-175` - create_user_ns namespace creation
- `kernel/cred.c:263-320` - copy_creds fork credential handling
- `kernel/cred.c:368-439` - commit_creds credential installation
- `kernel/fork.c:2084-2103` - copy_process NPROC checking
- `kernel/sys.c:536-553` - flag_nproc_exceeded deferred check
- `fs/exec.c:1791-1797` - execve NPROC enforcement
- `security/keys/key.c:26-28` - key quota defaults
- `kernel/futex/pi.c` - PI futex implementation
- `io_uring/sqpoll.c:221-239,475` - SQPOLL credential handling
