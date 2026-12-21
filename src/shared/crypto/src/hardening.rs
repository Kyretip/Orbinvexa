//! Process memory hardening against core-dump secret leakage.
//!
//! - On Unix: sets `RLIMIT_CORE = 0` so crashes never dump heap/key material to disk.
//! - On Linux: additionally invokes `prctl(PR_SET_DUMPABLE, 0)` to block `ptrace`/core attachment.
//! - On Windows: clean no-op.

/// Applies OS-level core-dump / memory-inspection hardening for the current process.
///
/// Safe to call once at startup in `orbinvexa-hub`, `orbinvexa`, and `orbinvexa-node`.
pub fn harden_process_memory() {
    #[cfg(unix)]
    {
        let zero_limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `zero_limit` is a valid stack-allocated `libc::rlimit` struct for `RLIMIT_CORE`.
        unsafe {
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero_limit);
        }
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `PR_SET_DUMPABLE` takes a single integer argument (`0` = non-dumpable).
        unsafe {
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }
}
