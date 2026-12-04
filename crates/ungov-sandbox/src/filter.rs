//! The seccomp filter (seccompiler 0.5.0; DECISIONS.md, "seccompiler").
//!
//! Default action: allow. Matching calls fail with `EACCES`:
//! - `socket` and `socketpair` whose `domain` is not `AF_UNIX` (internet, netlink, packet, …);
//! - `io_uring_setup`, `io_uring_enter`, `io_uring_register`: io_uring can open sockets without
//!   passing through seccomp.
//!
//! seccompiler prefixes an architecture check that kills the process on any other ABI (for
//! example 32-bit calls through `int 0x80`), and sets `PR_SET_NO_NEW_PRIVS` before installing.
//! x86_64 has no `socketcall`; Fedora builds without the x32 ABI.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::Error;

const AF_UNIX: u64 = 1;

#[cfg(target_arch = "x86_64")]
mod nr {
    pub const SOCKET: i64 = 41;
    pub const SOCKETPAIR: i64 = 53;
    pub const IO_URING_SETUP: i64 = 425;
    pub const IO_URING_ENTER: i64 = 426;
    pub const IO_URING_REGISTER: i64 = 427;
}

#[cfg(target_arch = "aarch64")]
mod nr {
    pub const SOCKET: i64 = 198;
    pub const SOCKETPAIR: i64 = 199;
    pub const IO_URING_SETUP: i64 = 425;
    pub const IO_URING_ENTER: i64 = 426;
    pub const IO_URING_REGISTER: i64 = 427;
}

#[cfg(target_arch = "x86_64")]
const ARCH: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "aarch64")]
const ARCH: TargetArch = TargetArch::aarch64;

/// The compiled filter.
pub fn program() -> Result<BpfProgram, Error> {
    let err = |e: seccompiler::BackendError| Error::Filter(e.to_string());
    let not_unix = || -> Result<Vec<SeccompRule>, Error> {
        let cond = SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, AF_UNIX)
            .map_err(err)?;
        Ok(vec![SeccompRule::new(vec![cond]).map_err(err)?])
    };
    let rules: BTreeMap<i64, Vec<SeccompRule>> = [
        (nr::SOCKET, not_unix()?),
        (nr::SOCKETPAIR, not_unix()?),
        // An empty rule list matches every call.
        (nr::IO_URING_SETUP, vec![]),
        (nr::IO_URING_ENTER, vec![]),
        (nr::IO_URING_REGISTER, vec![]),
    ]
    .into_iter()
    .collect();
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(rustix::io::Errno::ACCESS.raw_os_error() as u32),
        ARCH,
    )
    .map_err(err)?;
    BpfProgram::try_from(filter).map_err(err)
}

/// Install the filter on every thread of the process. Inside the sandbox only: bubblewrap
/// needs netlink to set up the network namespace.
pub fn apply() -> Result<(), Error> {
    seccompiler::apply_filter_all_threads(&program()?).map_err(|e| Error::Filter(e.to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_filter_compiles() {
        let p = super::program().unwrap();
        // Architecture check, five syscalls, argument checks: small, far under BPF_MAXINSNS.
        assert!(p.len() > 10 && p.len() < 200, "{}", p.len());
    }
}
