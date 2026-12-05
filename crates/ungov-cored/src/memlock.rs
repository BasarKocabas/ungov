//! The locked-memory limit (owner, 2026-12-05). SQLCipher locks the pages of every open
//! database (`cipher_memory_security`), ours and MDK's per-identity MLS databases; with a few
//! groups that passes the default 8 MiB, and memory allocated past the limit is not locked, so
//! it may reach swap (still wiped on free). The units ask for [`WANT`]; `status.get` reports a
//! lower limit.

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// What the units and `deploy/limits.d/ungov.conf` (installed as `10-ungov.conf`) grant: 64 MiB.
pub const WANT: u64 = 64 << 20;

/// Raise the soft limit towards [`WANT`], as far as the hard limit allows (no privilege needed).
/// Call before entering the sandbox: the limit is inherited across its `exec`.
pub fn raise() -> std::io::Result<()> {
    let Rlimit { current, maximum } = getrlimit(Resource::Memlock);
    let target = maximum.map_or(WANT, |hard| hard.min(WANT));
    if current.is_some_and(|soft| soft < target) {
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(target),
                maximum,
            },
        )?;
    }
    Ok(())
}

/// The soft limit now, in bytes, if it is below [`WANT`].
pub fn low() -> Option<u64> {
    shortfall(getrlimit(Resource::Memlock).current)
}

/// `soft` (`None` = unlimited) if it is below [`WANT`].
fn shortfall(soft: Option<u64>) -> Option<u64> {
    soft.filter(|&s| s < WANT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortfall_is_reported_below_64_mib_only() {
        assert_eq!(shortfall(Some(8 << 20)), Some(8 << 20));
        assert_eq!(shortfall(Some(0)), Some(0));
        assert_eq!(shortfall(Some(WANT - 1)), Some(WANT - 1));
        assert_eq!(shortfall(Some(WANT)), None);
        assert_eq!(shortfall(Some(WANT + 1)), None);
        assert_eq!(shortfall(None), None);
    }

    #[test]
    fn raise_goes_up_to_the_hard_limit_and_never_down() {
        let before = getrlimit(Resource::Memlock);
        raise().unwrap();
        let after = getrlimit(Resource::Memlock);
        assert_eq!(
            after.maximum, before.maximum,
            "the hard limit is left alone"
        );
        let target = before.maximum.map_or(WANT, |h| h.min(WANT));
        match before.current {
            None => assert_eq!(after.current, None),
            Some(soft) => assert_eq!(after.current, Some(soft.max(target))),
        }
    }
}
