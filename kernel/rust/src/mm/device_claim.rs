//! Claim the interrupt-controller and NVMe register pages for the kernel.
//!
//! First the inherited page tables, the processors and the list of claimed
//! device memory are recorded. Without all three, no device memory is used.
//! Nothing is mapped and no device register is touched here.

/// How claiming one range of device memory ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Claim {
    /// `mappable` tells whether the kernel may map it later.
    Claimed { mappable: bool },
    Unavailable,
    /// The page-table lock cannot be released, so start-up must stop.
    Fatal,
}

/// The steps of one claim. Each reports whether it succeeded.
trait Steps {
    /// Check that no page table maps the range, and take the lock.
    fn begin(&mut self) -> bool;
    fn claim(&mut self) -> bool;
    fn authorize(&mut self) -> bool;
    fn is_uncached(&mut self) -> bool;
    fn end(&mut self) -> bool;
}

fn claim(steps: &mut impl Steps) -> Claim {
    if !steps.begin() {
        return Claim::Unavailable;
    }
    let claimed = steps.claim();
    let mappable = claimed && steps.authorize() && steps.is_uncached();
    if !steps.end() {
        Claim::Fatal
    } else if claimed {
        Claim::Claimed { mappable }
    } else {
        Claim::Unavailable
    }
}

#[cfg(target_os = "none")]
mod kernel;
#[cfg(target_os = "none")]
pub(super) use kernel::kernel_device_registers_claim;

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Records each step, and fails the one that `fail` names.
    struct Fake {
        fail: &'static str,
        ran: Vec<&'static str>,
    }

    impl Fake {
        fn step(&mut self, name: &'static str) -> bool {
            self.ran.push(name);
            self.fail != name
        }
    }

    impl Steps for Fake {
        fn begin(&mut self) -> bool { self.step("begin") }
        fn claim(&mut self) -> bool { self.step("claim") }
        fn authorize(&mut self) -> bool { self.step("authorize") }
        fn is_uncached(&mut self) -> bool { self.step("uncached") }
        fn end(&mut self) -> bool { self.step("end") }
    }

    fn run(fail: &'static str) -> (Claim, Vec<&'static str>) {
        let mut fake = Fake { fail, ran: Vec::new() };
        (claim(&mut fake), fake.ran)
    }

    #[test]
    fn a_claim_is_checked_before_the_lock_is_released() {
        let (result, ran) = run("");
        assert_eq!(result, Claim::Claimed { mappable: true });
        assert_eq!(ran, ["begin", "claim", "authorize", "uncached", "end"]);
    }

    #[test]
    fn a_range_that_may_not_be_mapped_stays_claimed() {
        for step in ["authorize", "uncached"] {
            let (result, ran) = run(step);
            assert_eq!(result, Claim::Claimed { mappable: false });
            assert_eq!(ran.last(), Some(&"end"));
        }
    }

    #[test]
    fn a_failed_claim_releases_only_a_lock_that_it_took() {
        assert_eq!(run("begin"), (Claim::Unavailable, Vec::from(["begin"])));
        assert_eq!(run("claim"), (Claim::Unavailable, Vec::from(["begin", "claim", "end"])));
    }

    #[test]
    fn a_stuck_lock_is_fatal() {
        assert_eq!(run("end").0, Claim::Fatal);
    }
}
