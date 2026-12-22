//! Map the claimed interrupt-controller and NVMe register pages into the new
//! kernel page tables, and bring the page-access registry up to date.
//!
//! One transaction maps one page. The alias guard holds the page-table lock
//! from `begin` to `end`. A failure before the page is committed is undone;
//! after that the records may disagree with the page tables, so it is fatal.

use crate::mm::plan::{PLAN_FLAG_MISSING, PLAN_FLAG_VALID};

/// The registry also lists the root and the retained data pages.
const OTHER_PAGES: u32 = 1 + DATA_PAGES;
const DATA_PAGES: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Mapped,
    /// Nothing changed, and start-up continues without the device.
    Unavailable,
    /// Start-up must stop with the lock held.
    Fatal,
}

/// The steps of one transaction. Each reports whether it succeeded.
trait Steps {
    fn begin(&mut self) -> bool;
    /// Plan the page and check that every record has room for it.
    fn plan(&mut self) -> bool;
    fn commit(&mut self) -> bool;
    fn refresh_registry(&mut self) -> bool;
    fn refresh_manifest(&mut self) -> bool;
    fn record(&mut self) -> bool;
    fn end(&mut self) -> bool;
}

fn map_page(steps: &mut impl Steps) -> Outcome {
    if !steps.begin() {
        return Outcome::Unavailable;
    }
    if !(steps.plan() && steps.commit()) {
        return if steps.end() { Outcome::Unavailable } else { Outcome::Fatal };
    }
    if steps.refresh_registry() && steps.refresh_manifest() && steps.record() && steps.end() {
        Outcome::Mapped
    } else {
        Outcome::Fatal
    }
}

/// The page tables that a plan must add, or `None` for an unusable plan.
fn missing_tables(plan_flags: u32, missing_level: u32) -> Option<u32> {
    if plan_flags == PLAN_FLAG_VALID {
        Some(0)
    } else if plan_flags == PLAN_FLAG_VALID | PLAN_FLAG_MISSING && missing_level > 1 {
        missing_level.checked_sub(1)
    } else {
        None
    }
}

/// How full the records are that every new page needs.
#[derive(Clone, Copy)]
struct Room {
    mappings: u32,
    mapping_capacity: u32,
    generation: u64,
    tables: u32,
    table_capacity: u32,
    registry_capacity: u32,
}

impl Room {
    fn fits(&self, new_tables: u32) -> bool {
        let Some(tables) = self.tables.checked_add(new_tables) else { return false };
        self.mappings < self.mapping_capacity
            && self.generation != u64::MAX
            && tables <= self.table_capacity
            && registry_rows(tables).is_some_and(|rows| rows <= self.registry_capacity)
    }
}

/// The registry's exact size when `tables` page tables were added.
fn registry_rows(tables: u32) -> Option<u32> {
    tables.checked_add(OTHER_PAGES)
}

#[cfg(target_os = "none")]
mod kernel;
#[cfg(target_os = "none")]
pub(super) use kernel::kernel_device_registers_map;

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Records each step, and fails the ones that `fail` names.
    struct Fake {
        fail: &'static [&'static str],
        ran: Vec<&'static str>,
    }

    impl Fake {
        fn step(&mut self, name: &'static str) -> bool {
            self.ran.push(name);
            !self.fail.contains(&name)
        }
    }

    impl Steps for Fake {
        fn begin(&mut self) -> bool { self.step("begin") }
        fn plan(&mut self) -> bool { self.step("plan") }
        fn commit(&mut self) -> bool { self.step("commit") }
        fn refresh_registry(&mut self) -> bool { self.step("registry") }
        fn refresh_manifest(&mut self) -> bool { self.step("manifest") }
        fn record(&mut self) -> bool { self.step("record") }
        fn end(&mut self) -> bool { self.step("end") }
    }

    fn run(fail: &'static [&'static str]) -> (Outcome, Vec<&'static str>) {
        let mut fake = Fake { fail, ran: Vec::new() };
        (map_page(&mut fake), fake.ran)
    }

    #[test]
    fn a_page_is_recorded_before_the_guard_ends() {
        let (outcome, ran) = run(&[]);
        assert_eq!(outcome, Outcome::Mapped);
        assert_eq!(ran, ["begin", "plan", "commit", "registry", "manifest", "record", "end"]);
    }

    #[test]
    fn failures_before_the_commit_are_undone() {
        assert_eq!(run(&["begin"]), (Outcome::Unavailable, Vec::from(["begin"])));
        assert_eq!(run(&["plan"]), (Outcome::Unavailable, Vec::from(["begin", "plan", "end"])));
        let undone = Vec::from(["begin", "plan", "commit", "end"]);
        assert_eq!(run(&["commit"]), (Outcome::Unavailable, undone));
        assert_eq!(run(&["plan", "end"]).0, Outcome::Fatal);
    }

    #[test]
    fn failures_after_the_commit_keep_the_guard() {
        for step in [&["registry"], &["manifest"], &["record"]] {
            let (outcome, ran) = run(step);
            assert_eq!(outcome, Outcome::Fatal);
            assert!(!ran.contains(&"end"));
        }
        assert_eq!(run(&["end"]).0, Outcome::Fatal);
    }

    #[test]
    fn only_complete_plans_are_usable() {
        assert_eq!(missing_tables(PLAN_FLAG_VALID, 9), Some(0));
        assert_eq!(missing_tables(PLAN_FLAG_VALID | PLAN_FLAG_MISSING, 3), Some(2));
        assert_eq!(missing_tables(PLAN_FLAG_VALID | PLAN_FLAG_MISSING, 1), None);
        assert_eq!(missing_tables(PLAN_FLAG_VALID | PLAN_FLAG_MISSING, 0), None);
        assert_eq!(missing_tables(PLAN_FLAG_MISSING, 3), None);
        assert_eq!(missing_tables(0, 3), None);
    }

    #[test]
    fn every_record_needs_room() {
        let room = Room {
            mappings: 1, mapping_capacity: 2, generation: 7,
            tables: 3, table_capacity: 5, registry_capacity: 10,
        };
        assert!(room.fits(2));
        assert!(!room.fits(3), "table journal");
        assert!(!room.fits(u32::MAX), "overflow");
        assert!(!Room { mappings: 2, ..room }.fits(0));
        assert!(!Room { generation: u64::MAX, ..room }.fits(0));
        assert!(!Room { registry_capacity: 9, ..room }.fits(2));
        assert_eq!(registry_rows(u32::MAX), None);
    }
}
