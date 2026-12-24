//! `seccomp`: a program gives up system calls for good, for itself and for
//! what it starts. Filters in the form of `packet_filter` decide about each
//! call.

use super::packet_filter::{self, Step};
use super::{i386, IrqFrame};

/// The number of the filter that allows only `read`, `write`, `exit` and
/// `rt_sigreturn`. Zero stands for no filter.
pub const STRICT: u8 = u8::MAX;
const FILTERS: usize = 64;
/// The steps of all filters together.
const ROOM: usize = 1 << 15;
/// The longest filter that Linux accepts.
const MOST: usize = 4096;

// What a filter can answer, in the upper half, from the strongest answer on.
const KILL_PROCESS: u32 = 0x8000_0000;
const KILL_THREAD: u32 = 0;
const TRAP: u32 = 0x0003_0000;
const ERRNO: u32 = 0x0005_0000;
const TRACE: u32 = 0x7FF0_0000;
const LOG: u32 = 0x7FFC_0000;
const ALLOW: u32 = 0x7FFF_0000;
const ANSWER: u32 = 0xFFFF_0000;

#[cfg(any(test, target_os = "none"))]
const ENOMEM: i64 = -12;
#[cfg(any(test, target_os = "none"))]
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;

/// `AUDIT_ARCH_X86_64`.
pub const ARCHITECTURE: u32 = 0xC000_003E;
/// `AUDIT_ARCH_I386`.
pub const NARROW_ARCHITECTURE: u32 = 0x4000_0003;

/// What a filter reads: the number of the call, the architecture, the address
/// after the instruction and the arguments.
const DATA_BYTES: u32 = 64;
type Data = [u32; DATA_BYTES as usize / 4];

fn data_of(frame: &IrqFrame) -> Data {
    let mut data = [0; DATA_BYTES as usize / 4];
    let (architecture, [a, b, c, d, e, f]) = if i386::is_narrow(frame) {
        (NARROW_ARCHITECTURE, i386::arguments(frame))
    } else {
        (ARCHITECTURE, [frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9])
    };
    let wide = [frame.rip, a, b, c, d, e, f];
    let words = [frame.rax as u32, architecture].into_iter()
        .chain(wide.into_iter().flat_map(|value| [value as u32, (value >> 32) as u32]));
    for (place, word) in data.iter_mut().zip(words) {
        *place = word;
    }
    data
}

/// What happens to a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// The call is not made and returns this.
    Return(i64),
    /// `SIGSYS`, which tells the handler this number.
    Trap(u32),
    /// The process ends with this signal, or only its thread.
    End { signal: u32, alone: bool },
}

fn verdict(answer: u32) -> Verdict {
    const SIGSYS: u32 = 31;
    let detail = answer & !ANSWER;
    match answer & ANSWER {
        ALLOW | LOG => Verdict::Allow,
        // Nobody can trace a program.
        TRACE => Verdict::Return(ENOSYS),
        ERRNO => Verdict::Return(-i64::from(detail.min(4095))),
        TRAP => Verdict::Trap(detail),
        KILL_THREAD => Verdict::End { signal: SIGSYS, alone: true },
        _ => Verdict::End { signal: SIGSYS, alone: false },
    }
}

/// Whether the steps are valid and read only whole words of `Data`.
fn is_valid(steps: &[Step]) -> bool {
    packet_filter::is_valid(steps) && steps.iter().all(|step| match step.code & 7 {
        0 => match step.code {
            0x20 => step.value % 4 == 0 && step.value < DATA_BYTES,
            code => matches!(code, 0x00 | 0x60 | 0x80),
        },
        1 => matches!(step.code, 0x01 | 0x61 | 0x81),
        // Linux has no remainder here.
        4 => step.code & 0xF0 != 0x90,
        _ => true,
    })
}

#[derive(Clone, Copy)]
struct Filter {
    start: u16,
    /// Zero for a free entry.
    count: u16,
    /// The number of the filter that was there before and still counts.
    before: u8,
}

struct Filters {
    filters: [Filter; FILTERS],
    steps: [Step; ROOM],
}

impl Filters {
    const EMPTY: Self = Self {
        filters: [Filter { start: 0, count: 0, before: 0 }; FILTERS],
        steps: [Step { code: 0, yes: 0, no: 0, value: 0 }; ROOM],
    };

    fn filter(&self, number: u8) -> Option<&Filter> {
        self.filters.get(usize::from(number).checked_sub(1)?).filter(|filter| filter.count != 0)
    }

    /// The strongest answer of this filter and those before it. Of equal ones
    /// the newest counts.
    fn answer(&self, mut number: u8, data: &Data) -> u32 {
        let strength = |answer: u32| (answer & ANSWER) as i32;
        let mut strongest = ALLOW;
        while let Some(filter) = self.filter(number) {
            let start = usize::from(filter.start);
            let steps = self.steps.get(start..start + usize::from(filter.count)).unwrap_or(&[]);
            // Filters for messages expect the highest byte of a number first,
            // while these words have it last.
            let answer = packet_filter::run(steps, DATA_BYTES, |place| {
                Some((data.get(place as usize / 4)? >> (24 - place % 4 * 8)) as u8)
            });
            if strength(answer) < strength(strongest) {
                strongest = answer;
            }
            number = filter.before;
        }
        strongest
    }

    /// Whether `old` is this filter or one before it.
    #[cfg(any(test, target_os = "none"))]
    fn includes(&self, mut number: u8, old: u8) -> bool {
        while number != old {
            let Some(filter) = self.filter(number) else { return false };
            number = filter.before;
        }
        true
    }

    /// Free the filters that no thread uses any more. `in_use` tells whether
    /// some thread has a filter that includes this one.
    #[cfg(any(test, target_os = "none"))]
    fn clean(&mut self, in_use: impl Fn(&Self, u8) -> bool) {
        for number in 1..=FILTERS as u8 {
            if self.filter(number).is_some() && !in_use(self, number) {
                if let Some(filter) = self.filters.get_mut(usize::from(number) - 1) {
                    filter.count = 0;
                }
            }
        }
    }

    /// A place for this many steps.
    #[cfg(any(test, target_os = "none"))]
    fn place(&self, count: usize) -> Option<usize> {
        let used = || {
            self.filters.iter().filter(|filter| filter.count != 0)
                .map(|filter| (usize::from(filter.start), usize::from(filter.start) + usize::from(filter.count)))
        };
        core::iter::once(0).chain(used().map(|(_, end)| end)).find(|&start| {
            start + count <= ROOM && used().all(|(other, end)| start + count <= other || end <= start)
        })
    }

    /// Add a filter of `count` steps, which `copy` provides.
    #[cfg(any(test, target_os = "none"))]
    fn add(&mut self, before: u8, count: usize, copy: impl FnOnce(&mut [Step])) -> Result<u8, i64> {
        if !(1..=MOST).contains(&count) {
            return Err(EINVAL);
        }
        let start = self.place(count).ok_or(ENOMEM)?;
        let steps = self.steps.get_mut(start..start + count).ok_or(ENOMEM)?;
        copy(steps);
        if !is_valid(steps) {
            return Err(EINVAL);
        }
        let index = self.filters.iter().position(|filter| filter.count == 0).ok_or(ENOMEM)?;
        *self.filters.get_mut(index).ok_or(ENOMEM)? = Filter { start: start as u16, count: count as u16, before };
        Ok(index as u8 + 1)
    }
}

fn judge_with(filters: &Filters, number: u8, frame: &IrqFrame) -> Verdict {
    const SIGKILL: u32 = 9;
    match number {
        0 => Verdict::Allow,
        STRICT => match i386::wide_number(frame, frame.rax) {
            super::nr::READ | super::nr::WRITE | super::nr::EXIT | super::nr::RT_SIGRETURN => Verdict::Allow,
            _ => Verdict::End { signal: SIGKILL, alone: true },
        },
        number => verdict(filters.answer(number, &data_of(frame))),
    }
}

/// The `seccomp` call and the forms of it in `prctl`.
#[cfg(target_os = "none")]
pub mod kernel {
    use super::*;
    use crate::process::kernel as process;
    use crate::syscall::{credentials, plan_query::kernel_user_range_readable};

    const EACCES: i64 = -13;
    const EFAULT: i64 = -14;
    const ESRCH: i64 = -3;
    const EOPNOTSUPP: i64 = -95;

    static mut STATE: Filters = Filters::EMPTY;

    fn filters() -> &'static mut Filters {
        // SAFETY: system calls run one at a time. No caller holds this
        // reference while it calls something that takes another one.
        unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
    }

    /// Whether the call in this frame may be made under this filter.
    pub fn judge(number: u8, frame: &IrqFrame) -> Verdict {
        judge_with(filters(), number, frame)
    }

    /// `PR_GET_SECCOMP`: the mode of the running thread.
    pub fn mode() -> i64 {
        match process::running().filter {
            0 => 0,
            STRICT => 1,
            _ => 2,
        }
    }

    pub fn set_strict() -> i64 {
        match process::running().filter {
            0 | STRICT => {
                process::set_filter(STRICT);
                0
            }
            _ => EINVAL,
        }
    }

    /// Put this filter before those of the running thread.
    pub fn set_filter(flags: u64, program: u64) -> i64 {
        add_filter(flags, program).unwrap_or_else(|error| error)
    }

    fn add_filter(flags: u64, program: u64) -> Result<i64, i64> {
        const ALL_THREADS: u64 = 1;
        /// Write to a log, or do without a protection of the processor.
        const HINTS: u64 = 2 | 4;
        const ALL_OR_ERROR: u64 = 16;
        const CAP_SYS_ADMIN: u32 = 21;
        if flags & !(ALL_THREADS | HINTS | ALL_OR_ERROR) != 0 {
            return Err(EINVAL);
        }
        if kernel_user_range_readable(program, 16) == 0 {
            return Err(EFAULT);
        }
        // SAFETY: just checked; user memory may be unaligned.
        let [count, address] = unsafe { (program as *const [u64; 2]).read_unaligned() };
        let count = usize::from(count as u16);
        if !(1..=MOST).contains(&count) {
            return Err(EINVAL);
        }
        let own = process::running();
        if !own.no_new_privs && credentials::own_effective_capabilities() & (1 << CAP_SYS_ADMIN) == 0 {
            return Err(EACCES);
        }
        let bytes = count * core::mem::size_of::<Step>();
        if kernel_user_range_readable(address, bytes as u64) == 0 {
            return Err(EFAULT);
        }
        if own.filter == STRICT {
            return Err(EINVAL);
        }
        let filters = filters();
        if flags & ALL_THREADS != 0 {
            // The others must not lose a filter that this thread does not have.
            let other = process::find_other_thread(|other| {
                other.filter == STRICT || !filters.includes(own.filter, other.filter)
            });
            if let Some(other) = other {
                return if flags & ALL_OR_ERROR != 0 { Err(ESRCH) } else { Ok(i64::from(other)) };
            }
        }
        filters.clean(|filters, number| process::any_filter(|own| own != STRICT && filters.includes(own, number)));
        let number = filters.add(own.filter, count, |steps| {
            // SAFETY: the source was checked, and the place has the same size.
            // Every combination of bits is a step.
            unsafe { core::ptr::copy_nonoverlapping(address as *const u8, steps.as_mut_ptr().cast(), bytes) };
        })?;
        process::set_filter(number);
        if flags & ALL_THREADS != 0 {
            process::share_filter();
        }
        Ok(0)
    }

    pub fn seccomp(operation: u32, flags: u64, argument: u64) -> i64 {
        let flags = flags & 0xFFFF_FFFF;
        match operation {
            0 if flags == 0 && argument == 0 => set_strict(),
            1 => set_filter(flags, argument),
            // Whether an answer is known.
            2 if flags == 0 => {
                if kernel_user_range_readable(argument, 4) == 0 {
                    return EFAULT;
                }
                // SAFETY: just checked; user memory may be unaligned.
                match unsafe { (argument as *const u32).read_unaligned() } {
                    KILL_PROCESS | KILL_THREAD | TRAP | ERRNO | TRACE | LOG | ALLOW => 0,
                    _ => EOPNOTSUPP,
                }
            }
            _ => EINVAL,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    const fn step(code: u16, yes: u8, no: u8, value: u32) -> Step {
        Step { code, yes, no, value }
    }

    /// Give this answer for one call and allow the others.
    fn only(call: u32, answer: u32) -> [Step; 4] {
        [step(0x20, 0, 0, 0), step(0x15, 0, 1, call), step(6, 0, 0, answer), step(6, 0, 0, ALLOW)]
    }

    fn add(filters: &mut Filters, before: u8, steps: &[Step]) -> Result<u8, i64> {
        filters.add(before, steps.len(), |place| place.copy_from_slice(steps))
    }

    fn call(number: u64) -> IrqFrame {
        IrqFrame { rax: number, ..IrqFrame::default() }
    }

    #[test]
    fn filters_see_the_call_as_on_linux() {
        let frame = IrqFrame {
            rax: 257, rip: 0x1234_5678_9ABC, rdi: 1 << 32 | 2, rsi: 3, rdx: 4, r10: 5, r8: 6, r9: 7 << 32,
            ..IrqFrame::default()
        };
        let expected = [
            257, ARCHITECTURE, 0x5678_9ABC, 0x1234, 2, 1, 3, 0, 4, 0, 5, 0, 6, 0, 0, 7,
        ];
        let mut filters = Box::new(Filters::EMPTY);
        for (place, value) in expected.into_iter().enumerate() {
            let equal = [
                step(0x20, 0, 0, place as u32 * 4), step(0x15, 0, 1, value), step(6, 0, 0, ALLOW), step(6, 0, 0, TRAP),
            ];
            filters.clean(|_, _| false);
            let number = add(&mut filters, 0, &equal).unwrap();
            assert_eq!(judge_with(&filters, number, &frame), Verdict::Allow, "word {place}");
        }
    }

    #[test]
    fn a_filter_knows_calls_of_32_bit_programs() {
        let frame = IrqFrame {
            rax: 4, rbx: 1 << 32 | 1, rcx: 2, rdx: 3, rsi: 4, rdi: 5, rbp: 6, rip: 7, cs: 0x23, ..IrqFrame::default()
        };
        assert_eq!(data_of(&frame), [4, NARROW_ARCHITECTURE, 7, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0]);
        let filters = Box::new(Filters::EMPTY);
        assert_eq!(judge_with(&filters, STRICT, &frame), Verdict::Allow);
        assert_ne!(judge_with(&filters, STRICT, &IrqFrame { rax: 0, ..frame }), Verdict::Allow);
    }

    #[test]
    fn the_strongest_answer_counts() {
        let mut filters = Box::new(Filters::EMPTY);
        let first = add(&mut filters, 0, &only(1, ERRNO | 13)).unwrap();
        let second = add(&mut filters, first, &only(1, ERRNO | 1)).unwrap();
        let third = add(&mut filters, second, &only(2, TRAP | 9)).unwrap();
        let judge = |number, frame: &IrqFrame| judge_with(&filters, number, frame);
        assert_eq!(judge(0, &call(1)), Verdict::Allow);
        assert_eq!(judge(first, &call(1)), Verdict::Return(-13));
        assert_eq!(judge(third, &call(1)), Verdict::Return(-1));
        assert_eq!(judge(third, &call(2)), Verdict::Trap(9));
        assert_eq!(judge(second, &call(2)), Verdict::Allow);
        let fourth = add(&mut filters, third, &only(1, KILL_THREAD)).unwrap();
        let fifth = add(&mut filters, fourth, &only(1, KILL_PROCESS)).unwrap();
        assert_eq!(judge_with(&filters, fourth, &call(1)), Verdict::End { signal: 31, alone: true });
        assert_eq!(judge_with(&filters, fifth, &call(1)), Verdict::End { signal: 31, alone: false });
        assert_eq!(judge_with(&filters, STRICT, &call(super::super::nr::WRITE)), Verdict::Allow);
        assert_eq!(judge_with(&filters, STRICT, &call(2)), Verdict::End { signal: 9, alone: true });
        assert_eq!(verdict(TRACE), Verdict::Return(ENOSYS));
        assert_eq!(verdict(ERRNO | 0xFFFF), Verdict::Return(-4095));
        // Whatever Linux does not know ends the process.
        assert_eq!(verdict(0x1234_0000), Verdict::End { signal: 31, alone: false });
    }

    #[test]
    fn filters_that_read_something_else_are_refused() {
        let end = step(6, 0, 0, ALLOW);
        for bad in [
            step(0x20, 0, 0, 64), step(0x20, 0, 0, 2), step(0x30, 0, 0, 0), step(0x40, 0, 0, 0),
            step(0xB1, 0, 0, 0), step(0x94, 0, 0, 3),
        ] {
            assert!(!is_valid(&[bad, end]), "{bad:?}");
        }
        for good in [step(0x20, 0, 0, 60), step(0x80, 0, 0, 0), step(0x81, 0, 0, 0), step(0x44, 0, 0, 3)] {
            assert!(is_valid(&[good, end]), "{good:?}");
        }
    }

    #[test]
    fn room_is_used_again_once_nobody_needs_a_filter() {
        let mut filters = Box::new(Filters::EMPTY);
        let long = |filters: &mut Filters, before| {
            filters.add(before, MOST, |steps| steps.fill(step(6, 0, 0, ALLOW)))
        };
        let mut newest = 0;
        for _ in 0..ROOM / MOST {
            newest = long(&mut filters, newest).unwrap();
        }
        assert_eq!(long(&mut filters, newest), Err(ENOMEM));
        // The third still includes the two before it.
        filters.clean(|filters, number| filters.includes(3, number));
        assert!(filters.includes(3, 1) && filters.includes(3, 0) && !filters.includes(3, 4));
        assert_eq!(add(&mut filters, 3, &only(1, TRAP)), Ok(4));
        assert_eq!(judge_with(&filters, 4, &call(1)), Verdict::Trap(0));
        for _ in 0..ROOM / MOST - 4 {
            assert!(long(&mut filters, 0).is_ok());
        }
        assert_eq!(long(&mut filters, 0), Err(ENOMEM));
        assert_eq!(filters.add(0, MOST + 1, |_| {}), Err(EINVAL));
    }
}
