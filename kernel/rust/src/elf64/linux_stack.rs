//! `kernel_elf64_prepare_linux_stack(RDI=page plan, RSI=backing plan,
//! RDX=backing context, RCX=ELF64_EXEC_ARGS) -> EAX=ELF64_STACK_STATUS_*`:
//! build a Linux x86-64 process-entry stack in a materialized stack reserve.
//!
//! The layout follows Linux's `create_elf_tables`: a NULL word at the top,
//! then the `AT_EXECFN`, envp and argv strings below it; under a 16-byte
//! boundary the "x86_64" `AT_PLATFORM` string and the 16 `AT_RANDOM` bytes;
//! finally argc, argv[], NULL, envp[], NULL and 20 auxv pairs ending in
//! `AT_NULL` at a 16-byte-aligned RSP. At least one page of the stack must
//! stay free for the process.
//!
//! Strings are measured (at most 64 per list and 64 KiB in all) before any
//! write. With IF=0 and the global paging mutation lock held, the extent must
//! still be owned by `PAGE_OWNER_USER_IMAGE` with a matching page-access
//! generation, and it is written only through its verified direct-map alias;
//! user addresses are derived from its virtual base. On success the user RSP
//! and argv[0] address are published in `KERNEL_ELF64_INITIAL_STACK_RSP` and
//! `KERNEL_ELF64_INITIAL_STACK_ARGV0`; every failure publishes zeros.
//!
//! `execve` uses the same layout. For a 32-bit program the words have half the size.

use super::initial_stack::{
    StackPlatform, ACCESS_ALLOCATOR_GENERATION, ALLOCATOR_GENERATION, PAGE_OWNER_USER_IMAGE,
    STACK_STATUS_ALIAS, STACK_STATUS_BACKING, STACK_STATUS_INVALID, STACK_STATUS_LOCK, STACK_STATUS_OK,
    STACK_STATUS_PLAN, STACK_STATUS_STATE, STACK_STATUS_VERIFY,
};
use super::plan::{
    BackingContext, BackingPlan, PagePlan, BACKING_CONTEXT_VALID, BACKING_PLAN_FLAG_VALID,
    BACKING_SEGMENT_FLAG_VALID, PAGE_MAP_NX, PAGE_MAP_USER, PAGE_MAP_WRITE, PAGE_MASK,
    PAGE_PLAN_FLAG_VALID, PAGE_SIZE, PHDR32_SIZE, PHDR_SIZE,
};

pub const STACK_STATUS_CAPACITY: u32 = 8;
pub const PROCESS_STACK_PAGE_COUNT: u64 = 64;
pub const EXEC_MAX_STRINGS: u32 = 64;
/// argv and envp strings may use at most a quarter of the stack.
pub const EXEC_MAX_STRING_BYTES: u64 = PROCESS_STACK_PAGE_COUNT * PAGE_SIZE / 4;
pub const EXEC_AUXV_PAIRS: u64 = 20;
const PLATFORM: [u8; 7] = *b"x86_64\0";
const PLATFORM_32: [u8; 7] = *b"i686\0\0\0";
const CLOCK_TICKS: u64 = 100;

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_PLATFORM: u64 = 15;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_HWCAP2: u64 = 26;
const AT_EXECFN: u64 = 31;
const AT_SYSINFO_EHDR: u64 = 33;

/// `ELF64_EXEC_ARGS`. Strings are kernel pointers to NUL-terminated bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecArgs {
    pub stack_segment_index: u32,
    pub argc: u32,
    pub envc: u32,
    /// Whether it is a 32-bit program.
    pub is_narrow: u32,
    pub argv: u64,
    pub envp: u64,
    pub execfn: u64,
    pub entry: u64,
    pub phdr: u64,
    pub phnum: u64,
    pub interp_base: u64,
    pub hwcap: u64,
    /// Where the kernel's library is, or zero without it.
    pub vdso: u64,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub random: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<ExecArgs>() == 120);

impl ExecArgs {
    /// The size of a word of the program.
    fn word(&self) -> u64 {
        if self.is_narrow != 0 { 4 } else { 8 }
    }
}

/// The stack extent both plans agree on.
struct Extent {
    base: u64,
    top: u64,
    pages: u64,
    physical: u64,
}

fn check_extent(plan: &PagePlan, backing: &BackingPlan, index: u32) -> Result<Extent, u32> {
    if plan.flags != PAGE_PLAN_FLAG_VALID || backing.flags != BACKING_PLAN_FLAG_VALID
        || index >= plan.segment_count || index >= backing.segment_count
    {
        return Err(STACK_STATUS_PLAN);
    }
    let page = plan.segments.get(index as usize).ok_or(STACK_STATUS_PLAN)?;
    let back = backing.segments.get(index as usize).ok_or(STACK_STATUS_PLAN)?;
    let pages = page.page_count;
    if page.map_flags != PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX || page.file_size != 0
        || pages == 0 || pages > PROCESS_STACK_PAGE_COUNT
    {
        return Err(STACK_STATUS_PLAN);
    }
    if pages != back.page_count || page.virtual_page_base != back.virtual_page_base
        || back.flags != BACKING_SEGMENT_FLAG_VALID || back.physical_base == 0
        || back.physical_base & PAGE_MASK != 0
    {
        return Err(STACK_STATUS_BACKING);
    }
    let base = page.virtual_page_base;
    let top = base.checked_add(pages * PAGE_SIZE).ok_or(STACK_STATUS_PLAN)?;
    Ok(Extent { base, top, pages, physical: back.physical_base })
}

/// A kernel string's length without its NUL, bounded by the string budget.
///
/// # Safety
/// A nonzero `string` is a readable NUL-terminated kernel string.
unsafe fn string_length(string: u64) -> Result<u64, u32> {
    if string == 0 {
        return Err(STACK_STATUS_INVALID);
    }
    let mut length = 0;
    // SAFETY: bytes up to the terminator are readable.
    while unsafe { (string as *const u8).add(length as usize).read_volatile() } != 0 {
        length += 1;
        if length >= EXEC_MAX_STRING_BYTES {
            return Err(STACK_STATUS_CAPACITY);
        }
    }
    Ok(length)
}

/// Add the bytes of `count` strings at `list` (NULs included) to `total`.
///
/// # Safety
/// `list` holds `count` readable string pointers.
unsafe fn measure(list: u64, count: u32, total: &mut u64) -> Result<(), u32> {
    for index in 0..u64::from(count) {
        // SAFETY: an entry of the caller's pointer array.
        let string = unsafe { ((list + index * 8) as *const u64).read_volatile() };
        // SAFETY: forwarded caller contract.
        *total += unsafe { string_length(string) }? + 1;
        if *total > EXEC_MAX_STRING_BYTES {
            return Err(STACK_STATUS_CAPACITY);
        }
    }
    Ok(())
}

/// Where each part of the frame goes, in user addresses.
struct Layout {
    cursor: u64,
    platform: u64,
    random: u64,
    rsp: u64,
}

fn layout(extent: &Extent, args: &ExecArgs, strings: u64) -> Result<Layout, u32> {
    let cursor = extent.top.wrapping_sub(8).wrapping_sub(strings);
    let platform = (cursor & !15).wrapping_sub(7);
    let random = platform.wrapping_sub(16);
    let words = u64::from(args.argc) + u64::from(args.envc) + 3 + 2 * EXEC_AUXV_PAIRS;
    let rsp = random.wrapping_sub(words * args.word()) & !15;
    if rsp < extent.base + PAGE_SIZE {
        return Err(STACK_STATUS_CAPACITY);
    }
    Ok(Layout { cursor, platform, random, rsp })
}

/// Writes user-addressed words and bytes through the verified alias.
struct Writer {
    delta: u64,
    cursor: u64,
    table: u64,
    /// The size of a word.
    size: u64,
}

impl Writer {
    /// # Safety
    /// `user` lies inside the aliased stack extent.
    unsafe fn word(&self, user: u64, value: u64) {
        let place = user.wrapping_add(self.delta);
        // SAFETY: the layout keeps every frame word inside the extent.
        unsafe {
            if self.size == 4 {
                (place as *mut u32).write_volatile(value as u32);
            } else {
                (place as *mut u64).write_volatile(value);
            }
        }
    }

    /// # Safety
    /// `user` lies inside the aliased stack extent.
    unsafe fn bytes(&self, user: u64, bytes: &[u8]) {
        for (offset, &byte) in bytes.iter().enumerate() {
            // SAFETY: as for `word`.
            unsafe { (user.wrapping_add(self.delta).wrapping_add(offset as u64) as *mut u8).write_volatile(byte) }
        }
    }

    /// Append a table word.
    ///
    /// # Safety
    /// As for [`Writer::word`].
    unsafe fn push(&mut self, value: u64) {
        // SAFETY: forwarded.
        unsafe { self.word(self.table, value) };
        self.table += self.size;
    }

    /// Copy one string to the cursor; returns its user address.
    ///
    /// # Safety
    /// `string` was measured; the cursor area holds the measured bytes.
    unsafe fn string(&mut self, string: u64) -> u64 {
        let address = self.cursor;
        // SAFETY: the string was measured under the same bound.
        let length = unsafe { string_length(string) }.unwrap_or(0);
        for offset in 0..length {
            // SAFETY: readable measured bytes.
            let byte = unsafe { ((string + offset) as *const u8).read_volatile() };
            // SAFETY: inside the measured string area.
            unsafe { self.bytes(self.cursor, &[byte]) };
            self.cursor += 1;
        }
        // SAFETY: the terminator's byte was counted.
        unsafe { self.bytes(self.cursor, &[0]) };
        self.cursor += 1;
        address
    }

    /// Copy `count` strings and push each user address.
    ///
    /// # Safety
    /// As for [`Writer::string`]; `list` holds `count` pointers.
    unsafe fn strings(&mut self, list: u64, count: u32) -> u64 {
        let mut first = 0;
        for index in 0..u64::from(count) {
            // SAFETY: an entry of the caller's pointer array.
            let string = unsafe { ((list + index * 8) as *const u64).read_volatile() };
            // SAFETY: forwarded.
            let address = unsafe { self.string(string) };
            if index == 0 {
                first = address;
            }
            // SAFETY: forwarded.
            unsafe { self.push(address) };
        }
        first
    }
}

/// Write and check the frame; returns the argv[0] user address.
///
/// # Safety
/// `delta` maps the user extent onto its writable alias; `args` strings were
/// measured.
unsafe fn write_frame(args: &ExecArgs, frame: &Layout, delta: u64) -> Result<u64, u32> {
    let mut writer = Writer { delta, cursor: frame.cursor, table: frame.rsp, size: args.word() };
    // SAFETY: every address below lies in the extent by the layout checks.
    unsafe {
        writer.push(u64::from(args.argc));
        let argv0 = writer.strings(args.argv, args.argc);
        writer.push(0);
        writer.strings(args.envp, args.envc);
        writer.push(0);
        // AT_EXECFN is the last string, just below the top NULL word.
        let execfn = writer.string(args.execfn);
        writer.bytes(frame.platform, if args.is_narrow != 0 { &PLATFORM_32 } else { &PLATFORM });
        writer.bytes(frame.random, &args.random);
        let auxv = [
            (AT_HWCAP, args.hwcap),
            (AT_PAGESZ, PAGE_SIZE),
            (AT_CLKTCK, CLOCK_TICKS),
            (AT_PHDR, args.phdr),
            (AT_PHENT, if args.is_narrow != 0 { PHDR32_SIZE } else { PHDR_SIZE }),
            (AT_PHNUM, args.phnum),
            (AT_BASE, args.interp_base),
            (AT_FLAGS, 0),
            (AT_ENTRY, args.entry),
            (AT_UID, u64::from(args.uid)),
            (AT_EUID, u64::from(args.euid)),
            (AT_GID, u64::from(args.gid)),
            (AT_EGID, u64::from(args.egid)),
            (AT_SECURE, 0),
            (AT_RANDOM, frame.random),
            (AT_HWCAP2, 0),
            (AT_EXECFN, execfn),
            (AT_PLATFORM, frame.platform),
            (AT_SYSINFO_EHDR, args.vdso),
            (AT_NULL, 0),
        ];
        const _: () = assert!(20 == EXEC_AUXV_PAIRS);
        for (key, value) in auxv {
            writer.push(key);
            writer.push(value);
        }
        // The table must end below the random bytes, and argc and the
        // terminating AT_NULL must read back.
        let read = |user: u64| (user.wrapping_add(delta) as *const u32).read_volatile();
        if writer.table > frame.random || read(frame.rsp) != args.argc
            || read(writer.table - 2 * writer.size) != AT_NULL as u32
        {
            return Err(STACK_STATUS_VERIFY);
        }
        Ok(argv0)
    }
}

/// A frame that fits on a stack and can be written there.
pub struct StackFrame(Layout);

impl StackFrame {
    /// The lowest address that the frame uses.
    pub fn start(&self) -> u64 {
        self.0.rsp
    }
}

/// Lay out the entry frame for a stack at `[base, top)`.
///
/// # Safety
/// The string pointers in `args` are readable kernel strings.
pub unsafe fn plan_stack(args: &ExecArgs, base: u64, top: u64) -> Result<StackFrame, u32> {
    let mut strings = 0;
    // SAFETY: the caller's string arrays and strings.
    unsafe {
        measure(args.argv, args.argc, &mut strings)?;
        measure(args.envp, args.envc, &mut strings)?;
        strings += string_length(args.execfn)? + 1;
    }
    if strings > EXEC_MAX_STRING_BYTES {
        return Err(STACK_STATUS_CAPACITY);
    }
    layout(&Extent { base, top, pages: 0, physical: 0 }, args, strings).map(StackFrame)
}

/// Where the arguments, the environment and the auxiliary vector end up on a stack with this top,
/// each as the first address and the one after the last.
///
/// # Safety
/// As for [`plan_stack`].
#[cfg(target_os = "none")]
pub unsafe fn texts(args: &ExecArgs, top: u64) -> [(u64, u64); 3] {
    let (mut arguments, mut environment) = (0, 0);
    // SAFETY: forwarded. Strings that do not fit leave everything empty.
    let name = unsafe {
        let measured = measure(args.argv, args.argc, &mut arguments)
            .and_then(|()| measure(args.envp, args.envc, &mut environment));
        measured.and_then(|()| string_length(args.execfn))
    };
    let Ok(name) = name else { return [(0, 0); 3] };
    let end = top - 8 - (name + 1);
    let middle = end - environment;
    let strings = arguments + environment + name + 1;
    let vector = layout(&Extent { base: 0, top, pages: 0, physical: 0 }, args, strings).map_or((0, 0), |layout| {
        let start = layout.rsp + args.word() * (u64::from(args.argc) + u64::from(args.envc) + 3);
        (start, start + 2 * args.word() * EXEC_AUXV_PAIRS)
    });
    [(middle - arguments, middle), (middle, end), vector]
}

/// Write a planned frame to the stack of the active address space; returns
/// the entry stack pointer.
///
/// # Safety
/// The planned part of the stack is present, writable and zeroed, and `args` is unchanged.
pub unsafe fn write_stack(args: &ExecArgs, frame: &StackFrame) -> Result<u64, u32> {
    // SAFETY: forwarded caller contract; user addresses need no translation.
    unsafe { write_frame(args, &frame.0, 0) }?;
    Ok(frame.0.rsp)
}

/// See the module documentation. Arguments were null-checked.
///
/// # Safety
/// The records are live, the string pointers in `args` are readable kernel
/// strings, and a resolved alias of a valid extent is writable.
pub unsafe fn prepare_linux_stack(
    plan: &PagePlan,
    backing: &BackingPlan,
    context: &BackingContext,
    args: &ExecArgs,
    platform: &mut impl StackPlatform,
) -> u32 {
    let result = (|| {
        let extent = check_extent(plan, backing, args.stack_segment_index)?;
        // Bound and measure every string before touching memory.
        if args.is_narrow != 0 || args.argc == 0 {
            return Err(STACK_STATUS_INVALID);
        }
        if args.argc > EXEC_MAX_STRINGS || args.envc > EXEC_MAX_STRINGS {
            return Err(STACK_STATUS_CAPACITY);
        }
        if args.argv == 0 || args.execfn == 0 || (args.envc != 0 && args.envp == 0) {
            return Err(STACK_STATUS_INVALID);
        }
        let mut strings = 0;
        // SAFETY: the caller's string arrays and strings.
        unsafe {
            measure(args.argv, args.argc, &mut strings)?;
            measure(args.envp, args.envc, &mut strings)?;
            strings += string_length(args.execfn)? + 1;
        }
        if strings > EXEC_MAX_STRING_BYTES {
            return Err(STACK_STATUS_CAPACITY);
        }
        let frame = layout(&extent, args, strings)?;

        // Serialize the ownership proof and the alias writes.
        if platform.interrupts_enabled() {
            return Err(STACK_STATUS_STATE);
        }
        if context.flags != BACKING_CONTEXT_VALID || context.allocator_info == 0
            || context.page_access_info == 0 || context.direct_alias_context == 0
        {
            return Err(STACK_STATUS_BACKING);
        }
        if !platform.lock_try_acquire() {
            return Err(STACK_STATUS_LOCK);
        }
        let locked = (|| {
            let generation = platform.read_u64(context.allocator_info + ALLOCATOR_GENERATION);
            if generation != platform.read_u64(context.page_access_info + ACCESS_ALLOCATOR_GENERATION) {
                return Err(STACK_STATUS_BACKING);
            }
            let end = extent.physical.checked_add(extent.pages * PAGE_SIZE).ok_or(STACK_STATUS_BACKING)?;
            if platform.owner_contains(context.allocator_info, extent.physical, end, PAGE_OWNER_USER_IMAGE) != 0 {
                return Err(STACK_STATUS_BACKING);
            }
            let alias = platform.resolve_alias(extent.physical, extent.pages, context.direct_alias_context);
            if alias == 0 {
                return Err(STACK_STATUS_ALIAS);
            }
            // SAFETY: the resolver proved a writable alias of the owned extent.
            unsafe { write_frame(args, &frame, alias.wrapping_sub(extent.base)) }
        })();
        platform.lock_release();
        locked.map(|argv0| (frame.rsp, argv0))
    })();
    match result {
        Ok((rsp, argv0)) => {
            platform.publish(rsp, argv0);
            STACK_STATUS_OK
        }
        Err(status) => {
            platform.publish(0, 0);
            status
        }
    }
}

/// See the module documentation.
///
/// # Safety
/// Nonzero arguments are live records; see [`prepare_linux_stack`].
#[cfg(target_os = "none")]
pub unsafe extern "sysv64" fn kernel_elf64_prepare_linux_stack(
    plan: *const PagePlan,
    backing: *const BackingPlan,
    context: *const BackingContext,
    args: *const ExecArgs,
) -> u32 {
    let mut platform = super::initial_stack::kernel::Kernel;
    // SAFETY: nonzero records are live by the caller contract.
    match unsafe { (plan.as_ref(), backing.as_ref(), context.as_ref(), args.as_ref()) } {
        (Some(plan), Some(backing), Some(context), Some(args)) => {
            // SAFETY: forwarded caller contract.
            unsafe { prepare_linux_stack(plan, backing, context, args, &mut platform) }
        }
        _ => {
            platform.publish(0, 0);
            STACK_STATUS_INVALID
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::plan::{BackingSegment, PageSegment};
    use super::*;
    use std::ffi::CString;

    const PAGES: u64 = 8;
    const BASE: u64 = 0x7FFF_F000_0000;
    const STACK: usize = (PAGES * PAGE_SIZE) as usize;

    #[repr(C, align(4096))]
    struct Stack([u8; STACK]);

    struct Fake {
        published: Option<(u64, u64)>,
        interrupts: bool,
        lock_free: bool,
        locked: bool,
        stale: bool,
        alias: u64,
    }

    impl StackPlatform for Fake {
        fn set_stage(&mut self, _: u32) {}
        fn publish(&mut self, rsp: u64, argv0: u64) { self.published = Some((rsp, argv0)); }
        fn interrupts_enabled(&self) -> bool { self.interrupts }
        fn lock_try_acquire(&mut self) -> bool {
            self.locked = self.lock_free;
            self.lock_free
        }
        fn lock_release(&mut self) {
            assert!(self.locked);
            self.locked = false;
        }
        fn read_u64(&self, address: u64) -> u64 {
            assert!(self.locked);
            if self.stale && address == 0x2000 + ACCESS_ALLOCATOR_GENERATION { 1 } else { 0 }
        }
        fn owner_contains(&mut self, allocator: u64, start: u64, end: u64, owner: u32) -> u32 {
            assert_eq!((allocator, start, end, owner), (0x1000, 0x90_0000, 0x90_0000 + PAGES * PAGE_SIZE, 8));
            0
        }
        fn resolve_alias(&mut self, physical: u64, pages: u64, context: u64) -> u64 {
            assert_eq!((physical, pages, context), (0x90_0000, PAGES, 0x3000));
            self.alias
        }
    }

    fn plans() -> (PagePlan, BackingPlan, BackingContext) {
        let mut plan = PagePlan { flags: PAGE_PLAN_FLAG_VALID, segment_count: 2, ..PagePlan::default() };
        plan.segments[1] = PageSegment {
            virtual_page_base: BASE,
            page_count: PAGES,
            memory_size: PAGES * PAGE_SIZE,
            virtual_address: BASE,
            map_flags: PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX,
            ..PageSegment::default()
        };
        let mut backing = BackingPlan { flags: BACKING_PLAN_FLAG_VALID, segment_count: 2, ..BackingPlan::default() };
        backing.segments[1] = BackingSegment {
            physical_base: 0x90_0000,
            page_count: PAGES,
            virtual_page_base: BASE,
            flags: BACKING_SEGMENT_FLAG_VALID,
            reserved: 0,
        };
        let context = BackingContext {
            allocator_info: 0x1000,
            page_access_info: 0x2000,
            page_access_ranges: 0x2800,
            direct_alias_context: 0x3000,
            page_access_capacity: 0,
            flags: BACKING_CONTEXT_VALID,
            reserved: 0,
        };
        (plan, backing, context)
    }

    struct Strings {
        _owned: Vec<CString>,
        argv: Vec<u64>,
        envp: Vec<u64>,
        execfn: CString,
    }

    fn strings(argv: &[&str], envp: &[&str]) -> Strings {
        let owned: Vec<CString> = argv.iter().chain(envp).map(|s| CString::new(*s).unwrap()).collect();
        let pointers: Vec<u64> = owned.iter().map(|s| s.as_ptr() as u64).collect();
        Strings {
            argv: pointers[..argv.len()].to_vec(),
            envp: pointers[argv.len()..].to_vec(),
            _owned: owned,
            execfn: CString::new("/sbin/init").unwrap(),
        }
    }

    fn args(strings: &Strings) -> ExecArgs {
        ExecArgs {
            stack_segment_index: 1,
            argc: strings.argv.len() as u32,
            envc: strings.envp.len() as u32,
            argv: strings.argv.as_ptr() as u64,
            envp: if strings.envp.is_empty() { 0 } else { strings.envp.as_ptr() as u64 },
            execfn: strings.execfn.as_ptr() as u64,
            entry: 0x40_1000,
            phdr: 0x40_0040,
            phnum: 4,
            interp_base: 0x10_0000_0000,
            hwcap: 0x178B_FBFF,
            vdso: 0x7FFE_0000,
            uid: 1,
            euid: 2,
            gid: 3,
            egid: 4,
            random: *b"0123456789abcdef",
            ..ExecArgs::default()
        }
    }

    fn fake(alias: u64) -> Fake {
        Fake { published: None, interrupts: false, lock_free: true, locked: false, stale: false, alias }
    }

    fn read(stack: &Stack, user: u64) -> u64 {
        let at = (user - BASE) as usize;
        u64::from_le_bytes(stack.0[at..at + 8].try_into().unwrap())
    }

    fn c_string(stack: &Stack, user: u64) -> String {
        let at = (user - BASE) as usize;
        let end = stack.0[at..].iter().position(|&b| b == 0).unwrap();
        String::from_utf8(stack.0[at..at + end].to_vec()).unwrap()
    }

    #[test]
    fn builds_a_linux_entry_stack() {
        let mut stack = Box::new(Stack([0; STACK]));
        let strings = strings(&["init", "-s"], &["HOME=/", "TERM=linux"]);
        let args = args(&strings);
        let (plan, backing, context) = plans();
        let mut platform = fake(stack.0.as_mut_ptr() as u64);
        let status = unsafe { prepare_linux_stack(&plan, &backing, &context, &args, &mut platform) };
        assert_eq!(status, STACK_STATUS_OK);
        let (rsp, argv0) = platform.published.unwrap();
        assert_eq!(rsp % 16, 0);
        assert!(rsp >= BASE + PAGE_SIZE);
        assert_eq!(read(&stack, rsp), 2);
        assert_eq!(read(&stack, rsp + 8), argv0);
        assert_eq!(c_string(&stack, argv0), "init");
        assert_eq!(c_string(&stack, read(&stack, rsp + 16)), "-s");
        assert_eq!(read(&stack, rsp + 24), 0);
        assert_eq!(c_string(&stack, read(&stack, rsp + 32)), "HOME=/");
        assert_eq!(c_string(&stack, read(&stack, rsp + 40)), "TERM=linux");
        assert_eq!(read(&stack, rsp + 48), 0);
        let auxv: Vec<(u64, u64)> = (0..20).map(|i| (read(&stack, rsp + 56 + i * 16), read(&stack, rsp + 64 + i * 16))).collect();
        let keys: Vec<u64> = auxv.iter().map(|pair| pair.0).collect();
        assert_eq!(keys, [16, 6, 17, 3, 4, 5, 7, 8, 9, 11, 12, 13, 14, 23, 25, 26, 31, 15, 33, 0]);
        let value = |key| auxv.iter().find(|pair| pair.0 == key).unwrap().1;
        assert_eq!((value(AT_PHDR), value(AT_PHNUM), value(AT_BASE), value(AT_ENTRY)), (0x40_0040, 4, 0x10_0000_0000, 0x40_1000));
        assert_eq!((value(AT_UID), value(AT_EUID), value(AT_GID), value(AT_EGID)), (1, 2, 3, 4));
        assert_eq!(value(AT_SYSINFO_EHDR), 0x7FFE_0000);
        assert_eq!((value(AT_PAGESZ), value(AT_CLKTCK), value(AT_PHENT)), (4096, 100, 56));
        assert_eq!(c_string(&stack, value(AT_PLATFORM)), "x86_64");
        assert_eq!(c_string(&stack, value(AT_EXECFN)), "/sbin/init");
        let random = (value(AT_RANDOM) - BASE) as usize;
        assert_eq!(&stack.0[random..random + 16], b"0123456789abcdef");
        // The top word stays NULL and AT_EXECFN ends just below it.
        assert_eq!(read(&stack, BASE + PAGES * PAGE_SIZE - 8), 0);
        assert_eq!(value(AT_EXECFN) + 11, BASE + PAGES * PAGE_SIZE - 8);
        assert!(rsp + 56 + 20 * 16 <= value(AT_RANDOM));
        assert!(!platform.locked);
    }

    #[test]
    fn rejections_publish_zeros() {
        let strings = strings(&["init"], &[]);
        let base = args(&strings);
        let check = |edit: &dyn Fn(&mut ExecArgs, &mut PagePlan, &mut BackingPlan, &mut Fake), expected: u32| {
            let mut stack = Box::new(Stack([0; STACK]));
            let (mut plan, mut backing, context) = plans();
            let mut args = base;
            let mut platform = fake(stack.0.as_mut_ptr() as u64);
            edit(&mut args, &mut plan, &mut backing, &mut platform);
            let status = unsafe { prepare_linux_stack(&plan, &backing, &context, &args, &mut platform) };
            assert_eq!(status, expected);
            assert_eq!(platform.published, Some((0, 0)));
            assert!(!platform.locked);
        };
        check(&|_, p, _, _| p.flags = 0, STACK_STATUS_PLAN);
        check(&|a, _, _, _| a.stack_segment_index = 2, STACK_STATUS_PLAN);
        check(&|_, p, _, _| p.segments[1].map_flags = PAGE_MAP_USER, STACK_STATUS_PLAN);
        check(&|_, p, _, _| p.segments[1].page_count = 65, STACK_STATUS_PLAN);
        check(&|_, _, b, _| b.segments[1].page_count = 7, STACK_STATUS_BACKING);
        check(&|_, _, b, _| b.segments[1].physical_base += 8, STACK_STATUS_BACKING);
        check(&|a, _, _, _| a.is_narrow = 1, STACK_STATUS_INVALID);
        check(&|a, _, _, _| a.argc = 0, STACK_STATUS_INVALID);
        check(&|a, _, _, _| a.argc = 65, STACK_STATUS_CAPACITY);
        check(&|a, _, _, _| a.execfn = 0, STACK_STATUS_INVALID);
        check(&|a, _, _, _| a.envc = 1, STACK_STATUS_INVALID); // no envp array
        // One page of stack only leaves no room above the frame's floor.
        check(&|_, p, b, _| { p.segments[1].page_count = 1; b.segments[1].page_count = 1; }, STACK_STATUS_CAPACITY);
        check(&|_, _, _, f| f.interrupts = true, STACK_STATUS_STATE);
        check(&|_, _, _, f| f.lock_free = false, STACK_STATUS_LOCK);
        check(&|_, _, _, f| f.stale = true, STACK_STATUS_BACKING);
        check(&|_, _, _, f| f.alias = 0, STACK_STATUS_ALIAS);
    }

    #[test]
    fn string_budget_is_bounded() {
        let long = "x".repeat(EXEC_MAX_STRING_BYTES as usize / 2);
        let strings = strings(&[&long, &long], &[]);
        let args = args(&strings);
        let (plan, backing, context) = plans();
        let mut platform = fake(0);
        let status = unsafe { prepare_linux_stack(&plan, &backing, &context, &args, &mut platform) };
        assert_eq!(status, STACK_STATUS_CAPACITY);
        let null_entry = [0u64];
        let mut nulled = args;
        nulled.argc = 1;
        nulled.argv = null_entry.as_ptr() as u64;
        let status = unsafe { prepare_linux_stack(&plan, &backing, &context, &nulled, &mut platform) };
        assert_eq!(status, STACK_STATUS_INVALID);
    }
}
