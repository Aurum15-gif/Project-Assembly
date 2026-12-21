//! Linux process_vm_readv(2) and process_vm_writev(2) for the initial task.
//!
//! Transfers to the only task operate within its active address space.
//! Other PIDs remain ESRCH until process objects and cross-address-space
//! access are implemented.

use super::{nr, IrqFrame};
use core::sync::atomic::{AtomicBool, Ordering};

const INIT_PID: u32 = 1;
const MAX_IOV: usize = 1024;
const IOVEC_SIZE: u64 = 16;
const MAX_RW_COUNT: u64 = 0x7fff_f000;
const ESRCH: i64 = -3;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoVec {
    base: u64,
    length: u64,
}
const _: () = assert!(core::mem::size_of::<IoVec>() == IOVEC_SIZE as usize);

struct Workspace {
    local: [IoVec; MAX_IOV],
    remote: [IoVec; MAX_IOV],
}
impl Workspace {
    const fn new() -> Self {
        Self {
            local: [IoVec { base: 0, length: 0 }; MAX_IOV],
            remote: [IoVec { base: 0, length: 0 }; MAX_IOV],
        }
    }
}

static BUSY: AtomicBool = AtomicBool::new(false);
static mut WORKSPACE: Workspace = Workspace::new();

struct WorkspaceGuard;
impl WorkspaceGuard {
    fn acquire() -> Self {
        while BUSY.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for WorkspaceGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

/// Copy a user descriptor array into kernel-owned memory before transfer.
///
/// # Safety
/// readable must validate the complete descriptor array and keep it stable.
unsafe fn import_iovecs<F>(
    address: u64,
    count: u64,
    output: &mut [IoVec; MAX_IOV],
    mut readable: F,
) -> Result<u64, i64>
where
    F: FnMut(u64, u64) -> bool,
{
    if count > MAX_IOV as u64 {
        return Err(EINVAL);
    }
    let bytes = count.checked_mul(IOVEC_SIZE).ok_or(EFAULT)?;
    address.checked_add(bytes).ok_or(EFAULT)?;
    if bytes != 0 && !readable(address, bytes) {
        return Err(EFAULT);
    }

    let count = usize::try_from(count).map_err(|_| EINVAL)?;
    let mut total = 0u64;
    for index in 0..count {
        let displacement = u64::try_from(index)
            .ok().and_then(|n| n.checked_mul(IOVEC_SIZE)).ok_or(EFAULT)?;
        let entry_address = address.checked_add(displacement).ok_or(EFAULT)?;
        // SAFETY: the full descriptor array was validated above.
        let entry = unsafe { core::ptr::read_unaligned(entry_address as *const IoVec) };
        total = total.checked_add(entry.length).ok_or(EINVAL)?;
        if total > MAX_RW_COUNT {
            return Err(EINVAL);
        }
        if entry.length != 0 && entry.base.checked_add(entry.length).is_none() {
            return Err(EFAULT);
        }
        let Some(slot) = output.get_mut(index) else {
            return Err(EINVAL);
        };
        *slot = entry;
    }
    Ok(total)
}

fn validate_buffers<F>(iovecs: &[IoVec], mut accessible: F) -> Result<(), i64>
where
    F: FnMut(u64, u64) -> bool,
{
    for entry in iovecs {
        if entry.length != 0 && !accessible(entry.base, entry.length) {
            return Err(EFAULT);
        }
    }
    Ok(())
}

/// Copy between the two validated iovec streams. The shorter stream wins.
///
/// # Safety
/// All nonempty source/destination ranges are mapped and validated with the
/// correct permissions. The iovec arrays are stable for the whole operation.
unsafe fn copy_stream(
    local: &[IoVec],
    remote: &[IoVec],
    local_is_destination: bool,
    count: u64,
) -> Result<i64, i64> {
    let (mut li, mut ri, mut lo, mut ro, mut copied) = (0usize, 0usize, 0u64, 0u64, 0u64);
    while copied < count {
        while let Some(entry) = local.get(li) {
            if lo != entry.length { break; }
            li += 1;
            lo = 0;
        }
        while let Some(entry) = remote.get(ri) {
            if ro != entry.length { break; }
            ri += 1;
            ro = 0;
        }
        let l = *local.get(li).ok_or(EFAULT)?;
        let r = *remote.get(ri).ok_or(EFAULT)?;
        let amount = l.length.checked_sub(lo).ok_or(EFAULT)?
            .min(r.length.checked_sub(ro).ok_or(EFAULT)?)
            .min(count - copied);
        if amount == 0 {
            return Err(EFAULT);
        }
        let (src_base, src_off, dst_base, dst_off) = if local_is_destination {
            (r.base, ro, l.base, lo)
        } else {
            (l.base, lo, r.base, ro)
        };
        let src = src_base.checked_add(src_off).ok_or(EFAULT)?;
        let dst = dst_base.checked_add(dst_off).ok_or(EFAULT)?;
        let size = usize::try_from(amount).map_err(|_| EINVAL)?;
        // SAFETY: both ranges were validated before copying; ptr::copy supports
        // overlap, and amount is bounded by the remaining iovec lengths.
        unsafe { core::ptr::copy(src as *const u8, dst as *mut u8, size) };
        copied = copied.checked_add(amount).ok_or(EINVAL)?;
        lo = lo.checked_add(amount).ok_or(EFAULT)?;
        ro = ro.checked_add(amount).ok_or(EFAULT)?;
    }
    i64::try_from(copied).map_err(|_| EINVAL)
}

/// The injectable implementation used by the kernel entry and unit tests.
///
/// # Safety
/// The callbacks must accurately validate user ranges, which must remain
/// mapped for the duration of the transfer.
unsafe fn transfer<FRead, FWrite>(
    frame: &IrqFrame,
    current_pid: u32,
    workspace: &mut Workspace,
    mut readable: FRead,
    mut writable: FWrite,
) -> i64
where
    FRead: FnMut(u64, u64) -> bool,
    FWrite: FnMut(u64, u64) -> bool,
{
    let local_is_destination = match frame.rax {
        nr::PROCESS_VM_READV => true,
        nr::PROCESS_VM_WRITEV => false,
        _ => return EINVAL,
    };
    if frame.r9 != 0 {
        return EINVAL;
    }
    if frame.rdx > MAX_IOV as u64 || frame.r8 > MAX_IOV as u64 {
        return EINVAL;
    }
    if frame.rdi as u32 != current_pid {
        return ESRCH;
    }
    if frame.rdx == 0 || frame.r8 == 0 {
        return 0;
    }

    // Import both descriptor arrays before any write can alter either array.
    // SAFETY: readable validates every byte in each user descriptor array.
    let local_total = match unsafe {
        import_iovecs(frame.rsi, frame.rdx, &mut workspace.local, &mut readable)
    } {
        Ok(n) => n,
        Err(error) => return error,
    };
    // SAFETY: as above, for the remote descriptor array.
    let remote_total = match unsafe {
        import_iovecs(frame.r10, frame.r8, &mut workspace.remote, &mut readable)
    } {
        Ok(n) => n,
        Err(error) => return error,
    };
    let lc = match usize::try_from(frame.rdx) { Ok(n) => n, Err(_) => return EINVAL };
    let rc = match usize::try_from(frame.r8) { Ok(n) => n, Err(_) => return EINVAL };
    let Some(local) = workspace.local.get(..lc) else { return EINVAL; };
    let Some(remote) = workspace.remote.get(..rc) else { return EINVAL; };

    let local_ok = if local_is_destination {
        validate_buffers(local, &mut writable)
    } else {
        validate_buffers(local, &mut readable)
    };
    if let Err(error) = local_ok { return error; }
    let remote_ok = if local_is_destination {
        validate_buffers(remote, &mut readable)
    } else {
        validate_buffers(remote, &mut writable)
    };
    if let Err(error) = remote_ok { return error; }

    if local_total == 0 || remote_total == 0 {
        return 0;
    }
    // SAFETY: all source and destination buffers passed the corresponding
    // access validator above.
    unsafe {
        match copy_stream(local, remote, local_is_destination, local_total.min(remote_total)) {
            Ok(copied) => copied,
            Err(error) => error,
        }
    }
}

#[cfg(target_os = "none")]
fn user_readable(address: u64, length: u64) -> bool {
    super::plan_query::kernel_user_range_readable(address, length) != 0
}
#[cfg(target_os = "none")]
fn user_writable(address: u64, length: u64) -> bool {
    super::plan_query::kernel_user_range_writable(address, length) != 0
}

// Host harness callers use controlled, live Rust buffers. Kernel unit tests
// inject range validators directly and do not rely on this host-only check.
#[cfg(not(target_os = "none"))]
fn user_readable(address: u64, length: u64) -> bool {
    length == 0 || (address != 0 && address.checked_add(length).is_some())
}
#[cfg(not(target_os = "none"))]
fn user_writable(address: u64, length: u64) -> bool {
    length == 0 || (address != 0 && address.checked_add(length).is_some())
}

/// Handle transfers to the only task in the current process model. Cross-task
/// copies remain unsupported until process objects and ptrace checks exist.
pub(super) fn kernel_user_process_vm(frame: &IrqFrame) -> i64 {
    let pid = super::task_identity::current(super::task_identity::PID_OFFSET, 0);
    if pid < 0 {
        return pid;
    }
    let _guard = WorkspaceGuard::acquire();
    // SAFETY: BUSY gives this syscall exclusive access to the fixed workspace.
    let workspace = unsafe { &mut *core::ptr::addr_of_mut!(WORKSPACE) };
    // SAFETY: the user-range helpers validate all nonempty kernel-target ranges.
    unsafe {
        transfer(frame, pid as u32, workspace, user_readable, user_writable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy)]
    struct Region { base: u64, length: u64 }

    fn region(address: u64, length: usize) -> Region {
        Region { base: address, length: length as u64 }
    }

    fn contains(regions: &[Region], address: u64, length: u64) -> bool {
        let Some(end) = address.checked_add(length) else { return false; };
        regions.iter().any(|r| {
            r.base.checked_add(r.length).is_some_and(|limit| address >= r.base && end <= limit)
        })
    }

    fn iovec(base: *mut u8, length: usize) -> IoVec {
        IoVec { base: base as u64, length: length as u64 }
    }

    fn frame(syscall: u64, pid: u64, local: &[IoVec], remote: &[IoVec]) -> IrqFrame {
        IrqFrame {
            rax: syscall, rdi: pid, rsi: local.as_ptr() as u64,
            rdx: local.len() as u64, r10: remote.as_ptr() as u64,
            r8: remote.len() as u64, ..IrqFrame::default()
        }
    }

    fn invoke(
        f: &IrqFrame, scratch: &mut Workspace,
        readable: &[Region], writable: &[Region],
    ) -> i64 {
        // SAFETY: the callbacks check every descriptor/buffer range against
        // the explicitly listed test-owned memory regions.
        unsafe {
            transfer(
                f, INIT_PID, scratch,
                |a, n| contains(readable, a, n),
                |a, n| contains(writable, a, n),
            )
        }
    }

    #[test]
    fn keeps_flags_counts_pid_and_empty_vector_validation_order() {
        let mut scratch = Workspace::new();
        let flags_first = IrqFrame {
            rax: nr::PROCESS_VM_READV, rdi: 0,
            rdx: 1025, r8: 1025, r9: 1, ..IrqFrame::default()
        };
        assert_eq!(invoke(&flags_first, &mut scratch, &[], &[]), EINVAL);
        let count_first = IrqFrame {
            rax: nr::PROCESS_VM_READV, rdi: 0, rdx: 1025,
            ..IrqFrame::default()
        };
        assert_eq!(invoke(&count_first, &mut scratch, &[], &[]), EINVAL);
        let pid_first = IrqFrame {
            rax: nr::PROCESS_VM_READV, rdi: 2, ..IrqFrame::default()
        };
        assert_eq!(invoke(&pid_first, &mut scratch, &[], &[]), ESRCH);
        let empty = IrqFrame {
            rax: nr::PROCESS_VM_READV, rdi: 1, rsi: u64::MAX,
            rdx: 0, r10: u64::MAX, r8: 1, ..IrqFrame::default()
        };
        assert_eq!(invoke(&empty, &mut scratch, &[], &[]), 0);
    }

    #[test]
    fn accepts_the_full_iovec_count_limit_with_empty_buffers() {
        let local = [IoVec::default(); MAX_IOV];
        let remote = [IoVec::default(); MAX_IOV];
        let f = frame(nr::PROCESS_VM_READV, 1, &local, &remote);
        let readable = [
            region(local.as_ptr() as u64, core::mem::size_of_val(&local)),
            region(remote.as_ptr() as u64, core::mem::size_of_val(&remote)),
        ];
        let mut scratch = Workspace::new();
        assert_eq!(invoke(&f, &mut scratch, &readable, &[]), 0);
    }

    #[test]
    fn process_vm_readv_copies_across_iovec_boundaries() {
        let mut first = [0u8; 2];
        let mut second = [0u8; 5];
        let remote_a = *b"abc";
        let remote_b = *b"defg";
        let local = [iovec(first.as_mut_ptr(), 2), iovec(second.as_mut_ptr(), 5)];
        let remote = [
            iovec(remote_a.as_ptr() as *mut u8, 3),
            iovec(remote_b.as_ptr() as *mut u8, 4),
        ];
        let f = frame(nr::PROCESS_VM_READV, 1, &local, &remote);
        let readable = [
            region(local.as_ptr() as u64, core::mem::size_of_val(&local)),
            region(remote.as_ptr() as u64, core::mem::size_of_val(&remote)),
            region(remote_a.as_ptr() as u64, 3), region(remote_b.as_ptr() as u64, 4),
        ];
        let writable = [region(first.as_mut_ptr() as u64, 2), region(second.as_mut_ptr() as u64, 5)];
        let mut scratch = Workspace::new();
        assert_eq!(invoke(&f, &mut scratch, &readable, &writable), 7);
        assert_eq!(&first, b"ab");
        assert_eq!(&second, b"cdefg");
    }

    #[test]
    fn process_vm_writev_copies_across_iovec_boundaries() {
        let first = *b"ab";
        let second = *b"cdefg";
        let mut remote_a = [0u8; 4];
        let mut remote_b = [0u8; 3];
        let local = [iovec(first.as_ptr() as *mut u8, 2), iovec(second.as_ptr() as *mut u8, 5)];
        let remote = [iovec(remote_a.as_mut_ptr(), 4), iovec(remote_b.as_mut_ptr(), 3)];
        let f = frame(nr::PROCESS_VM_WRITEV, 1, &local, &remote);
        let readable = [
            region(local.as_ptr() as u64, core::mem::size_of_val(&local)),
            region(remote.as_ptr() as u64, core::mem::size_of_val(&remote)),
            region(first.as_ptr() as u64, 2), region(second.as_ptr() as u64, 5),
        ];
        let writable = [region(remote_a.as_mut_ptr() as u64, 4), region(remote_b.as_mut_ptr() as u64, 3)];
        let mut scratch = Workspace::new();
        assert_eq!(invoke(&f, &mut scratch, &readable, &writable), 7);
        assert_eq!(&remote_a, b"abcd");
        assert_eq!(&remote_b, b"efg");
    }

    #[test]
    fn returns_the_shorter_stream_and_supports_overlapping_self_copy() {
        let mut data = *b"abcdef";
        // SAFETY: offset one is within the six-byte source/destination buffer.
        let local = [iovec(unsafe { data.as_mut_ptr().add(1) }, 3)];
        let remote = [iovec(data.as_mut_ptr(), 5)];
        let f = frame(nr::PROCESS_VM_READV, 1, &local, &remote);
        let readable = [
            region(local.as_ptr() as u64, core::mem::size_of_val(&local)),
            region(remote.as_ptr() as u64, core::mem::size_of_val(&remote)),
            region(data.as_ptr() as u64, data.len()),
        ];
        let writable = [region(data.as_mut_ptr() as u64, data.len())];
        let mut scratch = Workspace::new();
        assert_eq!(invoke(&f, &mut scratch, &readable, &writable), 3);
        assert_eq!(&data, b"aabcef");
    }

    #[test]
    fn access_direction_and_invalid_ranges_fail_before_any_copy() {
        let mut destination = [0u8; 4];
        let source = *b"data";
        let local = [iovec(destination.as_mut_ptr(), 4)];
        let remote = [iovec(source.as_ptr() as *mut u8, 4)];
        let f = frame(nr::PROCESS_VM_READV, 1, &local, &remote);
        let readable = [
            region(local.as_ptr() as u64, core::mem::size_of_val(&local)),
            region(remote.as_ptr() as u64, core::mem::size_of_val(&remote)),
            region(source.as_ptr() as u64, 4),
        ];
        let mut scratch = Workspace::new();
        assert_eq!(invoke(&f, &mut scratch, &readable, &[]), EFAULT);
        assert_eq!(&destination, &[0; 4]);

        let source = *b"data";
        let mut remote_destination = [0u8; 4];
        let local_write = [iovec(source.as_ptr() as *mut u8, 4)];
        let remote_write = [iovec(remote_destination.as_mut_ptr(), 4)];
        let write_frame = frame(nr::PROCESS_VM_WRITEV, 1, &local_write, &remote_write);
        let write_readable = [
            region(local_write.as_ptr() as u64, core::mem::size_of_val(&local_write)),
            region(remote_write.as_ptr() as u64, core::mem::size_of_val(&remote_write)),
            region(source.as_ptr() as u64, 4),
        ];
        assert_eq!(invoke(&write_frame, &mut scratch, &write_readable, &[]), EFAULT);
        assert_eq!(&remote_destination, &[0; 4]);

        let wrapping = [IoVec { base: u64::MAX - 2, length: 8 }];
        let local_source = [iovec(destination.as_mut_ptr(), 4)];
        let f = frame(nr::PROCESS_VM_READV, 1, &local_source, &wrapping);
        let readable = [
            region(local_source.as_ptr() as u64, core::mem::size_of_val(&local_source)),
            region(wrapping.as_ptr() as u64, core::mem::size_of_val(&wrapping)),
            region(destination.as_ptr() as u64, 4),
        ];
        assert_eq!(invoke(&f, &mut scratch, &readable, &[]), EFAULT);
    }

    #[test]
    fn rejects_oversized_aggregate_lengths_and_preserves_32_bit_pid_width() {
        let data = [0u8; 1];
        let local = [iovec(data.as_ptr() as *mut u8, 1)];
        let remote = [IoVec { base: 0x1000, length: MAX_RW_COUNT + 1 }];
        let f = frame(nr::PROCESS_VM_READV, 1, &local, &remote);
        let readable = [
            region(local.as_ptr() as u64, core::mem::size_of_val(&local)),
            region(remote.as_ptr() as u64, core::mem::size_of_val(&remote)),
        ];
        let mut scratch = Workspace::new();
        assert_eq!(invoke(&f, &mut scratch, &readable, &[]), EINVAL);

        let empty = [IoVec::default()];
        let f = frame(nr::PROCESS_VM_READV, (1u64 << 32) | 1, &empty, &empty);
        let readable = [
            region(empty.as_ptr() as u64, core::mem::size_of_val(&empty)),
        ];
        assert_eq!(invoke(&f, &mut scratch, &readable, &[]), 0);
    }
}
