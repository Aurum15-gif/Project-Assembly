//! PCIe function probes over the checked ECAM dword reader.
//! Only successful probes publish data to the legacy register ABI.

const INVALID: u32 = 1;
const NOT_PRESENT: u32 = 9;
const MULTIFUNCTION: u32 = 1 << 23;

#[derive(Debug, PartialEq, Eq)]
struct Header {
    id: u32,
    class: u32,
    control: u32,
}

type ReadResult = Result<u32, u32>;

fn header(function: u32, mut read: impl FnMut(u32, u32) -> ReadResult) -> Result<Header, u32> {
    if function > 7 {
        return Err(INVALID);
    }
    let id = read(function, 0)?;
    if id as u16 == 0xffff {
        return Err(NOT_PRESENT);
    }
    let class = read(function, 8)?;
    let control = read(function, 12)?;
    Ok(Header { id, class, control })
}

fn scan(mut read: impl FnMut(u32, u32) -> ReadResult) -> ReadResult {
    let first = match header(0, &mut read) {
        Ok(h) => h,
        Err(NOT_PRESENT) => return Ok(0),
        Err(status) => return Err(status),
    };
    let mut mask = 1;
    if first.control & MULTIFUNCTION != 0 {
        for function in 1..8 {
            if read(function, 0)? as u16 != 0xffff {
                mask |= 1 << function;
            }
        }
    }
    Ok(mask)
}

// SysV returns two integer eightbytes in RAX and RDX. The header entry
// unpacks the high halves into EDX and R8D and moves the class into ECX.
#[repr(C)]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Registers {
    ax: u64,
    dx: u64,
}

impl Registers {
    pub(crate) fn error(status: u32) -> Self {
        Self { ax: status.into(), dx: 0 }
    }

    fn from_header(result: Result<Header, u32>) -> Self {
        match result {
            Ok(h) => Self {
                ax: u64::from(h.id) << 32,
                dx: u64::from(h.class) | (u64::from(h.control) << 32),
            },
            Err(status) => Self::error(status),
        }
    }

    fn from_scan(result: ReadResult) -> Self {
        match result {
            Ok(mask) => Self { ax: 0, dx: mask.into() },
            Err(status) => Self::error(status),
        }
    }
}

fn valid_device(segment: u32, bus: u32, device: u32) -> bool {
    segment <= 0xffff && bus <= 0xff && device <= 31
}

#[cfg(not(test))]
extern "sysv64" {
    fn pcie_ecam_read32(context: u64, segment: u32, bus: u32, device: u32,
                        function: u32, offset: u32) -> Registers;
}

/// # Safety
/// The entry shim has checked the caller storage. The caller holds the global
/// paging lock with interrupts disabled and keeps the mapping and claim live.
#[cfg(not(test))]
unsafe fn reader(context: u64, segment: u32, bus: u32, device: u32)
    -> impl FnMut(u32, u32) -> ReadResult
{
    move |function, offset| {
        // SAFETY: the caller maintains the read context and lock throughout.
        // Only validated BDFs and aligned standard header offsets reach here.
        let r = unsafe { pcie_ecam_read32(context, segment, bus, device, function, offset) };
        if r.ax == 0 { Ok(r.dx as u32) } else { Err(r.ax as u32) }
    }
}

/// # Safety
/// Called by the pre-stack validation shim under the ECAM read contract.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ecam_probe_header(
    context: u64, segment: u32, bus: u32, device: u32, function: u32,
) -> Registers {
    if !valid_device(segment, bus, device) {
        return Registers::error(INVALID);
    }
    // SAFETY: the shim forwards the live context and lock contract.
    let read = unsafe { reader(context, segment, bus, device) };
    Registers::from_header(header(function, read))
}

/// # Safety
/// Called by the pre-stack validation shim under the ECAM read contract.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn ecam_probe_device(
    context: u64, segment: u32, bus: u32, device: u32,
) -> Registers {
    if !valid_device(segment, bus, device) {
        return Registers::error(INVALID);
    }
    // SAFETY: the shim forwards the live context and lock contract.
    let read = unsafe { reader(context, segment, bus, device) };
    Registers::from_scan(scan(read))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_bdf_before_reads() {
        assert!(valid_device(65535, 255, 31));
        assert!(!valid_device(65536, 0, 0));
        assert!(!valid_device(0, 256, 0));
        assert!(!valid_device(0, 0, 32));
        assert_eq!(header(8, |_, _| unreachable!()), Err(INVALID));
    }

    #[test]
    fn header_order_and_register_packing() {
        let mut calls = Vec::new();
        let result = header(7, |f, offset| {
            calls.push((f, offset));
            Ok(match offset { 0 => 0xabcd_1234, 8 => 0x8000_0001, 12 => 0xffff_ffff, _ => unreachable!() })
        });
        assert_eq!(calls, [(7, 0), (7, 8), (7, 12)]);
        assert_eq!(Registers::from_header(result), Registers {
            ax: 0xabcd_1234_0000_0000, dx: 0xffff_ffff_8000_0001,
        });
    }

    #[test]
    fn header_failure_clears_every_payload() {
        for failed in [0, 8, 12] {
            let mut last = None;
            let result = header(0, |_, offset| {
                last = Some(offset);
                if offset == failed { Err(6) } else { Ok(1) }
            });
            assert_eq!(last, Some(failed));
            assert_eq!(Registers::from_header(result), Registers { ax: 6, dx: 0 });
        }
    }

    #[test]
    fn absent_and_single_function_devices_stop_early() {
        assert_eq!(scan(|f, offset| {
            assert_eq!((f, offset), (0, 0));
            Ok(0x1234_ffff)
        }), Ok(0));
        assert_eq!(scan(|f, _| { assert_eq!(f, 0); Ok(1) }), Ok(1));
        assert_eq!(scan(|_, _| Err(5)), Err(5));
    }

    #[test]
    fn sparse_multifunction_scan_discards_partial_mask_on_error() {
        for fail_last in [false, true] {
            let mut calls = Vec::new();
            let result = scan(|f, offset| {
                calls.push((f, offset));
                match (f, offset) {
                    (0, 12) => Ok(MULTIFUNCTION),
                    (0, _) | (3, 0) => Ok(1),
                    (7, 0) if fail_last => Err(8),
                    (7, 0) => Ok(2),
                    (_, 0) => Ok(0xffff),
                    _ => unreachable!(),
                }
            });
            assert_eq!(calls, [(0, 0), (0, 8), (0, 12), (1, 0), (2, 0),
                               (3, 0), (4, 0), (5, 0), (6, 0), (7, 0)]);
            let expected = if fail_last { Registers { ax: 8, dx: 0 } }
                           else { Registers { ax: 0, dx: 0x89 } };
            assert_eq!(Registers::from_scan(result), expected);
        }
    }
}
