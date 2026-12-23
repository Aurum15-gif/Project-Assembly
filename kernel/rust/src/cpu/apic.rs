//! Read-only INIT/SIPI template construction. No APIC register access.
use crate::firmware::bytes::u32_at;
use crate::madt_info::{MadtInfo, MADT_FLAG_VALID, MADT_FLAG_TRUNCATED};
use crate::memory_ownership::aligned_record;
use core::mem::{offset_of, size_of};

const INVALID: u32 = 1;
const UNSUPPORTED: u32 = 2;
const STATE: u32 = 3;
const ID_MISMATCH: u32 = 4;
const DUPLICATE: u32 = 6;
const XAPIC: u32 = 1;
const X2APIC: u32 = 2;
const X2_FLAG: u32 = 1 << 3;
const REQUIRED: u32 = 0x17; // valid, enabled, BSP and complete topology

#[repr(C)]
#[derive(Default)]
pub struct ApicInfo {
    flags: u32,
    pub(crate) mode: u32,
    pub(crate) base: u64,
    pub(crate) bsp: u32,
    processors: u32,
    pub(super) candidates: u32,
    eligible: u32,
    pub(super) madt: u64,
    reserved: u64,
}

/// The commands that start one processor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sequence {
    pub mode: u32,
    pub destination_id: u32,
    pub destination_high: u32,
    pub init_assert_low: u32,
    pub init_deassert_low: u32,
    pub startup_low_base: u32,
}

const _: () = {
    assert!(size_of::<ApicInfo>() == 48);
    assert!(offset_of!(ApicInfo, madt) == 32);
    assert!(size_of::<Sequence>() == 24);
    assert!(offset_of!(Sequence, startup_low_base) == 20);
};

fn destination_high(info: &ApicInfo, target: u32) -> Result<u32, u32> {
    if info.reserved != 0 { return Err(INVALID); }
    if info.base == 0 || info.base & 4095 != 0 || info.flags & !X2_FLAG != REQUIRED {
        return Err(STATE);
    }
    let high = match info.mode {
        XAPIC if info.flags & X2_FLAG != 0 => return Err(STATE),
        XAPIC if target >= 255 => return Err(UNSUPPORTED),
        XAPIC => target << 24,
        X2APIC if info.flags & X2_FLAG == 0 => return Err(STATE),
        X2APIC => target,
        _ => return Err(INVALID),
    };
    if target == info.bsp { return Err(INVALID); }
    Ok(high)
}

fn sequence(info: &ApicInfo, madt: &MadtInfo, target: u32, high: u32) -> Result<Sequence, u32> {
    if madt.flags & (MADT_FLAG_VALID | MADT_FLAG_TRUNCATED) != MADT_FLAG_VALID
        || madt.reserved != 0 || madt.processor_count == 0
        || madt.processor_count != info.processors || madt.local_apic_address != info.base
    {
        return Err(STATE);
    }
    let rows = madt.processors.get(..info.processors as usize).ok_or(STATE)?;
    let mut eligible = 0;
    let mut bsp = false;
    let mut found = false;
    for (i, row) in rows.iter().enumerate() {
        let flags = u32_at(row, 8).ok_or(STATE)?;
        if flags & !3 != 0 || !matches!(u32_at(row, 12), Some(0 | 9)) {
            return Err(STATE);
        }
        if flags == 0 { continue; }
        eligible += 1;
        let id = u32_at(row, 4).ok_or(STATE)?;
        for prior in rows.get(..i).ok_or(STATE)? {
            if u32_at(prior, 8) != Some(0) && u32_at(prior, 4) == Some(id) {
                return Err(DUPLICATE);
            }
        }
        if info.mode == XAPIC && id > 255 { return Err(UNSUPPORTED); }
        if id == info.bsp {
            if flags & 1 == 0 { return Err(ID_MISMATCH); }
            bsp = true;
        }
        if id == target {
            if flags & 1 == 0 { return Err(INVALID); }
            found = true;
        }
    }
    if !found { return Err(INVALID); }
    if !bsp { return Err(ID_MISMATCH); }
    if eligible != info.eligible || eligible - 1 != info.candidates { return Err(STATE); }
    Ok(Sequence {
        mode: info.mode, destination_id: target, destination_high: high,
        init_assert_low: 0xc500, init_deassert_low: 0x8500, startup_low_base: 0x600,
    })
}

/// # Safety
/// The caller supplies resident, initialized APIC and MADT records, stable
/// throughout the call, and writable output storage. No output is published
/// until topology and the destination have been revalidated.
#[no_mangle]
pub unsafe extern "sysv64" fn apic_prepare_startup_sequence(
    info: *const ApicInfo, target: u32, out: *mut Sequence,
) -> u32 {
    let Some(header) = aligned_record(info) else { return INVALID };
    let Some(output) = aligned_record(out) else { return INVALID };
    if !header.disjoint(output) { return INVALID; }
    // SAFETY: caller guarantees the checked APIC record is readable.
    let info = unsafe { &*info };
    let high = match destination_high(info, target) {
        Ok(value) => value,
        Err(status) => return status,
    };
    let madt = info.madt as *const MadtInfo;
    let Some(table) = aligned_record(madt) else { return STATE };
    if !table.disjoint(header) || !table.disjoint(output) { return STATE; }
    // SAFETY: the checked MADT inventory is resident and stable by contract.
    let madt = unsafe { &*madt };
    match sequence(info, madt, target, high) {
        Ok(result) => {
            // SAFETY: validated writable output disjoint from both inputs.
            unsafe { out.write(result) };
            0
        }
        Err(status) => status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u32, flags: u32) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[4..8].copy_from_slice(&id.to_le_bytes());
        bytes[8..12].copy_from_slice(&flags.to_le_bytes());
        bytes[12] = 9;
        bytes
    }

    fn fixture(target: u32) -> (ApicInfo, MadtInfo) {
        let info = ApicInfo {
            flags: REQUIRED, mode: XAPIC, base: 0xfee0_0000, bsp: 1,
            processors: 3, eligible: 3, candidates: 2, ..Default::default()
        };
        let mut madt = MadtInfo {
            flags: MADT_FLAG_VALID, local_apic_address: info.base,
            processor_count: 3, ..Default::default()
        };
        madt.processors[0] = row(1, 1);
        madt.processors[1] = row(target, 1);
        madt.processors[2] = row(3, 2);
        (info, madt)
    }

    fn prepare(info: &mut ApicInfo, madt: &MadtInfo, target: u32) -> Result<Sequence, u32> {
        info.madt = madt as *const _ as u64;
        let mut out = Sequence { startup_low_base: 77, ..Default::default() };
        // SAFETY: aligned independent fixtures live for the entire call.
        let status = unsafe { apic_prepare_startup_sequence(info, target, &mut out) };
        if status == 0 { return Ok(out); }
        assert_eq!(out, Sequence { startup_low_base: 77, ..Default::default() });
        Err(status)
    }

    #[test]
    fn encode_both_destination_formats_and_leave_vector_zero() {
        let (mut info, madt) = fixture(2);
        assert_eq!(prepare(&mut info, &madt, 2), Ok(Sequence {
            mode: 1, destination_id: 2, destination_high: 2 << 24,
            init_assert_low: 0xc500, init_deassert_low: 0x8500, startup_low_base: 0x600,
        }));
        assert_eq!(prepare(&mut info, &madt, 255), Err(UNSUPPORTED));
        let (mut info, madt) = fixture(0x1234_5678);
        info.mode = X2APIC;
        info.flags |= X2_FLAG;
        assert_eq!(prepare(&mut info, &madt, 0x1234_5678).unwrap().destination_high, 0x1234_5678);
    }

    #[test]
    fn reject_output_that_starts_before_and_overlaps_the_madt() {
        #[repr(C)]
        struct Storage { prefix: [u64; 2], table: MadtInfo }
        let (mut info, table) = fixture(2);
        let mut storage = Storage { prefix: [0; 2], table };
        info.madt = core::ptr::addr_of!(storage.table) as u64;
        let output = core::ptr::addr_of_mut!(storage).cast::<Sequence>();
        // SAFETY: the candidate output lies within live writable storage.
        // The overlapping intervals must be rejected before publication.
        assert_eq!(unsafe { apic_prepare_startup_sequence(&info, 2, output) }, STATE);
        assert_eq!(storage.prefix, [0; 2]);
        assert_eq!(storage.table.flags, MADT_FLAG_VALID);
    }

    #[test]
    fn reject_stale_and_ambiguous_topology_without_writing() {
        let (mut info, mut madt) = fixture(2);
        assert_eq!(prepare(&mut info, &madt, 1), Err(INVALID));
        assert_eq!(prepare(&mut info, &madt, 3), Err(INVALID));
        info.candidates = 1;
        assert_eq!(prepare(&mut info, &madt, 2), Err(STATE));
        info.candidates = 2;
        madt.processors[2] = row(1, 2);
        assert_eq!(prepare(&mut info, &madt, 2), Err(DUPLICATE));
        madt.processors[2] = row(3, 4);
        assert_eq!(prepare(&mut info, &madt, 2), Err(STATE));
        madt.processors[2] = row(3, 2);
        madt.processors[0] = row(1, 2);
        assert_eq!(prepare(&mut info, &madt, 2), Err(ID_MISMATCH));
    }
}
