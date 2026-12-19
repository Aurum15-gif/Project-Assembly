//! FADT summary shared with NASM callers. Mirrors `FADT_INFO` in
//! include/fadt_info.inc; compile-time assertions keep the layouts in step.

use core::mem::{offset_of, size_of};

pub const FADT_FLAG_VALID: u32 = 1 << 0;
pub const FADT_FLAG_HW_REDUCED: u32 = 1 << 1;
pub const FADT_FLAG_DSDT_VALID: u32 = 1 << 2;
pub const FADT_FLAG_PM_TIMER_GAS: u32 = 1 << 3;
pub const FADT_FLAG_PM_TIMER_GAS_INVALID: u32 = 1 << 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FadtInfo {
    pub flags: u32,
    pub fadt_flags: u32,
    pub revision: u8,
    pub minor_version: u8,
    pub pm_timer_length: u8,
    pub pm1_event_length: u8,
    pub pm1_control_length: u8,
    pub reserved0: u8,
    pub sci_interrupt: u16,
    pub pm1a_event_block: u32,
    pub pm1b_event_block: u32,
    pub pm1a_control_block: u32,
    pub pm1b_control_block: u32,
    pub pm_timer_block: u32,
    pub reserved1: u32,
    pub dsdt_address: u64,
    pub facs_address: u64,
    pub pm_timer_gas_space_id: u8,
    pub pm_timer_gas_bit_width: u8,
    pub pm_timer_gas_bit_offset: u8,
    pub pm_timer_gas_access_size: u8,
    pub reserved2: u32,
    pub pm_timer_gas_address: u64,
    pub dsdt_length: u32,
    pub dsdt_aml_length: u32,
    pub dsdt_aml_address: u64,
}

const _: () = {
    assert!(size_of::<FadtInfo>() == 88);
    assert!(offset_of!(FadtInfo, revision) == 8);
    assert!(offset_of!(FadtInfo, sci_interrupt) == 14);
    assert!(offset_of!(FadtInfo, pm1a_event_block) == 16);
    assert!(offset_of!(FadtInfo, pm_timer_block) == 32);
    assert!(offset_of!(FadtInfo, dsdt_address) == 40);
    assert!(offset_of!(FadtInfo, facs_address) == 48);
    assert!(offset_of!(FadtInfo, pm_timer_gas_space_id) == 56);
    assert!(offset_of!(FadtInfo, pm_timer_gas_address) == 64);
    assert!(offset_of!(FadtInfo, dsdt_length) == 72);
    assert!(offset_of!(FadtInfo, dsdt_aml_address) == 80);
};
