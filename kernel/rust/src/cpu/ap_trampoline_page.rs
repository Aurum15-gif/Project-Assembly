//! Layout of the processor start-up page: a 32-byte header, a mailbox that
//! carries one launch request, then code. `boot/ap_trampoline.rs` is the page
//! itself and `ap_trampoline_prepare` fills its mailbox; both use this file.

pub const IMAGE_SIZE: u64 = 4096;
pub const HEADER_OFFSET: u64 = 16;
pub const MAILBOX_OFFSET: u64 = 64;
pub const MAGIC: u32 = 0x5052_5441;
pub const VERSION: u16 = 1;
pub const HEADER_SIZE: u16 = 32;
pub const MAILBOX_SIZE: u32 = 80;
pub const HEADER_FLAGS: u32 = 0;
pub const STATE_EMPTY: u32 = 0;
pub const STATE_READY: u32 = 1;
pub const ERROR_NONE: u32 = 0;
pub const FLAG_NXE: u32 = 1;
pub const STATE_CLAIMED: u32 = 2;
pub const STATE_LONG_MODE: u32 = 3;
pub const STATE_FAILED: u32 = 0x8000_0000;
pub const ERROR_HEADER: u32 = 1;
pub const ERROR_MAILBOX: u32 = 2;
pub const ERROR_CPU_FEATURE: u32 = 4;
pub const ERROR_CR3: u32 = 5;
pub const ERROR_CANONICAL: u32 = 6;
pub const ERROR_STACK: u32 = 7;
pub const ERROR_APIC_STATE: u32 = 8;
pub const ERROR_LA57: u32 = 9;

pub mod header {
    pub const MAGIC: u64 = 0;
    pub const VERSION: u64 = 4;
    pub const HEADER_SIZE: u64 = 6;
    pub const IMAGE_SIZE: u64 = 8;
    pub const MAILBOX_OFFSET: u64 = 12;
    pub const MAILBOX_SIZE: u64 = 16;
    pub const ENTRY_OFFSET: u64 = 20;
    pub const FLAGS: u64 = 24;
    pub const RESERVED: u64 = 28;
}

pub mod mailbox {
    pub const STATE: u64 = 0;
    pub const ERROR: u64 = 4;
    pub const APIC_ID: u64 = 8;
    pub const MODE: u64 = 12;
    pub const CR3_LOW: u64 = 16;
    pub const VIRTUAL_ADDRESS_BITS: u64 = 20;
    pub const FLAGS: u64 = 24;
    pub const RESERVED: u64 = 28;
    pub const STACK_TOP: u64 = 32;
    pub const ENTRY: u64 = 40;
    pub const CPU_LOCAL: u64 = 48;
    pub const LAUNCH_GENERATION: u64 = 56;
    pub const ROOT_GENERATION: u64 = 64;
    pub const LOCAL_APIC_BASE: u64 = 72;
}
