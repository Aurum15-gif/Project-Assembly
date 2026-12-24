//! `arch_verify_user_descriptors() -> EAX=0|1`: a read-only check of the
//! live BSP descriptor state before any user-mode transition.
//!
//! IF must be clear. GDTR must name the kernel's `gdt64`, whose user data and
//! two user code slots hold the exact DPL3 descriptors the RPL3
//! selectors name; TR must be the BSP TSS, marked busy, with RSP0 at the
//! 16-byte-aligned `privilege_stack_top` and no I/O bitmap. IDTR must name
//! the 256-gate `IDT_TABLE`, whose only user-callable entry is the DPL3
//! vector-0x80 interrupt gate in the kernel code segment.

pub const KERNEL_CS_SELECTOR: u16 = 0x08;
/// The numbers for programs are those of Linux, which some programs know.
pub const USER32_CS_SELECTOR: u16 = 0x23;
pub const USER_DS_SELECTOR: u16 = 0x2B;
pub const USER_CS_SELECTOR: u16 = 0x33;
pub const TSS_SELECTOR: u16 = 0x40;
pub const GDT_BYTES: u16 = 16 * 8;
pub const GDT_USER32_CODE_OFFSET: usize = 32;
pub const GDT_USER_DATA_OFFSET: usize = 40;
pub const GDT_USER_CODE_OFFSET: usize = 48;
pub const GDT_TSS_OFFSET: usize = 64;
/// The first of three entries in which 32-bit programs say where a thread's own data are.
pub const GDT_THREAD_ENTRY: usize = 12;
/// Code of a 32-bit program, which `int 0x80` enters the kernel from.
pub const GDT_USER32_CODE_DESCRIPTOR: u64 = 0x00CF_FB00_0000_FFFF;
pub const GDT_USER_CODE_DESCRIPTOR: u64 = 0x00AF_FB00_0000_FFFF;
pub const GDT_USER_DATA_DESCRIPTOR: u64 = 0x00CF_F300_0000_FFFF;
pub const GDT_TSS_ACCESS_BUSY: u8 = 0x8B;
pub const IDT_GATE_BYTES: usize = 16;
pub const IDT_BYTES: u16 = 256 * 16;
pub const IDT_USER_GATE_ATTR: u8 = 0xEE;
pub const USER_SYSCALL_VECTOR: usize = 0x80;
pub const TSS_SIZE: u16 = 104;
const INTERRUPT_FLAG: u64 = 1 << 9;

/// The live state the check reads.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    pub rflags: u64,
    pub gdtr: (u16, u64),
    pub idtr: (u16, u64),
    pub task_register: u16,
    /// The kernel's own tables and stack top.
    pub gdt_address: u64,
    pub idt_address: u64,
    pub privilege_stack_top: u64,
    pub gdt: &'a [u8],
    pub syscall_gate: &'a [u8],
    pub tss_rsp0: u64,
    pub tss_io_map_base: u16,
}

fn word_u64(bytes: &[u8], at: usize) -> Option<u64> {
    bytes.get(at..at.checked_add(8)?)?.try_into().ok().map(u64::from_le_bytes)
}

/// See the module documentation.
pub fn verify(state: &Snapshot) -> bool {
    let gate = state.syscall_gate;
    // The selectors must name their exact GDT slots with RPL=3.
    let selectors = USER_DS_SELECTOR == (GDT_USER_DATA_OFFSET as u16 | 3)
        && USER_CS_SELECTOR == (GDT_USER_CODE_OFFSET as u16 | 3)
        && USER32_CS_SELECTOR == (GDT_USER32_CODE_OFFSET as u16 | 3);
    state.rflags & INTERRUPT_FLAG == 0
        && state.gdtr == (GDT_BYTES - 1, state.gdt_address)
        && selectors
        && word_u64(state.gdt, GDT_USER_DATA_OFFSET) == Some(GDT_USER_DATA_DESCRIPTOR)
        && word_u64(state.gdt, GDT_USER_CODE_OFFSET) == Some(GDT_USER_CODE_DESCRIPTOR)
        && word_u64(state.gdt, GDT_USER32_CODE_OFFSET) == Some(GDT_USER32_CODE_DESCRIPTOR)
        && state.task_register == TSS_SELECTOR
        && state.gdt.get(GDT_TSS_OFFSET + 5) == Some(&GDT_TSS_ACCESS_BUSY)
        && state.tss_rsp0 == state.privilege_stack_top
        && state.tss_rsp0 & 15 == 0
        && state.tss_io_map_base == TSS_SIZE
        && state.idtr == (IDT_BYTES - 1, state.idt_address)
        && gate.get(2..4) == Some(&KERNEL_CS_SELECTOR.to_le_bytes()[..])
        && gate.get(4) == Some(&0)
        && gate.get(5) == Some(&IDT_USER_GATE_ATTR)
        && gate.get(12..16) == Some(&[0u8; 4][..])
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    use crate::cpu::descriptor_storage::{gdt64, IDT_TABLE, tss64};
    extern "C" {
        static privilege_stack_top: u8;
    }

    /// Read a descriptor-table register image (limit, base).
    fn table_register(idt: bool) -> (u16, u64) {
        let mut image = [0u8; 10];
        // SAFETY: SGDT/SIDT store 10 bytes into the local buffer.
        unsafe {
            if idt {
                core::arch::asm!("sidt [{}]", in(reg) image.as_mut_ptr(), options(nostack, preserves_flags));
            } else {
                core::arch::asm!("sgdt [{}]", in(reg) image.as_mut_ptr(), options(nostack, preserves_flags));
            }
        }
        let [l0, l1, b0, b1, b2, b3, b4, b5, b6, b7] = image;
        (u16::from_le_bytes([l0, l1]), u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))
    }

    pub fn snapshot_and_verify() -> bool {
        let rflags: u64;
        let task_register: u16;
        // SAFETY: reads RFLAGS and TR only.
        unsafe {
            core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(preserves_flags));
            core::arch::asm!("str {0:x}", out(reg) task_register, options(nomem, nostack, preserves_flags));
        }
        let gdt_address = address!(gdt64);
        let idt_address = address!(IDT_TABLE);
        let tss = address!(tss64);
        // SAFETY: the kernel's resident GDT, IDT and TSS.
        let (gdt, syscall_gate, tss_rsp0, tss_io_map_base) = unsafe {
            (
                core::slice::from_raw_parts(gdt_address as *const u8, GDT_BYTES as usize),
                core::slice::from_raw_parts(
                    (idt_address + (USER_SYSCALL_VECTOR * IDT_GATE_BYTES) as u64) as *const u8,
                    IDT_GATE_BYTES,
                ),
                core::ptr::read_unaligned((tss + 4) as *const u64),
                core::ptr::read_unaligned((tss + 102) as *const u16),
            )
        };
        verify(&Snapshot {
            rflags,
            gdtr: table_register(false),
            idtr: table_register(true),
            task_register,
            gdt_address,
            idt_address,
            privilege_stack_top: address!(privilege_stack_top),
            gdt,
            syscall_gate,
            tss_rsp0,
            tss_io_map_base,
        })
    }
}

/// See the module documentation.
#[cfg(target_os = "none")]
pub extern "sysv64" fn arch_verify_user_descriptors() -> u32 {
    u32::from(!kernel::snapshot_and_verify())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tables() -> ([u8; 128], [u8; 16]) {
        let mut gdt = [0u8; 128];
        gdt[32..40].copy_from_slice(&GDT_USER32_CODE_DESCRIPTOR.to_le_bytes());
        gdt[40..48].copy_from_slice(&GDT_USER_DATA_DESCRIPTOR.to_le_bytes());
        gdt[48..56].copy_from_slice(&GDT_USER_CODE_DESCRIPTOR.to_le_bytes());
        gdt[69] = GDT_TSS_ACCESS_BUSY;
        let mut gate = [0u8; 16];
        gate[2..4].copy_from_slice(&KERNEL_CS_SELECTOR.to_le_bytes());
        gate[5] = IDT_USER_GATE_ATTR;
        gate[8] = 0xFF; // handler offset bits are not checked
        (gdt, gate)
    }

    fn snapshot<'a>(gdt: &'a [u8], gate: &'a [u8]) -> Snapshot<'a> {
        Snapshot {
            rflags: 0x2,
            gdtr: (127, 0x1000),
            idtr: (4095, 0x2000),
            task_register: TSS_SELECTOR,
            gdt_address: 0x1000,
            idt_address: 0x2000,
            privilege_stack_top: 0x9000,
            gdt,
            syscall_gate: gate,
            tss_rsp0: 0x9000,
            tss_io_map_base: TSS_SIZE,
        }
    }

    #[test]
    fn exact_descriptor_state_passes_and_every_change_fails() {
        let (gdt, gate) = tables();
        assert!(verify(&snapshot(&gdt, &gate)));
        let edits: [&dyn Fn(&mut Snapshot); 8] = [
            &|s| s.rflags |= 1 << 9,
            &|s| s.gdtr.0 = 63,
            &|s| s.gdtr.1 = 0x1008,
            &|s| s.task_register = 0x30,
            &|s| { s.tss_rsp0 = 0x9008; s.privilege_stack_top = 0x9008; },
            &|s| s.tss_io_map_base = 0,
            &|s| s.idtr.0 = 2047,
            &|s| s.idtr.1 = 0,
        ];
        for edit in edits {
            let mut state = snapshot(&gdt, &gate);
            edit(&mut state);
            assert!(!verify(&state));
        }
        let mut wrong_gdt = gdt;
        wrong_gdt[45] = 0x89; // available, not busy
        assert!(!verify(&snapshot(&wrong_gdt, &gate)));
        let mut kernel_code = gdt;
        kernel_code[37] = 0x9B; // DPL0 code in the user slot
        assert!(!verify(&snapshot(&kernel_code, &gate)));
        let mut trap = gate;
        trap[5] = 0x8E; // DPL0 gate
        assert!(!verify(&snapshot(&gdt, &trap)));
        let mut ist = gate;
        ist[4] = 1;
        assert!(!verify(&snapshot(&gdt, &ist)));
        let mut high = gate;
        high[12] = 1;
        assert!(!verify(&snapshot(&gdt, &high)));
    }
}
