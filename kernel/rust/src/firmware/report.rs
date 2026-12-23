//! Read the firmware tables that nothing needs before the kernel's own page
//! tables are live, and report what they hold.

use core::ffi::CStr;

const PCIE_READY: &CStr = c"Project Rust: PCIe ECAM allocation inventory complete; windows not mapped\r\n";
const PCIE_PARTIAL: &CStr =
    c"Project Rust: PCIe ECAM inventory partial; invalid/overlapping or excess windows excluded\r\n";
const PCIE_EMPTY: &CStr = c"Project Rust: ACPI MCFG table has no valid ECAM windows\r\n";
const PCIE_INVALID: &CStr = c"Project Rust: ACPI MCFG table failed validation\r\n";
const PCIE_ABSENT: &CStr = c"Project Rust: ACPI MCFG table not present\r\n";
const POWER_READY: &CStr = c"Project Rust: FADT metadata parsed\r\n";
const POWER_INVALID: &CStr = c"Project Rust: FADT parse failed validation\r\n";
const POWER_ABSENT: &CStr = c"Project Rust: FADT not present\r\n";
const AML_READY: &CStr = c"Project Rust: AML namespace inventory complete\r\n";
const AML_PARTIAL: &CStr = c"Project Rust: AML namespace inventory partial or limited\r\n";
const AML_ABSENT: &CStr = c"Project Rust: no validated AML tables available\r\n";

/// The PCI Express report. `entries` is `None` if the table is invalid.
fn pcie(entries: Option<u32>, partial: bool) -> &'static CStr {
    match entries {
        None => PCIE_INVALID,
        Some(0) => PCIE_EMPTY,
        Some(_) if partial => PCIE_PARTIAL,
        Some(_) => PCIE_READY,
    }
}

/// The report on the firmware's bytecode tables. `tables` is `None` if they
/// could not be read.
fn bytecode(tables: Option<u32>, partial: bool) -> &'static CStr {
    match tables {
        None | Some(0) => AML_ABSENT,
        Some(_) if partial => AML_PARTIAL,
        Some(_) => AML_READY,
    }
}

#[cfg(target_os = "none")]
pub(crate) mod kernel {
    use super::*;
    use crate::acpi_info::AcpiInfo;
    use crate::fadt_info::FadtInfo;
    use crate::firmware::aml::{aml_inventory_system_tables, System, PARTIAL};
    use crate::firmware::fadt::fadt_parse;
    use crate::boot_info::BootInfo;
    use crate::firmware::mcfg::mcfg_parse;
    use crate::mcfg_info::{McfgInfo, MCFG_FLAG_PARTIAL};
    use crate::serial::hardware::arch_serial_write;
    use core::mem::zeroed;
    use core::ptr::{addr_of, addr_of_mut};

    /// What the tables hold. Too large for the start-up stack.
    struct Tables {
        pcie: McfgInfo,
        power: FadtInfo,
        bytecode: System,
    }

    // SAFETY: the records hold only integers.
    static mut TABLES: Tables = unsafe { zeroed() };

    fn print(text: &'static CStr) {
        // SAFETY: the serial port is ready, and the text ends in a zero.
        unsafe { arch_serial_write(text.as_ptr().cast()) };
    }

    /// Read and report the PCI Express, power-management and bytecode tables.
    ///
    /// # Safety
    /// Only the boot processor runs, once per boot, while the firmware's page
    /// tables are live. Both records are resident and already checked, and
    /// so is every table address in `acpi`.
    #[no_mangle]
    pub unsafe extern "sysv64" fn kernel_firmware_tables_report(acpi: *const AcpiInfo, boot: *const BootInfo) {
        let tables = addr_of_mut!(TABLES);
        // SAFETY: `tables` is used only here, and the caller vouches for the
        // two records and the tables that they name. An absent FADT leaves zeros.
        unsafe {
            let address = addr_of!((*acpi).mcfg_address).read();
            print(if address == 0 {
                PCIE_ABSENT
            } else {
                let info = addr_of_mut!((*tables).pcie);
                let valid = mcfg_parse(address as *const u8, info) == 0;
                pcie(valid.then_some((*info).entry_count), (*info).flags & MCFG_FLAG_PARTIAL != 0)
            });

            let power = addr_of_mut!((*tables).power);
            let address = addr_of!((*acpi).fadt_address).read();
            print(if address == 0 {
                POWER_ABSENT
            } else if fadt_parse(address as *const u8, power, (*boot).map, (*boot).bytes, (*boot).stride) == 0 {
                POWER_READY
            } else {
                POWER_INVALID
            });

            let info = addr_of_mut!((*tables).bytecode);
            let valid = aml_inventory_system_tables(acpi, power, info) == 0;
            crate::firmware::power::kernel::remember(&*acpi, &*power);
            print(bytecode(valid.then_some((*info).tables), (*info).flags & PARTIAL != 0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcie_reports() {
        assert_eq!(pcie(None, true), PCIE_INVALID);
        assert_eq!(pcie(Some(0), true), PCIE_EMPTY);
        assert_eq!(pcie(Some(1), true), PCIE_PARTIAL);
        assert_eq!(pcie(Some(1), false), PCIE_READY);
    }

    #[test]
    fn bytecode_reports() {
        assert_eq!(bytecode(None, false), AML_ABSENT);
        assert_eq!(bytecode(Some(0), true), AML_ABSENT);
        assert_eq!(bytecode(Some(2), true), AML_PARTIAL);
        assert_eq!(bytecode(Some(2), false), AML_READY);
    }
}
