; Project Assembly - verified, read-only PCIe ECAM access ABI.
; The caller supplies the exact handle returned by
; pcie_ecam_authorize_resource and a contiguous virtual alias of the selected
; MCFG aperture. The alias must already be installed by a separate mapper.
;
; pcie_ecam_read32(RDI=PCIE_ECAM_READ_CONTEXT *,
;                  RSI=segment, EDX=bus, ECX=device,
;                  R8D=function, R9D=dword register offset)
; -> EAX=PCIE_ECAM_READ_STATUS_*, EDX=config dword on success (zero on error).
;
; Requires IF=0 and the caller to hold paging_global_mutation_lock. The routine
; revalidates the exact MCFG/UC aperture, registry handle, active CR3 snapshot,
; exact physical translation, supervisor/RW/NX permissions, PAT index 3, and
; the complete physical leaf extent before one aligned 32-bit volatile read.
; It never maps, writes, configures, or enables a PCI function.

%define PCIE_ECAM_READ_STATUS_OK          0
%define PCIE_ECAM_READ_STATUS_INVALID     1
%define PCIE_ECAM_READ_STATUS_BUSY        2
%define PCIE_ECAM_READ_STATUS_PAGING      3
%define PCIE_ECAM_READ_STATUS_APERTURE    4
%define PCIE_ECAM_READ_STATUS_HANDLE      5
%define PCIE_ECAM_READ_STATUS_MAPPING     6
%define PCIE_ECAM_READ_STATUS_CACHE       7
%define PCIE_ECAM_READ_STATUS_LEAF        8

struc PCIE_ECAM_READ_CONTEXT
    .mcfg_info:             resq 1
    .cpu_info:              resq 1
    .cache_policy_info:     resq 1
    .mmio_registry:         resq 1
    .mmio_handle:           resq 1
    .table_resolver:        resq 1
    .resolver_cookie:       resq 1
    .mapping_virtual_base:  resq 1 ; VA corresponding to selected MCFG base
    .allocation_index:      resd 1
    .reserved0:             resd 1
    .reserved1:             resq 1
endstruc

%if PCIE_ECAM_READ_CONTEXT_size != 80
    %error "PCIE_ECAM_READ_CONTEXT must remain exactly 80 bytes"
%endif
