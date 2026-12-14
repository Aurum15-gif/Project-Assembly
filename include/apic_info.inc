; Project Assembly BSP Local APIC discovery, fixed-IPI transport, and
; startup-sequence ABI. Discovery/planning remain read-only. The fixed TLB-IPI
; sender uses only the already-enabled BSP APIC mode; the separate bounded INIT
; sender requires the owner lock and the caller-authorized xAPIC mapping or
; x2APIC MSR path. Neither routine enables APIC mode or sends a SIPI.

%define APIC_INFO_FLAG_VALID             (1 << 0)
%define APIC_INFO_FLAG_ENABLED           (1 << 1)
%define APIC_INFO_FLAG_BSP               (1 << 2)
%define APIC_INFO_FLAG_X2APIC             (1 << 3)
%define APIC_INFO_FLAG_TOPOLOGY_COMPLETE (1 << 4)
%define APIC_INFO_FLAG_MASK              0x1F

%define APIC_MODE_XAPIC                  1
%define APIC_MODE_X2APIC                 2

%define APIC_STATUS_OK                   0
%define APIC_STATUS_INVALID              1
%define APIC_STATUS_UNSUPPORTED          2
%define APIC_STATUS_STATE                3
%define APIC_STATUS_ID_MISMATCH          4
%define APIC_STATUS_BASE_MISMATCH        5
%define APIC_STATUS_DUPLICATE            6
%define APIC_STATUS_CAPACITY             7
%define APIC_STATUS_LOCK                 8
%define APIC_STATUS_TIMEOUT              9
%define APIC_STATUS_TRANSPORT            10

%define APIC_MSR_BASE                    0x1B
%define APIC_MSR_X2APIC_ID               0x802
%define APIC_MSR_X2APIC_ICR              0x830
%define APIC_MSR_X2APIC_EOI              0x80B
%define APIC_XAPIC_ICR_LOW_OFFSET        0x300
%define APIC_XAPIC_ICR_HIGH_OFFSET       0x310
%define APIC_XAPIC_EOI_OFFSET            0x0B0
%define APIC_ICR_FIXED_ASSERT_EDGE       0x00004000
%define APIC_ICR_DELIVERY_STATUS         (1 << 12)
%define APIC_ICR_POLL_BUDGET             0x00100000
%define APIC_BASE_PHYSICAL_MASK          0x0000000FFFFFF000
%define APIC_BASE_ALLOWED_MASK           (APIC_BASE_PHYSICAL_MASK | 0xD00)

%define APIC_ICR_INIT_ASSERT             0x0000C500
%define APIC_ICR_INIT_DEASSERT           0x00008500
%define APIC_ICR_STARTUP_BASE            0x00000600
%define APIC_INIT_DELAY_PIT_TICKS         11932
%define APIC_INIT_DELAY_POLL_BUDGET      0x01000000
%define APIC_SIPI_DELAY_PIT_TICKS         239
%define APIC_SIPI_DELAY_POLL_BUDGET       0x01000000

struc APIC_INFO
    .flags:                         resd 1
    .mode:                          resd 1
    .local_apic_base:               resq 1
    .bsp_apic_id:                   resd 1
    .processor_count:               resd 1
    .ap_candidate_count:            resd 1
    .eligible_processor_count:      resd 1
    .madt_info:                     resq 1
    .reserved1:                     resq 1
endstruc

%if APIC_INFO_size != 48
    %error "APIC_INFO must remain exactly 48 bytes"
%endif

struc APIC_IPI_SEQUENCE
    .mode:                          resd 1
    .destination_id:                resd 1
    .destination_high:              resd 1
    .init_assert_low:               resd 1
    .init_deassert_low:             resd 1
    .startup_low_base:              resd 1
endstruc

%if APIC_IPI_SEQUENCE_size != 24
    %error "APIC_IPI_SEQUENCE must remain exactly 24 bytes"
%endif

; apic_probe_bsp(RDI=CPU_INFO*, RSI=MADT_INFO*, RDX=APIC_INFO*)
; -> APIC_STATUS_*. Reads IA32_APIC_BASE and, in x2APIC mode, IA32_X2APIC_APICID.
; Requires APIC+MSR CPUID support, APIC enabled, BSP flag set, valid/untruncated
; MADT, exact MADT/MSR physical-base agreement, and exactly one enabled BSP ID.
;
; apic_prepare_startup_sequence(RDI=APIC_INFO*, RSI=destination APIC ID,
;                               RDX=APIC_IPI_SEQUENCE*) -> APIC_STATUS_*.
; Produces INIT/SIPI template fields only; the SIPI vector remains zero here.
; ap_trampoline_prepare fills the vector only after low-page and root proofs.
; No hardware register is written.
;
; apic_send_fixed_ipi(RDI=APIC_INFO*, RSI=destination APIC ID, EDX=vector)
; -> APIC_STATUS_*. Only PAGING_SMP_VECTOR_TLB is accepted. Caller must have
; IF=0 and own the global paging mutation lock. Delivery polling is bounded.
;
; apic_send_init_sequence(RDI=APIC_INFO*, RSI=prepared APIC_IPI_SEQUENCE*)
; -> APIC_STATUS_*. Requires IF=0 and the owner-verified mutation lock. Sends
; INIT assert/deassert with finite ICR polling and two bounded 10-ms PIT-channel-2
; delays.
;
; apic_send_startup_sequence(RDI=APIC_INFO*, RSI=prepared APIC_IPI_SEQUENCE*,
;                            RDX=prepared AP_TRAMPOLINE_REQUEST*)
; -> APIC_STATUS_*. Requires a READY mailbox published by ap_trampoline_prepare,
; the exact low-memory SIPI vector, IF=0, the owner lock, and one online BSP.
; Sends two fixed SIPIs with bounded ICR polling and a 200-us PIT interval.
;
; apic_send_tlb_ipi is the PAGING_SMP_INFO.send_ipi callback. It validates the
; destination descriptor/request generation, then delegates to the fixed-IPI
; sender. It never takes the mutation lock or edits the mailbox.
