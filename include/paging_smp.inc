; Project Assembly bounded SMP coordination ABI.
; The global paging mutation lock is an owner-aware, non-blocking try-lock.
; Contenders fail with BUSY rather than spin with interrupts disabled. The
; BSP startup installs the fixed TLB-IPI transport and IDT vector before
; enabling SMP admission. APs remain PRESENT/OFFLINE until separately started.

%define PAGING_SMP_MAX_CPUS                 64
%define PAGING_SMP_VECTOR_TLB               0xF1
%define PAGING_SMP_FLAG_VALID               (1 << 0)
%define PAGING_SMP_FLAG_READY               (1 << 1)
%define PAGING_SMP_FLAG_SHOOTDOWN_PENDING   (1 << 2)
%define PAGING_SMP_FLAG_POISONED            (1 << 3)
%define PAGING_SMP_FLAG_HAS_IPI             (1 << 4)
%define PAGING_SMP_FLAG_MASK                0x1F

%define PAGING_SMP_CPU_FLAG_VALID           (1 << 0)
%define PAGING_SMP_CPU_FLAG_PRESENT         (1 << 1)
%define PAGING_SMP_CPU_FLAG_BSP             (1 << 2)
%define PAGING_SMP_CPU_FLAG_ONLINE          (1 << 3)
%define PAGING_SMP_CPU_FLAG_MASK            0x0F

%define PAGING_SMP_SCOPE_PAGE               1
%define PAGING_SMP_SCOPE_ROOT               2
%define PAGING_SMP_SCOPE_GLOBAL             3

%define PAGING_SMP_STATUS_OK                0
%define PAGING_SMP_STATUS_INVALID           1
%define PAGING_SMP_STATUS_STATE             2
%define PAGING_SMP_STATUS_BUSY              3
%define PAGING_SMP_STATUS_CAPACITY           4
%define PAGING_SMP_STATUS_DUPLICATE          5
%define PAGING_SMP_STATUS_NOT_FOUND          6
%define PAGING_SMP_STATUS_ROOT               7
%define PAGING_SMP_STATUS_GENERATION         8
%define PAGING_SMP_STATUS_TRANSPORT          9
%define PAGING_SMP_STATUS_PENDING           10
%define PAGING_SMP_STATUS_TIMEOUT            11
%define PAGING_SMP_STATUS_ACK                12
%define PAGING_SMP_STATUS_OWNER              13
%define PAGING_SMP_STATUS_UNSUPPORTED        14

%define PAGING_SMP_INIT_CONTEXT_VALID        1

struc PAGING_SMP_CPU
    .apic_id:                   resd 1
    .flags:                     resd 1
    .active_root_physical:       resq 1
    .active_root_generation:     resq 1
    .request_generation:         resq 1
    .acknowledge_generation:     resq 1
    .request_root_physical:      resq 1
    .request_virtual_address:    resq 1
    .request_root_generation:    resq 1
    .request_scope:              resd 1
    .last_error:                 resd 1
    .virtual_address_bits:       resd 1
    .level_count:                resd 1
    .paging_flags:               resd 1
    .reserved:                   resd 1
    .padding:                    resb 40
endstruc

%if PAGING_SMP_CPU_size != 128
    %error "PAGING_SMP_CPU must remain exactly 128 bytes"
%endif

struc PAGING_SMP_INFO
    .flags:                     resd 1
    .cpu_count:                 resd 1
    .capacity:                  resd 1
    .online_count:              resd 1
    .cpus_pointer:              resq 1
    .root_set:                  resq 1
    .generation:                resq 1
    .next_shootdown_generation: resq 1
    .pending_generation:        resq 1
    .pending_root_physical:     resq 1
    .pending_root_generation:   resq 1
    .pending_virtual_address:   resq 1
    .pending_target_mask:       resq 1
    .pending_ack_mask:          resq 1
    .pending_scope:             resd 1
    .pending_count:             resd 1
    .send_ipi:                  resq 1
    .send_cookie:               resq 1
endstruc

%if PAGING_SMP_INFO_size != 120
    %error "PAGING_SMP_INFO must remain exactly 120 bytes"
%endif

struc PAGING_SMP_INIT_CONTEXT
    .madt_info:                 resq 1
    .smp_info:                  resq 1
    .cpus_pointer:              resq 1
    .capacity:                  resd 1
    .flags:                     resd 1
    .root_set:                  resq 1
    .reserved:                  resq 1
endstruc

%if PAGING_SMP_INIT_CONTEXT_size != 48
    %error "PAGING_SMP_INIT_CONTEXT must remain exactly 48 bytes"
%endif

; `send_ipi` callback ABI:
;   RDI=destination APIC ID, RSI=PAGING_SMP_VECTOR_TLB,
;   RDX=shootdown generation, RCX=destination PAGING_SMP_CPU *,
;   R8=send_cookie. Return EAX=1 only when the IPI was queued.
; The callback must not acquire the global mutation lock or modify mailbox data.
; It is installed once while exactly one CPU (the BSP) is online and is immutable
; after AP admission. CPU-online operations require both HAS_IPI and a nonzero
; callback pointer; this prevents a forged flag from authorizing AP execution.

; paging_global_lock_is_held_by(RDI=expected owner APIC ID) -> EAX=1/0.
; Read-only cross-CPU query. Requires IF=0 on the querying CPU and verifies
; both the global lock state and the APIC_ID+1 owner sidecar. This is intended
; for a BSP-held lock around a remote AP's bounded read-only validation; it does
; not transfer ownership or authorize the querying AP to mutate shared state.

; paging_smp_init(RDI=PAGING_SMP_INIT_CONTEXT *) -> PAGING_SMP_STATUS_*.
; Enumerates MADT-enabled / online-capable processors, requires the current
; processor to appear exactly once, registers it as the BSP, and records its
; live CR3 root. Other CPUs remain PRESENT but OFFLINE until AP startup calls
; paging_smp_cpu_online. Requires IF=0 and owns the shared mutation lock.

; paging_smp_bsp_root_handoff(RDI=info, RSI=BSP APIC ID,
;   RDX=active kernel root PA, RCX=root-set generation).
; BSP root inventory handoff after a validated root-set operation changes CR3.
; Requires IF=0, the owned mutation lock, exactly one online BSP, no installed
; IPI callback, an empty mailbox, and the registered active kernel-covered root
; matching live CR3. Rebases the BSP descriptor without recursively requiring
; the general reclamation gate. Used for initial kernel-root activation and the
; bounded M211 process-root round trip; not a multi-CPU switch protocol.
; paging_smp_cpu_online(RDI=info, RSI=APIC ID, RDX=root PA, RCX=root-set generation).
; May only be called by the CPU whose APIC ID is RSI, with IF=0. The root must
; already have an ACTIVE|FIRMWARE_COVERED or ACTIVE|KERNEL_COVERED descriptor
; state; registered inactive roots are never treated as executing until a
; separate activation protocol exists.

; paging_smp_cpu_set_root(RDI=info, RSI=APIC ID, RDX=root PA, RCX=root-set generation).
; Must be called by that CPU while holding the global mutation lock as part of
; the future CR3-switch transaction. No CR3 write is performed here.

; paging_smp_cpu_offline(RDI=info, RSI=APIC ID) -> status.
; The caller must already have stopped scheduling work on this CPU. BSP removal
; and removal with an outstanding shootdown request are refused. The CPU must
; already be running the permanent firmware root before it is removed from the
; online inventory.

; paging_smp_tlb_shootdown(RDI=info, RSI=root PA, RDX=root generation,
;                           RCX=virtual address, R8=scope, R9=spin budget).
; Caller holds the owner-verified global mutation lock after changing the
; relevant PTE(s), or requests an explicit GLOBAL flush for a CPU/root
; transition barrier. TIMEOUT/TRANSPORT leaves a pending generation recorded;
; physical page reclamation and further mapping mutations remain blocked until
; paging_smp_tlb_shootdown_poll acknowledges every target CPU.

; paging_smp_handle_tlb_ipi(RDI=the current CPU's PAGING_SMP_CPU *).
; Called by the future APIC interrupt vector with interrupts disabled. It does
; not take the global lock. It validates CR3/root generations, performs the
; requested invalidation locally, then publishes acknowledge_generation.
