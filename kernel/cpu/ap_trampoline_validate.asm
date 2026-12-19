; Project Assembly - AP-local cache qualification gate.
;
; The page and target-root validators are Rust
; (kernel/rust/src/cpu/ap_trampoline_validate.rs). This AP-side gate installs
; the BSP's validated PAT/MTRR state on the AP with caches disabled, then
; captures and compares the AP's actual state before rerunning the root proof.
; It changes only AP-local cache MSRs and the AP's CR0/CR3 cache/TLB state; it
; does not mutate page tables, BSP cache state, APIC registers, allocator
; state, or CPU admission.

BITS 64
DEFAULT REL

%include "boot/uefi/bootinfo.inc"
%include "include/memory_info.inc"
%include "include/paging.inc"
%include "include/cache_policy.inc"
%include "include/ap_trampoline.inc"
%include "include/apic_info.inc"
%include "include/cpu_info.inc"
%include "include/paging_smp.inc"
%include "include/page_allocator.inc"
%include "include/page_access.inc"

EXTERN ap_trampoline_validate_root
EXTERN ap_startup_local_cache_stage
EXTERN ap_startup_mtrr_raw
EXTERN paging_capture_context
EXTERN cache_policy_capture
EXTERN paging_global_lock_is_held_by
EXTERN cpu_detect

SECTION .text
GLOBAL ap_trampoline_validate_local_cache


; AP-local resource/cache qualification. This routine is executed by the target
; AP in long mode, with the requested root already active, before that AP is
; admitted or enters its final kernel routine. It captures CPU_INFO, PAGING_INFO,
; and PAT/MTRR state on the executing AP, then re-runs the complete root/resource
; proof using those local snapshots. This closes the BSP-only cache-state gap:
; a BSP WB result is not treated as evidence that another CPU has compatible
; effective cache state.
;
; RDI = AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT *, EAX=1 on success, 0 on failure.
; All scratch areas are caller-owned, writable, aligned, and pairwise disjoint.
; The BSP must keep the shared allocator/page-table mutation lock held until this
; read-only AP-side proof completes; the function does not acquire that lock.
%macro AP_LOCAL_ADD_REGION 3
    test %2, %2
    jz .local_bad
    mov rax, %2
    mov [rsp + (%1 * 16)], rax
    add rax, %3
    jc .local_bad
    mov [rsp + (%1 * 16) + 8], rax
%endmacro

ap_trampoline_validate_local_cache:
    test rdi, rdi
    jz .local_bad_nostack
    test rdi, 15
    jnz .local_bad_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 568                    ; 19 region pairs + 128-byte request/context copies; aligned
    mov dword [rel ap_startup_local_cache_stage], 1
    mov r12, rdi                    ; local cache context
    mov r13, [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.request]
    mov r14, 0                      ; base AP_TRAMPOLINE_VALIDATE_CONTEXT
    mov r15, [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.cpu_info]
    mov rbx, [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.paging_info]
    mov rbp, [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.cache_policy_info]

    test r13, r13
    jz .local_bad
    test r13, 15
    jnz .local_bad
    mov r14, [r13 + AP_TRAMPOLINE_REQUEST.cookie]
    test r14, r14
    jz .local_bad
    test r14, 7
    jnz .local_bad
    cmp dword [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.flags], AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT_VALID
    jne .local_bad
    cmp qword [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.reserved], 0
    jne .local_bad
    mov eax, [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.mtrr_capacity]
    test eax, eax
    jz .local_bad
    cmp eax, CACHE_POLICY_MAX_VARIABLE_MTRRS
    ja .local_bad

    ; Build checked pointer intervals for context, request, APIC identity,
    ; source context, and every writable scratch object. Reject all pairwise
    ; overlap before cpu_detect/paging_capture_context/cache_policy_capture
    ; may write to scratch storage.
    AP_LOCAL_ADD_REGION 0, r12, AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT_size
    AP_LOCAL_ADD_REGION 1, r13, AP_TRAMPOLINE_REQUEST_size
    AP_LOCAL_ADD_REGION 2, r14, AP_TRAMPOLINE_VALIDATE_CONTEXT_size
    test r15, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 3, r15, CPU_INFO_size
    test rbx, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 4, rbx, PAGING_INFO_size
    test rbp, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 5, rbp, CACHE_POLICY_INFO_size
    mov r10, [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.mtrr_ranges]
    test r10, 7
    jnz .local_bad
    mov ecx, [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.mtrr_capacity]
    imul rcx, CACHE_MTRR_RANGE_size
    AP_LOCAL_ADD_REGION 6, r10, rcx

    ; Writable AP scratch must also be disjoint from every BSP-owned record
    ; that the revalidation reads, including the backing descriptor/owner arrays.
    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.target_paging_info]
    test r10, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 7, r10, PAGING_INFO_size
    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cache_policy_info]
    test r10, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 8, r10, CACHE_POLICY_INFO_size
    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.allocator_info]
    test r10, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 9, r10, PAGE_ALLOCATOR_INFO_size
    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.boot_info]
    test r10, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 10, r10, BOOTINFO_SIZE
    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.memory_map_info]
    test r10, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 11, r10, MEMORY_MAP_INFO_size

    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.memory_map_info]
    test r10, 7
    jnz .local_bad
    mov ecx, [r10 + MEMORY_MAP_INFO.ranges_capacity]
    mov r10, [r10 + MEMORY_MAP_INFO.ranges_pointer]
    cmp ecx, 1
    jb .local_bad
    cmp ecx, MEMORY_MAP_MAX_RANGES
    ja .local_bad
    test r10, 7
    jnz .local_bad
    imul rcx, MEMORY_RANGE_size
    AP_LOCAL_ADD_REGION 12, r10, rcx

    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.memory_map_info]
    test r10, 7
    jnz .local_bad
    mov ecx, [r10 + MEMORY_MAP_INFO.reservations_capacity]
    mov r10, [r10 + MEMORY_MAP_INFO.reservations_pointer]
    cmp ecx, 1
    jb .local_bad
    cmp ecx, MEMORY_MAP_MAX_RESERVATIONS
    ja .local_bad
    test r10, 7
    jnz .local_bad
    imul rcx, MEMORY_RESERVATION_size
    AP_LOCAL_ADD_REGION 13, r10, rcx

    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.allocator_info]
    test r10, 7
    jnz .local_bad
    mov ecx, [r10 + PAGE_ALLOCATOR_INFO.free_range_capacity]
    mov r10, [r10 + PAGE_ALLOCATOR_INFO.free_ranges_pointer]
    cmp ecx, 1
    jb .local_bad
    cmp ecx, PAGE_ALLOCATOR_MAX_FREE_RANGES
    ja .local_bad
    test r10, 7
    jnz .local_bad
    imul rcx, PAGE_FREE_RANGE_size
    AP_LOCAL_ADD_REGION 14, r10, rcx

    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.allocator_info]
    test r10, 7
    jnz .local_bad
    mov ecx, [r10 + PAGE_ALLOCATOR_INFO.owner_capacity]
    mov r10, [r10 + PAGE_ALLOCATOR_INFO.owners_pointer]
    cmp ecx, 1
    jb .local_bad
    cmp ecx, PAGE_ALLOCATOR_MAX_OWNERS
    ja .local_bad
    test r10, 7
    jnz .local_bad
    imul rcx, PAGE_OWNER_RANGE_size
    AP_LOCAL_ADD_REGION 15, r10, rcx

    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cache_policy_info]
    test r10, 7
    jnz .local_bad
    mov ecx, [r10 + CACHE_POLICY_INFO.variable_capacity]
    mov r10, [r10 + CACHE_POLICY_INFO.ranges_pointer]
    cmp ecx, 1
    jb .local_bad
    cmp ecx, CACHE_POLICY_MAX_VARIABLE_MTRRS
    ja .local_bad
    test r10, 7
    jnz .local_bad
    imul rcx, CACHE_MTRR_RANGE_size
    AP_LOCAL_ADD_REGION 16, r10, rcx

    mov r10, [r13 + AP_TRAMPOLINE_REQUEST.apic_info]
    test r10, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 17, r10, APIC_INFO_size
    lea r10, [rel ap_startup_mtrr_raw]
    test r10, 7
    jnz .local_bad
    AP_LOCAL_ADD_REGION 18, r10, CACHE_POLICY_MAX_VARIABLE_MTRRS * 16

    xor r8d, r8d
.local_disjoint_outer:
    cmp r8d, 19
    jae .local_regions_disjoint
    mov eax, r8d
    shl rax, 4
    lea r9, [rsp + rax]
    mov r10, [r9]
    mov r11, [r9 + 8]
    lea ecx, [r8d + 1]
.local_disjoint_inner:
    cmp ecx, 19
    jae .local_disjoint_next
    mov eax, ecx
    shl rax, 4
    lea rdi, [rsp + rax]
    cmp r10, [rdi + 8]
    jae .local_disjoint_pair_ok
    cmp [rdi], r11
    jae .local_disjoint_pair_ok
    jmp .local_bad
.local_disjoint_pair_ok:
    inc ecx
    jmp .local_disjoint_inner
.local_disjoint_next:
    inc r8d
    jmp .local_disjoint_outer
.local_regions_disjoint:
    mov dword [rel ap_startup_local_cache_stage], 2

    ; The BSP, not this AP, must retain ownership of the global mutation lock
    ; while the AP proves its local cache policy and resource mappings. Verify
    ; the lock and APIC_ID+1 owner sidecar against the BSP identity in APIC_INFO.
    mov r10, [r13 + AP_TRAMPOLINE_REQUEST.apic_info]
    mov edi, [r10 + APIC_INFO.bsp_apic_id]
    call paging_global_lock_is_held_by
    test eax, eax
    jz .local_bad
    mov dword [rel ap_startup_local_cache_stage], 3

    ; Detect the executing AP's own features. WB validation requires MSR,
    ; MTRR, PAT, PAE, long mode, and NX support on this exact processor.
    mov rdi, r15
    call cpu_detect
    test eax, eax
    jnz .local_bad
    mov rax, [r15 + CPU_INFO.features]
    mov rdx, (1 << CPU_FEAT_MSR) | (1 << CPU_FEAT_MTRR) | (1 << CPU_FEAT_PAT) | (1 << CPU_FEAT_PAE) | (1 << CPU_FEAT_LONG_MODE) | (1 << CPU_FEAT_NX)
    and rax, rdx
    cmp rax, rdx
    jne .local_bad
    mov dword [rel ap_startup_local_cache_stage], 4

    ; INIT resets the AP's MTRR enable state. While its caches remain disabled,
    ; copy the already validated BSP PAT/fixed/variable MTRR configuration.
    ; The following local capture independently reads back and verifies it.
    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cache_policy_info]
    test dword [r10 + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_VALID
    jz .local_bad
    test dword [r10 + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_MTRR_ENABLED
    jz .local_bad
    mov ecx, 0xFE
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, [r10 + CACHE_POLICY_INFO.mtrr_cap]
    jne .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x60

    ; Disable caching before changing MTRRs. INIT already set CD; force NW
    ; clear, flush, disable MTRRs, then program all fixed/variable slots.
    mov rax, cr0
    or rax, (1 << 30)
    and rax, ~(1 << 29)
    mov cr0, rax
    wbinvd
    mov ecx, 0x2FF
    rdmsr
    and eax, ~(1 << 11)
    xor edx, edx
    wrmsr

    test dword [r10 + CACHE_POLICY_INFO.flags], CACHE_POLICY_FLAG_FIXED_ENABLED
    jz .local_fixed_mtrr_done
    xor r11d, r11d
.local_fixed_mtrr_loop:
    cmp r11d, 11
    jae .local_fixed_mtrr_done
    mov ecx, r11d
    test ecx, ecx
    jnz .local_fixed_mtrr_not_first
    mov ecx, 0x250
    jmp .local_fixed_mtrr_write
.local_fixed_mtrr_not_first:
    cmp ecx, 2
    ja .local_fixed_mtrr_variable
    add ecx, 0x257
    jmp .local_fixed_mtrr_write
.local_fixed_mtrr_variable:
    sub ecx, 3
    add ecx, 0x268
.local_fixed_mtrr_write:
    mov rax, [r10 + CACHE_POLICY_INFO.fixed_mtrrs + r11 * 8]
    mov rdx, rax
    shr rdx, 32
    wrmsr
    inc r11d
    jmp .local_fixed_mtrr_loop
.local_fixed_mtrr_done:

    mov r8d, [r10 + CACHE_POLICY_INFO.variable_count]
    xor r9d, r9d
.local_variable_mtrr_loop:
    cmp r9d, r8d
    jae .local_variable_mtrr_done
    mov r11, r9
    shl r11, 4
    lea rdi, [rel ap_startup_mtrr_raw]
    add rdi, r11
    mov ecx, r9d
    shl ecx, 1
    add ecx, 0x200
    mov rax, [rdi + 8]
    bt rax, 11
    jnc .local_variable_mtrr_invalid
    mov rax, [rdi]
    mov rdx, rax
    shr rdx, 32
    wrmsr
    inc ecx
    mov rax, [rdi + 8]
    mov rdx, rax
    shr rdx, 32
    wrmsr
    jmp .local_variable_mtrr_next
.local_variable_mtrr_invalid:
    xor eax, eax
    xor edx, edx
    wrmsr
    inc ecx
    xor eax, eax
    xor edx, edx
    wrmsr
.local_variable_mtrr_next:
    inc r9d
    jmp .local_variable_mtrr_loop
.local_variable_mtrr_done:

    mov rax, [r10 + CACHE_POLICY_INFO.pat_msr]
    mov rdx, rax
    shr rdx, 32
    mov ecx, 0x277
    wrmsr
    mov rax, [r10 + CACHE_POLICY_INFO.mtrr_def_type]
    mov rdx, rax
    shr rdx, 32
    mov ecx, 0x2FF
    wrmsr
    wbinvd
    mov rax, cr0
    and rax, ~((1 << 30) | (1 << 29))
    mov cr0, rax
    mov rax, cr3
    mov cr3, rax
    mfence
    mov dword [rel ap_startup_local_cache_stage], 0x61

    ; Capture this AP's current root and require exact agreement with the
    ; requested transition root and BSP-planned physical/virtual address widths.
    mov rdi, rbx
    mov rsi, r15
    call paging_capture_context
    test eax, eax
    jnz .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x51
    mov rax, [rbx + PAGING_INFO.root_physical]
    cmp rax, [r13 + AP_TRAMPOLINE_REQUEST.root_physical]
    jne .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x52
    mov eax, [rbx + PAGING_INFO.virtual_address_bits]
    cmp eax, [r13 + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    jne .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x53
    mov rax, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.target_paging_info]
    test rax, rax
    jz .local_bad
    test rax, 7
    jnz .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x54
    movzx ecx, byte [r15 + CPU_INFO.physical_address_bits]
    cmp ecx, [rax + PAGING_INFO.physical_address_bits]
    jne .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x55
    mov ecx, [rbx + PAGING_INFO.flags]
    test ecx, PAGING_FLAG_VALID
    jz .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x56
    test ecx, PAGING_FLAG_NXE
    jz .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x57

    ; Capture the executing AP's actual PAT and MTRRs. Subsequent WB checks
    ; therefore use local AP state, not the BSP's earlier cache-policy record.
    mov rdi, r15
    mov rsi, rbx
    mov rdx, rbp
    mov rcx, [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.mtrr_ranges]
    mov r8d, [r12 + AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT.mtrr_capacity]
    call cache_policy_capture
    test eax, eax
    jnz .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x62

    ; Require the AP's captured PAT, MTRR capability/default type, fixed
    ; registers, and normalized variable ranges to match the BSP snapshot.
    mov r10, [r14 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cache_policy_info]
    mov eax, [rbp + CACHE_POLICY_INFO.flags]
    cmp eax, [r10 + CACHE_POLICY_INFO.flags]
    jne .local_bad
    mov rax, [rbp + CACHE_POLICY_INFO.pat_msr]
    cmp rax, [r10 + CACHE_POLICY_INFO.pat_msr]
    jne .local_bad
    mov rax, [rbp + CACHE_POLICY_INFO.mtrr_cap]
    cmp rax, [r10 + CACHE_POLICY_INFO.mtrr_cap]
    jne .local_bad
    mov rax, [rbp + CACHE_POLICY_INFO.mtrr_def_type]
    cmp rax, [r10 + CACHE_POLICY_INFO.mtrr_def_type]
    jne .local_bad
    mov eax, [rbp + CACHE_POLICY_INFO.variable_count]
    cmp eax, [r10 + CACHE_POLICY_INFO.variable_count]
    jne .local_bad
    lea rdi, [rbp + CACHE_POLICY_INFO.fixed_mtrrs]
    lea rsi, [r10 + CACHE_POLICY_INFO.fixed_mtrrs]
    mov ecx, 11
    cld
    repe cmpsq
    jne .local_bad
    mov ecx, [rbp + CACHE_POLICY_INFO.variable_count]
    imul rcx, CACHE_MTRR_RANGE_size
    mov rdi, [rbp + CACHE_POLICY_INFO.ranges_pointer]
    mov rsi, [r10 + CACHE_POLICY_INFO.ranges_pointer]
    cld
    repe cmpsb
    jne .local_bad
    mov dword [rel ap_startup_local_cache_stage], 0x63

    ; Rebind private stack copies of the request/context to the local AP
    ; snapshots, leaving all BSP-owned request and context records unchanged.
    lea rdi, [rsp + 304]
    mov rsi, r13
    mov ecx, AP_TRAMPOLINE_REQUEST_size / 8
    cld
    rep movsq
    lea rdi, [rsp + 432]
    mov rsi, r14
    mov ecx, AP_TRAMPOLINE_VALIDATE_CONTEXT_size / 8
    cld
    rep movsq
    lea rax, [rsp + 432]
    mov [rsp + 304 + AP_TRAMPOLINE_REQUEST.cookie], rax
    mov [rsp + 432 + AP_TRAMPOLINE_VALIDATE_CONTEXT.target_paging_info], rbx
    mov [rsp + 432 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cache_policy_info], rbp
    lea rdi, [rsp + 304]
    call ap_trampoline_validate_root
    cmp eax, 1
    jne .local_bad
    mov dword [rel ap_startup_local_cache_stage], 7

    ; Recheck BSP ownership after all root/resource validation. This is a
    ; cross-CPU query: the AP must not try to become the lock owner itself.
    mov r10, [r13 + AP_TRAMPOLINE_REQUEST.apic_info]
    mov edi, [r10 + APIC_INFO.bsp_apic_id]
    call paging_global_lock_is_held_by
    test eax, eax
    jz .local_bad
    mov dword [rel ap_startup_local_cache_stage], 8

    mov dword [rel ap_startup_local_cache_stage], 9
    mov eax, 1
    jmp .local_done
.local_bad:
    xor eax, eax
.local_done:
    add rsp, 568
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.local_bad_nostack:
    xor eax, eax
    ret
