; Project Assembly - concrete AP trampoline page and target-root validators.
;
; These callbacks can be installed directly in AP_TRAMPOLINE_REQUEST. The
; request.cookie field points to an AP_TRAMPOLINE_VALIDATE_CONTEXT. They prove
; that the low SIPI page is the exact boot-owned UEFI loader allocation and
; that the supplied transition root maps the page, complete AP stack, and
; complete CPU-local object with the required permissions and ownership.
;
; Page/root walks use local PAGING_INFO copies and keep BSP snapshots read-only.
; The AP-local cache gate additionally installs the BSP's validated PAT/MTRR
; state on the AP with caches disabled, then captures and compares the AP's
; actual state before rerunning the root proof. It changes only AP-local cache
; MSRs and the AP's CR0/CR3 cache/TLB state; it does not mutate page tables,
; BSP cache state, APIC registers, allocator state, or CPU admission.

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

EXTERN paging_walk_virtual
EXTERN ap_startup_root_validate_stage
EXTERN ap_startup_page_validate_stage
EXTERN ap_startup_page_descriptor_index
EXTERN ap_startup_page_descriptor_flags
EXTERN ap_startup_page_descriptor_type
EXTERN ap_startup_page_descriptor_base
EXTERN ap_startup_page_descriptor_length
EXTERN ap_startup_page_descriptor_attributes
EXTERN ap_startup_page_walk_status
EXTERN ap_startup_page_walk_physical
EXTERN ap_startup_page_walk_size
EXTERN ap_startup_page_walk_flags
EXTERN ap_startup_code_range_stage
EXTERN ap_startup_owned_actual_physical
EXTERN ap_startup_owned_virtual_page
EXTERN ap_startup_owned_owner
EXTERN ap_startup_owned_expected_physical
EXTERN ap_startup_owned_owner_status
EXTERN ap_startup_code_physical
EXTERN ap_startup_kernel_reservation_count
EXTERN ap_startup_kernel_reservation_base
EXTERN ap_startup_kernel_reservation_length
EXTERN ap_startup_kernel_reservation_match_count
EXTERN paging_capture_context
EXTERN cache_policy_capture
EXTERN cache_policy_range_is_wb
EXTERN page_access_owner_contains
EXTERN paging_global_lock_is_held_by
EXTERN cpu_detect
EXTERN ap_startup_local_cache_stage
EXTERN ap_startup_mtrr_raw

SECTION .text
GLOBAL ap_trampoline_validate_page
GLOBAL ap_trampoline_validate_root
GLOBAL ap_trampoline_validate_local_cache
GLOBAL ap_trampoline_validate_canonical

; Require PAT index zero for any supported leaf size. PTE PAT is bit 7;
; large-page PAT is bit 12. PWT/PCD are bits 3/4 at every leaf level. Then
; prove effective WB for the physical 4-KiB page containing this probe using
; the captured PAT/MTRR policy and a live PAT consistency read.
%macro AP_REQUIRE_WB_LEAF 1
    test qword [rsp + PAGING_RESULT.leaf_entry], ((1 << 3) | (1 << 4))
    jnz %1
    cmp qword [rsp + PAGING_RESULT.page_size], 4096
    jne %%large_page
    test qword [rsp + PAGING_RESULT.leaf_entry], (1 << 7)
    jnz %1
    jmp %%cache_check
%%large_page:
    test qword [rsp + PAGING_RESULT.leaf_entry], (1 << 12)
    jnz %1
%%cache_check:
    mov rdi, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cache_policy_info]
    mov rsi, [rsp + PAGING_RESULT.physical_address]
    and rsi, -4096
    mov edx, 4096
    call cache_policy_range_is_wb
    test eax, eax
    jnz %1
%endmacro

; Internal read-only wrapper:
;   RDI=PAGING_INFO *, RSI=linear address, RDX=table resolver,
;   RCX=resolver cookie, R8=PAGING_RESULT * output.
; EAX=0 on a successful walk, otherwise nonzero. The walk uses a local copy
; of PAGING_INFO so paging_walk_virtual cannot alter the supplied snapshot.
ap_trampoline_walk_one:
    test rdi, rdi
    jz .walk_bad
    test rdx, rdx
    jz .walk_bad
    test r8, r8
    jz .walk_bad
    test rdi, 7
    jnz .walk_bad
    test r8, 7
    jnz .walk_bad

    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 96                     ; 64-byte paging copy + 32-byte result; aligned
    mov rbx, r8                     ; caller result
    mov r12, rdi                    ; source paging snapshot
    mov r13, rsi                    ; linear address
    mov r14, rdx                    ; resolver
    mov r15, rcx                    ; resolver cookie

    mov rsi, r12
    mov rdi, rsp
    mov ecx, PAGING_INFO_size / 8
    cld
    rep movsq

    mov rdi, rsp
    mov rsi, r13
    mov rdx, r14
    mov rcx, r15
    lea r8, [rsp + PAGING_INFO_size]
    call paging_walk_virtual
    test eax, eax
    jnz .walk_done

    lea rsi, [rsp + PAGING_INFO_size]
    mov rdi, rbx
    mov ecx, PAGING_RESULT_size / 8
    cld
    rep movsq
.walk_done:
    add rsp, 96
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
.walk_bad:
    mov eax, PAGING_ERROR_INPUT
    ret

; validate_page(request*) -> EAX=1 only when:
; - BootInfo v2 names exactly this one-page low allocation;
; - the complete memory inventory contains exactly one EFI_LOADER_DATA
;   descriptor owning the page and the exact AP trampoline reservation;
; - no other explicit boot reservation overlaps it; and
; - the supplied root identity-maps this exact 4-KiB page RW, supervisor,
;   executable, and WB (PAT index zero).
ap_trampoline_validate_page:
    test rdi, rdi
    jz .page_bad_nostack
    test rdi, 15
    jnz .page_bad_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40                     ; PAGING_RESULT at [rsp], call-site aligned
    mov rbx, rdi                    ; AP_TRAMPOLINE_REQUEST

    mov r12, [rbx + AP_TRAMPOLINE_REQUEST.cookie]
    test r12, r12
    jz .page_bad
    test r12, 7
    jnz .page_bad
    mov rax, r12
    add rax, AP_TRAMPOLINE_VALIDATE_CONTEXT_size
    jc .page_bad
    mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cache_policy_info]
    test rax, rax
    jz .page_bad
    test rax, 7
    jnz .page_bad
    add rax, CACHE_POLICY_INFO_size
    jc .page_bad
    cmp dword [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.flags], AP_TRAMPOLINE_VALIDATE_CONTEXT_VALID
    jne .page_bad
    cmp dword [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.reserved], 0
    jne .page_bad
    mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.expected_root_generation]
    cmp rax, [rbx + AP_TRAMPOLINE_REQUEST.root_generation]
    jne .page_bad
    mov dword [rel ap_startup_page_validate_stage], 1

    mov r13, [rbx + AP_TRAMPOLINE_REQUEST.image_physical]
    mov r8, r13                     ; preserve physical page base across inventory scans
    cmp r13, 0x1000
    jb .page_bad
    cmp r13, 0xFF000
    ja .page_bad
    test r13, (AP_TRAMPOLINE_IMAGE_SIZE - 1)
    jnz .page_bad
    mov rax, r13
    add rax, AP_TRAMPOLINE_IMAGE_SIZE
    jc .page_bad
    mov r15, rax                    ; physical page exclusive end

    ; BootInfo must independently publish the same reservation.
    mov rbp, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.boot_info]
    test rbp, rbp
    jz .page_bad
    test rbp, 7
    jnz .page_bad
    mov rax, rbp
    add rax, BOOTINFO_SIZE
    jc .page_bad
    mov rax, BOOTINFO_MAGIC
    cmp [rbp + BI_MAGIC], rax
    jne .page_bad
    cmp dword [rbp + BI_VERSION], BOOTINFO_VERSION
    jne .page_bad
    cmp dword [rbp + BI_SIZE], BOOTINFO_SIZE
    jne .page_bad
    cmp dword [rbp + BI_RESERVED], 0
    jne .page_bad
    test qword [rbp + BI_FLAGS], BOOTINFO_FLAG_AP_TRAMPOLINE
    jz .page_bad
    cmp [rbp + BI_AP_TRAMPOLINE_BASE], r13
    jne .page_bad
    cmp qword [rbp + BI_AP_TRAMPOLINE_SIZE], AP_TRAMPOLINE_IMAGE_SIZE
    jne .page_bad
    mov dword [rel ap_startup_page_validate_stage], 2

    ; The target paging snapshot must describe the requested root and mode.
    mov r14, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.target_paging_info]
    test r14, r14
    jz .page_bad
    test r14, 7
    jnz .page_bad
    mov rax, r14
    add rax, PAGING_INFO_size
    jc .page_bad
    mov eax, [r14 + PAGING_INFO.flags]
    test eax, ~0xFF               ; reject unknown paging-state flag bits
    jnz .page_bad
    test eax, PAGING_FLAG_VALID
    jz .page_bad
    test eax, PAGING_FLAG_NXE
    jz .page_bad
    cmp dword [r14 + PAGING_INFO.reserved], 0
    jne .page_bad
    mov rax, [r14 + PAGING_INFO.cr0]
    and eax, ((1 << 31) | 1)   ; PG + PE
    cmp eax, ((1 << 31) | 1)
    jne .page_bad
    test qword [r14 + PAGING_INFO.cr0], ((1 << 30) | (1 << 29)) ; CD/NW clear
    jnz .page_bad
    test qword [r14 + PAGING_INFO.cr4], (1 << 5)  ; PAE required
    jz .page_bad
    mov rax, [r14 + PAGING_INFO.efer]
    and eax, ((1 << 8) | (1 << 10) | (1 << 11)) ; LME + LMA + NXE
    cmp eax, ((1 << 8) | (1 << 10) | (1 << 11))
    jne .page_bad
    mov rax, [r14 + PAGING_INFO.root_physical]
    cmp rax, [rbx + AP_TRAMPOLINE_REQUEST.root_physical]
    jne .page_bad
    mov eax, [r14 + PAGING_INFO.virtual_address_bits]
    cmp eax, [rbx + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    jne .page_bad
    cmp dword [r14 + PAGING_INFO.physical_address_bits], 32
    jb .page_bad
    cmp dword [r14 + PAGING_INFO.physical_address_bits], 52
    ja .page_bad
    mov eax, [r14 + PAGING_INFO.level_count]
    cmp eax, 4
    je .page_four_level
    cmp eax, 5
    jne .page_bad
    cmp dword [r14 + PAGING_INFO.virtual_address_bits], 57
    jne .page_bad
    test dword [r14 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jz .page_bad
    test qword [r14 + PAGING_INFO.cr4], (1 << 12)
    jz .page_bad
    jmp .page_root_mode_valid
.page_four_level:
    cmp dword [r14 + PAGING_INFO.virtual_address_bits], 48
    jne .page_bad
    test dword [r14 + PAGING_INFO.flags], PAGING_FLAG_LA57
    jnz .page_bad
    test qword [r14 + PAGING_INFO.cr4], (1 << 12)
    jnz .page_bad
.page_root_mode_valid:
    mov dword [rel ap_startup_page_validate_stage], 3

    ; Require a complete, untruncated inventory and a full set of five boot
    ; reservations. This validator is not a fallback for a partial memory map.
    mov r13, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.memory_map_info]
    test r13, r13
    jz .page_bad
    test r13, 7
    jnz .page_bad
    mov rax, r13
    add rax, MEMORY_MAP_INFO_size
    jc .page_bad
    mov eax, [r13 + MEMORY_MAP_INFO.flags]
    cmp eax, MEMORY_MAP_FLAG_VALID
    jne .page_bad
    cmp dword [r13 + MEMORY_MAP_INFO.reserved0], 0
    jne .page_bad
    mov eax, [r13 + MEMORY_MAP_INFO.descriptor_count]
    cmp eax, [r13 + MEMORY_MAP_INFO.valid_count]
    jne .page_bad
    cmp eax, [r13 + MEMORY_MAP_INFO.stored_count]
    jne .page_bad
    mov edx, [r13 + MEMORY_MAP_INFO.ranges_capacity]
    cmp edx, MEMORY_MAP_MAX_RANGES
    ja .page_bad
    cmp eax, edx
    ja .page_bad
    mov eax, [r13 + MEMORY_MAP_INFO.reservation_count]
    cmp eax, MEMORY_MAP_MAX_RESERVATIONS
    jne .page_bad
    cmp eax, [r13 + MEMORY_MAP_INFO.reservations_capacity]
    jne .page_bad
    mov r14, [r13 + MEMORY_MAP_INFO.ranges_pointer]
    test r14, r14
    jz .page_bad
    test r14, 7
    jnz .page_bad
    mov rax, r14
    mov edx, [r13 + MEMORY_MAP_INFO.ranges_capacity]
    imul rdx, MEMORY_RANGE_size
    add rax, rdx
    jc .page_bad
    mov rbp, [r13 + MEMORY_MAP_INFO.reservations_pointer]
    test rbp, rbp
    jz .page_bad
    test rbp, 7
    jnz .page_bad
    mov rax, rbp
    mov edx, [r13 + MEMORY_MAP_INFO.reservations_capacity]
    imul rdx, MEMORY_RESERVATION_size
    add rax, rdx
    jc .page_bad
    mov dword [rel ap_startup_page_validate_stage], 4

    ; Validate every stored descriptor as a proper non-wrapping interval.
    ; Exactly one descriptor may overlap the trampoline, and it must contain
    ; the entire page as WB-capable EfiLoaderData.
    xor r11d, r11d                  ; containing descriptor count
    xor r10d, r10d                  ; index
    mov ecx, [r13 + MEMORY_MAP_INFO.stored_count]
.page_descriptor_loop:
    cmp r10d, ecx
    jae .page_descriptor_done
    mov eax, r10d
    shl rax, 5
    lea rdx, [r14 + rax]
    mov [rel ap_startup_page_descriptor_index], r10d
    mov eax, [rdx + MEMORY_RANGE.flags]
    mov [rel ap_startup_page_descriptor_flags], eax
    mov eax, [rdx + MEMORY_RANGE.type]
    mov [rel ap_startup_page_descriptor_type], eax
    mov rax, [rdx + MEMORY_RANGE.base]
    mov [rel ap_startup_page_descriptor_base], rax
    mov rax, [rdx + MEMORY_RANGE.length]
    mov [rel ap_startup_page_descriptor_length], rax
    mov rax, [rdx + MEMORY_RANGE.attributes]
    mov [rel ap_startup_page_descriptor_attributes], rax
    mov eax, [rdx + MEMORY_RANGE.flags]
    test eax, MEMORY_RANGE_FLAG_VALID
    jz .page_bad
    test eax, ~((1 << 10) - 1)
    jnz .page_bad
    mov eax, [rdx + MEMORY_RANGE.type]
    cmp eax, EFI_UNACCEPTED_MEMORY
    ja .page_bad
    mov rax, [rdx + MEMORY_RANGE.base]
    test rax, 0xFFF
    jnz .page_bad
    mov rsi, [rdx + MEMORY_RANGE.length]
    test rsi, rsi
    jz .page_bad
    test rsi, 0xFFF
    jnz .page_bad
    mov rdi, rax
    add rdi, rsi
    jc .page_bad
    ; Disjoint descriptors do not own any part of the target page.
    cmp rax, r15
    jae .page_descriptor_next
    cmp r8, rdi
    jae .page_descriptor_next
    ; Any overlap must be one full containing EfiLoaderData descriptor.
    ; Unrelated descriptors may be map-ineligible (for example, UC MMIO); only
    ; the descriptor that actually owns this reserved page must be WB-eligible.
    mov eax, [rdx + MEMORY_RANGE.flags]
    test eax, MEMORY_RANGE_FLAG_MAP_INELIGIBLE
    jnz .page_bad
    cmp rax, r8
    ja .page_bad
    cmp rdi, r15
    jb .page_bad
    cmp dword [rdx + MEMORY_RANGE.type], EFI_LOADER_DATA
    jne .page_bad
    mov rsi, [rdx + MEMORY_RANGE.attributes]
    test rsi, EFI_MEMORY_WB
    jz .page_bad
    test rsi, (EFI_MEMORY_RP | EFI_MEMORY_WP | EFI_MEMORY_RO | EFI_MEMORY_NV | EFI_MEMORY_SP | EFI_MEMORY_CPU_CRYPTO | EFI_MEMORY_HOT_PLUGGABLE | EFI_MEMORY_XP)
    jnz .page_bad
    bt qword [rdx + MEMORY_RANGE.attributes], 62
    jc .page_bad
    inc r11d
.page_descriptor_next:
    inc r10d
    jmp .page_descriptor_loop
.page_descriptor_done:
    cmp r11d, 1
    jne .page_bad
    mov dword [rel ap_startup_page_validate_stage], 5

    ; Validate all five unique reservation kinds and reject every competing
    ; reservation that intersects the SIPI page.
    xor r11d, r11d                  ; reservation-kind bitset
    xor r10d, r10d                  ; AP trampoline reservation matches
    xor r9d, r9d                    ; reservation index
    mov ecx, [r13 + MEMORY_MAP_INFO.reservation_count]
.page_reservation_loop:
    cmp r9d, ecx
    jae .page_reservation_done
    mov eax, r9d
    imul rax, MEMORY_RESERVATION_size
    lea rdx, [rbp + rax]
    cmp dword [rdx + MEMORY_RESERVATION.flags], MEMORY_RESERVATION_FLAG_VALID
    jne .page_bad
    mov eax, [rdx + MEMORY_RESERVATION.kind]
    cmp eax, MEMORY_RESERVATION_KERNEL
    jb .page_bad
    cmp eax, MEMORY_RESERVATION_AP_TRAMPOLINE
    ja .page_bad
    bt r11d, eax
    jc .page_bad                     ; duplicate reservation kind
    bts r11d, eax
    mov r14d, eax                    ; preserve kind while validating interval
    mov rax, [rdx + MEMORY_RESERVATION.base]
    test rax, rax
    jz .page_bad
    mov rsi, [rdx + MEMORY_RESERVATION.length]
    test rsi, rsi
    jz .page_bad
    mov rdi, rax
    add rdi, rsi
    jc .page_bad
    cmp r14d, MEMORY_RESERVATION_AP_TRAMPOLINE
    jne .page_other_reservation
    cmp rax, [rbx + AP_TRAMPOLINE_REQUEST.image_physical]
    jne .page_bad
    cmp rsi, AP_TRAMPOLINE_IMAGE_SIZE
    jne .page_bad
    inc r10d
    jmp .page_reservation_next
.page_other_reservation:
    cmp rax, r15
    jae .page_reservation_next
    cmp r8, rdi
    jb .page_bad                     ; another boot-owned range overlaps page
.page_reservation_next:
    inc r9d
    jmp .page_reservation_loop
.page_reservation_done:
    cmp r11d, 0x3E                  ; kinds 1 through 5, each exactly once
    jne .page_bad
    cmp r10d, 1
    jne .page_bad
    mov dword [rel ap_startup_page_validate_stage], 6

    ; Verify a true 4-KiB identity leaf in the AP target root. It must be
    ; present, writable, supervisor-only, executable, and PAT index zero/WB.
    mov dword [rel ap_startup_page_validate_stage], 61
    mov rdi, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.target_paging_info]
    mov rsi, [rbx + AP_TRAMPOLINE_REQUEST.image_physical]
    mov rdx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.table_resolver]
    mov rcx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.resolver_cookie]
    mov r8, rsp
    call ap_trampoline_walk_one
    mov [rel ap_startup_page_walk_status], eax
    mov rax, [rsp + PAGING_RESULT.physical_address]
    mov [rel ap_startup_page_walk_physical], rax
    mov rax, [rsp + PAGING_RESULT.page_size]
    mov [rel ap_startup_page_walk_size], rax
    mov rax, [rsp + PAGING_RESULT.effective_flags]
    mov [rel ap_startup_page_walk_flags], rax
    cmp dword [rel ap_startup_page_walk_status], 0
    jne .page_bad
    mov dword [rel ap_startup_page_validate_stage], 62
    mov rax, [rbx + AP_TRAMPOLINE_REQUEST.image_physical]
    cmp [rsp + PAGING_RESULT.physical_address], rax
    jne .page_bad
    mov dword [rel ap_startup_page_validate_stage], 63
    cmp qword [rsp + PAGING_RESULT.page_size], 4096
    jne .page_bad
    mov dword [rel ap_startup_page_validate_stage], 64
    mov eax, [rsp + PAGING_RESULT.effective_flags]
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_USER | PAGING_RESULT_NO_EXECUTE)
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE)
    jne .page_bad
    mov dword [rel ap_startup_page_validate_stage], 65
    AP_REQUIRE_WB_LEAF .page_bad
    mov dword [rel ap_startup_page_validate_stage], 7

    mov eax, 1
    jmp .page_done
.page_bad:
    xor eax, eax
.page_done:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.page_bad_nostack:
    xor eax, eax
    ret

; Return EAX=1 when RDI is canonical for RSI=48 or 57 virtual-address bits.
; Uses only caller-saved registers.
ap_trampoline_validate_canonical:
    mov ecx, esi
    cmp ecx, 48
    je .canonical_48
    cmp ecx, 57
    jne .canonical_bad
    mov ecx, 7
    jmp .canonical_test
.canonical_48:
    mov ecx, 16
.canonical_test:
    mov rax, rdi
    mov rdx, rax
    shl rdx, cl
    sar rdx, cl
    cmp rdx, rax
    jne .canonical_bad
    mov eax, 1
    ret
.canonical_bad:
    xor eax, eax
    ret

; Validate every 4-KiB page intersecting one virtual object range.
;
; Input:
;   RDI = AP_TRAMPOLINE_REQUEST *
;   RSI = object virtual base
;   RDX = object byte length
;   ECX = PAGE_OWNER_AP_STACK or PAGE_OWNER_AP_CPU_LOCAL
; Output:
;   EAX = 1 only if every intersecting page is supervisor RW/NX/WB and each
;         physical page is still owned by exactly the requested allocator tag.
;
; The allocator generation is sampled before and after the walk. The caller
; holds the global mutation lock with IF=0 through ap_trampoline_prepare; the
; generation recheck additionally rejects stale or raced ownership snapshots.
ap_trampoline_validate_owned_range:
    test rdi, rdi
    jz .owned_bad_nostack
    test rdi, 15
    jnz .owned_bad_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 72                     ; PAGING_RESULT at [rsp], call-site aligned
    mov rbx, rdi                    ; request
    mov ebp, ecx                    ; required owner ID
    mov dword [rel ap_startup_code_range_stage], 1
    mov r12, [rdi + AP_TRAMPOLINE_REQUEST.cookie]
    test r12, r12
    jz .owned_bad
    test r12, 7
    jnz .owned_bad
    mov rax, r12
    add rax, AP_TRAMPOLINE_VALIDATE_CONTEXT_size
    jc .owned_bad

    cmp ebp, PAGE_OWNER_AP_STACK
    je .owned_id_valid
    cmp ebp, PAGE_OWNER_AP_CPU_LOCAL
    je .owned_id_valid
    cmp ebp, PAGE_OWNER_KERNEL
    jne .owned_bad
.owned_id_valid:
    test rsi, rsi
    jz .owned_bad
    test rdx, rdx
    jz .owned_bad
    mov rax, rsi
    add rax, rdx
    jc .owned_bad                   ; raw object end must not wrap
    mov r13, rsi
    and r13, -4096                  ; first virtual page
    add rax, 4095
    jc .owned_bad                   ; round-up must not wrap
    and rax, -4096
    mov r14, rax                    ; exclusive rounded virtual end
    cmp r13, r14
    jae .owned_bad
    mov [rsp + 56], r13             ; first rounded virtual page
    mov [rsp + 64], r9              ; optional exact physical base (zero for code)
    cmp ebp, PAGE_OWNER_KERNEL
    je .owned_expected_optional
    test r9, r9
    jz .owned_bad                   ; AP data extents must bind to allocation bases
    test r9, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .owned_bad
.owned_expected_optional:
    mov rax, r14
    sub rax, r13
    add rax, r9
    jc .owned_bad                   ; expected physical span must not wrap

    ; Every page reached by the rounded walk must remain canonical.
    mov rdi, r13
    mov esi, [rbx + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .owned_bad
    mov rdi, r14
    dec rdi
    mov esi, [rbx + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .owned_bad
    mov dword [rel ap_startup_code_range_stage], 2

    ; Stack and CPU-local size policy is intentionally bounded. Stack ranges
    ; are page-granular; CPU-local objects may begin/end within their pages.
    mov r15, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.allocator_info]
    test r15, r15
    jz .owned_bad
    test r15, 7
    jnz .owned_bad
    mov rax, r15
    add rax, PAGE_ALLOCATOR_INFO_size
    jc .owned_bad
    cmp dword [r15 + PAGE_ALLOCATOR_INFO.flags], PAGE_ALLOCATOR_FLAG_VALID
    jne .owned_bad
    mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.expected_allocator_generation]
    test rax, rax
    jz .owned_bad
    cmp rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    jne .owned_bad
    mov dword [rel ap_startup_code_range_stage], 3

.owned_page_loop:
    cmp r13, r14
    jae .owned_pages_done

    mov rdi, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.target_paging_info]
    mov rsi, r13
    mov rdx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.table_resolver]
    mov rcx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.resolver_cookie]
    mov r8, rsp
    call ap_trampoline_walk_one
    test eax, eax
    jnz .owned_bad
    mov dword [rel ap_startup_code_range_stage], 4
    mov eax, [rsp + PAGING_RESULT.effective_flags]
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_USER | PAGING_RESULT_NO_EXECUTE)
    cmp ebp, PAGE_OWNER_KERNEL
    je .owned_code_permissions
    cmp eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE)
    jne .owned_bad
    jmp .owned_permissions_done
.owned_code_permissions:
    cmp eax, PAGING_RESULT_PRESENT
    jne .owned_bad                    ; kernel entry code is supervisor RO and executable
.owned_permissions_done:
    AP_REQUIRE_WB_LEAF .owned_bad
    mov dword [rel ap_startup_code_range_stage], 5

    ; Convert the page-aligned VA walk result to one full physical page and
    ; query the allocator's checked ownership ledger. This also rejects a
    ; free-page overlap, duplicate/partial owner coverage, and malformed ledgers.
    mov rsi, [rsp + PAGING_RESULT.physical_address]
    mov [rel ap_startup_owned_actual_physical], rsi
    mov [rel ap_startup_owned_virtual_page], r13
    mov [rel ap_startup_owned_owner], ebp
    test rsi, 4095
    jnz .owned_bad
    mov dword [rel ap_startup_code_range_stage], 6
    mov rax, [rsp + 64]
    mov [rel ap_startup_owned_expected_physical], rax
    test rax, rax
    jz .owned_expected_phys_ok
    mov rcx, r13
    sub rcx, [rsp + 56]
    add rax, rcx
    jc .owned_bad
    cmp rax, rsi
    jne .owned_bad                  ; each VA page must map its allocated PA page
.owned_expected_phys_ok:
    cmp ebp, PAGE_OWNER_KERNEL
    je .owned_kernel_reservation

    ; AP stack and CPU-local pages must be represented by one exact allocator
    ; owner row. Kernel text is firmware-reserved, not allocator-owned, so it
    ; is checked against the immutable kernel reservation below instead.
    mov rdx, rsi
    add rdx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .owned_bad
    mov rdi, r15
    mov ecx, ebp
    call page_access_owner_contains
    mov [rel ap_startup_owned_owner_status], eax
    test eax, eax
    jnz .owned_bad
    mov dword [rel ap_startup_code_range_stage], 7
    jmp .owned_page_advance

.owned_kernel_reservation:
    mov rsi, [rsp + PAGING_RESULT.physical_address]
    mov [rel ap_startup_code_physical], rsi
    mov r10, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.memory_map_info]
    test r10, r10
    jz .owned_bad
    mov r11, [r10 + MEMORY_MAP_INFO.reservations_pointer]
    test r11, r11
    jz .owned_bad
    mov ecx, [r10 + MEMORY_MAP_INFO.reservation_count]
    mov [rel ap_startup_kernel_reservation_count], ecx
    xor r9d, r9d                    ; matching kernel reservations
.owned_kernel_reservation_loop:
    test ecx, ecx
    jz .owned_kernel_reservation_done
    cmp dword [r11 + MEMORY_RESERVATION.kind], MEMORY_RESERVATION_KERNEL
    jne .owned_kernel_reservation_next
    inc r9d
    mov rax, [r11 + MEMORY_RESERVATION.base]
    mov [rel ap_startup_kernel_reservation_base], rax
    test rax, rax
    jz .owned_bad
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .owned_bad
    mov dword [rel ap_startup_code_range_stage], 61
    cmp rsi, rax
    jb .owned_bad
    mov rdx, [r11 + MEMORY_RESERVATION.length]
    mov [rel ap_startup_kernel_reservation_length], rdx
    test rdx, rdx
    jz .owned_bad
    mov dword [rel ap_startup_code_range_stage], 62
    add rax, rdx
    jc .owned_bad
    mov dword [rel ap_startup_code_range_stage], 63
    mov rdx, rsi
    add rdx, PAGE_ALLOCATOR_PAGE_SIZE
    jc .owned_bad
    cmp rdx, rax
    ja .owned_bad                   ; the complete physical page must be reserved
    mov dword [rel ap_startup_code_range_stage], 64
.owned_kernel_reservation_next:
    add r11, MEMORY_RESERVATION_size
    dec ecx
    jmp .owned_kernel_reservation_loop
.owned_kernel_reservation_done:
    mov [rel ap_startup_kernel_reservation_match_count], r9d
    cmp r9d, 1
    jne .owned_bad
    mov dword [rel ap_startup_code_range_stage], 65

.owned_page_advance:
    add r13, PAGE_ALLOCATOR_PAGE_SIZE
    jc .owned_bad
    jmp .owned_page_loop

.owned_pages_done:
    mov dword [rel ap_startup_code_range_stage], 8
    mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.expected_allocator_generation]
    cmp rax, [r15 + PAGE_ALLOCATOR_INFO.generation]
    jne .owned_bad
    mov eax, 1
    jmp .owned_done
.owned_bad:
    xor eax, eax
.owned_done:
    add rsp, 72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.owned_bad_nostack:
    xor eax, eax
    ret

; validate_root(request*) -> EAX=1 only when the page validation above succeeds
; and the root maps the complete stack and CPU-local object extents with the
; required permissions/cache policy, with every mapped physical page owned by
; its dedicated allocator owner ID. The entry remains a supervisor executable
; WB mapping. Every page-table walk uses a private PAGING_INFO copy.
ap_trampoline_validate_root:
    test rdi, rdi
    jz .root_bad_nostack
    test rdi, 15
    jnz .root_bad_nostack

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40                     ; PAGING_RESULT at [rsp], call-site aligned
    mov rbx, rdi

    call ap_trampoline_validate_page
    cmp eax, 1
    jne .root_bad
    mov dword [rel ap_startup_root_validate_stage], 1
    mov r12, [rbx + AP_TRAMPOLINE_REQUEST.cookie]
    mov r13, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.target_paging_info]
    mov r14, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.table_resolver]
    mov r15, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.resolver_cookie]

    ; Require a page-aligned, bounded stack extent. STACK_TOP is one-past-end.
    mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_size]
    cmp rax, AP_TRAMPOLINE_MIN_STACK_BYTES
    jb .root_bad
    cmp rax, AP_TRAMPOLINE_MAX_STACK_BYTES
    ja .root_bad
    test rax, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .root_bad
    mov rcx, [rbx + AP_TRAMPOLINE_REQUEST.stack_top]
    test rcx, (PAGE_ALLOCATOR_PAGE_SIZE - 1)
    jnz .root_bad
    mov rbp, rcx
    sub rbp, rax
    jc .root_bad                     ; stack base

    ; The CPU-local descriptor may be sub-page but must have a bounded,
    ; nonwrapping full extent. Its range must not overlap the AP stack.
    mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_size]
    test rax, rax
    jz .root_bad
    cmp rax, AP_TRAMPOLINE_MAX_CPU_LOCAL_BYTES
    ja .root_bad
    mov rdx, [rbx + AP_TRAMPOLINE_REQUEST.cpu_local]
    test rdx, rdx
    jz .root_bad
    mov rsi, rdx
    add rsi, rax
    jc .root_bad                     ; CPU-local exclusive end
    cmp rbp, rsi
    jae .root_ranges_disjoint
    cmp rdx, rcx
    jae .root_ranges_disjoint
    jmp .root_bad
.root_ranges_disjoint:
    mov dword [rel ap_startup_root_validate_stage], 2

    ; Validate the complete executable kernel-entry code extent. The entry
    ; address must lie inside the caller-supplied, bounded byte interval; all
    ; intersecting pages must be supervisor RO/X/WB and kernel-owned.
    mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_base]
    test rax, rax
    jz .root_bad
    mov rdx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_size]
    test rdx, rdx
    jz .root_bad
    cmp rdx, AP_TRAMPOLINE_MAX_ENTRY_CODE_BYTES
    ja .root_bad
    mov rsi, rax
    add rsi, rdx
    jc .root_bad                     ; executable code exclusive end
    mov rdx, [rbx + AP_TRAMPOLINE_REQUEST.entry]
    cmp rdx, rax
    jb .root_bad
    cmp rdx, rsi
    jae .root_bad                    ; entry must be inside the code interval

    ; The code interval must be canonical and disjoint from writable AP data.
    mov rdi, rax
    mov esi, [rbx + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .root_bad
    ; Recompute the exclusive end after the canonical helper call, which may
    ; clobber caller-saved registers. Check the final occupied byte explicitly.
    mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_base]
    mov rdx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_size]
    add rax, rdx
    jc .root_bad
    lea rdi, [rax - 1]
    mov esi, [rbx + AP_TRAMPOLINE_REQUEST.virtual_address_bits]
    call ap_trampoline_validate_canonical
    test eax, eax
    jz .root_bad
    mov rax, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_base]
    mov rdx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_size]
    add rdx, rax                     ; previously checked non-wrapping
    cmp rbp, rdx
    jae .root_code_stack_disjoint
    cmp rax, [rbx + AP_TRAMPOLINE_REQUEST.stack_top]
    jb .root_bad
.root_code_stack_disjoint:
    mov rcx, [rbx + AP_TRAMPOLINE_REQUEST.cpu_local]
    mov r8, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_size]
    add r8, rcx                     ; previously checked non-wrapping
    cmp rax, r8
    jae .root_code_cpu_disjoint
    cmp rcx, rdx
    jb .root_bad
.root_code_cpu_disjoint:
    mov dword [rel ap_startup_root_validate_stage], 3

    mov rdi, rbx
    mov rsi, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_base]
    mov rdx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.entry_code_size]
    mov ecx, PAGE_OWNER_KERNEL
    xor r9d, r9d                    ; executable extent may be non-contiguous
    call ap_trampoline_validate_owned_range
    cmp eax, 1
    jne .root_bad
    mov dword [rel ap_startup_root_validate_stage], 4

    ; The full virtual stack extent must map to pages exclusively tagged for
    ; AP-stack ownership in the allocator ledger.
    mov rdi, rbx
    mov rsi, rbp
    mov rdx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_size]
    mov ecx, PAGE_OWNER_AP_STACK
    mov r9, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.stack_physical_base]
    call ap_trampoline_validate_owned_range
    cmp eax, 1
    jne .root_bad
    mov dword [rel ap_startup_root_validate_stage], 5

    ; The CPU-local object may span multiple pages; validate every page touched
    ; and require the dedicated CPU-local owner tag for all backing pages.
    mov rdi, rbx
    mov rsi, [rbx + AP_TRAMPOLINE_REQUEST.cpu_local]
    mov rdx, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_size]
    mov ecx, PAGE_OWNER_AP_CPU_LOCAL
    mov r9, [r12 + AP_TRAMPOLINE_VALIDATE_CONTEXT.cpu_local_physical_base]
    call ap_trampoline_validate_owned_range
    cmp eax, 1
    jne .root_bad
    mov dword [rel ap_startup_root_validate_stage], 6

    ; AP entry must be present, supervisor, executable, and WB.
    mov rdi, r13
    mov rsi, [rbx + AP_TRAMPOLINE_REQUEST.entry]
    mov rdx, r14
    mov rcx, r15
    mov r8, rsp
    call ap_trampoline_walk_one
    test eax, eax
    jnz .root_bad
    mov eax, [rsp + PAGING_RESULT.effective_flags]
    and eax, (PAGING_RESULT_PRESENT | PAGING_RESULT_USER | PAGING_RESULT_NO_EXECUTE)
    cmp eax, PAGING_RESULT_PRESENT
    jne .root_bad
    AP_REQUIRE_WB_LEAF .root_bad
    mov dword [rel ap_startup_root_validate_stage], 7

    mov eax, 1
    jmp .root_done
.root_bad:
    xor eax, eax
.root_done:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.root_bad_nostack:
    xor eax, eax
    ret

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
