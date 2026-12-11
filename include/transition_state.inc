; Read-only snapshot of the BSP state at an ordinary call boundary.
; The caller owns an aligned, writable BSP_TRANSITION_STATE record.
%define BSP_TRANSITION_STATE_FLAG_VALID       (1 << 0)
%define BSP_TRANSITION_CAPTURE_ERROR_NONE     0
%define BSP_TRANSITION_CAPTURE_ERROR_INPUT    1

struc BSP_TRANSITION_STATE
    .flags:         resd 1
    .reserved:      resd 1
    .rip:           resq 1 ; return address: continuation immediately after CALL
    .rsp:           resq 1 ; caller RSP immediately before CALL
    .rflags:        resq 1 ; RFLAGS as observed at routine entry
    .gdtr_limit:    resw 1
    .gdtr_base:     resq 1 ; follows limit contiguously for SGDT's 10-byte image
    .gdtr_reserved: resb 6
    .idtr_limit:    resw 1
    .idtr_base:     resq 1 ; follows limit contiguously for SIDT's 10-byte image
    .idtr_reserved: resb 6
    .tr_selector:   resw 1
    .tr_reserved:   resb 6
    .cs_selector:   resw 1
    .ss_selector:   resw 1
    .ds_selector:   resw 1
    .es_selector:   resw 1
    .fs_selector:   resw 1
    .gs_selector:   resw 1
    .tail_reserved: resd 1
    .cr0:           resq 1 ; live CR0 paging/protection controls
    .cr3:           resq 1 ; raw live root/PCID value
    .cr4:           resq 1 ; paging mode and feature controls
    .efer:          resq 1 ; IA32_EFER, including LME/LMA/NXE
    .fs_base:       resq 1 ; IA32_FS_BASE
    .gs_base:       resq 1 ; IA32_GS_BASE
    .kernel_gs_base: resq 1 ; IA32_KERNEL_GS_BASE
endstruc

%if BSP_TRANSITION_STATE.rip != 8
    %error "BSP_TRANSITION_STATE.rip offset changed"
%endif
%if BSP_TRANSITION_STATE.gdtr_limit != 32 || BSP_TRANSITION_STATE.gdtr_base != 34
    %error "BSP_TRANSITION_STATE GDTR image layout changed"
%endif
%if BSP_TRANSITION_STATE.idtr_limit != 48 || BSP_TRANSITION_STATE.idtr_base != 50
    %error "BSP_TRANSITION_STATE IDTR image layout changed"
%endif
%if BSP_TRANSITION_STATE.tr_selector != 64
    %error "BSP_TRANSITION_STATE TR selector offset changed"
%endif
%if BSP_TRANSITION_STATE.cr0 != 88
    %error "BSP_TRANSITION_STATE CR0 offset changed"
%endif
%if BSP_TRANSITION_STATE.cr3 != 96 || BSP_TRANSITION_STATE.cr4 != 104
    %error "BSP_TRANSITION_STATE CR3/CR4 offsets changed"
%endif
%if BSP_TRANSITION_STATE.efer != 112
    %error "BSP_TRANSITION_STATE EFER offset changed"
%endif
%if BSP_TRANSITION_STATE.fs_base != 120 || BSP_TRANSITION_STATE.gs_base != 128
    %error "BSP_TRANSITION_STATE FS/GS base offsets changed"
%endif
%if BSP_TRANSITION_STATE.kernel_gs_base != 136
    %error "BSP_TRANSITION_STATE KERNEL_GS_BASE offset changed"
%endif
%if BSP_TRANSITION_STATE_size != 144
    %error "BSP_TRANSITION_STATE must remain 144 bytes"
%endif
