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
%if BSP_TRANSITION_STATE_size != 88
    %error "BSP_TRANSITION_STATE must remain 88 bytes"
%endif
