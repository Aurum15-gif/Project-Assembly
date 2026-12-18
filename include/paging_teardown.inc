; Bounded orchestration for tearing down a retired, never-activated address space.
; Each step removes at most a caller-selected number of ledger-backed 4-KiB
; mappings through paging_space_unmap_page, then invokes the existing root
; finalizer only when the ledger is empty. Residual/untracked leaves (including
; the current large-page direct map) remain a hard finalization barrier.

%define PAGING_SPACE_TEARDOWN_CONTEXT_VALID 1
%define PAGING_SPACE_TEARDOWN_MAX_PAGES_PER_STEP 256

%define PAGING_TEARDOWN_STATUS_COMPLETE       0
%define PAGING_TEARDOWN_STATUS_IN_PROGRESS    1
%define PAGING_TEARDOWN_STATUS_INVALID        2
%define PAGING_TEARDOWN_STATUS_STATE          3
%define PAGING_TEARDOWN_STATUS_LOCKED         4
%define PAGING_TEARDOWN_STATUS_UNMAP          5
%define PAGING_TEARDOWN_STATUS_LEAKED         6
%define PAGING_TEARDOWN_STATUS_RESIDUAL       7
%define PAGING_TEARDOWN_STATUS_FINALIZE       8
%define PAGING_TEARDOWN_STATUS_OVERFLOW       9
%define PAGING_TEARDOWN_STATUS_METADATA      10
%define PAGING_TEARDOWN_STATUS_UNSUPPORTED   11

%define PAGING_TEARDOWN_STATE_READY       0
%define PAGING_TEARDOWN_STATE_IN_PROGRESS 1
%define PAGING_TEARDOWN_STATE_BLOCKED     2
%define PAGING_TEARDOWN_STATE_COMPLETE    3

struc PAGING_SPACE_TEARDOWN_CONTEXT
    .space_info:        resq 1 ; PAGING_SPACE_INFO *, already RETIRING
    .space_context:     resq 1 ; PAGING_SPACE_CONTEXT *
    .unmap_context:     resq 1 ; PAGING_SPACE_UNMAP_CONTEXT *, owns table release callback
    .finalize_context:  resq 1 ; PAGING_ROOT_SET_FINALIZE_CONTEXT *, owns root release callback
    .page_budget:       resd 1 ; 1..256 successful 4-KiB unmaps per call
    .flags:             resd 1 ; PAGING_SPACE_TEARDOWN_CONTEXT_VALID
    .pages_unmapped:    resq 1 ; cumulative successfully unmapped 4-KiB leaves
    .tables_reclaimed:  resq 1 ; cumulative intermediate tables released by unmap
    .last_status:       resd 1 ; PAGING_TEARDOWN_STATUS_*
    .last_detail:       resd 1 ; child unmap/finalizer status
    .state:             resd 1 ; READY / IN_PROGRESS / BLOCKED / COMPLETE
    .reserved:          resd 1
endstruc

%if PAGING_SPACE_TEARDOWN_CONTEXT_size != 72
    %error "PAGING_SPACE_TEARDOWN_CONTEXT must remain exactly 72 bytes"
%endif

; paging_space_teardown_step(RDI=PAGING_SPACE_TEARDOWN_CONTEXT *)
; -> PAGING_TEARDOWN_STATUS_*.
; Requires IF=0 and the existing BSP-only shared mutation-lock model. The call
; is resumable: each successful step starts from the first remaining ledger
; row. It never releases mapped data pages or caller-owned lifecycle metadata.
; It only handles ledger-backed 4-KiB leaves supported by paging_space_unmap_page.
; Any unsupported huge or untracked mapping remains present and is rejected by
; the root finalizer; no partial success is reported as complete.
