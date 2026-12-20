; Project Assembly AP startup trampoline image and mailbox ABI.
; The image is a single 4 KiB, position-independent SIPI page. The BSP prepares
; one mailbox at a time. The loader reserves and publishes the low page, but
; current startup does not invoke the builder or send INIT/SIPI.

%define AP_TRAMPOLINE_MAGIC                 0x50525441 ; "ATRP"
%define AP_TRAMPOLINE_VERSION               1
%define AP_TRAMPOLINE_IMAGE_SIZE            4096
%define AP_TRAMPOLINE_HEADER_OFFSET         16
%define AP_TRAMPOLINE_MAILBOX_OFFSET        64
%define AP_TRAMPOLINE_HEADER_FLAGS          0

%define AP_TRAMPOLINE_STATE_EMPTY            0
%define AP_TRAMPOLINE_STATE_READY            1
%define AP_TRAMPOLINE_STATE_CLAIMED          2
%define AP_TRAMPOLINE_STATE_LONG_MODE        3
%define AP_TRAMPOLINE_STATE_FAILED           0x80000000

%define AP_TRAMPOLINE_ERROR_NONE             0
%define AP_TRAMPOLINE_ERROR_HEADER           1
%define AP_TRAMPOLINE_ERROR_MAILBOX           2
%define AP_TRAMPOLINE_ERROR_APIC_ID           3
%define AP_TRAMPOLINE_ERROR_CPU_FEATURE      4
%define AP_TRAMPOLINE_ERROR_CR3              5
%define AP_TRAMPOLINE_ERROR_CANONICAL        6
%define AP_TRAMPOLINE_ERROR_STACK            7
%define AP_TRAMPOLINE_ERROR_APIC_STATE       8
%define AP_TRAMPOLINE_ERROR_LA57             9

%define AP_TRAMPOLINE_FLAG_NXE               (1 << 0)
%define AP_TRAMPOLINE_FLAG_MASK               0x01

%define AP_TRAMPOLINE_SEL_CODE32              0x08
%define AP_TRAMPOLINE_SEL_DATA32              0x10
%define AP_TRAMPOLINE_SEL_CODE64              0x18
%define AP_TRAMPOLINE_SEL_DATA64              0x20

%define AP_TRAMPOLINE_STATUS_OK               0
%define AP_TRAMPOLINE_STATUS_INVALID          1
%define AP_TRAMPOLINE_STATUS_STATE            2
%define AP_TRAMPOLINE_STATUS_UNSUPPORTED      3
%define AP_TRAMPOLINE_STATUS_RANGE            4
%define AP_TRAMPOLINE_STATUS_CALLBACK         5
%define AP_TRAMPOLINE_STATUS_BUSY             6

struc AP_TRAMPOLINE_IMAGE_HEADER
    .magic:                         resd 1
    .version:                       resw 1
    .header_size:                   resw 1
    .image_size:                    resd 1
    .mailbox_offset:                resd 1
    .mailbox_size:                  resd 1
    .entry_offset:                  resd 1
    .flags:                         resd 1
    .reserved:                      resd 1
endstruc

%if AP_TRAMPOLINE_IMAGE_HEADER_size != 32
    %error "AP_TRAMPOLINE_IMAGE_HEADER must remain exactly 32 bytes"
%endif

struc AP_TRAMPOLINE_MAILBOX
    .state:                         resd 1
    .error:                         resd 1
    .apic_id:                       resd 1
    .mode:                          resd 1
    .cr3_low:                       resd 1
    .virtual_address_bits:           resd 1
    .flags:                         resd 1
    .reserved:                      resd 1
    .stack_top:                     resq 1
    .entry:                          resq 1
    .cpu_local:                      resq 1
    .launch_generation:              resq 1
    .root_generation:                resq 1
    .local_apic_base:                 resq 1
endstruc

%if AP_TRAMPOLINE_MAILBOX_size != 80
    %error "AP_TRAMPOLINE_MAILBOX must remain exactly 80 bytes"
%endif

; First AP-entry handoff record. The trampoline passes this object in RDI.
; The entry stores the validated APIC/launch/root tuple, then publishes ARRIVED.
%define AP_TRAMPOLINE_CPU_LOCAL_STATE_EMPTY              0
%define AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED            1
%define AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_EMPTY         0
%define AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_READY         1
%define AP_TRAMPOLINE_CPU_LOCAL_CACHE_EMPTY               0
%define AP_TRAMPOLINE_CPU_LOCAL_CACHE_BUSY                1
%define AP_TRAMPOLINE_CPU_LOCAL_CACHE_READY               2
%define AP_TRAMPOLINE_CPU_LOCAL_CACHE_FAILED              3
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_EMPTY             0
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_BUSY              1
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_READY             2
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FAILED            3
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_RUNNING           4
%define AP_TRAMPOLINE_CPU_LOCAL_GDT_BYTES               56
%define AP_TRAMPOLINE_STACK_SLICE_SIZE                  0x1000
%define AP_TRAMPOLINE_AP_THREAD_A_STACK_OFFSET             0x4000
%define AP_TRAMPOLINE_AP_THREAD_B_STACK_OFFSET             0x5000
%define AP_TRAMPOLINE_SCHEDULER_STACK_BYTES                0x6000
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_OFFLINE      (1 << 0)
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ADMIT_REQUEST (1 << 1)
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_ONLINE       (1 << 2)
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_INTERRUPTS_ENABLED (1 << 3)
%define AP_TRAMPOLINE_CPU_LOCAL_SCHEDULER_FLAG_MASK         0x0F
struc AP_TRAMPOLINE_CPU_LOCAL
    .state:             resd 1
    .apic_id:           resd 1
    .launch_generation: resq 1
    .root_generation:   resq 1
    .stack_top:         resq 1
    .descriptor_state:  resd 1
    .descriptor_pad:    resd 1
    .gdt:               resb AP_TRAMPOLINE_CPU_LOCAL_GDT_BYTES
    .tss:               resb 104
    .gdtr:              resb 10
    .idtr:              resb 10
    .cache_state:       resd 1
    .cache_error:       resd 1
    .scheduler_state:   resd 1
    .scheduler_flags:   resd 1
    .scheduler_error:   resd 1
    .scheduler_current_thread: resq 1
    .scheduler_idle_entry:     resq 1
    .scheduler_idle_stack_top: resq 1
    .scheduler_tick_count:     resq 1
    .scheduler_thread_a_frame: resq 1
    .scheduler_thread_b_frame: resq 1
    .scheduler_current_index:  resd 1
    .scheduler_dispatch_started: resd 1
    .scheduler_thread_a_runs:  resq 1
    .scheduler_thread_b_runs:  resq 1
    .scheduler_switch_count:   resq 1
    .scheduler_dispatch_enabled: resd 1
    .scheduler_reserved:       resd 3
endstruc

%if AP_TRAMPOLINE_CPU_LOCAL_size != 336 || AP_TRAMPOLINE_CPU_LOCAL_GDT_BYTES != 56
    %error "AP_TRAMPOLINE_CPU_LOCAL must include the seven-slot GDT and remain 336 bytes"
%endif


struc AP_TRAMPOLINE_REQUEST
    .image_virtual:                  resq 1
    .image_physical:                 resq 1
    .apic_info:                      resq 1
    .sequence:                       resq 1
    .root_physical:                  resq 1
    .stack_top:                      resq 1
    .entry:                           resq 1
    .cpu_local:                       resq 1
    .launch_generation:               resq 1
    .root_generation:                 resq 1
    .validate_page:                   resq 1
    .validate_root:                   resq 1
    .cookie:                          resq 1
    .virtual_address_bits:             resd 1
    .flags:                            resd 1
    .reserved:                         resq 1
    .reserved2:                        resq 1
endstruc

%if AP_TRAMPOLINE_REQUEST_size != 128
    %error "AP_TRAMPOLINE_REQUEST must remain exactly 128 bytes"
%endif

; Context shared by the concrete page/root validation callbacks. The request's
; cookie points here. target_paging_info is a caller-captured snapshot of the
; exact inactive transition root; table_resolver must provide stable readable
; aliases for its page-table pages. cache_policy_info must be a valid captured
; PAT/MTRR snapshot. expected_root_generation binds the context to the request's
; generation token. allocator_info and expected_allocator_generation bind the
; extent checks to the live page-owner ledger. stack_size and cpu_local_size
; describe the complete owned writable objects; their pages must use the
; dedicated PAGE_OWNER_AP_* IDs. entry_code_base/size describe the complete
; supervisor RO/executable kernel-owned code extent containing the AP entry.
; The AP-local cache gate separately captures the executing AP's PAT/MTRRs.
%define AP_TRAMPOLINE_VALIDATE_CONTEXT_VALID (1 << 0)
struc AP_TRAMPOLINE_VALIDATE_CONTEXT
    .boot_info:                    resq 1
    .memory_map_info:              resq 1
    .target_paging_info:            resq 1
    .table_resolver:                resq 1
    .resolver_cookie:               resq 1
    .cache_policy_info:             resq 1
    .expected_root_generation:      resq 1
    .flags:                         resd 1
    .reserved:                      resd 1
    .allocator_info:                resq 1
    .expected_allocator_generation: resq 1
    .stack_size:                    resq 1
    .cpu_local_size:                resq 1
    .entry_code_base:               resq 1
    .entry_code_size:               resq 1
    .stack_physical_base:           resq 1
    .cpu_local_physical_base:       resq 1
endstruc

%if AP_TRAMPOLINE_VALIDATE_CONTEXT_size != 128
    %error "AP_TRAMPOLINE_VALIDATE_CONTEXT must remain exactly 128 bytes"
%endif

; Per-AP physical resource reservation record.
; ap_trampoline_resources_allocate(RDI=record, RSI=request) allocates one
; contiguous stack and one contiguous CPU-local extent from the checked page
; allocator. It validates the request generation/reserved fields and the full
; canonical CPU-local byte range; its virtual start offset determines the exact
; physical page count. Mapping those pages into the target root is separate;
; ap_trampoline_resources_bind later proves the complete virtual-to-physical
; mappings before mailbox preparation.
%define AP_TRAMPOLINE_RESOURCE_FLAG_VALID       (1 << 0)
%define AP_TRAMPOLINE_RESOURCE_STATE_EMPTY      0
%define AP_TRAMPOLINE_RESOURCE_STATE_CLAIMING   1
%define AP_TRAMPOLINE_RESOURCE_STATE_READY      2
%define AP_TRAMPOLINE_RESOURCE_STATE_ROLLBACK_REQUIRED 3
%define AP_TRAMPOLINE_RESOURCE_STATE_RELEASED    4

%define AP_TRAMPOLINE_RESOURCE_STATUS_OK         0
%define AP_TRAMPOLINE_RESOURCE_STATUS_INVALID    1
%define AP_TRAMPOLINE_RESOURCE_STATUS_STATE      2
%define AP_TRAMPOLINE_RESOURCE_STATUS_LOCK       3
%define AP_TRAMPOLINE_RESOURCE_STATUS_CAPACITY   4
%define AP_TRAMPOLINE_RESOURCE_STATUS_NO_SPACE   5
%define AP_TRAMPOLINE_RESOURCE_STATUS_ROLLBACK   6
%define AP_TRAMPOLINE_RESOURCE_STATUS_GENERATION 7
%define AP_TRAMPOLINE_RESOURCE_STATUS_ALLOCATOR   8
%define AP_TRAMPOLINE_RESOURCE_STATUS_MAP_FAILED  9
%define AP_TRAMPOLINE_RESOURCE_STATUS_MAP_CONFLICT 10
%define AP_TRAMPOLINE_RESOURCE_STATUS_MAP_UNCERTAIN 11
%define AP_TRAMPOLINE_RESOURCE_STATUS_LEDGER      12
%define AP_TRAMPOLINE_RESOURCE_STATUS_ALIAS       13
%define AP_TRAMPOLINE_RESOURCE_STATUS_ZERO        14
%define AP_TRAMPOLINE_RESOURCE_STATUS_GUARD       15

struc AP_TRAMPOLINE_RESOURCE_RECORD
    .state:                         resd 1
    .flags:                         resd 1
    .apic_id:                       resd 1
    .last_error:                    resd 1
    .launch_generation:             resq 1
    .allocator_info:                resq 1
    .allocator_generation:          resq 1
    .stack_base:                    resq 1
    .stack_page_count:              resq 1
    .cpu_local_base:                resq 1
    .cpu_local_page_count:          resq 1
    .stack_bytes:                   resq 1
    .cpu_local_bytes:               resq 1
    .rollback_error:                resd 1
    .reserved:                      resd 1
endstruc

%if AP_TRAMPOLINE_RESOURCE_RECORD_size != 96
    %error "AP_TRAMPOLINE_RESOURCE_RECORD must remain exactly 96 bytes"
%endif

; Persistent journal for publishing AP-owned resources into one inactive root.
; This record is caller-owned, 16-byte aligned storage and is intentionally
; separate from AP_TRAMPOLINE_RESOURCE_RECORD so allocation ABI/layout stays
; stable. Progress counters are monotonic except during a verified rollback.
; A pending page identifies a callback commit whose exact translation or
; ledger publication remains unresolved. Recovery must independently verify
; the target leaf before retrying ledger publication; it must never replay the
; PTE commit while the outcome is uncertain.
%define AP_TRAMPOLINE_MAP_TXN_STATE_EMPTY                  0
%define AP_TRAMPOLINE_MAP_TXN_STATE_PREPARED               1
%define AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_STACK          2
%define AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_CPU_LOCAL      3
%define AP_TRAMPOLINE_MAP_TXN_STATE_MAPPING_RECOVERY      4
%define AP_TRAMPOLINE_MAP_TXN_STATE_COMMITTED_UNLEDGERED   5
%define AP_TRAMPOLINE_MAP_TXN_STATE_LEDGER_PARTIAL         6
%define AP_TRAMPOLINE_MAP_TXN_STATE_LEDGERED               7
%define AP_TRAMPOLINE_MAP_TXN_STATE_ROLLBACK_REQUIRED      8

%define AP_TRAMPOLINE_MAP_TXN_FLAG_VALID                   (1 << 0)
%define AP_TRAMPOLINE_MAP_TXN_PENDING_NONE                 0
%define AP_TRAMPOLINE_MAP_TXN_PENDING_STACK                1
%define AP_TRAMPOLINE_MAP_TXN_PENDING_CPU_LOCAL            2

struc AP_TRAMPOLINE_MAP_TRANSACTION
    .state:                         resd 1
    .flags:                         resd 1
    .last_error:                    resd 1
    .rollback_error:                 resd 1
    .resource_record:               resq 1
    .space_info:                     resq 1
    .space_context:                  resq 1
    .stack_virtual_base:             resq 1
    .cpu_local_virtual_base:         resq 1
    .stack_page_count:               resq 1
    .cpu_local_page_count:           resq 1
    .stack_mapped_count:             resq 1
    .cpu_local_mapped_count:         resq 1
    .stack_ledgered_count:           resq 1
    .cpu_local_ledgered_count:       resq 1
    .pending_virtual_address:        resq 1
    .pending_physical_address:       resq 1
    .generation:                     resq 1
    .pending_kind:                   resd 1
    .reserved:                       resd 1
endstruc

%if AP_TRAMPOLINE_MAP_TRANSACTION_size != 136
    %error "AP_TRAMPOLINE_MAP_TRANSACTION must remain exactly 136 bytes"
%endif

; Callback contract for the NASM mapping adapter. The map callback
; owns only one absent 4-KiB destination slot and must use the controlled
; inactive-root planner/commit backend. It must not ledger the page. The
; adapter independently calls verify_page after every definite commit and
; performs immediate one-page ledger registration only after exact presence is
; proven. A post-store or verification uncertainty is retained for recovery;
; recovery must verify the PTE before any ledger retry. Exact-existing translations are rejected:
; the AP lifecycle ledger has no borrowed-mapping ownership representation.
%define AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_VALID       (1 << 0)
%define AP_TRAMPOLINE_MAP_ADAPTER_RESULT_COMMITTED    0
%define AP_TRAMPOLINE_MAP_ADAPTER_RESULT_UNCERTAIN    1
%define AP_TRAMPOLINE_MAP_ADAPTER_RESULT_FAILED       2
%define AP_TRAMPOLINE_MAP_ADAPTER_RESULT_EXISTING     3
%define AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_PRESENT      1
%define AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_ABSENT       0
%define AP_TRAMPOLINE_MAP_ADAPTER_VERIFY_CONFLICT     2

struc AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT
    .map_page:                      resq 1 ; RDI=target PAGING_INFO *, RSI=VA, RDX=PA, ECX=map flags, R8=cookie
    .verify_page:                   resq 1 ; same inputs; EAX=VERIFY_* result; called after COMMITTED
    .cookie:                        resq 1
    .unmap_context:                 resq 1 ; PAGING_SPACE_UNMAP_CONTEXT * for owned-page rollback
    .flags:                         resd 1
    .reserved:                      resd 1
endstruc

%if AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT_size != 40
    %error "AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT must remain exactly 40 bytes"
%endif

; Startup-owned callback bundle for mapping the first AP's stack and
; CPU-local extent into the private inactive kernel root. The callbacks are
; deliberately narrow: one page per call, with target-owner and WB checks.
struc AP_TRAMPOLINE_STARTUP_MAP_CONTEXT
    .target_paging_info:            resq 1
    .resource_record:               resq 1
    .request:                       resq 1
    .edit_context:                  resq 1
    .commit_context:                resq 1
    .table_alloc_context:           resq 1
    .plan_scratch:                  resq 1
    .cache_policy_info:             resq 1
    .table_resolver:                resq 1
    .resolver_cookie:               resq 1
    .walk_result:                   resq 1
endstruc

%if AP_TRAMPOLINE_STARTUP_MAP_CONTEXT_size != 88
    %error "AP_TRAMPOLINE_STARTUP_MAP_CONTEXT must remain exactly 88 bytes"
%endif

; BSP-side one-shot resource initialization context. stack_alias and
; cpu_local_alias are caller-supplied addresses already expected to be mapped
; in the active BSP root; they are only candidates until every page has been
; independently walked and checked for exact physical identity, writable
; supervisor NX permissions, PAT index zero, and effective WB. Prospective
; direct-map plan addresses are not dereferenceable and must never be supplied.
; active_paging_info is caller-owned scratch overwritten by
; paging_capture_context. The caller supplies the complete active BSP stack
; bounds; the current frame and helper frames must lie within it, and neither
; the stack nor its metadata may overlap a candidate alias. The registry must
; match the 48-/57-bit mode and allocator generation.
%define AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_VALID (1 << 0)
struc AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT
    .active_paging_info:    resq 1
    .cpu_info:              resq 1
    .table_resolver:        resq 1
    .resolver_cookie:       resq 1
    .cache_policy_info:     resq 1
    .page_access_info:      resq 1
    .stack_alias:           resq 1 ; existing alias in the currently active BSP root
    .cpu_local_alias:       resq 1 ; existing alias in the currently active BSP root
    .flags:                 resd 1
    .reserved:              resd 1
    .bsp_stack_base:        resq 1 ; complete writable stack interval used by the caller
    .bsp_stack_bytes:       resq 1
endstruc

%if AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT_size != 88
    %error "AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT must remain exactly 88 bytes"
%endif


; AP-local cache qualification runs on the AP itself after the target root is
; active and before CPU admission. Scratch records are caller-owned, writable,
; non-overlapping storage. The function captures that AP's actual CPU, paging,
; PAT, and MTRR state before re-running the read-only root/resource validation.
%define AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT_VALID (1 << 0)
struc AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT
    .request:                       resq 1
    .cpu_info:                      resq 1
    .paging_info:                   resq 1
    .cache_policy_info:             resq 1
    .mtrr_ranges:                   resq 1
    .mtrr_capacity:                 resd 1
    .flags:                         resd 1
    .reserved:                      resq 1
endstruc

%if AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT_size != 56
    %error "AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT must remain exactly 56 bytes"
%endif

%define AP_TRAMPOLINE_MIN_STACK_BYTES       4096
%define AP_TRAMPOLINE_MAX_STACK_BYTES       65536
%define AP_TRAMPOLINE_MAX_CPU_LOCAL_BYTES   16384
%define AP_TRAMPOLINE_MAX_ENTRY_CODE_BYTES  1048576

; ap_trampoline_prepare(RDI=AP_TRAMPOLINE_REQUEST *) -> AP_TRAMPOLINE_STATUS_*.
; `validate_page` receives RDI=request and returns EAX=1 only if the physical
; page is reserved below 1 MiB, exclusively owned by this launch, and contains
; the validated image. `validate_root` returns EAX=1 only if the supplied CR3
; root identity-maps the trampoline page and maps the entry, stack, and CPU-local
; record with the expected permissions/cache types. Both are bounded, read-only
; callbacks. The function publishes READY last and
; sets the SIPI vector only after every check succeeds. It never sends an IPI.

; End-to-end AP resource lifecycle coordinator. The coordinator persists one
; operation at a time and delegates the operation to a bounded, idempotent
; callback. The callback is the adapter to the concrete allocation/mapping,
; root retirement, one-page unmap, root finalization, and allocator release APIs.
; It must return DONE/ALREADY only after independently verifying the exact
; postcondition; RETRY/UNCERTAIN leave the operation pending for recovery.
%define AP_TRAMPOLINE_LIFECYCLE_STATE_EMPTY                 0
%define AP_TRAMPOLINE_LIFECYCLE_STATE_ALLOCATE              1
%define AP_TRAMPOLINE_LIFECYCLE_STATE_MAP                   2
%define AP_TRAMPOLINE_LIFECYCLE_STATE_BIND                  3
%define AP_TRAMPOLINE_LIFECYCLE_STATE_INITIALIZE            4
%define AP_TRAMPOLINE_LIFECYCLE_STATE_READY                 5
%define AP_TRAMPOLINE_LIFECYCLE_STATE_RETIRE_ROOT            6
%define AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_CPU_LOCAL        7
%define AP_TRAMPOLINE_LIFECYCLE_STATE_UNMAP_STACK            8
%define AP_TRAMPOLINE_LIFECYCLE_STATE_FINALIZE_ROOT          9
%define AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_CPU_LOCAL     10
%define AP_TRAMPOLINE_LIFECYCLE_STATE_RELEASE_STACK         11
%define AP_TRAMPOLINE_LIFECYCLE_STATE_COMPLETE              12
%define AP_TRAMPOLINE_LIFECYCLE_STATE_FAILED        0x80000000

%define AP_TRAMPOLINE_LIFECYCLE_FLAG_VALID          (1 << 0)
%define AP_TRAMPOLINE_LIFECYCLE_FLAG_TEARDOWN       (1 << 1)

%define AP_TRAMPOLINE_LIFECYCLE_CONTEXT_VALID       (1 << 0)
%define AP_TRAMPOLINE_LIFECYCLE_CONTEXT_AP_QUIESCED (1 << 1)

%define AP_TRAMPOLINE_LIFECYCLE_CALLBACK_DONE       0
%define AP_TRAMPOLINE_LIFECYCLE_CALLBACK_ALREADY    1
%define AP_TRAMPOLINE_LIFECYCLE_CALLBACK_RETRY      2
%define AP_TRAMPOLINE_LIFECYCLE_CALLBACK_UNCERTAIN  3
%define AP_TRAMPOLINE_LIFECYCLE_CALLBACK_FATAL     4
%define AP_TRAMPOLINE_LIFECYCLE_UNMAP_ACTION_DONE     0
%define AP_TRAMPOLINE_LIFECYCLE_UNMAP_ACTION_ALREADY   1
%define AP_TRAMPOLINE_LIFECYCLE_UNMAP_ACTION_RETRY     2
%define AP_TRAMPOLINE_LIFECYCLE_UNMAP_ACTION_FATAL     3

%define AP_TRAMPOLINE_LIFECYCLE_STATUS_OK           0
%define AP_TRAMPOLINE_LIFECYCLE_STATUS_INVALID      1
%define AP_TRAMPOLINE_LIFECYCLE_STATUS_STATE        2
%define AP_TRAMPOLINE_LIFECYCLE_STATUS_CONTEXT      3
%define AP_TRAMPOLINE_LIFECYCLE_STATUS_RETRY        4
%define AP_TRAMPOLINE_LIFECYCLE_STATUS_UNCERTAIN    5
%define AP_TRAMPOLINE_LIFECYCLE_STATUS_FATAL        6
%define AP_TRAMPOLINE_LIFECYCLE_STATUS_GENERATION   7

; A durable 128-byte journal. Cursor indices are processed in descending order
; so unmapping and physical release follow reverse acquisition order. The
; pending operation/index remain unchanged on RETRY or UNCERTAIN.
struc AP_TRAMPOLINE_RESOURCE_LIFECYCLE
    .state:                  resd 1
    .flags:                  resd 1
    .last_status:            resd 1
    .last_error:             resd 1
    .apic_id:                resd 1
    .reserved:               resd 1
    .launch_generation:      resq 1
    .root_physical:          resq 1
    .resource_record:        resq 1
    .request:                resq 1
    .map_transaction:        resq 1
    .space_info:             resq 1
    .stack_page_count:       resq 1
    .cpu_local_page_count:   resq 1
    .cpu_local_unmap_index:  resq 1
    .stack_unmap_index:      resq 1
    .pending_index:          resq 1
    .completed_mask:         resd 1
    .pending_operation:      resd 1
    .generation:             resq 1
endstruc

%if AP_TRAMPOLINE_RESOURCE_LIFECYCLE_size != 128
    %error "AP_TRAMPOLINE_RESOURCE_LIFECYCLE must remain exactly 128 bytes"
%endif

; The callback uses System V AMD64 ABI:
;   RDI=lifecycle journal, RSI=this context, EDX=operation/state,
;   RCX=page index (zero for non-page operations), R8=cookie.
;   EAX=CALLBACK_* and EDX=optional implementation error.
; The callback must be idempotent across a lost journal update. In particular,
; an unmap callback returns ALREADY only when both the exact PTE and matching
; ledger row are absent; a reclaim callback returns ALREADY only after the
; complete physical extent is proven free with no owner overlap.
struc AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT
    .step_callback:          resq 1
    .cookie:                 resq 1
    .flags:                  resd 1
    .reserved:               resd 1
endstruc

%if AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT_size != 24
    %error "AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT must remain exactly 24 bytes"
%endif


; Concrete runtime adapter bundle for the lifecycle callback. All fields are
; caller-owned, stable, and remain resident until the lifecycle reaches
; COMPLETE or FAILED. The dispatcher invokes the existing low-level APIs
; directly; it is not a second implementation of their locking/ownership
; rules. launch_state_validate is called for every teardown operation:
;   RDI=APIC_ID, RSI=launch generation, RDX=target root PA, RCX=launch_cookie
;   EAX=1 only when the AP is authoritatively proven never to have used the root.
%define AP_TRAMPOLINE_LIFECYCLE_ADAPTER_VALID 1
struc AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER
    .resource_record:       resq 1 ; AP_TRAMPOLINE_RESOURCE_RECORD *
    .request:               resq 1 ; AP_TRAMPOLINE_REQUEST *
    .map_transaction:       resq 1 ; AP_TRAMPOLINE_MAP_TRANSACTION *
    .space_info:            resq 1 ; PAGING_SPACE_INFO *
    .space_context:         resq 1 ; PAGING_SPACE_CONTEXT *
    .validate_context:      resq 1 ; AP_TRAMPOLINE_VALIDATE_CONTEXT *
    .map_adapter_context:   resq 1 ; AP_TRAMPOLINE_MAP_ADAPTER_CONTEXT *
    .initialize_context:    resq 1 ; AP_TRAMPOLINE_RESOURCE_INIT_CONTEXT *
    .unmap_context:         resq 1 ; PAGING_SPACE_UNMAP_CONTEXT *
    .root_set:              resq 1 ; PAGING_ROOT_SET_INFO *
    .teardown_context:      resq 1 ; PAGING_SPACE_TEARDOWN_CONTEXT * (includes finalizer context)
    .launch_state_validate: resq 1 ; authoritative never-launched proof callback
    .launch_cookie:         resq 1
    .flags:                 resd 1
    .reserved:              resd 1
endstruc

%if AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER_size != 112
    %error "AP_TRAMPOLINE_RESOURCE_LIFECYCLE_ADAPTER must remain exactly 112 bytes"
%endif

; Install this function as AP_TRAMPOLINE_RESOURCE_LIFECYCLE_CONTEXT.step_callback
; and the adapter bundle as .cookie. It is a concrete adapter for all existing
; resource, mapping/recovery, bind, initialize, retirement, unmap, finalization,
; and allocator-release APIs, including bounded cleanup of remaining 4-KiB ledger rows.
; It never starts an AP or activates a target root.
; ap_trampoline_resources_lifecycle_dispatch(RDI=journal, RSI=callback context,
;       EDX=phase, RCX=page index, R8=adapter bundle) -> CALLBACK_* in EAX,
;       optional low-level error in EDX.
