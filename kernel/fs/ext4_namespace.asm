; Read-only, bounded ext4 snapshot for the bootstrap user process.
bits 64
default rel

%include "include/ext4_info.inc"

extern ext4_validate_directory
extern ext4_directory_stream_lookup
extern ext4_namespace_find
extern ext4_canonical_entry
extern ext4_original_canonical_entry
global ext4_namespace_build
global ext4_namespace_build_lazy
global ext4_namespace_build_lazy_directories
global ext4_namespace_build_sparse
global ext4_namespace_build_deferred_directories
global ext4_namespace_build_metadata
global ext4_namespace_build_sparse_metadata
global ext4_namespace_build_demand_metadata
section .bss nobits alloc noexec write align=4096
ext4_range_scratch:
    resb 4096
ext4_range_scratch_end:
