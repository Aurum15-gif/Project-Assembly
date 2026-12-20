; Boot-continuity planning and installation now live in Rust:
; kernel/rust/src/boot_map.rs exports boot_map_plan_build and boot_map_install.
; This translation unit remains empty while older source manifests are retired.
BITS 64
DEFAULT REL
SECTION .text
