//! Processor discovery and per-CPU support.

pub mod ap_descriptors;
pub mod ap_entry;
pub mod ap_local_cache;
pub mod ap_resources_allocate;
pub mod ap_resources_bind;
pub mod ap_resources_initialize;
pub(crate) mod ap_records;
pub mod ap_resources_map;
mod ap_startup_pages;
pub mod ap_resources_runtime_smoke;
// The code of the other processors and the boot loader use the rest of it.
#[allow(dead_code)]
pub mod ap_trampoline_page;
pub mod ap_trampoline_prepare;
pub mod ap_trampoline_validate;
pub mod apic;
pub mod apic_ipi;
pub mod apic_local;
pub mod bsp_descriptors;
pub(crate) mod bsp_timer;
pub mod cpuid;
#[cfg(any(target_os = "none", test))]
pub(crate) mod descriptor_storage;
pub mod exception;
pub mod idt_gate;
#[cfg(any(target_os = "none", test))]
mod interrupt_entry;
pub mod interrupt_check;
mod pit;
#[cfg(target_os = "none")]
pub(crate) mod program_processor;
pub mod processors_launch;
pub mod processors_memory;
pub mod processors_online;
pub mod processors_reserve;
pub mod timekeeping;
pub mod syscall_msr;
pub mod timer_irq;
pub mod transition_capture;
pub mod user_descriptors;
