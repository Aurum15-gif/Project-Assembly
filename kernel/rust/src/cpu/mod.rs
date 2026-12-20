//! Processor discovery and per-CPU support.

pub mod ap_descriptors;
pub mod ap_local_cache;
pub mod ap_resources_allocate;
pub mod ap_resources_bind;
pub mod ap_resources_lifecycle_begin;
pub mod ap_resources_initialize;
pub mod ap_resources_map;
pub mod ap_resources_runtime_smoke;
pub mod ap_trampoline_prepare;
pub mod ap_trampoline_validate;
pub mod apic;
pub mod apic_ipi;
pub mod apic_local;
pub mod bsp_descriptors;
pub mod cpuid;
pub mod exception;
pub mod idt_gate;
pub mod syscall_msr;
pub mod timer_irq;
pub mod transition_capture;
pub mod user_descriptors;
