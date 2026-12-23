
use core::mem::{offset_of,size_of};
const AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_BUSY:u32=1;
const AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_READY:u32=2;
const AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_FAILED:u32=3;
const AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_STATE_READY:u32=1;
const AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED:u32=1;
#[repr(C,align(16))]
pub struct ApCpuLocal {
 pub(super) state:u32, pub(super) apic_id:u32, pub(super) launch_generation:u64, pub(super) root_generation:u64, pub(super) stack_top:u64,
 pub(super) descriptor_state:u32, descriptor_pad:u32, gdt:[u8;56], tss:[u8;104],
 gdtr:[u8;10], idtr:[u8;10], pub(super) cache_state:u32, pub(super) cache_error:u32,
 pub(super) scheduler_state:u32, pub(super) scheduler_flags:u32, pub(super) scheduler_error:u32,
 pub(super) scheduler_current_thread:u64, pub(super) scheduler_idle_entry:u64, pub(super) scheduler_idle_stack_top:u64,
 pub(super) scheduler_tick_count:u64, pub(super) scheduler_thread_a_frame:u64, pub(super) scheduler_thread_b_frame:u64,
 scheduler_current_index:u32, scheduler_dispatch_started:u32,
 pub(super) scheduler_thread_a_runs:u64, pub(super) scheduler_thread_b_runs:u64, pub(super) scheduler_switch_count:u64,
 pub(super) scheduler_dispatch_enabled:u32, scheduler_reserved:[u32;3],
}
const _:()={
 assert!(size_of::<ApCpuLocal>()==336);
 assert!(offset_of!(ApCpuLocal,apic_id)==4);
 assert!(offset_of!(ApCpuLocal,launch_generation)==8);
 assert!(offset_of!(ApCpuLocal,root_generation)==16);
 assert!(offset_of!(ApCpuLocal,stack_top)==24);
 assert!(offset_of!(ApCpuLocal,descriptor_state)==32);
 assert!(offset_of!(ApCpuLocal,cache_state)==220);
 assert!(offset_of!(ApCpuLocal,cache_error)==224);
 assert!(offset_of!(ApCpuLocal,scheduler_state)==228);
 assert!(offset_of!(ApCpuLocal,scheduler_current_thread)==240);
 assert!(offset_of!(ApCpuLocal,scheduler_dispatch_enabled)==320);
};
pub fn entry_inputs_valid(cpu_local:u64,launch_generation:u64,root_generation:u64)->bool{
 cpu_local!=0 && cpu_local&0xf==0
 && cpu_local.checked_add(size_of::<ApCpuLocal>() as u64).is_some()
 && launch_generation!=0 && root_generation!=0
}
#[cfg(target_os="none")]
pub(crate) mod kernel;
#[cfg(test)]
mod tests{
 use super::*;
 #[test] fn layout_matches_trampoline_record(){
  assert_eq!(size_of::<ApCpuLocal>(),336);
  assert_eq!(offset_of!(ApCpuLocal,cache_state),220);
  assert_eq!(offset_of!(ApCpuLocal,scheduler_current_thread),240);
  assert_eq!(offset_of!(ApCpuLocal,scheduler_switch_count),312);
 }
 #[test] fn rejects_invalid_record_and_generation(){
  assert!(entry_inputs_valid(0x1000,1,1));
  assert!(!entry_inputs_valid(0,1,1));
  assert!(!entry_inputs_valid(0x1008,1,1));
  assert!(!entry_inputs_valid(u64::MAX-15,1,1));
  assert!(!entry_inputs_valid(0x1000,0,1));
  assert!(!entry_inputs_valid(0x1000,1,0));
 }
 #[test] fn state_values_match_shared_abi(){
  assert_eq!(AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_BUSY,1); assert_eq!(AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_READY,2);
  assert_eq!(AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_FAILED,3); assert_eq!(AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_STATE_READY,1);
  assert_eq!(AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED,1);
 }
}
