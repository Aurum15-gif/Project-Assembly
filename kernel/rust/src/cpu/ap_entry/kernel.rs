
use super::{entry_inputs_valid,ApCpuLocal,AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_BUSY,AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_FAILED,AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_READY,AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED,AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_STATE_READY};
use core::ptr;
use core::sync::atomic::{fence,Ordering};
extern "sysv64" { fn arch_init_ap_descriptors(cpu_local:u64,stack_top:u64)->u32; fn ap_trampoline_validate_local_cache(context:u64)->u32; fn kernel_scheduler_ap_init(cpu_local:u64)->u32; }
extern "C" { static mut ap_startup_local_cache_stage:u32; static mut ap_startup_local_cache_context:u8; }
macro_rules! address_of { ($symbol:path)=>{{let v:u64; unsafe{core::arch::asm!("lea {}, [rip + {}]",out(reg)v,sym $symbol,options(nomem,nostack,preserves_flags));} v}}; }
#[cold] fn halt_ap()->! { unsafe{core::arch::asm!("cli","2:","hlt","jmp 2b",options(noreturn));} }
/// RDI=CPU-local record, RSI=APIC ID, RDX=launch generation, RCX=root generation.
/// # Safety
/// Trampoline has validated and mapped the record, kernel text and private stack.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_ap_entry_rust(cpu_local:u64,apic_id:u32,launch_generation:u64,root_generation:u64)->!{
 unsafe{core::arch::asm!("cli","cld",options(nostack));}
 if !entry_inputs_valid(cpu_local,launch_generation,root_generation){halt_ap();}
 let record=cpu_local as *mut ApCpuLocal;
 unsafe{
  ptr::write_volatile(ptr::addr_of_mut!((*record).apic_id),apic_id);
  ptr::write_volatile(ptr::addr_of_mut!((*record).launch_generation),launch_generation);
  ptr::write_volatile(ptr::addr_of_mut!((*record).root_generation),root_generation);
 }
 let stack_top=unsafe{ptr::read_volatile(ptr::addr_of!((*record).stack_top))};
 if stack_top==0 || unsafe{arch_init_ap_descriptors(cpu_local,stack_top)}!=0 {halt_ap();}
 unsafe{ptr::write_volatile(ptr::addr_of_mut!((*record).cache_state),AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_BUSY);}
 let context=address_of!(ap_startup_local_cache_context);
 if unsafe{ap_trampoline_validate_local_cache(context)}==0 {
  let stage=unsafe{ptr::read_volatile(address_of!(ap_startup_local_cache_stage) as *const u32)};
  unsafe{
   ptr::write_volatile(ptr::addr_of_mut!((*record).cache_error),stage);
   ptr::write_volatile(ptr::addr_of_mut!((*record).cache_state),AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_FAILED);
  }
  fence(Ordering::SeqCst); halt_ap();
 }
 unsafe{
  ptr::write_volatile(ptr::addr_of_mut!((*record).cache_state),AP_TRAMPOLINE_CPU_LOCAL_CACHE_STATE_READY);
  ptr::write_volatile(ptr::addr_of_mut!((*record).cache_error),0);
 }
 fence(Ordering::SeqCst);
 unsafe{ptr::write_volatile(ptr::addr_of_mut!((*record).descriptor_state),AP_TRAMPOLINE_CPU_LOCAL_DESCRIPTOR_STATE_READY);}
 fence(Ordering::SeqCst);
 if unsafe{kernel_scheduler_ap_init(cpu_local)}!=0 {fence(Ordering::SeqCst);halt_ap();}
 let frame=unsafe{ptr::read_volatile(ptr::addr_of!((*record).scheduler_current_thread))};
 if frame==0 {fence(Ordering::SeqCst);halt_ap();}
 fence(Ordering::SeqCst);
 unsafe{ptr::write_volatile(ptr::addr_of_mut!((*record).state),AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED);}
 fence(Ordering::SeqCst);
 unsafe{
  core::arch::asm!(
   "mov rsp, {frame}","pop r15","pop r14","pop r13","pop r12","pop r11","pop r10",
   "pop r9","pop r8","pop rdi","pop rsi","pop rbp","pop rdx","pop rcx","pop rbx",
   "pop rax","add rsp, 16","iretq",frame=in(reg) frame,options(noreturn)
  );
 }
}
