//! Boot-processor loader for `/init`.

use super::{failure_status, packed_result, script_argv};
use crate::elf64::plan::{
    BackingContext, BackingPlan, LoadPlan, ProcessLayout, ET_DYN, ET_EXEC,
    BACKING_PLAN_FLAG_VALID, STATUS_INVALID, STATUS_UNSUPPORTED,
};
use crate::elf64::materialize::{BackingSource, BackingSourceTable, SOURCE_TABLE_VALID};
use crate::elf64::plan::PagePlan;
use crate::elf64::linux_stack::ExecArgs;
use crate::elf64::process_map::{ProcessMapContext, ProcessState};
use crate::cpu_info::CpuInfo;
use crate::mm::direct_map_install::PageAllocatorInfo;
use crate::mm::records::PagingSpaceInfo;
use core::ptr;

const ENOENT: u32 = 2;
const ENOEXEC: u32 = 8;
const ENOMEM: u32 = 12;
const EACCES: u32 = 13;
const ENAMETOOLONG: u32 = 36;
const PATH_MAX: usize = 4096;
/// Follow a link at the end of the path, and check every directory on the way.
const LOOKUP_FLAGS: u32 = 5;
const NS_COUNT: u64 = 48;
const NS_NODES: u64 = 56;
const PAGE_ACCESS_VALID: u32 = 1;
const RETAINED_FLAGS: u32 = 0x3f;
const DYN_ALIGNMENT: u64 = 0x4000_0000;

#[repr(C)]
#[derive(Clone, Copy)]
struct Ext4Node {
    inode: u32, mode: u32, uid: u32, gid: u32, nlink: u32, size: u32,
    blocks: u64, data: u64, parent: u64, entry_cookie: u64, kind: u32, references: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(in crate::elf64) struct PageAccessInfo {
    pub flags: u32, last_error: u32, pub mapping_count: u32, mapping_capacity: u32,
    mappings_pointer: u64, pub allocator_generation: u64, virtual_address_bits: u32, reserved: u32,
}
const _: () = {
    assert!(core::mem::size_of::<Ext4Node>() == 64);
    assert!(core::mem::size_of::<PageAccessInfo>() == 40);
};

extern "C" {
    static mut ext4_namespace: u8;
    static mut ext4_path_buffer: u8;
    static mut ext4_path_scratch: u8;
    static mut kernel_elf64_process_state: u8;
    static mut kernel_elf64_process_map_context: u8;
    static kernel_init_path: u8;
    static kernel_init_env_home: u8;
    static kernel_init_env_term: u8;
    static mut kernel_init_interp_name: u64;
    static mut kernel_init_interp_arg: u64;
    static mut kernel_init_argv: [u64; 3];
    static mut kernel_init_envp: [u64; 3];
    static mut kernel_init_layout: ProcessLayout;
    static mut kernel_init_exec_args: ExecArgs;
    static mut kernel_elf64_test_plan: LoadPlan;
    static mut kernel_elf64_interpreter_plan: LoadPlan;
    static mut kernel_elf64_interpreter_page_plan: PagePlan;
    static mut kernel_elf64_combined_page_plan: PagePlan;
    static mut kernel_elf64_combined_backing_plan: BackingPlan;
    static mut kernel_elf64_backing_sources: BackingSourceTable;
    static mut kernel_elf64_test_page_plan: PagePlan;
    static mut kernel_elf64_test_backing_plan: BackingPlan;
    static mut kernel_elf64_backing_context: BackingContext;
    static mut kernel_user_heap_base: u64;
    static mut kernel_user_heap_limit: u64;
    static mut kernel_user_mmap_base: u64;
    static mut kernel_user_mmap_limit: u64;
    static mut kernel_user_stack_bytes: u64;
    static mut kernel_user_image_segments: u32;
    static mut page_access_info_record: PageAccessInfo;
    static mut page_allocator_info_record: PageAllocatorInfo;
    static kernel_elf64_direct_alias_context: u8;
    static cpu_info_record: CpuInfo;
}

extern "sysv64" {
    fn ext4_namespace_lookup(namespace:u64,start:u64,path:u64,flags:u32,scratch:u64,output:u64,permission_callback:u64)->u32;
    fn ext4_node_permission(node:*const u8,requested:u32,real_ids:u32)->i64;
    fn ext4_materialize_row(row:u64)->i64;
    fn kernel_init_parse_script(row:*const u8)->u32;
    fn kernel_user_process_reset();
    fn kernel_elf64_test_dynamic_plan()->u32;
    fn kernel_elf64_build_plan(image:u64,size:u64,plan:u64)->u32;
    fn kernel_elf64_copy_interpreter_path(image:u64,plan:u64,destination:u64,capacity:u64)->u32;
    fn kernel_elf64_interpreter_plan_is_acceptable(main:u64,interpreter:u64)->u32;
    fn kernel_elf64_place_interpreter_plan(main:u64,interpreter:u64)->u32;
    fn kernel_elf64_append_process_reserves(plan:u64,layout:u64)->u32;
    fn kernel_elf64_build_page_plan(plan:u64,output:u64)->u32;
    fn kernel_elf64_combine_page_plans(main:u64,interpreter:u64,output:u64)->u32;
    fn kernel_elf64_materialize_backing(image:u64,pages:u64,backing:u64,context:u64,sources:u64)->u32;
    fn kernel_elf64_phdr_address(image:u64,plan:u64,image_segments:u32)->u64;
    fn kernel_elf64_prepare_linux_stack(pages:u64,backing:u64,context:u64,args:u64)->u32;
    fn kernel_elf64_map_backing_smoke(pages:u64,backing:u64,context:u64)->u32;
    fn paging_root_set_unregister_inactive(root_set:u64,root_physical:u64)->u32;
    fn paging_space_seal_for_activation(info:u64,context:u64,generation:u64)->u32;
    fn kernel_random_qword()->u64;
    fn kernel_enter_user_smoke()->u32;
}

macro_rules! address {
    ($symbol:ident) => {{
        let value:u64;
        // SAFETY: LEA obtains a resident flat-image symbol without a GOT load.
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]",out(reg)value,sym $symbol,
                options(nomem,nostack,preserves_flags));
        }
        value
    }};
}

fn row_at(address:u64)->Option<Ext4Node>{
    if address==0 || address&7!=0 || address.checked_add(64).is_none(){return None;}
    // SAFETY: path lookup publishes a complete, pinned namespace row.
    Some(unsafe{ptr::read_volatile(address as *const Ext4Node)})
}
fn lookup_path_buffer()->Result<u64,u32>{
    let ns=address!(ext4_namespace);
    let mut row=0u64;
    // SAFETY: namespace, path and scratch are pinned kernel-owned records.
    let status=unsafe{ext4_namespace_lookup(ns,ns+NS_NODES,address!(ext4_path_buffer),
        LOOKUP_FLAGS,address!(ext4_path_scratch),core::ptr::addr_of_mut!(row) as u64,
        address!(ext4_node_permission))};
    if status==0 {Ok(row)} else {Err(status)}
}
fn executable_regular_file(row:u64)->Result<Ext4Node,u32>{
    let Some(node)=row_at(row) else{return Err(EACCES)};
    if node.kind!=1{return Err(EACCES);}
    // SAFETY: row remains pinned by the namespace.
    let rc=unsafe{ext4_node_permission(row as *const u8,1,0)};
    if rc!=0{return Err(rc.wrapping_neg() as u32);}
    Ok(node)
}
fn materialize(row:u64)->Result<(),u32>{
    // SAFETY: row is a pinned ext4 namespace record.
    let rc=unsafe{ext4_materialize_row(row)};
    if rc==0{Ok(())}else{Err(rc.wrapping_neg() as u32)}
}
fn copy_interpreter_name(name:u64)->Result<(),u32>{
    if name==0{return Err(ENOEXEC);}
    let dst=address!(ext4_path_buffer) as *mut u8;
    for i in 0..PATH_MAX{
        let src=name.checked_add(i as u64).ok_or(ENOEXEC)?;
        // SAFETY: parser returns a pointer into the validated script backing.
        let byte=unsafe{ptr::read_volatile(src as *const u8)};
        // SAFETY: ext4_path_buffer is a writable PATH_MAX-sized kernel buffer.
        unsafe{ptr::write_volatile(dst.add(i),byte)};
        if byte==0{return Ok(());}
    }
    Err(ENAMETOOLONG)
}
fn reset_argv(interpreter:u64,argument:u64)->u32{
    let (v,n)=script_argv(interpreter,argument,address!(kernel_init_path));
    // SAFETY: BSP has exclusive ownership of the initial argv vector.
    unsafe{ptr::write(address!(kernel_init_argv) as *mut [u64;3],v);}
    n
}
fn lookup_main()->Result<(u64,u32),u32>{
    // SAFETY: fixed, disjoint path buffers; copy includes the NUL byte.
    unsafe{ptr::copy_nonoverlapping(address!(kernel_init_path) as *const u8,
        address!(ext4_path_buffer) as *mut u8,6);}
    let row=lookup_path_buffer()?;
    Ok((row,reset_argv(0,0)))
}
fn namespace_empty()->bool{
    // SAFETY: ext4 namespace header is a resident fixed-size record.
    unsafe{ptr::read_volatile((address!(ext4_namespace)+NS_COUNT) as *const u32)==0}
}
pub(in crate::elf64) fn process_state()->ProcessState{
    // SAFETY: BSP serializes this static process record.
    unsafe{ptr::read_volatile(address!(kernel_elf64_process_state) as *const ProcessState)}
}
fn unregister_smoke_root()->Result<(),u32>{
    let s=process_state();
    if s.root_set==0||s.root_physical==0{return Err(0xff);}
    // SAFETY: this old smoke root is inactive in the registered root set.
    let rc=unsafe{paging_root_set_unregister_inactive(s.root_set,s.root_physical)};
    if rc==0{Ok(())}else{Err(rc)}
}
pub(in crate::elf64) fn set_process_globals(layout:&ProcessLayout){
    // SAFETY: single initial process owns these per-process BSS fields.
    unsafe{
        ptr::write_volatile(address!(kernel_user_image_segments) as *mut u32,layout.image_segment_count);
        ptr::write_volatile(address!(kernel_user_heap_base) as *mut u64,layout.heap_base);
        ptr::write_volatile(address!(kernel_user_heap_limit) as *mut u64,layout.heap_limit);
        ptr::write_volatile(address!(kernel_user_mmap_base) as *mut u64,layout.mmap_base);
        ptr::write_volatile(address!(kernel_user_mmap_limit) as *mut u64,layout.mmap_limit);
        ptr::write_volatile(address!(kernel_user_stack_bytes) as *mut u64,layout.stack_top-layout.stack_base);
    }
}
/// Take the frames for a new process's own mappings.
pub(in crate::elf64) fn prepare_user_memory()->bool{
    // SAFETY: the loader calls this before it takes any frame for a process;
    // both records are the kernel's own, and the last process has ended.
    unsafe{crate::mm::user_memory::kernel::prepare(
        address!(page_allocator_info_record),address!(kernel_elf64_direct_alias_context))}
}
pub(in crate::elf64) fn seal_root()->Result<(),u32>{
    let s=process_state();
    if s.space_info==0||s.space_context==0{return Err(0xff);}
    // SAFETY: map_backing_smoke published this page-space record.
    let info=unsafe{ptr::read(s.space_info as *const PagingSpaceInfo)};
    // SAFETY: seal validates this exact current generation.
    let rc=unsafe{paging_space_seal_for_activation(s.space_info,s.space_context,info.generation)};
    if rc==0{Ok(())}else{Err(rc)}
}
fn write_exec_args(argv_count:u32,stack_index:u32,main_entry:u64,phdr:u64,phnum:u64,interp_base:u64){
    let argv=address!(kernel_init_argv);
    let envp=address!(kernel_init_envp);
    // SAFETY: BSP exclusively owns the startup argument records.
    unsafe{
        ptr::write(envp as *mut [u64;3],[address!(kernel_init_env_home),address!(kernel_init_env_term),0]);
        let cpu=address!(cpu_info_record) as *const CpuInfo;
        let hwcap=ptr::read_volatile(core::ptr::addr_of!((*cpu).leaf1_edx)) as u64;
        let mut args=ExecArgs{
            stack_segment_index:stack_index,argc:argv_count,envc:2,reserved:0,argv,envp,
            execfn:address!(kernel_init_path),entry:main_entry,phdr,phnum,interp_base,hwcap,
            uid:0,euid:0,gid:0,egid:0,random:[0;16],
        };
        args.random[..8].copy_from_slice(&kernel_random_qword().to_le_bytes());
        args.random[8..].copy_from_slice(&kernel_random_qword().to_le_bytes());
        ptr::write(address!(kernel_init_exec_args) as *mut ExecArgs,args);
    }
}
/// Tell the running process's records about the program, before it starts.
fn note(program:u64,interpreter:Option<u64>,layout:&ProcessLayout){
    // SAFETY: the loader has finished with these records of its own, and the
    // rows are those of the files that it loaded.
    unsafe{
        let plan=&*(address!(kernel_elf64_test_plan) as *const LoadPlan);
        let library=&*(address!(kernel_elf64_interpreter_plan) as *const LoadPlan);
        let args=ptr::read(address!(kernel_init_exec_args) as *const ExecArgs);
        crate::syscall::exec::note_program(
            (program,plan.segments.get(..layout.image_segment_count as usize).unwrap_or(&[])),
            interpreter.map(|row|(row,library.segments.get(..library.segment_count as usize).unwrap_or(&[]))),
            &args,layout.stack_top);
    }
}
fn prepare_and_enter(
    rows:(u64,Option<u64>),
    argc:u32,pages:u64,backing:u64,layout:&ProcessLayout,main_entry:u64,process_entry:u64,
    phdr:u64,phnum:u64,interp_base:u64,require_phdr:bool,
    stack_stage:u32,map_stage:u32,seal_stage:u32,
)->u64{
    if require_phdr&&phdr==0{return packed_result(failure_status(stack_stage,STATUS_INVALID),0);}
    if interp_base!=0&&interp_base&(DYN_ALIGNMENT-1)!=0{
        return packed_result(failure_status(stack_stage,STATUS_INVALID),0);
    }
    write_exec_args(argc,layout.stack_segment_index,main_entry,phdr,phnum,interp_base);
    // SAFETY: all page plans and stack inputs are pinned validated kernel records.
    let rc=unsafe{kernel_elf64_prepare_linux_stack(pages,backing,
        address!(kernel_elf64_backing_context),address!(kernel_init_exec_args))};
    if rc!=0{return packed_result(failure_status(stack_stage,rc),0);}
    // SAFETY: this process-map context is a pinned static record.
    unsafe{
        ptr::write_volatile((address!(kernel_elf64_process_map_context)
            + core::mem::offset_of!(ProcessMapContext,stack_segment_index) as u64) as *mut u32,
            layout.stack_segment_index);
    }
    // SAFETY: plans, backing and context have already been validated.
    let rc=unsafe{kernel_elf64_map_backing_smoke(pages,backing,address!(kernel_elf64_process_map_context))};
    if rc!=0{return packed_result(failure_status(map_stage,rc),0);}
    let state=process_state();
    if state.flags!=RETAINED_FLAGS{return packed_result(failure_status(map_stage,0xff),0);}
    if process_entry!=main_entry{
        // SAFETY: root remains inactive and the BSP is the only state writer.
        unsafe{ptr::write_volatile((address!(kernel_elf64_process_state)
            + core::mem::offset_of!(ProcessState,entry_point) as u64) as *mut u64,process_entry);}
    }
    if let Err(rc)=seal_root(){return packed_result(failure_status(seal_stage,rc),0);}
    set_process_globals(layout);
    crate::syscall::prctl::start_program(b"init");
    note(rows.0,rows.1,layout);
    // SAFETY: enters the verified inactive root and returns after task exit.
    let exit_status=unsafe{kernel_enter_user_smoke()};
    packed_result(0,exit_status)
}

#[no_mangle]
pub extern "sysv64" fn kernel_elf64_run_init_packed()->u64{
    // Keep the linked dynamic-loader fixture ahead of the mounted /init.
    let fixture_status=unsafe{kernel_elf64_test_dynamic_plan()};
    if fixture_status!=0{return packed_result(failure_status(0x3f0,fixture_status),0);}
    if namespace_empty(){return packed_result(1,0);}
    // SAFETY: the CPL3 smoke has exited; BSP owns process state.
    unsafe{kernel_user_process_reset();}
    crate::syscall::terminal::reset();

    let (mut main_row,argc)=match lookup_main(){
        Ok(v)=>v,Err(ENOENT)=>return packed_result(1,0),
        Err(rc)=>return packed_result(failure_status(0x100,rc),0),
    };
    let mut main_node=match executable_regular_file(main_row){
        Ok(n)=>n,Err(rc)=>return packed_result(failure_status(0x200,rc),0),
    };
    if let Err(rc)=materialize(main_row){return packed_result(failure_status(0xb00,rc),0);}
    let Some(updated_main_node)=row_at(main_row) else{
        return packed_result(failure_status(0xb00,EACCES),0);
    };
    main_node=updated_main_node;

    let parse_rc=unsafe{kernel_init_parse_script(main_row as *const u8)};
    if parse_rc!=0{return packed_result(failure_status(0xb00,parse_rc),0);}
    let interpreter_name=unsafe{ptr::read_volatile(address!(kernel_init_interp_name) as *const u64)};
    let mut argc=argc;
    if interpreter_name!=0{
        if let Err(rc)=copy_interpreter_name(interpreter_name){
            return packed_result(failure_status(0xb00,rc),0);
        }
        let script_interpreter=match lookup_path_buffer(){
            Ok(r)=>r,Err(rc)=>return packed_result(failure_status(0xb00,rc),0),
        };
        if let Err(rc)=executable_regular_file(script_interpreter){
            return packed_result(failure_status(0xb00,rc),0);
        }
        if let Err(rc)=materialize(script_interpreter){
            return packed_result(failure_status(0xb00,rc),0);
        }
        let Some(interpreter)=row_at(script_interpreter) else{
            return packed_result(failure_status(0xb00,EACCES),0);
        };
        if interpreter.size>=2{
            // SAFETY: interpreter row is materialized and has at least two bytes.
            if unsafe{ptr::read_unaligned(interpreter.data as *const u16)}==0x2123{
                return packed_result(failure_status(0xb00,ENOEXEC),0);
            }
        }
        // A script executes its interpreter as the ELF image; keep argv's
        // script path and optional shebang argument in the original order.
        main_node=interpreter;
        main_row=script_interpreter;
        let argument=unsafe{ptr::read_volatile(address!(kernel_init_interp_arg) as *const u64)};
        argc=reset_argv(interpreter_name,argument);
    }

    if let Err(rc)=unregister_smoke_root(){return packed_result(failure_status(0x300,rc),0);}
    if !prepare_user_memory(){return packed_result(failure_status(0x310,ENOMEM),0);}
    let main_plan_addr=address!(kernel_elf64_test_plan);
    // SAFETY: main file bytes are resident in the ext4 snapshot.
    let rc=unsafe{kernel_elf64_build_plan(main_node.data,u64::from(main_node.size),main_plan_addr)};
    if rc!=0{return packed_result(failure_status(0x400,rc),0);}
    let main_plan=unsafe{ptr::read(main_plan_addr as *const LoadPlan)};

    if main_plan.image_type==ET_DYN&&main_plan.interpreter_size!=0{
        let rc=unsafe{kernel_elf64_copy_interpreter_path(
            main_node.data,main_plan_addr,address!(ext4_path_buffer),PATH_MAX as u64)};
        if rc!=0{return packed_result(failure_status(0x420,rc),0);}
        let interpreter_row=match lookup_path_buffer(){
            Ok(r)=>r,Err(rc)=>return packed_result(failure_status(0x420,rc),0),
        };
        let _interpreter_metadata=match executable_regular_file(interpreter_row){
            Ok(n)=>n,Err(rc)=>return packed_result(failure_status(0x430,rc),0),
        };
        if let Err(rc)=materialize(interpreter_row){
            return packed_result(failure_status(0x440,rc),0);
        }
        let Some(interpreter_node)=row_at(interpreter_row) else{
            return packed_result(failure_status(0x440,EACCES),0);
        };
        let interp_plan_addr=address!(kernel_elf64_interpreter_plan);
        let rc=unsafe{kernel_elf64_build_plan(
            interpreter_node.data,u64::from(interpreter_node.size),interp_plan_addr)};
        if rc!=0{return packed_result(failure_status(0x450,rc),0);}
        let acceptable=unsafe{kernel_elf64_interpreter_plan_is_acceptable(main_plan_addr,interp_plan_addr)};
        if acceptable==0{return packed_result(failure_status(0x450,STATUS_UNSUPPORTED),0);}
        let rc=unsafe{kernel_elf64_place_interpreter_plan(main_plan_addr,interp_plan_addr)};
        if rc!=0{return packed_result(failure_status(0x470,rc),0);}
        let rc=unsafe{kernel_elf64_build_page_plan(interp_plan_addr,address!(kernel_elf64_interpreter_page_plan))};
        if rc!=0{return packed_result(failure_status(0x470,rc),0);}

        let layout_addr=address!(kernel_init_layout);
        let rc=unsafe{kernel_elf64_append_process_reserves(main_plan_addr,layout_addr)};
        if rc!=0{return packed_result(failure_status(0x480,rc),0);}
        let layout=unsafe{ptr::read(layout_addr as *const ProcessLayout)};
        let rc=unsafe{kernel_elf64_build_page_plan(main_plan_addr,address!(kernel_elf64_test_page_plan))};
        if rc!=0{return packed_result(failure_status(0x481,rc),0);}
        let rc=unsafe{kernel_elf64_combine_page_plans(
            address!(kernel_elf64_test_page_plan),address!(kernel_elf64_interpreter_page_plan),
            address!(kernel_elf64_combined_page_plan))};
        if rc!=0{return packed_result(failure_status(0x482,rc),0);}
        let sources=BackingSourceTable{
            source_count:2,flags:SOURCE_TABLE_VALID,reserved:0,
            sources:[
                BackingSource{image_base:main_node.data,image_size:u64::from(main_node.size)},
                BackingSource{image_base:interpreter_node.data,image_size:u64::from(interpreter_node.size)},
            ],
        };
        // SAFETY: BSP owns the fixed aligned backing-source table.
        unsafe{ptr::write(address!(kernel_elf64_backing_sources) as *mut BackingSourceTable,sources);}
        let rc=unsafe{kernel_elf64_materialize_backing(
            main_node.data,address!(kernel_elf64_combined_page_plan),
            address!(kernel_elf64_combined_backing_plan),address!(kernel_elf64_backing_context),
            address!(kernel_elf64_backing_sources))};
        if rc!=0{return packed_result(failure_status(0x484,rc),0);}

        let pages=unsafe{ptr::read(address!(kernel_elf64_combined_page_plan) as *const PagePlan)};
        let backing=unsafe{ptr::read(address!(kernel_elf64_combined_backing_plan) as *const BackingPlan)};
        let access=unsafe{ptr::read(address!(page_access_info_record) as *const PageAccessInfo)};
        let allocator=unsafe{ptr::read(address!(page_allocator_info_record) as *const PageAllocatorInfo)};
        if backing.flags!=BACKING_PLAN_FLAG_VALID
            ||pages.segment_count!=backing.segment_count
            ||pages.total_page_count!=backing.total_page_count
            ||access.flags!=PAGE_ACCESS_VALID
            ||access.mapping_count!=pages.segment_count
            ||access.allocator_generation!=allocator.generation{
            return packed_result(failure_status(0x485,STATUS_INVALID),0);
        }
        // Both images are mapped as they are on disk. Like Linux, the kernel
        // leaves every relocation to the interpreter.
        let phdr=unsafe{kernel_elf64_phdr_address(main_node.data,main_plan_addr,layout.image_segment_count)};
        let phnum=unsafe{ptr::read_unaligned((main_node.data+56) as *const u16) as u64};
        let interp_plan=unsafe{ptr::read(interp_plan_addr as *const LoadPlan)};
        let interp_pages=unsafe{ptr::read(address!(kernel_elf64_interpreter_page_plan) as *const PagePlan)};
        if phdr==0||interp_plan.load_bias==0||interp_plan.load_bias&(DYN_ALIGNMENT-1)!=0
            ||interp_pages.entry_point==0{
            return packed_result(failure_status(0x486,STATUS_INVALID),0);
        }
        return prepare_and_enter(
            (main_row,Some(interpreter_row)),
            argc,address!(kernel_elf64_combined_page_plan),address!(kernel_elf64_combined_backing_plan),
            &layout,main_plan.entry_point,interp_pages.entry_point,phdr,phnum,interp_plan.load_bias,
            true,0x486,0x487,0x488);
    }

    if main_plan.image_type!=ET_EXEC||main_plan.interpreter_size!=0{
        return packed_result(failure_status(0x410,STATUS_UNSUPPORTED),0);
    }
    let phdr=unsafe{kernel_elf64_phdr_address(main_node.data,main_plan_addr,main_plan.segment_count)};
    let phnum=unsafe{ptr::read_unaligned((main_node.data+56) as *const u16) as u64};
    let layout_addr=address!(kernel_init_layout);
    let rc=unsafe{kernel_elf64_append_process_reserves(main_plan_addr,layout_addr)};
    if rc!=0{return packed_result(failure_status(0x500,rc),0);}
    let layout=unsafe{ptr::read(layout_addr as *const ProcessLayout)};
    let rc=unsafe{kernel_elf64_build_page_plan(main_plan_addr,address!(kernel_elf64_test_page_plan))};
    if rc!=0{return packed_result(failure_status(0x600,rc),0);}
    let rc=unsafe{kernel_elf64_materialize_backing(
        main_node.data,address!(kernel_elf64_test_page_plan),address!(kernel_elf64_test_backing_plan),
        address!(kernel_elf64_backing_context),0)};
    if rc!=0{return packed_result(failure_status(0x700,rc),0);}
    prepare_and_enter(
        (main_row,None),
        argc,address!(kernel_elf64_test_page_plan),address!(kernel_elf64_test_backing_plan),
        &layout,main_plan.entry_point,main_plan.entry_point,phdr,phnum,0,false,
        0x800,0x900,0xa00)
}
