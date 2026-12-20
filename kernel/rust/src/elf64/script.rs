//! Linux-style bounded #! interpreter-line parsing for the initial executable.

pub const BINPRM_BUF_SIZE: usize = 256;
pub const ENOEXEC: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptOffsets {
    pub interpreter: usize,
    pub argument: Option<usize>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ext4NodePrefix {
    inode: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    size: u32,
    blocks: u64,
    data: u64,
}

const _: () = {
    assert!(core::mem::size_of::<Ext4NodePrefix>() == 40);
    assert!(core::mem::offset_of!(Ext4NodePrefix, size) == 20);
    assert!(core::mem::offset_of!(Ext4NodePrefix, data) == 32);
};

#[inline]
fn is_blank(value: u8) -> bool {
    value == b' ' || value == b'\t'
}

fn non_blank(buffer: &[u8; BINPRM_BUF_SIZE], first: usize, end: usize) -> Option<usize> {
    if first > end {
        return None;
    }
    let mut index = first;
    while index <= end {
        let value = buffer.get(index).copied()?;
        if !is_blank(value) {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn terminator(buffer: &[u8; BINPRM_BUF_SIZE], first: usize, end: usize) -> Option<usize> {
    if first > end {
        return None;
    }
    let mut index = first;
    while index <= end {
        let value = buffer.get(index).copied()?;
        if is_blank(value) || value == 0 {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Parse the already zero-padded 256-byte buffer in the same bounded form
/// used by Linux binfmt_script. The input buffer is NUL-terminated in place
/// on success; the returned offsets refer to that same buffer.
pub fn parse_buffer(
    buffer: &mut [u8; BINPRM_BUF_SIZE],
) -> Result<Option<ScriptOffsets>, u32> {
    if buffer.get(0).copied() != Some(b'#') || buffer.get(1).copied() != Some(b'!') {
        return Ok(None);
    }

    let last = BINPRM_BUF_SIZE - 1;
    let mut line_end = None;
    for (index, value) in buffer.iter().copied().enumerate() {
        if value == 0 {
            break;
        }
        if value == b'\n' {
            line_end = Some(index);
            break;
        }
    }

    let mut line_end = match line_end {
        Some(end) => end,
        None => {
            let Some(word) = non_blank(buffer, 2, last) else {
                return Err(ENOEXEC);
            };
            if terminator(buffer, word, last).is_none() {
                return Err(ENOEXEC);
            }
            last
        }
    };

    while line_end > 0 && buffer.get(line_end - 1).copied().is_some_and(is_blank) {
        line_end -= 1;
    }

    let Some(interpreter) = non_blank(buffer, 2, line_end) else {
        return Err(ENOEXEC);
    };
    if interpreter == line_end {
        return Err(ENOEXEC);
    }

    let mut argument = None;
    if let Some(separator) = terminator(buffer, interpreter, line_end) {
        if buffer.get(separator).copied().unwrap_or(0) != 0 {
            argument = non_blank(buffer, separator, line_end);
        }
        if argument.is_some() {
            if let Some(slot) = buffer.get_mut(separator) {
                *slot = 0;
            }
        }
    }

    let Some(end_slot) = buffer.get_mut(line_end) else {
        return Err(ENOEXEC);
    };
    *end_slot = 0;

    Ok(Some(ScriptOffsets {
        interpreter,
        argument,
    }))
}

/// Parse raw file bytes after applying the fixed-size, zero-padded buffer
/// contract. Returns None for non-scripts and ENOEXEC for an incomplete path.
pub fn parse_bytes(data: &[u8]) -> Result<(Option<ScriptOffsets>, [u8; BINPRM_BUF_SIZE]), u32> {
    let mut buffer = [0u8; BINPRM_BUF_SIZE];
    if data.get(0).copied() != Some(b'#') || data.get(1).copied() != Some(b'!') {
        return Ok((None, buffer));
    }
    let copy_len = data.len().min(BINPRM_BUF_SIZE);
    let Some(destination) = buffer.get_mut(..copy_len) else {
        return Err(ENOEXEC);
    };
    let Some(source) = data.get(..copy_len) else {
        return Err(ENOEXEC);
    };
    destination.copy_from_slice(source);
    let parsed = parse_buffer(&mut buffer)?;
    Ok((parsed, buffer))
}

#[cfg(not(test))]
extern "C" {
    static mut kernel_init_interp_name: u64;
    static mut kernel_init_interp_arg: u64;
    static mut kernel_init_script: [u8; BINPRM_BUF_SIZE];
}

#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_init_interp_name: u64 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_init_interp_arg: u64 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_init_script: [u8; BINPRM_BUF_SIZE] = [0; BINPRM_BUF_SIZE];

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA forms a flat-image address without a GOT relocation.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address
    }};
}

#[cfg(target_os = "none")]
#[inline]
fn interpreter_name_pointer() -> *mut u64 {
    kernel_symbol_pointer!(kernel_init_interp_name) as *mut u64
}
#[cfg(not(target_os = "none"))]
#[inline]
fn interpreter_name_pointer() -> *mut u64 {
    // SAFETY: the host harness supplies the matching exported BSS word.
    unsafe { core::ptr::addr_of_mut!(kernel_init_interp_name) }
}

#[cfg(target_os = "none")]
#[inline]
fn interpreter_argument_pointer() -> *mut u64 {
    kernel_symbol_pointer!(kernel_init_interp_arg) as *mut u64
}
#[cfg(not(target_os = "none"))]
#[inline]
fn interpreter_argument_pointer() -> *mut u64 {
    // SAFETY: the host harness supplies the matching exported BSS word.
    unsafe { core::ptr::addr_of_mut!(kernel_init_interp_arg) }
}

#[cfg(target_os = "none")]
#[inline]
fn script_buffer_pointer() -> *mut u8 {
    kernel_symbol_pointer!(kernel_init_script) as *mut u8
}
#[cfg(not(target_os = "none"))]
#[inline]
fn script_buffer_pointer() -> *mut u8 {
    // SAFETY: the host harness supplies the matching exported 256-byte buffer.
    unsafe { core::ptr::addr_of_mut!(kernel_init_script).cast::<u8>() }
}

/// Preserve the NASM entry ABI: RDI points to an EXT4_NODE snapshot row;
/// EAX is zero for a non-script or valid script, and ENOEXEC for an invalid
/// or truncated interpreter path.
///
/// # Safety
/// row must point to at least the first 40 bytes of a materialized EXT4_NODE;
/// when its data field is non-null, the first size bytes must be readable.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_init_parse_script(row: *const u8) -> u32 {
    // SAFETY: these exported BSS words are owned by the BSP startup path.
    unsafe {
        core::ptr::write_volatile(interpreter_name_pointer(), 0);
        core::ptr::write_volatile(interpreter_argument_pointer(), 0);
    }

    if row.is_null() {
        return ENOEXEC;
    }

    // SAFETY: the caller guarantees a readable 40-byte EXT4_NODE prefix.
    let prefix = unsafe { core::ptr::read_unaligned(row.cast::<Ext4NodePrefix>()) };
    if prefix.size < 2 {
        return 0;
    }
    if prefix.data == 0 {
        return ENOEXEC;
    }
    let data = prefix.data as *const u8;
    // SAFETY: prefix.size >= 2 and the caller guarantees the materialized data
    // range is readable. Only the first two bytes are needed for the gate.
    let magic = unsafe { core::ptr::read_unaligned(data.cast::<u16>()) };
    if u16::from_le(magic) != u16::from_le_bytes(*b"#!") {
        return 0;
    }

    let copy_len = (prefix.size as usize).min(BINPRM_BUF_SIZE);
    let mut buffer = [0u8; BINPRM_BUF_SIZE];
    // SAFETY: data is valid for prefix.size bytes and copy_len is bounded.
    unsafe {
        core::ptr::copy_nonoverlapping(data, buffer.as_mut_ptr(), copy_len);
        core::ptr::copy_nonoverlapping(buffer.as_ptr(), script_buffer_pointer(), BINPRM_BUF_SIZE);
    }

    let parsed = match parse_buffer(&mut buffer) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => return 0,
        Err(status) => return status,
    };

    let base = script_buffer_pointer();
    // SAFETY: the local buffer and exported BSS buffer each contain 256 bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(buffer.as_ptr(), base, BINPRM_BUF_SIZE);
        core::ptr::write_volatile(
            interpreter_name_pointer(),
            base.wrapping_add(parsed.interpreter) as u64,
        );
        let argument = parsed
            .argument
            .map(|offset| base.wrapping_add(offset) as u64)
            .unwrap_or(0);
        core::ptr::write_volatile(interpreter_argument_pointer(), argument);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext4_node_prefix_matches_the_nasm_row_layout() {
        assert_eq!(core::mem::size_of::<Ext4NodePrefix>(), 40);
        assert_eq!(core::mem::offset_of!(Ext4NodePrefix, size), 20);
        assert_eq!(core::mem::offset_of!(Ext4NodePrefix, data), 32);
    }

    #[test]
    fn non_scripts_are_ignored() {
        for input in [b"".as_slice(), b"#", b"# !/bin/sh\n", b"\x7fELF\x02"] {
            let (parsed, _) = parse_bytes(input).unwrap();
            assert_eq!(parsed, None);
        }
    }

    #[test]
    fn parses_interpreter_and_one_optional_argument() {
        for (input, interpreter, argument) in [
            (&b"#!/bin/sh\necho hi\n"[..], b"/bin/sh".as_slice(), None),
            (&b"#! /bin/sh -e \n"[..], b"/bin/sh".as_slice(), Some(b"-e".as_slice())),
            (&b"#!\t/bin/sh\t-x\t\n"[..], b"/bin/sh".as_slice(), Some(b"-x".as_slice())),
            (&b"#!/usr/bin/env  python3  -u\n"[..], b"/usr/bin/env".as_slice(), Some(b"python3  -u".as_slice())),
            (&b"#!/bin/sh\r\n"[..], b"/bin/sh\r".as_slice(), None),
        ] {
            let (offsets, buffer) = parse_bytes(input).unwrap();
            let offsets = offsets.unwrap();
            assert_eq!(c_string(&buffer, offsets.interpreter), interpreter);
            assert_eq!(offsets.argument.map(|offset| c_string(&buffer, offset)), argument);
        }
    }

    #[test]
    fn handles_missing_newline_truncation_and_empty_argument() {
        for (input, interpreter, argument) in [
            (&b"#!/bin/sh"[..], b"/bin/sh".as_slice(), None),
            (&b"#!/bin/sh -x"[..], b"/bin/sh".as_slice(), Some(b"-x".as_slice())),
            (&b"#!/bin/sh "[..], b"/bin/sh".as_slice(), Some(b"".as_slice())),
            (&b"#!/bin/sh\0junk\n"[..], b"/bin/sh".as_slice(), None),
        ] {
            let (offsets, buffer) = parse_bytes(input).unwrap();
            let offsets = offsets.unwrap();
            assert_eq!(c_string(&buffer, offsets.interpreter), interpreter);
            assert_eq!(offsets.argument.map(|offset| c_string(&buffer, offset)), argument);
        }
        let long_argument = [b"#!/bin/sh ".as_slice(), &vec![b'a'; 300]].concat();
        let (offsets, buffer) = parse_bytes(&long_argument).unwrap();
        let offsets = offsets.unwrap();
        assert_eq!(c_string(&buffer, offsets.argument.unwrap()).len(), BINPRM_BUF_SIZE - 11);

        let mut exact = b"#!".to_vec();
        exact.extend(core::iter::repeat_n(b'a', BINPRM_BUF_SIZE - 2));
        assert_eq!(parse_bytes(&exact), Err(ENOEXEC));
        let mut terminated = b"#!".to_vec();
        terminated.extend(core::iter::repeat_n(b'a', BINPRM_BUF_SIZE - 3));
        terminated.push(b' ');
        let (offsets, buffer) = parse_bytes(&terminated).unwrap();
        assert_eq!(c_string(&buffer, offsets.unwrap().interpreter).len(), BINPRM_BUF_SIZE - 3);
    }

    #[test]
    fn refuses_lines_that_name_no_interpreter() {
        for input in [&b"#!\n"[..], &b"#!   \n"[..], &b"#!\t \t\n"[..]] {
            assert_eq!(parse_bytes(input), Err(ENOEXEC));
        }
        let spaces = [b"#!".as_slice(), &vec![b' '; BINPRM_BUF_SIZE - 2]].concat();
        assert_eq!(parse_bytes(&spaces), Err(ENOEXEC));

        // "#!" alone retains the historical zero-padded empty-name result;
        // the path lookup that follows is responsible for refusing it.
        let (parsed, buffer) = parse_bytes(b"#!").unwrap();
        assert_eq!(c_string(&buffer, parsed.unwrap().interpreter), b"");
    }

    fn c_string(buffer: &[u8; BINPRM_BUF_SIZE], offset: usize) -> &[u8] {
        let Some(tail) = buffer.get(offset..) else { return &[] };
        let end = tail.iter().position(|&byte| byte == 0).unwrap_or(tail.len());
        tail.get(..end).unwrap_or(&[])
    }
}
