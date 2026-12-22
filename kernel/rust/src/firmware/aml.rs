//! Bounded AML syntax and table inventories. No method evaluation.

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Package {
    length: u64,
    width: u64,
}

fn package(bytes: &[u8]) -> Option<Package> {
    let (&lead, rest) = bytes.split_first()?;
    let extra = usize::from(lead >> 6);
    let width = extra + 1;
    let length = if extra == 0 {
        u64::from(lead & 0x3f)
    } else {
        if lead & 0x30 != 0 { return None; }
        let mut value = u64::from(lead & 15);
        for (i, &byte) in rest.get(..extra)?.iter().enumerate() {
            value |= u64::from(byte) << (4 + 8 * i);
        }
        value
    };
    if length < width as u64 || length > bytes.len() as u64 {
        return None;
    }
    Some(Package { length, width: width as u64 })
}

fn name_bytes(input: &[u8]) -> Option<usize> {
    let mut rest = input;
    if let Some(tail) = rest.strip_prefix(b"\\") {
        rest = tail;
    } else {
        while let Some(tail) = rest.strip_prefix(b"^") {
            rest = tail;
        }
    }
    let count = match *rest.first()? {
        0 => return Some(input.len() - rest.len() + 1),
        b'.' => {
            rest = rest.get(1..)?;
            2
        }
        b'/' => {
            let count = usize::from(*rest.get(1)?);
            if count == 0 { return None; }
            rest = rest.get(2..)?;
            count
        }
        _ => 1,
    };
    for _ in 0..count {
        let segment = rest.get(..4)?;
        for (i, &byte) in segment.iter().enumerate() {
            if byte != b'_' && !byte.is_ascii_uppercase() && !(i != 0 && byte.is_ascii_digit()) {
                return None;
            }
        }
        rest = rest.get(4..)?;
    }
    Some(input.len() - rest.len())
}

unsafe fn enclosing<'a>(start: usize, end: usize) -> Option<&'a [u8]> {
    let len = end.checked_sub(start)?;
    if start == 0 || len == 0 || len > isize::MAX as usize { return None; }
    // SAFETY: caller supplies a mapped, initialized AML buffer for this lifetime.
    Some(unsafe { core::slice::from_raw_parts(start as *const u8, len) })
}

/// # Safety
/// The nonempty enclosing range must be a readable, stable AML buffer.
#[no_mangle]
pub unsafe extern "sysv64" fn aml_package_fields(start: usize, end: usize) -> Package {
    // SAFETY: forwarded caller contract. Only the encoded length is inspected.
    unsafe { enclosing(start, end) }.and_then(package).unwrap_or_default()
}

/// # Safety
/// The nonempty enclosing range must be a readable, stable AML buffer.
#[no_mangle]
pub unsafe extern "sysv64" fn aml_name_end(start: usize, end: usize) -> usize {
    // SAFETY: forwarded caller contract. The returned offset stays in range.
    unsafe { enclosing(start, end) }.and_then(name_bytes)
        .and_then(|length| start.checked_add(length)).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_width_is_included_in_total() {
        for (prefix, total) in [
            (&[1][..], 1), (&[0x3f][..], 63), (&[0x41, 4][..], 65),
            (&[0x82, 0, 1][..], 4098), (&[0xc4, 0, 0, 1][..], 1_048_580),
        ] {
            let mut bytes = prefix.to_vec();
            bytes.resize(total, 0);
            let start = bytes.as_ptr() as usize;
            // SAFETY: the initialized buffer spans the full declared package.
            let result = unsafe { aml_package_fields(start, start + total) };
            assert_eq!(result, Package { length: total as u64, width: prefix.len() as u64 });
            assert_eq!(package(&bytes[..total - 1]), None);
        }
        for bad in [&[0][..], &[0x41, 0], &[0x52, 0], &[0x80, 0], &[0xc0, 0, 0]] {
            assert_eq!(package(bad), None);
        }
    }

    #[test]
    fn consume_one_name_without_reading_the_next_term() {
        for input in [&b"\0!"[..], b"\\\0!", b"^^_AB9!", b"\\.AB12CD34!", b"/\x02AB12_CD3!"] {
            let start = input.as_ptr() as usize;
            // SAFETY: the input slice includes the complete name and a sentinel.
            assert_eq!(unsafe { aml_name_end(start, start + input.len()) }, start + input.len() - 1);
            assert_eq!(name_bytes(&input[..input.len() - 2]), None);
        }
        for bad in [&b""[..], b"\\^ABCD", b"^^", b"1ABC", b"ABcD", b"AB-C",
                    b"/\0", b"/\x02ABCD", b".ABCD"] {
            assert_eq!(name_bytes(bad), None);
        }
    }
}

fn scalar_width(bytes: &[u8]) -> Result<usize, u64> {
    let (&op, tail) = bytes.split_first().ok_or(2u64)?;
    let width = match op {
        0 | 1 | 0xff => 1,
        0x0a => 2,
        0x0b => 3,
        0x0c => 5,
        0x0e => 9,
        0x0d => {
            for (offset, &byte) in tail.iter().enumerate() {
                if byte == 0 { return Ok(offset + 2); }
                if byte > 0x7f { return Err(2); }
            }
            return Err(2);
        }
        _ => return Err(1),
    };
    if bytes.len() < width { Err(2) } else { Ok(width) }
}

#[cfg(test)]
mod scalar_tests {
    use super::*;

    #[test]
    fn require_entire_integer_payload_and_leave_following_term() {
        for (op, width) in [(0, 1), (1, 1), (255, 1), (10, 2), (11, 3), (12, 5), (14, 9)] {
            let mut input = [0xff; 10];
            input[0] = op;
            assert_eq!(scalar_width(&input), Ok(width));
            assert_eq!(scalar_width(&input[..width - 1]), Err(2));
        }
    }

    #[test]
    fn bound_ascii_strings_and_distinguish_unsupported_data() {
        assert_eq!(scalar_width(b"\r\0\xff"), Ok(2));
        assert_eq!(scalar_width(b"\rA\x7f\0B"), Ok(4));
        assert_eq!(scalar_width(b"\rA\x80\0"), Err(2));
        assert_eq!(scalar_width(b"\rA"), Err(2));
        assert_eq!(scalar_width(&[0x11]), Err(1));
    }
}

// Summary layouts. The shallow walk returns
// its stopping cursor, while the namespace walk returns its summary.
#[repr(C)]
#[derive(Default, Clone, Copy, Debug)]
pub struct Terms {
    status: u32,
    count: u32,
    scopes: u32,
    methods: u32,
    devices: u32,
    processors: u32,
    powers: u32,
    thermal: u32,
}

#[repr(C)]
#[derive(Default, Debug)]
pub struct Namespace {
    terms: Terms,
    aliases: u32,
    names: u32,
    externals: u32,
    nested: u32,
    depth: u32,
    reserved: [u32; 3],
}

const _: () = {
    assert!(core::mem::size_of::<Terms>() == 32);
    assert!(core::mem::size_of::<Namespace>() == 64);
    assert!(core::mem::offset_of!(Namespace, depth) == 48);
};

const COMPLETE: u32 = 1;
const UNSUPPORTED: u32 = 2;
const MALFORMED: u32 = 4;
const LIMIT: u32 = 8;
const MAX_TERMS: u32 = 256;
const MAX_DEPTH: u32 = 16;

fn skip_name(input: &[u8]) -> Result<&[u8], u32> {
    input.get(name_bytes(input).ok_or(MALFORMED)?..).ok_or(MALFORMED)
}

fn walk(mut input: &[u8], out: &mut Namespace, depth: u32, recurse: bool,
        cursor: &mut usize) -> Result<(), u32> {
    while let Some((&op, tail)) = input.split_first() {
        if recurse && out.terms.count >= MAX_TERMS { return Err(LIMIT); }
        if recurse && matches!(op, 6 | 8 | 0x15) {
            let value = skip_name(tail)?;
            input = match op {
                6 => {
                    let next = skip_name(value)?;
                    out.aliases += 1;
                    next
                }
                8 => {
                    let width = scalar_width(value).map_err(|status|
                        if status == 1 { UNSUPPORTED } else { MALFORMED })?;
                    let next = value.get(width..).ok_or(MALFORMED)?;
                    out.names += 1;
                    next
                }
                _ => {
                    if *value.get(1).ok_or(MALFORMED)? > 7 { return Err(MALFORMED); }
                    out.externals += 1;
                    value.get(2..).ok_or(MALFORMED)?
                }
            };
            out.terms.count += 1;
            continue;
        }

        let (kind, encoded) = match op {
            0x10 | 0x14 => (op, tail),
            0x5b => {
                let (&ext, rest) = tail.split_first().ok_or(MALFORMED)?;
                if !(0x82..=0x85).contains(&ext) { return Err(UNSUPPORTED); }
                (ext, rest)
            }
            _ => return Err(UNSUPPORTED),
        };
        // On a malformed known package the shallow ABI points at PkgLength.
        *cursor = encoded.as_ptr() as usize;
        let pkg = package(encoded).ok_or(MALFORMED)?;
        let payload = encoded.get(pkg.width as usize..pkg.length as usize).ok_or(MALFORMED)?;
        let extra = match kind { 0x14 => 1, 0x83 => 6, 0x84 => 3, _ => 0 };
        let body = skip_name(payload)?.get(extra..).ok_or(MALFORMED)?;
        if out.terms.count >= MAX_TERMS { return Err(LIMIT); }
        out.terms.count += 1;
        match kind {
            0x10 => out.terms.scopes += 1,
            0x14 => out.terms.methods += 1,
            0x82 => out.terms.devices += 1,
            0x83 => out.terms.processors += 1,
            0x84 => out.terms.powers += 1,
            _ => out.terms.thermal += 1,
        }
        if recurse && kind != 0x14 && !body.is_empty() {
            if depth >= MAX_DEPTH { return Err(LIMIT); }
            out.depth = out.depth.max(depth + 1);
            out.nested += 1;
            walk(body, out, depth + 1, true, cursor)?;
        }
        input = encoded.get(pkg.length as usize..).ok_or(MALFORMED)?;
        *cursor = input.as_ptr() as usize;
    }
    Ok(())
}

unsafe fn terms_input<'a>(start: usize, end: usize) -> Option<&'a [u8]> {
    if start != 0 && start == end { return Some(&[]); }
    // SAFETY: caller supplies a readable stable AML term list.
    unsafe { enclosing(start, end) }
}

/// # Safety
/// Supply a readable term list and a separate writable 32-byte summary.
#[no_mangle]
pub unsafe extern "sysv64" fn aml_package_summary(start: usize, end: usize, out: *mut Terms) -> usize {
    if out.is_null() { return 0; }
    // SAFETY: forwarded term list contract.
    let Some(bytes) = (unsafe { terms_input(start, end) }) else { return 0 };
    let mut cursor = start;
    let mut result = Namespace::default();
    result.terms.status = walk(bytes, &mut result, 0, false, &mut cursor).err().unwrap_or(COMPLETE);
    // SAFETY: caller provides writable output, with no alignment requirement.
    unsafe { out.write_unaligned(result.terms) };
    cursor
}

/// # Safety
/// Supply a readable term list and a separate writable 64-byte summary.
#[no_mangle]
pub unsafe extern "sysv64" fn aml_namespace_summary(start: usize, end: usize, out: *mut Namespace) -> usize {
    if out.is_null() { return 0; }
    // SAFETY: forwarded term list contract.
    let Some(bytes) = (unsafe { terms_input(start, end) }) else { return 0 };
    let mut result = Namespace::default();
    let mut cursor = start;
    result.terms.status = walk(bytes, &mut result, 0, true, &mut cursor).err().unwrap_or(COMPLETE);
    // SAFETY: caller provides writable output, with no alignment requirement.
    unsafe { out.write_unaligned(result) };
    out as usize
}

#[cfg(test)]
mod walk_tests {
    use super::*;

    fn namespace(bytes: &[u8]) -> Namespace {
        let mut out = Namespace::default();
        let p = bytes.as_ptr() as usize;
        // SAFETY: separate input slice and live output record.
        let returned = unsafe { aml_namespace_summary(p, p + bytes.len(), &mut out) };
        assert_eq!(returned, &out as *const _ as usize);
        out
    }

    #[test]
    fn nested_literals_alias_external_and_opaque_method() {
        let bytes = [0x10, 10, 0, 8, 0, 1, 0x14, 4, 0, 0, 0xfe,
                     6, 0, 0, 0x15, 0, 1, 7];
        let out = namespace(&bytes);
        assert_eq!((out.terms.status, out.terms.count), (COMPLETE, 5));
        assert_eq!((out.terms.scopes, out.terms.methods, out.depth, out.nested), (1, 1, 1, 1));
        assert_eq!((out.aliases, out.names, out.externals), (1, 1, 1));
        assert_eq!(namespace(&[8, 0, 0x11]).terms.status, UNSUPPORTED);
        assert_eq!(namespace(&[8, 0, 0x0b, 0]).terms.status, MALFORMED);
        assert_eq!(namespace(&[0x15, 0, 1, 8]).terms.status, MALFORMED);
    }

    #[test]
    fn depth_and_term_limits_keep_partial_counts() {
        let mut nested = vec![8, 0, 1];
        for _ in 0..17 {
            let mut next = vec![0x10, (nested.len() + 2) as u8, 0];
            next.extend(nested);
            nested = next;
        }
        let out = namespace(&nested);
        assert_eq!((out.terms.status, out.depth, out.terms.count), (LIMIT, 16, 17));
        let mut terms = [0x10, 2, 0].repeat(256);
        assert_eq!(namespace(&terms).terms.status, COMPLETE);
        terms.push(0xfe);
        assert_eq!(namespace(&terms).terms.status, LIMIT);
    }

    #[test]
    fn shallow_cursor_distinguishes_unknown_opcode_and_bad_header() {
        for (tail, offset, status) in [
            (&[0x5b, 0x99][..], 3, UNSUPPORTED),
            (&[0x5b, 0x83, 2, 0][..], 5, MALFORMED),
            (&[0x14, 2, 0][..], 4, MALFORMED),
            (&[][..], 3, COMPLETE),
        ] {
            let mut bytes = vec![0x10u8, 2, 0];
            bytes.extend_from_slice(tail);
            let p = bytes.as_ptr() as usize;
            let mut out = Terms::default();
            // SAFETY: live input and separate writable summary.
            let next = unsafe { aml_package_summary(p, p + bytes.len(), &mut out) };
            assert_eq!((next, out.status, out.count), (p + offset, status, 1));
        }
    }
}

use crate::acpi_info::{AcpiInfo, ACPI_FLAG_ROOT_VALID, ACPI_FLAG_SSDT_TRUNCATED, ACPI_MAX_SSDT};
use crate::fadt_info::{FadtInfo, FADT_FLAG_VALID, FADT_FLAG_DSDT_VALID};

const DSDT_FOUND: u32 = 1;
const SSDT_FOUND: u32 = 2;
const TRUNCATED: u32 = 4;
const BYTE_LIMIT: u32 = 8;
pub(super) const PARTIAL: u32 = 16;
const MAX_BYTES: u32 = 4 * 1024 * 1024;

#[repr(C)]
#[derive(Default)]
pub struct System {
    pub(super) flags: u32,
    pub(super) tables: u32,
    complete: u32,
    unsupported: u32,
    malformed: u32,
    limited: u32,
    bytes: u32,
    terms: u32,
    scopes: u32,
    methods: u32,
    devices: u32,
    processors: u32,
    powers: u32,
    thermal: u32,
    aliases: u32,
    names: u32,
    externals: u32,
    nested: u32,
    depth: u32,
}

const _: () = {
    assert!(core::mem::size_of::<System>() == 76);
    assert!(core::mem::offset_of!(System, terms) == 28);
    assert!(core::mem::offset_of!(System, depth) == 72);
};

impl System {
    // False stops the whole pass only when the aggregate budget is exhausted.
    unsafe fn scan(&mut self, address: u64, signature: &[u8; 4]) -> bool {
        let table = if address.checked_add(8).is_none() {
            &[][..]
        } else {
            // SAFETY: ACPI discovery supplied stable, validated table storage.
            unsafe { super::table_bytes(address as *const u8, signature, 36) }
        };
        let Some(bytes) = table.get(36..) else {
            self.flags |= PARTIAL;
            self.tables += 1;
            self.malformed += 1;
            return true;
        };
        let length = bytes.len() as u32;
        if length > MAX_BYTES - self.bytes {
            self.flags |= BYTE_LIMIT | TRUNCATED | PARTIAL;
            return false;
        }
        let mut out = Namespace::default();
        let mut cursor = bytes.as_ptr() as usize;
        let result = walk(bytes, &mut out, 0, true, &mut cursor);
        if result.is_err() { self.flags |= PARTIAL; }
        match result {
            Ok(()) => self.complete += 1,
            Err(UNSUPPORTED) => self.unsupported += 1,
            Err(LIMIT) => self.limited += 1,
            Err(_) => self.malformed += 1,
        }
        self.tables += 1;
        self.bytes += length;
        self.terms += out.terms.count;
        self.scopes += out.terms.scopes;
        self.methods += out.terms.methods;
        self.devices += out.terms.devices;
        self.processors += out.terms.processors;
        self.powers += out.terms.powers;
        self.thermal += out.terms.thermal;
        self.aliases += out.aliases;
        self.names += out.names;
        self.externals += out.externals;
        self.nested += out.nested;
        self.depth = self.depth.max(out.depth);
        true
    }
}

/// # Safety
/// Non-null inputs must be readable discovery summaries with stable, readable
/// table storage as validated by ACPI discovery and FADT parsing. Non-null
/// output must point to a separate writable 76-byte summary.
#[no_mangle]
pub unsafe extern "sysv64" fn aml_inventory_system_tables(
    acpi: *const AcpiInfo, fadt: *const FadtInfo, output: *mut System,
) -> u32 {
    if output.is_null() { return 1; }
    let mut out = System::default();
    if acpi.is_null() || fadt.is_null() {
        // SAFETY: the non-null output is writable even on bad input.
        unsafe { output.write_unaligned(out) };
        return 1;
    }
    // SAFETY: inputs are separate, initialized discovery records.
    let (a, f) = unsafe { (acpi.read_unaligned(), fadt.read_unaligned()) };
    let valid = FADT_FLAG_VALID | FADT_FLAG_DSDT_VALID;
    if f.flags & valid == valid {
        out.flags |= DSDT_FOUND;
        // SAFETY: validated DSDT storage. One table cannot exhaust 4 MiB.
        unsafe { out.scan(f.dsdt_address, b"DSDT") };
    }
    if a.flags & ACPI_FLAG_ROOT_VALID != 0 && a.ssdt_count != 0 {
        out.flags |= SSDT_FOUND;
        if a.ssdt_truncated != 0 || a.flags & ACPI_FLAG_SSDT_TRUNCATED != 0
            || a.ssdt_count as usize > ACPI_MAX_SSDT
        {
            out.flags |= PARTIAL | TRUNCATED;
        }
        for &address in a.ssdt_addresses.iter().take(a.ssdt_count as usize) {
            // SAFETY: the discovery inventory covers each retained SSDT.
            if !unsafe { out.scan(address, b"SSDT") } { break; }
        }
    }
    // SAFETY: caller supplied independent writable output.
    unsafe { output.write_unaligned(out) };
    0
}

#[cfg(test)]
mod system_tests {
    use super::*;

    fn table(signature: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 36];
        bytes[..4].copy_from_slice(signature);
        bytes[4..8].copy_from_slice(&(36 + payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn retain_partial_counts_and_continue_with_later_tables() {
        let dsdt = table(b"DSDT", &[8, 0, 1, 0xfe]);
        let ssdt = table(b"SSDT", &[0x10, 2, 0]);
        let f = FadtInfo { flags: FADT_FLAG_VALID | FADT_FLAG_DSDT_VALID,
                           dsdt_address: dsdt.as_ptr() as u64, ..Default::default() };
        let mut a = AcpiInfo { flags: ACPI_FLAG_ROOT_VALID, ssdt_count: 2, ..Default::default() };
        a.ssdt_addresses[0] = dsdt.as_ptr() as u64; // wrong signature
        a.ssdt_addresses[1] = ssdt.as_ptr() as u64;
        let mut out = System::default();
        // SAFETY: both table buffers remain live, with independent output.
        assert_eq!(unsafe { aml_inventory_system_tables(&a, &f, &mut out) }, 0);
        assert_eq!(out.flags, PARTIAL | DSDT_FOUND | SSDT_FOUND);
        assert_eq!((out.tables, out.complete, out.unsupported, out.malformed), (3, 1, 1, 1));
        assert_eq!((out.terms, out.names, out.scopes, out.bytes), (2, 1, 1, 7));
    }

    #[test]
    fn budget_counts_only_accepted_payloads() {
        let bytes = table(b"SSDT", &[8, 0, 1]);
        let mut out = System { bytes: MAX_BYTES - 3, ..Default::default() };
        // SAFETY: the table remains live across both scans.
        unsafe {
            assert!(out.scan(bytes.as_ptr() as u64, b"SSDT"));
            assert!(!out.scan(bytes.as_ptr() as u64, b"SSDT"));
        }
        assert_eq!((out.bytes, out.tables, out.names), (MAX_BYTES, 1, 1));
        assert_eq!(out.flags, PARTIAL | BYTE_LIMIT | TRUNCATED);
    }
}

// SAFETY: these four legacy entry points return carry and, for PkgLength,
// two extra registers. Each adapter aligns the stack for the SysV Rust call,
// restores it before setting carry and preserves all callee-saved registers.
core::arch::global_asm!(
    ".text",
    ".global aml_decode_pkg_length",
    "aml_decode_pkg_length:",
    "push rdi",
    "call {package}",
    "pop rdi",
    "test eax, eax",
    "jz 2f",
    "lea r8, [rdi + rdx]",
    "lea r9, [rdi + rax]",
    "clc",
    "ret",
    "2:",
    "xor r8d, r8d",
    "xor r9d, r9d",
    "stc",
    "ret",
    ".global aml_parse_namestring",
    "aml_parse_namestring:",
    "sub rsp, 8",
    "call {name}",
    "add rsp, 8",
    "cmp rax, 1",
    "ret",
    ".global aml_walk_package_terms",
    "aml_walk_package_terms:",
    "sub rsp, 8",
    "call {terms}",
    "add rsp, 8",
    "cmp rax, 1",
    "ret",
    ".global aml_walk_namespace_terms",
    "aml_walk_namespace_terms:",
    "sub rsp, 8",
    "call {namespace}",
    "add rsp, 8",
    "cmp rax, 1",
    "ret",
    package = sym aml_package_fields,
    name = sym aml_name_end,
    terms = sym aml_package_summary,
    namespace = sym aml_namespace_summary,
);

#[cfg(test)]
mod abi_tests {
    #[test]
    fn name_carry_survives_the_stack_unwind() {
        for (input, valid) in [(&b"_ABC"[..], true), (&b"_AB"[..], false)] {
            let start = input.as_ptr() as usize;
            let result: usize;
            let carry: u8;
            // SAFETY: live input, normal SysV stack and explicit ABI clobbers.
            unsafe {
                core::arch::asm!(
                    "call aml_parse_namestring", "setc cl",
                    lateout("cl") carry,
                    in("rdi") start, in("rsi") start + input.len(),
                    lateout("rax") result, clobber_abi("sysv64"),
                );
            }
            assert_eq!(carry, u8::from(!valid));
            assert_eq!(result, if valid { start + 4 } else { 0 });
        }
    }
}
