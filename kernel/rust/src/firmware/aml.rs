//! Bounded AML package lengths and NameStrings. No method evaluation.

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
