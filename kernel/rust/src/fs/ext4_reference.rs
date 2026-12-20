//! Conservative ext4 inode-reference queries used before reclaiming snapshot rows.
//!
//! A directory is authoritative while its RAM copy exists. Otherwise each
//! original directory block is re-read and validated through the namespace's
//! inode/block callbacks. Any malformed block or I/O failure is treated as
//! "referenced" so metadata is never reclaimed on incomplete evidence.

const NAMESPACE_BLOCK_SIZE: u64 = 16;
const NAMESPACE_INODE_COUNT: u64 = 20;
const NAMESPACE_HAS_FILETYPE: u64 = 24;
const NAMESPACE_READ_INODE: u64 = 32;
const NAMESPACE_COUNT: u64 = 48;
const NAMESPACE_NODES: u64 = 56;

const NODE_SIZE: u64 = 20;
const NODE_DATA: u64 = 32;
const NODE_KIND: u64 = 56;
const NODE_SIZE_BYTES: u64 = 64;
const NODE_KIND_DIRECTORY: u32 = 2;

const INODE_LINKS: u64 = 0x1A;
const MAX_NODES: u32 = 128;
const DIRECTORY_VALID: u32 = 0;
const DIRECTORY_BLOCK_VALID: u32 = 0;

#[repr(align(4096))]
struct ReferenceScratch([u8; 4096]);

static mut REFERENCE_SCRATCH: ReferenceScratch = ReferenceScratch([0; 4096]);

unsafe fn read_u16(address: u64) -> u16 {
    // SAFETY: the caller provides an address inside a live ext4 record/block.
    unsafe { core::ptr::read_unaligned(address as *const u16) }
}

unsafe fn read_u32(address: u64) -> u32 {
    // SAFETY: the caller provides an address inside a live ext4 record/block.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}

unsafe fn read_u64(address: u64) -> u64 {
    // SAFETY: the caller provides an address inside a live ext4 record/block.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

fn block_size_is_valid(size: u32) -> bool {
    (1024..=4096).contains(&size) && size.is_power_of_two()
}

/// Scan one validated ext4 directory block for matching inode references.
/// Returns (match count, first absolute entry cookie).
fn block_reference_scan(
    block: &[u8],
    target: u32,
    expected_type: u32,
    directory_offset: u64,
) -> Result<(u32, u64), ()> {
    if block.len() < 8 || target == 0 {
        return Err(());
    }

    let mut offset = 0usize;
    let mut count = 0u32;
    let mut first = 0u64;
    while offset < block.len() {
        let remaining = block.len().checked_sub(offset).ok_or(())?;
        if remaining < 8 {
            return Err(());
        }
        let record = block.get(offset..).ok_or(())?;
        let inode = u32::from_le_bytes(
            record.get(0..4).ok_or(())?.try_into().map_err(|_| ())?,
        );
        let record_length = usize::from(u16::from_le_bytes(
            record.get(4..6).ok_or(())?.try_into().map_err(|_| ())?,
        ));
        if record_length < 8 || record_length & 3 != 0 || record_length > remaining {
            return Err(());
        }

        if inode == target {
            let name_length = usize::from(*record.get(6).ok_or(())?);
            let file_type = u32::from(*record.get(7).ok_or(())?);
            if expected_type == 2 {
                let first_name = *record.get(8).ok_or(())?;
                let second_name = if name_length == 2 {
                    *record.get(9).ok_or(())?
                } else {
                    0
                };
                if (name_length == 1 && first_name == b'.')
                    || (name_length == 2 && first_name == b'.' && second_name == b'.')
                {
                    offset = offset.checked_add(record_length).ok_or(())?;
                    continue;
                }
            }
            if expected_type != 0 && file_type != 0 && file_type != expected_type {
                return Err(());
            }

            count = count.checked_add(1).ok_or(())?;
            if first == 0 {
                first = directory_offset
                    .checked_add(u64::try_from(offset).map_err(|_| ())?)
                    .and_then(|value| value.checked_add(1))
                    .ok_or(())?;
            }
        }

        offset = offset.checked_add(record_length).ok_or(())?;
    }

    if offset == block.len() { Ok((count, first)) } else { Err(()) }
}

unsafe fn directory_reference_scan(
    namespace: u64,
    row: u64,
    target: u32,
    expected_type: u32,
) -> Result<(u32, u64), ()> {
    if namespace == 0 || row == 0 || target == 0 {
        return Err(());
    }
    // SAFETY: namespace and row are stable records supplied by the ext4 mount.
    let (block_size, inode_count, has_filetype, directory_size, data) = unsafe {
        (
            read_u32(namespace + NAMESPACE_BLOCK_SIZE),
            read_u32(namespace + NAMESPACE_INODE_COUNT),
            read_u32(namespace + NAMESPACE_HAS_FILETYPE),
            read_u32(row + NODE_SIZE),
            read_u64(row + NODE_DATA),
        )
    };
    if !block_size_is_valid(block_size)
        || directory_size == 0
        || directory_size % block_size != 0
        || unsafe { read_u32(row + NODE_KIND) } != NODE_KIND_DIRECTORY
    {
        return Err(());
    }

    let mut platform = NamespacePlatform;
    let scratch = super::ext4_original::Platform::scratch(&mut platform);
    if scratch == 0 || scratch & 4095 != 0 {
        return Err(());
    }

    let mut offset = 0u32;
    let mut total_count = 0u32;
    let mut first = 0u64;
    while offset < directory_size {
        let page = if data != 0 {
            data.checked_add(u64::from(offset)).ok_or(())?
        } else {
            let block_index = offset / block_size;
            // SAFETY: original::directory_block bounds the logical block,
            // re-reads the inode, copies a complete block and validates it.
            let status = unsafe {
                super::ext4_original::directory_block(
                    namespace,
                    row,
                    block_index,
                    scratch,
                    0,
                    &mut platform,
                )
            };
            if status != DIRECTORY_BLOCK_VALID {
                return Err(());
            }
            scratch
        };

        // SAFETY: backed row data is a complete resident snapshot, or the
        // original-directory API just populated a complete block in scratch.
        let bytes = unsafe {
            core::slice::from_raw_parts(page as *const u8, block_size as usize)
        };
        if data != 0 {
            let status = super::ext4_directory::validate(
                bytes,
                block_size,
                inode_count,
                has_filetype != 0,
                0,
            );
            if status != DIRECTORY_VALID {
                return Err(());
            }
        }

        let (block_count, block_first) = block_reference_scan(
            bytes,
            target,
            expected_type,
            u64::from(offset),
        )?;
        total_count = total_count.checked_add(block_count).ok_or(())?;
        if first == 0 && block_first != 0 {
            first = block_first;
        }
        offset = offset.checked_add(block_size).ok_or(())?;
    }

    if offset == directory_size {
        Ok((total_count, first))
    } else {
        Err(())
    }
}

/// Assembly ABI: RDI=namespace, RSI=directory, EDX=target inode, ECX=expected
/// dirent type (0 any, 1 regular/unknown, 2 directory excluding dot entries,
/// 7 symlink/unknown). RAX=match count or -1; RDX=first absolute cookie.
///
/// A u128 SysV64 return is carried in RDX:RAX. Encoding the count in the low
/// word and first cookie in the high word preserves the legacy two-register
/// result consumed by ext4_discover_row_impl without a shim.
///
/// # Safety
/// The namespace and directory row are live and resident. The BSP serializes
/// ext4 namespace I/O while unbacked directory blocks use the shared scratch.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_directory_reference_scan(
    namespace: u64,
    directory: u64,
    target: u32,
    expected_type: u32,
) -> u128 {
    // SAFETY: forwarded caller contract; malformed ext4 contents fail closed.
    match unsafe { directory_reference_scan(namespace, directory, target, expected_type) } {
        Ok((count, first)) => (u128::from(first) << 64) | u128::from(count),
        Err(()) => u128::from(u64::MAX),
    }
}


struct NamespacePlatform;

impl super::ext4_original::Platform for NamespacePlatform {
    fn read_inode(&mut self, callback: u64, inode: u32) -> u64 {
        if callback == 0 {
            return 0;
        }
        // SAFETY: the namespace callback was published by trusted mount setup
        // and has the ext4 inode-reader SysV64 ABI.
        let read: unsafe extern "sysv64" fn(u32) -> u64 =
            unsafe { core::mem::transmute(callback as usize) };
        // SAFETY: the ext4 reader validates the inode number and output record.
        unsafe { read(inode) }
    }

    fn copy_block(&mut self, callback: u64, inode: u64, block: u32, page: u64) -> u32 {
        if callback == 0 || inode == 0 || page == 0 {
            return 1;
        }
        // SAFETY: the namespace callback was published by trusted mount setup.
        let copy: unsafe extern "sysv64" fn(u64, u32, u64) -> i32 =
            unsafe { core::mem::transmute(callback as usize) };
        // SAFETY: inode record and aligned destination belong to the namespace
        // reader; ext4_original::directory_block has checked their geometry.
        unsafe { copy(inode, block, page) as u32 }
    }

    fn validate(
        &mut self,
        page: u64,
        block_size: u32,
        inode_count: u32,
        has_filetype: u32,
        cookie: u64,
    ) -> u32 {
        if page == 0 || !block_size_is_valid(block_size) {
            return 1;
        }
        // SAFETY: block_size is bounded to 1-4 KiB and the caller supplies a
        // complete resident page/block returned by the namespace copy path.
        let bytes = unsafe {
            core::slice::from_raw_parts(page as *const u8, block_size as usize)
        };
        super::ext4_directory::validate(
            bytes,
            block_size,
            inode_count,
            has_filetype != 0,
            cookie,
        )
    }

    fn scratch(&mut self) -> u64 {
        // SAFETY: callers serialize the BSP ext4 read path; the scratch page is
        // private, page-aligned module storage.
        unsafe { core::ptr::addr_of_mut!(REFERENCE_SCRATCH.0) as *mut u8 as u64 }
    }

    fn stream_lookup(
        &mut self,
        inode: u64,
        name: u64,
        length: u32,
        stream: &super::ext4_original::DirectoryStream,
    ) -> i64 {
        if inode == 0 || name == 0 {
            return -5;
        }
        // SAFETY: the stream ABI is shared with ext4_directory.rs; both records
        // remain live for this synchronous call.
        unsafe extern "sysv64" {
            fn ext4_directory_stream_lookup(
                inode: u64,
                name: u64,
                length: u32,
                stream: *const super::ext4_original::DirectoryStream,
            ) -> i64;
        }
        // SAFETY: caller-supplied namespace records and callbacks remain live.
        unsafe { ext4_directory_stream_lookup(inode, name, length, stream) }
    }
}

/// Return true when a directory contains target, or when it cannot be read
/// or validated completely.
///
/// # Safety
/// namespace and row are live records inside a resident EXT4_NAMESPACE.
unsafe fn directory_references_inode(namespace: u64, row: u64, target: u32) -> Result<bool, ()> {
    if namespace == 0 || row == 0 || target == 0 {
        return Err(());
    }
    // SAFETY: namespace and row are stable records supplied by the mount.
    let (block_size, inode_count, has_filetype, directory_size, data) = unsafe {
        (
            read_u32(namespace + NAMESPACE_BLOCK_SIZE),
            read_u32(namespace + NAMESPACE_INODE_COUNT),
            read_u32(namespace + NAMESPACE_HAS_FILETYPE),
            read_u32(row + NODE_SIZE),
            read_u64(row + NODE_DATA),
        )
    };
    if !block_size_is_valid(block_size)
        || directory_size == 0
        || directory_size % block_size != 0
        || unsafe { read_u32(row + NODE_KIND) } != NODE_KIND_DIRECTORY
    {
        return Err(());
    }

    let mut platform = NamespacePlatform;
    let scratch = super::ext4_original::Platform::scratch(&mut platform);
    if scratch == 0 || scratch & 4095 != 0 {
        return Err(());
    }

    let mut offset = 0u32;
    while offset < directory_size {
        let page = if data != 0 {
            data.checked_add(u64::from(offset)).ok_or(())?
        } else {
            let block_index = offset / block_size;
            // SAFETY: original::directory_block bounds the logical block,
            // re-reads the inode, copies a complete block and validates it.
            let status = unsafe {
                super::ext4_original::directory_block(
                    namespace,
                    row,
                    block_index,
                    scratch,
                    0,
                    &mut platform,
                )
            };
            if status != DIRECTORY_BLOCK_VALID {
                return Err(());
            }
            scratch
        };

        // SAFETY: backed row data is a complete resident snapshot, or the
        // original-directory API just populated a complete block in scratch.
        let bytes = unsafe {
            core::slice::from_raw_parts(page as *const u8, block_size as usize)
        };

        if data != 0 {
            let status = super::ext4_directory::validate(
                bytes,
                block_size,
                inode_count,
                has_filetype != 0,
                0,
            );
            if status != DIRECTORY_VALID {
                return Err(());
            }
        }

        if block_references_inode(bytes, target)? {
            return Ok(true);
        }
        offset = offset.checked_add(block_size).ok_or(())?;
    }

    if offset == directory_size { Ok(false) } else { Err(()) }
}

/// Return EAX=1 when an inode is referenced or its status is uncertain, else 0.
///
/// RAM-backed directories are scanned first. When no cached directory mentions
/// the inode, on-disk i_links_count remains authoritative for references in
/// directories whose rows have been evicted from the snapshot.
///
/// # Safety
/// namespace is a live EXT4_NAMESPACE; its node rows and inode callback remain
/// resident. The BSP caller serializes ext4 namespace I/O because original
/// directory reads use a module-owned scratch page.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_namespace_inode_referenced(
    namespace: u64,
    inode: u32,
) -> u32 {
    if namespace == 0 || namespace & 7 != 0 || inode == 0 {
        return 1;
    }

    // SAFETY: namespace is a live EXT4_NAMESPACE supplied by the BSP.
    let (inode_count, count, nodes) = unsafe {
        (
            read_u32(namespace + NAMESPACE_INODE_COUNT),
            read_u32(namespace + NAMESPACE_COUNT),
            namespace + NAMESPACE_NODES,
        )
    };
    if inode > inode_count || count > MAX_NODES {
        return 1;
    }

    for index in 0..u64::from(count) {
        let Some(displacement) = index.checked_mul(NODE_SIZE_BYTES) else {
            return 1;
        };
        let Some(row) = nodes.checked_add(displacement) else {
            return 1;
        };
        if row & 7 != 0 || row.checked_add(NODE_SIZE_BYTES).is_none() {
            return 1;
        }
        // SAFETY: the namespace node array contains count fixed-size rows.
        let kind = unsafe { read_u32(row + NODE_KIND) };
        if kind != NODE_KIND_DIRECTORY {
            continue;
        }
        // SAFETY: each directory row is part of the live namespace snapshot.
        match unsafe { directory_reference_scan(namespace, row, inode, 0) } {
            Ok((0, _)) => {}
            Ok((_, _)) | Err(()) => return 1,
        }
    }

    // Directory rows may have been evicted. Global i_links_count is the
    // conservative fallback for references not represented in RAM.
    // SAFETY: inode-reader callback belongs to the live namespace.
    let read_callback = unsafe { read_u64(namespace + NAMESPACE_READ_INODE) };
    if read_callback == 0 {
        return 1;
    }
    let mut platform = NamespacePlatform;
    let record = super::ext4_original::Platform::read_inode(
        &mut platform,
        read_callback,
        inode,
    );
    if record == 0 || record.checked_add(INODE_LINKS + 2).is_none() {
        return 1;
    }
    // SAFETY: reader returned a complete inode record for this bounded inode.
    if unsafe { read_u16(record + INODE_LINKS) } != 0 { 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_reference_scan_preserves_type_dot_and_first_cookie_rules() {
        let mut block = [0u8; 1024];
        let mut offset = 0usize;
        for (inode, name, kind) in [
            (42u32, &b"."[..], 2u8),
            (42u32, &b".. "[..2], 2u8),
            (42u32, &b"alias"[..], 2u8),
            (43u32, &b"regular"[..], 1u8),
        ] {
            let length = if offset + 16 > block.len() {
                block.len() - offset
            } else {
                (8 + name.len() + 3) & !3
            };
            block[offset..offset + 4].copy_from_slice(&inode.to_le_bytes());
            block[offset + 4..offset + 6].copy_from_slice(&(length as u16).to_le_bytes());
            block[offset + 6] = name.len() as u8;
            block[offset + 7] = kind;
            block[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
            offset += length;
        }
        if offset < block.len() {
            let remaining = block.len() - offset;
            block[offset + 4..offset + 6].copy_from_slice(&(remaining as u16).to_le_bytes());
        }

        let directories = block_reference_scan(&block, 42, 2, 0x2000).unwrap();
        assert_eq!(directories, (1, 0x2000 + 12 + 12 + 1));
        assert_eq!(block_reference_scan(&block, 42, 1, 0x2000), Err(()));
        assert_eq!(block_reference_scan(&block, 42, 7, 0x2000), Err(()));
        assert_eq!(block_reference_scan(&block, 99, 0, 0), Ok((0, 0)));
    }

    #[test]
    fn directory_reference_scan_counts_unknown_types_and_returns_first_cookie() {
        let mut block = [0u8; 1024];
        let records = [
            (7u32, &b"one"[..], 0u8),
            (7u32, &b"two"[..], 0u8),
        ];
        let mut offset = 0usize;
        for (inode, name, kind) in records {
            let length = (8 + name.len() + 3) & !3;
            block[offset..offset + 4].copy_from_slice(&inode.to_le_bytes());
            block[offset + 4..offset + 6].copy_from_slice(&(length as u16).to_le_bytes());
            block[offset + 6] = name.len() as u8;
            block[offset + 7] = kind;
            block[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
            offset += length;
        }
        let remaining = block.len() - offset;
        block[offset + 4..offset + 6].copy_from_slice(&(remaining as u16).to_le_bytes());
        assert_eq!(block_reference_scan(&block, 7, 1, 4096), Ok((2, 4096 + 1)));
    }

    #[test]
    fn reference_scan_rejects_malformed_record_chains_and_finds_exact_inodes() {
        let mut block = [0u8; 1024];
        block[0..4].copy_from_slice(&2u32.to_le_bytes());
        block[4..6].copy_from_slice(&12u16.to_le_bytes());
        block[6] = 1;
        block[8] = b'.';
        block[12..16].copy_from_slice(&42u32.to_le_bytes());
        block[16..18].copy_from_slice(&1012u16.to_le_bytes());
        block[18] = 4;
        block[20..24].copy_from_slice(b"file");
        assert_eq!(block_references_inode(&block, 42), Ok(true));
        assert_eq!(block_references_inode(&block, 99), Ok(false));
        block[16..18].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(block_references_inode(&block, 99), Err(()));
    }
}
