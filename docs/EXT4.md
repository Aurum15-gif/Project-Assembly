# Bootstrap ext4 reader

The BSP reads the test volume through polled NVMe queue 1 before entering user
mode. The QEMU harness works on a private copy of the 16 MiB image. Its first
two sectors are boot padding. The kernel performs a write/readback test there
and overwrites the data of `/hello.txt` in place without changing its size.
Use disposable test images.

## Geometry and features

- Identify Namespace must describe an active namespace with 512-byte sectors,
  no metadata, and `NUSE <= NCAP <= NSZE`. Smaller capacity requires thin
  provisioning. The driver accepts the legacy optimization hint and
  `OPTPERF_ALL` (including QEMU 10's `NSFEAT=0x34`). Neither changes LBA size.
- The volume must fit within `NSZE`. Its 1, 2 or 4 KiB block size must fit
  the page-aligned transfer buffers. The reader bounds block addresses by
  `s_blocks_count` and checks the shift to 512-byte LBAs.
- Linux inode layout and `EXTENTS` are required. The allowed additional
  incompatibility flags are `FILETYPE`, `64BIT`, `FLEX_BG` and `CSUM_SEED`.
  The last requires `METADATA_CSUM`. The reader does not verify metadata
  checksums. It rejects `BIGALLOC` and inodes outside the cached descriptor
  block.

## Logical block lookup

`ext4_map_extent_block` accepts the inode, logical block, filesystem block
count, block size and a synchronous read callback. It returns a positive
physical block for a mapping, zero for a sparse hole and -1 on corruption,
unsupported metadata or I/O failure. The root directory and `/hello.txt`
require a mapped block zero.

The 60-byte inode root holds up to four entries. An empty inline leaf denotes
a sparse file. An index chooses the last key at or below the requested
logical block. Requests before the first root key are holes. Each external
child must be nonempty, start at the selected key, have one less level and
stay below the next key or the inherited upper bound.

The walker checks every entry of each visited node, including entries after
a match. Keys increase strictly, sibling block addresses must be distinct,
and a link cannot revisit an ancestor. Initialized extents must fit the
logical interval, the 48-bit physical address range and the filesystem.
They cannot cover a metadata block on the current path. Unwritten extents
are unsupported. Lookup does not check the contents of unselected subtrees.

Inline lookups do no device I/O. Indexed lookups issue at most one read per
level, up to five, into one dedicated page. The BSP serializes use of that
page and the NVMe queue during boot. `make qemu-ext4-test` uses e2fsprogs to
grow the root twice in a private fixture. It checks normal startup and a
wrong-depth child rejected at E404.

## File access

The root directory cache holds up to 16 filesystem blocks in logical order.
The reader requires a positive whole-block inode size, rejects holes, and
uses a page-aligned scratch buffer for each transfer. The syscall path
resolves the root and the cached regular file, including relative `openat`
through a root fd. It performs no device I/O.

Each block contains its own aligned record chain. Lookup, `getdents64` and
directory `lseek` validate the whole cache, even after an early hit.
The scanner accepts legacy and FILETYPE entries and skips inode-zero
records, including checksum tails. It scans linearly without using HTree
keys. Invalid records return EIO. Seeking to a non-boundary returns EINVAL.

Duplicated descriptors share offsets and status flags. Directory cookies
are byte offsets. A returned `d_off` points to the next live entry or EOF,
even across deleted records and block boundaries. A seek can also target
a deleted record boundary. The next read skips it.

The CPL3 probe duplicates the root fd after reading dot, then enumerates
through EOF in 512-byte batches. It requires `hello.txt`, increasing cookies,
and matching final positions from `lseek` and `statx`. The multi-block QEMU
fixture moves the file name to a noncontiguous second block. Extending a
deleted record across the boundary must reject the directory at E406.
