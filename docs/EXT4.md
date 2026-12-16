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

## File access

The inline extent leaf holds up to four initialized extents. Lookup checks all
entries for ordering, overlap and physical and logical range bounds. A sparse
hole is distinguishable from an invalid tree. Both the root directory and
`/hello.txt` require a mapped logical block zero.

The root directory cache holds one block. The syscall path resolves root and
the cached regular file, including relative `openat` through a root fd.
Duplicated descriptors share offsets and status flags. Directory positions
use byte offsets at record boundaries. File and directory syscalls read the
cache without polling the device.
