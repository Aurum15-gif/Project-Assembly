# Bootstrap ext4 reader

The BSP reads the test volume through polled NVMe queue 1 before entering user
mode. The QEMU harness works on a private copy of the 16 MiB image. Its first
two sectors are boot padding. The kernel performs a write/readback test there
and overwrites the data of `/hello.txt` in place without changing its size.
Use disposable test images.

The polled driver owns 16 submission and completion slots. Each command
uses one aligned 4 KiB DMA page and at most eight 512-byte sectors. After
the four bootstrap commands, both indices start at slot 4 with phase 1
and command ID 8. A completion transfers ownership when its phase matches.
The driver checks the ID and status from that same DW3 snapshot, then
advances the completion head even on a controller error. A timeout leaves
the head and phase unchanged. Writes invalidate the cache tags of the blocks
they change and the descriptor cache before the submission doorbell, including writes
whose final status is unknown.

## Geometry and features

- Identify Namespace must describe an active namespace with 512-byte sectors,
  no metadata, and `NUSE <= NCAP <= NSZE`. Smaller capacity requires thin
  provisioning. The driver accepts the legacy optimization hint and
  `OPTPERF_ALL` (including QEMU 10's `NSFEAT=0x34`). Neither changes LBA size.
- The volume must fit within `NSZE`. Its 1, 2 or 4 KiB block size must fit
  the page-aligned transfer buffers. The reader bounds block addresses by
  `s_blocks_count` and checks the shift to 512-byte LBAs.
- Linux inode layout and `EXTENTS` are required. The allowed additional
  incompatibility flags are `FILETYPE`, `64BIT`, `FLEX_BG`, `CSUM_SEED` and
  `RECOVER`, whose journal is replayed first.
  `CSUM_SEED` requires `METADATA_CSUM`. The reader does not verify metadata
  checksums. It rejects `BIGALLOC` and unsupported descriptor layouts (including
  `META_BG`). M475 selects the required primary descriptor block on demand,
  caching one page by its physical block number. The inode table uses a
  separate scratch page. Both transfers are bounded by filesystem size;
  a failed descriptor read invalidates its tag and inode location is
  published only after a successful inode transfer.

## Block cache

A direct-mapped read cache keys blocks by the full physical filesystem block
number; slot selection uses its low bits. It has 16384 slots, 64 MiB taken from
the page allocator before the first process starts, or fewer on a machine without
a free range that large. Until then it has the four slots of the kernel image. Only
positive blocks within the mounted volume are cached. Each slot has 4 KiB
of private storage, but transfers copy only the mounted block size.
Inode-table, extent-tree, streaming directory and snapshot data reads
share it. The caller still receives its own copy in its aligned DMA
scratch buffer; cache memory is never exposed as an inode or data pointer.
A miss invalidates the slot before I/O and publishes the tag only after
success. The BSP serializes the cache with its NVMe queue.

All NVM writes, including FUA and writes that subsequently fail, clear
the cache tags of the blocks they change and the separate primary descriptor tag before submission.
Writeback verification reads
continue to use the uncached device path. This is a clean read cache,
not a writeback cache or a replacement for the eager namespace.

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

## Inode-backed byte ranges (M478)

`ext4_read_file_range` accepts a namespace I/O context, a regular-file
inode record, an unsigned 64-bit byte offset, byte count and destination.
It clips to the 64-bit inode size, issues only the logical-block reads
intersecting the requested range, and zero-fills sparse holes. Requests
at or beyond EOF return zero. A nonempty range outside the extent
format's 32-bit logical-block space, invalid geometry, or an initial
transfer failure returns -EIO; a later transfer failure returns the
number of bytes already copied. The destination's untransferred bytes
are untouched. A separate one-page scratch buffer isolates failed reads
and is serialized with the existing BSP-only I/O callbacks.

The regular-file snapshot builder now uses this reader and requires the
entire file to be read successfully before publishing the mount. It
zeroes the final block's unused tail. This is a step toward direct
syscall reads; it does not yet remove the snapshot's arena or row limits.

## Regular-file syscall reads

The regular-file `read` and `pread64` paths use the same inode-backed
range reader when the file's contents are not in memory. The stable row's
inode number is resolved again, and its regular-file type and full on-disk size
must agree with the row before reading. Contents in memory are always newest,
because a file has to be there before it can change.

The user range is validated under the process root before I/O. The
process root excludes NVMe MMIO, so each at-most-4-KiB chunk switches
to the kernel root through the tracked root inventory, reads into a
supervisor bounce page, restores the process root, and only then copies
to the user buffer. No user address is dereferenced under the kernel
root. A failed first read returns EIO without advancing the descriptor.
A later failure returns the completed byte count. Only sequential reads
advance the shared offset, and only positive reads update volatile
atime. Original regular files with no RAM backing use inode-backed reads
even when unrelated rows are dirty. Short disk reads copy only their valid
prefix and stop without a speculative next chunk.

## Shared regular-file mappings

For a regular file opened read/write, `mmap(MAP_SHARED)` maps the file's
existing 4 KiB ext4 snapshot frames directly into the process page tables.
It does not copy file data into process-owned frames. Stores through the
mapping therefore update the same RAM bytes observed by `read`, `write`
and ext4 snapshot writeback. A writable shared map marks its row dirty
before it is returned, so `fsync`/sync writes the changed frames.

Shared mappings are supported only with a 4 KiB ext4 block size and when
the page-rounded requested range lies within the file's page-rounded EOF.
This keeps the mapping inside allocated backing, because its frames are mapped
at once. The final partial page uses the zero-filled tail of
the ext4 allocation. A read-only descriptor cannot create a writable shared
mapping or make one writable later with `mprotect`.

The PTE records that these frames belong to the ext4 arena, not the process
frame pool. Address-space duplication retains the same file frames, while
unmap/free never returns them to the process pool. Extending or truncating a
file while a process has it mapped with `MAP_SHARED` returns `EBUSY`.
The mapping pin is stored separately from the table of changes. A file with a pin
keeps its memory while the page tables of any process refer to it.

Stores through already-writable PTEs do not trap. A save therefore compares
the pages of every file that is mapped writable with the disk, and writes the
different ones. Read-only mappings pin the allocation but do not force writes.

## Read-only namespace

After the write/readback check, the BSP claims 65,536 contiguous driver
pages (256 MiB) under the paging lock. Without a free range that large it
halves the number, down to 1,024. It verifies their ownership and supervisor
direct aliases. It releases the lock before issuing any NVMe commands.
DMA still uses the page-aligned identity buffer. The reader copies each
block from there to the verified alias. A failed mount releases the claim
and halts startup. The completed snapshot remains pinned during user mode.

The reader visits directories breadth first from inode 2. A fixed queue
holds up to 512 unique inodes. Each row keeps the inode metadata, data
address, parent and first directory entry. The arena charges whole filesystem blocks for directories,
symlinks and materialized regular files. M480's kernel mount initially
publishes regular-file metadata only: a zero data pointer means the
original disk inode is still the sole backing. Such files consume no
arena reservation, may exceed the arena (up to the 32-bit row size limit),
and do not issue data reads during traversal. Hard links reuse one row.
The reader zero-fills sparse regular-file holes, accepts inline
symlinks up to 60 bytes and reads longer targets from mapped blocks.
Targets must have 1 through 4,095 bytes and contain no NUL.

Each directory must hold at least one mapped block and fit in the shared
arena, start with
dot and dot-dot, and have a unique parent. The reader checks dirent types
against inode modes when a type is present. Unsupported special files,
cycles, bad references and capacity exhaustion fail the complete mount.
No partial namespace is published. The boot readback check materializes
/hello.txt explicitly. Executable loading materializes only /init and
its interpreter; writes and resize materialize the selected original
file before changing its bytes. The allocator reserves a complete
block-rounded range, and the materializer publishes its pointer only
after a complete inode-backed read with zeroed tail. Failed fills release
the reservation for reuse. Newly created/reused rows always have RAM
backing (an empty file may point at the arena base); they never read an
unrelated original disk inode. Metadata-only synchronization does not
require regular-file RAM backing. Mutation and executable materialization
still require the full file to fit the bounded arena; the row-size
and eager directory/symlink limits remain. Invalid regular-file data
is now detected when read or materialized rather than at mount.

Status codes identify geometry (1),
inode (2), capacity (3), block transfer (4), directory (5), symlink (6),
allocation or alias (7), file readback (8) and rollback failure (9).

## Demand-backed directory enumeration

For a directory that is not in memory, `getdents64` and directory `lseek` validate
the original inode's type, size and every mapped directory block. A directory in
memory is read from there. A cookie must point to a record boundary
or EOF. Corruption anywhere in the directory takes precedence over an
invalid cookie. Disk holes and I/O failures are rejected.

A successful validation binds the walk to one pinned row and resets the
cached logical block. A failed validation retires the old walk. A page
refill invalidates its tag before I/O and checks the requested cookie
against the new block's record boundaries before publishing its tag.
A failed refill, `getcwd` name lookup or `readlink` fetch cannot leave a
stale tag for overwritten bytes. A materialized symlink supplies its
target directly.

Enumeration preserves the next-visible-record cookie and skips deleted
records, including checksum tails. After lookahead crosses a block, the
iterator reloads the current record and checks that its header still
matches before copying it to the user. If the first record cannot be
read, `getdents64` returns `EIO` without publishing a cookie or bytes.
A later failure returns the complete prefix. Kernel-root transitions
surround disk I/O. All user copies occur under the process root.

## Original directory materialization (M487)

`ext4_materialize_directory` fills a caller-owned reservation for an unbacked
original directory row. It checks inode identity/type/size, block geometry,
reservation bounds, every initialized block and the complete record chain
before publishing the data pointer; the reservation tail is zeroed. Failure
leaves the row unbacked. Mount uses this helper before queueing child rows,
which still checks dot/dotdot and accounts for canonical entries and aliases.
This does not yet defer mount reservations.

## Canonical directory entry cookies (M488)

A row stores its canonical parent and the directory-relative byte offset plus
one (zero means no canonical name), not an arena pointer. Mount and deferred
regular-row discovery publish the first record cookie. Create, unlink and
rename update or clear the cookie using both the parent and offset, so equal
cookies in distinct directories do not alias. Directory relocation copies
bytes without rebasing child rows. `ext4_canonical_entry` resolves a cookie
against current RAM backing, checking bounds, inode and record/name length;
`getcwd` uses it for dirty namespaces.

## Streamed canonical names (M489)

`ext4_original_canonical_entry` reads just the original parent's block
containing a canonical cookie into a caller-owned aligned bounce page.
It verifies geometry, inode identity, the whole block's records and the
record boundary and child inode at that cookie. No RAM directory backing
is needed. getcwd uses this reader for directories that are not in memory, under a
tracked kernel-root switch, and consumes the private record after restoring the
process root.

## Streamed directory reference accounting (M490)

Regular-row discovery and volatile inode-number exclusion share a bounded
block scanner. Materialized directories use the authoritative RAM view;
unbacked original directories are validated one block at a time under the
kernel root. Discovery counts all aliases and preserves the first absolute
cookie plus one and its parent; any malformed or unreadable block prevents
publication. Inode-number exclusion treats uncertain results as occupied.
Mount queueing and sparse validation also share the bounded block reader (M491).

## Streamed mount queue and sparse validation (M491)

The mount queue consumes validated RAM or original directory blocks in order,
checks dot/dotdot, publishes child cookies relative to the directory, and
preserves type and alias checks. Sparse validation rereads unbacked directories
one block at a time; malformed or unreadable records fail the private build
with status 5 and clear its publication counters. The explicit
`ext4_namespace_build_deferred_directories` variant combines sparse regular
rows with unbacked directory metadata, without reserving directory bytes.
The kernel continues to select the backed variants until mixed-view syscall
paths can stream the required directories.

## On-demand mutation backing

The kernel's existing arena allocator and rollback path also materialize
original directory rows. The unified fill maps directory capacity failure
to ENOSPC and inode, block or record errors to EIO; no partial fill is
published. Failed reservations are returned to the free-block map. Create,
unlink, link, rename and rmdir ensure RAM backing before scanning or editing
mutable directory records, including moved/replaced directories. Allocation
alone changes no directory entry, link count or dirty namespace state; a
successful materialization may remain cached after a later mutation error.
Existing backed rows skip both root switches. A syscall fills an unbacked
row under the kernel root and restores the process root even on failure,
using the current root-set generation on both transitions. A failed handoff
is fatal. Empty regular files use the arena base without consuming a block.
An unchanged file size needs no fill. A real shrink loads the original
before resizing, just as growth does.

## Private mutation lookups

Create and rmdir look up a kernel-owned basename without following a final
symlink. A missing name returns ENOENT. A present name whose row cannot be
recovered returns EIO. Eager mounts use the published rows directly. Sparse
mounts allow mixed directory reads and discovery under one kernel-root
handoff. Rename accepts an already cached directory only under its recorded
parent. A missing participant on a sparse mount tries regular, directory
and symlink metadata before restoring the process root. Inode reuse always
checks cached references and the original link count under the kernel root.
Uncertain records keep the inode occupied.

## Mixed-view directory reads

Directories in memory use their current RAM records, and all others stream from
the disk: mutation requires
materialization before any record edit. Lookup flag bit 5 authorizes
kernel-root I/O for discovery and unbacked components; a RAM-only walk
without that authorization rejects an unbacked component. Enumeration and
seek choose the view of the descriptor's directory, and getcwd chooses the
view of each canonical parent. Existing root-switch and bounce-page
protocols remain unchanged.

## Deferred directory backing at kernel mount (M494)

The kernel first attempts a complete metadata mount with both directory and
regular bytes deferred (`ext4_namespace_build_lazy_directories`). On capacity
failure it retries the typed sparse-regular variant with directory backing
still deferred. Legacy untyped records remain supported by the complete-row
variant. Before publishing mount readiness, the kernel verifies that root
and every original directory row are unbacked, and emits a required serial
marker. Dirty path walks under either mount mode may stream unbacked
original directories; complete-row walks do not discover missing metadata.
Existing QEMU syscall and mutation tests exercise
the deferred mount rather than the previous eager directory reservations.
Symlink backing and the pinned metadata limit remain.

## Demand directory metadata discovery (M495)

`ext4_discover_directory_row` uses the shared metadata decoder and bounded
reference scanner. It excludes dot entries from ordinary directory alias
counts, requires the requested parent to contain the entry, and checks the
child's complete original record chain, leading dot/dotdot and absence of
duplicate dot or self entries. A directory row retains exactly one
canonical parent; a second discovered parent is rejected by parent identity.
The unpublished row has no data reservation; failed validation clears its
slot before returning. Lookup bit 7 permits directory discovery and checks
that an already-pinned directory has the requested parent. This explicit
mode was initially gated at kernel mount. M501 selects it for the root-only
metadata mount and adds global non-directory link accounting plus safe row
reclamation.

## Original symlink target reads (M496)

`ext4_original_symlink_target` validates an original symlink inode's type,
size and inline or block-backed target into a caller-owned aligned 4 KiB
page. It rejects missing blocks, malformed sizes and embedded NULs, clears
the unused page tail on success and never publishes a backing pointer.
Path expansion reads an unbacked target only in an I/O-enabled walk;
backed targets remain authoritative. Readlink reads unbacked targets under
a tracked kernel-root switch into the private directory bounce page,
restores the process root and then copies the requested bytes without a
NUL terminator. Kernel mount still loads symlink backing.

## Metadata-only symbolic links (M498)

Explicit complete-row and sparse-regular metadata builders validate original
symlink targets using bounded scratch, retaining inode metadata and canonical
cookies without any arena reservation for targets. Invalid target sizes,
missing blocks and embedded NULs still reject the private mount. Demand
lookup bit 7 also permits absent symlink discovery. The parent scanner
finds the canonical cookie and verifies the requested parent; M501 stores
the inode's global i_links_count rather than treating the currently pinned
parent subset as the complete alias count, and validates the target before
publication.
Existing symlink alias semantics and backed mount variants are preserved.


## Bounded demand-directory verification (M497)

The namespace test enumerates all 16 rooted trees on four fixed directory
inode identities, and all 36 parent-first discovery orders per 1/2/4 KiB
block geometry. Each prefix checks the generated parent/name/cookie oracle,
metadata publication, no data reservation, and preservation of already
published rows and timestamps in the native implementation. The reference
model is checked at every transition, including when the native toolchain is
unavailable. This yields 108 traces and 324 successful discovery transitions
across the three geometries, not an unbounded proof of the assembly code.
The domain is typed, well-formed, single-block directories; it does not
establish global alias accounting, concurrent correctness, reclamation,
symlink behavior or Debian boot readiness. No kernel path or latency policy
changes.

## Expanded bounded directory verification (M499)

The four-inode suite remains intact, and the same executable oracle now
also covers all 125 rooted trees on five fixed inode identities. For each
of 1/2/4 KiB block sizes, it exercises 576 complete parent-first orders
and 2,304 discovery steps. It counts unique published inode sets and
(parent-closed set, next inode) pairs separately per tree: 976 states and
1,248 edges per geometry. These counts abstract away publication order;
all legal orders still run, including distinct native row layouts.
The expected counts were independently checked by Prüfer-tree enumeration.
This extends bounded sequential testing, not an unbounded proof, and does
not establish behavior for arbitrary filesystem inputs or concurrency.
No production path changes.

## Metadata-only kernel mount (M500)

The kernel selects the complete metadata-only builder first and the
sparse-regular metadata builder on capacity failure. Before materializing
the bootstrap file, it verifies zero arena use and null data pointers on
all original rows; the required QEMU marker records deferred directory
and symlink backing. Demand directory/symlink row discovery remains gated;
full metadata capacity and global reference accounting remain bounded.

## Global inode references and metadata reclamation (M501)

The active kernel mount starts with only the root directory's metadata row.
Clean and mixed path walks discover missing regular-file, directory and
symlink rows from the containing directory; discovered directories validate
their original dot/dot-dot chain without queuing descendants. Non-directory
EXT4_NODE.references stores the inode's global i_links_count, not merely
the number of aliases found in cached parents. Discovery rejects an observed
cached-parent count greater than that global count. A new inode number is one that
is free on the disk, near the parent directory's; on a complete mount the search
goes on after the number it gave out last. It reads i_links_count and, if that
is zero, scans pinned RAM/original directories, so a
linked inode remains occupied even when all of its parent directory rows have
been evicted. Directory rows keep one canonical parent; their parent pointers
are retained while any live row, cwd or directory descriptor still depends
on them.

At syscall boundaries, the metadata reclaimer first drops unbacked
regular-file and symlink rows whose reference count agrees with i_links_count,
then removes leaf directory rows only after all child rows are gone. It repeats
the leaf pass to reclaim parent chains without moving any surviving row.
Root/reserved rows, changed or materialized rows, rows with arena reservations,
open file/directory descriptions, cwd and every live parent ancestry remain
pinned. Rows with unsaved changes stay; after a failed save, none can go. This makes the 512-row table a bounded working set instead of a
mount-time directory-count ceiling; materialized data and the arena
remain bounded.

## Path lookup

`ext4_namespace_lookup` resolves a NUL-terminated path against the
published namespace. Absolute paths start at inode 2; relative paths
start at a caller-supplied directory row. Repeated slashes and `.` are
skipped, `..` moves to the row's recorded parent and stays at the root.
Each ordinary component maps its directory entry's inode to a stable
row. A walk discovers a missing regular-file row
when its inode is referenced by the containing pinned directory.
The discovery routine counts all aliases in pinned directory records,
keeps the first canonical entry and parent, and decodes the inode with
the same metadata decoder as mount. Conflicting directory-entry types,
invalid inode metadata, missing references and row exhaustion fail
without publishing a new row. New rows initially have no data backing.
Repeated lookups reuse the same stable row. M484 first tries the established lazy-data mount; on capacity failure it
retries with explicitly typed regular-file dirents omitted from the row
queue. Directory and symlink rows remain eager, and unknown-type missing
rows cannot be deferred. A post-traversal check rejects a typed dirent
that disagrees with a populated row. The bootstrap hello row is discovered
before materialization. On sparse mounts, RAM walks also permit discovery
(bit 5) under the tracked kernel root, including dirty namespace walks,
rename and internal creation/rmdir lookups. Creation checks both the row
table and pinned directory references before choosing an unused
inode number. Deferred inode metadata is validated at first access.
The 512-row limit now bounds discovered/pinned rows rather than the total
number of typed regular files in a sparse mount. The kernel frees up to sixteen
slots at syscall entry when the table approaches exhaustion. Only
clean, linked, unbacked regular rows without open descriptions or retained
capacity are eligible, and reclamation is disabled after a failed writeback.
If too few rows are clean, the call saves first. It clears the row and timestamps; the atime
may be lost on eviction. A zero inode denotes a hole beneath the table's
high-water count. Discovery and creation reuse holes without moving other
rows, and failed discovery leaves the slot unpublished. Sixteen free
slots cover the directories, links and files on the way of one path, or of the
two paths of a rename, without eviction inside a syscall.
If all candidates are pinned, further discovery can still fail.

M482 adds lookup flag bit 4 for streaming original directory blocks.
The original inode must still have directory type and the row's size.
The stream validates every block, including after a match, and distinguishes
a missing name from mapping, transfer, or record corruption (EIO).
Clean syscall path walks use this flag and the existing tracked kernel-root
transition after copying the entire user path to private memory. They
restore the process root before returning, including on error. Directories in
memory are read there, so unsaved names are visible. Parent pointers, permissions, symlink
targets and inode rows are still pinned; this is a demand lookup primitive,
not yet lazy directory mounting or inode-row discovery.

Intermediate symbolic links are always followed. A final link is
followed only when the caller sets bit 0, or when a trailing slash
follows it. Expansion writes the target and the unresolved remainder
into alternating halves of an 8 KiB caller scratch buffer, restarting
from the root for absolute targets and from the link's directory
otherwise. Errors match Linux: ENOENT for an empty path or missing
name, ENOTDIR for a non-directory in the middle or before a trailing
slash, ENAMETOOLONG for a path or expansion of 4,096 bytes or a
component over 255 bytes, and ELOOP after 40 expansions.
`tools/ext4_model.py` holds the reference walk; `tools/test_ext4_lookup.py`
checks the model and the NASM routine against the same built snapshot.
Since M397, `stat`, `lstat`, nonempty-path `newfstatat` and `statx`
resolve through it and report the row's inode, mode, owner, links, size
and blocks. `stat` follows a final link; `lstat` and `AT_SYMLINK_NOFOLLOW`
do not. The user path is copied into a kernel buffer first. Directory
descriptors still name only the root; `chdir` and execution still use the
root-only view.

## File access

Since M476 the initial root probe streams mapped directory blocks in logical
order through one aligned scratch page, with no 16-block cache limit. It
requires a positive whole-block 32-bit directory size, validates every record
(including after a match), and retains only the first matching inode number.
Invalid mapping or holes fail at E404, transfer failure at E405, malformed
records or a missing name at E406. Since M481, the mounted namespace also
accepts directories beyond 16 blocks, bounded by the shared arena. The
validator checks the whole record chain and cookie, with no publication of
partial directory results. The syscall path
resolves the root and any regular file in the published snapshot, including
nested paths and symbolic links, with relative `openat` through a root fd.
M398 stores a stable snapshot row pointer in each regular-file open
description (sharing the field used for directory cookies by directory
descriptions). `read`, `lseek(SEEK_END)`, `fstat` and empty-path fd stat
operations use that row rather than global hello.txt metadata. Duplicates
share a row and offset; independent opens have independent offsets. The
snapshot stays pinned and file reads perform no device I/O. Nested directory
descriptors and write access remain unsupported. This adds no allocation or
device access to the read hot path.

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

The M398 embedded CPL3 regression checks the link count of lost+found; the
nested QEMU fixture adds a subdirectory there and requires a successful
relative openat of its symlink to the 8,195-byte payload, matching fstat and
NULL-path newfstatat sizes, SEEK_END -5, and an eight-byte read clipped to
five bytes across the final block boundary. Missing or wrong data traps
before READY. Ordinary fixtures have no child directory and skip that
additional probe. The existing exit RIP and hello marker stay unchanged.

Read-only open/openat accepts O_NOFOLLOW: intermediate links still resolve;
a final link returns ELOOP (ENOTDIR if O_DIRECTORY is also requested).
Trailing slashes require a directory and retain the lookup helper's link
expansion rule. Successful opens keep O_NOFOLLOW in F_GETFL; F_SETFL may
change only O_NONBLOCK. O_PATH and nested directory descriptors remain
unsupported.

Open allocates the lowest unused descriptor number, including 0–2 after
closing a console descriptor. Independent opens through different names of
the same inode retain independent offsets, while dup shares the original
open description. A read rejected for an unwritable buffer leaves its offset
unchanged.

With a mounted namespace, the host reference model uses the snapshot's root
inode metadata and logical directory bytes for root open descriptions,
getdents64 and directory seek cookies; its synthetic hello.txt root remains
only the fallback for older tests without a mounted snapshot. This mirrors
the kernel's verified root directory cache. Nested directory descriptors
are still deferred.

Read-only `pread64` copies from the descriptor's pinned snapshot row at a
signed 64-bit explicit offset. It clips the transfer to EOF, verifies the
writable user buffer for nonempty transfers, and never changes the shared
open-description offset. Negative positions return EINVAL; bad descriptors
return EBADF, directory reads EISDIR, and nonseekable descriptors ESPIPE.
Positional writes and vectored positional I/O remain unsupported. The
sequential read hot path is unchanged.

## Syscall pathname resolution and directory descriptions

The syscall adapter copies through the first NUL into a private 4096-byte
buffer on the process root. It checks the load plan again at each readable
segment boundary. An unmapped byte returns EFAULT and 4096 nonzero bytes
return ENAMETOOLONG. The kernel never reads user bytes under the I/O root.

Absolute paths ignore dirfd. Relative paths use the pinned working directory
for AT_FDCWD or the selected live directory description. Parent operations
retain a separate basename of up to 255 bytes and follow the parent path,
including a final parent symlink. They explicitly check search permission on
the containing directory before returning. Real-ID lookup uses the real
credentials for that check as well as the walk.

The syscall entry receives the resolved row in RAX with RDX zero, an I/O
or corruption result with RAX zero and RDX one, or a negative errno in
RAX with RDX two. Every lookup restores the process root before returning.

Each 32-byte directory description pins its snapshot row at offset zero
and holds its byte cookie at offset 24. Stat, enumeration and seek use
the selected row. Dup shares the cookie. Independent opens have distinct
cookies. The CPL3 boot probe opens lost+found, checks its dot entry and
opens its parent via dirfd.

`openat2` shares the open path for the initial `open_how` fields. The
single-root snapshot satisfies `RESOLVE_NO_XDEV` and `RESOLVE_NO_MAGICLINKS`;
other nonzero resolve constraints and `O_TMPFILE` are reported as unsupported.

## File metadata queries

The Rust dispatcher handles stat, lstat, fstat, newfstatat and statx.
Path lookup follows the final symlink except for lstat and requests with
`AT_SYMLINK_NOFOLLOW`. An empty path with `AT_EMPTY_PATH` selects the open
description or the pinned cwd for `AT_FDCWD`. Only newfstatat also accepts
a null pathname in this case. Invalid flags, conflicting statx sync modes
and the reserved mask bit return `EINVAL` before any pathname read.

Both record formats use the same snapshot row and timestamp slot.
The 144-byte stat record reports access, modification and change times
in order. The 256-byte statx record reports basic stats, leaves birth time
zero and places change time before modification time. The kernel validates
the complete destination and the selected metadata row before writing any
output. Neither lookup nor copy-out changes an open description's offset.

## Working directory

The bootstrap process pins its current directory by node pointer. Zero
means the initial root. `chdir` follows the final symlink. `fchdir` takes an
unsigned 32-bit descriptor and rejects `AT_FDCWD` as an invalid descriptor.
Both calls check that the target is a directory and grants search permission
using the filesystem credentials before changing cwd. A failed call leaves
cwd unchanged. Closing the descriptor leaves the selected node pinned.

Relative paths using `AT_FDCWD` and empty-path cwd stat use this node.
Absolute paths start at root and explicit dirfds retain their own base.
`getcwd` follows the parent and entry-cookie chain to reconstruct canonical
names. The returned length includes the NUL. Traversal is bounded by the
snapshot row count and PATH_MAX. A small buffer returns ERANGE, an
unwritable one EFAULT and an overlong path ENAMETOOLONG.

## M401 bounded snapshot writes

Regular files can be opened O_WRONLY or O_RDWR. `write` and `pwrite64`
overwrite existing logical bytes in the pinned RAM snapshot, including
zero-filled sparse regions. A request crossing EOF returns a short write;
a nonempty write starting at or beyond EOF returns ENOSPC. Access modes
are immutable across F_SETFL; read/pread64 reject write-only descriptions,
and write/pwrite64 reject read-only descriptions. All opens and hard-link
aliases observe the same node bytes. Dup shares the sequential offset;
pwrite64 never advances it. Check the clipped source range before mutation.
Each write marks its pages for the next save (see "Saving changes").
`sync_file_range` validates the file descriptor, signed range and allowed
WAIT_BEFORE/WRITE/WAIT_AFTER flags, then saves everything if there are any flags.
The synthetic model fixture without a mounted namespace remains read-only.

## M402 file size changes

This supersedes M401's fixed-length limit. `write` and `pwrite64` grow files
through a bounded resize routine; holes between the old end and the write
position are zero-filled. An oversized or out-of-arena write fails ENOSPC
without changing size, data or offset (no partial capacity-bound write).
`truncate`, writable `ftruncate`, and writable `O_TRUNC` change logical
length without moving open-description offsets. O_TRUNC is applied only
after an fd and description slot are found; read-only O_TRUNC is rejected.
The initial capacity is the block-rounded mount allocation; a separate
per-node table remembers the capacity. A larger reservation
is described in "Relocation and directory allocation". Zero-fill
on regrowth prevents exposure of truncated bytes. Resized nodes report
block-rounded logical RAM allocation in st_blocks until they are saved.

## fallocate

`fallocate(fd, 0, offset, len)` accepts a writable regular-file description,
checks nonnegative signed offsets and a positive length, and materializes the
selected snapshot row. It extends the logical file to `max(current_size,
offset + len)` with zero-filled growth; a range already inside EOF does not
shrink the file. Other allocation modes return `EOPNOTSUPP`. This is bounded
preallocation in memory: a save gives blocks only to pages that are not all zeros. The snapshot arena can return `ENOSPC` when capacity is exhausted.

## M403 bounded regular-file creation

`open` and `openat` with O_CREAT, and `creat`, can create an empty
regular file in an existing snapshot directory, including relative dirfd
paths. O_CREAT|O_EXCL rejects an existing entry, including symlinks. New
files receive an unused snapshot inode number, one link, filesystem IDs,
and ordinary permission bits masked by umask. The inode is published only
after fd, open-description, node and directory-record space are available.
An active record may be split or a deleted record reused; checksum tails
are retained and existing record addresses remain stable. No directory
blocks are added. A full node table, inode-number range or directory block
chain returns ENOSPC. Creation through a dangling symlink is deferred;
existing resolvable symlinks retain normal open semantics. File contents
use the M402 bounded resize path.

## M404 bounded directory expansion

When no existing directory record has enough room, regular-file creation
appends one filesystem block. M481 removes the original 16-block limit;
growth is bounded by the shared arena. The resize path reserves the entire enlarged
backing before modifying state, copies old blocks unchanged and initializes
the new block as a single valid dirent. If allocation fails, no inode or
directory changes. The directory node remains stable, and all canonical
child dirent cookies remain unchanged if backing moves (M488). Directory descriptors
retain their byte cookies, including old EOF at the new block boundary;
stat reports the new size and logical block allocation. The superseded
reservation is not reclaimed.

## File unlink

`unlink` and `unlinkat` with zero flags remove one non-directory name
from the snapshot. The last component names the link itself. Intermediate
symlinks are resolved normally. After checking write, search and sticky
permissions, the mutation checks the complete parent allocation and record
chain. Both inode and basename must match. A malformed chain, including
a bad record after the match, leaves the directory untouched.

Removal clears the record inode, name length and type. Its length and other
directory cookies stay valid. The canonical cookie is cleared only when
both parent and record offset match. Other links stay usable. Both link
and reference counts decrease, and the parent and target receive their
normal mutation timestamps. A pinned row and its bytes remain available
through open descriptions after its last link disappears. Detached rows
become eligible for reuse only after the last pin is gone.

## Directory creation

`mkdir` and `mkdirat` create a pinned directory node through the same
parent/name resolution and record insertion path as regular-file creation.
Trailing separators are accepted. Existing final names (including symbolic
links, dot and dot-dot) return EEXIST. The new node has mode S_IFDIR with
ordinary permission bits masked by umask, filesystem ownership, two links,
and a full initial directory block containing dot and dot-dot records.
The parent link count increases; existing directory descriptors observe
updated metadata. The child supports lookup, enumeration, chdir/fchdir,
and creation of further children. Before any mutation, capacity is checked
for both the child's block and any required parent relocation. Exhaustion
returns ENOSPC without a partial creation. The 512-node and 4 MiB shared
arena limits remain (M481 removes the separate 16-block directory limit).

## Directory removal

`rmdir` and `unlinkat(AT_REMOVEDIR)` resolve the actual parent and final
name, allowing trailing separators without following the final symlink.
After checking permissions, removal validates the target directory and
requires every live name to be dot or dot-dot. Nonempty directories return
ENOTEMPTY. The root returns EBUSY, dot EINVAL and dot-dot ENOTEMPTY.
Successful removal clears the parent record without changing its length,
decrements the parent's link count and sets the removed node's link count
to zero. Existing directory descriptions retain their identity and metadata
and enumeration returns EOF. A detached working directory returns ENOENT
from getcwd. New children cannot be created in a detached directory.
The snapshot retains pinned rows and backing after removal.

## M408 detached inode reuse

Creation preferentially selects an existing zero-link inode row with an
inode number of at least 11, provided no active file or directory open
description, current working directory, or other directory's parent pointer
references it. Even detached descendants can retain their parent until they
are themselves reused. Selection does not modify the row; all creation and
parent-growth checks must succeed first. The chosen row is initialized in
place with the same inode number and a reset backing-capacity entry. Other
row pointers and directory cookies remain stable. The old backing reservation
is still charged to the monotonic arena, so this milestone reclaims inode
slots, not backing bytes. This supports repeated creation and deletion of
empty files beyond the 512-row limit without exhausting the inode table.

## M409 detached backing reuse

When M408 selects an unpinned detached inode, its block-rounded backing
reservation (including spare capacity after truncation) stays with the
replacement row instead of being abandoned. A replacement regular file
starts at logical length zero; growth clears every newly exposed byte,
including holes. A replacement directory initializes a fresh dot/dot-dot
block within the retained reservation when possible. Its capacity remains
available for later directory growth. Creation preflights the additional
bytes actually needed by the child and any parent relocation before
publishing either. A pinned detached inode is still ineligible for reuse.
This supports repeated nonempty file creation and deletion without consuming
new arena space for each cycle. Reuse keeps the arena high-water mark unchanged.

## Relocation and directory allocation

The contents of all files share up to 256 MiB of memory, with a byte per
filesystem block (1024, 2048 or 4096 bytes) that tells whether an abandoned block
can be used again. A file's contents are one range of blocks. New ranges go to the
first free place that is long enough.

A file or directory that grows stays where it is if the blocks behind it are free.
Otherwise it moves. A regular file that moves then gets half as much again, if there
is room, so that appending in small steps copies a file only now and then: the time
for a write does not depend on how long the file is, except for the few writes that
move it. If nothing else fits, contents of files that no one uses any more are
dropped, and the new place may overlap the old one. A file that has another one
behind it can therefore only grow while there is a free range for all of it. A
failed reservation leaves the map, high-water mark, row and contents unchanged.

A file that gets shorter gives back its blocks, except for one. So does a deleted
file when its row is used again. Every newly exposed byte is zeroed. Row addresses,
parent-relative entry cookies and open descriptors remain stable. Eligible
regular files keep their disk block count and acquire the data dirty bit.
Mutations use the block-rounded RAM size in 512-byte units. A real
regular-file size change also updates mtime and ctime when the clock is ready.

Directory creation first checks growth of the parent, release of the old parent
backing if it moves, and child allocation in that order. The child scan treats the proposed
destination as occupied and the released range as available. It never mutates
the live map or the high-water mark. The serialized bootstrap caller applies
that same order only after both reservations fit. Retained capacity is reused
and the old parent range can supply the child. No compaction or I/O occurs.

## M412 file renaming

`rename`, `renameat` and `renameat2` (zero flags or `RENAME_NOREPLACE`) move
regular-file and symlink names in the snapshot. Each parent is resolved
relative to its own dirfd, or cwd; final symlinks are not followed. Existing
non-directory destinations can be replaced without invalidating pinned open
inode rows. Renaming aliases of the same inode is a no-op (NOREPLACE instead
returns EEXIST). The source link count does not change. Directory sources and
EXCHANGE/WHITEOUT remain unsupported.

Both parents and destination are checked before mutation. An existing record
or slack is reused first, otherwise the destination grows by one block through
the reclaimed-range allocator. Source record offsets remain stable through
relocation; insufficient capacity leaves the namespace unchanged. Existing
directory cookies are not shifted. As with other snapshot mutations, this
requires serialized access and is not persistent.

## M413 directory renaming

The M412 rename family also moves directories, including nonempty source
directories and replacement of an empty destination directory. Root and dot
names cannot be moved; a bounded ancestry walk rejects moves into the source
or its descendants with EINVAL. File/directory type mismatches and nonempty
destinations are rejected before mutation. Trailing separators are accepted
for directory sources and destinations.

A cross-parent move changes the source's parent pointer and on-directory `..`
record, subtracts a link from the old parent and adds one to the new parent.
Replacing an empty directory removes one destination-parent link and detaches
the replaced row with zero links, retaining its backing and parent pointer for
existing cwd and descriptors. Same-parent replacement subtracts one parent
link. The moved directory and descendants retain inode rows and cookies;
getcwd observes their new ancestry. Allocation failure and link-count overflow
are rejected before publishing any namespace change. EXCHANGE and WHITEOUT
remain unsupported; all mutations are serialized.

## M414 hard-link creation

`link` and `linkat` add another directory entry for an existing regular file
or symlink. The source is not copied, and no additional inode row or file
backing is allocated. The entry names the same inode, increments its link
and namespace reference counts, and shares contents and metadata with all
existing descriptions. The final source symlink is followed only with
`AT_SYMLINK_FOLLOW` (or normal trailing-slash resolution). `AT_EMPTY_PATH`
accepts a readable empty string and an existing regular-file descriptor when
CAP_DAC_READ_SEARCH is effective. Unlinked inodes cannot be resurrected;
links to directories are rejected. Unsupported non-filesystem descriptors
return EXDEV. The ext4 non-directory link limit is 65000 (EMLINK).

Destination names must be absent in a live directory. Record slack or holes
are reused first; when necessary the destination grows via the existing
bounded arena allocator. Capacity failure leaves names, inode counts and
link counts unchanged. This shares the existing serialized
snapshot contract; full Linux discretionary permission and protected-hardlink
policy, symlink creation, and persistent metadata updates remain deferred.

## M415 symbolic-link creation and target retrieval

`symlink` and `symlinkat` create new inode rows with mode 0120777
(independent of umask) and opaque nonempty target bytes (up to 4095 bytes).
The target may be absolute, relative, dangling or cyclic; creation does
not resolve it. Existing final names, including dangling symlinks, are not
replaced. Destination parent lookup follows intermediate symlinks and
accepts a directory fd or cwd. Trailing-slash destinations are rejected.

The create allocator reserves block-rounded target storage, reusing a
retained reservation if it fits. Parent growth and child allocation are
preflighted together, including ranges released by parent relocation. When
a larger child reservation supersedes an old one, the old range is freed
only after successful allocation. The new row and directory record are
published without changing other inode identities or directory cookies.
`readlink` and `readlinkat` return at most the requested number of target
bytes without a NUL terminator and do not follow the final symlink. These
calls validate the output range and reject nonsymlink nodes. Empty-path
readlinkat on O_PATH descriptors is deferred.

## M416 access checks

`access`, `faccessat` and `faccessat2` resolve snapshot inodes and check the
requested R/W/X permission bits against owner, group (including supplementary
groups), or other permissions. F_OK checks existence only. By default the
query uses real UID/GID and permitted capabilities for real UID zero (no DAC
capabilities for nonzero real UID). AT_EACCESS keeps the current filesystem
IDs and effective capability set. CAP_DAC_OVERRIDE bypasses ordinary mode
checks except executing a nondirectory with no execute bits;
CAP_DAC_READ_SEARCH bypasses file-read and non-writing directory checks.
The query does not change credentials or inode metadata.

AT_SYMLINK_NOFOLLOW checks the final symlink itself; normal lookup follows
it. AT_EMPTY_PATH accepts an empty string with an ext4 descriptor (including
a detached pinned row) or AT_FDCWD. Other descriptor types are not supported
for empty-path queries yet. Unknown flags or mode bits return EINVAL;
insufficient final-inode permissions return EACCES. These checks do not yet
enforce directory search permission at every path component, ACLs, or access
policy in other filesystem operations.

## Mode modification

`chmod`, `fchmod`, `fchmodat` and `fchmodat2` change the low twelve
permission and special mode bits of regular-file and directory rows, leaving
the file type, inode identity, data, ownership and link counts intact. The
caller must own the inode (filesystem UID) or hold effective CAP_FOWNER.
Without CAP_FSETID, requesting set-group-ID on an inode whose group is neither
the filesystem GID nor a supplementary group clears that bit. Umask does not
apply to chmod. Path calls follow the final symlink by default;
AT_SYMLINK_NOFOLLOW on a final symlink returns EOPNOTSUPP. AT_EMPTY_PATH
with fchmodat2 accepts an empty string for an ext4 descriptor or cwd.
Direct fchmod uses an unsigned fd and also works on pinned unlinked rows.
Non-ext4 descriptors retain the existing EPERM behavior. Invalid flags,
paths and unauthorized changes leave metadata unchanged. Changes are visible
through every hard link and open description, including stat and access
queries. An unchanged mode leaves ctime and dirty state intact. Rust checks
the published row before writing it or its dirty byte. Ordinary file modes
and directory sticky/setgid changes can be written back as described below.
ACL mutation remains unsupported.

## Ownership modification

`chown`, `fchown`, `lchown` and `fchownat` update the shared uid/gid on
regular files, directories and symbolic links. A 32-bit all-ones ID leaves
that field unchanged. Effective CAP_CHOWN authorizes arbitrary new IDs;
otherwise the filesystem UID must own the row, an explicit UID must equal
the existing owner, and an explicit GID must equal the existing group or
belong to the caller's filesystem/supplementary groups. Both omitted IDs
are a no-op after lookup. Explicit ownership requests clear setuid and
executable setgid on regular files; non-executable setgid and directory
special bits remain unchanged. The final link is followed by default;
lchown and AT_SYMLINK_NOFOLLOW target the link itself. AT_EMPTY_PATH
accepts an empty string for a pinned ext4 descriptor or cwd. Non-ext4
fd ownership changes retain their prior behavior. Successful changes
are visible through aliases, existing open descriptions and stat/access
queries. Denied requests leave metadata and dirty state intact. Rust marks
ownership changes for writeback on supported regular files, directories and
symlinks. An explicit request that clears set-id bits marks the mode too.
ACLs and file capabilities are unsupported.

## M419 open and cwd permission enforcement

The final-inode mode check is shared by access queries and the open,
truncate and cwd-change operations. Operations use filesystem UID/GID,
supplementary groups and effective DAC capabilities, unlike plain access
queries which use real IDs. Existing regular-file opens check R, W or R|W
according to the requested access mode before allocating a descriptor or
truncating data. Directory opens require read permission. A new file opened
with O_CREAT requires write and search on the parent, but the new file's
mode does not restrict that initial open. Path truncate requires write;
chdir/fchdir require search on the target directory. Denial does not mutate
data, cwd, descriptors or dirty state. Existing opened regular descriptors
retain their granted read/write access, including ftruncate on writable
fds, after a credential or mode change. Intermediate-component search,
other namespace mutations, sticky directories, ACLs and persistence remain
outside this slice; it is not a complete filesystem authorization boundary.

## M420 path search permissions

Syscall path walks check execute/search permission on each directory before
looking up a component, including dot and dot-dot. Symlink expansion checks
the containing directories again when walking the expanded target, starting
at root for absolute targets. Relative walks check cwd or the supplied
directory descriptor, not its historical ancestors. Parent lookup checks
the final parent explicitly after splitting off the basename. Ordinary
operations use filesystem IDs and effective DAC capabilities; access queries
without AT_EACCESS use real IDs and their corresponding capability policy
throughout the walk. Failed search returns EACCES before child existence
or metadata is disclosed. A final directory named without a child lookup
need not itself grant search for stat; empty-path fd stat does not traverse.
Internal structural lookups remain credential independent. Remaining
mutation write/sticky checks, ACLs, timestamps and persistence are deferred.

## M421 namespace mutation permissions

Creation (including mkdir, symlink and hard link) requires write and search
permission on the destination parent. Removing an entry requires the same
permissions on its parent; a sticky directory additionally requires ownership
of the parent or victim, or effective CAP_FOWNER. Rename checks both parents
and the sticky policy for source and replacement victims; cross-parent directory
moves also require write permission on the moved directory. Same-inode rename
remains a no-op. Filesystem credentials, supplementary groups and effective
capabilities apply. DAC override alone does not bypass sticky protection.
Checks precede allocation and publication; denied operations preserve namespace
and dirty state. ACLs, protected-hardlink policy, timestamps and persistence
remain outside the bounded snapshot contract.

## Saving changes

Everything that programs change is saved: contents, sizes, new and deleted
files, directories, symlinks, names, modes, owners and times. The code is in
`kernel/rust/src/fs/ext4_writeback/`. Programs always work with the contents in
memory. A save copies what has changed since the last one to the disk:

1. **Contents.** Changed pages of files go to their blocks. New blocks come from
   the free ones; a block that is freed in this save is not used again in it.
   Up to 8 blocks are written at a time, and programs run in between.
2. **Metadata.** Inodes, extent trees, directories, bitmaps, group descriptors
   and the superblock are collected in memory in one go, so that they belong
   together, with their checksums.
3. **Journal.** Copies of these metadata blocks go to the filesystem's own
   journal in the format of Linux (jbd2, checksums version 3). After a flush, one
   block makes them count.
4. **Places.** The metadata blocks go to their places. After another flush, the
   journal is empty.

A power cut leaves either the state before the save or the state after it. Only
contents that were overwritten in place can be new without the rest, as with
Linux's `data=ordered`. The start of the system replays the journal before it
reads anything else (a failure is stage `0xE40A`); `e2fsck` can do the same. The
`RECOVER` flag stays set while the system runs and after it is turned off.

**When.** `fsync`, `fdatasync`, `sync`, `syncfs`, `msync(MS_SYNC)` and
`sync_file_range` with flags wait until everything that was changed before the
call is on the disk, not only the one file. Other programs run meanwhile: the
caller does up to 0.25 ms of the work, then the others get their turn, and a
flush of the disk blocks nobody else. Without such a call, a save begins 5
seconds after a change if the computer is idle, and 30 seconds after it
otherwise. It then takes one small step in at most 500 system calls a second.

**Memory.** The contents of a saved file can leave the memory when nobody has it
open, so files together can be larger than the 256 MiB that they share. When this
memory is full, the call that needs some saves first.

**Deleted files in use** stay on the disk's list of orphans until the last
program closes them. After a power cut, the next save frees them.

**Errors.** Without enough free blocks, a save is tried again without contents, so
that deleted files make room, and then once more. If that fails too, the call
returns `ENOSPC` and the changes stay in memory. After an error of the disk,
nothing more is written until a restart, and the calls return `EIO`.

**Not written:** the names of sockets, and access times alone. Directories that
had a hash index lose it when they change; Linux reads them all the same, only
slower.

**Requirements:** 4 KiB blocks, 256-byte inodes, `metadata_csum` with CRC32C, and
of the other features that forbid writing only `sparse_super`, `large_file`,
`huge_file`, `dir_nlink` and `extra_isize`. A filesystem without a journal works,
but a power cut can damage it. With any other layout changes stay in memory, and
the calls return `EOPNOTSUPP`.

`tools/test_ext4_writeback.py` makes random system calls and compares the disk
with a directory of the host through `debugfs` and `e2fsck`, also after power cuts
between any two writes. `tools/qemu_ext4_test.py` starts the kernel again from
the disk that it has written.

## M457 setgid directory inheritance

In the shared snapshot creation path, a parent directory with set-group-ID
set supplies the full 32-bit GID of newly created regular files, directories
and symbolic links, regardless of the caller's filesystem group or group
membership. New subdirectories also inherit set-group-ID independently of
umask. Ordinary permission bits still respect umask; symlink mode remains
0777 and regular files do not inherit set-group-ID. The caller's filesystem
UID remains the new inode owner. With an ordinary parent, the filesystem GID
is used as before. Existing entries are not changed.

## M459 snapshot inode timestamps

Retain the original ext4 atime, mtime and ctime in a parallel 48-byte
timestamp record per stable namespace row. Decode signed 32-bit seconds
and, when both inode size and extra-isize cover the respective extra word,
add its two epoch bits and extract its 30-bit nanosecond value. Reject
nanoseconds outside the valid range. Stat, lstat, fstat, newfstatat and
statx expose the shared row's seconds and nanoseconds; symlink following
and descriptor identity are unchanged. New/reused rows start at zero,
without leaking old inode times.

## utimensat

Resolve original or created snapshot inodes by path, descriptor (NULL path)
or AT_EMPTY_PATH, respecting AT_SYMLINK_NOFOLLOW. Validate both timespecs
before mutation; two UTIME_OMIT values succeed without lookup. Explicit
timestamps and mixed NOW/OMIT require the owner or CAP_FOWNER. NULL times
or two NOW values additionally permit nonowners with write access. Sample
the realtime clock once for NOW and ctime; if the clock is unavailable,
return EINVAL without mutation. Update the shared row and preserve omitted
times. The birth time cannot be changed.

## M461 legacy timestamp setters

Route utime, utimes and futimesat through the existing inode
timestamp update. utime accepts two signed 64-bit seconds and sets
nanoseconds to zero. utimes and futimesat accept two timeval records,
each with microseconds in 0..999999, and convert to nanoseconds.
Validate the entire argument before publication; NOW/OMIT sentinel
values are not valid microseconds. NULL times select current time.
Legacy paths follow symlinks; futimesat supports directory-relative
paths and its NULL-path descriptor form. Keep existing authorization,
and shared ctime sampling.

## M465 automatic metadata ctime

Successful chmod/chown mutations that actually change mode or ownership
sample realtime and update the shared inode change time. With no usable
clock, retain the existing time. No-op and failed requests do not stamp.
Atime and mtime stay as they are.

## M466 automatic regular-file data timestamps

Nonzero successful write/pwrite and actual regular-file size changes update
mtime and ctime from a shared realtime sample; atime is unchanged. No clock
leaves prior timestamps intact. Failed, zero-length and unchanged-size
operations do not stamp.

## M467 automatic namespace timestamps

Successful create, mkdir and symlink initialize all three timestamps on
new or reused inode rows. Create, link, unlink, rmdir and rename stamp
mtime and ctime on changed parent directories; link, unlink, rmdir and
rename stamp ctime on affected existing inodes, including replaced and
pinned detached rows. Cross-directory rename stamps both parents; same-inode
rename and failed operations do not stamp. Existing atime is unchanged.
No usable clock retains old times (zero on fresh rows). Each row samples
realtime independently.

## M468 automatic access timestamps

Positive-length regular-file read(2), pread64, getdents64 and readlink/readlinkat
stamp atime on the shared inode row after successful data delivery. `read(2)`
clips the destination validation to the remaining bytes before EOF and advances
the shared open-description offset only by bytes actually delivered. Partial
successful directory enumeration stamps once. Preserve mtime, ctime, read
positions and previous times without a clock. Zero-byte, EOF and failed
operations do not stamp. Path lookup alone does not stamp symlinks.
Automatic atime does not mark dirty rows; it is saved only together with other
changes of the file. Relatime and O_NOATIME are deferred.


## M502 machine-checked reference and reclamation model

The Lean 4.37.0 module `ProjectAssembly.Ext4Reclaim` machine-checks an
abstract model of global inode-reference accounting and bounded metadata
reclamation. Its theorems establish:

- A reference count over validated directory-entry lists is positive exactly
  when the inode occurs in the list; the global version applies this to all
  modeled directories.
- Complete scans detect references and prove absence, while incomplete scans
  fail closed as occupied.
- Assuming the stored `EXT4_NODE.references` abstraction equals the complete
  global directory-entry count, a positive reference count implies a
  directory entry names the inode. Detached zero-reference rows are not
  claimed to be named.
- The regular-row eligibility guard matches the assembly equality check:
  inode >= 11, regular kind, nlink == references, no private data, and
  unpinned. Detached rows with both counts zero are eligible, as in NASM.
- The model covers regular-row eligibility only; it does not prove the
  assembly's symlink or directory reclamation branches.
- The sweep retains each row in its original slot or clears it only when all
  eligibility guards hold; it never moves rows or changes slot count.
- The sweep clears no more occupied slots than `desired - free`.
- Reclamation happens only on a sparse mount near capacity, at a syscall
  boundary, and not after a failed save.

This is a machine-checked proof of the abstract model, not of the NASM
implementation. It assumes the stored reference count matches all actual
directory links and that the protection map includes dirty rows, reservations,
open descriptors, cwd, and live parent chains. The equality predicate allows
an unlinked detached row when both nlink and references are zero. M503 must connect those
assumptions to the ext4 record parser, assembly reference updates, pin-map
construction, pointer arithmetic, and reclaim loop. No whole-kernel formal
verification claim is permitted until those refinement obligations are
discharged.


## M503 machine-checked directory-record parser model

The `ProjectAssembly.Ext4Dirent` Lean module specifies the byte-level ext4
directory record format consumed by `ext4_validate_directory`. It models
little-endian inode and record-length fields, FILETYPE and legacy 16-bit
name-length encodings, the 12-byte legacy checksum-tail exception, per-block
record boundaries, four-byte alignment, active inode/type/name validation,
and native cursor result codes.

Theorems establish per-record validity, contiguous whole-directory coverage,
all-or-nothing parsing when a later record is malformed, cursor boundary
validation, and equivalence between parsed-record reference counts and the
inode sequence. Malformed or incomplete scans fail closed as occupied.

This proves the parser specification, not the NASM implementation. Existing
native differential tests compare `ext4_validate_directory` against the
Python parser on malformed tails, block boundaries, and cursor positions.
Instruction-level refinement of the assembly routine, pointer arithmetic,
and caller buffer preconditions remains M504 work.


## NASM block-bound arithmetic refinement (M504)

The per-record loop calculates the minimum of the bytes remaining in the
directory and the current filesystem block. The production validator uses
the `EXT4_REMAINING_IN_BLOCK` macro for the 32-bit sequence
`lea`/`and`/`mov`/`sub`/`mov`/`sub`/`cmp`/`cmova`. Its instruction semantics
are modelled in `formal/ProjectAssembly/Ext4Assembly.lean`, including 32-bit
truncation, wrapping subtraction, and the unsigned CMOVA condition.

Under the supported 1/2/4 KiB block-size, 4 MiB directory-cache, and reachable
offset preconditions, Lean proves that this sequence returns
`min(directorySize - offset, blockSize - offset % blockSize)`. The native
directory test compiles a test-only entry point that expands the same NASM
macro and checks every offset in a three-block domain for all three block
sizes, plus boundary offsets at the maximum cache size.

This is a partial instruction-sequence refinement result. The macro-to-Lean
instruction correspondence is currently manually reviewed; NASM assembly
and the x86-64 ISA semantics remain trusted. Header decoding, pointer and
buffer safety, parser control flow, cursor handling, and the rest of the
kernel are not covered by this proof.


## FILETYPE and legacy name-length decode refinement (M505)

The validator's name-length decoder is factored into the
EXT4_DECODE_NAME_LENGTH macro. In FILETYPE mode it takes the low byte as
name length. In legacy mode it accepts a zero high byte as an 8-bit name
length; a nonzero high byte is rejected except for the exact deleted
checksum-tail record, whose 32-bit header word is 0xDE00000C and whose
remaining block/directory span is exactly 12 bytes.

formal/ProjectAssembly/Ext4AssemblyHeader.lean proves that this instruction
fragment accepts exactly the lengths admitted by M503's recordNameLength
specification after the 255-byte name bound. It also proves that the dword
checksum-tail comparison is equivalent to the little-endian rec_len/name_len/
file_type byte conditions. A test-only native entry point expands the same
NASM macro and exercises the FILETYPE/legacy combinations against the
reference rule.

This is a partial header-decoding refinement only. The macro-to-Lean
instruction correspondence is manually reviewed and NASM/x86-64 semantics
remain trusted. Record-length checks, alignment, active inode/type/name-byte
validation, parser control flow, memory safety and the rest of the kernel
remain unverified.


## Record-length geometry refinement (M506)

The production validator factors the four record-length geometry checks into
EXT4_VALIDATE_DIRENT_LENGTH: the 16-bit rec_len must be at least the 8-byte
header, be four-byte aligned, not exceed the remaining block/directory span,
and contain the decoded name plus its 8-byte header. The macro is shared with
a test-only native entry point.

formal/ProjectAssembly/Ext4AssemblyRecordLength.lean models the 32-bit
unsigned CMP condition codes (JB and JA), the alignment TEST, and the
zero-extended 16-bit rec_len load. Under explicit rec_len < 65536,
name_len <= 255, and remaining < 2^32 assumptions, its theorem proves that
the macro accepts exactly the record-length geometry predicate in the M503
specification. The native fixture exercises boundary and bounded exhaustive
input combinations against the same predicate.

This is a partial geometry refinement only. The macro-to-Lean instruction
correspondence remains manually reviewed; NASM and x86-64 ISA semantics are
trusted. It does not prove machine-code encoding, active inode/type/name-byte
validation, parser cursor/scan control flow, pointer safety, reference
accounting, reclamation or the rest of the kernel.


## Name-byte scan refinement (M507)

The active-entry name check is factored into EXT4_VALIDATE_NAME_BYTES. It
rejects an empty name, then scans the name bytes in reverse order, rejecting
NUL and slash. The production parser invokes the macro with the dirent's
8-byte header offset; the test-only entry point invokes the same macro with
a zero offset.

formal/ProjectAssembly/Ext4AssemblyNameBytes.lean proves that the fuel-bounded
reverse scan agrees with M503's nameBytesValid list predicate when fuel is
sufficient. The complete model additionally proves the nonempty-name
precondition, matching the active-entry rule. The native fixture tests all
256 single-byte values, valid names through length 64, and NUL/slash at every
position.

This is a partial name-byte-loop refinement only. The macro-to-Lean
correspondence is manually reviewed; NASM and x86-64 ISA semantics remain
trusted. Active inode/type bounds, parser cursor/scan control flow,
pointer/buffer safety, reference accounting, reclamation and the rest of the
kernel remain unverified.


## Active-entry metadata bounds (M508)

The production parser factors the active-entry inode-number and file-type
upper-bound checks into EXT4_VALIDATE_ACTIVE_DIRENT_METADATA. It rejects an
inode number greater than the filesystem inode count and a file-type byte
greater than 7. The preceding zero-inode deleted-entry skip remains a
separate control-flow condition.

formal/ProjectAssembly/Ext4AssemblyActiveMetadata.lean models the unsigned
32-bit inode CMP/JA and unsigned 8-bit file-type CMP/JA conditions. Under
explicit 32-bit inode/count and 8-bit file-type assumptions, it proves that
the macro accepts exactly inode <= inode_count and file_type <= 7. The native
fixture exhausts all 256 file-type byte values over inode/count boundary
cases using the same production macro.

This is a partial active-metadata guard refinement only. The macro-to-Lean
correspondence is manually reviewed; NASM and x86-64 ISA semantics remain
trusted. For this macro alone, parser
cursor/scan control flow, pointer/buffer safety, reference accounting,
reclamation and the rest of the kernel remain unverified.

## Single-record validation (M508 follow-up)

The zero-inode branch skips the type limit, the nonempty-name test and
the name-byte scan. It runs **after** length decoding and geometry checks.
Even an unused record needs a valid length and a name that fits. In legacy
format a nonzero high byte fails decoding except for the exact deleted
checksum tail. An active legacy entry that reaches the type comparison
therefore has raw byte 7 equal to zero.

The native test calls the production
validator in both layouts over every high byte, including signed-boundary
inode numbers, empty names, forbidden characters and fake checksum tails.

## Complete directory scan (M509)

`ext4_validate_directory` accepts 1, 2 and 4 KiB blocks, up to 4 MiB of
contiguous data, a 32-bit inode count and a FILETYPE flag of 0 or 1. The
caller supplies a non-null readable buffer, even for the empty directory.
The validator rejects an unsigned wrap of the exclusive end address.

The scan starts at offset zero with status 2. At each record and at EOF
it compares the zero-extended offset with the full 64-bit cookie. A match
sets status 0. The scan continues to EOF, so malformed input always returns
1, including a truncated header following a matched record. Deleted records
still define boundaries. Zero is the sole valid cookie for an empty directory.

## Conservative inode-reference checks

The namespace inode-liveness query is Rust-owned. It scans every cached
RAM-backed directory and re-reads every block of each unbacked directory,
validating complete ext4 record chains before trusting a negative result. A
malformed block or I/O failure is treated as referenced. If no cached directory
contains the inode, the query falls back to the on-disk inode global link count,
preserving references in directories whose rows were evicted. The BSP serializes
this read path because the query uses a private 4-KiB scratch page for original-
directory I/O.

## Snapshot-row metadata decoding

The ext4 inode-to-row decoder is Rust-owned. It checks the inode type against
the requested row kind, link-count requirements, high UID/GID words, the
optional huge-file block-count encoding, and the 32-bit snapshot size limit.
It also decodes signed epoch-extended atime/mtime/ctime seconds and nanoseconds
into the namespace's parallel fixed-slot timestamp table. Invalid extra
nanoseconds or unsupported huge-file metadata fail without publishing the row.

## Snapshot metadata-row reclamation

The high-water metadata-row reclaimer is Rust-owned. It first clears unbacked
regular-file and symlink rows whose global link count agrees with the observed
reference count, respecting the caller's per-slot protection map. It then
walks leaf directories in reverse slot order and repeats while progress is
possible, retaining every directory that still has a live child row. Clearing a
row also clears its parallel timestamp slot; published row addresses and the
namespace high-water count remain stable.

## Demand metadata-row discovery

Discovery of absent regular files, directories and symlinks is Rust-owned. It
scans each pinned RAM-backed or original directory, validates the complete
record stream, retains the first canonical parent/cookie, checks the requested
parent and inode type, and rejects mismatched or excessive observed references.
Regular-file and symlink rows store the inode's global link count so evicted
directory references remain represented. Directory rows require exactly one
ordinary parent reference and pass the existing validate-only directory queue
for dot/dotdot and descendant checks. Symlink targets are validated before a
row is published. Reused holes retain stable addresses; the high-water count
advances only when a new tail slot is committed.

## Directory validation and child-row queueing

Directory validation and child-row queueing are Rust-owned. The queue checks
every directory block, the leading dot/dotdot entries and all ordinary record
boundaries. It rejects invalid self-links, duplicate directory aliases and
conflicting file types. Normal mounting publishes each previously unseen child
in record order and increments counts for regular-file/symlink aliases; lazy
mounting skips regular files and fails closed on unknown entry types. The
validate-only flag used by demand discovery verifies the full directory without
publishing child rows or changing reference counts.

## Sparse metadata reconciliation

The sparse/deferred-row reconciliation pass is Rust-owned. It walks every
published directory and validates each backed block or re-reads each original
block. A nonzero entry with an unknown inode is allowed only for a regular-file
dirent (which may have been omitted by lazy materialization); directories,
symlinks and other types must have a published row, and known nonzero dirent
types must match that row. Malformed blocks and I/O errors fail closed.

## Row data materialization

The shared row-data materializer is Rust-owned. Regular files use the existing
byte-range reader and receive deterministic zero padding through the end of
the final allocated block. Inline symlinks are copied from the inode's inline
block field; block-backed symlinks and directories use the mount's validated
block-copy callback. Symlink sizes and NUL-free targets are checked before the
materialized row is accepted. Short reads and callback errors retain the
existing I/O status, while malformed symlink content returns its dedicated
status.

## Transactional row materialization

The regular-file, directory and unified snapshot-row materialization entry points
are Rust-owned. Regular-file fills use the existing bounded original-range reader,
require a complete read and zero the full unused reservation before publishing
the backing pointer. Directory fills re-read and type/size-check the inode, copy
every block through the trusted namespace callback, validate every ext4 dirent
chain, zero the unused tail, and publish only after validation. The unified
entry preserves the existing Linux errno mapping for reservation exhaustion
and I/O or metadata failures.

## Regular-file range reads

The bounded regular-file and original-inode range readers are Rust-owned.
They validate inode type, block geometry, logical block-space bounds and output
pointer arithmetic; read only intersecting blocks through the trusted copy
callback; zero sparse holes; and return short progress when a later block read
fails. Original-row reads additionally re-read the inode and require its type
and complete 32-bit size to match the stable row before exposing bytes.

## Namespace mount builders

The namespace mount builders are Rust (`kernel/rust/src/fs/ext4_mount.rs`).
They keep the public eager, lazy-regular, sparse-regular, deferred-directory,
metadata-only and root-only demand entry points, each a mode over one walk:
validate the namespace geometry, clear the row and timestamp tables, publish
the root row, then decode each queued row and back, validate or queue it.
Regular and symlink rows keep their global link count after the walk. Any
failure leaves the namespace empty.

## Shared original-data scratch page

The page used by serialized BSP original-directory, symlink and path-lookup
reads is allocated as a 4-KiB-aligned Rust BSS object. Kernel code obtains its
address with a RIP-relative LEA; host tests use a separate aligned page in the
Rust adapter. The namespace no longer needs an assembly-only BSS object.
