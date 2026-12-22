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
  incompatibility flags are `FILETYPE`, `64BIT`, `FLEX_BG` and `CSUM_SEED`.
  The last requires `METADATA_CSUM`. The reader does not verify metadata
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
range reader when the snapshot has no unsynchronized changes and no
latched writeback failure. The stable row's inode number is resolved
again, and its regular-file type and full on-disk size must agree with
the row before reading. Dirty snapshots use their pinned RAM data,
including namespace changes, truncation and unsynchronized writes.
This conservative whole-snapshot policy never exposes stale disk data
instead of newer RAM contents.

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
This keeps the mapping inside allocated backing while page-fault handling
is not yet available. The final partial page uses the zero-filled tail of
the ext4 allocation. A read-only descriptor cannot create a writable shared
mapping or make one writable later with `mprotect`.

The PTE records that these frames belong to the ext4 arena, not the process
frame pool. Address-space duplication retains the same file frames, while
unmap/free never returns them to the process pool. Extending or truncating a
file after any `MAP_SHARED` mapping has been created returns `EBUSY`.
The mapping pin is stored separately from the writeback-dirty table and is
conservatively retained until restart: process page-table roots can be
dormant after fork, so this avoids resizing or reusing pages that another
process may still map, even after the current process unmaps.

Writable shared rows are re-armed in the dirty-row table immediately before
each explicit sync. Stores through already-writable PTEs do not trap, so the
kernel cannot mark a later store dirty after `fsync`; re-arming ensures the
next sync writes those rows again without keeping the whole snapshot globally
dirty between sync calls. Read-only mappings pin the allocation but do not
force data writeback. Creating a writable shared mapping while the snapshot
is already in the unsupported metadata-dirty state fails with `EOPNOTSUPP`.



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

For a clean snapshot, `getdents64` and directory `lseek` validate the
original directory inode's type, size and every mapped directory block.
Dirty snapshots and failed writeback use RAM for materialized directories.
An unbacked original still streams. A cookie must point to a record boundary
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
is needed. Clean getcwd uses this reader under a tracked kernel-root
switch and consumes the private record after restoring the process root.
Dirty or uncertain writeback state continues to resolve the RAM cookie;
mount still reserves directory backing.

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

Clean namespaces continue to stream original directory records. In a dirty
or uncertain namespace, backed directories use current RAM records, whereas
unbacked original directories still stream from disk: mutation requires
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
Metadata-only directory sync accepts unbacked rows while still rejecting
unbacked data-dirty rows. Existing QEMU syscall and mutation tests exercise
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
The active kernel mount continues to use the previous variants pending
unbacked symlink metadata writeback integration.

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
and symlink backing. Symlink metadata-only writeback still requires the
existing inline or single-block extent geometry, unchanged size, supported
flags, checksum and metadata masks. The original target must be nonempty,
bounded and NUL-free. A backed symlink additionally requires exact target
byte equality; an unbacked symlink has no private target edits. No target
bytes are written. Demand directory/symlink row discovery remains gated;
full metadata capacity and global reference accounting remain bounded.

## Global inode references and metadata reclamation (M501)

The active kernel mount starts with only the root directory's metadata row.
Clean and mixed path walks discover missing regular-file, directory and
symlink rows from the containing directory; discovered directories validate
their original dot/dot-dot chain without queuing descendants. Non-directory
EXT4_NODE.references stores the inode's global i_links_count, not merely
the number of aliases found in cached parents. Discovery rejects an observed
cached-parent count greater than that global count. Volatile inode allocation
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
Root/reserved rows, dirty or materialized rows, rows with arena reservations,
open file/directory descriptions, cwd and every live parent ancestry remain
pinned. While the namespace is dirty, only rows that still equal what was read
from the disk can go; after a failed writeback, none can. This makes the 512-row table a bounded working set instead of a
mount-time directory-count ceiling; materialized data and the 4 MiB arena
remain bounded. The Debian login-shell baseline remains unmeasured.

## Path lookup

`ext4_namespace_lookup` resolves a NUL-terminated path against the
published namespace. Absolute paths start at inode 2; relative paths
start at a caller-supplied directory row. Repeated slashes and `.` are
skipped, `..` moves to the row's recorded parent and stays at the root.
Each ordinary component maps its directory entry's inode to a stable
row. M483 lets a clean disk walk discover a missing regular-file row
when its inode is referenced by the containing pinned directory.
The discovery routine counts all aliases in pinned directory records,
keeps the first canonical entry and parent, and decodes the inode with
the same metadata decoder as mount. Conflicting directory-entry types,
invalid inode metadata, missing references and row exhaustion fail
without publishing a new row. New rows initially have no data backing.
Repeated lookups reuse the same stable row. Dirty RAM walks still require
an existing row. M484 first tries the established lazy-data mount; on capacity failure it
retries with explicitly typed regular-file dirents omitted from the row
queue. Directory and symlink rows remain eager, and unknown-type missing
rows cannot be deferred. A post-traversal check rejects a typed dirent
that disagrees with a populated row. The bootstrap hello row is discovered
before materialization. On sparse mounts, RAM walks also permit discovery
(bit 5) under the tracked kernel root, including dirty namespace walks,
rename and internal creation/rmdir lookups. Creation checks both the row
table and pinned directory references before choosing an unused volatile
inode number. Deferred inode metadata is validated at first access.
The 512-row limit now bounds discovered/pinned rows rather than the total
number of typed regular files in a sparse mount. The kernel frees up to sixteen
slots at syscall entry when the table approaches exhaustion. Only
clean, linked, unbacked regular rows without open descriptions or retained
capacity are eligible, and reclamation is disabled after a failed writeback.
In a dirty namespace, a row must also equal the copy kept from when it was
read from the disk (`EXT4_ROWS_AS_READ`, without the access time). It clears the row and timestamps; volatile atime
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
restore the process root before returning, including on error. A dirty
snapshot or latched writeback error selects the original RAM walk instead,
so uncommitted names remain visible. Parent pointers, permissions, symlink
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
The first nonempty successful write marks the snapshot dirty. fsync,
fdatasync, syncfs and sync reject dirty snapshots with EOPNOTSUPP because
no writeback exists. These are volatile changes, not durable ext4 writes.
`sync_file_range` validates the file descriptor, signed range and allowed
WAIT_BEFORE/WRITE/WAIT_AFTER flags. A clean regular-file snapshot is already
synchronized and returns success; dirty or failed-writeback snapshots return
EOPNOTSUPP because this filesystem has no durable writeback path.
Size changes, creation, truncation, append, vectored writes, permission
checks and disk persistence remain unsupported. The synthetic model fixture
without a mounted namespace remains read-only.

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
block-rounded logical RAM allocation in st_blocks, not on-disk allocation.
Dirty state still rejects durability operations; no on-disk writes, inode
creation, append, permission enforcement or deletion are added here.

## Volatile fallocate

`fallocate(fd, 0, offset, len)` accepts a writable regular-file description,
checks nonnegative signed offsets and a positive length, and materializes the
selected snapshot row. It extends the logical file to `max(current_size,
offset + len)` with zero-filled growth; a range already inside EOF does not
shrink the file. Other allocation modes return `EOPNOTSUPP`. This is bounded
RAM preallocation only: it does not reserve on-disk ext4 blocks or make data
durable. The snapshot arena can return `ENOSPC` when capacity is exhausted.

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
use the M402 bounded resize path. This remains volatile and does not
allocate on-disk ext4 inodes or update ext4 checksums. No unlink, mkdir or
permission enforcement is introduced.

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
reservation is not reclaimed. Changes remain volatile, without on-disk
allocation or checksum updates.

## Volatile file unlink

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

## M406 volatile directory creation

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
arena limits remain (M481 removes the separate 16-block directory limit). Special mode bits, permission
checks, directory removal, reclamation and disk writeback remain deferred.

## Volatile directory removal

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
Volatile mutations use the block-rounded RAM size in 512-byte units. A real
regular-file size change also updates mtime and ctime when the clock is ready.

Directory creation first checks growth of the parent, release of the old parent
backing if it moves, and child allocation in that order. The child scan treats the proposed
destination as occupied and the released range as available. It never mutates
the live map or the high-water mark. The serialized bootstrap caller applies
that same order only after both reservations fit. Retained capacity is reused
and the old parent range can supply the child. No compaction or I/O occurs.

## M412 file renaming

`rename`, `renameat` and `renameat2` (zero flags or `RENAME_NOREPLACE`) move
regular-file and symlink names in the volatile snapshot. Each parent is resolved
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
remain unsupported; all mutations are serialized and volatile.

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
link counts unchanged. This shares the existing serialized, volatile
snapshot contract; full Linux discretionary permission and protected-hardlink
policy, symlink creation, and persistent metadata updates remain deferred.

## M415 symbolic-link creation and target retrieval

`symlink` and `symlinkat` create new volatile inode rows with mode 0120777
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
readlinkat on O_PATH descriptors is deferred. Storage remains volatile.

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
policy in other filesystem operations. All metadata remains volatile.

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
Volatile namespaces stay volatile. ACLs and file capabilities are unsupported.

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

## M422 in-place snapshot writeback

The original boot-validated single-block /hello.txt inode supports synchronous
in-place writeback. The dirty classification distinguishes clean, boot-file
only, and unsupported mutations. A resize, namespace or metadata mutation,
or a write to a different inode makes the snapshot unsupported for subsequent
sync, even if the original size is restored. fsync, fdatasync, syncfs and sync
retain their existing global-snapshot scope. For eligible writes, the BSP
reads the original block into the aligned DMA buffer, overlays only the logical
file bytes, writes with NVMe Force Unit Access, and reads back the logical bytes
before clearing dirty state. Device MMIO remains absent from the process root;
the syscall uses the registered sole-BSP sealed-root switch to enter the kernel
root only for writeback, restoring the process root before returning to CPL3. Bytes beyond EOF are preserved. An I/O or readback
failure latches EIO and leaves the dirty state intact; no further queue use is
attempted by sync after an uncertain completion. No ext4 metadata is changed.
The embedded CPL3 fixture synchronizes a changed byte and its restoration, then
checks that a resize still fails sync. The existing one-BSP serialized queue
and disposable image restrictions apply. General file writeback, sparse block
allocation, metadata persistence and crash-consistent transactions are deferred.

## M423 mapped regular-file writeback

Supersedes the single-file eligibility of M422. Same-size writes to original
regular-file rows track dirty inode identity across descriptors and aliases.
The global sync path enters the sealed kernel root and preflights all dirty
rows against on-disk inode size, type and initialized extent mappings before
issuing any writes. The bounded plan holds at most 4096 physical blocks (the
4 MiB arena at the minimum 1 KiB block size); duplicate physical blocks in the
plan are rejected. Only ordinary extent flags and non-set-ID files qualify.
Holes, unsupported flags, metadata changes and any resize keep sync at
EOPNOTSUPP; invalid mappings or I/O failure latch EIO. Each planned block uses
read-modify-write, NVMe FUA and readback, preserving the final block tail.
Successful completion clears all dirty rows; failure retains dirty state.
This is not an atomic multi-block transaction: earlier blocks may persist
before an I/O failure. The existing trusted disposable-image contract applies;
this is not a full ext4 allocation/metadata consistency verifier. The required
native boot gate also runs the nested fixture with writes across a block
boundary and two dirty inodes, and checks the resulting disk copy with debugfs
and e2fsck. Sparse allocation, persistent resizing and metadata transactions
remain deferred.

## M424 persistent tail resize

Eligible original regular files can grow or shrink to a nonzero size without
changing the number of logical blocks. All blocks must already be initialized
and mapped. Crossing an allocation boundary or resizing to zero keeps the
snapshot volatile, even if a later resize restores the old size. This slice
requires 256-byte Linux inodes with both CRC32C checksum fields and valid
extra_isize for size-changing writeback. The seed comes from s_checksum_seed
when CSUM_SEED is enabled, otherwise CRC32C(~0, s_uuid). Inode CRC covers the
little-endian inode number, generation and complete inode with checksum fields
treated as zero. The Rust checksum routines feed zero bytes for these two
fields and for the group descriptor checksum word, keeping the input buffers
unchanged throughout calculation. Preflight checks the existing inode
checksum, rejects data aliases
with planned inode-table blocks, and preserves the allocation count. Shrink
zeros the final block after EOF. Growth exposes zero-filled gaps. Data FUA
and readback complete before inode i_size and its checksum are updated by
full inode-table-block read-modify-write, FUA and full-block readback. Multiple
inodes sharing a table block are reloaded separately. Failures latch EIO and
retain dirty state; this is not journaled or crash-atomic, and data can reach
disk before size publication. The nested QEMU probe grows the file by one byte
across the final block boundary of the write (not allocation), and host debugfs
checks the exact new length/content; e2fsck checks consistency. General block
allocation, freeing, zero-length truncation and timestamps remain deferred.

## M425 sparse file growth

Extends M424 to nonempty regular files that grow across logical block
boundaries. Snapshot growth zero-fills newly exposed bytes and preserves
original disk block accounting while eligible for synchronization. The
preflight mapper distinguishes initialized blocks and holes. A hole whose
logical bytes are all zero requires no data transfer; a nonzero hole rejects
the entire sync with EOPNOTSUPP before any writes. Existing initialized blocks
use the same FUA/readback path and inode size is published with verified
CRC32C after the data phase, even when no mapped data needs transfer. Sparse
logical growth does not modify extent trees, allocation bitmaps or counters.
Shrink across block boundaries and zero-length transitions remain volatile;
actual allocation for nonzero holes and block release are deferred. The nested
QEMU fixture grows the payload by one filesystem block, reads across the hole
boundary, and verifies exact persisted contents, unchanged existing mappings,
an unmapped new logical block and clean e2fsck on the disk copy. This is still
not journaled or crash-atomic.

## M426 initialized extent allocation

One appended nonzero logical block may be allocated per global sync on a clean
single-group 4 KiB ext4 image with 64-byte group descriptors, metadata_csum,
256-byte inodes and room in an inline depth-zero extent leaf. Only growth
beyond the old logical allocation boundary qualifies; interior holes and
multiple nonzero new blocks remain unsupported. Verify the primary superblock,
group descriptor and block bitmap CRC32C and compare counted free bits with
both counters. Check known metadata reservations, reject data/metadata aliases
in the dirty plan, and preserve reserved-block capacity. Stage one free bit,
updated counters and checksums in private buffers before writing anything.
Initialize the full new block (including bytes beyond EOF) using FUA and
readback. Publish bitmap, group descriptor and superblock with FUA and full
readback before appending the extent and updating i_blocks, i_size and inode
checksum. The existing trusted disposable-image contract applies; this is not
a full metadata validator or journal. Interruption can leak a block; I/O
errors latch EIO, and exhausted eligible free space returns ENOSPC. General
allocation, extent merging, indexed tree mutation and block release are not
implemented. The nested QEMU fixture verifies persisted bytes, original
mappings, new physical block, free-block count, zero tail and e2fsck.

## M427 multi-block extent allocation

Supersedes M426's one-block limit. A single growing original regular inode
may receive multiple appended initialized blocks per global sync, bounded by
the 4 MiB snapshot arena, the free-block bitmap and inline depth-zero extent
capacity. The first allocation verifies the supported single-group 4 KiB
layout and metadata checksums. Subsequent reservations reuse the staged
bitmap, counters and private 60-byte extent leaf. A new reservation either
extends the last extent when both logical and physical blocks are consecutive
and its length permits, or appends a new extent if an inline slot is free.
Zero-only holes are still left unmapped. Cumulative sector accounting is
checked for overflow. No data or allocation metadata is published until the
whole preflight succeeds; ENOSPC or extent-capacity rejection leaves disk
unchanged. Each new block is fully initialized and verified, then the staged
bitmap, group descriptor and superblock are published once before the final
inode leaf, size, sector count and checksum. A second allocation inode,
interior holes, indexed-tree updates and block release remain unsupported.
This is not a crash-atomic transaction; interrupted metadata writes may leak
blocks. The nested CPL3 fixture writes across two newly allocated blocks and
host disk inspection checks their distinct mappings, exact contents, zero
tails, free count and e2fsck. The model also exercises fragmented runs,
inline capacity and insufficient space after a staged reservation.

## M428 persistent tail-block release

A nonzero shrink may remove exactly one mapped final logical block from an
original regular inode's inline initialized extent leaf on the same verified
single-group 4 KiB layout as M427. The final extent is shortened or its
singleton slot removed; its sector count decreases by eight. The release
preflight checks the original inode and allocation checksums, the allocated
bitmap bit, metadata bounds and dirty-plan aliases. It stages the released
bit, free counts and checksums in private buffers. Retained data and the
zeroed partial tail are verified first; the shortened inode is published and
read back before the bitmap, group descriptor and superblock are written.
No allocation or second release may share this release transaction. This
ordering is not crash-atomic; an interrupted write may leak the removed
block. No secure erasure is promised. Zero-length, sparse-tail, multi-block
and indexed-tree release remain unsupported. The nested QEMU fixture first
allocates two adjacent blocks, then truncates across one boundary; it checks
size and sector counts in CPL3 and verifies the surviving data, bitmap,
free counts and e2fsck on the host. The model covers coalesced and singleton
extent release, reuse, and preflight rejection.

## M429 multi-block release

Supersedes M428's single-block limit. Nonzero shrink may remove a contiguous
logical suffix of initialized mapped blocks from one inline extent inode on
the same supported single-group image. Preflight walks removed logical blocks
backwards, shortening or deleting successive private leaf entries. It reuses
the staged allocation buffers, checks the cumulative sector decrement, and
records every released physical block for data and inode-table alias checks.
A corrupt bit, duplicate physical block, unsupported sparse tail or mixed
allocation/release fails before disk writes. Retained data and the shortened
inode are published before the staged free bits and checksums. The model
covers coalesced and fragmented suffixes and failure after a staged release;
the nested CPL3 fixture allocates two blocks, releases both in one sync, and
checks the resulting size, sectors, retained bytes, free bits and e2fsck.
Zero-length transitions, sparse-tail release, indexed mutation and crash
atomicity remain unsupported.

## M430 zero-length and sparse-tail release

Supersedes M429's nonzero and fully mapped suffix restrictions on supported
4 KiB inline extent files. A shrink walks the removed logical blocks backwards,
validating the original leaf and skipping holes without changing allocation
counts. Mapped blocks use the existing staged release transaction and the
shortened checksummed inode is durable before their bitmap bits are freed.
Truncation to zero can remove the final extent slot; subsequent growth from a
validated empty inline root uses the existing allocation and sparse growth
paths. Preallocation beyond old EOF, indexed mutation, unwritten extents,
multiple allocating/releasing inodes and crash atomicity remain unsupported.
The nested CPL3 test writes beyond a hole then truncates to zero, checking
EOF, size, sectors, disk allocation bits, counters and e2fsck. Model tests
also cover hole-only shrink, empty-file allocation and wholly sparse files.

## M431 indexed extent append

The append transaction also accepts an existing depth-one root with one
external initialized leaf on the supported 4 KiB single-group image. The
leaf is staged independently, with its inode/generation-seeded CRC32C verified
at byte 4092 and its bitmap reservation and data/inode aliases checked. The
same append/coalesce logic uses its 340-slot capacity. Data is written and
read back before allocation metadata, then the checksummed external leaf,
then the inode size and sector count. The inline root index remains unchanged.
The model abstracts the existing leaf reservation and capacity; the QEMU
fixture uses a debugfs-created external leaf and checks disk data, mapping,
root preservation, sector/free counts, bitmap and e2fsck. Indexed release,
multiple children, tree growth/splits, unwritten extents and crash atomicity
remain unsupported.

## M432 indexed extent tail release

The bounded single-child depth-one tree now supports cross-block shrink
provided at least its first mapped block remains. Authenticate the external
leaf in scratch before testing the old EOF and retained index key; stage
mapped tail blocks in reverse logical order, skipping holes and rejecting
preallocation beyond EOF, aliasing the leaf block, or insufficient inode
sectors (including the leaf's eight sectors). The unchanged root continues
pointing to a nonempty leaf. After retained-data readback, publish the new
inode size and sectors, then the shortened checksummed leaf and finally the
free bitmap and counters. The append order is unchanged. The reference
model checks fragmented/sparse release, pure-hole shrink, leaf retention
and corrupt reservations. The QEMU indexed fixture appends two data blocks
beyond a hole and releases them plus an original block, verifying retained
bytes, zeroed tail, leaf/root, sector/free counts, bitmap and e2fsck.
Empty-leaf collapse, multiple children, tree splits, unwritten extents and
crash atomicity remain unsupported.

## M433 empty extent-leaf collapse

A shrink removing all mappings in an existing single-child depth-one tree
also stages release of the external leaf itself. The release plan includes
one extra metadata slot and counts the leaf's eight sectors, preserving
its physical address for data and inode alias checks. Build a zero-entry
inline extent root with the normal four-slot capacity and publish it in the
checksummed inode before freeing any data or leaf bits. Never publish an
empty external leaf. The resulting inode may be empty or wholly sparse;
subsequent growth uses the existing inline allocation path. The model covers
zero-length collapse, sparse prefix retention, regrowth, and invalid leaf
reservations. QEMU appends, shrinks and collapses the indexed payload, checks
the intermediate retained block's zero tail, empty root, data/leaf bits,
sector/free counts and e2fsck. Multiple children, tree splits, unwritten
extents and crash atomicity remain unsupported.

## M434 multi-child indexed append

A depth-one root with up to four existing children can append initialized
blocks to its rightmost leaf. Authenticate every child using the inode seed,
validate its full mapping and old EOF bounds, and verify all child bitmap
reservations and aliases with planned data and inode destinations. Preserve
the complete root and earlier leaves; publish the rightmost leaf after data
and allocation metadata, then the inode. No new tree blocks are allocated.
The model covers append, malformed keys, duplicate/free/aliased child blocks
and continued rejection of multi-child cross-block shrink. QEMU constructs
an actual checksummed two-child fixture, appends beyond a hole, and checks
root and earlier leaf bytes, mapping, data, bitmap, counts and e2fsck.
Multi-child release, deeper mutation, tree splits, unwritten extents and
crash atomicity remain unsupported.

## M435 multi-child indexed tail release

A checked depth-one root with multiple children now supports cross-block
shrink when the rightmost leaf's first mapped block remains. Authenticate
all children and their EOF bounds, stage only the rightmost leaf, check all
child reservations and aliases with released or retained data and inode
blocks, and account for every leaf in inode sector bounds. The existing
inode/leaf-before-free publication order applies; earlier leaves and the
root remain byte-identical. Reject shrinking past the rightmost key before
any publication. The model covers sparse/fragmented release, hole-only
shrink, rejection of child removal, and malformed reservations. The QEMU
two-child fixture appends across a hole then shrinks to two data blocks,
checking retained bytes, zero tail, rightmost checksum, sibling/root,
sector/free counts, bitmap and e2fsck. Child removal, deeper mutations,
tree splits, unwritten extents and crash atomicity remain unsupported.

## M436 rightmost indexed-child removal

A supported depth-one multi-child tree may lose its entire rightmost leaf
in a single shrink transaction. Stage the original inline root separately,
remove its final index entry, and retain all earlier index entries and
external leaves. Stage the emptied leaf's physical block alongside its data
blocks, preserving all original child addresses for alias checks. Publish
the shortened checksummed inode and root before freeing any bits; do not
write an empty leaf. The final child still collapses to an empty inline
root as in M433. A second mapped release after child removal is rejected
before disk publication; holes preceding the removed leaf are allowed.
The model covers two/three-child removal, repeated syncs, regrowth,
corrupt reservations, and rejection of multi-leaf release. The QEMU fixture
appends and shrinks before removing the rightmost child, checking retained
root/sibling, last durable freed leaf, bytes, sector/free counts and e2fsck.
Multi-leaf transactions, deeper changes, tree splits, unwritten extents
and crash atomicity remain unsupported.

## M437 multi-leaf indexed extent release

A checked depth-one root can lose multiple rightmost children in one shrink
transaction. Once a leaf becomes empty, stage its block release and remove
its index; reuse the external buffer for the preceding child. Check all
original reservations before staging, retain original child addresses for
alias checks, and account for the remaining children in sector bounds.
Only the final surviving modified leaf needs publication. Publish the staged
root and surviving leaf before releasing any data or metadata bitmap bits.
The model covers complete collapse, regrowth and partial preceding-leaf
release; QEMU additionally constructs a three-child fixture and collapses
it in one sync, checking the empty inode, mappings, allocation counts and
e2fsck. Tree splits, deeper changes, unwritten extents and crash atomicity
remain unsupported.

## M438 inline extent root promotion

When an appended initialized run exceeds the four inline slots, reserve a
second free block for one new checksummed external leaf. Copy the original
staged extents, construct a depth-one root keyed by the first extent, and
continue appending into the external buffer. Include the metadata block in
bitmap, sector and alias checks. Publish data and allocation metadata,
then the authenticated leaf, then the inode root; no new references are
published on preflight ENOSPC. The model tests promotion, later append in
the same sync, collapse and insufficient space. The QEMU fragmented-pool
fixture checks promotion through subsequent shrink and collapse, including
last durable leaf checksum, data initialization, counters and e2fsck.
External leaf splitting, deeper changes and crash atomicity remain open.

## M439 external extent leaf growth

A full depth-one rightmost leaf can receive a new rightmost sibling when
its inode root has a spare index. Reserve one metadata block alongside the
new data block and preserve the preceding leaf, including staged appends.
Publish allocation metadata and both checksummed leaves before the new
root index. The original child addresses and the new reservation remain
in alias checks. At most one metadata block is allocated per transaction;
full indexed roots and deeper changes remain unsupported. Tests cover
full and nearly full leaves, insufficient space, further append and release,
plus a QEMU fragmented external-leaf growth fixture.

## M440 indexed root promotion

When all four inline indexes are occupied and the rightmost leaf fills,
reserve a new leaf and a new external index. Copy the four original
indexes, add the fifth, and stage a single depth-two inline index. Preserve
prior children and stage any changes to the previous rightmost leaf.
Count both new metadata reservations, check data/inode aliases against
all six metadata blocks, and publish leaves, then external index, then
inode after allocation metadata. Reject insufficient space before writes.
The model covers promotion, subsequent staged append, ENOSPC and rejection
of later depth-two release; QEMU verifies the resulting topology, checksums,
retained children, data and allocation counters with e2fsck. Subsequent
extent-changing depth-two transactions and crash atomicity remain open.

## M441 existing depth-two append

Accept a depth-two inode root with one checksummed external index and one
through five initialized leaf children for append within the rightmost
leaf. Validate the parent checksum, key, depth and capacity, walk every
child, reject duplicate metadata addresses, and check all reservations
and data/inode aliases. The parent and inode root stay unchanged; publish
the modified leaf after allocation metadata and before the resized inode.
No new index or leaf is allocated in this path. Existing depth-two leaf
growth, release, multiple parents and crash atomicity remain unsupported.
Model coverage includes corrupt parent/child reservations and aliases;
QEMU reuses the promoted tree and verifies data, unchanged indexes,
checksums, allocation counts and e2fsck.

## M442 depth-two leaf growth

A single depth-two external index may have up to 340 initialized leaf
children. When the rightmost leaf fills, stage one new sibling and append
its index to the existing authenticated parent. Preserve the original
inode root and earlier children; retain the staged previous leaf. Check
all child and parent reservations against allocation and writeback plans.
Publish both leaves before the checksummed changed parent and inode.
A full external index cannot grow further in this transaction. Model tests
cover sixth-child growth and ENOSPC without publication; the QEMU fixture
checks the six-child topology, checksum, counts, contents and e2fsck.
Multiple parents, depth-two tail release and crash atomicity remain open.

## M443 depth-two tail release

For a depth-two root with one external parent, descend through its leaf
children in reverse logical order, skipping holes. Unlink emptied leaves
from the staged parent; authenticate the next surviving leaf before
editing. If no child survives, remove the parent and rebuild an empty
inline root. Account for every released data and metadata block, retain
all original metadata addresses for alias checks, and publish the inode,
surviving leaf and shortened parent before clearing the allocation bits.
Model tests cover partial/full collapse and invalid reservations; QEMU
verifies both outcomes, retained mappings, checksums, counts and e2fsck.
Multiple-parent mutation and crash atomicity remain unsupported.

## M444 multiple-parent append

Accept up to four external parents at depth two, each with at most 340
leaf children. Authenticate every parent and leaf, keep all 1364 possible
metadata addresses for duplicate, reservation and destination-alias checks,
and append within the existing rightmost leaf. Preserve the root and all
parents unchanged. Publish the updated leaf before the resized inode.
The model represents multiple parents by ordered key/block pairs and
rejects invalid earlier-parent reservations and aliases. QEMU verifies
append to a two-parent tree, unchanged indexes, data, counts and e2fsck.
Multiple-parent leaf growth and release, deeper mutation and crash
atomicity remain unsupported.

## M445 multiple-parent leaf growth

When the rightmost leaf fills and its authenticated external parent has
room, add one new leaf to that parent, including in trees with two to
four parents. The staged address array reserves the last parent's child
slots separately from all earlier metadata; retain earlier parents and
leaf blocks unchanged. Publish the old and new leaves before the changed
parent and inode. The model checks capacity per parent and subsequent
appends to a staged leaf; tests cover ENOSPC without publication. QEMU
checks a two-parent growth fixture, preserved metadata, checksums, counts,
contents and e2fsck. Full-parent splitting, multiple-parent release and
crash atomicity remain unsupported.

## M446 multiple-parent tail release

Release mapped tail blocks and emptied leaves within the last external
parent of a depth-two tree, retaining at least one child in that parent.
Account for all original and surviving metadata reservations, including
earlier parents; reject aliases to any original extent metadata. Publish
the surviving leaf and shortened parent before releasing bitmap bits.
Removing an entire parent, full-parent splitting and crash atomicity remain
unsupported.

## M447 whole-parent release

Remove a suffix of emptied external parents from a depth-two inode root.
Reload the new rightmost parent and leaf when the next mapped tail block
requires it; verify their checksums. Count surviving metadata reservations
using the staged bitmap and keep all original addresses for alias checks.
Publish surviving references before releasing data, leaf and parent bits.
A completely empty tree collapses into the empty inline extent root.
Full-parent growth and crash atomicity remain unsupported.

## M448 full-parent growth

When a full rightmost leaf belongs to a full external parent, append a new
rightmost parent and leaf if the depth-two inode root has a spare slot.
Reserve both blocks and the data block without using reserved space. Preserve
all original address reservations and the old parent, and publish leaves and
new parent before the inode root. One growth event per sync remains the
limit; a full inode root and depth-three growth remain unsupported.

## M449 durable regular-file permissions

Ordinary chmod changes on original regular files are eligible for sync when
no unsupported namespace mutation has occurred. Require the verified 256-byte
CRC32C inode layout and ordinary extent flags; reject special mode bits in
both original and requested modes. A separate dirty-row bit distinguishes
permission-only sync from data or size updates. Publish the inode mode with
its checksum using FUA and full inode-table-block readback. Permission-only
sync does not rewrite file data or change allocation. Ownership, directory
permissions, special mode bits, timestamps and crash atomicity remain open.

## M450 durable regular-file ownership

Persist the low and high UID/GID words of original ordinary regular files
using the existing checked inode-table writeback plan. A distinct ownership
dirty bit permits owner-only synchronization without rewriting file data,
and composes with mode, data and size updates. Reject original or requested
special mode bits, external xattr blocks and nonempty inline xattr headers;
this slice does not implement capability or ACL removal. Namespace changes,
directory ownership and crash atomicity remain unsupported.

## M451 durable directory permissions

Permit mode-only synchronization on original directories with ordinary
extent flags, unchanged size and no special mode bits. Require matching
on-disk directory type and the verified CRC32C inode layout; no directory
entry or allocation changes are published. Reject extended attributes for
permission updates on both files and directories to avoid stale ACLs.
Directory ownership, special bits, namespace mutations and crash atomicity
remain outside this slice.

## M452 durable directory ownership

Allow original ordinary directories to publish ownership-only or combined
permission/ownership updates through the checked inode writeback path.
Preserve full 32-bit IDs, size, directory data and allocation. Directory
writeback rejects data dirty bits, unsupported extent flags, special modes
and xattrs before publishing any planned writes. Namespace mutations and
crash atomicity remain unsupported.

## M453 durable inline symlink ownership

Permit ownership-only publication on original fast symlinks with no flags,
no allocated sectors, a nonempty target of at most 60 bytes, no special
mode bits or xattrs, and identical original and snapshot target bytes.
Use the checked 256-byte inode checksum and existing FUA/readback path;
never follow the symlink for lchown, change its target, or rewrite data.
Block-backed links, namespace changes and crash atomicity remain unsupported.

## M454 durable block-backed symlink ownership

Extend M453 to ordinary extent-backed symlinks longer than 60 bytes and
no longer than one filesystem block. Require a single initialized inline
extent at logical block zero, exactly one allocated block, unchanged size,
ordinary modes and no xattrs. Compare target bytes read from the mapped
block against the snapshot before any write. Publish only the checksummed
inode ownership, never the target block. Other link layouts remain unsupported.

## M455 durable sticky directory permissions

Permit setting and clearing the sticky bit on original directories, and
ownership updates on sticky directories, via the existing metadata-only
inode plan. Retain rejection of set-ID modes, unsupported flags and xattrs;
regular-file and symlink special-mode restrictions are unchanged. Directory
contents and allocations are not written. Namespace changes remain volatile.

## M456 durable removal of regular-file set-ID bits

Allow existing regular-file set-user-ID and executable set-group-ID bits to
be removed by authorized chmod or chown through the checked inode metadata
plan. The resulting mode must have no special bits, and an originally set-ID
inode must have a mode dirty bit, unchanged size and no pending data writes.
Chown marks the mode dirty as well as ownership when it strips privilege bits.
Reject xattrs, unsupported flags, remaining or newly set privilege bits and
mixed data changes on that inode before publication. Directory and symlink
set-ID restrictions remain unchanged. No file data or allocation is changed.

## M457 setgid directory inheritance

In the shared snapshot creation path, a parent directory with set-group-ID
set supplies the full 32-bit GID of newly created regular files, directories
and symbolic links, regardless of the caller's filesystem group or group
membership. New subdirectories also inherit set-group-ID independently of
umask. Ordinary permission bits still respect umask; symlink mode remains
0777 and regular files do not inherit set-group-ID. The caller's filesystem
UID remains the new inode owner. With an ordinary parent, the filesystem GID
is used as before. Existing entries are not changed. Creation remains
volatile and durable setgid directory mode changes are not yet supported.

## M458 durable setgid directory permissions

Allow authorized chmod to set or clear set-group-ID on original directories
and chown to change their ownership while preserving setgid. The sticky bit
may coexist with setgid. Existing owner, group membership and CAP_FSETID
checks determine the final mode before it is eligible for publication.
Continue rejecting set-user-ID directory modes, unsupported inode flags,
xattrs and directory data or size changes. Publish only the checked inode
metadata; directory entries and allocation remain unchanged. Regular-file
and symlink special-mode policies remain unchanged. Creation and other
namespace changes remain volatile.

## M459 snapshot inode timestamps

Retain the original ext4 atime, mtime and ctime in a parallel 48-byte
timestamp record per stable namespace row. Decode signed 32-bit seconds
and, when both inode size and extra-isize cover the respective extra word,
add its two epoch bits and extract its 30-bit nanosecond value. Reject
nanoseconds outside the valid range. Stat, lstat, fstat, newfstatat and
statx expose the shared row's seconds and nanoseconds; symlink following
and descriptor identity are unchanged. New/reused rows start at zero,
without leaking old inode times. Birth time, timestamp mutation,
automatic time updates and durable timestamp changes are not implemented
in this slice.

## M460 volatile utimensat

Resolve original or created snapshot inodes by path, descriptor (NULL path)
or AT_EMPTY_PATH, respecting AT_SYMLINK_NOFOLLOW. Validate both timespecs
before mutation; two UTIME_OMIT values succeed without lookup. Explicit
timestamps and mixed NOW/OMIT require the owner or CAP_FOWNER. NULL times
or two NOW values additionally permit nonowners with write access. Sample
the realtime clock once for NOW and ctime; if the clock is unavailable,
return EINVAL without mutation. Update the shared row and preserve omitted
times. Mark timestamp changes volatile: sync refuses them rather than
silently dropping them. Legacy utime/utimes/futimesat, timestamp writeback,
automatic time updates and birth time remain unsupported.

## M461 legacy timestamp setters

Route utime, utimes and futimesat through the existing volatile inode
timestamp update. utime accepts two signed 64-bit seconds and sets
nanoseconds to zero. utimes and futimesat accept two timeval records,
each with microseconds in 0..999999, and convert to nanoseconds.
Validate the entire argument before publication; NOW/OMIT sentinel
values are not valid microseconds. NULL times select current time.
Legacy paths follow symlinks; futimesat supports directory-relative
paths and its NULL-path descriptor form. Keep existing authorization,
shared ctime sampling, and volatile sync rejection. Automatic timestamp
updates and durable timestamp writeback remain deferred.

## M462 durable regular-file timestamps

Track an independent timestamp-dirty bit for original ordinary regular
files. For a 256-byte CRC32C inode with valid extra-isize covering all
three timestamp extensions, no xattrs, unchanged size and no same-inode
data changes, preflight all three signed seconds and nanosecond values.
The representable seconds range is -2147483648 through 15032385535;
encode the low signed word and the two epoch bits separately from
nanoseconds. Publish atime, mtime and ctime with the existing checksum,
FUA and full inode-table-block readback. Compatible mode/owner changes
may share the transaction. Reject unsupported layouts before any writes.
Directory, symlink, newly created inode and mixed same-inode data/timestamp
changes remain volatile. Automatic timestamps and crash atomicity remain
unfinished.

## M463 durable directory timestamps

Extend the timestamp dirty bit and checksummed metadata-only transaction
to original extent-backed directories. Permit sticky/setgid modes and
compatible mode/owner changes, but exclude setuid directories, xattrs,
short timestamp extensions and unrepresentable times. Preserve directory
size, contents, links and allocation. Namespace changes remain volatile
and prevent writeback, even when a timestamp change is also dirty.
Symlink timestamps, automatic updates and crash atomicity remain deferred.

## M464 durable symlink timestamps

Allow the timestamp dirty bit alongside the ownership bit on supported
original inline and single-block extent-backed symlinks. The existing
symlink size, extent, mode and target-byte checks still apply before
the common 256-byte CRC32C inode timestamp preflight and publication.
AT_SYMLINK_NOFOLLOW selects the link itself; ordinary following calls
continue to update the target inode. Preserve inline bytes, target
blocks, allocation and link counts. Reject xattrs, unsupported timestamp
extensions, out-of-range times and namespace mutations. Target mismatch
latches an I/O error before publication. Automatic timestamp updates,
broader symlink layouts and crash atomicity remain deferred.

## M465 automatic metadata ctime

Successful chmod/chown mutations that actually change mode or ownership
sample realtime and update the shared inode change time. With no usable
clock, retain the existing time. No-op and failed requests do not stamp.
Track automatic ctime separately from explicit atime/mtime/ctime updates;
the original checked metadata transaction needs only eight bytes of
extra-isize for ctime and may still include compatible data changes.
Preserve atime and mtime, existing mode/ownership restrictions and
volatile namespace state. Automatic data and namespace timestamps
remain deferred.

## M466 automatic regular-file data timestamps

Nonzero successful write/pwrite and actual regular-file size changes update
mtime and ctime from a shared realtime sample; atime is unchanged. No clock
leaves prior timestamps intact. Failed, zero-length and unchanged-size
operations do not stamp. An independent mtime bit accompanies data/ctime
writeback, including same-size writes, without relaxing the explicit
utimensat mixed-data restriction. Require valid mtime/ctime extra words,
representable times and no xattrs before publishing. The existing data,
allocation and checksummed inode ordering is unchanged. Namespace timestamps,
read atime and crash atomicity remain deferred.

## M467 automatic namespace timestamps

Successful create, mkdir and symlink initialize all three timestamps on
new or reused inode rows. Create, link, unlink, rmdir and rename stamp
mtime and ctime on changed parent directories; link, unlink, rmdir and
rename stamp ctime on affected existing inodes, including replaced and
pinned detached rows. Cross-directory rename stamps both parents; same-inode
rename and failed operations do not stamp. Existing atime is unchanged.
No usable clock retains old times (zero on fresh rows). Each row samples
realtime independently. Namespace mutations remain volatile and reject
synchronization; no new durable transaction is introduced.

## M468 automatic access timestamps

Positive-length regular-file read(2), pread64, getdents64 and readlink/readlinkat
stamp atime on the shared inode row after successful data delivery. `read(2)`
clips the destination validation to the remaining bytes before EOF and advances
the shared open-description offset only by bytes actually delivered. Partial
successful directory enumeration stamps once. Preserve mtime, ctime, read
positions and previous times without a clock. Zero-byte, EOF and failed
operations do not stamp. Path lookup alone does not stamp symlinks.
Automatic atime is RAM-only and does not mark dirty rows or prevent existing
data synchronization; explicit pending timestamp transactions may still
publish the current atime. Durable automatic atime, relatime and O_NOATIME
are deferred.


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
- Reclamation is disabled outside a sparse, clean, writeback-successful,
  near-capacity syscall boundary.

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
