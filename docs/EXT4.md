# The filesystem

The disk holds an ext4 filesystem. The kernel keeps what programs use of it in memory,
and all system calls work with that. This document says what is in memory, when the disk
is read, and how changes get back. The code is in `kernel/rust/src/fs/` and `syscall/`.

## Which filesystems work

- Blocks of 1, 2 or 4 KiB on a disk with 512-byte sectors, and files with extents.
- Of the features that a reader must know: `FILETYPE`, `EXTENTS`, `64BIT`, `FLEX_BG`,
  `CSUM_SEED` and `RECOVER`. Others, such as `BIGALLOC`, `META_BG`, encryption or inline
  data, are refused. Checksums are written, but not checked when reading.
- Unwritten extents, and special files on the disk (devices, sockets, pipes), are not
  supported.
- Saving needs more, see [Requirements](#saving-changes).

At every start the kernel first replays the journal, then reads `/hello.txt`, overwrites
it with a text of the same length and reads it back. An error here stops the start with
a code `0xE401` to `0xE40A` (`Stage` in `ext4_boot.rs`).

## What is in memory

- **Rows.** Each file, directory or link in use has one of 2048 rows (`ext4_rows.rs`)
  with its inode number, rights, owner, times, size and where its name is. Rows are
  found when a path leads to them, in the directory where the path has the name; how many
  others are in memory makes no difference to the time. A row never moves while something uses it: an open
  file, a working or root directory, a mapping, a child row or an unsaved change. At the start
  of a system call the kernel frees rows that nobody uses when few are left; if too few
  can go, it saves first.
- **Contents.** A row has no contents at first; `read` then takes them from the disk
  through the block cache. Contents come into memory as a whole before the first change.
  From then on they are what counts, and not the disk. The same holds for directories.
  Of a [long file](#long-files) only the changed parts come into memory.
- **Block cache** (below). It holds only what is on the disk.

Anything from the disk is checked before it is used: directories completely, record by
record, and extent trees along the way that is taken. A damaged directory gives `EIO`,
never a part of the names. An inode number is only given to a new file if the disk says
that it is free and no row has it; if that cannot be read, it counts as used.

### Room for contents

The contents of all files share up to 256 MiB of memory, with a byte per filesystem
block (1024, 2048 or 4096 bytes) that tells whether an abandoned block can be used
again. A file's contents are one range of blocks. New ranges go to the first free place
that is long enough.

A file or directory that grows stays where it is if the blocks behind it are free.
Otherwise it moves. A regular file that moves then gets half as much again, if there is
room, so that appending in small steps copies a file only now and then: the time for a
write does not depend on how long the file is, except for the few writes that move it.
If nothing else fits, contents of files that no one uses any more are dropped, and the
new place may overlap the old one. A file that has another one behind it can therefore
only grow while there is a free range for all of it. A failed reservation leaves the
map, high-water mark, row and contents unchanged.

A file that gets shorter gives back its blocks, except for one. So does a deleted file
when its row is used again. Every newly exposed byte is zeroed.

### Long files

A file that is longer than an eighth of this memory, thus 32 MiB, is not kept as a whole when a program
writes to it (`ext4_parts.rs`). The memory gets the pages that it changes, in pieces of 256 KiB. All else is
read from the disk as before, or is zero if it was never written. Once a save is complete, the pieces that
it wrote can make room for others, also while the file is open. So a file can be longer than the memory: up to
512 GiB, twice the disk. A file that grows beyond 32 MiB gets divided without a copy.

While a save writes the metadata to its places, the disk has some old and some new blocks. The kernel then reads
extent trees and inodes from the copies of the save, which belong together.

**Latency:** A `write` looks for the piece among at most 1024. If the disk has not taken half of the memory yet,
a program that writes to a long file helps with the save before its next `write`, 0.25 ms at a time, and others have
their turns in between. Without this, one call would have to save everything at once.

A shared mapping that can write, or whose descriptor could, needs the whole file in memory.
Others read the pages that have changed again when they are used.

## Block cache

A block has one possible place, given by the low bits of its number. The places are
a power of two, up to 1 GiB and an eighth of the memory. They are taken from the page allocator
before the first process starts, or fewer on a computer without a free range that large. Programs get copies and never the cache
itself. A write to the disk removes the blocks it changes from the cache, also if it
fails.

**While the disk works, others run.** `read`, `pread64`, `readv` and the first use of a
mapped page do not wait for a missing block. The device puts it straight into its slot
of the cache, together with up to 31 blocks that follow: all that the call wants, and 16
beyond. The device hears of all of them at once. The program looks again for a quarter
of a millisecond, which a fast disk needs at most. Then others have their turn until the
block has arrived, which the kernel looks for at each timer interrupt and system call
that ends a turn. Whoever waited for it goes next, but not twice in a row, so that
programs that compute have their turns too. The system call or instruction is then
repeated. Signals wait until such a call has ended, as on Linux. The block tag appears
when the read ends, unless the block was written meanwhile. After 32 reads without
progress, which happens if blocks displace each other, or if a read fails, the kernel
waits for the disk as everywhere else.

## System calls

They behave as on Linux, including error numbers, the order of checks, set-user-ID and
set-group-ID rules, sticky directories, umask, capabilities and the times that change.
What is different or missing:

- `RENAME_EXCHANGE`, `RENAME_WHITEOUT`, `O_TMPFILE`, `openat2` with rules other than
  `RESOLVE_NO_XDEV` and `RESOLVE_NO_MAGICLINKS`, and all modes of `fallocate` except
  plain growth are not supported.
- There are no extended attributes, no ACLs and no `relatime`: every read sets the
  access time, but only in memory. It is saved together with another change of the file.
- A file can have at most 512 GiB (`EFBIG`), and one that is mapped for sharing with a descriptor that can
  write at most the 256 MiB that all files share.
  Files of `memfd_create` and in `/dev/shm` do not have this limit: their contents
  are not here ([PROGRAMS.md](PROGRAMS.md)).
- `/dev/shm` must be a directory of the disk. Files, directories and links that are made
  in it, also further below, exist only in memory and are gone after a restart; the save
  leaves out their names, as it does those of sockets. Each takes one of the 2048 rows
  until it is deleted. The directory itself cannot be moved or removed (`EBUSY`), and
  nothing can be linked or moved into or out of it (`EXDEV`), as if it were a file system
  of its own. `statfs` and `st_dev` still show that of the disk (`ext4_memory.rs`).

System calls run one at a time ([PROCESSORS.md](PROCESSORS.md)), so nothing here needs
locks. Before the contents of a file that is mapped move to another place, the other processors pause. The disk's registers are only mapped in the kernel's page
tables. A call copies the path first, switches, reads into memory of the kernel,
switches back and only then writes to the program.

## Shared mappings

`mmap(MAP_SHARED)` maps the contents in memory directly, so programs, `read` and `write`
see the same bytes. If the file is open only for reading and its contents are not in memory,
they do not go there as a whole: each page is read into the process's own memory when it is
used, as for a private mapping. Programs map hundreds of megabytes of libraries in this way.
As soon as somebody changes the file, or maps it for writing, its contents come into memory,
and the kernel replaces the pages that such mappings have read before. That happens once, and
not for each write.

A mapping needs 4 KiB blocks and a range within the file, rounded up to a
page. A file that is mapped can get longer and shorter. If it has to move to grow, the
kernel changes the page tables of all processes that map it, one after the other, and stops
as soon as it has found as many pages as were counted. That is seldom, because a moved file gets room to spare. A mapped file that gets shorter
keeps its room, and the pages behind its end show zeros instead of giving `SIGBUS`.

Stores through already-writable PTEs do not trap. A save therefore compares the pages of
every file that is mapped writable with the disk, and writes the different ones.
Read-only mappings pin contents that are in memory but do not force writes.

## Saving changes

Everything that programs change is saved: contents, sizes, new and deleted files,
directories, symlinks, names, modes, owners and times. The code is in
`kernel/rust/src/fs/ext4_writeback/`. Programs always work with the contents in memory.
A save copies what has changed since the last one to the disk:

1. **Contents.** Changed pages of files go to their blocks. New blocks come from the
   free ones; a block that is freed in this save is not used again in it. Up to 8 blocks
   are written at a time, and programs run meanwhile: the driver writes copies of the
   blocks, and nothing waits for them until the next ones.
2. **Metadata.** Inodes, extent trees, directories, bitmaps, group descriptors and the
   superblock are collected in memory in one go, so that they belong together, with
   their checksums.
3. **Journal.** Copies of these metadata blocks go to the filesystem's own journal in
   the format of Linux (jbd2, checksums version 3). After a flush, one block makes them
   count.
4. **Places.** The metadata blocks go to their places. After another flush, the journal
   is empty.

A power cut leaves either the state before the save or the state after it. Only contents
that were overwritten in place can be new without the rest, as with Linux's
`data=ordered`. The start of the system replays the journal before it reads anything
else (a failure is stage `0xE40A`); `e2fsck` can do the same. The `RECOVER` flag stays
set while the system runs and after it is turned off.

**When.** `fsync`, `fdatasync`, `sync`, `syncfs`, `msync(MS_SYNC)` and `sync_file_range`
with flags wait until everything that was changed before the call is on the disk, not
only the one file. Other programs run meanwhile: the caller does up to 0.25 ms of the
work, then the others get their turn. Writes and flushes of the disk block nobody else.
Without such a call, a save begins 5 seconds after a change if the computer is idle, and
30 seconds after it otherwise. It then takes one small step in at most 500 system calls
a second.

**Memory.** The contents of a saved file can leave the memory when nobody has it open,
so files together can be larger than the 256 MiB that they share. When this memory is
full, the call that needs some saves first.

**Deleted files in use** stay on the disk's list of orphans until the last program
closes them. After a power cut, the next save frees them.

**Errors.** Without enough free blocks, a save is tried again without contents, so that
deleted files make room, and then once more. If that fails too, the call returns
`ENOSPC` and the changes stay in memory. From then on a file on the disk cannot grow or be
created (`ENOSPC` as well) until a save succeeds. One is tried when that is asked for, once a second
at most and right after a file was deleted. A save begins at the latest when three quarters of the rows
have changes, so that a full disk leaves rows for the files that programs only read. After an error of the disk, nothing more is
written until a restart, and the calls return `EIO`.

**Not written:** the names of sockets, and access times alone. Directories that had a
hash index lose it when they change; Linux reads them all the same, only slower.

**Requirements:** 4 KiB blocks, 256-byte inodes, `metadata_csum` with CRC32C, and of the
other features that forbid writing only `sparse_super`, `large_file`, `huge_file`,
`dir_nlink` and `extra_isize`. A filesystem without a journal works, but a power cut can
damage it. With any other layout changes stay in memory, and the calls return
`EOPNOTSUPP`.

`tools/test_ext4_writeback.py` makes random system calls and compares the disk with a
directory of the host through `debugfs` and `e2fsck`, also after power cuts between any
two writes. `tools/qemu_ext4_test.py` starts the kernel again from the disk that it has
written. `tools/qemu_save_test.py` reads, maps and saves files on a disk that does few
transfers a second, and measures how long another program stands still. It also makes
files and directories in `/dev/shm` and looks that the disk does not have them, and changes the
size of a file that two processes have mapped.

Without the requirements, everything still works until the computer is turned off.

## Other tests

`make check-boot` runs the readers on small images, whole and damaged.
`make qemu-ext4-test` also starts from several layouts of the disk.
