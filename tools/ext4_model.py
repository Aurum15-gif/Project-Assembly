"""Reference model for the read-only ext4 boot namespace."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
import struct


EXT4_CACHE_BYTES = 64 * 1024 * 1024
# The most memory that the kernel uses for the contents of files.
SNAPSHOT_BYTES = 256 * 1024 * 1024


def ext4_directory_records(
    directory_block: bytes,
    directory_size: int,
    *,
    has_filetype: bool = True,
    inode_count: int | None = None,
    block_size: int = 4096,
) -> list[tuple[int, int, int, bytes]]:
    """Validate all blocks and return (offset, inode, file_type, name), including holes."""
    if (
        not isinstance(directory_block, bytes)
        or isinstance(directory_size, bool)
        or not isinstance(directory_size, int)
        or block_size not in (1024, 2048, 4096)
        or not isinstance(block_size, int)
        or not 0 <= directory_size <= len(directory_block)
        or len(directory_block) > EXT4_CACHE_BYTES
    ):
        raise ValueError("ext4 directory bounds are invalid")
    if inode_count is not None and (
        isinstance(inode_count, bool)
        or not isinstance(inode_count, int)
        or not 0 <= inode_count <= 0xFFFFFFFF
    ):
        raise ValueError("ext4 inode count is invalid")
    if not isinstance(has_filetype, bool):
        raise ValueError("FILETYPE feature state must be boolean")

    offset = 0
    records = []
    while offset < directory_size:
        remaining = min(directory_size - offset, block_size - offset % block_size)
        if remaining < 8:
            raise ValueError("truncated ext4 directory header")
        inode, length, name_length, file_type = struct.unpack_from("<IHBB", directory_block, offset)
        if not has_filetype:
            if (inode, length, name_length, file_type, remaining) != (0, 12, 0, 0xDE, 12):
                name_length |= file_type << 8
            file_type = 0
        if (
            length < 8 or length & 3 or length > remaining
            or name_length > 255 or name_length > length - 8
        ):
            raise ValueError("malformed ext4 directory record")
        name = directory_block[offset + 8:offset + 8 + name_length]
        if inode and (
            not name or b"\0" in name or b"/" in name
            or (inode_count is not None and inode > inode_count)
            or file_type > 7
        ):
            raise ValueError("malformed active ext4 directory entry")
        records.append((offset, inode, file_type, name))
        offset += length
    return records


EXT4_CACHE_MAX_NODES = 512


@dataclass(frozen=True)
class Ext4Node:
    inode: int
    parent: int
    name: bytes
    mode: int
    uid: int
    gid: int
    nlink: int
    blocks: int
    data: bytes | None
    atime: tuple[int, int] = (0, 0)
    mtime: tuple[int, int] = (0, 0)
    ctime: tuple[int, int] = (0, 0)
    logical_size: int | None = None
    entry_cookie: int = 0  # parent-relative byte offset + 1, or no canonical name
    references: int = 0  # global i_links_count for files/symlinks; one parent link for directories

    @property
    def kind(self) -> int:
        return {0o100000: 1, 0o040000: 2, 0o120000: 7}[self.mode & 0o170000]


class Ext4MountError(ValueError):
    def __init__(self, status: int):
        super().__init__(f"ext4 mount failed at stage {status}")
        self.status = status


def ext4_inode_time(raw: bytes, offset: int, extra: int) -> tuple[int, int]:
    """Decode signed seconds and optional ext4 epoch/nanosecond extension."""
    seconds = struct.unpack_from("<i", raw, offset)[0]
    nanos = 0
    if len(raw) >= extra + 4 and struct.unpack_from("<H", raw, 128)[0] >= extra + 4 - 128:
        packed = struct.unpack_from("<I", raw, extra)[0]
        seconds += (packed & 3) << 32
        nanos = packed >> 2
        if nanos >= 1_000_000_000:
            raise Ext4MountError(2)
    return seconds, nanos


def ext4_read_file_range(raw, offset, count, *, block_size, read_block):
    """Read only intersecting blocks; raise OSError before progress, or return short."""
    mode, = struct.unpack_from("<H", raw)
    size = struct.unpack_from("<I", raw, 4)[0] | struct.unpack_from("<I", raw, 108)[0] << 32
    if (mode & 0xF000 != 0x8000 or block_size not in (1024, 2048, 4096)
            or not 0 <= offset < 1 << 64 or not 0 <= count < 1 << 64):
        raise OSError("invalid file range")
    count = min(count, max(0, size - offset))
    if not count:
        return b""
    if offset + count > (1 << 32) * block_size:
        raise OSError("range outside logical block space")
    result = bytearray()
    while count:
        logical, within = divmod(offset, block_size)
        length = min(count, block_size - within)
        try:
            block = read_block(logical)
            if block is None:
                block = bytes(block_size)
            if len(block) != block_size:
                raise OSError("short block")
        except OSError:
            if result:
                return bytes(result)
            raise
        result.extend(block[within:within + length])
        count -= length
        offset += length
    return bytes(result)


def ext4_build_namespace(
    read_inode: Callable[[int], bytes | None],
    read_block: Callable[[int, int], bytes | None],
    *,
    block_size: int = 4096,
    inode_count: int = 0xFFFFFFFF,
    has_filetype: bool = True,
    ro_compat: int = 0,
    capacity: int = EXT4_CACHE_BYTES,
    lazy_regular: bool = False,
    sparse_regular: bool = False,
    deferred_directories: bool = False,
    deferred_lazy: bool = False,
    deferred_symlinks: bool = False,
    demand_metadata: bool = False,
) -> dict[int, Ext4Node]:
    """Build a complete snapshot. A missing data block denotes a sparse hole."""
    if (block_size not in (1024, 2048, 4096) or not 2 <= inode_count <= 0xFFFFFFFF
            or not 0 <= capacity <= EXT4_CACHE_BYTES or not isinstance(has_filetype, bool)):
        raise Ext4MountError(1)
    if demand_metadata:
        lazy_regular = True
        deferred_directories = True
        deferred_symlinks = True
    deferred_lazy |= deferred_symlinks and not deferred_directories
    sparse_regular |= deferred_directories
    deferred_directories |= deferred_lazy
    lazy_regular |= deferred_lazy
    queue = [(2, 2, b"", 0)]
    expected_kind = {2: 2}
    links = {2: 1}
    result = {}
    used = 0
    for ino, parent, name, cookie in queue:
        raw = read_inode(ino)
        if raw is None or len(raw) < 128:
            raise Ext4MountError(2)
        mode, uid, size = struct.unpack_from("<HHI", raw)
        gid, nlink, blocks, flags = struct.unpack_from("<HHII", raw, 24)
        high_blocks, _, high_uid, high_gid = struct.unpack_from("<HHHH", raw, 116)
        blocks |= high_blocks << 32
        if flags & 0x40000:
            if not ro_compat & 8:
                raise Ext4MountError(2)
            blocks *= block_size // 512
        kind = {0o100000: 1, 0o040000: 2, 0o120000: 7}.get(mode & 0o170000)
        if not kind or not nlink or expected_kind[ino] not in (0, kind):
            raise Ext4MountError(2)
        expected_kind[ino] = kind
        if int.from_bytes(raw[108:112], "little") or (size > capacity and not ((lazy_regular or sparse_regular) and kind == 1)
                and not (deferred_directories and kind == 2)
                and not (deferred_symlinks and kind == 7)):
            raise Ext4MountError(3)
        atime = ext4_inode_time(raw, 8, 0x8C)
        mtime = ext4_inode_time(raw, 16, 0x88)
        ctime = ext4_inode_time(raw, 12, 0x84)
        if (lazy_regular or sparse_regular) and kind == 1:
            result[ino] = Ext4Node(ino, parent, name, mode, uid | high_uid << 16,
                                   gid | high_gid << 16, nlink, blocks, None,
                                   atime, mtime, ctime, size, cookie)
            continue
        if deferred_symlinks and kind == 7:
            node = Ext4Node(ino, parent, name, mode, uid | high_uid << 16,
                            gid | high_gid << 16, nlink, blocks, None,
                            atime, mtime, ctime, size, cookie)
            status, _ = ext4_original_symlink_target(node, block_size=block_size,
                            inode_count=inode_count, read_inode=read_inode, read_block=read_block)
            if status:
                raise Ext4MountError(status)
            result[ino] = node
            continue
        count = (size + block_size - 1) // block_size
        if kind == 2 and (links[ino] != 1 or size % block_size or count < 1):
            raise Ext4MountError(5)
        if not (deferred_directories and kind == 2):
            used += count * block_size
        if used > capacity:
            raise Ext4MountError(3)
        if kind == 7 and (size == 0 or size >= 4096 or (not blocks and size > 60)):
            raise Ext4MountError(6)
        if kind == 7 and not blocks:
            data = raw[40:40 + size]
        elif kind == 1:
            try:
                data = ext4_read_file_range(raw, 0, size, block_size=block_size,
                                            read_block=lambda logical: read_block(ino, logical))
            except OSError as exc:
                raise Ext4MountError(4) from exc
            if len(data) != size:
                raise Ext4MountError(4)
        elif kind == 2 and deferred_directories:
            data = None
        elif kind == 2:
            data = ext4_materialize_directory(ino, size, size, block_size=block_size,
                                              inode_count=inode_count, has_filetype=has_filetype,
                                              read_inode=read_inode, read_block=read_block)
        else:
            body = bytearray()
            for index in range(count):
                try:
                    block = read_block(ino, index)
                except OSError as exc:
                    raise Ext4MountError(4) from exc
                if block is None or len(block) != block_size:
                    raise Ext4MountError(4)
                body.extend(block)
            data = bytes(body[:size])
        if kind == 7 and b"\x00" in data:
            raise Ext4MountError(6)
        result[ino] = Ext4Node(ino, parent, name, mode, uid | high_uid << 16,
                               gid | high_gid << 16, nlink, blocks, data, atime, mtime, ctime,
                               logical_size=size if data is None else None, entry_cookie=cookie)
        if kind != 2:
            continue
        rows = iter(mount_directory_records(result[ino], block_size=block_size,
                        inode_count=inode_count, has_filetype=has_filetype,
                        read_inode=read_inode, read_block=read_block))
        dot, dotdot = next(rows, None), next(rows, None)
        if (dot is None or dotdot is None
                or dot[1::2] != (ino, b".") or dotdot[1::2] != (parent, b"..")
                or dot[2] not in (0, 2) or dotdot[2] not in (0, 2)):
            raise Ext4MountError(5)
        if demand_metadata:
            # Validate every original block now; descendants are decoded and
            # verified on their own path walks without filling the row table.
            for _ in rows:
                pass
            continue
        for offset, number, dtype, child in rows:
            if number == 0:
                continue
            if child in (b".", b".."):
                raise Ext4MountError(5)
            if number in expected_kind:
                old = expected_kind[number]
                if 2 in (old, dtype) or (dtype and old and old != dtype):
                    raise Ext4MountError(5)
                expected_kind[number] = dtype or old
                links[number] += 1
                continue
            if sparse_regular:
                if dtype == 1:
                    continue
                if dtype == 0:
                    raise Ext4MountError(3)
            if len(queue) == EXT4_CACHE_MAX_NODES:
                raise Ext4MountError(3)
            queue.append((number, ino, child, offset + 1))
            expected_kind[number] = dtype
            links[number] = 1
    if sparse_regular and not demand_metadata:
        for node in result.values():
            if node.kind != 2:
                continue
            for _, number, dtype, _ in mount_directory_records(
                    node, block_size=block_size, inode_count=inode_count,
                    has_filetype=has_filetype, read_inode=read_inode, read_block=read_block):
                if not number:
                    continue
                if number not in result:
                    if dtype != 1:
                        raise Ext4MountError(5)
                elif dtype and dtype != result[number].kind:
                    raise Ext4MountError(5)
    # i_links_count is the global reference count for non-directories. The
    # bounded namespace may only have observed a subset of their parent dirs.
    for number, node in result.items():
        observed = links.get(number, 0)
        if node.kind == 2:
            if observed != 1:
                raise Ext4MountError(5)
            result[number] = replace(node, references=1)
        else:
            if not observed or observed > node.nlink:
                raise Ext4MountError(5)
            result[number] = replace(node, references=node.nlink)
    return result


def mount_directory_records(node, **kwargs):
    """Mount queue and sparse checks share bounded validated record scans."""
    try:
        yield from ext4_reference_records(node, **kwargs)
    except (ValueError, OSError) as exc:
        raise Ext4MountError(5) from exc


def ext4_canonical_entry(nodes, node):
    """Resolve a canonical cookie against the current RAM parent."""
    parent = nodes.get(node.parent)
    offset = node.entry_cookie - 1
    if (parent is None or parent.kind != 2 or parent.data is None
            or offset < 0 or offset & 3 or offset + 8 > len(parent.data)):
        return None
    ino, length, name_length, _ = struct.unpack_from("<IHBB", parent.data, offset)
    if (not ino or ino != node.inode or length < 8 or length & 3
            or offset + length > len(parent.data) or not 0 < name_length <= length - 8):
        return None
    return parent.data[offset + 8:offset + 8 + name_length]


def ext4_reference_records(node, *, block_size=4096, inode_count=0xFFFFFFFF,
                           has_filetype=True, read_inode=None, read_block=None):
    """Yield validated RAM or original records with absolute byte offsets."""
    length = node.logical_size if node.data is None else len(node.data)
    if block_size not in (1024, 2048, 4096) or not length or length % block_size:
        raise ValueError("invalid directory geometry")
    for logical in range(length // block_size):
        base = logical * block_size
        if node.data is not None:
            data = node.data[base:base + block_size]
        else:
            if read_inode is None or read_block is None:
                raise OSError("directory I/O unavailable")
            status, data = ext4_original_directory_block(
                node, logical, 0, block_size=block_size, inode_count=inode_count,
                has_filetype=has_filetype, read_inode=read_inode, read_block=read_block)
            if status:
                raise OSError("invalid original directory")
        for offset, ino, dtype, name in ext4_directory_records(
                data, block_size, block_size=block_size, inode_count=inode_count,
                has_filetype=has_filetype):
            yield base + offset, ino, dtype, name


def ext4_namespace_inode_referenced(nodes, number, **kwargs):
    try:
        for node in nodes.values():
            if node.kind == 2:
                # RAM-backed directories include uncommitted edits; unbacked
                # directories are streamed from disk. Errors are conservative.
                for _, ino, _, _ in ext4_reference_records(node, **kwargs):
                    if ino == number:
                        return True
    except (ValueError, OSError):
        return True
    read_inode = kwargs.get("read_inode")
    if read_inode is None:
        return False
    try:
        raw = read_inode(number)
        if raw is None or len(raw) < 128:
            return True
        return struct.unpack_from("<H", raw, 26)[0] != 0
    except (ValueError, OSError):
        return True


EXT4_PATH_MAX = 4096
EXT4_SYMLINK_MAX = 40
ENOENT, EIO, ENOTDIR, ENAMETOOLONG, ELOOP = 2, 5, 20, 36, 40


def ext4_namespace_lookup(
    nodes: dict[int, Ext4Node],
    start: int,
    path: bytes,
    *,
    follow: bool = False,
    block_size: int = 4096,
    search_permission: Callable[[Ext4Node], int] | None = None,
    disk_lookup: Callable[[Ext4Node, bytes], int] | None = None,
    discover: Callable[[int, int], Ext4Node | None] | None = None,
    mixed: bool = False,
    demand_directories: bool = False,
    symlink_target: Callable[[Ext4Node], bytes | None] | None = None,
) -> int:
    """Resolve path; optional search callback returns zero or negative errno."""
    if len(path) >= EXT4_PATH_MAX:
        return -ENAMETOOLONG
    if not path:
        return -ENOENT
    if nodes[start].kind != 2:
        return -ENOTDIR

    def child(directory: int, name: bytes) -> int | None:
        node = nodes[directory]
        for _, number, _, entry in ext4_directory_records(
                node.data, len(node.data), block_size=block_size):
            if number and entry == name:
                return number
        return None

    current = start
    links = 0
    while True:
        if path.startswith(b"/"):
            current = 2
        parts = path.split(b"/")
        index = 0
        restart = False
        while index < len(parts):
            name = parts[index]
            index += 1
            if not name:
                continue
            if search_permission is not None:
                denied = search_permission(nodes[current])
                if denied:
                    return denied
            if name == b".":
                continue
            if len(name) > 255:
                return -ENAMETOOLONG
            if name == b"..":
                current = nodes[current].parent
                continue
            directory = nodes[current]
            if disk_lookup is not None and (not mixed or directory.data is None):
                number = disk_lookup(directory, name)
                if number < 0:
                    return -5
            elif directory.data is None:
                return -5
            else:
                number = child(current, name)
            if not number:
                return -ENOENT
            if number not in nodes:
                if discover is None:
                    return -5
                new_node = discover(current, number)
                if new_node is None:
                    return -5
                nodes[number] = new_node
            if demand_directories and nodes[number].kind == 2 and nodes[number].parent != current:
                return -EIO
            rest = b"/".join(parts[index:])
            final = not rest.strip(b"/")
            trailing = index < len(parts)
            node = nodes[number]
            if node.kind == 7 and (not final or trailing or follow):
                links += 1
                if links > EXT4_SYMLINK_MAX:
                    return -ELOOP
                suffix = b"/" + rest if index < len(parts) else b""
                target = node.data
                if target is None and symlink_target is not None:
                    target = symlink_target(node)
                if target is None:
                    return -EIO
                if len(target) + len(suffix) >= EXT4_PATH_MAX:
                    return -ENAMETOOLONG
                path = target + suffix
                restart = True
                break
            if final:
                if trailing and node.kind != 2:
                    return -ENOTDIR
                return number
            if node.kind != 2:
                return -ENOTDIR
            current = number
        if not restart:
            return current


class Ext4InodeReader:
    """Demand inode reads with a single cached primary descriptor block."""

    def __init__(self, *, blocks, gdt_start, inode_count, inodes_per_group,
                 block_size, inode_size, desc_size, read_block):
        self.blocks = blocks
        self.gdt_start = gdt_start
        self.inode_count = inode_count
        self.inodes_per_group = inodes_per_group
        self.block_size = block_size
        self.inode_size = inode_size
        self.desc_size = desc_size
        self.read_block = read_block
        self.cached_gdt = 0
        self.descriptor = b""
        self.disk_block = self.inode_offset = 0

    def read(self, inode):
        self.disk_block = self.inode_offset = 0
        b, i, d, g = (self.block_size, self.inode_size, self.desc_size,
                      self.inodes_per_group)
        if (not 1 <= inode <= self.inode_count or b not in (1024, 2048, 4096)
                or i < 128 or b % i or not b // i <= g <= b * 8
                or not (d == 32 or 64 <= d <= 1024) or b % d
                or not self.gdt_start):
            return None
        group, index = divmod(inode - 1, g)
        block, offset = divmod(group * d, b)
        block += self.gdt_start
        if block >= self.blocks:
            return None
        try:
            if block != self.cached_gdt:
                self.cached_gdt = 0
                data = self.read_block(block)
                if len(data) != b:
                    return None
                self.descriptor = data
                self.cached_gdt = block
            table = struct.unpack_from("<I", self.descriptor, offset + 8)[0]
            if d >= 64:
                table |= struct.unpack_from("<I", self.descriptor, offset + 40)[0] << 32
            if not table:
                return None
            relative, offset = divmod(index * i, b)
            block = table + relative
            if block >= self.blocks:
                return None
            data = self.read_block(block)
            if len(data) != b:
                return None
        except (OSError, KeyError):
            return None
        self.disk_block, self.inode_offset = block, offset
        return data[offset:offset + i]


def ext4_stream_directory_lookup(raw, name, *, block_size, inode_count,
                                 has_filetype, read_block):
    """Scan one block at a time; return first inode, miss, or -1/-2/-3."""
    mode, = struct.unpack_from("<H", raw)
    size, = struct.unpack_from("<I", raw, 4)
    high, = struct.unpack_from("<I", raw, 108)
    if (not 1 <= len(name) <= 255 or mode & 0xF000 != 0x4000
            or block_size not in (1024, 2048, 4096)
            or has_filetype not in (0, 1) or high or not size
            or size % block_size):
        return -1
    found = 0
    for logical in range(size // block_size):
        try:
            block = read_block(logical)
        except OSError:
            return -2
        if block is None:
            return -1
        if len(block) != block_size:
            return -2
        try:
            rows = ext4_directory_records(block, block_size,
                                          block_size=block_size,
                                          inode_count=inode_count,
                                          has_filetype=bool(has_filetype))
        except ValueError:
            return -3
        for _, inode, _, entry in rows:
            if inode and entry == name and not found:
                found = inode
    return found


class Ext4ReadCache:
    """Four clean physical-block slots, invalidated before device writes."""

    def __init__(self, block_size, read_block):
        if block_size not in (1024, 2048, 4096):
            raise ValueError("unsupported block size")
        self.block_size = block_size
        self.read_block = read_block
        self.invalidate()

    def invalidate(self):
        self.tags = [0] * 4
        self.data = [None] * 4

    def read(self, block):
        if not 0 < block < 1 << 64:
            return None
        index = block & 3
        if self.tags[index] == block:
            return self.data[index]
        self.tags[index] = 0
        try:
            data = self.read_block(block)
        except (OSError, KeyError):
            return None
        if len(data) != self.block_size:
            return None
        self.data[index] = bytes(data)
        self.tags[index] = block
        return self.data[index]


def ext4_read_uses_disk(dirty_state, writeback_failed):
    """Never bypass unsynchronized snapshot data or uncertain writeback."""
    return not (dirty_state or writeback_failed)


def ext4_directory_uses_disk(node, dirty_state, writeback_failed):
    """Unbacked originals always stream; backed rows follow snapshot policy."""
    return (node is not None and node.kind == 2 and
            (node.data is None or ext4_read_uses_disk(dirty_state, writeback_failed)))


def ext4_read_original_range(inode, kind, row_size, offset, count, *,
                             inode_count, block_size, read_inode, read_block):
    """Resolve and check the original inode before reading clean data."""
    if kind != 1 or not 1 <= inode <= inode_count:
        raise OSError("invalid row")
    raw = read_inode(inode)
    if (raw is None or len(raw) < 128
            or struct.unpack_from("<H", raw)[0] & 0xF000 != 0x8000
            or struct.unpack_from("<I", raw, 108)[0]
            or struct.unpack_from("<I", raw, 4)[0] != row_size):
        raise OSError("disk inode disagrees with row")
    return ext4_read_file_range(raw, offset, count, block_size=block_size,
                                read_block=read_block)


def ext4_materialize_original(inode, kind, row_size, capacity, *,
                              inode_count, block_size, read_inode, read_block):
    """Fill a private reservation; callers publish only on complete success."""
    if block_size not in (1024, 2048, 4096):
        raise OSError("invalid geometry")
    rounded = (row_size + block_size - 1) // block_size * block_size
    if capacity < rounded:
        raise OSError("reservation too small")
    data = ext4_read_original_range(inode, kind, row_size, 0, row_size,
                                    inode_count=inode_count, block_size=block_size,
                                    read_inode=read_inode, read_block=read_block)
    if len(data) != row_size:
        raise OSError("incomplete materialization")
    return data + bytes(capacity - row_size)


def ext4_materialize_directory(inode, row_size, capacity, *, block_size,
                               inode_count, has_filetype, read_inode, read_block):
    """Fill a private reservation, checking all original directory records."""
    if block_size not in (1024, 2048, 4096) or row_size <= 0 or row_size % block_size:
        raise Ext4MountError(5)
    if capacity < row_size:
        raise Ext4MountError(3)
    raw = read_inode(inode) if 1 <= inode <= inode_count else None
    if (raw is None or len(raw) < 128
            or struct.unpack_from("<H", raw)[0] & 0xF000 != 0x4000
            or struct.unpack_from("<I", raw, 108)[0]
            or struct.unpack_from("<I", raw, 4)[0] != row_size):
        raise Ext4MountError(2)
    body = bytearray()
    for logical in range(row_size // block_size):
        try:
            block = read_block(inode, logical)
        except OSError as exc:
            raise Ext4MountError(4) from exc
        if block is None or len(block) != block_size:
            raise Ext4MountError(4)
        body.extend(block)
    try:
        ext4_directory_records(bytes(body), row_size, block_size=block_size,
                               inode_count=inode_count, has_filetype=has_filetype)
    except ValueError as exc:
        raise Ext4MountError(5) from exc
    return bytes(body) + bytes(capacity - row_size)


def ext4_materialize_snapshot_row(inode, kind, row_size, capacity, *,
                                  block_size, inode_count, has_filetype,
                                  read_inode, read_block):
    """Unified mutation fill; return (Linux result, private reservation bytes)."""
    try:
        if kind == 1:
            data = ext4_materialize_original(
                inode, kind, row_size, capacity, block_size=block_size,
                inode_count=inode_count, read_inode=read_inode,
                read_block=lambda logical: read_block(inode, logical))
        elif kind == 2:
            data = ext4_materialize_directory(
                inode, row_size, capacity, block_size=block_size,
                inode_count=inode_count, has_filetype=has_filetype,
                read_inode=read_inode, read_block=read_block)
        else:
            return -5, None
        return 0, data
    except Ext4MountError as exc:
        return (-28 if exc.status == 3 else -5), None
    except OSError:
        return -5, None


def ext4_original_directory_lookup(node, name, *, block_size, inode_count,
                                   has_filetype, read_inode, read_block):
    """Resolve an original directory row through streamed disk records."""
    if node.kind != 2 or not 1 <= node.inode <= inode_count:
        return -5
    size = node.logical_size if node.data is None else len(node.data)
    raw = read_inode(node.inode)
    if (raw is None or len(raw) < 128 or struct.unpack_from("<I", raw, 108)[0]
            or struct.unpack_from("<I", raw, 4)[0] != size):
        return -5
    return ext4_stream_directory_lookup(
        raw, name, block_size=block_size, inode_count=inode_count,
        has_filetype=has_filetype, read_block=lambda logical: read_block(node.inode, logical))


def ext4_discover_regular_row(nodes, parent, number, *, read_inode,
                              block_size=4096, inode_count=0xFFFFFFFF,
                              ro_compat=0, has_filetype=True, read_block=None):
    """Find all RAM or original directory references and decode an absent regular inode."""
    return _ext4_discover_row(nodes, parent, number, 1, read_inode=read_inode,
                              block_size=block_size, inode_count=inode_count,
                              ro_compat=ro_compat, has_filetype=has_filetype,
                              read_block=read_block)


def ext4_discover_directory_row(nodes, parent, number, **kwargs):
    """Validate and decode a directory without reserving backing or queuing children."""
    return _ext4_discover_row(nodes, parent, number, 2, **kwargs)


def ext4_discover_symlink_row(nodes, parent, number, **kwargs):
    """Validate and discover a symlink without reserving its target."""
    return _ext4_discover_row(nodes, parent, number, 7, **kwargs)


def _ext4_discover_row(nodes, parent, number, kind, *, read_inode,
                       block_size=4096, inode_count=0xFFFFFFFF, ro_compat=0,
                       has_filetype=True, read_block=None):
    if number in nodes:
        return nodes[number]
    if (len(nodes) >= EXT4_CACHE_MAX_NODES or not 1 <= number <= inode_count
            or parent not in nodes or nodes[parent].kind != 2):
        return None
    canonical = None
    in_parent = False
    references = 0
    try:
        for node in nodes.values():
            if node.kind != 2:
                continue
            for offset, ino, dtype, name in ext4_reference_records(
                    node, block_size=block_size, has_filetype=has_filetype,
                    inode_count=inode_count, read_inode=read_inode, read_block=read_block):
                if ino != number:
                    continue
                if kind == 2 and name in (b".", b".."):
                    continue
                if dtype not in (0, kind):
                    return None
                references += 1
                if canonical is None:
                    canonical = node.inode, name, offset + 1
                in_parent |= node.inode == parent
        if not in_parent or (kind == 2 and references != 1):
            return None
        raw = read_inode(number)
        if raw is None or len(raw) < 128:
            return None
        mode, uid, size = struct.unpack_from("<HHI", raw)
        gid, nlink, blocks, flags = struct.unpack_from("<HHII", raw, 24)
        high_blocks, _, high_uid, high_gid = struct.unpack_from("<HHHH", raw, 116)
        expected_mode = {1: 0o100000, 2: 0o040000, 7: 0o120000}[kind]
        if mode & 0o170000 != expected_mode or not nlink or struct.unpack_from("<I", raw, 108)[0]:
            return None
        blocks |= high_blocks << 32
        if flags & 0x40000:
            if not ro_compat & 8:
                return None
            blocks *= block_size // 512
        atime = ext4_inode_time(raw, 8, 0x8C)
        mtime = ext4_inode_time(raw, 16, 0x88)
        ctime = ext4_inode_time(raw, 12, 0x84)
        if kind == 2 and references != 1:
            return None
        if kind != 2 and references > nlink:
            return None
        result = Ext4Node(number, canonical[0], canonical[1], mode,
                          uid | high_uid << 16, gid | high_gid << 16, nlink,
                          blocks, None, atime, mtime, ctime, size, canonical[2],
                          references=1 if kind == 2 else nlink)
        if kind == 2:
            rows = iter(ext4_reference_records(result, block_size=block_size,
                        inode_count=inode_count, has_filetype=has_filetype,
                        read_inode=read_inode, read_block=read_block))
            dot, dotdot = next(rows, None), next(rows, None)
            if (dot is None or dotdot is None or dot[1::2] != (number, b".")
                    or dotdot[1::2] != (parent, b"..")
                    or dot[2] not in (0, 2) or dotdot[2] not in (0, 2)):
                return None
            for _, ino, _, name in rows:
                if ino and (ino == number or name in (b".", b"..")):
                    return None
        if kind == 7:
            status, _ = ext4_original_symlink_target(result, block_size=block_size,
                            inode_count=inode_count, read_inode=read_inode, read_block=read_block)
            if status:
                return None
        return result
    except (ValueError, OSError):
        return None


def ext4_reclaim_metadata_rows(nodes, protected, desired=2, *, capacity=EXT4_CACHE_MAX_NODES):
    """Reclaim clean unbacked rows while retaining every live parent pointer."""
    protected = set(protected)
    free = capacity - len(nodes)
    if free < 0:
        return 0
    for number, node in list(nodes.items()):
        if free >= desired:
            break
        if (number >= 11 and number not in protected and node.kind in (1, 7)
                and node.data is None and node.references == node.nlink):
            del nodes[number]
            free += 1
    changed = True
    while free < desired and changed:
        changed = False
        for number, node in reversed(list(nodes.items())):
            if free >= desired:
                break
            if (number < 11 or number in protected or node.kind != 2
                    or node.data is not None or node.parent == number
                    or node.parent not in nodes):
                continue
            expected = 1 if node.nlink else 0
            if node.references != expected:
                continue
            if any(child.inode != number and child.parent == number
                   for child in nodes.values()):
                continue
            del nodes[number]
            free += 1
            changed = True
    return capacity - len(nodes)


def ext4_reclaim_regular_rows(nodes, protected, desired=2, *, capacity=EXT4_CACHE_MAX_NODES):
    """Compatibility alias for the expanded metadata-row reclaimer."""
    return ext4_reclaim_metadata_rows(nodes, protected, desired, capacity=capacity)


def ext4_symlink_metadata_target_valid(node, original):
    """Writeback preflight: unchanged valid original target, backed or not."""
    if node is None or node.kind != 7 or original is None:
        return False
    size = node.logical_size if node.data is None else len(node.data)
    return (0 < size < 4096 and len(original) == size and b"\x00" not in original
            and (node.data is None or node.data == original))


def ext4_original_symlink_target(node, *, block_size, inode_count, read_inode, read_block):
    """Read an original target without publishing a backing pointer."""
    size = node.logical_size if node.data is None else len(node.data)
    if (node.kind != 7 or block_size not in (1024, 2048, 4096)
            or not 1 <= node.inode <= inode_count or not 0 < size < 4096):
        return 6, None
    try:
        raw = read_inode(node.inode)
        if raw is None:
            return 4, None
        if len(raw) < 128 or (int.from_bytes(raw[:2], "little") & 0o170000) != 0o120000:
            return 6, None
        if int.from_bytes(raw[108:112], "little") or int.from_bytes(raw[4:8], "little") != size:
            return 6, None
        blocks = int.from_bytes(raw[28:32], "little") | int.from_bytes(raw[116:118], "little") << 32
        if not blocks:
            if size > 60:
                return 6, None
            target = raw[40:40 + size]
        else:
            data = bytearray()
            for logical in range((size + block_size - 1) // block_size):
                block = read_block(node.inode, logical)
                if block is None or len(block) != block_size:
                    return 4, None
                data.extend(block)
            target = bytes(data[:size])
        return (6, None) if b"\x00" in target else (0, target)
    except OSError:
        return 4, None


def ext4_original_directory_block(node, logical, cookie, *, block_size,
                                  inode_count, has_filetype, read_inode, read_block):
    """Validate an original directory block and a block-relative cookie."""
    size = node.logical_size if node.data is None else len(node.data)
    if (node.kind != 2 or block_size not in (1024, 2048, 4096)
            or not size or size % block_size
            or not 0 <= logical < size // block_size
            or not 1 <= node.inode <= inode_count):
        return 1, None
    try:
        raw = read_inode(node.inode)
        if (raw is None or len(raw) < 128
                or struct.unpack_from("<H", raw)[0] & 0xF000 != 0x4000
                or struct.unpack_from("<I", raw, 108)[0]
                or struct.unpack_from("<I", raw, 4)[0] != size):
            return 1, None
        data = read_block(node.inode, logical)
        if data is None or len(data) != block_size:
            return 1, None
        records = ext4_directory_records(data, block_size, block_size=block_size,
                                        inode_count=inode_count, has_filetype=bool(has_filetype))
        return (0 if cookie in {r[0] for r in records} | {block_size} else 2), data
    except (OSError, ValueError):
        return 1, None


def ext4_original_canonical_entry(nodes, node, **kwargs):
    """Read only the block containing a canonical parent-relative cookie."""
    parent = nodes.get(node.parent)
    offset = node.entry_cookie - 1
    size = kwargs["block_size"]
    if parent is None or parent.kind != 2 or size not in (1024, 2048, 4096):
        return None
    length = parent.logical_size if parent.data is None else len(parent.data)
    if not length or not 0 <= offset < length or offset & 3:
        return None
    logical, local = divmod(offset, size)
    status, data = ext4_original_directory_block(parent, logical, local, **kwargs)
    if status:
        return None
    ino, _, name_length, _ = struct.unpack_from("<IHBB", data, local)
    if not ino or ino != node.inode:
        return None
    return data[local + 8:local + 8 + name_length]


def ext4_original_directory_validate(node, cookie, **kwargs):
    """Validate every block and an absolute cookie, prioritizing corruption."""
    size = kwargs["block_size"]
    length = node.logical_size if node.data is None else len(node.data)
    if size not in (1024, 2048, 4096) or not length or length % size:
        return 1
    result = 0 if cookie == length else 2
    for logical in range(length // size):
        local = cookie - logical * size
        in_block = 0 <= local < size
        status, _ = ext4_original_directory_block(
            node, logical, local if in_block else 0, **kwargs)
        if status == 1:
            return 1
        if in_block:
            result = status
    return result
