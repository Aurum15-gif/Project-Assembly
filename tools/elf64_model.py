"""Reference model for bounded ELF64 ET_EXEC and PIE ET_DYN load planning."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
import struct

from ext4_model import EXT4_CACHE_BYTES, EXT4_CACHE_MAX_NODES, Ext4Node, ext4_directory_records, ext4_namespace_lookup

ELF64_EHDR_SIZE = 64
ELF64_PHDR_SIZE = 56
ELF64_MAX_PHDRS = 32
ELF64_MAX_LOAD_SEGMENTS = 16
ELF64_ET_EXEC = 2
ELF64_ET_DYN = 3
ELF64_DYN_LOAD_BASE = 0x0000000040000000
ELF64_INTERP_LOAD_BASE = 0x0000001000000000
ELF64_DYN_MAX_ALIGNMENT = 0x40000000
ELF64_MAX_INTERPRETER_BYTES = 4096
ELF64_EM_X86_64 = 62
ELF64_EV_CURRENT = 1
ELF64_OSABI_SYSV = 0
ELF64_OSABI_GNU = 3  # M471: static glibc marks IFUNC users as GNU
ELF64_PT_LOAD = 1
ELF64_PT_DYNAMIC = 2
ELF64_PT_INTERP = 3
ELF64_PT_TLS = 7
ELF64_DT_NULL = 0
ELF64_DT_PLTRELSZ = 2
ELF64_DT_RELA = 7
ELF64_DT_RELASZ = 8
ELF64_DT_RELAENT = 9
ELF64_DT_REL = 17
ELF64_DT_RELSZ = 18
ELF64_DT_RELENT = 19
ELF64_DT_PLTREL = 20
ELF64_DT_TEXTREL = 22
ELF64_DT_JMPREL = 23
ELF64_DT_RELRSZ = 35
ELF64_DT_RELR = 36
ELF64_DT_RELRENT = 37
ELF64_DT_RELACOUNT = 0x6FFFFFF9
ELF64_R_X86_64_RELATIVE = 8
ELF64_RELA_ENTRY_SIZE = 24
ELF64_MAX_RELATIVE_RELOCATIONS = 4096
ELF64_MAX_DYNAMIC_ENTRIES = 256
ELF64_PF_X = 1
ELF64_PF_W = 2
ELF64_PF_R = 4
ELF64_USER_MIN_ADDRESS = 0x0000000000010000
ELF64_USER_ADDRESS_LIMIT = 0x0000800000000000
ELF64_PAGE_SIZE = 4096
ELF64_MAX_USER_PAGES = 65536
ELF64_BOOTSTRAP_STACK_BASE = 0x70000000
ELF64_BOOTSTRAP_STACK_PAGE_COUNT = 4
ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX = 2
ELF64_BOOTSTRAP_STACK_TOP = ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE
ELF64_BOOTSTRAP_STACK_FRAME_BYTES = 80
ELF64_BOOTSTRAP_STACK_FRAME_OFFSET = ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE - 96
ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET = ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE - 16
ELF64_AT_NULL = 0
ELF64_AT_PAGESZ = 6
ELF64_AT_ENTRY = 9
ELF64_BOOTSTRAP_ARGV0 = b"hello\x00"
ELF64_BOOTSTRAP_TEST_ENTRY_VA = 0x400000
ELF64_BOOTSTRAP_TEST_WRITE_SYSCALL = 1
ELF64_BOOTSTRAP_TEST_WRITE_RETURN_RIP = ELF64_BOOTSTRAP_TEST_ENTRY_VA + 0x16
ELF64_BOOTSTRAP_TEST_STDOUT_FD = 1
ELF64_BOOTSTRAP_TEST_HELLO_VA = ELF64_BOOTSTRAP_TEST_ENTRY_VA + 0x800
ELF64_BOOTSTRAP_TEST_HELLO_OUTPUT = b"hello\r\n"
ELF64_BOOTSTRAP_TEST_HELLO_BUFFER = ELF64_BOOTSTRAP_TEST_HELLO_OUTPUT + b"\x00"
ELF64_BOOTSTRAP_TEST_HELLO_LENGTH = len(ELF64_BOOTSTRAP_TEST_HELLO_OUTPUT)
ELF64_BOOTSTRAP_TEST_EXIT_SYSCALL = 60
ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP = ELF64_BOOTSTRAP_TEST_ENTRY_VA + 0x5B5
ELF64_BOOTSTRAP_TEST_EXIT_CODE = 42
ELF64_BOOTSTRAP_TEST_HELLO_FILE_BYTES = 8
ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA = b"Overwritten in place by the Project Assembly OS.\n"
ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH = len(ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA)
ELF64_BOOTSTRAP_TEST_FILE_MARKER = b"Project Assembly: CPL3 ext4 open/read verified /hello.txt\r\n"
ELF64_BOOTSTRAP_TEST_FILE_VA = ELF64_BOOTSTRAP_TEST_HELLO_VA + ELF64_BOOTSTRAP_TEST_HELLO_FILE_BYTES + 11
ELF64_BOOTSTRAP_TEST_FILE_MARKER_VA = ELF64_BOOTSTRAP_TEST_FILE_VA + ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH
ELF64_BOOTSTRAP_TEST_FILE_MARKER_LENGTH = len(ELF64_BOOTSTRAP_TEST_FILE_MARKER)
ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE = 0x800 + ELF64_BOOTSTRAP_TEST_HELLO_FILE_BYTES + 11 + ELF64_BOOTSTRAP_TEST_EXT4_FILE_LENGTH + ELF64_BOOTSTRAP_TEST_FILE_MARKER_LENGTH + 0x780

ELF64_PAGE_PLAN_FLAG_VALID = 1
ELF64_PAGE_MAP_USER = 1 << 0
ELF64_PAGE_MAP_WRITE = 1 << 1
ELF64_PAGE_MAP_NX = 1 << 2
ELF64_PAGE_MAP_PWT = 1 << 3
ELF64_PAGE_MAP_PCD = 1 << 4

ELF64_STATUS_INVALID = 1
ELF64_STATUS_BOUNDS = 2
ELF64_STATUS_UNSUPPORTED = 3
ELF64_STATUS_CAPACITY = 4


class ElfPlanError(ValueError):
    """ELF validation error carrying the same bounded status as the kernel."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class LoadSegment:
    file_offset: int
    virtual_address: int
    file_size: int
    memory_size: int
    flags: int
    alignment: int


@dataclass(frozen=True)
class LoadPlan:
    image_size: int
    entry_point: int
    segments: tuple[LoadSegment, ...]
    image_type: int = ELF64_ET_EXEC
    load_bias: int = 0
    interpreter_offset: int | None = None
    interpreter_size: int = 0
    interpreter_path: bytes | None = None
    dynamic_offset: int | None = None
    dynamic_size: int = 0
    dynamic_virtual_address: int | None = None


@dataclass(frozen=True)
class PageSegment:
    virtual_page_base: int
    page_count: int
    file_offset: int
    file_size: int
    virtual_address: int
    memory_size: int
    first_page_offset: int
    map_flags: int
    source_index: int = 0


@dataclass(frozen=True)
class PagePlan:
    image_size: int
    entry_point: int
    total_page_count: int
    segments: tuple[PageSegment, ...]


@dataclass(frozen=True)
class InitialStack:
    rsp: int
    argv0: int
    argc: int
    entry_point: int
    auxv: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class RetainedProcessRoot:
    """Registered inactive process image; it is deliberately not switch-ready."""
    root_physical: int
    root_set_generation: int
    entry_point: int
    initial_rsp: int
    stack_base: int
    stack_top: int
    mapped_pages: tuple["MappedPage", ...]
    kernel_root_physical: int | None = None
    kernel_mappings: tuple["MappedPage", ...] = ()
    direct_map_verified: bool = False
    boot_map_verified: bool = False
    cr3_switched: bool = False
    activation_ready: bool = False


@dataclass(frozen=True)
class MappedPage:
    virtual_address: int
    physical_address: int
    map_flags: int


def build_load_plan(image: bytes | bytearray | memoryview) -> LoadPlan:
    """Validate static ET_EXEC or bounded interpreter-based PIE ET_DYN images."""
    data = memoryview(image)
    if len(data) < ELF64_EHDR_SIZE:
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "truncated ELF64 header")
    if bytes(data[:4]) != b"\x7fELF":
        raise ElfPlanError(ELF64_STATUS_INVALID, "bad ELF magic")
    if (
        bytes(data[4:7]) != bytes((2, 1, 1))
        or data[7] not in (ELF64_OSABI_SYSV, ELF64_OSABI_GNU)
        or data[8] != 0
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "unsupported ELF identity")

    (
        e_type, e_machine, e_version, e_entry, e_phoff, _e_shoff, e_flags,
        e_ehsize, e_phentsize, e_phnum, _e_shentsize, _e_shnum, _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    if e_type not in (ELF64_ET_EXEC, ELF64_ET_DYN) or e_machine != ELF64_EM_X86_64:
        raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "only x86-64 ET_EXEC and interpreter-based ET_DYN are supported")
    if e_version != ELF64_EV_CURRENT or e_flags != 0 or e_ehsize != ELF64_EHDR_SIZE:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 header fields")
    if e_phentsize != ELF64_PHDR_SIZE or e_phoff < ELF64_EHDR_SIZE or e_phnum == 0:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid program-header table")
    if e_phnum > ELF64_MAX_PHDRS:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "too many program headers")
    ph_end = e_phoff + e_phnum * ELF64_PHDR_SIZE
    if ph_end > len(data) or ph_end < e_phoff:
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "program-header table exceeds image")

    headers = [
        struct.unpack_from("<IIQQQQQQ", data, e_phoff + index * ELF64_PHDR_SIZE)
        for index in range(e_phnum)
    ]
    load_bias = 0
    if e_type == ELF64_ET_DYN:
        load_headers = [header for header in headers if header[0] == ELF64_PT_LOAD]
        if not load_headers:
            raise ElfPlanError(ELF64_STATUS_INVALID, "ET_DYN image has no PT_LOAD segments")
        min_page = min(header[3] & ~(ELF64_PAGE_SIZE - 1) for header in load_headers)
        max_alignment = ELF64_PAGE_SIZE
        for (_kind, _flags, _offset, vaddr, _paddr, _filesz, _memsz, align) in load_headers:
            if align > 1 and (align & (align - 1)):
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD alignment is not a power of two")
            effective_align = max(ELF64_PAGE_SIZE, align)
            if effective_align > ELF64_DYN_MAX_ALIGNMENT:
                raise ElfPlanError(ELF64_STATUS_CAPACITY, "ET_DYN alignment exceeds the bounded load arena")
            max_alignment = max(max_alignment, effective_align)
        if min_page & (max_alignment - 1):
            raise ElfPlanError(ELF64_STATUS_INVALID, "ET_DYN lowest load page is not aligned to the maximum segment alignment")
        image_base = (ELF64_DYN_LOAD_BASE + max_alignment - 1) & ~(max_alignment - 1)
        load_bias = image_base - min_page
        if load_bias < 0 or load_bias & (max_alignment - 1):
            raise ElfPlanError(ELF64_STATUS_INVALID, "ET_DYN load bias is not suitably aligned")
    elif not (ELF64_USER_MIN_ADDRESS <= e_entry < ELF64_USER_ADDRESS_LIMIT):
        raise ElfPlanError(ELF64_STATUS_INVALID, "entry point is outside user address space")

    entry_point = e_entry + load_bias
    if entry_point < e_entry or not (ELF64_USER_MIN_ADDRESS <= entry_point < ELF64_USER_ADDRESS_LIMIT):
        raise ElfPlanError(ELF64_STATUS_INVALID, "rebased entry point is outside user address space")

    segments: list[LoadSegment] = []
    entry_is_executable = False
    interpreter_offset: int | None = None
    interpreter_size = 0
    interpreter_path: bytes | None = None
    dynamic_offset: int | None = None
    dynamic_size = 0
    dynamic_virtual_address: int | None = None

    for (p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align) in headers:
        if p_type in (ELF64_PT_DYNAMIC, ELF64_PT_INTERP):
            if e_type != ELF64_ET_DYN:
                raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "dynamic and interpreter segments are unsupported for ET_EXEC")
            file_end = p_offset + p_filesz
            if p_offset > len(data) or file_end > len(data) or file_end < p_offset:
                raise ElfPlanError(ELF64_STATUS_BOUNDS, "dynamic program-header file bytes exceed image")
            if p_type == ELF64_PT_INTERP:
                if interpreter_offset is not None:
                    raise ElfPlanError(ELF64_STATUS_INVALID, "duplicate PT_INTERP")
                if p_filesz < 2 or p_filesz > ELF64_MAX_INTERPRETER_BYTES or p_memsz != p_filesz:
                    raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_INTERP extent")
                raw_path = bytes(data[p_offset:file_end])
                if raw_path[-1] != 0 or b"\x00" in raw_path[:-1] or not raw_path.startswith(b"/"):
                    raise ElfPlanError(ELF64_STATUS_INVALID, "PT_INTERP must be one absolute NUL-terminated path")
                path_parts = raw_path[:-1].split(b"/")
                if any(part in (b".", b"..") for part in path_parts):
                    raise ElfPlanError(ELF64_STATUS_INVALID, "PT_INTERP contains dot path components")
                interpreter_offset = p_offset
                interpreter_size = p_filesz
                interpreter_path = raw_path[:-1]
            else:
                if dynamic_offset is not None:
                    raise ElfPlanError(ELF64_STATUS_INVALID, "duplicate PT_DYNAMIC")
                if p_filesz == 0 or p_filesz != p_memsz or (p_filesz % 16) != 0:
                    raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_DYNAMIC extent")
                dynamic_vaddr = p_vaddr + load_bias
                if dynamic_vaddr < p_vaddr or dynamic_vaddr + p_memsz > ELF64_USER_ADDRESS_LIMIT:
                    raise ElfPlanError(ELF64_STATUS_INVALID, "PT_DYNAMIC address is outside user range")
                dynamic_offset = p_offset
                dynamic_size = p_filesz
                dynamic_virtual_address = dynamic_vaddr
            continue
        if p_type != ELF64_PT_LOAD:
            continue
        if len(segments) >= ELF64_MAX_LOAD_SEGMENTS:
            raise ElfPlanError(ELF64_STATUS_CAPACITY, "too many loadable segments")
        if p_flags & ~0x7 or not (p_flags & ELF64_PF_R):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_LOAD permissions")
        if (p_flags & (ELF64_PF_W | ELF64_PF_X)) == (ELF64_PF_W | ELF64_PF_X):
            raise ElfPlanError(ELF64_STATUS_INVALID, "writable-executable segment is forbidden")
        if p_memsz == 0 or p_filesz > p_memsz:
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_LOAD memory size")
        file_end = p_offset + p_filesz
        if p_offset > len(data) or file_end > len(data) or file_end < p_offset:
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "PT_LOAD file bytes exceed image")
        memory_address = p_vaddr + load_bias
        memory_end = memory_address + p_memsz
        if (
            memory_address < p_vaddr
            or memory_address < ELF64_USER_MIN_ADDRESS
            or memory_address >= ELF64_USER_ADDRESS_LIMIT
            or memory_end <= memory_address
            or memory_end > ELF64_USER_ADDRESS_LIMIT
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD memory range is not a user range")
        if p_align > 1:
            if p_align & (p_align - 1):
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD alignment is not a power of two")
            if (p_offset & (p_align - 1)) != (p_vaddr & (p_align - 1)):
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD offset and VA are incongruent")
        if e_type == ELF64_ET_DYN and (p_offset & (ELF64_PAGE_SIZE - 1)) != (p_vaddr & (ELF64_PAGE_SIZE - 1)):
            raise ElfPlanError(ELF64_STATUS_INVALID, "ET_DYN PT_LOAD offset and VA are not page-congruent")
        for prior in segments:
            prior_end = prior.virtual_address + prior.memory_size
            if memory_address < prior_end and prior.virtual_address < memory_end:
                raise ElfPlanError(ELF64_STATUS_INVALID, "overlapping PT_LOAD memory ranges")
        if (p_flags & ELF64_PF_X) and memory_address <= entry_point < memory_end:
            entry_is_executable = True
        segments.append(LoadSegment(p_offset, memory_address, p_filesz, p_memsz, p_flags, p_align))

    if not segments:
        raise ElfPlanError(ELF64_STATUS_INVALID, "no PT_LOAD segments")
    if not entry_is_executable:
        raise ElfPlanError(ELF64_STATUS_INVALID, "entry point is not in an executable PT_LOAD segment")

    if e_type == ELF64_ET_DYN:
        if dynamic_offset is None or dynamic_virtual_address is None:
            raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "ET_DYN images require one PT_DYNAMIC")
        if interpreter_offset is not None:
            interpreter_mapped = any(
                interpreter_offset >= segment.file_offset
                and interpreter_offset + interpreter_size <= segment.file_offset + segment.file_size
                for segment in segments
            )
            if not interpreter_mapped:
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_INTERP bytes are not covered by a file-backed PT_LOAD")
        dynamic_mapped = any(
            dynamic_virtual_address >= segment.virtual_address
            and dynamic_virtual_address + dynamic_size <= segment.virtual_address + segment.memory_size
            and dynamic_offset >= segment.file_offset
            and dynamic_offset + dynamic_size <= segment.file_offset + segment.file_size
            and dynamic_virtual_address - segment.virtual_address == dynamic_offset - segment.file_offset
            for segment in segments
        )
        if not dynamic_mapped:
            raise ElfPlanError(ELF64_STATUS_INVALID, "PT_DYNAMIC is not covered by its matching PT_LOAD bytes")

    return LoadPlan(
        len(data), entry_point, tuple(segments), e_type, load_bias,
        interpreter_offset, interpreter_size, interpreter_path,
        dynamic_offset, dynamic_size, dynamic_virtual_address,
    )

def validate_interpreter_pair(main_plan: LoadPlan, interpreter_image: bytes | bytearray | memoryview) -> LoadPlan:
    """Validate a resolved PT_INTERP file before a later combined mapping step."""
    if (
        not isinstance(main_plan, LoadPlan)
        or main_plan.image_type != ELF64_ET_DYN
        or main_plan.interpreter_path is None
        or main_plan.interpreter_size <= 1
        or main_plan.dynamic_offset is None
    ):
        raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "main image has no supported PT_INTERP contract")
    interpreter_plan = build_load_plan(interpreter_image)
    if (
        interpreter_plan.image_type != ELF64_ET_DYN
        or interpreter_plan.interpreter_path is not None
        or interpreter_plan.interpreter_size != 0
        or interpreter_plan.dynamic_offset is None
    ):
        raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "PT_INTERP target must be a non-nested ET_DYN image")
    if len(main_plan.segments) + len(interpreter_plan.segments) > ELF64_MAX_LOAD_SEGMENTS - 3:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "main and interpreter images leave no room for process reserves")
    return interpreter_plan



def place_interpreter_plan(main_plan: LoadPlan, interpreter_plan: LoadPlan) -> LoadPlan:
    """Rebase a validated ET_DYN interpreter into its disjoint process arena.

    The main image plus its fixed brk heap must end below the interpreter
    arena. The interpreter must end below the fixed mmap arena. This leaves
    independent main-image, heap, interpreter, mmap and stack intervals.
    """
    if (
        not isinstance(main_plan, LoadPlan)
        or not isinstance(interpreter_plan, LoadPlan)
        or main_plan.image_type != ELF64_ET_DYN
        or main_plan.interpreter_size <= 0
        or main_plan.dynamic_size <= 0
        or interpreter_plan.image_type != ELF64_ET_DYN
        or interpreter_plan.interpreter_size != 0
        or interpreter_plan.interpreter_offset is not None
        or interpreter_plan.dynamic_size <= 0
        or not main_plan.segments
        or not interpreter_plan.segments
        or len(main_plan.segments) + len(interpreter_plan.segments) > ELF64_MAX_LOAD_SEGMENTS - 3
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid main/interpreter plan pair")

    page_mask = ELF64_PAGE_SIZE - 1
    main_end = 0
    for segment in main_plan.segments:
        if segment.memory_size <= 0:
            raise ElfPlanError(ELF64_STATUS_INVALID, "empty main PT_LOAD")
        end = segment.virtual_address + segment.memory_size
        if end >= (1 << 64) or end <= segment.virtual_address:
            raise ElfPlanError(ELF64_STATUS_INVALID, "main PT_LOAD range overflows")
        main_end = max(main_end, (end + page_mask) & ~page_mask)
    heap_end = main_end + ELF64_PROCESS_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE
    if heap_end >= (1 << 64) or heap_end > ELF64_INTERP_LOAD_BASE:
        raise ElfPlanError(ELF64_STATUS_INVALID, "main image and brk heap collide with interpreter arena")

    min_page = min(segment.virtual_address & ~page_mask for segment in interpreter_plan.segments)
    max_alignment = ELF64_PAGE_SIZE
    for segment in interpreter_plan.segments:
        alignment = segment.alignment
        if alignment > 1:
            if alignment & (alignment - 1):
                raise ElfPlanError(ELF64_STATUS_INVALID, "interpreter PT_LOAD alignment is not a power of two")
            if alignment > ELF64_DYN_MAX_ALIGNMENT:
                raise ElfPlanError(ELF64_STATUS_CAPACITY, "interpreter PT_LOAD alignment exceeds the bounded arena")
            max_alignment = max(max_alignment, alignment)
    if min_page & (max_alignment - 1) or ELF64_INTERP_LOAD_BASE & (max_alignment - 1):
        raise ElfPlanError(ELF64_STATUS_INVALID, "interpreter arena does not satisfy PT_LOAD alignment")
    if min_page >= ELF64_INTERP_LOAD_BASE:
        raise ElfPlanError(ELF64_STATUS_INVALID, "interpreter link-time origin exceeds its arena")
    delta = ELF64_INTERP_LOAD_BASE - min_page
    new_bias = interpreter_plan.load_bias + delta
    if new_bias >= (1 << 64):
        raise ElfPlanError(ELF64_STATUS_INVALID, "interpreter load bias overflows")

    new_entry = interpreter_plan.entry_point + delta
    new_dynamic = interpreter_plan.dynamic_virtual_address
    if new_dynamic is None:
        raise ElfPlanError(ELF64_STATUS_INVALID, "interpreter has no PT_DYNAMIC address")
    new_dynamic += delta
    if (
        new_entry >= (1 << 64)
        or not (ELF64_USER_MIN_ADDRESS <= new_entry < ELF64_USER_ADDRESS_LIMIT)
        or new_dynamic >= (1 << 64)
        or new_dynamic < ELF64_USER_MIN_ADDRESS
        or new_dynamic + interpreter_plan.dynamic_size >= (1 << 64)
        or new_dynamic + interpreter_plan.dynamic_size > ELF64_USER_ADDRESS_LIMIT
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "rebased interpreter metadata exceeds user space")

    rebased_segments: list[LoadSegment] = []
    for segment in interpreter_plan.segments:
        address = segment.virtual_address + delta
        end = address + segment.memory_size
        if (
            address >= (1 << 64)
            or address < ELF64_INTERP_LOAD_BASE
            or end >= (1 << 64)
            or end <= address
            or end > ELF64_USER_ADDRESS_LIMIT
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "rebased interpreter PT_LOAD exceeds user space")
        page_end = (end + page_mask) & ~page_mask
        if page_end >= (1 << 64) or page_end > ELF64_PROCESS_MMAP_BASE:
            raise ElfPlanError(ELF64_STATUS_INVALID, "interpreter image collides with mmap arena")
        rebased_segments.append(replace(segment, virtual_address=address))

    return replace(
        interpreter_plan,
        entry_point=new_entry,
        load_bias=new_bias,
        dynamic_virtual_address=new_dynamic,
        segments=tuple(rebased_segments),
    )


def parse_relative_relocations(
    image: bytes | bytearray | memoryview,
    plan: LoadPlan,
) -> tuple[tuple[int, int], ...]:
    """Parse the bounded DT_RELA subset used before entering an ET_DYN image.

    Only symbol-free R_X86_64_RELATIVE entries are accepted. REL, RELR and
    PLT relocation tables are rejected rather than silently skipped.
    Returned addresses and values are already rebased for the selected arena.
    """
    if not isinstance(plan, LoadPlan) or plan.image_type != ELF64_ET_DYN:
        raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "relative relocations require an ET_DYN plan")
    data = memoryview(image)
    if (
        len(data) != plan.image_size
        or plan.dynamic_offset is None
        or plan.dynamic_size <= 0
        or plan.dynamic_size % 16
        or plan.dynamic_offset < 0
        or plan.dynamic_offset + plan.dynamic_size > len(data)
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_DYNAMIC relocation metadata")
    if plan.dynamic_size // 16 > ELF64_MAX_DYNAMIC_ENTRIES:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "PT_DYNAMIC exceeds the bounded entry count")

    values: dict[int, int] = {}
    seen: set[int] = set()
    terminated = False
    unsupported_tags = {
        ELF64_DT_PLTRELSZ, ELF64_DT_REL, ELF64_DT_RELSZ, ELF64_DT_RELENT,
        ELF64_DT_PLTREL, ELF64_DT_TEXTREL, ELF64_DT_JMPREL,
        ELF64_DT_RELRSZ, ELF64_DT_RELR, ELF64_DT_RELRENT,
    }
    for offset in range(plan.dynamic_offset, plan.dynamic_offset + plan.dynamic_size, 16):
        tag, value = struct.unpack_from("<QQ", data, offset)
        if tag == ELF64_DT_NULL:
            terminated = True
            break
        if tag in unsupported_tags:
            raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, f"unsupported dynamic relocation tag {tag:#x}")
        if tag in (ELF64_DT_RELA, ELF64_DT_RELASZ, ELF64_DT_RELAENT, ELF64_DT_RELACOUNT):
            if tag in seen:
                raise ElfPlanError(ELF64_STATUS_INVALID, f"duplicate dynamic relocation tag {tag:#x}")
            seen.add(tag)
            values[tag] = value
    if not terminated:
        raise ElfPlanError(ELF64_STATUS_INVALID, "PT_DYNAMIC has no DT_NULL terminator")

    required = {ELF64_DT_RELA, ELF64_DT_RELASZ, ELF64_DT_RELAENT}
    if not seen:
        return ()
    if not seen.intersection(required):
        if ELF64_DT_RELACOUNT in seen:
            raise ElfPlanError(ELF64_STATUS_INVALID, "DT_RELACOUNT has no DT_RELA descriptor")
        return ()
    if not required.issubset(seen) or values[ELF64_DT_RELAENT] != ELF64_RELA_ENTRY_SIZE:
        raise ElfPlanError(ELF64_STATUS_INVALID, "incomplete or invalid DT_RELA descriptor")
    rela_size = values[ELF64_DT_RELASZ]
    if rela_size == 0:
        if values.get(ELF64_DT_RELACOUNT, 0) != 0:
            raise ElfPlanError(ELF64_STATUS_INVALID, "DT_RELACOUNT exceeds an empty DT_RELA table")
        return ()
    if rela_size % ELF64_RELA_ENTRY_SIZE:
        raise ElfPlanError(ELF64_STATUS_INVALID, "DT_RELASZ is not a whole number of RELA entries")
    relocation_count = rela_size // ELF64_RELA_ENTRY_SIZE
    if relocation_count > ELF64_MAX_RELATIVE_RELOCATIONS:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "DT_RELA exceeds the bounded relocation count")
    if values.get(ELF64_DT_RELACOUNT, 0) > relocation_count:
        raise ElfPlanError(ELF64_STATUS_INVALID, "DT_RELACOUNT exceeds DT_RELASZ")

    rela_runtime = values[ELF64_DT_RELA] + plan.load_bias
    rela_end = rela_runtime + rela_size
    if (
        rela_runtime >= (1 << 64)
        or rela_end >= (1 << 64)
        or rela_runtime < ELF64_USER_MIN_ADDRESS
        or rela_end > ELF64_USER_ADDRESS_LIMIT
    ):
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "rebased DT_RELA range overflows user space")
    file_offsets = []
    for segment in plan.segments:
        file_end_va = segment.virtual_address + segment.file_size
        if rela_runtime >= segment.virtual_address and rela_end <= file_end_va and rela_end > rela_runtime:
            file_offset = segment.file_offset + rela_runtime - segment.virtual_address
            if file_offset + rela_size <= len(data):
                file_offsets.append(file_offset)
    if len(file_offsets) != 1:
        raise ElfPlanError(ELF64_STATUS_INVALID, "DT_RELA is not covered by exactly one file-backed PT_LOAD")

    relocations: list[tuple[int, int]] = []
    targets: set[int] = set()
    table_offset = file_offsets[0]
    for index in range(relocation_count):
        entry_offset = table_offset + index * ELF64_RELA_ENTRY_SIZE
        relocation_offset, info, addend = struct.unpack_from("<QQq", data, entry_offset)
        if info != ELF64_R_X86_64_RELATIVE:
            raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "only symbol-free R_X86_64_RELATIVE relocations are supported")
        target = relocation_offset + plan.load_bias
        target_end = target + 8
        if (
            target >= (1 << 64) or target_end >= (1 << 64) or target & 7
            or target < ELF64_USER_MIN_ADDRESS or target_end > ELF64_USER_ADDRESS_LIMIT
        ):
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "relative relocation target is unaligned or outside user space")
        writable = [
            segment for segment in plan.segments
            if segment.flags & ELF64_PF_W
            and target >= segment.virtual_address
            and target_end <= segment.virtual_address + segment.memory_size
        ]
        if len(writable) != 1:
            raise ElfPlanError(ELF64_STATUS_INVALID, "relative relocation target is not in exactly one writable PT_LOAD")
        value = plan.load_bias + addend
        if value < ELF64_USER_MIN_ADDRESS or value >= ELF64_USER_ADDRESS_LIMIT:
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "relative relocation result is outside user space")
        if target in targets:
            raise ElfPlanError(ELF64_STATUS_INVALID, "duplicate relative relocation target")
        targets.add(target)
        relocations.append((target, value))
    return tuple(relocations)


def apply_relative_relocations(
    image: bytes | bytearray | memoryview,
    plan: LoadPlan,
    page_plan: PagePlan,
    backing_extents: tuple[bytes, ...] | list[bytes],
    *,
    source_index: int = 0,
) -> tuple[bytes, ...]:
    """Apply parsed RELATIVE relocations to one image's materialized extents."""
    if (
        not isinstance(page_plan, PagePlan)
        or not isinstance(backing_extents, (tuple, list))
        or len(backing_extents) != len(page_plan.segments)
        or source_index not in (0, 1)
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid relocation backing plan")
    mutable = [bytearray(extent) for extent in backing_extents]
    for target, value in parse_relative_relocations(image, plan):
        matches = [
            (index, segment)
            for index, segment in enumerate(page_plan.segments)
            if segment.source_index == source_index
            and segment.map_flags & ELF64_PAGE_MAP_WRITE
            and target >= segment.virtual_address
            and target + 8 <= segment.virtual_address + segment.memory_size
        ]
        if len(matches) != 1:
            raise ElfPlanError(ELF64_STATUS_INVALID, "relocation target has no unique writable backing segment")
        index, segment = matches[0]
        offset = target - segment.virtual_page_base
        if (
            offset < 0 or offset + 8 > len(mutable[index])
            or (offset & (ELF64_PAGE_SIZE - 1)) + 8 > ELF64_PAGE_SIZE
        ):
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "relative relocation crosses its backed page")
        struct.pack_into("<Q", mutable[index], offset, value)
    return tuple(bytes(extent) for extent in mutable)


def build_page_plan(plan: LoadPlan) -> PagePlan:
    """Convert a validated byte plan into disjoint 4-KiB user mapping extents.

    Segments that do not overlap in bytes can still need different permissions
    on one physical page. The first page mapper rejects any such page sharing.
    """
    if not isinstance(plan, LoadPlan):
        raise ElfPlanError(ELF64_STATUS_INVALID, "missing ELF64 load plan")
    if not (ELF64_EHDR_SIZE <= plan.image_size < (1 << 64)):
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 image size")
    if not (ELF64_USER_MIN_ADDRESS <= plan.entry_point < ELF64_USER_ADDRESS_LIMIT):
        raise ElfPlanError(ELF64_STATUS_INVALID, "entry point is outside user address space")
    if plan.image_type == ELF64_ET_EXEC:
        if (
            plan.load_bias != 0
            or plan.interpreter_offset is not None
            or plan.interpreter_size != 0
            or plan.interpreter_path is not None
            or plan.dynamic_offset is not None
            or plan.dynamic_size != 0
            or plan.dynamic_virtual_address is not None
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "static ET_EXEC plan contains dynamic metadata")
    elif plan.image_type == ELF64_ET_DYN:
        if (
            plan.load_bias <= 0
            or plan.load_bias & (ELF64_PAGE_SIZE - 1)
            or plan.dynamic_offset is None
            or plan.dynamic_size <= 0
            or plan.dynamic_size % 16
            or plan.dynamic_virtual_address is None
            or not (ELF64_USER_MIN_ADDRESS <= plan.dynamic_virtual_address < ELF64_USER_ADDRESS_LIMIT)
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ET_DYN plan metadata")
        if plan.dynamic_offset < 0 or plan.dynamic_offset + plan.dynamic_size > plan.image_size:
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "PT_DYNAMIC extent exceeds image")
        if plan.interpreter_offset is None:
            if plan.interpreter_size != 0 or plan.interpreter_path is not None:
                raise ElfPlanError(ELF64_STATUS_INVALID, "incomplete PT_INTERP metadata")
        elif (
            plan.interpreter_offset < 0
            or plan.interpreter_size < 2
            or plan.interpreter_size > ELF64_MAX_INTERPRETER_BYTES
            or plan.interpreter_offset + plan.interpreter_size > plan.image_size
            or plan.interpreter_path is None
            or len(plan.interpreter_path) + 1 != plan.interpreter_size
            or not plan.interpreter_path.startswith(b"/")
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_INTERP plan metadata")
    else:
        raise ElfPlanError(ELF64_STATUS_INVALID, "unknown ELF image type")
    if not plan.segments:
        raise ElfPlanError(ELF64_STATUS_INVALID, "load plan has no segments")
    if len(plan.segments) > ELF64_MAX_LOAD_SEGMENTS:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "load plan exceeds segment capacity")

    page_segments: list[PageSegment] = []
    total_pages = 0
    entry_is_executable = False

    for segment in plan.segments:
        if not isinstance(segment, LoadSegment):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid load segment record")
        if segment.flags & ~0x7 or not (segment.flags & ELF64_PF_R):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_LOAD permissions")
        if (segment.flags & (ELF64_PF_W | ELF64_PF_X)) == (ELF64_PF_W | ELF64_PF_X):
            raise ElfPlanError(ELF64_STATUS_INVALID, "writable-executable segment is forbidden")
        if segment.memory_size <= 0 or segment.file_size < 0 or segment.file_size > segment.memory_size:
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_LOAD file/memory size")
        if segment.file_offset < 0 or segment.file_offset > plan.image_size:
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "PT_LOAD file offset exceeds image")
        file_end = segment.file_offset + segment.file_size
        if file_end >= (1 << 64) or file_end > plan.image_size:
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "PT_LOAD file extent exceeds image")
        if (
            segment.virtual_address < ELF64_USER_MIN_ADDRESS
            or segment.virtual_address >= ELF64_USER_ADDRESS_LIMIT
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD address is outside user space")
        memory_end = segment.virtual_address + segment.memory_size
        if memory_end >= (1 << 64) or memory_end <= segment.virtual_address or memory_end > ELF64_USER_ADDRESS_LIMIT:
            raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD memory extent is invalid")
        if segment.alignment < 0 or segment.alignment >= (1 << 64):
            raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD alignment is invalid")
        if segment.alignment > 1:
            if segment.alignment & (segment.alignment - 1):
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD alignment is not a power of two")
            if (segment.file_offset & (segment.alignment - 1)) != (segment.virtual_address & (segment.alignment - 1)):
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD offset and VA are incongruent")

        page_base = segment.virtual_address & ~(ELF64_PAGE_SIZE - 1)
        first_offset = segment.virtual_address - page_base
        span = first_offset + segment.memory_size
        if span >= (1 << 64):
            raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD page span overflows")
        page_count = (span + ELF64_PAGE_SIZE - 1) // ELF64_PAGE_SIZE
        if page_count <= 0:
            raise ElfPlanError(ELF64_STATUS_INVALID, "empty PT_LOAD page extent")
        if page_count > ELF64_MAX_USER_PAGES:
            raise ElfPlanError(ELF64_STATUS_CAPACITY, "PT_LOAD exceeds per-image page capacity")
        page_end = page_base + page_count * ELF64_PAGE_SIZE
        if page_end >= (1 << 64) or page_end > ELF64_USER_ADDRESS_LIMIT:
            raise ElfPlanError(ELF64_STATUS_INVALID, "page-aligned PT_LOAD extent exceeds user space")

        for previous in page_segments:
            previous_end = previous.virtual_page_base + previous.page_count * ELF64_PAGE_SIZE
            if page_base < previous_end and previous.virtual_page_base < page_end:
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD segments share a 4-KiB page")

        map_flags = ELF64_PAGE_MAP_USER
        if segment.flags & ELF64_PF_W:
            map_flags |= ELF64_PAGE_MAP_WRITE
        if not (segment.flags & ELF64_PF_X):
            map_flags |= ELF64_PAGE_MAP_NX

        if (segment.flags & ELF64_PF_X) and segment.virtual_address <= plan.entry_point < memory_end:
            entry_is_executable = True

        page_segments.append(PageSegment(
            virtual_page_base=page_base,
            page_count=page_count,
            file_offset=segment.file_offset,
            file_size=segment.file_size,
            virtual_address=segment.virtual_address,
            memory_size=segment.memory_size,
            first_page_offset=first_offset,
            map_flags=map_flags,
        ))
        total_pages += page_count
        if total_pages > ELF64_MAX_USER_PAGES:
            raise ElfPlanError(ELF64_STATUS_CAPACITY, "ELF64 image exceeds total user-page capacity")

    if not entry_is_executable:
        raise ElfPlanError(ELF64_STATUS_INVALID, "entry point is not in an executable PT_LOAD segment")
    return PagePlan(plan.image_size, plan.entry_point, total_pages, tuple(page_segments))

def build_initial_stack(
    plan: PagePlan,
    backing: tuple[bytes, ...] | list[bytes],
) -> tuple[tuple[bytes, ...], InitialStack]:
    """Build the bootstrap SysV AMD64 argc/argv/envp/auxv frame in stack backing."""
    if not isinstance(plan, PagePlan) or len(plan.segments) != 3:
        raise ElfPlanError(ELF64_STATUS_INVALID, "bootstrap stack requires the three-segment fixture")
    if not (ELF64_USER_MIN_ADDRESS <= plan.entry_point < ELF64_USER_ADDRESS_LIMIT):
        raise ElfPlanError(ELF64_STATUS_INVALID, "entry point is outside user address space")
    if not isinstance(backing, (tuple, list)) or len(backing) != len(plan.segments):
        raise ElfPlanError(ELF64_STATUS_INVALID, "backing segment count disagrees with page plan")

    segment = plan.segments[ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX]
    expected_flags = ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX
    if (
        segment.virtual_page_base != ELF64_BOOTSTRAP_STACK_BASE
        or segment.page_count != ELF64_BOOTSTRAP_STACK_PAGE_COUNT
        or segment.file_size != 0
        or segment.memory_size != ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE
        or segment.first_page_offset != 0
        or segment.map_flags != expected_flags
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "stack segment does not match the bootstrap RW+NX extent")

    stack_bytes = bytearray(backing[ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX])
    if len(stack_bytes) != ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE:
        raise ElfPlanError(ELF64_STATUS_INVALID, "stack backing has the wrong byte extent")
    if any(stack_bytes):
        raise ElfPlanError(ELF64_STATUS_INVALID, "bootstrap stack backing must be zero-filled")

    rsp = ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_FRAME_OFFSET
    argv0 = ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET
    if rsp & 0xF:
        raise ElfPlanError(ELF64_STATUS_INVALID, "initial process RSP is not 16-byte aligned")

    auxv = (
        (ELF64_AT_PAGESZ, ELF64_PAGE_SIZE),
        (ELF64_AT_ENTRY, plan.entry_point),
        (ELF64_AT_NULL, 0),
    )
    struct.pack_into(
        "<10Q",
        stack_bytes,
        ELF64_BOOTSTRAP_STACK_FRAME_OFFSET,
        1, argv0, 0, 0,
        ELF64_AT_PAGESZ, ELF64_PAGE_SIZE,
        ELF64_AT_ENTRY, plan.entry_point,
        ELF64_AT_NULL, 0,
    )
    string_end = ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET + len(ELF64_BOOTSTRAP_ARGV0)
    if string_end > len(stack_bytes):
        raise ElfPlanError(ELF64_STATUS_INVALID, "argv[0] string exceeds stack backing")
    stack_bytes[ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET:string_end] = ELF64_BOOTSTRAP_ARGV0

    prepared = list(backing)
    prepared[ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX] = bytes(stack_bytes)
    return tuple(prepared), InitialStack(rsp, argv0, 1, plan.entry_point, auxv)


# M470: the layout of a process started from an executable file. The stack
# ends one page below the top of user space, the brk heap starts on the first
# page after the image, and the anonymous-mmap arena ends 4 GiB lower, so the
# guard page below the stack stays unmapped.
ELF64_PROCESS_STACK_TOP = 0x00007FFFFFFFF000
ELF64_PROCESS_STACK_PAGE_COUNT = 64
ELF64_PROCESS_HEAP_PAGE_COUNT = 256
ELF64_PROCESS_MMAP_LIMIT = 0x00007FFF00000000
ELF64_PROCESS_MMAP_PAGE_COUNT = 256
ELF64_PROCESS_RESERVE_COUNT = 3
ELF64_PROCESS_STACK_BASE = ELF64_PROCESS_STACK_TOP - ELF64_PROCESS_STACK_PAGE_COUNT * ELF64_PAGE_SIZE
ELF64_PROCESS_MMAP_BASE = ELF64_PROCESS_MMAP_LIMIT - ELF64_PROCESS_MMAP_PAGE_COUNT * ELF64_PAGE_SIZE
ELF64_EXEC_MAX_STRINGS = 64
ELF64_EXEC_MAX_STRING_BYTES = ELF64_PROCESS_STACK_PAGE_COUNT * ELF64_PAGE_SIZE // 4
ELF64_EXEC_AUXV_PAIRS = 19
ELF64_AT_PHDR = 3
ELF64_AT_PHENT = 4
ELF64_AT_PHNUM = 5
ELF64_AT_BASE = 7
ELF64_AT_FLAGS = 8
ELF64_AT_UID = 11
ELF64_AT_EUID = 12
ELF64_AT_GID = 13
ELF64_AT_EGID = 14
ELF64_AT_PLATFORM = 15
ELF64_AT_HWCAP = 16
ELF64_AT_CLKTCK = 17
ELF64_AT_SECURE = 23
ELF64_AT_RANDOM = 25
ELF64_AT_HWCAP2 = 26
ELF64_AT_EXECFN = 31
ELF64_LINUX_PLATFORM = b"x86_64\x00"
ELF64_LINUX_CLKTCK = 100
ELF64_STACK_STATUS_OK = 0
ELF64_STACK_STATUS_INVALID = 1
ELF64_STACK_STATUS_PLAN = 2
ELF64_STACK_STATUS_BACKING = 3
ELF64_STACK_STATUS_ALIAS = 4
ELF64_STACK_STATUS_VERIFY = 5
ELF64_STACK_STATUS_STATE = 6
ELF64_STACK_STATUS_LOCK = 7
ELF64_STACK_STATUS_CAPACITY = 8


@dataclass(frozen=True)
class ProcessLayout:
    """ELF64_PROCESS_LAYOUT: where a process's reserves live."""

    image_segment_count: int
    stack_segment_index: int
    stack_base: int
    stack_top: int
    heap_base: int
    heap_limit: int
    mmap_base: int
    mmap_limit: int


def append_process_reserves(plan: LoadPlan) -> tuple[LoadPlan, ProcessLayout]:
    """Model of kernel_elf64_append_process_reserves.

    Appends the stack, brk heap and anonymous-mmap reserves, in that order, as
    zero-fill RW segments to a plan holding only an executable's PT_LOADs.
    Raises CAPACITY when the plan has no room and BOUNDS when the heap would
    reach the mmap arena.
    """
    if not isinstance(plan, LoadPlan) or not plan.segments:
        raise ElfPlanError(ELF64_STATUS_INVALID, "process reserves need a validated image plan")
    count = len(plan.segments)
    if count > ELF64_MAX_LOAD_SEGMENTS - ELF64_PROCESS_RESERVE_COUNT:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "the plan has no room for the process reserves")
    image_end = max(segment.virtual_address + segment.memory_size for segment in plan.segments)
    heap_base = (image_end + ELF64_PAGE_SIZE - 1) & ~(ELF64_PAGE_SIZE - 1)
    heap_limit = heap_base + ELF64_PROCESS_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE
    if heap_limit > ELF64_PROCESS_MMAP_BASE:
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "the image reaches the mmap arena")

    def reserve(address: int, pages: int) -> LoadSegment:
        return LoadSegment(0, address, 0, pages * ELF64_PAGE_SIZE, ELF64_PF_R | ELF64_PF_W, ELF64_PAGE_SIZE)

    reserves = (
        reserve(ELF64_PROCESS_STACK_BASE, ELF64_PROCESS_STACK_PAGE_COUNT),
        reserve(heap_base, ELF64_PROCESS_HEAP_PAGE_COUNT),
        reserve(ELF64_PROCESS_MMAP_BASE, ELF64_PROCESS_MMAP_PAGE_COUNT),
    )
    layout = ProcessLayout(
        image_segment_count=count,
        stack_segment_index=count,
        stack_base=ELF64_PROCESS_STACK_BASE,
        stack_top=ELF64_PROCESS_STACK_TOP,
        heap_base=heap_base,
        heap_limit=heap_limit,
        mmap_base=ELF64_PROCESS_MMAP_BASE,
        mmap_limit=ELF64_PROCESS_MMAP_LIMIT,
    )
    return LoadPlan(plan.image_size, plan.entry_point, plan.segments + reserves), layout


def phdr_address(image: bytes | bytearray | memoryview, plan: LoadPlan, image_segment_count: int) -> int:
    """Model of kernel_elf64_phdr_address: AT_PHDR, or 0 when no image PT_LOAD
    maps every byte of the program-header table."""
    phoff = struct.unpack_from("<Q", image, 32)[0]
    phnum = struct.unpack_from("<H", image, 56)[0]
    table_end = phoff + phnum * ELF64_PHDR_SIZE
    if table_end >= 1 << 64:
        return 0
    for segment in plan.segments[:image_segment_count]:
        file_end = segment.file_offset + segment.file_size
        if segment.file_offset <= phoff and table_end <= file_end < 1 << 64:
            return (segment.virtual_address + phoff - segment.file_offset) & ((1 << 64) - 1)
    return 0


@dataclass(frozen=True)
class LinuxExecArgs:
    """ELF64_EXEC_ARGS: what the kernel puts on a new process's stack."""

    argv: tuple[bytes, ...]
    envp: tuple[bytes, ...]
    execfn: bytes
    entry: int
    phdr: int
    phnum: int
    hwcap: int = 0
    uid: int = 0
    euid: int = 0
    gid: int = 0
    egid: int = 0
    random: bytes = bytes(16)
    interp_base: int = 0


@dataclass(frozen=True)
class LinuxInitialStack:
    rsp: int
    argc: int
    argv: tuple[int, ...]
    envp: tuple[int, ...]
    execfn: int
    platform: int
    random: int
    auxv: tuple[tuple[int, int], ...]


def build_linux_initial_stack(
    plan: PagePlan,
    backing: tuple[bytes, ...] | list[bytes],
    stack_segment_index: int,
    args: LinuxExecArgs,
) -> tuple[tuple[bytes, ...], LinuxInitialStack]:
    """Model of kernel_elf64_prepare_linux_stack.

    Lays the stack out as Linux's create_elf_tables does: the top word stays
    NULL; below it the argv, envp and AT_EXECFN strings in ascending order;
    under a 16-byte boundary the "x86_64" AT_PLATFORM string and the 16
    AT_RANDOM bytes; then argc, argv[], NULL, envp[], NULL and the auxv pairs
    at a 16-byte-aligned RSP. Errors carry ELF64_STACK_STATUS_* values.
    """
    if not isinstance(plan, PagePlan) or not 0 <= stack_segment_index < len(plan.segments):
        raise ElfPlanError(ELF64_STACK_STATUS_PLAN, "stack segment index is outside the page plan")
    if not isinstance(backing, (tuple, list)) or stack_segment_index >= len(backing):
        raise ElfPlanError(ELF64_STACK_STATUS_PLAN, "stack segment index is outside the backing plan")
    segment = plan.segments[stack_segment_index]
    if (
        segment.map_flags != ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX
        or segment.file_size != 0
        or not 0 < segment.page_count <= ELF64_PROCESS_STACK_PAGE_COUNT
    ):
        raise ElfPlanError(ELF64_STACK_STATUS_PLAN, "the stack segment is not a bounded RW+NX reserve")
    stack = bytearray(backing[stack_segment_index])
    if len(stack) != segment.page_count * ELF64_PAGE_SIZE:
        raise ElfPlanError(ELF64_STACK_STATUS_BACKING, "stack backing has the wrong byte extent")

    argc, envc = len(args.argv), len(args.envp)
    if argc == 0:
        raise ElfPlanError(ELF64_STACK_STATUS_INVALID, "argv must hold at least argv[0]")
    if argc > ELF64_EXEC_MAX_STRINGS or envc > ELF64_EXEC_MAX_STRINGS:
        raise ElfPlanError(ELF64_STACK_STATUS_CAPACITY, "too many argv or envp strings")
    if len(args.random) != 16:
        raise ElfPlanError(ELF64_STACK_STATUS_INVALID, "AT_RANDOM needs 16 bytes")
    strings = (*args.argv, *args.envp, args.execfn)
    total = 0
    for string in strings:
        if string is None or b"\x00" in string:
            raise ElfPlanError(ELF64_STACK_STATUS_INVALID, "strings are NUL-terminated C strings")
        if len(string) >= ELF64_EXEC_MAX_STRING_BYTES:
            raise ElfPlanError(ELF64_STACK_STATUS_CAPACITY, "a string exceeds the bound")
        total += len(string) + 1
        if total > ELF64_EXEC_MAX_STRING_BYTES:
            raise ElfPlanError(ELF64_STACK_STATUS_CAPACITY, "the strings exceed the bound")

    base = segment.virtual_page_base
    top = base + segment.page_count * ELF64_PAGE_SIZE
    cursor = top - 8 - total
    platform = (cursor & -16) - len(ELF64_LINUX_PLATFORM)
    random = platform - 16
    rsp = (random - (argc + envc + 3 + 2 * ELF64_EXEC_AUXV_PAIRS) * 8) & -16
    if rsp < base + ELF64_PAGE_SIZE:
        raise ElfPlanError(ELF64_STACK_STATUS_CAPACITY, "the frame leaves under a page of stack")

    pointers = []
    for string in strings:
        stack[cursor - base:cursor - base + len(string) + 1] = string + b"\x00"
        pointers.append(cursor)
        cursor += len(string) + 1
    stack[platform - base:platform - base + len(ELF64_LINUX_PLATFORM)] = ELF64_LINUX_PLATFORM
    stack[random - base:random - base + 16] = args.random
    argv_pointers = tuple(pointers[:argc])
    envp_pointers = tuple(pointers[argc:argc + envc])
    execfn = pointers[-1]
    mask32 = 0xFFFFFFFF
    auxv = (
        (ELF64_AT_HWCAP, args.hwcap),
        (ELF64_AT_PAGESZ, ELF64_PAGE_SIZE),
        (ELF64_AT_CLKTCK, ELF64_LINUX_CLKTCK),
        (ELF64_AT_PHDR, args.phdr),
        (ELF64_AT_PHENT, ELF64_PHDR_SIZE),
        (ELF64_AT_PHNUM, args.phnum),
        (ELF64_AT_BASE, args.interp_base),
        (ELF64_AT_FLAGS, 0),
        (ELF64_AT_ENTRY, args.entry),
        (ELF64_AT_UID, args.uid & mask32),
        (ELF64_AT_EUID, args.euid & mask32),
        (ELF64_AT_GID, args.gid & mask32),
        (ELF64_AT_EGID, args.egid & mask32),
        (ELF64_AT_SECURE, 0),
        (ELF64_AT_RANDOM, random),
        (ELF64_AT_HWCAP2, 0),
        (ELF64_AT_EXECFN, execfn),
        (ELF64_AT_PLATFORM, platform),
        (ELF64_AT_NULL, 0),
    )
    assert len(auxv) == ELF64_EXEC_AUXV_PAIRS
    table = (argc, *argv_pointers, 0, *envp_pointers, 0, *(word for pair in auxv for word in pair))
    if rsp + len(table) * 8 > random:
        raise ElfPlanError(ELF64_STACK_STATUS_VERIFY, "the table reaches the AT_RANDOM bytes")
    struct.pack_into(f"<{len(table)}Q", stack, rsp - base, *table)

    prepared = list(backing)
    prepared[stack_segment_index] = bytes(stack)
    return tuple(prepared), LinuxInitialStack(
        rsp, argc, argv_pointers, envp_pointers, execfn, platform, random, auxv,
    )


def retain_process_root(
    plan: PagePlan,
    initial: InitialStack,
    mapped_pages: tuple[MappedPage, ...] | list[MappedPage],
    *,
    root_physical: int,
    root_set_generation: int,
    active_root_physical: int,
    kernel_root_physical: int | None = None,
    kernel_mappings: tuple[MappedPage, ...] | list[MappedPage] = (),
    direct_map_verified: bool = False,
    boot_map_verified: bool = False,
    stack_segment_index: int = ELF64_BOOTSTRAP_STACK_SEGMENT_INDEX,
) -> RetainedProcessRoot:
    """Validate metadata for an inactive process root without activating CR3.

    M470: like ELF64_PROCESS_MAP_CONTEXT.stack_segment_index, the caller names
    the plan segment that holds the guarded user stack.
    """
    if (
        not isinstance(plan, PagePlan)
        or not 0 <= stack_segment_index < len(plan.segments)
        or not isinstance(initial, (InitialStack, LinuxInitialStack))
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "missing validated process image, stack segment or initial stack")
    if (
        root_physical <= 0
        or root_physical >= (1 << 52)
        or root_physical % ELF64_PAGE_SIZE
        or root_physical == active_root_physical
        or root_set_generation <= 0
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "process root must be a distinct registered inactive root")
    if isinstance(initial, InitialStack):
        entry_point = initial.entry_point
    else:
        entry_point = dict(initial.auxv).get(ELF64_AT_ENTRY)
    if entry_point != plan.entry_point or initial.rsp & 0xF:
        raise ElfPlanError(ELF64_STATUS_INVALID, "initial process ABI does not match the image plan")
    if not isinstance(mapped_pages, (tuple, list)) or len(mapped_pages) != plan.total_page_count:
        raise ElfPlanError(ELF64_STATUS_INVALID, "retained root mapping count disagrees with the page plan")

    by_va: dict[int, MappedPage] = {}
    physical_pages: set[int] = set()
    for page in mapped_pages:
        if (
            not isinstance(page, MappedPage)
            or page.virtual_address % ELF64_PAGE_SIZE
            or page.physical_address <= 0
            or page.physical_address % ELF64_PAGE_SIZE
            or page.virtual_address in by_va
            or page.physical_address in physical_pages
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "retained root contains an invalid or aliased page")
        by_va[page.virtual_address] = page
        physical_pages.add(page.physical_address)

    expected_vas: set[int] = set()
    for segment in plan.segments:
        for page_index in range(segment.page_count):
            virtual = segment.virtual_page_base + page_index * ELF64_PAGE_SIZE
            page = by_va.get(virtual)
            if page is None or page.map_flags != segment.map_flags:
                raise ElfPlanError(ELF64_STATUS_INVALID, "retained root mapping or permission mismatch")
            expected_vas.add(virtual)
    if set(by_va) != expected_vas:
        raise ElfPlanError(ELF64_STATUS_INVALID, "retained root contains unexpected user mappings")

    # Kernel mappings are independent aliases of the same physical frames.
    # They may alias user backing physically, but may not expose user virtual
    # addresses or carry U/S=1. A direct-map and an identity-map witness are
    # required so the two supervisor mapping classes cannot be omitted.
    if (
        kernel_root_physical != active_root_physical
        or kernel_root_physical is None
        or kernel_root_physical <= 0
        or kernel_root_physical >= (1 << 52)
        or kernel_root_physical % ELF64_PAGE_SIZE
        or kernel_root_physical == root_physical
        or kernel_root_physical in physical_pages
        or direct_map_verified is not True
        or boot_map_verified is not True
        or not isinstance(kernel_mappings, (tuple, list))
        or not kernel_mappings
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "retained root lacks verified supervisor kernel-map proof")

    kernel_by_va: dict[int, MappedPage] = {}
    saw_direct_map = False
    saw_boot_identity = False
    kernel_allowed_flags = (
        ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX |
        ELF64_PAGE_MAP_PWT | ELF64_PAGE_MAP_PCD
    )
    for page in kernel_mappings:
        if (
            not isinstance(page, MappedPage)
            or type(page.virtual_address) is not int
            or type(page.physical_address) is not int
            or type(page.map_flags) is not int
            or page.virtual_address < 0
            or page.virtual_address >= (1 << 64)
            or page.virtual_address % ELF64_PAGE_SIZE
            or page.physical_address <= 0
            or page.physical_address >= (1 << 52)
            or page.physical_address % ELF64_PAGE_SIZE
            or page.virtual_address in kernel_by_va
            or page.virtual_address in expected_vas
            or page.map_flags < 0
            or page.map_flags & ~kernel_allowed_flags
            or (
                page.map_flags & ELF64_PAGE_MAP_WRITE
                and not page.map_flags & ELF64_PAGE_MAP_NX
            )
            or bool(page.map_flags & ELF64_PAGE_MAP_PWT)
            != bool(page.map_flags & ELF64_PAGE_MAP_PCD)
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "retained root has an invalid or user-accessible kernel mapping")
        kernel_by_va[page.virtual_address] = page
        if page.virtual_address == page.physical_address:
            saw_boot_identity = True
        elif (
            page.map_flags & (ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
            == (ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
            and not page.map_flags & (ELF64_PAGE_MAP_PWT | ELF64_PAGE_MAP_PCD)
        ):
            saw_direct_map = True

    if not saw_direct_map or not saw_boot_identity:
        raise ElfPlanError(ELF64_STATUS_INVALID, "kernel mapping proof lacks direct-map or boot-identity coverage")

    if root_physical in physical_pages:
        raise ElfPlanError(ELF64_STATUS_INVALID, "process root page aliases user image backing")

    stack = plan.segments[stack_segment_index]
    stack_top = stack.virtual_page_base + stack.page_count * ELF64_PAGE_SIZE
    guard = stack.virtual_page_base - ELF64_PAGE_SIZE
    if (
        stack.map_flags != (ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
        or stack.page_count <= 0
        or stack.virtual_page_base < ELF64_USER_MIN_ADDRESS + ELF64_PAGE_SIZE
        or stack_top > ELF64_USER_ADDRESS_LIMIT
        or stack_top & 0xF
        or not (stack.virtual_page_base <= initial.rsp < stack_top)
        or guard in by_va
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "retained process stack or guard-page invariant failed")

    return RetainedProcessRoot(
        root_physical=root_physical,
        root_set_generation=root_set_generation,
        entry_point=plan.entry_point,
        initial_rsp=initial.rsp,
        stack_base=stack.virtual_page_base,
        stack_top=stack_top,
        mapped_pages=tuple(mapped_pages),
        kernel_root_physical=kernel_root_physical,
        kernel_mappings=tuple(kernel_mappings),
        direct_map_verified=True,
        boot_map_verified=True,
    )


def map_page_backing(plan: PagePlan, physical_bases: tuple[int, ...] | list[int]) -> tuple[MappedPage, ...]:
    """Map materialized physical extents with the exact ELF user-page policy.

    This model mirrors the kernel's M209 page-to-page mapping contract. It does
    not model page-table allocation or root registration; those are exercised
    by the assembly smoke under QEMU.
    """
    if not isinstance(plan, PagePlan) or not plan.segments:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 page plan")
    if len(plan.segments) > ELF64_MAX_LOAD_SEGMENTS or len(physical_bases) != len(plan.segments):
        raise ElfPlanError(ELF64_STATUS_INVALID, "backing segment count mismatch")
    if plan.total_page_count <= 0 or plan.total_page_count > ELF64_MAX_USER_PAGES:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "invalid ELF64 page count")

    mapped: list[MappedPage] = []
    virtual_ranges: list[tuple[int, int]] = []
    physical_ranges: list[tuple[int, int]] = []
    total_pages = 0
    entry_executable = False
    for segment, physical_base in zip(plan.segments, physical_bases, strict=True):
        if not isinstance(segment, PageSegment):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 page descriptor")
        if (
            not isinstance(physical_base, int)
            or physical_base <= 0
            or physical_base % ELF64_PAGE_SIZE
            or segment.virtual_page_base < ELF64_USER_MIN_ADDRESS
            or segment.virtual_page_base % ELF64_PAGE_SIZE
            or segment.page_count <= 0
            or segment.map_flags & ELF64_PAGE_MAP_USER == 0
            or segment.map_flags & ~(ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
            or (segment.map_flags & ELF64_PAGE_MAP_WRITE and not segment.map_flags & ELF64_PAGE_MAP_NX)
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 page mapping policy")
        byte_count = segment.page_count * ELF64_PAGE_SIZE
        virtual_end = segment.virtual_page_base + byte_count
        physical_end = physical_base + byte_count
        if (
            virtual_end <= segment.virtual_page_base
            or virtual_end > ELF64_USER_ADDRESS_LIMIT
            or physical_end <= physical_base
            or physical_end > (1 << 52)
        ):
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "ELF64 mapped extent overflows")
        if any(segment.virtual_page_base < end and start < virtual_end for start, end in virtual_ranges):
            raise ElfPlanError(ELF64_STATUS_INVALID, "ELF64 virtual mappings overlap")
        if any(physical_base < end and start < physical_end for start, end in physical_ranges):
            raise ElfPlanError(ELF64_STATUS_INVALID, "ELF64 physical backing overlaps")
        virtual_ranges.append((segment.virtual_page_base, virtual_end))
        physical_ranges.append((physical_base, physical_end))
        total_pages += segment.page_count
        if total_pages > ELF64_MAX_USER_PAGES:
            raise ElfPlanError(ELF64_STATUS_CAPACITY, "ELF64 mappings exceed page budget")
        if (
            segment.virtual_page_base <= plan.entry_point < virtual_end
            and not (segment.map_flags & ELF64_PAGE_MAP_NX)
        ):
            entry_executable = True
        for page_index in range(segment.page_count):
            offset = page_index * ELF64_PAGE_SIZE
            mapped.append(MappedPage(
                virtual_address=segment.virtual_page_base + offset,
                physical_address=physical_base + offset,
                map_flags=segment.map_flags,
            ))

    if total_pages != plan.total_page_count or not entry_executable:
        raise ElfPlanError(ELF64_STATUS_INVALID, "ELF64 mapping plan is inconsistent")
    mapped.sort(key=lambda page: page.virtual_address)
    return tuple(mapped)


def combine_page_plans(main: PagePlan, interpreter: PagePlan) -> PagePlan:
    """Combine disjoint main/interpreter page extents, retaining the main entry.

    The resulting image_size is the maximum source-image bound. File bytes
    still belong to their original image and are materialized by the later
    multi-source backing path.
    """
    if not isinstance(main, PagePlan) or not isinstance(interpreter, PagePlan):
        raise ElfPlanError(ELF64_STATUS_INVALID, "missing main/interpreter page plan")
    if (
        main.image_size < ELF64_EHDR_SIZE
        or interpreter.image_size < ELF64_EHDR_SIZE
        or not (ELF64_USER_MIN_ADDRESS <= main.entry_point < ELF64_USER_ADDRESS_LIMIT)
        or not (ELF64_USER_MIN_ADDRESS <= interpreter.entry_point < ELF64_USER_ADDRESS_LIMIT)
        or not main.segments or not interpreter.segments
        or len(main.segments) + len(interpreter.segments) > ELF64_MAX_LOAD_SEGMENTS
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid combined page-plan metadata")
    if (
        main.total_page_count <= 0 or interpreter.total_page_count <= 0
        or main.total_page_count + interpreter.total_page_count > ELF64_MAX_USER_PAGES
    ):
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "combined page plan exceeds page budget")

    all_segments = main.segments + interpreter.segments
    page_sum = 0
    ranges: list[tuple[int, int]] = []
    for segment in all_segments:
        if (
            segment.virtual_page_base < ELF64_USER_MIN_ADDRESS
            or segment.virtual_page_base & (ELF64_PAGE_SIZE - 1)
            or segment.page_count <= 0
            or segment.page_count > ELF64_MAX_USER_PAGES
            or not (segment.map_flags & ELF64_PAGE_MAP_USER)
            or segment.map_flags & ~(ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
            or (segment.map_flags & ELF64_PAGE_MAP_WRITE and not segment.map_flags & ELF64_PAGE_MAP_NX)
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid combined page extent")
        end = segment.virtual_page_base + segment.page_count * ELF64_PAGE_SIZE
        if end >= (1 << 64) or end > ELF64_USER_ADDRESS_LIMIT:
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "combined page extent exceeds user space")
        for low, high in ranges:
            if segment.virtual_page_base < high and low < end:
                raise ElfPlanError(ELF64_STATUS_INVALID, "main/interpreter page extents overlap")
        ranges.append((segment.virtual_page_base, end))
        page_sum += segment.page_count
        if page_sum > ELF64_MAX_USER_PAGES:
            raise ElfPlanError(ELF64_STATUS_CAPACITY, "combined page plan exceeds page budget")
    if page_sum != main.total_page_count + interpreter.total_page_count:
        raise ElfPlanError(ELF64_STATUS_INVALID, "combined page count is inconsistent")
    def entry_is_executable(plan: PagePlan) -> bool:
        return any(
            segment.virtual_page_base <= plan.entry_point
            < segment.virtual_page_base + segment.page_count * ELF64_PAGE_SIZE
            and not (segment.map_flags & ELF64_PAGE_MAP_NX)
            for segment in plan.segments
        )

    if not entry_is_executable(main) or not entry_is_executable(interpreter):
        raise ElfPlanError(ELF64_STATUS_INVALID, "main/interpreter entry is not executable")

    if any(segment.source_index != 0 for segment in (*main.segments, *interpreter.segments)):
        raise ElfPlanError(ELF64_STATUS_INVALID, "input page plans already carry a source index")
    interpreter_segments = tuple(replace(segment, source_index=1) for segment in interpreter.segments)
    return PagePlan(
        max(main.image_size, interpreter.image_size),
        main.entry_point,
        page_sum,
        main.segments + interpreter_segments,
    )


def materialize_page_backing_sources(
    sources: tuple[bytes | bytearray | memoryview, ...] | list[bytes | bytearray | memoryview],
    plan: PagePlan,
) -> tuple[bytes, ...]:
    """Materialize a combined plan from its per-segment source image.

    Every extent starts zero-filled. Only the segment's exact file bytes are
    copied at its first-page offset; BSS, prefix and page padding remain zero.
    """
    if not isinstance(plan, PagePlan) or plan.image_size < ELF64_EHDR_SIZE:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 page plan")
    if not isinstance(sources, (tuple, list)) or not 1 <= len(sources) <= 2:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 backing source table")
    images = tuple(memoryview(source) for source in sources)
    if any(len(image) < ELF64_EHDR_SIZE for image in images):
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "a backing source is shorter than an ELF header")
    if not plan.segments or len(plan.segments) > ELF64_MAX_LOAD_SEGMENTS:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 page-plan segment count")
    if plan.total_page_count <= 0 or plan.total_page_count > ELF64_MAX_USER_PAGES:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "invalid ELF64 total page count")

    extents: list[bytes] = []
    total_pages = 0
    for segment in plan.segments:
        if not isinstance(segment, PageSegment):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 page-plan segment")
        if (
            segment.source_index < 0 or segment.source_index >= len(images)
            or segment.page_count <= 0
            or segment.first_page_offset < 0
            or segment.first_page_offset >= ELF64_PAGE_SIZE
            or segment.file_offset < 0
            or segment.file_size < 0
            or segment.memory_size <= 0
            or segment.file_size > segment.memory_size
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 backing extent")
        source = images[segment.source_index]
        file_end = segment.file_offset + segment.file_size
        if file_end >= (1 << 64) or file_end > len(source):
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "ELF64 backing file extent exceeds source image")
        page_bytes = segment.page_count * ELF64_PAGE_SIZE
        memory_end = segment.first_page_offset + segment.memory_size
        if memory_end > page_bytes or memory_end <= segment.first_page_offset:
            raise ElfPlanError(ELF64_STATUS_INVALID, "ELF64 backing memory extent exceeds pages")
        total_pages += segment.page_count
        if total_pages > ELF64_MAX_USER_PAGES:
            raise ElfPlanError(ELF64_STATUS_CAPACITY, "ELF64 backing exceeds page budget")

        extent = bytearray(page_bytes)
        if segment.file_size:
            file_bytes = source[segment.file_offset:file_end]
            if len(file_bytes) != segment.file_size:
                raise ElfPlanError(ELF64_STATUS_BOUNDS, "short ELF64 file-backed segment")
            start = segment.first_page_offset
            extent[start:start + segment.file_size] = file_bytes
        extents.append(bytes(extent))

    if total_pages != plan.total_page_count:
        raise ElfPlanError(ELF64_STATUS_INVALID, "ELF64 total page count disagrees with segments")
    return tuple(extents)


def materialize_page_backing(image: bytes | bytearray | memoryview, plan: PagePlan) -> tuple[bytes, ...]:
    """Single-image compatibility wrapper for the multi-source materializer."""
    if not isinstance(plan, PagePlan) or len(memoryview(image)) < plan.image_size:
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "source image is shorter than the validated plan")
    return materialize_page_backing_sources((image,), plan)


@dataclass(frozen=True)
class BootstrapSyscallResult:
    accepted: bool
    return_value: int | None = None
    output: bytes = b""
    exit_status: int | None = None


LINUX_SYS_WRITE = 1
LINUX_SYS_EXIT = 60
LINUX_SYS_EXIT_GROUP = 231
LINUX_SYS_BRK = 12
ELF64_BOOTSTRAP_HEAP_BASE = 0x402000
ELF64_BOOTSTRAP_HEAP_LIMIT = ELF64_BOOTSTRAP_HEAP_BASE + 16 * 0x1000
ELF64_BOOTSTRAP_MMAP_BASE = 0x10000000
ELF64_BOOTSTRAP_MMAP_LIMIT = ELF64_BOOTSTRAP_MMAP_BASE + 64 * 0x1000
LINUX_SYS_MMAP = 9
LINUX_SYS_SCHED_YIELD = 24
LINUX_SYS_NANOSLEEP = 35
LINUX_SYS_RT_SIGACTION = 13
LINUX_SYS_RT_SIGPROCMASK = 14
LINUX_UNBLOCKABLE_MASK = (1 << 8) | (1 << 18)
LINUX_SYS_IOCTL = 16
LINUX_SYS_WRITEV = 20
LINUX_ENOTTY = 25
LINUX_SYS_MUNMAP = 11
LINUX_ENOMEM = 12
LINUX_SYS_UNAME = 63
LINUX_UTSNAME_FIELDS = (b"Linux", b"project-assembly", b"6.1.0-project-assembly", b"#1 Project Assembly", b"x86_64", b"(none)")
LINUX_UTSNAME_SIZE = 6 * 65


def linux_utsname_bytes(fields=LINUX_UTSNAME_FIELDS) -> bytes:
    return b"".join(field.ljust(65, b"\0") for field in fields)


LINUX_SYS_ARCH_PRCTL = 158
LINUX_ARCH_SET_FS = 0x1002
LINUX_ARCH_GET_FS = 0x1003
LINUX_EPERM = 1
LINUX_EACCES = 13
LINUX_E2BIG = 7
LINUX_EXDEV = 18
LINUX_EINVAL = 22
LINUX_ENAMETOOLONG = 36
LINUX_EIO = 5
LINUX_PATH_MAX = 4096
LINUX_NAME_MAX = 255
LINUX_EBUSY = 16
LINUX_ENOTEMPTY = 39
LINUX_ENOSPC = 28
LINUX_EMLINK = 31
LINUX_SYS_CLOCK_GETTIME = 228
LINUX_MONOTONIC_CLOCKS = (1, 4, 7)
LINUX_CLOCK_REALTIME = 0
LINUX_SYS_CLOCK_SETTIME = 227
LINUX_CAP_SYS_TIME = 25


def rtc_to_epoch(*, second: int, minute: int, hour: int, day: int, month: int, year2: int,
                 status_b: int = 0x02) -> int:
    """Mirror of time_read_rtc: decode BCD/12-hour CMOS fields, then days_from_civil."""
    pm = hour & 0x80
    hour &= 0x7F
    if not status_b & 0x04:
        second, minute, hour, day, month, year2 = (
            (v >> 4) * 10 + (v & 0x0F) for v in (second, minute, hour, day, month, year2)
        )
    if not status_b & 0x02:
        if hour == 12:
            hour = 0
        if pm:
            hour += 12
    if not (second < 60 and minute < 60 and hour < 24 and 1 <= day <= 31 and 1 <= month <= 12 and year2 <= 99):
        return 0
    year = 2000 + year2 - (1 if month <= 2 else 0)
    era, yoe = divmod(year, 400)
    mp = month + 9 if month <= 2 else month - 3
    doy = (153 * mp + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    days = era * 146097 + doe - 719468
    return days * 86400 + hour * 3600 + minute * 60 + second
LINUX_SYS_SET_TID_ADDRESS = 218
LINUX_SYS_SET_ROBUST_LIST = 273
LINUX_SYS_GETRANDOM = 318
LINUX_EAGAIN = 11
LINUX_SYS_GETPID = 39
LINUX_SYS_KCMP = 312
LINUX_SYS_GET_MEMPOLICY = 239
LINUX_SYS_SET_MEMPOLICY = 238
LINUX_SYS_MBIND = 237
LINUX_SYS_MIGRATE_PAGES = 256
LINUX_SYS_MOVE_PAGES = 279
LINUX_SYS_MSEAL = 462
LINUX_SYS_QUOTACTL = 179
LINUX_SYS_USELIB = 134
LINUX_SYS_USTAT = 136
LINUX_SYS_SYSFS = 139
LINUX_SYS_FACCESSAT2 = 439
LINUX_SYS_FCHMODAT2 = 452
LINUX_SYS_MOUNT_SETATTR = 442
LINUX_SYS_OPENAT2 = 437
LINUX_SYS_STATMOUNT = 457
LINUX_SYS_FUTEX_WAKE = 454
LINUX_SYS_FUTEX_REQUEUE = 456
LINUX_SYS_PROCESS_MADVISE = 440
LINUX_SYS_CACHESTAT = 451
LINUX_SYS_MAP_SHADOW_STACK = 453
LINUX_SYS_COPY_FILE_RANGE = 326
LINUX_SYS_PERF_EVENT_OPEN = 298
LINUX_SYS_KEXEC_LOAD = 246
LINUX_SYS_KEXEC_FILE_LOAD = 320
LINUX_SYS_PROCESS_VM_READV = 310
LINUX_SYS_PROCESS_VM_WRITEV = 311
LINUX_SYS_USERFAULTFD = 323
LINUX_SYS_REMAP_FILE_PAGES = 216
LINUX_SYS_PREADV2 = 327
LINUX_SYS_PWRITEV2 = 328
LINUX_SYS_EPOLL_CREATE = 213
LINUX_SYS_EPOLL_CREATE1 = 291
LINUX_SYS_EPOLL_CTL = 233
LINUX_SYS_EPOLL_WAIT = 232
LINUX_SYS_EPOLL_PWAIT = 281
LINUX_SYS_EPOLL_PWAIT2 = 441
LINUX_SYS_INOTIFY_INIT = 253
LINUX_SYS_INOTIFY_INIT1 = 294
LINUX_SYS_INOTIFY_ADD_WATCH = 254
LINUX_SYS_INOTIFY_RM_WATCH = 255
LINUX_SYS_FANOTIFY_INIT = 300
LINUX_SYS_FANOTIFY_MARK = 301
LINUX_SYS_PIDFD_OPEN = 434
LINUX_SYS_CLONE3 = 435
LINUX_SYS_CLONE = 56
LINUX_SYS_FORK = 57
LINUX_SYS_VFORK = 58
LINUX_SYS_SETXATTR = 188
LINUX_SYS_FSETXATTR = 190
LINUX_SYS_FGETXATTR = 193
LINUX_SYS_FLISTXATTR = 196
LINUX_SYS_FREMOVEXATTR = 199
LINUX_SYS_SETXATTRAT = 463
LINUX_SYS_GETXATTRAT = 464
LINUX_SYS_LISTXATTRAT = 465
LINUX_SYS_REMOVEXATTRAT = 466
LINUX_SYS_BPF = 321
LINUX_SYS_IO_URING_SETUP = 425
LINUX_SYS_IO_URING_ENTER = 426
LINUX_SYS_IO_URING_REGISTER = 427
LINUX_SYS_ADD_KEY = 248
LINUX_SYS_REQUEST_KEY = 249
LINUX_SYS_KEYCTL = 250
LINUX_SYS_FUTEX2_WAIT = 455
LINUX_SYS_FUTEX_WAITV = 449
LINUX_SYS_SHMGET = 29
LINUX_SYS_SHMAT = 30
LINUX_SYS_SHMCTL = 31
LINUX_SYS_SEMGET = 64
LINUX_SYS_SEMOP = 65
LINUX_SYS_SEMCTL = 66
LINUX_SYS_SHMDT = 67
LINUX_SYS_MSGGET = 68
LINUX_SYS_MSGSND = 69
LINUX_SYS_MSGRCV = 70
LINUX_SYS_MSGCTL = 71
LINUX_SYS_SEMTIMEDOP = 220
LINUX_SYS_MQ_OPEN = 240
LINUX_SYS_MQ_UNLINK = 241
LINUX_SYS_MQ_TIMEDSEND = 242
LINUX_SYS_MQ_TIMEDRECEIVE = 243
LINUX_SYS_MQ_NOTIFY = 244
LINUX_SYS_MQ_GETSETATTR = 245
LINUX_SYS_SOCKET = 41
LINUX_SYS_SOCKETPAIR = 53
LINUX_SYS_CONNECT = 42
LINUX_SYS_ACCEPT = 43
LINUX_SYS_SENDTO = 44
LINUX_SYS_RECVFROM = 45
LINUX_SYS_SENDMSG = 46
LINUX_SYS_RECVMSG = 47
LINUX_SYS_SHUTDOWN = 48
LINUX_SYS_BIND = 49
LINUX_SYS_LISTEN = 50
LINUX_SYS_GETSOCKNAME = 51
LINUX_SYS_GETPEERNAME = 52
LINUX_SYS_SETSOCKOPT = 54
LINUX_SYS_GETSOCKOPT = 55
LINUX_SYS_ACCEPT4 = 288
LINUX_SYS_RECVMMSG = 299
LINUX_SYS_SENDMMSG = 307
LINUX_SYS_IOPL = 172
LINUX_SYS_IOPERM = 173
LINUX_CAP_SYS_RAWIO = 17
LINUX_SYS_TRUNCATE = 76
LINUX_SYS_RENAME = 82
LINUX_SYS_MKDIR = 83
LINUX_SYS_RMDIR = 84
LINUX_SYS_LINK = 86
LINUX_SYS_UNLINK = 87
LINUX_SYS_CHMOD = 90
LINUX_SYS_CHOWN = 92
LINUX_SYS_LCHOWN = 94
LINUX_SYS_SYMLINK = 88
LINUX_SYS_MKDIRAT = 258
LINUX_SYS_FCHOWNAT = 260
LINUX_SYS_UNLINKAT = 263
LINUX_SYS_RENAMEAT = 264
LINUX_SYS_LINKAT = 265
LINUX_SYS_SYMLINKAT = 266
LINUX_SYS_FCHMODAT = 268
LINUX_SYS_RENAMEAT2 = 316
LINUX_SYS_UTIME = 132
LINUX_SYS_UTIMES = 235
LINUX_SYS_FUTIMESAT = 261
LINUX_SYS_UTIMENSAT = 280
LINUX_SYS_FCHMOD = 91
LINUX_SYS_FCHOWN = 93
LINUX_SYS_CREAT = 85
LINUX_SYS_STAT = 4
LINUX_SYS_LSTAT = 6
LINUX_SYS_GETITIMER = 36
LINUX_ENOTSOCK = 88
LINUX_EAFNOSUPPORT = 97
LINUX_CAP_BPF = 39
LINUX_SYS_LANDLOCK_CREATE_RULESET = 444
LINUX_SYS_LANDLOCK_RESTRICT_SELF = 446
LINUX_SYS_LISTMOUNT = 458
LINUX_SYS_LSM_GET_SELF_ATTR = 459
LINUX_SYS_LSM_LIST_MODULES = 461
LINUX_SYS_NAME_TO_HANDLE_AT = 303
LINUX_SYS_OPEN_BY_HANDLE_AT = 304
LINUX_CAP_CHOWN = 0
LINUX_CAP_DAC_OVERRIDE = 1
LINUX_CAP_DAC_READ_SEARCH = 2
LINUX_CAP_FOWNER = 3
LINUX_CAP_FSETID = 4
LINUX_ESTALE = 116
LINUX_SYS_PIDFD_SEND_SIGNAL = 424
LINUX_SYS_PIDFD_GETFD = 438
LINUX_SYS_PROCESS_MRELEASE = 448
LINUX_SYS_SET_MEMPOLICY_HOME_NODE = 450
LINUX_CAP_SYS_NICE = 23
LINUX_SYS_GETUID = 102
LINUX_SYS_GETGID = 104
LINUX_SYS_GETEUID = 107
LINUX_SYS_GETEGID = 108
LINUX_SYS_GETPPID = 110
LINUX_SYS_GETTID = 186
LINUX_INIT_PID = 1
LINUX_EBADF = 9
LINUX_EFAULT = 14
LINUX_ENOSYS = 38
LINUX_WRITE_MAX_BYTES = 4096
LINUX_SYS_PRLIMIT64 = 302
LINUX_SYS_GETCWD = 79
LINUX_ENOENT = 2
LINUX_SYS_CHDIR = 80
LINUX_NO_FS_PATH_SYSCALLS = (2, 21, 89, 257, 267, 269)  # open access readlink openat readlinkat faccessat
LINUX_SYS_FCHDIR = 81
LINUX_SYS_SCHED_RR_GET_INTERVAL = 148
LINUX_SYS_IOPRIO_SET = 251
LINUX_SYS_IOPRIO_GET = 252
LINUX_SYS_GET_ROBUST_LIST = 274
LINUX_SYS_SETUID = 105
LINUX_SYS_SETGID = 106
LINUX_SYS_SETGROUPS = 116
LINUX_SYS_SETREUID = 113
LINUX_SYS_SETREGID = 114
LINUX_SYS_SETRESUID = 117
LINUX_SYS_SETFSUID = 122
LINUX_SYS_SETFSGID = 123
LINUX_SYS_RSEQ = 334
LINUX_SYS_CLOSE_RANGE = 436
LINUX_SYS_PKEY_MPROTECT = 329
LINUX_SYS_PKEY_ALLOC = 330
LINUX_SYS_PKEY_FREE = 331
LINUX_CLOSE_RANGE_UNSHARE = 2
LINUX_CLOSE_RANGE_CLOEXEC = 4
LINUX_SYS_SETRESGID = 119
LINUX_GROUPS_CAPACITY = 32
LINUX_CAP_SETGID = 6
LINUX_CAP_SYS_ADMIN = 21
LINUX_CAP_SYSLOG = 34
LINUX_CAP_SYS_TTY_CONFIG = 26
LINUX_SYS_VHANGUP = 153
LINUX_SYS_ACCT = 163
LINUX_SYS_UMOUNT2 = 166
LINUX_SYS_PIVOT_ROOT = 155
LINUX_SYS_CHROOT = 161
LINUX_SYS_READAHEAD = 187
LINUX_SYS_FADVISE64 = 221
LINUX_SYS_SYNC_FILE_RANGE = 277
LINUX_SYS_FALLOCATE = 285
LINUX_SYS_UNSHARE = 272
LINUX_SYS_INIT_MODULE = 175
LINUX_SYS_REBOOT = 169
LINUX_SYS_MKNOD = 133
LINUX_SYS_MKNODAT = 259
LINUX_CAP_SYS_BOOT = 22
LINUX_CAP_SYS_PTRACE = 19
LINUX_REBOOT_MAGIC1 = 0xFEE1DEAD
LINUX_REBOOT_MAGIC2 = (672274793, 85072278, 369367448, 537993216)
LINUX_SYS_DELETE_MODULE = 176
LINUX_SYS_FINIT_MODULE = 313
LINUX_CAP_SYS_MODULE = 16
LINUX_ENOEXEC = 8
LINUX_SYS_SETNS = 308
LINUX_UNSHARE_NOOP_FLAGS = 0x00050F00
LINUX_ENODEV = 19
LINUX_EOPNOTSUPP = 95
LINUX_SYS_SWAPON = 167
LINUX_SYS_SWAPOFF = 168
LINUX_UMOUNT_FLAGS = 15
LINUX_CAP_SYS_PACCT = 20
LINUX_SYS_SYSLOG = 103
LINUX_SYSLOG_BUFFER = 4096
LINUX_SYS_SETHOSTNAME = 170
LINUX_SYS_SETDOMAINNAME = 171
LINUX_UTS_NAME_MAX = 64
LINUX_CAP_SETUID = 7
LINUX_ENOTDIR = 20
LINUX_ELOOP = 40
LINUX_EISDIR = 21
LINUX_SYS_CLOSE = 3
LINUX_SYS_OPEN = 2
LINUX_SYS_OPENAT = 257
LINUX_AT_FDCWD = -100
LINUX_FD_EXT4_READ = 0x08
LINUX_FD_EXT4_DIR = 0x04
LINUX_EXT4_FD_COUNT = 8
LINUX_EXT4_DIR_FD_COUNT = 4
LINUX_EXT4_FILE_FD_BASE = LINUX_EXT4_DIR_FD_COUNT
LINUX_EXT4_FILE_FD_COUNT = LINUX_EXT4_FD_COUNT - LINUX_EXT4_FILE_FD_BASE
LINUX_O_LARGEFILE = 0x8000
LINUX_O_NOCTTY = 0x100
LINUX_O_DIRECTORY = 0x10000
LINUX_O_NOFOLLOW = 0x20000
LINUX_EROFS = 30
LINUX_SYS_READ = 0
LINUX_SYS_FUTEX = 202
LINUX_SYS_SIGALTSTACK = 131
LINUX_SYS_POLL = 7
LINUX_SYS_GETRUSAGE = 98
LINUX_SYS_FCNTL = 72
LINUX_SYS_SYSINFO = 99
LINUX_SYS_TIMES = 100
LINUX_SYS_CLOCK_GETRES = 229
LINUX_SYS_TIME = 201
LINUX_SYS_GETTIMEOFDAY = 96
LINUX_SYS_SETTIMEOFDAY = 164
LINUX_SYS_ADJTIMEX = 159
LINUX_SYS_CLOCK_ADJTIME = 305
LINUX_TIMEX_SIZE = 208
LINUX_TIME_ERROR = 5
LINUX_SYS_CLOCK_NANOSLEEP = 230
LINUX_SYS_PREAD64 = 17
LINUX_SYS_PWRITE64 = 18
LINUX_SYS_PREADV = 295
LINUX_SYS_PWRITEV = 296
LINUX_SYS_READV = 19
LINUX_SYS_KILL = 62
LINUX_SYS_TKILL = 200
LINUX_SYS_TGKILL = 234
LINUX_SYS_DUP = 32
LINUX_SYS_DUP2 = 33
LINUX_SYS_DUP3 = 292
LINUX_SYS_RT_SIGPENDING = 127
LINUX_SIGSET_BYTES = 8
LINUX_SYS_GETPRIORITY = 140
LINUX_SYS_SETPRIORITY = 141
LINUX_PRIO_USER = 2
LINUX_NICE_MIN = -20
LINUX_NICE_MAX = 19
LINUX_SYS_SCHED_GETPARAM = 143
LINUX_SYS_SCHED_GETSCHEDULER = 145
LINUX_SYS_SCHED_GET_PRIORITY_MAX = 146
LINUX_SYS_SCHED_GET_PRIORITY_MIN = 147
LINUX_SCHED_RR = 2
LINUX_SCHED_IDLE = 5
LINUX_RT_PRIORITY_MAX = 99
LINUX_SYS_PRCTL = 157
LINUX_PR_SET_NAME = 15
LINUX_PR_GET_NAME = 16
LINUX_TASK_COMM_LEN = 16
LINUX_SYS_GETGROUPS = 115
LINUX_SYS_GETRESUID = 118
LINUX_SYS_GETRESGID = 120
LINUX_SYS_GETRLIMIT = 97
LINUX_SYS_SETRLIMIT = 160
LINUX_SYS_WAIT4 = 61
LINUX_SYS_WAITID = 247
LINUX_ECHILD = 10
LINUX_WAIT4_VALID_OPTIONS = 0xE000000B
LINUX_WAITID_VALID_OPTIONS = 0xE100000F
LINUX_WAITID_EVENT_OPTIONS = 0x0000000E
LINUX_P_PIDFD = 3
LINUX_SYS_NEWFSTATAT = 262
LINUX_AT_EMPTY_PATH = 0x1000
LINUX_NEWFSTATAT_VALID_FLAGS = 0x1900
LINUX_AT_SYMLINK_NOFOLLOW = 0x100
LINUX_SYS_STATX = 332
LINUX_STATX_SIZE = 256
LINUX_STATX_VALID_FLAGS = 0x7900
LINUX_AT_STATX_SYNC_TYPE = 0x6000
LINUX_STATX_RESERVED = 0x80000000
LINUX_STATX_BASIC_STATS = 0x7FF
LINUX_TTY_RDEV_MAJOR = 136
LINUX_SYS_GETCPU = 309
LINUX_SYS_MEMBARRIER = 324
LINUX_MEMBARRIER_SUPPORTED = 25
LINUX_SYS_SCHED_SETAFFINITY = 203
LINUX_SYS_SCHED_SETPARAM = 142
LINUX_SYS_SCHED_SETSCHEDULER = 144
LINUX_SCHED_RESET_ON_FORK = 0x40000000
LINUX_SYS_SETPGID = 109
LINUX_SYS_SETSID = 112
LINUX_SYS_PERSONALITY = 135
LINUX_SYS_FLOCK = 73
LINUX_SYS_FTRUNCATE = 77
LINUX_SYS_MINCORE = 27
LINUX_SYS_FSYNC = 74
LINUX_SYS_FDATASYNC = 75
LINUX_SYS_SYNC = 162
LINUX_SYS_SYNCFS = 306
LINUX_PERSONALITY_QUERY = 0xFFFFFFFF
LINUX_SYS_MLOCK = 149
LINUX_SYS_MUNLOCK = 150
LINUX_SYS_MLOCKALL = 151
LINUX_SYS_MUNLOCKALL = 152
LINUX_SYS_MLOCK2 = 325
LINUX_SYS_MSYNC = 26
LINUX_SYS_CAPGET = 125
LINUX_CAPABILITY_VERSION_3 = 0x20080522
LINUX_CAP_LOW_ALL = 0xFFFFFFFF
LINUX_CAP_HIGH_ALL = 0x000001FF
LINUX_SYS_CAPSET = 126
LINUX_CAP_ALL = (LINUX_CAP_HIGH_ALL << 32) | LINUX_CAP_LOW_ALL
LINUX_CAP_SETPCAP = 8
LINUX_CAP_LAST_CAP = 40
LINUX_TCGETS = 0x5401
LINUX_TCSETS = 0x5402
LINUX_TCSETSF = 0x5404
LINUX_TIOCGPGRP = 0x540F
LINUX_TIOCGWINSZ = 0x5413
LINUX_TERMIOS_SIZE = 36
LINUX_TIOCSPGRP = 0x5410
LINUX_TIOCSWINSZ = 0x5414
LINUX_FIONREAD = 0x541B
LINUX_TIOCGSID = 0x5429
LINUX_F_DUPFD = 0
LINUX_F_DUPFD_CLOEXEC = 1030
LINUX_FD_CLOEXEC = 1
LINUX_SYS_PIPE = 22
LINUX_SYS_PIPE2 = 293
LINUX_O_NONBLOCK = 0x800
LINUX_EPIPE = 32
LINUX_ENFILE = 23
LINUX_SIGPIPE = 13
LINUX_PIPE_COUNT = 8
LINUX_PIPE_CAPACITY = 4096
LINUX_POLLIN = 1
LINUX_POLLERR = 8
LINUX_POLLHUP = 0x10
LINUX_F_SETFL = 4
LINUX_SYS_EVENTFD = 284
LINUX_SYS_EVENTFD2 = 290
LINUX_EFD_SEMAPHORE = 1
LINUX_EVENTFD_COUNT = 8
LINUX_EVENTFD_MAX = (1 << 64) - 2


@dataclass
class BootstrapEventfd:
    counter: int = 0
    semaphore: bool = False
    nonblock: bool = False
    refs: int = 0


def linux_fifo_stat_bytes() -> bytes:
    buf = bytearray(linux_tty_stat_bytes())
    buf[24:28] = (0o010600).to_bytes(4, "little")  # S_IFIFO | 0600
    buf[40:48] = bytes(8)                          # st_rdev
    buf[56:64] = (4096).to_bytes(8, "little")      # st_blksize
    return bytes(buf)


def linux_anon_stat_bytes() -> bytes:
    # M288: an anonymous inode (eventfd): mode 0600 with no type bits.
    buf = bytearray(linux_fifo_stat_bytes())
    buf[24:28] = (0o600).to_bytes(4, "little")
    return bytes(buf)


def linux_anon_statx_bytes() -> bytes:
    buf = bytearray(linux_fifo_statx_bytes())
    buf[28:30] = (0o600).to_bytes(2, "little")
    return bytes(buf)


def linux_ext4_file_statx_bytes(opened: "BootstrapRegularFile") -> bytes:
    """Linux x86-64 statx layout for the cached ext4 regular file."""
    buf = bytearray(linux_fifo_statx_bytes())
    buf[4:8] = opened.block_size.to_bytes(4, "little")
    buf[16:20] = opened.nlink.to_bytes(4, "little")
    buf[20:24] = opened.uid.to_bytes(4, "little")
    buf[24:28] = opened.gid.to_bytes(4, "little")
    buf[28:30] = opened.mode.to_bytes(2, "little")
    buf[32:40] = opened.inode.to_bytes(8, "little")
    buf[40:48] = len(opened.data).to_bytes(8, "little")
    buf[48:56] = opened.blocks.to_bytes(8, "little")
    buf[128:132] = bytes(4)
    return bytes(buf)


def linux_ext4_dir_statx_bytes(opened: "BootstrapDirectory") -> bytes:
    """Linux x86-64 statx layout for the cached ext4 root directory."""
    buf = bytearray(linux_fifo_statx_bytes())
    buf[4:8] = opened.block_size.to_bytes(4, "little")
    buf[16:20] = opened.nlink.to_bytes(4, "little")
    buf[20:24] = opened.uid.to_bytes(4, "little")
    buf[24:28] = opened.gid.to_bytes(4, "little")
    buf[28:30] = opened.mode.to_bytes(2, "little")
    buf[32:40] = opened.inode.to_bytes(8, "little")
    buf[40:48] = opened.size.to_bytes(8, "little")
    buf[48:56] = opened.blocks.to_bytes(8, "little")
    buf[128:132] = bytes(4)
    return bytes(buf)


def linux_fifo_statx_bytes() -> bytes:
    buf = bytearray(linux_tty_statx_bytes())
    buf[4:8] = (4096).to_bytes(4, "little")
    buf[28:30] = (0o010600).to_bytes(2, "little")
    buf[128:132] = bytes(4)
    return bytes(buf)


EXT4_EXT_MAGIC = 0xF30A
EXT4_EXT_HEADER_SIZE = 12
EXT4_EXTENT_SIZE = 12
EXT4_EXTENT_ROOT_MAX = 4
EXT4_EXTENT_MAX_DEPTH = 5
EXT4_EXTENT_INITIALIZED_MAX = 0x8000
EXT4_BLOCK_NUMBER_MAX = 0x0000FFFFFFFFFFFF


def ext4_filesystem_block_to_lba(
    filesystem_block: int,
    filesystem_block_count: int,
    lba_shift: int,
) -> int:
    """Convert a bounded ext4 filesystem block to its first 512-byte NVMe LBA."""
    if (
        isinstance(filesystem_block_count, bool)
        or not isinstance(filesystem_block_count, int)
        or not 0 < filesystem_block_count <= 0xFFFFFFFFFFFFFFFF
    ):
        raise ValueError("filesystem block count must be a nonzero unsigned 64-bit integer")
    if (
        isinstance(filesystem_block, bool)
        or not isinstance(filesystem_block, int)
        or not 0 <= filesystem_block <= 0xFFFFFFFFFFFFFFFF
        or filesystem_block >= filesystem_block_count
    ):
        raise ValueError("filesystem block is outside s_blocks_count")
    if isinstance(lba_shift, bool) or not isinstance(lba_shift, int) or not 0 <= lba_shift <= 3:
        raise ValueError("ext4 block-to-LBA shift must be between zero and three")
    if filesystem_block > (0xFFFFFFFFFFFFFFFF >> lba_shift):
        raise ValueError("filesystem block to NVMe LBA conversion overflows")
    return filesystem_block << lba_shift


def ext4_map_extent_block(
    inode_i_block: bytes | bytearray | memoryview,
    logical_block: int,
    *,
    filesystem_block_count: int,
    block_size: int = 4096,
    read_block: Callable[[int], bytes] | None = None,
) -> int | None:
    """Return a physical block or None for a hole, raising on corrupt metadata.

    Validate every entry of each visited node, reading only the selected
    branch. A non-root node must start at its parent's key and stay inside
    the half-open interval assigned to that subtree.
    """
    if not isinstance(inode_i_block, (bytes, bytearray, memoryview)):
        raise ValueError("inode extent root must be bytes-like")
    data = bytes(inode_i_block)
    if len(data) != EXT4_EXT_HEADER_SIZE + EXT4_EXTENT_ROOT_MAX * EXT4_EXTENT_SIZE:
        raise ValueError("inode i_block extent root must be exactly 60 bytes")
    if type(logical_block) is not int or not 0 <= logical_block <= 0xFFFFFFFF:
        raise ValueError("logical block must be an unsigned 32-bit integer")
    if type(filesystem_block_count) is not int or not 0 < filesystem_block_count < 1 << 64:
        raise ValueError("invalid filesystem block count")
    if type(block_size) is not int or block_size not in (1024, 2048, 4096):
        raise ValueError("invalid ext4 block size")

    depth = struct.unpack_from("<H", data, 6)[0]
    if depth > EXT4_EXTENT_MAX_DEPTH or (depth and read_block is None):
        raise ValueError("unsupported extent tree")
    lower, upper = 0, 1 << 32
    visited: set[int] = set()
    while True:
        magic, entries, maximum, actual_depth, _ = struct.unpack_from("<HHHHI", data)
        if magic != EXT4_EXT_MAGIC or actual_depth != depth:
            raise ValueError("bad extent node magic or depth")
        capacity = (len(data) - EXT4_EXT_HEADER_SIZE) // EXT4_EXTENT_SIZE
        if not 1 <= maximum <= capacity or entries > maximum:
            raise ValueError("invalid extent node count or capacity")
        if not entries:
            if depth or visited:
                raise ValueError("empty index or external leaf")
            return None
        if visited and struct.unpack_from("<I", data, EXT4_EXT_HEADER_SIZE)[0] != lower:
            raise ValueError("child does not start at the parent key")
        if not depth:
            break

        selected = None
        children = set()
        previous_key = lower - 1
        next_key = upper
        for index in range(entries):
            key, lo, hi, _ = struct.unpack_from(
                "<IIHH", data, EXT4_EXT_HEADER_SIZE + index * EXT4_EXTENT_SIZE
            )
            child = (hi << 32) | lo
            if not previous_key < key < upper:
                raise ValueError("unordered or out-of-range index key")
            if not 0 < child < filesystem_block_count or child in visited or child in children:
                raise ValueError("invalid or repeated extent node reference")
            children.add(child)
            if key <= logical_block:
                selected, lower = child, key
            else:
                next_key = min(next_key, key)
            previous_key = key
        if selected is None:
            return None

        upper = next_key
        visited.add(selected)
        depth -= 1
        try:
            data = read_block(selected)
        except (KeyError, OSError) as exc:
            raise ValueError("extent node read failed") from exc
        if not isinstance(data, bytes) or len(data) != block_size:
            raise ValueError("incomplete extent node read")

    previous_end = lower
    mapped_block = None
    for index in range(entries):
        start, length, hi, lo = struct.unpack_from(
            "<IHHI", data, EXT4_EXT_HEADER_SIZE + index * EXT4_EXTENT_SIZE
        )
        if not 1 <= length <= EXT4_EXTENT_INITIALIZED_MAX:
            raise ValueError("zero-length or unwritten ext4 extent")
        if start < previous_end or start + length > upper:
            raise ValueError("overlapping or out-of-range logical extent")
        previous_end = start + length
        physical = (hi << 32) | lo
        end = physical + length
        if not physical or end - 1 > EXT4_BLOCK_NUMBER_MAX or end > filesystem_block_count:
            raise ValueError("physical extent outside the filesystem")
        if any(physical <= node < end for node in visited):
            raise ValueError("extent data aliases a visited tree node")
        if start <= logical_block < previous_end:
            mapped_block = physical + logical_block - start
    return mapped_block


def ext4_map_extent_leaf_block(
    inode_i_block: bytes | bytearray | memoryview,
    logical_block: int,
    *,
    filesystem_block_count: int | None = None,
) -> int | None:
    """Inline-only interface for callers without a block reader."""
    return ext4_map_extent_block(
        inode_i_block, logical_block,
        filesystem_block_count=(1 << 48 if filesystem_block_count is None else filesystem_block_count),
    )


def ext4_lookup_dirent_inode(
    directory_block: bytes | bytearray | memoryview,
    name: bytes,
    valid_size: int | None = None,
) -> int | None:
    """Return the first matching inode, None if absent, or raise on corruption.

    The entire bounded record chain is validated before a match is returned.
    This mirrors the kernel parser for FILETYPE entries in blocks up to 4 KiB.
    """
    if not isinstance(directory_block, (bytes, bytearray, memoryview)):
        raise ValueError("directory block must be bytes-like")
    data = bytes(directory_block)
    if not data or len(data) > 4096:
        raise ValueError("directory block must contain 1..4096 bytes")
    if (
        not isinstance(name, bytes)
        or not name
        or len(name) > 255
        or b"\0" in name
        or b"/" in name
    ):
        raise ValueError("directory name must be one nonempty ext4 component")
    limit = len(data) if valid_size is None else valid_size
    if not isinstance(limit, int) or limit <= 0 or limit > len(data):
        raise ValueError("valid directory size is outside the supplied block")
    offset = 0
    found_inode = None
    while offset < limit:
        remaining = limit - offset
        if remaining < 8:
            raise ValueError("truncated ext4 directory entry header")
        inode, rec_len, name_len, _file_type = struct.unpack_from("<IHBB", data, offset)
        if rec_len < 12 or rec_len & 3 or rec_len > remaining:
            raise ValueError("invalid ext4 directory record length")
        if 8 + name_len > rec_len:
            raise ValueError("ext4 directory name exceeds its record")
        if (
            found_inode is None
            and inode
            and name_len == len(name)
            and data[offset + 8:offset + 8 + name_len] == name
        ):
            found_inode = inode
        offset += rec_len
    return found_inode


@dataclass
class BootstrapRegularFile:
    data: bytes
    offset: int = 0
    refs: int = 0
    inode: int = 12
    mode: int = 0o100644
    uid: int = 0
    gid: int = 0
    nlink: int = 1
    blocks: int = 8
    block_size: int = 4096
    status_flags: int = 0


@dataclass
class BootstrapDirectory:
    inode: int = 2
    mode: int = 0o040755
    uid: int = 0
    gid: int = 0
    nlink: int = 5  # ., .. plus /bin, /tests, and mkfs.ext4's /lost+found
    size: int = 4096
    blocks: int = 8
    block_size: int = 4096
    offset: int = 0
    refs: int = 0
    status_flags: int = 0


def linux_ext4_stat_bytes(opened: BootstrapRegularFile) -> bytes:
    """Linux x86-64 stat layout for the pinned /hello.txt fixture."""
    buf = bytearray(LINUX_STAT_SIZE)
    buf[8:16] = opened.inode.to_bytes(8, "little")
    buf[16:24] = opened.nlink.to_bytes(8, "little")
    buf[24:28] = opened.mode.to_bytes(4, "little")
    buf[28:32] = opened.uid.to_bytes(4, "little")
    buf[32:36] = opened.gid.to_bytes(4, "little")
    buf[48:56] = len(opened.data).to_bytes(8, "little")
    buf[56:60] = opened.block_size.to_bytes(4, "little")
    buf[64:72] = opened.blocks.to_bytes(8, "little")
    return bytes(buf)


def linux_ext4_node_stat_bytes(node: Ext4Node, block_size: int) -> bytes:
    """M397: Linux x86-64 stat layout for any ext4 snapshot row."""
    buf = bytearray(LINUX_STAT_SIZE)
    buf[8:16] = node.inode.to_bytes(8, "little")
    buf[16:24] = node.nlink.to_bytes(8, "little")
    buf[24:28] = node.mode.to_bytes(4, "little")
    buf[28:32] = node.uid.to_bytes(4, "little")
    buf[32:36] = node.gid.to_bytes(4, "little")
    buf[48:56] = len(node.data).to_bytes(8, "little")
    buf[56:60] = block_size.to_bytes(4, "little")
    buf[64:72] = node.blocks.to_bytes(8, "little")
    for offset, stamp in zip((72, 88, 104), (node.atime, node.mtime, node.ctime)):
        struct.pack_into("<qQ", buf, offset, *stamp)
    return bytes(buf)


def linux_ext4_node_statx_bytes(node: Ext4Node, block_size: int) -> bytes:
    """M397: Linux x86-64 statx basic stats for any ext4 snapshot row."""
    buf = bytearray(LINUX_STATX_SIZE)
    buf[0:4] = LINUX_STATX_BASIC_STATS.to_bytes(4, "little")
    buf[4:8] = block_size.to_bytes(4, "little")
    buf[16:20] = node.nlink.to_bytes(4, "little")
    buf[20:24] = node.uid.to_bytes(4, "little")
    buf[24:28] = node.gid.to_bytes(4, "little")
    buf[28:30] = node.mode.to_bytes(2, "little")
    buf[32:40] = node.inode.to_bytes(8, "little")
    buf[40:48] = len(node.data).to_bytes(8, "little")
    buf[48:56] = node.blocks.to_bytes(8, "little")
    for offset, stamp in zip((64, 112, 96), (node.atime, node.mtime, node.ctime)):
        struct.pack_into("<qII", buf, offset, *stamp, 0)
    return bytes(buf)


def linux_ext4_dir_stat_bytes(opened: BootstrapDirectory) -> bytes:
    """Linux x86-64 stat layout for the cached ext4 root directory."""
    buf = bytearray(LINUX_STAT_SIZE)
    buf[8:16] = opened.inode.to_bytes(8, "little")
    buf[16:24] = opened.nlink.to_bytes(8, "little")
    buf[24:28] = opened.mode.to_bytes(4, "little")
    buf[28:32] = opened.uid.to_bytes(4, "little")
    buf[32:36] = opened.gid.to_bytes(4, "little")
    buf[48:56] = opened.size.to_bytes(8, "little")
    buf[56:60] = opened.block_size.to_bytes(4, "little")
    buf[64:72] = opened.blocks.to_bytes(8, "little")
    return bytes(buf)


def linux_ext4_validate_nvme_namespace(
    identify_data: bytes,
    filesystem_block_count: int,
    lbas_per_filesystem_block: int,
) -> int:
    """Return NSZE when namespace format/capacity can host the ext4 volume."""
    if len(identify_data) != 4096:
        return -LINUX_EIO
    if not 0 < filesystem_block_count <= 0xFFFFFFFFFFFFFFFF:
        return -LINUX_EIO
    if lbas_per_filesystem_block not in (2, 4, 8):
        return -LINUX_EIO
    namespace_size = int.from_bytes(identify_data[0:8], "little")
    namespace_capacity = int.from_bytes(identify_data[8:16], "little")
    namespace_utilization = int.from_bytes(identify_data[16:24], "little")
    if (
        not namespace_size
        or not namespace_capacity
        or namespace_capacity > namespace_size
        or namespace_utilization > namespace_capacity
    ):
        return -LINUX_EIO
    namespace_features = identify_data[24]
    # Accept the legacy hint and OPTPERF_ALL, keeping the other high
    # feature bits outside the bootstrap driver's supported subset.
    if namespace_features & 0xC0 or namespace_features & 0x30 == 0x20:
        return -LINUX_EIO
    if not (namespace_features & 0x01) and namespace_capacity != namespace_size:
        return -LINUX_EIO
    maximum_format = identify_data[25]
    if maximum_format > 15:
        return -LINUX_EIO
    formatted_lba = identify_data[26]
    if formatted_lba & 0xF0:  # reserved bits or extended metadata
        return -LINUX_EIO
    format_index = formatted_lba & 0x0F
    if format_index > maximum_format:
        return -LINUX_EIO
    format_offset = 128 + format_index * 4
    metadata_size = int.from_bytes(identify_data[format_offset:format_offset + 2], "little")
    data_size_shift = identify_data[format_offset + 2]
    if metadata_size != 0 or data_size_shift != 9:
        return -LINUX_EIO
    filesystem_lbas = filesystem_block_count * lbas_per_filesystem_block
    if filesystem_lbas > 0xFFFFFFFFFFFFFFFF or filesystem_lbas > namespace_size:
        return -LINUX_EIO
    return namespace_size


def linux_ext4_block_to_lba(
    block: int,
    block_count: int,
    lba_shift: int,
) -> int:
    """Convert one in-range ext4 block to an NVMe LBA without overflow."""
    if not 0 <= block <= 0xFFFFFFFFFFFFFFFF:
        return -LINUX_EIO
    if not 0 < block_count <= 0xFFFFFFFFFFFFFFFF or block >= block_count:
        return -LINUX_EIO
    if not 1 <= lba_shift <= 3:
        return -LINUX_EIO
    if block > (0xFFFFFFFFFFFFFFFF >> lba_shift):
        return -LINUX_EIO
    return block << lba_shift


def linux_ext4_first_extent_block(
    inode_block_area: bytes,
    *,
    block_count: int | None = None,
    block_size: int = 4096,
    read_block: Callable[[int], bytes] | None = None,
) -> int:
    """The bootstrap file and directory both require a mapped block zero."""
    try:
        physical = ext4_map_extent_block(
            inode_block_area, 0, block_size=block_size, read_block=read_block,
            filesystem_block_count=(1 << 48 if block_count is None else block_count),
        )
    except ValueError:
        return -LINUX_EIO
    return physical if physical is not None else -LINUX_EIO


EXT4_OS_LINUX = 0
EXT4_FEATURE_INCOMPAT_FILETYPE = 0x02
EXT4_FEATURE_INCOMPAT_EXTENTS = 0x40
EXT4_FEATURE_INCOMPAT_64BIT = 0x80
EXT4_FEATURE_INCOMPAT_FLEX_BG = 0x200
EXT4_FEATURE_INCOMPAT_CSUM_SEED = 0x2000
EXT4_FEATURE_RO_COMPAT_BIGALLOC = 0x0200
EXT4_FEATURE_INCOMPAT_SUPPORTED = (
    EXT4_FEATURE_INCOMPAT_FILETYPE
    | EXT4_FEATURE_INCOMPAT_EXTENTS
    | EXT4_FEATURE_INCOMPAT_64BIT
    | EXT4_FEATURE_INCOMPAT_FLEX_BG
    | EXT4_FEATURE_INCOMPAT_CSUM_SEED
)


def linux_ext4_validate_creator_os(creator_os: int) -> int:
    """Require Linux inode osd2 semantics for the cached UID/GID decoder."""
    if not 0 <= creator_os <= 0xFFFFFFFF or creator_os != EXT4_OS_LINUX:
        return -LINUX_EIO
    return 0


def linux_ext4_validate_incompat_features(
    features: int, ro_compat_features: int = 0,
) -> int:
    """Validate supported incompat bits and layout-sensitive ro-compat bits."""
    if not 0 <= features <= 0xFFFFFFFF:
        return -LINUX_EIO
    if not features & EXT4_FEATURE_INCOMPAT_EXTENTS:
        return -LINUX_EIO
    if features & ~EXT4_FEATURE_INCOMPAT_SUPPORTED:
        return -LINUX_EIO
    if not 0 <= ro_compat_features <= 0xFFFFFFFF:
        return -LINUX_EIO
    if ro_compat_features & EXT4_FEATURE_RO_COMPAT_BIGALLOC:
        return -LINUX_EIO
    if (
        features & EXT4_FEATURE_INCOMPAT_CSUM_SEED
        and not ro_compat_features & 0x0400
    ):
        return -LINUX_EIO
    return 0


EXT4_INODE_HUGE_FILE_FL = 0x00040000
EXT4_FEATURE_RO_COMPAT_HUGE_FILE = 0x0008


def linux_ext4_inode_blocks_512(
    inode: bytes, block_size: int, ro_compat_features: int,
) -> int:
    """Decode Linux ext4 i_blocks into the 512-byte units used by stat."""
    if (
        len(inode) < 128
        or block_size not in (1024, 2048, 4096)
        or not 0 <= ro_compat_features <= 0xFFFFFFFF
    ):
        return -LINUX_EIO
    blocks = int.from_bytes(inode[0x1C:0x20], "little")
    blocks |= int.from_bytes(inode[0x74:0x76], "little") << 32
    flags = int.from_bytes(inode[0x20:0x24], "little")
    if flags & EXT4_INODE_HUGE_FILE_FL:
        if not ro_compat_features & EXT4_FEATURE_RO_COMPAT_HUGE_FILE:
            return -LINUX_EIO
        blocks *= block_size // 512
    return blocks


def linux_ext4_inode_owner_ids(inode: bytes) -> tuple[int, int] | int:
    """Decode Linux ext4's 32-bit UID/GID from the base inode record."""
    if len(inode) < 128:
        return -LINUX_EIO
    uid = int.from_bytes(inode[0x02:0x04], "little")
    uid |= int.from_bytes(inode[0x78:0x7A], "little") << 16
    gid = int.from_bytes(inode[0x18:0x1A], "little")
    gid |= int.from_bytes(inode[0x7A:0x7C], "little") << 16
    return uid, gid


def linux_ext4_inode_location(
    inode_number: int,
    inode_count: int,
    inodes_per_group: int,
    inode_size: int,
    block_size: int,
    descriptor_size: int,
    inode_table_start: int,
    filesystem_block_count: int,
) -> tuple[int, int] | int:
    """Return an inode-table (physical block, byte offset), or -EIO.

    This models the bounded single-block group-descriptor cache and prevents
    32-bit multiplication from aliasing a distant group or inode onto an
    earlier inode-table location.
    """
    u32_max = 0xFFFFFFFF
    u64_max = 0xFFFFFFFFFFFFFFFF
    if (
        not 1 <= inode_number <= u32_max
        or not 1 <= inode_count <= u32_max
        or inode_number > inode_count
        or not 1 <= inodes_per_group <= u32_max
        or block_size not in (1024, 2048, 4096)
        or not 128 <= inode_size <= block_size
        or block_size % inode_size
        or inodes_per_group < block_size // inode_size
        or inodes_per_group > block_size * 8
        or descriptor_size < 32
        or descriptor_size > 1024
        or (descriptor_size != 32 and (descriptor_size < 64 or descriptor_size % 8))
        or descriptor_size & (descriptor_size - 1)
        or not 1 <= inode_table_start <= u64_max
        or not 1 <= filesystem_block_count <= u64_max
    ):
        return -LINUX_EIO

    group, index = divmod(inode_number - 1, inodes_per_group)
    descriptor_offset = group * descriptor_size
    if descriptor_offset + descriptor_size > block_size:
        return -LINUX_EIO

    inode_byte_offset = index * inode_size
    table_block_offset, within_block = divmod(inode_byte_offset, block_size)
    if within_block + inode_size > block_size:
        return -LINUX_EIO
    if table_block_offset > u64_max - inode_table_start:
        return -LINUX_EIO
    physical_block = inode_table_start + table_block_offset
    if physical_block >= filesystem_block_count:
        return -LINUX_EIO
    return physical_block, within_block


def linux_ext4_dirent64_entries(
    directory_block: bytes,
    directory_size: int,
    *,
    has_filetype: bool = True,
    inode_count: int | None = None,
    block_size: int = 4096,
    cursor: int = 0,
) -> list[tuple[int, int, bytes]]:
    """Return (source offset, next live cookie, linux_dirent64) after a full scan."""
    records = ext4_directory_records(
        directory_block, directory_size, has_filetype=has_filetype,
        inode_count=inode_count, block_size=block_size,
    )
    if cursor != directory_size and not any(row[0] == cursor for row in records):
        raise ValueError("invalid directory cursor")
    live = [row for row in records if row[1] and row[0] >= cursor]
    ext4_to_linux_type = (0, 8, 4, 2, 6, 1, 12, 10)
    entries = []
    for index, (offset, inode, file_type, name) in enumerate(live):
        cookie = live[index + 1][0] if index + 1 < len(live) else directory_size
        reclen = (20 + len(name) + 7) & ~7
        header = struct.pack("<QqHB", inode, cookie, reclen, ext4_to_linux_type[file_type])
        entries.append((offset, cookie, (header + name).ljust(reclen, b"\0")))
    return entries


def linux_ext4_root_lookup(
    directory_block: bytes,
    directory_size: int,
    name: bytes,
    *,
    has_filetype: bool = True,
    inode_count: int | None = None,
    block_size: int = 4096,
) -> int:
    """Return a root dirent inode, -ENOENT for a miss, or -EIO for bad records."""
    if not name or len(name) > LINUX_NAME_MAX:
        return -LINUX_ENOENT
    try:
        records = ext4_directory_records(
            directory_block, directory_size, has_filetype=has_filetype,
            inode_count=inode_count, block_size=block_size,
        )
    except ValueError:
        return -LINUX_EIO
    for _, inode, _, entry_name in records:
        if inode and entry_name == name:
            return inode
    return -LINUX_ENOENT


LINUX_EXT4_ROOT_DIRECTORY_SIZE = 4096


def linux_ext4_fixture_root_directory() -> bytes:
    """Build a minimal valid root block containing the cached hello.txt inode."""
    block = bytearray(LINUX_EXT4_ROOT_DIRECTORY_SIZE)
    entries = (
        (2, b".", 12, 2),
        (2, b"..", 12, 2),
        (12, b"hello.txt", LINUX_EXT4_ROOT_DIRECTORY_SIZE - 24, 1),
    )
    offset = 0
    for inode, name, record_length, file_type in entries:
        struct.pack_into("<IHB", block, offset, inode, record_length, len(name))
        block[offset + 7] = file_type
        block[offset + 8:offset + 8 + len(name)] = name
        offset += record_length
    return bytes(block)


@dataclass
class BootstrapPipe:
    data: bytearray = field(default_factory=bytearray)
    readers: int = 1
    writers: int = 1
    nonblock_read: bool = False
    nonblock_write: bool = False
# M283: a sane serial terminal: ICRNL|IXON, OPOST|ONLCR, B38400|CS8|CREAD|HUPCL,
# ISIG|ICANON|ECHO|ECHOE|ECHOK|ECHOCTL|ECHOKE|IEXTEN, line 0, then c_cc[19].
LINUX_DEFAULT_TERMIOS = (
    (0x500).to_bytes(4, "little") + (0x5).to_bytes(4, "little")
    + (0xBF).to_bytes(4, "little") + (0x8A3B).to_bytes(4, "little")
    + b"\0" + bytes([3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0, 0, 0])
)
LINUX_O_CLOEXEC = 0x80000
LINUX_EMFILE = 24
LINUX_NSIG = 64
LINUX_SIG_IGN = 1
# Signals whose default action is to ignore (SIGCHLD, SIGCONT, SIGURG, SIGWINCH)
# or to stop (SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU: no job control yet).
LINUX_DEFAULT_NO_TERMINATE = (17, 18, 23, 28, 19, 20, 21, 22)
LINUX_TIMER_ABSTIME = 1
LINUX_USER_HZ = 100
LINUX_TMS_SIZE = 32
LINUX_SYS_GETPGRP = 111
LINUX_SYS_GETPGID = 121
LINUX_SYS_GETSID = 124
LINUX_SYSINFO_SIZE = 112


def linux_sysinfo_bytes(uptime: int, total_pages: int, free_pages: int) -> bytes:
    buf = bytearray(LINUX_SYSINFO_SIZE)
    buf[0:8] = uptime.to_bytes(8, "little")
    buf[32:40] = total_pages.to_bytes(8, "little")
    buf[40:48] = free_pages.to_bytes(8, "little")
    buf[80:82] = (1).to_bytes(2, "little")  # procs
    buf[104:108] = (4096).to_bytes(4, "little")  # mem_unit: one page
    return bytes(buf)
LINUX_F_GETFD = 1
LINUX_F_SETFD = 2
LINUX_F_GETFL = 3
LINUX_O_RDWR = 2
LINUX_O_TRUNC = 0x200
LINUX_O_CREAT = 0x40
LINUX_O_EXCL = 0x80
LINUX_EEXIST = 17
LINUX_SYS_UMASK = 95
LINUX_RUSAGE_SIZE = 144
LINUX_RUSAGE_WHO = (0, (1 << 64) - 1, 1)  # SELF, CHILDREN (-1), THREAD
LINUX_SYS_SCHED_GETAFFINITY = 204
LINUX_CPUMASK_BYTES = 8
LINUX_POLLOUT = 0x4
LINUX_POLLNVAL = 0x20
LINUX_POLL_MAX_FDS = 1024
LINUX_SS_DISABLE = 2
LINUX_MINSIGSTKSZ = 2048
LINUX_STACK_T_SIZE = 24
LINUX_FUTEX_WAIT = 0
LINUX_FUTEX_WAKE = 1
LINUX_FUTEX_CMD_MASK = 0x7F  # strips FUTEX_PRIVATE_FLAG and FUTEX_CLOCK_REALTIME
LINUX_ETIMEDOUT = 110
LINUX_SYS_MPROTECT = 10
LINUX_SYS_MADVISE = 28
LINUX_SYS_FSTAT = 5
LINUX_SYS_LSEEK = 8
LINUX_SYS_GETDENTS64 = 217
LINUX_DT_UNKNOWN = 0
LINUX_DT_FIFO = 1
LINUX_DT_CHR = 2
LINUX_DT_DIR = 4
LINUX_DT_BLK = 6
LINUX_DT_REG = 8
LINUX_DT_LNK = 10
LINUX_DT_SOCK = 12
LINUX_SEEK_SET = 0
LINUX_SEEK_CUR = 1
LINUX_SEEK_END = 2
LINUX_EOVERFLOW = 75
LINUX_ESPIPE = 29
LINUX_STAT_SIZE = 144
LINUX_TTY_MODE = 0o020620  # S_IFCHR | rw--w----
LINUX_TTY_RDEV = 0x8800  # makedev(136, 0): /dev/pts/0
LINUX_TTY_BLKSIZE = 1024


def linux_tty_statx_bytes() -> bytes:
    buf = bytearray(256)
    buf[0:4] = (0x7FF).to_bytes(4, "little")      # stx_mask: basic stats
    buf[4:8] = (1024).to_bytes(4, "little")       # stx_blksize
    buf[16:20] = (1).to_bytes(4, "little")        # stx_nlink
    buf[28:30] = (0o020620).to_bytes(2, "little") # stx_mode
    buf[128:132] = (136).to_bytes(4, "little")    # stx_rdev_major
    return bytes(buf)


def linux_tty_stat_bytes() -> bytes:
    buf = bytearray(LINUX_STAT_SIZE)
    buf[16:24] = (1).to_bytes(8, "little")  # st_nlink
    buf[24:28] = LINUX_TTY_MODE.to_bytes(4, "little")
    buf[40:48] = LINUX_TTY_RDEV.to_bytes(8, "little")
    buf[56:64] = LINUX_TTY_BLKSIZE.to_bytes(8, "little")
    return bytes(buf)
LINUX_ERANGE = 34
LINUX_ESRCH = 3
LINUX_RLIM_NLIMITS = 16
LINUX_RLIMIT_STACK = 3
LINUX_RLIMIT_NOFILE = 7
LINUX_RLIM_INFINITY = (1 << 64) - 1
LINUX_NOFILE_LIMIT = 1024
ELF64_BOOTSTRAP_STACK_BYTES = 4 * 0x1000


def linux_rlimit(resource: int, stack_bytes: int = ELF64_BOOTSTRAP_STACK_BYTES) -> int:
    if resource == LINUX_RLIMIT_STACK:
        return stack_bytes
    if resource == LINUX_RLIMIT_NOFILE:
        return LINUX_NOFILE_LIMIT
    return LINUX_RLIM_INFINITY


@dataclass
class BootstrapSyscallState:
    """Reference model for the M228 Linux x86-64 system-call table.

    readable_ranges lists the [start, end) extents of the process's readable
    PT_LOAD segments; user_memory maps a segment start to its bytes.
    """

    write_count: int = 0
    exited: bool = False
    exit_status: int | None = None
    initial_break: int = 0
    current_break: int = 0
    # M470: the running process's reserves; 0 means "start at mmap_base".
    mmap_next: int = 0
    heap_base: int = ELF64_BOOTSTRAP_HEAP_BASE
    heap_limit: int = ELF64_BOOTSTRAP_HEAP_LIMIT
    mmap_base: int = ELF64_BOOTSTRAP_MMAP_BASE
    mmap_limit: int = ELF64_BOOTSTRAP_MMAP_LIMIT
    stack_bytes: int = ELF64_BOOTSTRAP_STACK_BYTES
    sigmask: int = 0
    sigactions: dict = field(default_factory=dict)
    fs_base: int = 0
    monotonic_ns: int | None = None
    boot_epoch_seconds: int = 0
    clear_child_tid: int = 0
    robust_list_head: int = 0
    umask: int = 0o022
    nice: int = 0
    membarrier_registered: bool = False
    sched_policy: int = 0
    ioprio: int = 0
    uids: list = field(default_factory=lambda: [0, 0, 0])
    gids: list = field(default_factory=lambda: [0, 0, 0])
    groups: list = field(default_factory=list)
    cad_enabled: bool = False
    mempolicy: int = 0
    timezone: bytes = bytes(8)
    utsname: list = field(default_factory=lambda: list(LINUX_UTSNAME_FIELDS))
    fsids: list = field(default_factory=lambda: [0, 0])
    rseq: tuple = (0, 0, 0)
    personality: int = 0
    cap_effective: int = (0x1FF << 32) | 0xFFFFFFFF
    cap_permitted: int = (0x1FF << 32) | 0xFFFFFFFF
    cap_inheritable: int = 0
    pdeathsig: int = 0
    dumpable: int = 1
    no_new_privs: int = 0
    keepcaps: int = 0
    child_subreaper: int = 0
    thp_disable: int = 0
    timer_slack: int = 50000
    termios: bytes = LINUX_DEFAULT_TERMIOS
    # M285: descriptor table, fd -> close-on-exec flag; every open fd is
    # the serial console terminal.
    fds: dict[int, bool] = field(default_factory=lambda: {0: False, 1: False, 2: False})
    # M286: what each descriptor refers to: "console", or ("r"|"w", pipe).
    fd_kind: dict = field(default_factory=lambda: {0: "console", 1: "console", 2: "console"})
    pipes: dict = field(default_factory=dict)
    eventfds: dict = field(default_factory=dict)
    regular_files: dict[int, BootstrapRegularFile] = field(default_factory=dict)
    directories: dict[int, BootstrapDirectory] = field(default_factory=dict)
    # Directory bytes are contiguous in logical block order.
    root_directory_block: bytes = field(default_factory=linux_ext4_fixture_root_directory)
    root_directory_size: int = LINUX_EXT4_ROOT_DIRECTORY_SIZE
    root_block_size: int = 4096
    root_dirent_has_filetype: bool = True
    root_inode_count: int = 0xFFFFFFFF

    def _directory_source(self, inode: int) -> tuple[bytes, int]:
        if self.namespace is not None:
            data = self.namespace[inode].data
            return data, len(data)
        return self.root_directory_block, self.root_directory_size

    def _root_directory(self, status_flags: int = 0, *, inode: int = 2) -> BootstrapDirectory:
        if self.namespace is not None:
            node = self.namespace[inode]
            return BootstrapDirectory(
                inode=node.inode, mode=node.mode, uid=node.uid, gid=node.gid,
                nlink=node.nlink, size=len(node.data), blocks=node.blocks,
                block_size=self.root_block_size, status_flags=status_flags,
            )
        return BootstrapDirectory(size=self.root_directory_size, block_size=self.root_block_size,
                                  blocks=(self.root_directory_size + 511) // 512,
                                  status_flags=status_flags)

    def _fd_open(self, fd: int, kind, cloexec: bool) -> None:
        self.fds[fd] = cloexec
        self.fd_kind[fd] = kind
        if kind != "console" and kind[0] == "f":
            self.regular_files[kind[1]].refs += 1
        elif kind != "console" and kind[0] == "d":
            self.directories[kind[1]].refs += 1
        elif kind != "console" and kind[0] == "e":
            self.eventfds[kind[1]].refs += 1
        elif kind != "console":
            pipe = self.pipes[kind[1]]
            if kind[0] == "r":
                pipe.readers += 1
            else:
                pipe.writers += 1

    def _fd_close(self, fd: int) -> None:
        kind = self.fd_kind.pop(fd)
        del self.fds[fd]
        if kind != "console" and kind[0] == "f":
            self.regular_files[kind[1]].refs -= 1
            if self.regular_files[kind[1]].refs == 0:
                del self.regular_files[kind[1]]
        elif kind != "console" and kind[0] == "d":
            self.directories[kind[1]].refs -= 1
            if self.directories[kind[1]].refs == 0:
                del self.directories[kind[1]]
        elif kind != "console" and kind[0] == "e":
            self.eventfds[kind[1]].refs -= 1
            if self.eventfds[kind[1]].refs == 0:
                del self.eventfds[kind[1]]
        elif kind != "console":
            pipe = self.pipes[kind[1]]
            if kind[0] == "r":
                pipe.readers -= 1
            else:
                pipe.writers -= 1
            if pipe.readers == 0 and pipe.writers == 0:
                del self.pipes[kind[1]]
    winsize: bytes = (24).to_bytes(2, "little") + (80).to_bytes(2, "little") + bytes(4)
    comm: bytes = b"init"
    total_pages: int = 0
    free_pages: int = 0
    altstack: tuple[int, int, int] = (0, 2, 0)  # (ss_sp, ss_flags, ss_size); SS_DISABLE
    rdrand_available: bool = True
    # M397: the mounted ext4 snapshot. Path stat calls resolve through it;
    # None keeps the root-and-hello.txt view used by older fixtures.
    namespace: dict[int, Ext4Node] | None = None
    cwd_inode: int = 2
    snapshot_dirty: bool = False
    snapshot_data_only: bool = False
    # Optional original inode sizes and logical-to-physical mappings.
    # None represents a hole. Disk blocks include the bytes beyond EOF.
    snapshot_disk_files: dict[int, tuple[int, tuple[int | None, ...]]] = field(default_factory=dict)
    snapshot_disk_blocks: dict[int, bytes] = field(default_factory=dict)
    # None = unsupported allocator layout; a set models verified free bits.
    snapshot_disk_free_blocks: set[int] | None = None
    # Existing single-child depth-one trees, represented by their leaf block.
    # A single physical leaf, or ordered (logical key, physical leaf) pairs.
    snapshot_disk_index_leaves: dict[int, int | tuple[tuple[int, int], ...]] = field(default_factory=dict)
    snapshot_disk_index_parents: dict[int, int | tuple[tuple[int, int], ...]] = field(default_factory=dict)
    snapshot_dirty_inodes: set[int] = field(default_factory=set)
    snapshot_data_dirty_inodes: set[int] = field(default_factory=set)
    snapshot_mode_dirty_inodes: set[int] = field(default_factory=set)
    snapshot_disk_modes: dict[int, int] = field(default_factory=dict)
    snapshot_owner_dirty_inodes: set[int] = field(default_factory=set)
    snapshot_disk_owners: dict[int, tuple[int, int]] = field(default_factory=dict)
    snapshot_disk_xattr_inodes: set[int] = field(default_factory=set)
    snapshot_time_dirty_inodes: set[int] = field(default_factory=set)
    snapshot_ctime_dirty_inodes: set[int] = field(default_factory=set)
    snapshot_mtime_dirty_inodes: set[int] = field(default_factory=set)
    snapshot_disk_times: dict[int, tuple[tuple[int, int], tuple[int, int], tuple[int, int]]] = field(default_factory=dict)
    snapshot_disk_time_extra_isize: dict[int, int] = field(default_factory=dict)
    snapshot_disk_inline_symlinks: dict[int, bytes] = field(default_factory=dict)
    snapshot_writeback_failed: bool = False
    snapshot_used: int | None = None
    snapshot_capacities: dict[int, int] = field(default_factory=dict)
    snapshot_offsets: dict[int, int] = field(default_factory=dict)
    snapshot_free_blocks: set[int] = field(default_factory=set)

    @staticmethod
    def _nonempty_path_error(address, readable_ranges, user_memory):
        # M308: a nonempty path is read to its NUL (at most PATH_MAX bytes)
        # before -ENOENT: an unreadable byte is -EFAULT, no NUL within
        # PATH_MAX is -ENAMETOOLONG.
        for offset in range(LINUX_PATH_MAX):
            pointer = address + offset
            for low, high in readable_ranges:
                if low <= pointer < high:
                    segment = (user_memory or {}).get(low, bytes(high - low))
                    byte = segment[pointer - low] if pointer - low < len(segment) else 0
                    break
            else:
                return -LINUX_EFAULT
            if byte == 0:
                return -LINUX_ENOENT
        return -LINUX_ENAMETOOLONG

    def _root_path_inode(self, address, dirfd, readable_ranges, user_memory):
        # Resolve the root and the cached regular-file inode. The mounted tree
        # currently has no traversable subdirectories beyond inode 2.
        path = bytearray()
        terminated = False
        for offset in range(LINUX_PATH_MAX):
            pointer = address + offset
            for low, high in readable_ranges:
                if low <= pointer < high:
                    segment = (user_memory or {}).get(low, bytes(high - low))
                    byte = segment[pointer - low] if pointer - low < len(segment) else 0
                    break
            else:
                return -LINUX_EFAULT
            if byte == 0:
                terminated = True
                break
            path.append(byte)
        if not terminated:
            return -LINUX_ENAMETOOLONG
        if not path:
            return -LINUX_ENOENT

        if not path.startswith(b"/") and dirfd != LINUX_AT_FDCWD:
            if dirfd < 0 or dirfd >= LINUX_NOFILE_LIMIT or dirfd not in self.fds:
                return -LINUX_EBADF
            base_kind = self.fd_kind[dirfd]
            if base_kind == "console" or base_kind[0] != "d":
                return -LINUX_ENOTDIR
            if self.directories[base_kind[1]].inode != 2:
                return -LINUX_ENOTDIR

        cursor = 0
        while cursor < len(path):
            while cursor < len(path) and path[cursor] == ord("/"):
                cursor += 1
            if cursor == len(path):
                break
            start = cursor
            while cursor < len(path) and path[cursor] != ord("/"):
                cursor += 1
            component = bytes(path[start:cursor])
            if len(component) > LINUX_NAME_MAX:
                return -LINUX_ENAMETOOLONG
            if component in (b".", b".."):
                continue
            inode = linux_ext4_root_lookup(
                self.root_directory_block,
                self.root_directory_size,
                component,
                has_filetype=self.root_dirent_has_filetype,
                inode_count=self.root_inode_count, block_size=self.root_block_size,
            )
            if inode < 0:
                return inode
            if inode == 12:
                if cursor < len(path):
                    return -LINUX_ENOTDIR
                return 12
            return -LINUX_ENOENT
        return 2

    def _path_stat(self, address, dirfd, follow, readable_ranges, user_memory, *, statx):
        """M397: stat/statx bytes for a path, or a negative errno."""
        if self.namespace is None:
            inode = self._root_path_inode(address, dirfd, readable_ranges, user_memory)
            if inode < 0:
                return inode
            if statx:
                return (linux_ext4_dir_statx_bytes(self._root_directory()) if inode == 2
                        else linux_ext4_file_statx_bytes(
                            BootstrapRegularFile(ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA)))
            return (linux_ext4_dir_stat_bytes(self._root_directory()) if inode == 2
                    else linux_ext4_stat_bytes(BootstrapRegularFile(ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA)))
        inode = self._snapshot_path_inode(address, dirfd, follow, readable_ranges, user_memory)
        if inode < 0:
            return inode
        node = self.namespace[inode]
        if statx:
            return linux_ext4_node_statx_bytes(node, self.root_block_size)
        return linux_ext4_node_stat_bytes(node, self.root_block_size)

    def _snapshot_path_inode(self, address, dirfd, follow, readable_ranges, user_memory, *, parent=False, trim=False, with_trailing=False, real=False):
        path = bytearray()
        for offset in range(LINUX_PATH_MAX):
            pointer = address + offset
            for low, high in readable_ranges:
                if low <= pointer < high:
                    segment = (user_memory or {}).get(low, bytes(high - low))
                    byte = segment[pointer - low] if pointer - low < len(segment) else 0
                    break
            else:
                return -LINUX_EFAULT
            if byte == 0:
                break
            path.append(byte)
        else:
            return -LINUX_ENAMETOOLONG
        if not path:
            return -LINUX_ENOENT
        start_inode = 2 if path.startswith(b"/") else self.cwd_inode
        if not path.startswith(b"/") and dirfd != LINUX_AT_FDCWD:
            if dirfd < 0 or dirfd >= LINUX_NOFILE_LIMIT or dirfd not in self.fds:
                return -LINUX_EBADF
            base_kind = self.fd_kind[dirfd]
            if base_kind == "console" or base_kind[0] != "d":
                return -LINUX_ENOTDIR
            start_inode = self.directories[base_kind[1]].inode
        if parent:
            trailing = path.endswith(b"/")
            if trim:
                path = path.rstrip(b"/")
                if not path:
                    return -LINUX_EEXIST
            prefix, _, name = bytes(path).rpartition(b"/")
            if not name:
                return -LINUX_ENOENT
            if len(name) > 255:
                return -LINUX_ENAMETOOLONG
            parent_path = prefix or (b"/" if path.startswith(b"/") else b".")
            inode = self._snapshot_lookup(start_inode, parent_path, follow=True, real=real)
            if inode < 0:
                return inode
            if self.namespace[inode].kind != 2:
                return -LINUX_ENOTDIR
            denied = self._snapshot_permission(self.namespace[inode], 1, real=real)
            if denied:
                return denied
            return (inode, name, trailing) if with_trailing else (inode, name)
        return self._snapshot_lookup(start_inode, bytes(path), follow=follow, real=real)

    def _snapshot_lookup(self, start, path, *, follow=False, real=False):
        return ext4_namespace_lookup(self.namespace, start, path, follow=follow,
                                     block_size=self.root_block_size,
                                     search_permission=lambda node: self._snapshot_permission(node, 1, real=real))

    def _chdir_path_result(self, address, readable_ranges, user_memory):
        if self.namespace is None:
            inode = self._root_path_inode(address, LINUX_AT_FDCWD, readable_ranges, user_memory)
            if inode < 0:
                return inode
            return 0 if inode == 2 else -LINUX_ENOTDIR
        inode = self._snapshot_path_inode(address, LINUX_AT_FDCWD, True, readable_ranges, user_memory)
        if inode < 0:
            return inode
        if self.namespace[inode].kind != 2:
            return -LINUX_ENOTDIR
        denied = self._snapshot_permission(self.namespace[inode], 1)
        if denied:
            return denied
        self.cwd_inode = inode
        return 0

    def _publish_snapshot_file(self, node, *, data_only=False, mode_only=False, owner_only=False, time_only=False):
        if not self.snapshot_dirty:
            self.snapshot_dirty_inodes.clear()
            self.snapshot_data_dirty_inodes.clear()
            self.snapshot_mode_dirty_inodes.clear()
            self.snapshot_owner_dirty_inodes.clear()
            self.snapshot_time_dirty_inodes.clear()
            self.snapshot_ctime_dirty_inodes.clear()
            self.snapshot_mtime_dirty_inodes.clear()
        self.snapshot_data_only = data_only and (not self.snapshot_dirty or self.snapshot_data_only)
        if self.snapshot_data_only:
            self.snapshot_dirty_inodes.add(node.inode)
            if mode_only:
                self.snapshot_mode_dirty_inodes.add(node.inode)
            if owner_only:
                self.snapshot_owner_dirty_inodes.add(node.inode)
            if time_only:
                self.snapshot_time_dirty_inodes.add(node.inode)
            if not mode_only and not owner_only and not time_only:
                self.snapshot_data_dirty_inodes.add(node.inode)
        self.namespace[node.inode] = node
        for description in self.regular_files.values():
            if description.inode == node.inode:
                description.data = node.data
                description.mode = node.mode
                description.uid = node.uid
                description.gid = node.gid
                description.blocks = node.blocks
                description.nlink = node.nlink
        for description in self.directories.values():
            if description.inode == node.inode:
                description.size = len(node.data)
                description.mode = node.mode
                description.uid = node.uid
                description.gid = node.gid
                description.blocks = node.blocks
                description.nlink = node.nlink
        self.snapshot_dirty = True

    def _sync_snapshot(self):
        if self.snapshot_writeback_failed:
            return -LINUX_EIO
        if not self.snapshot_dirty:
            return 0
        if not self.snapshot_data_only:
            return -LINUX_EOPNOTSUPP
        plan = []
        resize_plan = {}
        allocation_inode = None
        allocations = set()
        new_leaves = {}
        new_parents = {}
        staged_parent_roots = {}
        staged_roots = {}
        released = set()
        changed_roots = {}
        changed_parents = {}
        seen = set()
        block_size = self.root_block_size
        leaf_addresses = [
            block for leaves in self.snapshot_disk_index_leaves.values()
            for block in ((leaves,) if isinstance(leaves, int) else tuple(b for _, b in leaves))
        ]
        parent_addresses = [
            block for parents in self.snapshot_disk_index_parents.values()
            for block in ((parents,) if isinstance(parents, int) else tuple(b for _, b in parents))
        ]
        leaf_blocks = set(leaf_addresses) | set(parent_addresses)

        def bad():
            self.snapshot_writeback_failed = True
            return -LINUX_EIO

        def unsupported():
            self.snapshot_data_only = False
            return -LINUX_EOPNOTSUPP

        for ino in sorted(self.snapshot_dirty_inodes):
            node = self.namespace.get(ino) if self.namespace else None
            if node is None or node.kind not in (1, 2, 7):
                return bad()
            if ino in self.snapshot_mtime_dirty_inodes:
                extra = self.snapshot_disk_time_extra_isize.get(ino, 32)
                sec, ns = node.mtime
                if (node.kind != 1 or not 12 <= extra <= 128 or extra % 4
                        or ino in self.snapshot_disk_xattr_inodes
                        or not -2147483648 <= sec <= 15032385535 or not 0 <= ns <= 999999999):
                    return unsupported()
            if ino in self.snapshot_ctime_dirty_inodes:
                extra = self.snapshot_disk_time_extra_isize.get(ino, 32)
                sec, ns = node.ctime
                if (not 8 <= extra <= 128 or extra % 4
                        or not -2147483648 <= sec <= 15032385535 or not 0 <= ns <= 999999999):
                    return unsupported()
            if ino in self.snapshot_time_dirty_inodes:
                extra = self.snapshot_disk_time_extra_isize.get(ino, 32)
                if (not 16 <= extra <= 128 or extra % 4
                        or any(not -2147483648 <= sec <= 15032385535 or not 0 <= ns <= 999999999
                               for sec, ns in (node.atime, node.mtime, node.ctime))):
                    return unsupported()
            if node.kind == 7:
                if ((ino not in self.snapshot_owner_dirty_inodes
                     and ino not in self.snapshot_time_dirty_inodes)
                        or ino in self.snapshot_mode_dirty_inodes
                        or ino in self.snapshot_data_dirty_inodes):
                    return unsupported()
                if ((self.snapshot_disk_modes[ino] | node.mode) & 0o7000
                        or ino in self.snapshot_disk_xattr_inodes):
                    return unsupported()
                target = self.snapshot_disk_inline_symlinks.get(ino)
                if target is not None:
                    if not 1 <= len(target) <= 60:
                        return unsupported()
                else:
                    mapping = self.snapshot_disk_files.get(ino)
                    if mapping is None:
                        return unsupported()
                    size, physical = mapping
                    if (not 60 < size <= block_size or len(physical) != 1
                            or not physical[0] or node.blocks != block_size // 512):
                        return unsupported()
                    block = self.snapshot_disk_blocks.get(physical[0])
                    if block is None or len(block) != block_size:
                        return bad()
                    target = block[:size]
                if target != node.data:
                    return bad()
                continue
            if node.kind == 2 and (ino in self.snapshot_data_dirty_inodes
                                   or (ino not in self.snapshot_mode_dirty_inodes
                                       and ino not in self.snapshot_owner_dirty_inodes
                                       and ino not in self.snapshot_time_dirty_inodes)):
                return unsupported()
            mapping = self.snapshot_disk_files.get(ino)
            if mapping is None or node.mode & (0o4000 if node.kind == 2 else 0o6000):
                return unsupported()
            size, physical = mapping
            if (not 0 <= size <= EXT4_CACHE_BYTES
                    or len(physical) != (size + block_size - 1) // block_size):
                return bad()
            new_size = len(node.data)
            if ino in self.snapshot_time_dirty_inodes:
                time_mode_mask = 0o4000 if node.kind == 2 else 0o7000
                if (node.kind not in (1, 2) or ino in self.snapshot_data_dirty_inodes
                        or new_size != size or self.snapshot_disk_modes[ino] & time_mode_mask
                        or node.mode & time_mode_mask or ino in self.snapshot_disk_xattr_inodes):
                    return unsupported()
            if (ino in self.snapshot_mode_dirty_inodes or ino in self.snapshot_owner_dirty_inodes
                    or ino in self.snapshot_time_dirty_inodes):
                old_mode = self.snapshot_disk_modes[ino]
                if node.kind == 1:
                    if old_mode & 0o1000 or node.mode & 0o7000:
                        return unsupported()
                    if old_mode & 0o6000 and (ino in self.snapshot_data_dirty_inodes
                                             or ino not in self.snapshot_mode_dirty_inodes
                                             or new_size != size):
                        return unsupported()
                elif (old_mode | node.mode) & 0o4000:
                    return unsupported()
                if ino in self.snapshot_disk_xattr_inodes:
                    return unsupported()
                if ino not in self.snapshot_data_dirty_inodes:
                    if new_size != size:
                        return bad()
                    continue
            if new_size != size:
                if not size and block_size != 4096:
                    return unsupported()
                blocks = (new_size + block_size - 1) // block_size
                if blocks < len(physical):
                    parent = self.snapshot_disk_index_parents.get(ino)
                    multi_parent = isinstance(parent, tuple)
                    parents = () if parent is None else (parent,)
                    if multi_parent:
                        if not 2 <= len(parent) <= 4:
                            return unsupported()
                        parents = tuple(b for _, b in parent)
                    # Skip holes; only mapped blocks consume a release slot.
                    tail = tuple(p for p in physical[blocks:] if p is not None)
                    leaf = self.snapshot_disk_index_leaves.get(ino)
                    rightmost_key = 0
                    if parent is not None:
                        if not isinstance(leaf, tuple) or not 1 <= len(leaf) <= (1360 if multi_parent else 340):
                            return unsupported()
                        if multi_parent:
                            parent_keys = [key for key, _ in parent]
                            leaf_keys = [key for key, _ in leaf]
                            if (parent_keys != sorted(set(parent_keys)) or not leaf_keys
                                    or parent_keys[0] != leaf_keys[0]
                                    or any(key not in leaf_keys for key in parent_keys)):
                                return bad()
                            if any(sum(lo <= key < hi for key in leaf_keys) > 340
                                   for lo, hi in zip(parent_keys, parent_keys[1:] + [len(physical)])):
                                return unsupported()
                        if any(b <= 1 or b in physical or b in leaf_addresses
                               or b not in self.snapshot_disk_blocks
                               or (self.snapshot_disk_free_blocks is not None
                                   and b in self.snapshot_disk_free_blocks)
                               or parent_addresses.count(b) != 1 for b in parents):
                            return bad()
                    if isinstance(leaf, tuple):
                        if not (1 if parent is not None else 2) <= len(leaf) <= (
                                1360 if multi_parent else 340 if parent is not None else 4):
                            return unsupported()
                        keys = [key for key, _ in leaf]
                        if keys != sorted(set(keys)) or any(
                                key < 0 or key >= len(physical) or physical[key] is None for key in keys):
                            return bad()
                        if any(p is not None for p in physical[:keys[0]]):
                            return bad()
                        rightmost_key = keys[-1]
                        children = tuple(b for _, b in leaf)
                    else:
                        children = () if leaf is None else (leaf,)
                    if (block_size != 4096 or
                            (tail and (self.snapshot_disk_free_blocks is None
                                       or allocation_inode is not None))):
                        return unsupported()
                    if any(b <= 1 or b in physical or not any(p is not None for p in physical)
                           or leaf_addresses.count(b) != 1 or b not in self.snapshot_disk_blocks
                           or (self.snapshot_disk_free_blocks is not None
                               and b in self.snapshot_disk_free_blocks) for b in children):
                        return bad()
                    runs = sum(p is not None and
                               (i == rightmost_key or physical[i - 1] is None or physical[i - 1] + 1 != p)
                               for i, p in enumerate(physical) if i >= rightmost_key)
                    if runs > (340 if leaf is not None else 4):
                        return unsupported()
                    if node.blocks < 8 * (len(tail) + len(children) + len(parents)):
                        return bad()
                    for block in reversed(tail):
                        if (block <= 1 or block in self.snapshot_disk_free_blocks
                                or block in leaf_blocks or block not in self.snapshot_disk_blocks
                                or block in physical[:blocks] or block in seen
                                or block in released):
                            return bad()
                        released.add(block)
                    if children:
                        # Every index key denotes its first mapped block.
                        # Descending EOF removes a suffix of the children.
                        if isinstance(leaf, tuple):
                            remaining = tuple((key, b) for key, b in leaf if key < blocks)
                            emptied = tuple(b for key, b in leaf if key >= blocks)
                        else:
                            remaining = ((0, leaf),) if any(p is not None for p in physical[:blocks]) else ()
                            emptied = () if remaining else children
                        for b in emptied:
                            if b in seen or b in released:
                                return bad()
                            released.add(b)
                        if emptied:
                            if parent is not None:
                                changed_roots[ino] = remaining or None
                                if multi_parent:
                                    surviving_parents = tuple((key, b) for key, b in parent if key < blocks)
                                    for key, b in parent:
                                        if key >= blocks:
                                            if b in seen or b in released:
                                                return bad()
                                            released.add(b)
                                    if len(surviving_parents) != len(parent):
                                        changed_parents[ino] = (surviving_parents if len(surviving_parents) > 1 else
                                                                surviving_parents[0][1] if surviving_parents else None)
                                elif not remaining:
                                    if parent in seen or parent in released:
                                        return bad()
                                    released.add(parent)
                                    changed_parents[ino] = None
                            else:
                                changed_roots[ino] = (remaining if len(remaining) > 1 else
                                                      remaining[0][1] if remaining else None)
                    if tail:
                        allocation_inode = ino
                    physical = physical[:blocks]
                else:
                    physical = physical + (None,) * (blocks - len(physical))
                resize_plan[ino] = (new_size, physical)
            for logical, block in enumerate(physical):
                start = logical * block_size
                data = node.data[start:start + block_size]
                if block is None:
                    if not any(data):
                        continue
                    # Stage distinct appended blocks in one growing inode.
                    # Count initialized extent runs in the staged inline leaf,
                    # coalescing only consecutive logical and physical blocks.
                    original = mapping[1]
                    if (self.snapshot_disk_free_blocks is None or block_size != 4096
                            or released
                            or (allocation_inode is not None and allocation_inode != ino)
                            or logical < len(original) or new_size <= size):
                        return unsupported()
                    leaf = staged_roots.get(ino, self.snapshot_disk_index_leaves.get(ino))
                    rightmost_key = 0
                    parent = staged_parent_roots.get(ino, self.snapshot_disk_index_parents.get(ino))
                    multi_parent = isinstance(parent, tuple)
                    rightmost_children = 0
                    if parent is not None:
                        if not isinstance(leaf, tuple):
                            return unsupported()
                        if multi_parent:
                            if not 2 <= len(parent) <= 4:
                                return unsupported()
                            parent_keys = [key for key, _ in parent]
                            leaf_keys = [key for key, _ in leaf]
                            if (parent_keys != sorted(set(parent_keys)) or not leaf_keys
                                    or parent_keys[0] != leaf_keys[0]
                                    or any(key not in leaf_keys for key in parent_keys)):
                                return bad()
                            # The last parent can contain a newly staged child
                            # beyond the original EOF on a subsequent append.
                            if any(sum(lo <= key < hi for key in leaf_keys) > 340
                                   for lo, hi in zip(parent_keys, parent_keys[1:] + [len(resize_plan[ino][1])])):
                                return unsupported()
                            rightmost_children = sum(key >= parent_keys[-1] for key in leaf_keys)
                            parents = tuple(b for _, b in parent)
                        else:
                            parents = (parent,)
                            if not 1 <= len(leaf) <= 340:
                                return unsupported()
                            rightmost_children = len(leaf)
                        if any(b <= 1 or b in original or b in leaf_addresses
                               or b not in self.snapshot_disk_blocks
                               or b in self.snapshot_disk_free_blocks
                               or parent_addresses.count(b) != 1 for b in parents
                               if b != new_parents.get(ino)):
                            return bad()
                    if isinstance(leaf, tuple):
                        if not (1 if parent is not None else 2) <= len(leaf) <= (
                                1360 if multi_parent else 340 if parent is not None else 5 if ino in new_parents else 4):
                            return unsupported()
                        keys = [key for key, _ in leaf]
                        staged = resize_plan[ino][1]
                        if keys != sorted(set(keys)) or any(
                                key < 0 or key >= len(staged) or staged[key] is None for key in keys):
                            return bad()
                        if any(p is not None for p in original[:keys[0]]):
                            return bad()
                        children = tuple(b for _, b in leaf)
                        rightmost_key = keys[-1]
                    else:
                        children = () if leaf is None else (leaf,)
                    if any(b <= 1 or b in original or b not in self.snapshot_disk_blocks
                           or b in self.snapshot_disk_free_blocks or leaf_addresses.count(b) != 1
                           for b in children if b != new_leaves.get(ino)):
                        return bad()
                    available = self.snapshot_disk_free_blocks - allocations
                    if not available:
                        return -LINUX_ENOSPC
                    block = min(available)
                    if block <= 1 or block in leaf_blocks or block in self.snapshot_disk_blocks:
                        return bad()
                    updated = list(resize_plan[ino][1])
                    updated[logical] = block
                    runs = sum(p is not None and
                               (i == rightmost_key or updated[i - 1] is None or updated[i - 1] + 1 != p)
                               for i, p in enumerate(updated) if i >= rightmost_key)
                    if runs > (340 if leaf is not None else 4):
                        # At most one new leaf and, when promoting a
                        # full depth-one root, one external parent.
                        full_parent = parent is not None and rightmost_children == 340
                        if ino in new_leaves or (full_parent and multi_parent and len(parent) == 4):
                            return unsupported()
                        candidates = available - {block}
                        if not candidates:
                            return -LINUX_ENOSPC
                        metadata = min(candidates)
                        if (metadata <= 1 or metadata in leaf_blocks or
                                metadata in self.snapshot_disk_blocks):
                            return bad()
                        if full_parent or (parent is None and len(children) == 4):
                            remaining = candidates - {metadata}
                            if not remaining:
                                return -LINUX_ENOSPC
                            new_parent = min(remaining)
                            if (new_parent <= 1 or new_parent in leaf_blocks or
                                    new_parent in self.snapshot_disk_blocks):
                                return bad()
                            new_parents[ino] = new_parent
                            if full_parent:
                                previous = parent if multi_parent else ((keys[0], parent),)
                                staged_parent_roots[ino] = previous + ((logical, new_parent),)
                            allocations.add(new_parent)
                            leaf_blocks.add(new_parent)
                        new_leaves[ino] = metadata
                        if leaf is None:
                            staged_roots[ino] = metadata
                        elif isinstance(leaf, tuple):
                            staged_roots[ino] = leaf + ((logical, metadata),)
                        else:
                            first = next(i for i, p in enumerate(updated) if p is not None)
                            staged_roots[ino] = ((first, leaf), (logical, metadata))
                        allocations.add(metadata)
                        leaf_blocks.add(metadata)
                    allocation_inode = ino
                    allocations.add(block)
                    resize_plan[ino] = (new_size, tuple(updated))
                    data = data.ljust(block_size, b"\0")
                if block <= 0 or block in seen or block in released or block in leaf_blocks:
                    return bad()
                seen.add(block)
                if new_size < size and logical == len(physical) - 1:
                    data = data.ljust(block_size, b"\0")
                plan.append((block, data))
                if len(plan) > EXT4_CACHE_BYTES // 1024:
                    return bad()
        # All-zero holes require no data transfer, including wholly sparse files.
        # A transfer error can follow earlier successful writes. Retain all
        # dirty state and latch EIO; this is not a crash-atomic transaction.
        for block, data in plan:
            if block in allocations:
                self.snapshot_disk_blocks[block] = data
                continue
            original = self.snapshot_disk_blocks.get(block)
            if original is None or len(original) != block_size:
                return bad()
            self.snapshot_disk_blocks[block] = data + original[len(data):]
        if allocations:
            self.snapshot_disk_free_blocks.difference_update(allocations)
            for ino, leaf in new_leaves.items():
                # Model the reserved metadata block and published topology.
                self.snapshot_disk_blocks[leaf] = bytes(block_size)
                self.snapshot_disk_index_leaves[ino] = staged_roots[ino]
            for ino, parent in new_parents.items():
                self.snapshot_disk_blocks[parent] = bytes(block_size)
                self.snapshot_disk_index_parents[ino] = staged_parent_roots.get(ino, parent)
            ino = allocation_inode
            self._publish_snapshot_file(replace(self.namespace[ino],
                                                blocks=self.namespace[ino].blocks + 8 * len(allocations)),
                                        data_only=True)
        self.snapshot_disk_files.update(resize_plan)
        if released:
            # Publish the shortened mapping and remove collapsed roots before
            # making either data or extent metadata blocks free.
            for ino, root in changed_roots.items():
                if root is None:
                    del self.snapshot_disk_index_leaves[ino]
                else:
                    self.snapshot_disk_index_leaves[ino] = root
            for ino, parent in changed_parents.items():
                if parent is None:
                    del self.snapshot_disk_index_parents[ino]
                else:
                    self.snapshot_disk_index_parents[ino] = parent
            self.snapshot_disk_free_blocks.update(released)
            for block in released:
                del self.snapshot_disk_blocks[block]
            ino = allocation_inode
            self._publish_snapshot_file(replace(self.namespace[ino],
                                                blocks=self.namespace[ino].blocks - 8 * len(released)),
                                        data_only=True)
        for ino in self.snapshot_mode_dirty_inodes:
            self.snapshot_disk_modes[ino] = self.namespace[ino].mode
        for ino in self.snapshot_owner_dirty_inodes:
            node = self.namespace[ino]
            self.snapshot_disk_owners[ino] = (node.uid, node.gid)
        for ino in self.snapshot_time_dirty_inodes:
            node = self.namespace[ino]
            self.snapshot_disk_times[ino] = (node.atime, node.mtime, node.ctime)
        for ino in self.snapshot_ctime_dirty_inodes:
            atime, mtime, _ = self.snapshot_disk_times[ino]
            self.snapshot_disk_times[ino] = (atime, mtime, self.namespace[ino].ctime)
        for ino in self.snapshot_mtime_dirty_inodes:
            atime, _, ctime = self.snapshot_disk_times[ino]
            self.snapshot_disk_times[ino] = (atime, self.namespace[ino].mtime, ctime)
        self.snapshot_dirty = False
        self.snapshot_data_only = False
        self.snapshot_dirty_inodes.clear()
        self.snapshot_data_dirty_inodes.clear()
        self.snapshot_mode_dirty_inodes.clear()
        self.snapshot_owner_dirty_inodes.clear()
        self.snapshot_time_dirty_inodes.clear()
        self.snapshot_ctime_dirty_inodes.clear()
        self.snapshot_mtime_dirty_inodes.clear()
        return 0

    def _unlink_snapshot_file(self, address, dirfd, readable_ranges, user_memory, *, is_dir=False):
        if not is_dir:
            inode = self._snapshot_path_inode(address, dirfd, False, readable_ranges, user_memory)
            if inode < 0:
                return inode
            if self.namespace[inode].kind == 2:
                return -LINUX_EISDIR
        result = self._snapshot_path_inode(address, dirfd, True, readable_ranges, user_memory,
                                           parent=True, trim=is_dir)
        if isinstance(result, int):
            return -LINUX_EBUSY if is_dir and result == -LINUX_EEXIST else result
        parent_inode, name = result
        parent = self.namespace[parent_inode]
        if parent.kind != 2:
            return -LINUX_ENOTDIR
        if is_dir:
            if name == b".":
                return -LINUX_EINVAL
            if name == b"..":
                return -LINUX_ENOTEMPTY
            inode = ext4_namespace_lookup(self.namespace, parent_inode, name, follow=False,
                                          block_size=self.root_block_size)
            if inode < 0:
                return inode
            if self.namespace[inode].kind != 2:
                return -LINUX_ENOTDIR
            if inode == 2:
                return -LINUX_EBUSY
            if not parent.nlink:
                return -LINUX_EIO
        node = self.namespace[inode]
        error = self._snapshot_mutation_permission(parent, node)
        if error:
            return error
        if is_dir and any(i and n not in (b".", b"..") for _, i, _, n in
                          ext4_directory_records(node.data, len(node.data),
                            block_size=self.root_block_size, inode_count=self.root_inode_count,
                            has_filetype=self.root_dirent_has_filetype)):
            return -LINUX_ENOTEMPTY
        if not node.nlink:
            return -LINUX_EIO
        directory = bytearray(parent.data)
        for offset, old_inode, _, old_name in ext4_directory_records(
                parent.data, len(parent.data), block_size=self.root_block_size,
                inode_count=self.root_inode_count, has_filetype=self.root_dirent_has_filetype):
            if old_inode == inode and old_name == name:
                struct.pack_into("<I", directory, offset, 0)
                struct.pack_into("<H", directory, offset + 6, 0)
                self._publish_snapshot_file(replace(parent, data=bytes(directory),
                                                    nlink=parent.nlink - int(is_dir)))
                self._publish_snapshot_file(replace(
                    node, nlink=0 if is_dir else node.nlink - 1,
                    references=0 if is_dir else node.references - 1))
                self._touch_snapshot_ctime(parent, data_change=True)
                self._touch_snapshot_ctime(node)
                return 0
        return -LINUX_ENOENT

    def _chown_snapshot_file(self, address, dirfd, uid, gid, flags, readable_ranges, user_memory, *, direct=False):
        """Change shared ownership metadata after checking caller authority."""
        uid &= 0xFFFFFFFF
        gid &= 0xFFFFFFFF
        omitted = 0xFFFFFFFF
        by_fd = direct
        if not direct and flags & 0x1000:
            for low, high in readable_ranges:
                if low <= address < high:
                    segment = (user_memory or {}).get(low, bytes(high - low))
                    first = segment[address - low] if address - low < len(segment) else 0
                    break
            else:
                return -LINUX_EFAULT
            by_fd = first == 0
        if by_fd:
            if not direct and dirfd == LINUX_AT_FDCWD:
                inode = self.cwd_inode
            elif dirfd not in self.fds:
                return -LINUX_EBADF
            else:
                kind = self.fd_kind[dirfd]
                if kind == "console" or kind[0] not in ("d", "f"):
                    return 0 if uid == gid == omitted else -LINUX_EPERM
                inode = (self.directories if kind[0] == "d" else self.regular_files)[kind[1]].inode
        else:
            inode = self._snapshot_path_inode(address, dirfd, not flags & 0x100,
                                              readable_ranges, user_memory)
        if inode < 0:
            return inode
        node = self.namespace.get(inode)
        if node is None:
            return -LINUX_EIO
        if uid == gid == omitted:
            return 0
        if not self.cap_effective & (1 << LINUX_CAP_CHOWN):
            if self.fsids[0] != node.uid or uid not in (omitted, node.uid):
                return -LINUX_EPERM
            if gid not in (omitted, node.gid, self.fsids[1]) and gid not in self.groups:
                return -LINUX_EPERM
        uid = node.uid if uid == omitted else uid
        gid = node.gid if gid == omitted else gid
        mode = node.mode
        if node.kind == 1:
            mode &= ~0o4000
            if mode & 0o010:
                mode &= ~0o2000
        if (uid, gid, mode) != (node.uid, node.gid, node.mode):
            eligible = (((inode in self.snapshot_disk_files and node.kind in (1, 2))
                         or (node.kind == 7 and (inode in self.snapshot_disk_inline_symlinks
                                                or inode in self.snapshot_disk_files)))
                        and not node.mode & (0o1000 if node.kind == 1 else
                                             0o4000 if node.kind == 2 else 0o7000)
                        and not mode & (0o4000 if node.kind == 2 else 0o7000)
                        and (not self.snapshot_dirty or self.snapshot_data_only))
            if eligible:
                self.snapshot_disk_modes.setdefault(inode, node.mode)
                self.snapshot_disk_owners.setdefault(inode, (node.uid, node.gid))
            self._publish_snapshot_file(replace(node, uid=uid, gid=gid, mode=mode),
                                        data_only=eligible, owner_only=eligible,
                                        mode_only=eligible and mode != node.mode)
            self._touch_snapshot_ctime(node)
        return 0

    def _chmod_snapshot_file(self, address, dirfd, mode, flags, readable_ranges, user_memory, *, direct=False):
        """Change only permission/special bits on a resolved snapshot inode."""
        by_fd = direct
        if not direct and flags & 0x1000:
            for low, high in readable_ranges:
                if low <= address < high:
                    segment = (user_memory or {}).get(low, bytes(high - low))
                    first = segment[address - low] if address - low < len(segment) else 0
                    break
            else:
                return -LINUX_EFAULT
            by_fd = first == 0
        if by_fd:
            if not direct and dirfd == LINUX_AT_FDCWD:
                inode = self.cwd_inode
            elif dirfd not in self.fds:
                return -LINUX_EBADF
            else:
                kind = self.fd_kind[dirfd]
                if kind == "console" or kind[0] not in ("d", "f"):
                    return -LINUX_EPERM
                inode = (self.directories if kind[0] == "d" else self.regular_files)[kind[1]].inode
        else:
            inode = self._snapshot_path_inode(address, dirfd, not flags & 0x100,
                                              readable_ranges, user_memory)
        if inode < 0:
            return inode
        node = self.namespace.get(inode)
        if node is None:
            return -LINUX_EIO
        if node.kind == 7:
            return -LINUX_EOPNOTSUPP
        if self.fsids[0] != node.uid and not self.cap_effective & (1 << LINUX_CAP_FOWNER):
            return -LINUX_EPERM
        mode &= 0o7777
        if not self.cap_effective & (1 << LINUX_CAP_FSETID) and node.gid != self.fsids[1] and node.gid not in self.groups:
            mode &= ~0o2000
        mode |= node.mode & ~0o7777
        if mode != node.mode:
            eligible = (inode in self.snapshot_disk_files and node.kind in (1, 2)
                        and not node.mode & (0o1000 if node.kind == 1 else
                                             0o4000 if node.kind == 2 else 0o7000)
                        and not mode & (0o4000 if node.kind == 2 else 0o7000)
                        and (not self.snapshot_dirty or self.snapshot_data_only))
            if eligible:
                self.snapshot_disk_modes.setdefault(inode, node.mode)
            self._publish_snapshot_file(replace(node, mode=mode),
                                        data_only=eligible, mode_only=eligible)
            self._touch_snapshot_ctime(node)
        return 0

    def _touch_snapshot_ctime(self, previous, *, data_change=False, created=False):
        """Automatically stamp ctime and, for data changes, mtime."""
        if not self.boot_epoch_seconds or self.monotonic_ns is None or self.monotonic_ns < 0:
            return
        seconds, nanos = divmod(self.monotonic_ns, 1_000_000_000)
        ino = previous.inode
        stamp = (self.boot_epoch_seconds + seconds, nanos)
        changes = {"ctime": stamp}
        if data_change or created:
            changes["mtime"] = stamp
        if created:
            changes["atime"] = stamp
        self.namespace[ino] = replace(self.namespace[ino], **changes)
        if self.snapshot_data_only:
            self.snapshot_disk_times.setdefault(ino, (previous.atime, previous.mtime, previous.ctime))
            self.snapshot_ctime_dirty_inodes.add(ino)
            if data_change:
                self.snapshot_mtime_dirty_inodes.add(ino)

    def _touch_snapshot_atime(self, inode):
        """Stamp a successful positive-length read without dirtying writeback."""
        if (self.namespace is None or inode not in self.namespace
                or not self.boot_epoch_seconds or self.monotonic_ns is None
                or self.monotonic_ns < 0):
            return
        node = self.namespace[inode]
        seconds, nanos = divmod(self.monotonic_ns, 1_000_000_000)
        # Preserve the disk baseline before changing the RAM-only timestamp.
        if inode in self.snapshot_disk_files or inode in self.snapshot_disk_inline_symlinks:
            self.snapshot_disk_times.setdefault(inode, (node.atime, node.mtime, node.ctime))
        self.namespace[inode] = replace(node, atime=(self.boot_epoch_seconds + seconds, nanos))

    def _access_snapshot_file(self, address, dirfd, mode, flags, readable_ranges, user_memory):
        """Check final snapshot inode permissions under selected credentials."""
        if flags & 0x1000:
            for low, high in readable_ranges:
                if low <= address < high:
                    segment = (user_memory or {}).get(low, bytes(high - low))
                    first = segment[address - low] if address - low < len(segment) else 0
                    break
            else:
                return -LINUX_EFAULT
            if first == 0:
                if dirfd == LINUX_AT_FDCWD:
                    inode = self.cwd_inode
                elif dirfd not in self.fds:
                    return -LINUX_EBADF
                else:
                    kind = self.fd_kind[dirfd]
                    if kind == "console" or kind[0] not in ("d", "f"):
                        return -LINUX_EOPNOTSUPP
                    inode = (self.directories if kind[0] == "d" else self.regular_files)[kind[1]].inode
            else:
                inode = self._snapshot_path_inode(address, dirfd, not flags & 0x100,
                                                  readable_ranges, user_memory, real=not flags & 0x200)
        else:
            inode = self._snapshot_path_inode(address, dirfd, not flags & 0x100,
                                              readable_ranges, user_memory, real=not flags & 0x200)
        if inode < 0:
            return inode
        node = self.namespace.get(inode)
        if node is None:
            return -LINUX_EIO
        return self._snapshot_permission(node, mode, real=not flags & 0x200)

    def _utimens_snapshot(self, dirfd, address, times, flags, readable_ranges, user_memory, *, legacy=None):
        """Change shared inode times; publication remains volatile."""
        if flags & ~0x1100:
            return -LINUX_EINVAL
        now, omit = 0x3fffffff, 0x3ffffffe
        stamps = ((0, now), (0, now))
        if times:
            size = 16 if legacy == "seconds" else 32
            for low, high in readable_ranges:
                if low <= times and times + size <= high:
                    raw = (user_memory or {}).get(low, b"")[times-low:times-low+size].ljust(size, b"\0")
                    break
            else:
                return -LINUX_EFAULT
            if legacy == "seconds":
                stamps = tuple((sec, 0) for sec in struct.unpack("<qq", raw))
            else:
                stamps = (struct.unpack_from("<qq", raw), struct.unpack_from("<qq", raw, 16))
                if legacy == "microseconds":
                    if any(not 0 <= us < 1_000_000 for _, us in stamps):
                        return -LINUX_EINVAL
                    stamps = tuple((sec, us * 1000) for sec, us in stamps)
            if any(not 0 <= ns < 1_000_000_000 and ns not in (now, omit) for _, ns in stamps):
                return -LINUX_EINVAL
            if all(ns == omit for _, ns in stamps):
                return 0
        by_fd = not address
        if by_fd and flags:
            return -LINUX_EINVAL
        if address and flags & 0x1000:
            for low, high in readable_ranges:
                if low <= address < high:
                    segment = (user_memory or {}).get(low, b"")
                    first = segment[address-low:address-low+1].ljust(1, b"\0")
                    by_fd = first == b"\0"
                    break
            else:
                return -LINUX_EFAULT
        if by_fd:
            if address and dirfd == LINUX_AT_FDCWD:
                inode = self.cwd_inode
            elif dirfd not in self.fds:
                return -LINUX_EBADF
            else:
                kind = self.fd_kind[dirfd]
                if kind == "console" or kind[0] not in ("d", "f"):
                    return 0 if not times else -LINUX_EOPNOTSUPP
                inode = (self.directories if kind[0] == "d" else self.regular_files)[kind[1]].inode
        else:
            inode = self._snapshot_path_inode(address, dirfd, not flags & 0x100,
                                              readable_ranges, user_memory)
        if inode < 0:
            return inode
        node = self.namespace.get(inode)
        if node is None:
            return -LINUX_EIO
        if self.fsids[0] != node.uid and not self.cap_effective & (1 << LINUX_CAP_FOWNER):
            if not all(ns == now for _, ns in stamps):
                return -LINUX_EPERM
            error = self._snapshot_permission(node, 2)
            if error:
                return error
        if not self.boot_epoch_seconds or self.monotonic_ns is None:
            return -LINUX_EINVAL
        seconds, nanos = divmod(self.monotonic_ns, 1_000_000_000)
        current = (self.boot_epoch_seconds + seconds, nanos)
        def select(stamp, old):
            return old if stamp[1] == omit else current if stamp[1] == now else stamp
        eligible = ((node.kind in (1, 2, 7) and inode in self.snapshot_disk_files
                     or node.kind == 7 and inode in self.snapshot_disk_inline_symlinks)
                    and not node.mode & (0o4000 if node.kind == 2 else 0o7000)
                    and (not self.snapshot_dirty or self.snapshot_data_only))
        if eligible:
            self.snapshot_disk_modes.setdefault(inode, node.mode)
            self.snapshot_disk_times.setdefault(inode, (node.atime, node.mtime, node.ctime))
        self._publish_snapshot_file(replace(node, atime=select(stamps[0], node.atime),
                                            mtime=select(stamps[1], node.mtime), ctime=current),
                                    data_only=eligible, time_only=eligible)
        return 0

    def _snapshot_permission(self, node, mode, *, real=False):
        """Shared inode mode check; opened descriptions retain granted access."""
        if not mode:
            return 0
        if not real:
            uid, gid = self.fsids
            caps = self.cap_effective
        else:
            uid, gid = self.uids[0], self.gids[0]
            caps = self.cap_permitted if uid == 0 else 0
        shift = 6 if uid == node.uid else 3 if gid == node.gid or node.gid in self.groups else 0
        if not mode & ~(node.mode >> shift):
            return 0
        if caps & (1 << LINUX_CAP_DAC_OVERRIDE):
            if node.kind == 2 or not mode & 1 or node.mode & 0o111:
                return 0
        if caps & (1 << LINUX_CAP_DAC_READ_SEARCH):
            if (node.kind == 2 and not mode & 2) or (node.kind != 2 and mode == 4):
                return 0
        return -LINUX_EACCES

    def _snapshot_mutation_permission(self, parent, victim=None):
        """Authorize a directory entry change before publishing anything."""
        error = self._snapshot_permission(parent, 3)
        if error:
            return error
        if (victim is not None and parent.mode & 0o1000
                and self.fsids[0] not in (parent.uid, victim.uid)
                and not self.cap_effective & (1 << LINUX_CAP_FOWNER)):
            return -LINUX_EPERM
        return 0

    def _link_snapshot_file(self, old, oldfd, new, newfd, flags, readable_ranges, user_memory):
        """Publish another directory entry for an existing inode, not a copy."""
        if flags & 0x1000:
            for low, high in readable_ranges:
                if low <= old < high:
                    segment = (user_memory or {}).get(low, bytes(high - low))
                    first = segment[old - low] if old - low < len(segment) else 0
                    break
            else:
                return -LINUX_EFAULT
            if first == 0:
                if not self.cap_effective & (1 << LINUX_CAP_DAC_READ_SEARCH):
                    return -LINUX_ENOENT
                if oldfd == LINUX_AT_FDCWD:
                    return -LINUX_EPERM
                if oldfd not in self.fds:
                    return -LINUX_EBADF
                kind = self.fd_kind[oldfd]
                if kind == "console" or kind[0] not in ("d", "f"):
                    return -LINUX_EXDEV
                if kind[0] == "d":
                    return -LINUX_EPERM
                inode = self.regular_files[kind[1]].inode
            else:
                inode = self._snapshot_path_inode(old, oldfd, bool(flags & 0x400),
                                                  readable_ranges, user_memory)
        else:
            inode = self._snapshot_path_inode(old, oldfd, bool(flags & 0x400),
                                              readable_ranges, user_memory)
        if inode < 0:
            return inode
        node = self.namespace[inode]
        if node.kind == 2:
            return -LINUX_EPERM
        if not node.nlink:
            return -LINUX_ENOENT
        if node.nlink >= 65000:
            return -LINUX_EMLINK
        destination = self._snapshot_path_inode(new, newfd, True, readable_ranges, user_memory,
                                                parent=True, trim=True, with_trailing=True)
        if isinstance(destination, int):
            return destination
        parent_inode, name, trailing = destination
        parent = self.namespace[parent_inode]
        if parent.kind != 2:
            return -LINUX_ENOTDIR
        if not parent.nlink:
            return -LINUX_ENOENT
        try:
            records = ext4_directory_records(parent.data, len(parent.data), block_size=self.root_block_size,
                                              inode_count=self.root_inode_count,
                                              has_filetype=self.root_dirent_has_filetype)
        except ValueError:
            return -LINUX_EIO
        if any(number and entry == name for _, number, _, entry in records):
            return -LINUX_EEXIST
        if trailing:
            return -LINUX_ENOENT
        error = self._snapshot_mutation_permission(parent)
        if error:
            return error
        directory = bytearray(parent.data)
        needed = (len(name) + 11) & ~3
        for offset, number, _, entry in records:
            length = struct.unpack_from("<H", directory, offset + 4)[0]
            if not number and directory[offset + 7] == 0xDE:
                continue
            minimum = (len(entry) + 11) & ~3 if number else 0
            if length - minimum < needed:
                continue
            if minimum:
                struct.pack_into("<H", directory, offset + 4, minimum)
            position = offset + minimum
            length -= minimum
            break
        else:
            position = len(directory)
            length = self.root_block_size
            size = position + length
            if size > EXT4_CACHE_BYTES:
                return -LINUX_ENOSPC
            error = self._resize_snapshot_file(parent_inode, size)
            if error:
                return error
            parent = self.namespace[parent_inode]
            directory = bytearray(parent.data)
        struct.pack_into("<IHBB", directory, position, inode, length, len(name),
                         node.kind if self.root_dirent_has_filetype else 0)
        directory[position + 8:position + 8 + len(name)] = name
        self._publish_snapshot_file(replace(parent, data=bytes(directory)))
        self._publish_snapshot_file(replace(
            node, nlink=node.nlink + 1, references=node.references + 1))
        self._touch_snapshot_ctime(parent, data_change=True)
        self._touch_snapshot_ctime(node)
        return 0

    def _rename_snapshot_file(self, old, oldfd, new, newfd, flags, readable_ranges, user_memory):
        """Move a file, symlink or directory without changing inode identity."""
        def parent_name(address, dirfd):
            result = self._snapshot_path_inode(address, dirfd, True, readable_ranges, user_memory,
                                               parent=True, trim=True, with_trailing=True)
            return -LINUX_EBUSY if result == -LINUX_EEXIST else result

        def records(node):
            return ext4_directory_records(node.data, len(node.data), block_size=self.root_block_size,
                                          inode_count=self.root_inode_count,
                                          has_filetype=self.root_dirent_has_filetype)

        def find(parent, name):
            if parent.kind != 2:
                return -LINUX_ENOTDIR
            if not parent.nlink:
                return -LINUX_ENOENT
            try:
                return next(((offset, inode) for offset, inode, _, entry in records(parent)
                             if inode and entry == name), None)
            except ValueError:
                return -LINUX_EIO

        source = parent_name(old, oldfd)
        if isinstance(source, int):
            return source
        old_parent, old_name, trailing = source
        if old_name in (b".", b".."):
            return -LINUX_EBUSY
        found = find(self.namespace[old_parent], old_name)
        if isinstance(found, int):
            return found
        if found is None:
            return -LINUX_ENOENT
        old_offset, inode = found
        node = self.namespace.get(inode)
        if node is None or not node.nlink:
            return -LINUX_EIO
        is_dir = node.kind == 2
        dotdot = None
        if is_dir:
            if inode == 2:
                return -LINUX_EBUSY
            if node.parent != old_parent:
                return -LINUX_EIO
            try:
                rows = records(node)
            except ValueError:
                return -LINUX_EIO
            if len(rows) < 2 or rows[1][1::2] != (old_parent, b".."):
                return -LINUX_EIO
            dotdot = rows[1][0]
        elif trailing:
            return -LINUX_ENOTDIR
        destination = parent_name(new, newfd)
        if isinstance(destination, int):
            return destination
        new_parent, new_name, trailing = destination
        if new_name in (b".", b".."):
            return -LINUX_EBUSY
        if trailing and not is_dir:
            return -LINUX_ENOTDIR
        if is_dir:
            ancestor = new_parent
            for _ in range(EXT4_CACHE_MAX_NODES):
                if ancestor == inode:
                    return -LINUX_EINVAL
                row = self.namespace.get(ancestor)
                if row is None:
                    return -LINUX_EIO
                if row.kind != 2:
                    return -LINUX_ENOTDIR
                if ancestor == 2:
                    break
                ancestor = row.parent
            else:
                return -LINUX_EIO
        parent = self.namespace[new_parent]
        found = find(parent, new_name)
        if isinstance(found, int):
            return found
        # Preserve the no-op rule for two names of the same inode.
        if found is not None:
            if flags:
                return -LINUX_EEXIST
            if found[1] == inode:
                return 0
        error = self._snapshot_mutation_permission(self.namespace[old_parent], node)
        if error:
            return error
        if is_dir and old_parent != new_parent:
            error = self._snapshot_permission(node, 2)
            if error:
                return error
        if found is not None:
            victim = self.namespace.get(found[1])
            if victim is None:
                return -LINUX_EIO
            error = self._snapshot_mutation_permission(parent, victim)
        else:
            error = self._snapshot_mutation_permission(parent)
        if error:
            return error
        replaced = None
        directory = bytearray(parent.data)
        if found is not None:
            entry, replaced_inode = found
            replaced = self.namespace.get(replaced_inode)
            if replaced is None or not replaced.nlink:
                return -LINUX_EIO
            if is_dir:
                if replaced.kind != 2:
                    return -LINUX_ENOTDIR
                try:
                    if any(number and name not in (b".", b"..")
                           for _, number, _, name in records(replaced)):
                        return -LINUX_ENOTEMPTY
                except ValueError:
                    return -LINUX_EIO
            elif replaced.kind == 2:
                return -LINUX_EISDIR
            length = struct.unpack_from("<H", directory, entry + 4)[0]
        else:
            if is_dir and old_parent != new_parent and parent.nlink == 0xFFFFFFFF:
                return -LINUX_ENOSPC
            needed = (len(new_name) + 11) & ~3
            if old_parent == new_parent and struct.unpack_from("<H", directory, old_offset + 4)[0] >= needed:
                entry = old_offset
                length = struct.unpack_from("<H", directory, entry + 4)[0]
            else:
                for offset, number, _, name in records(parent):
                    length = struct.unpack_from("<H", directory, offset + 4)[0]
                    if not number and directory[offset + 7] == 0xDE:
                        continue
                    minimum = (len(name) + 11) & ~3 if number else 0
                    if length - minimum < needed:
                        continue
                    if minimum:
                        struct.pack_into("<H", directory, offset + 4, minimum)
                    entry = offset + minimum
                    length -= minimum
                    break
                else:
                    entry = len(directory)
                    length = self.root_block_size
                    size = entry + length
                    if size > EXT4_CACHE_BYTES:
                        return -LINUX_ENOSPC
                    error = self._resize_snapshot_file(new_parent, size)
                    if error:
                        return error
                    parent = self.namespace[new_parent]
                    directory = bytearray(parent.data)
        # No further allocation or rejection is possible.
        struct.pack_into("<IHBB", directory, entry, inode, length, len(new_name),
                         node.kind if self.root_dirent_has_filetype else 0)
        directory[entry + 8:entry + 8 + len(new_name)] = new_name
        old_directory = directory if old_parent == new_parent else bytearray(self.namespace[old_parent].data)
        if old_parent != new_parent or old_offset != entry:
            struct.pack_into("<I", old_directory, old_offset, 0)
            struct.pack_into("<H", old_directory, old_offset + 6, 0)
        self._publish_snapshot_file(replace(parent, data=bytes(directory)))
        if old_parent != new_parent:
            self._publish_snapshot_file(replace(self.namespace[old_parent], data=bytes(old_directory)))
        if replaced is not None:
            self._publish_snapshot_file(replace(
                replaced, nlink=0 if is_dir else replaced.nlink - 1,
                references=0 if is_dir else replaced.references - 1))
            if is_dir:
                current = self.namespace[new_parent]
                self._publish_snapshot_file(replace(current, nlink=current.nlink - 1))
        if is_dir and old_parent != new_parent:
            previous = self.namespace[old_parent]
            current = self.namespace[new_parent]
            self._publish_snapshot_file(replace(previous, nlink=previous.nlink - 1))
            self._publish_snapshot_file(replace(current, nlink=current.nlink + 1))
            data = bytearray(node.data)
            struct.pack_into("<I", data, dotdot, new_parent)
            node = replace(node, data=bytes(data))
        if is_dir or (node.parent == old_parent and node.name == old_name):
            self._publish_snapshot_file(replace(node, parent=new_parent, name=new_name))
        self._touch_snapshot_ctime(self.namespace[old_parent], data_change=True)
        if old_parent != new_parent:
            self._touch_snapshot_ctime(self.namespace[new_parent], data_change=True)
        self._touch_snapshot_ctime(node)
        if replaced is not None:
            self._touch_snapshot_ctime(replaced)
        return 0

    def _snapshot_layout(self):
        # Mount reservations are contiguous in namespace insertion order.
        # Once mutations begin, keep their byte offsets independently of size.
        if self.snapshot_offsets:
            return self.snapshot_offsets.copy()
        offsets = {}
        cursor = 0
        block = self.root_block_size
        for inode, node in self.namespace.items():
            offsets[inode] = cursor
            cursor += self.snapshot_capacities.get(
                inode, (len(node.data) + block - 1) // block * block)
        return offsets

    def _snapshot_allocate_range(self, used, free_blocks, size):
        """Reserve a contiguous free run or tail; failure changes neither."""
        block = self.root_block_size
        needed = size // block
        run = 0
        for index in range(used // block):
            run = run + 1 if index in free_blocks else 0
            if run == needed:
                start = index + 1 - needed
                free_blocks.difference_update(range(start, start + needed))
                return start * block, used
        if used + size > EXT4_CACHE_BYTES:
            return None
        return used, used + size

    def _snapshot_plan_directory(self, parent_inode, size, child_cost, used):
        # Simulate parent relocation followed by child allocation on a copy.
        block = self.root_block_size
        capacity = self.snapshot_capacities.get(parent_inode,
                                                 len(self.namespace[parent_inode].data))
        free = self.snapshot_free_blocks.copy()
        if size > capacity:
            result = self._snapshot_allocate_range(used, free, size)
            if result is None:
                return False
            _, used = result
            old = self._snapshot_layout()[parent_inode] // block
            free.update(range(old, old + capacity // block))
        return not child_cost or self._snapshot_allocate_range(used, free, child_cost) is not None

    def _create_snapshot_file(self, parent_inode, name, mode, *, is_dir=False, symlink_target=None):
        parent = self.namespace[parent_inode]
        if parent.kind != 2:
            return -LINUX_ENOTDIR
        if not parent.nlink:
            return -LINUX_ENOENT
        error = self._snapshot_mutation_permission(parent)
        if error:
            return error
        # M408: reuse an unlinked row only after all direct and ancestor
        # pins are gone. Keep dictionary order to mirror stable row order.
        pins = {self.cwd_inode}
        pins.update(d.inode for d in self.regular_files.values())
        pins.update(d.inode for d in self.directories.values())
        pins.update(n.parent for n in self.namespace.values()
                    if n.kind == 2 and n.parent != n.inode)
        reusable = next((n.inode for n in self.namespace.values()
                         if n.inode >= 11 and not n.nlink and n.inode not in pins), None)
        if reusable is None and len(self.namespace) >= EXT4_CACHE_MAX_NODES:
            return -LINUX_ENOSPC
        inode = reusable if reusable is not None else next((
            i for i in range(11, min(self.root_inode_count + 1, 11 + EXT4_CACHE_MAX_NODES))
            if i not in self.namespace), None)
        if inode is None:
            return -LINUX_ENOSPC
        block = self.root_block_size
        used = self.snapshot_used
        if used is None:
            used = sum((len(row.data) + block - 1) // block * block
                       for row in self.namespace.values())
        retained = 0 if reusable is None else self.snapshot_capacities.get(
            reusable, (len(self.namespace[reusable].data) + block - 1) // block * block)
        child_capacity = block if is_dir else ((len(symlink_target) + block - 1) // block * block
                                                if symlink_target is not None else 0)
        child_cost = child_capacity if retained < child_capacity else 0
        if is_dir and parent.nlink == 0xFFFFFFFF:
            return -LINUX_ENOSPC
        directory = bytearray(parent.data)
        needed = (len(name) + 11) & ~3
        for offset, old_inode, _, old_name in ext4_directory_records(
                parent.data, len(parent.data), block_size=self.root_block_size,
                inode_count=self.root_inode_count, has_filetype=self.root_dirent_has_filetype):
            length = struct.unpack_from("<H", directory, offset + 4)[0]
            if not old_inode and directory[offset + 7] == 0xDE:
                continue
            minimum = (len(old_name) + 11) & ~3 if old_inode else 0
            if length - minimum < needed:
                continue
            if minimum:
                struct.pack_into("<H", directory, offset + 4, minimum)
            entry = offset + minimum
            length -= minimum
            break
        else:
            entry = len(directory)
            length = self.root_block_size
            size = entry + length
            if size > EXT4_CACHE_BYTES:
                return -LINUX_ENOSPC
            if child_cost and not self._snapshot_plan_directory(parent_inode, size, child_cost, used):
                return -LINUX_ENOSPC
            error = self._resize_snapshot_file(parent_inode, size)
            if error:
                return error
            parent = self.namespace[parent_inode]
            directory = bytearray(parent.data)
        child_offset = None
        if child_cost:
            current_used = self.snapshot_used if self.snapshot_used is not None else used
            reservation = self._snapshot_allocate_range(current_used, self.snapshot_free_blocks, child_cost)
            if reservation is None:
                return -LINUX_ENOSPC
            child_offset, self.snapshot_used = reservation
        self.snapshot_offsets = self._snapshot_layout()
        if reusable is None or not retained:
            self.snapshot_offsets[inode] = 0
        if reusable is not None:
            # Keep the reservation attached to the reused row. The new
            # logical contents are empty (or a freshly initialized directory).
            if self.snapshot_used is None:
                self.snapshot_used = used
            self.snapshot_capacities[reusable] = retained
        if child_offset is not None:
            if retained:
                old = self.snapshot_offsets[inode] // block
                self.snapshot_free_blocks.update(range(old, old + retained // block))
            self.snapshot_offsets[inode] = child_offset
        if child_capacity:
            self.snapshot_capacities[inode] = max(retained, child_capacity)
        kind = 2 if is_dir else 7 if symlink_target is not None else 1
        filetype = kind if self.root_dirent_has_filetype else 0
        struct.pack_into("<IHBB", directory, entry, inode, length, len(name), filetype)
        directory[entry + 8:entry + 8 + len(name)] = name
        self._publish_snapshot_file(replace(parent, data=bytes(directory),
                                            nlink=parent.nlink + int(is_dir)))
        data = b""
        if is_dir:
            child = bytearray(block)
            struct.pack_into("<IHBB", child, 0, inode, 12, 1, filetype)
            child[8:9] = b"."
            struct.pack_into("<IHBB", child, 12, parent_inode, block - 12, 2, filetype)
            child[20:22] = b".."
            data = bytes(child)
        elif symlink_target is not None:
            data = symlink_target
        node_mode = 0o120777 if symlink_target is not None else (
            (0o040000 if is_dir else 0o100000) | (mode & ~self.umask & 0o777))
        inherited_group = bool(parent.mode & 0o2000)
        gid = parent.gid if inherited_group else self.fsids[1]
        if is_dir and inherited_group:
            node_mode |= 0o2000
        node = Ext4Node(inode, parent_inode, name, node_mode,
                        self.fsids[0], gid, 2 if is_dir else 1, child_capacity // 512, data,
                        references=1)
        self._publish_snapshot_file(node)
        self._touch_snapshot_ctime(parent, data_change=True)
        self._touch_snapshot_ctime(node, created=True)
        return inode

    def _resize_snapshot_file(self, inode, size):
        if not 0 <= size <= EXT4_CACHE_BYTES:
            return -LINUX_ENOSPC
        node = self.namespace[inode]
        if size == len(node.data):
            return 0
        block = self.root_block_size
        rounded = lambda n: (n + block - 1) // block * block
        used = self.snapshot_used
        if used is None:
            used = sum(rounded(len(row.data)) for row in self.namespace.values())
        capacity = self.snapshot_capacities.get(inode, rounded(len(node.data)))
        if size > capacity:
            new_capacity = rounded(size)
            reservation = self._snapshot_allocate_range(used, self.snapshot_free_blocks, new_capacity)
            if reservation is None:
                return -LINUX_ENOSPC
            destination, used = reservation
            offsets = self._snapshot_layout()
            if capacity:
                old = offsets[inode] // block
                self.snapshot_free_blocks.update(range(old, old + capacity // block))
            offsets[inode] = destination
            self.snapshot_offsets = offsets
            capacity = new_capacity
        self.snapshot_used = used
        self.snapshot_capacities[inode] = capacity
        eligible = inode in self.snapshot_disk_files and node.kind == 1
        self._publish_snapshot_file(replace(node, data=node.data[:size].ljust(size, b"\0"),
                                            blocks=node.blocks if eligible and (not self.snapshot_dirty or self.snapshot_data_only)
                                            else rounded(size) // 512),
                                    data_only=eligible)
        if node.kind == 1:
            self._touch_snapshot_ctime(node, data_change=True)
        return 0

    def _write_snapshot_file(self, opened, address, count, offset, readable_ranges, user_memory):
        if not opened.status_flags & 3:
            return -LINUX_EBADF
        if count == 0:
            return 0
        end = offset + count
        if end > EXT4_CACHE_BYTES:
            return -LINUX_ENOSPC
        for low, high in readable_ranges:
            if low <= address and address + count <= high:
                raw = (user_memory or {}).get(low, b"")
                data = raw[address-low:address-low+count].ljust(count, b"\0")
                break
        else:
            return -LINUX_EFAULT
        if end > len(opened.data):
            error = self._resize_snapshot_file(opened.inode, end)
            if error:
                return error
        node = self.namespace[opened.inode]
        updated = node.data[:offset] + data + node.data[end:]
        self._publish_snapshot_file(replace(node, data=updated), data_only=True)
        self._touch_snapshot_ctime(node, data_change=True)
        return count

    def _cwd_path(self):
        if self.namespace is None or self.cwd_inode == 2:
            return b"/\0"
        components = []
        inode = self.cwd_inode
        for _ in range(128):
            if inode == 2:
                path = b"/" + b"/".join(reversed(components)) + b"\0"
                return path if len(path) <= LINUX_PATH_MAX else -LINUX_ENAMETOOLONG
            node = self.namespace[inode]
            if not node.nlink:
                return -LINUX_ENOENT
            components.append(node.name)
            inode = node.parent
        return -LINUX_EIO

    def dispatch(
        self,
        *,
        syscall_number: int,
        arg0: int = 0,
        arg1: int = 0,
        arg2: int = 0,
        process_root_pa: int,
        live_cr3: int,
        readable_ranges: tuple[tuple[int, int], ...] = (),
        user_memory: dict[int, bytes] | None = None,
        arg3: int = 0,
        arg4: int = 0,
        arg5: int = 0,
        writable_ranges: tuple[tuple[int, int], ...] = (),
    ) -> BootstrapSyscallResult:
        if (
            self.exited
            or process_root_pa <= 0
            or (live_cr3 & ~0xFFF) != process_root_pa
            or (live_cr3 & 0xFFF) != 0
        ):
            return BootstrapSyscallResult(False)

        # Linux types these fd/cmd fields as unsigned int, so only the low 32
        # register bits participate in descriptor and command lookup.
        if syscall_number in (
            LINUX_SYS_READ, LINUX_SYS_WRITE, LINUX_SYS_CLOSE, LINUX_SYS_DUP,
            LINUX_SYS_DUP2, LINUX_SYS_DUP3, LINUX_SYS_FCNTL, LINUX_SYS_FSTAT,
            LINUX_SYS_IOCTL, LINUX_SYS_FCHDIR, LINUX_SYS_FCHMOD, LINUX_SYS_FCHOWN,
            LINUX_SYS_FSYNC, LINUX_SYS_FDATASYNC, LINUX_SYS_SYNCFS, LINUX_SYS_FLOCK,
            LINUX_SYS_FADVISE64, LINUX_SYS_READAHEAD,
        ):
            arg0 &= 0xFFFFFFFF
        if syscall_number in (LINUX_SYS_DUP2, LINUX_SYS_DUP3):
            arg1 &= 0xFFFFFFFF
        if syscall_number == LINUX_SYS_DUP3:
            arg2 &= 0xFFFFFFFF
        if syscall_number == LINUX_SYS_FCNTL:
            arg1 &= 0xFFFFFFFF

        if syscall_number in (LINUX_SYS_READ, LINUX_SYS_WRITE) and self.fd_kind.get(arg0, "console") != "console" and self.fd_kind[arg0][0] == "e":
            # M288: eventfd read takes the counter (or 1 with EFD_SEMAPHORE),
            # write adds; either would block forever (one thread): -EAGAIN.
            event = self.eventfds[self.fd_kind[arg0][1]]
            if arg2 < 8:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if syscall_number == LINUX_SYS_READ:
                if not any(low <= arg1 and arg1 + 8 <= high for low, high in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                if event.counter == 0:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EAGAIN)
                value = 1 if event.semaphore else event.counter
                event.counter -= value
                return BootstrapSyscallResult(True, return_value=8, output=value.to_bytes(8, "little"))
            raw = None
            for low, high in readable_ranges:
                if low <= arg1 and arg1 + 8 <= high:
                    raw = (user_memory or {}).get(low, bytes(high - low))[arg1 - low:arg1 - low + 8].ljust(8, b"\0")
            if raw is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            value = int.from_bytes(raw, "little")
            if value == (1 << 64) - 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if event.counter + value > LINUX_EVENTFD_MAX:
                return BootstrapSyscallResult(True, return_value=-LINUX_EAGAIN)
            event.counter += value
            return BootstrapSyscallResult(True, return_value=8)
        if syscall_number in (LINUX_SYS_READV, LINUX_SYS_WRITEV) and self.fd_kind.get(arg0, "console") != "console" and self.fd_kind[arg0][0] == "e":
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_GETDENTS64:
            # M388: fd and count are Linux unsigned-int syscall arguments.
            fd = arg0 & 0xFFFFFFFF
            count = arg2 & 0xFFFFFFFF
            if fd not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[fd]
            if kind == "console" or kind[0] != "d":
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOTDIR)
            opened = self.directories[kind[1]]
            if self.namespace is not None and not self.namespace[opened.inode].nlink:
                return BootstrapSyscallResult(True, return_value=0)
            data, size = self._directory_source(opened.inode)
            try:
                entries = linux_ext4_dirent64_entries(
                    data, size,
                    has_filetype=self.root_dirent_has_filetype,
                    inode_count=self.root_inode_count, block_size=self.root_block_size,
                    cursor=opened.offset,
                )
            except ValueError:
                return BootstrapSyscallResult(True, return_value=-LINUX_EIO)

            output = bytearray()
            next_offset = opened.offset
            stopped_early = False
            for entry_start, entry_next, record in entries:
                if len(output) + len(record) > count:
                    if not output:
                        # ext4 has consumed any deleted records before this
                        # first live entry; keep the cursor at that entry.
                        opened.offset = entry_start
                        return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                    stopped_early = True
                    break
                destination = arg1 + len(output)
                if (
                    destination < 0
                    or destination > 0xFFFFFFFFFFFFFFFF - len(record)
                    or not any(
                        start <= destination and destination + len(record) <= limit
                        for start, limit in writable_ranges
                    )
                ):
                    if not output:
                        # As with -EINVAL, a first-record fault leaves the
                        # current live entry pending after skipped tombstones.
                        opened.offset = entry_start
                        return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                    stopped_early = True
                    break
                output.extend(record)
                next_offset = entry_next
            if not stopped_early:
                next_offset = size
            opened.offset = next_offset
            if output:
                self._touch_snapshot_atime(opened.inode)
            return BootstrapSyscallResult(True, return_value=len(output), output=bytes(output))
        if syscall_number in (LINUX_SYS_OPEN, LINUX_SYS_OPENAT, LINUX_SYS_CREAT):
            # M398: regular files resolve through the snapshot when mounted;
            # openat directory descriptors still name only the root.
            if syscall_number == LINUX_SYS_CREAT:
                if self.namespace is None:
                    return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
                path_address, flags, mode = arg0, LINUX_O_CREAT | 1 | LINUX_O_TRUNC, arg1
                dirfd = LINUX_AT_FDCWD
            elif syscall_number == LINUX_SYS_OPEN:
                path_address, flags, mode = arg0, arg1 & 0xFFFFFFFF, arg2
                dirfd = LINUX_AT_FDCWD
            else:
                mode = arg3
                path_address, flags = arg1, arg2 & 0xFFFFFFFF
                dirfd = arg0 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
            path = bytearray()
            terminated = False
            for offset in range(LINUX_PATH_MAX):
                pointer = path_address + offset
                for low, high in readable_ranges:
                    if low <= pointer < high:
                        segment = (user_memory or {}).get(low, bytes(high - low))
                        byte = segment[pointer - low] if pointer - low < len(segment) else 0
                        break
                else:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                if byte == 0:
                    terminated = True
                    break
                path.append(byte)
            if not terminated:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENAMETOOLONG)
            path_bytes = bytes(path)
            if not path_bytes:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
            absolute = path_bytes.startswith(b"/")
            start_inode = 2 if absolute else self.cwd_inode
            if syscall_number == LINUX_SYS_OPENAT and not absolute:
                if dirfd != LINUX_AT_FDCWD:
                    if dirfd < 0 or dirfd >= LINUX_NOFILE_LIMIT or dirfd not in self.fds:
                        return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
                    base_kind = self.fd_kind[dirfd]
                    if base_kind == "console" or base_kind[0] != "d":
                        return BootstrapSyscallResult(True, return_value=-LINUX_ENOTDIR)
                    start_inode = self.directories[base_kind[1]].inode
            node = None
            create_parent = None
            if self.namespace is not None:
                exclusive = flags & (LINUX_O_CREAT | LINUX_O_EXCL) == (LINUX_O_CREAT | LINUX_O_EXCL)
                inode = self._snapshot_lookup(start_inode, path_bytes,
                                              follow=not exclusive and not bool(flags & LINUX_O_NOFOLLOW))
                if inode == -LINUX_ENOENT and flags & LINUX_O_CREAT:
                    prefix, _, name = path_bytes.rpartition(b"/")
                    if not name:
                        return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
                    parent_path = prefix or (b"/" if absolute else b".")
                    create_parent = self._snapshot_lookup(start_inode, parent_path, follow=True)
                    if create_parent < 0:
                        return BootstrapSyscallResult(True, return_value=create_parent)
                    if self.namespace[create_parent].kind != 2:
                        return BootstrapSyscallResult(True, return_value=-LINUX_ENOTDIR)
                    if len(name) > LINUX_NAME_MAX:
                        return BootstrapSyscallResult(True, return_value=-LINUX_ENAMETOOLONG)
                    is_root = False
                elif inode < 0:
                    return BootstrapSyscallResult(True, return_value=inode)
                else:
                    if exclusive:
                        return BootstrapSyscallResult(True, return_value=-LINUX_EEXIST)
                    node = self.namespace[inode]
                    if node.kind == 7:
                        error = LINUX_ENOTDIR if flags & LINUX_O_DIRECTORY else LINUX_ELOOP
                        return BootstrapSyscallResult(True, return_value=-error)
                    if node.kind not in (1, 2):
                        return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
                    is_root = node.kind == 2
            else:
                # The bounded root walker folds repeated separators and root
                # "."/".." components, but never traverses beneath a real entry.
                component = None
                cursor = 0
                while cursor < len(path_bytes):
                    while cursor < len(path_bytes) and path_bytes[cursor] == ord("/"):
                        cursor += 1
                    if cursor == len(path_bytes):
                        break
                    start = cursor
                    while cursor < len(path_bytes) and path_bytes[cursor] != ord("/"):
                        cursor += 1
                    part = path_bytes[start:cursor]
                    if len(part) > LINUX_NAME_MAX:
                        return BootstrapSyscallResult(True, return_value=-LINUX_ENAMETOOLONG)
                    if part in (b".", b".."):
                        continue
                    # Scan the directory even for names outside the one-inode
                    # cache, so malformed dirents take precedence over ENOENT.
                    inode = linux_ext4_root_lookup(
                        self.root_directory_block,
                        self.root_directory_size,
                        part,
                        has_filetype=self.root_dirent_has_filetype,
                        inode_count=self.root_inode_count, block_size=self.root_block_size,
                    )
                    if inode < 0:
                        return BootstrapSyscallResult(True, return_value=inode)
                    if inode != 12:
                        return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
                    if cursor < len(path_bytes):
                        return BootstrapSyscallResult(True, return_value=-LINUX_ENOTDIR)
                    component = part
                    break
                is_root = component is None
            if is_root:
                if self.namespace is not None and flags & LINUX_O_CREAT:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EISDIR)
                access = flags & 3
                if access == 3:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if access:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EISDIR)
                allowed = LINUX_O_CLOEXEC | LINUX_O_LARGEFILE | LINUX_O_NOCTTY | LINUX_O_NONBLOCK | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW
                if flags & ~allowed:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if node is not None:
                    denied = self._snapshot_permission(node, 4)
                    if denied:
                        return BootstrapSyscallResult(True, return_value=denied)
                fd = next((candidate for candidate in range(LINUX_NOFILE_LIMIT) if candidate not in self.fds), None)
                if fd is None:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EMFILE)
                used_handles = set(self.regular_files) | set(self.directories)
                handle = next((candidate for candidate in range(LINUX_EXT4_DIR_FD_COUNT) if candidate not in used_handles), None)
                if handle is None:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EMFILE)
                status_flags = LINUX_O_LARGEFILE | (flags & (LINUX_O_NONBLOCK | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW))
                self.directories[handle] = self._root_directory(status_flags, inode=node.inode if node is not None else 2)
                self._fd_open(fd, ("d", handle), bool(flags & LINUX_O_CLOEXEC))
                return BootstrapSyscallResult(True, return_value=fd)
            if node is None and create_parent is None and component != b"hello.txt":
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
            if flags & LINUX_O_DIRECTORY:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOTDIR)
            access = flags & 3
            if access == 3:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if access and node is None and create_parent is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EROFS)
            if flags & LINUX_O_TRUNC and (not access or (node is None and create_parent is None)):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            allowed = LINUX_O_TRUNC | 3 | LINUX_O_CLOEXEC | LINUX_O_LARGEFILE | LINUX_O_NOCTTY | LINUX_O_NONBLOCK | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW
            if self.namespace is not None:
                allowed |= LINUX_O_CREAT | LINUX_O_EXCL
            if flags & ~allowed:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if create_parent is not None:
                denied = self._snapshot_permission(self.namespace[create_parent], 3)
            elif node is not None:
                denied = self._snapshot_permission(node, (4, 2, 6)[access])
            else:
                denied = 0
            if denied:
                return BootstrapSyscallResult(True, return_value=denied)
            fd = next((candidate for candidate in range(LINUX_NOFILE_LIMIT) if candidate not in self.fds), None)
            if fd is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EMFILE)
            used_handles = set(self.regular_files) | set(self.directories)
            handle = next((candidate for candidate in range(
                LINUX_EXT4_FILE_FD_BASE,
                LINUX_EXT4_FILE_FD_BASE + LINUX_EXT4_FILE_FD_COUNT,
            ) if candidate not in used_handles), None)
            if handle is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EMFILE)
            status_flags = LINUX_O_LARGEFILE | (flags & (3 | LINUX_O_NONBLOCK | LINUX_O_NOFOLLOW))
            if create_parent is not None:
                present = ext4_namespace_lookup(self.namespace, create_parent, name, follow=False,
                                                block_size=self.root_block_size)
                if present != -LINUX_ENOENT:
                    return BootstrapSyscallResult(True, return_value=present if present < 0 else -LINUX_ENOENT)
                inode = self._create_snapshot_file(create_parent, name, mode)
                if inode < 0:
                    return BootstrapSyscallResult(True, return_value=inode)
                node = self.namespace[inode]
            if node is None:
                opened = BootstrapRegularFile(
                    ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA, status_flags=status_flags,
                )
            else:
                if flags & LINUX_O_TRUNC:
                    self._resize_snapshot_file(node.inode, 0)
                    node = self.namespace[node.inode]
                opened = BootstrapRegularFile(
                    node.data, inode=node.inode, mode=node.mode, uid=node.uid,
                    gid=node.gid, nlink=node.nlink, blocks=node.blocks,
                    block_size=self.root_block_size, status_flags=status_flags,
                )
            self.regular_files[handle] = opened
            self._fd_open(fd, ("f", handle), bool(flags & LINUX_O_CLOEXEC))
            return BootstrapSyscallResult(True, return_value=fd)

        if syscall_number == LINUX_SYS_WRITE:
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[arg0]
            if kind != "console":
                if kind[0] == "f":
                    opened = self.regular_files[kind[1]]
                    count = self._write_snapshot_file(opened, arg1, arg2, opened.offset,
                                                      readable_ranges, user_memory)
                    if count > 0:
                        opened.offset += count
                    return BootstrapSyscallResult(True, return_value=count)
                # M286: write into a pipe (short when nearly full).
                if kind[0] != "w":
                    return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
                pipe = self.pipes[kind[1]]
                if arg2 == 0:
                    # M305: a zero-byte write succeeds even with no reader.
                    return BootstrapSyscallResult(True, return_value=0)
                if pipe.readers == 0:
                    if self.sigactions.get(LINUX_SIGPIPE, (0, 0, 0, 0))[0] == 0:
                        self.exited = True
                        self.exit_status = 128 + LINUX_SIGPIPE
                        return BootstrapSyscallResult(True, return_value=0, exit_status=self.exit_status)
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPIPE)
                count = min(arg2, LINUX_PIPE_CAPACITY - len(pipe.data))
                if arg2 <= LINUX_PIPE_CAPACITY and count < arg2:
                    # M305: writes up to PIPE_BUF (the 4096-byte capacity)
                    # are atomic: all or -EAGAIN.
                    count = 0
                if count == 0:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EAGAIN)
                for start, limit in readable_ranges:
                    if start <= arg1 and arg1 + count <= limit:
                        data = (user_memory or {}).get(start, bytes(limit - start))
                        pipe.data += data[arg1 - start:arg1 - start + count].ljust(count, b"\0")
                        return BootstrapSyscallResult(True, return_value=count)
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            count = min(arg2, LINUX_WRITE_MAX_BYTES)
            if count == 0:
                return BootstrapSyscallResult(True, return_value=0)
            end = arg1 + count
            for start, limit in readable_ranges:
                if start <= arg1 and end <= limit:
                    data = (user_memory or {}).get(start, b"")
                    output = data[arg1 - start:end - start]
                    self.write_count += 1
                    return BootstrapSyscallResult(True, return_value=count, output=output)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)

        if syscall_number in (LINUX_SYS_EXIT, LINUX_SYS_EXIT_GROUP):
            self.exited = True
            self.exit_status = arg0 & 0xFF
            return BootstrapSyscallResult(True, return_value=0, exit_status=self.exit_status)

        if syscall_number in (LINUX_SYS_MKNOD, LINUX_SYS_MKNODAT):
            # M325: file type first (directory -EPERM, unknown -EINVAL),
            # then the path is read and not found.
            mode, path = (arg1, arg0) if syscall_number == LINUX_SYS_MKNOD else (arg2, arg1)
            kind = mode & 0o170000
            if kind == 0o040000:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if kind not in (0, 0o100000, 0o020000, 0o060000, 0o010000, 0o140000):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(path, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_REBOOT:
            # M324: CAP_SYS_BOOT, magic numbers, then CAD_ON/CAD_OFF only.
            if not self.cap_effective >> LINUX_CAP_SYS_BOOT & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if arg0 & 0xFFFFFFFF != LINUX_REBOOT_MAGIC1 or arg1 & 0xFFFFFFFF not in LINUX_REBOOT_MAGIC2:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            cmd = arg2 & 0xFFFFFFFF
            if cmd in (0, 0x89ABCDEF):
                self.cad_enabled = cmd != 0
                return BootstrapSyscallResult(True, return_value=0)
            if cmd in (0x01234567, 0xCDEF0123, 0x4321FEDC, 0xA1B2C3D4, 0xD000FCE2):
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number in (LINUX_SYS_INIT_MODULE, LINUX_SYS_FINIT_MODULE, LINUX_SYS_DELETE_MODULE):
            # M323: no module loader and no loaded modules.
            if not self.cap_effective >> LINUX_CAP_SYS_MODULE & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            readable = lambda a, n: any(low <= a and a + n <= high for low, high in readable_ranges)
            if syscall_number == LINUX_SYS_INIT_MODULE:
                if arg1 >= 64 and not readable(arg0, arg1):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOEXEC)
            if syscall_number == LINUX_SYS_FINIT_MODULE:
                if arg2 & 0xFFFFFFFF & ~7:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if arg0 not in self.fds:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not readable(arg0, 1):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
        if syscall_number == LINUX_SYS_UNSHARE:
            # M322: sharing-related flags are no-ops; no namespaces exist.
            if arg0 & ~LINUX_UNSHARE_NOOP_FLAGS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_SETNS:
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number in (LINUX_SYS_SYNC_FILE_RANGE, LINUX_SYS_FALLOCATE):
            # M321: no open fd is a regular file.
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[arg0]
            pipe_end = kind[0] if kind != "console" and kind[0] in "rw" else None
            signed = lambda v: v - (1 << 64) if v >> 63 else v
            if syscall_number == LINUX_SYS_SYNC_FILE_RANGE:
                offset, nbytes = signed(arg1), signed(arg2)
                if arg3 & 0xFFFFFFFF & ~7 or offset < 0 or nbytes < 0 or offset + nbytes >= 1 << 63:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                return BootstrapSyscallResult(True, return_value=-LINUX_ESPIPE)
            if signed(arg2) < 0 or signed(arg3) <= 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 & 0xFFFFFFFF & ~0x7F:
                return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP)
            if pipe_end == "r":
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if pipe_end == "w":
                return BootstrapSyscallResult(True, return_value=-LINUX_ESPIPE)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENODEV)
        if syscall_number in (LINUX_SYS_FADVISE64, LINUX_SYS_READAHEAD):
            # M388: the single-block ext4 cache accepts the standard fadvise
            # hints as no-ops; pipe and non-file descriptor behavior is kept.
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[arg0]
            if syscall_number == LINUX_SYS_FADVISE64:
                if kind != "console" and kind[0] in "rw":
                    return BootstrapSyscallResult(True, return_value=-LINUX_ESPIPE)
                offset = arg1 - (1 << 64) if arg1 >= (1 << 63) else arg1
                length = arg2 - (1 << 64) if arg2 >= (1 << 63) else arg2
                advice = arg3 & 0xFFFFFFFF
                if offset < 0 or length < 0 or advice > 5:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if kind != "console" and kind[0] in ("f", "d"):
                    return BootstrapSyscallResult(True, return_value=0)
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if kind != "console" and kind[0] == "w":
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if kind != "console" and kind[0] == "f":
                offset = arg1 - (1 << 64) if arg1 >= (1 << 63) else arg1
                if offset < 0 or arg2 >= (1 << 63):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                return BootstrapSyscallResult(True, return_value=0)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number in (LINUX_SYS_CHROOT, LINUX_SYS_PIVOT_ROOT):
            # M319: chroot looks its path up first; pivot_root needs
            # CAP_SYS_ADMIN. No directory can be found.
            if syscall_number == LINUX_SYS_PIVOT_ROOT and not self.cap_effective >> LINUX_CAP_SYS_ADMIN & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
        if syscall_number in (LINUX_SYS_UMOUNT2, LINUX_SYS_SWAPON, LINUX_SYS_SWAPOFF):
            # M318: umount2 flags are checked first; all need CAP_SYS_ADMIN;
            # no file or mount can be found.
            if syscall_number == LINUX_SYS_UMOUNT2 and arg1 & ~LINUX_UMOUNT_FLAGS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not self.cap_effective >> LINUX_CAP_SYS_ADMIN & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_ACCT:
            # M317: needs CAP_SYS_PACCT; NULL turns accounting off; no
            # accounting file can be found.
            if not self.cap_effective >> LINUX_CAP_SYS_PACCT & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if arg0 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_VHANGUP:
            # M316: needs CAP_SYS_TTY_CONFIG; nothing else holds the console.
            if not self.cap_effective >> LINUX_CAP_SYS_TTY_CONFIG & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_SYSLOG:
            # M315: the kernel log is empty; READ_ALL and SIZE_BUFFER are
            # unprivileged, other actions need CAP_SYSLOG.
            action = arg0 & 0xFFFFFFFF
            if action > 10:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if action == 10:
                return BootstrapSyscallResult(True, return_value=LINUX_SYSLOG_BUFFER)
            if action != 3 and not self.cap_effective >> LINUX_CAP_SYSLOG & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if action in (2, 3, 4):
                length = int.from_bytes((arg2 & 0xFFFFFFFF).to_bytes(4, "little"), "little", signed=True)
                if arg1 == 0 or length < 0:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if length and not any(low <= arg1 and arg1 + length <= high for low, high in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_SETHOSTNAME, LINUX_SYS_SETDOMAINNAME):
            # M314: needs CAP_SYS_ADMIN; at most 64 bytes; uname shows it.
            if not self.cap_effective >> LINUX_CAP_SYS_ADMIN & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if arg1 > LINUX_UTS_NAME_MAX:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            for low, high in readable_ranges:
                if low <= arg0 and arg0 + arg1 <= high:
                    segment = (user_memory or {}).get(low, bytes(high - low))
                    name = segment[arg0 - low:arg0 - low + arg1].ljust(arg1, b"\0")
                    break
            else:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            self.utsname[1 if syscall_number == LINUX_SYS_SETHOSTNAME else 5] = name
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_UNAME:
            end = arg0 + LINUX_UTSNAME_SIZE
            for start, limit in writable_ranges:
                if start <= arg0 and end <= limit:
                    return BootstrapSyscallResult(True, return_value=0, output=linux_utsname_bytes(self.utsname))
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_ARCH_PRCTL:
            if arg0 == LINUX_ARCH_SET_FS:
                if arg1 >= ELF64_USER_ADDRESS_LIMIT:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
                self.fs_base = arg1
                return BootstrapSyscallResult(True, return_value=0)
            if arg0 == LINUX_ARCH_GET_FS:
                for start, limit in writable_ranges:
                    if start <= arg1 and arg1 + 8 <= limit:
                        return BootstrapSyscallResult(True, return_value=0, output=self.fs_base.to_bytes(8, "little"))
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_CLOCK_SETTIME:
            # M326: only CLOCK_REALTIME is settable, to whole seconds.
            if arg0 != LINUX_CLOCK_REALTIME:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            for start, limit in readable_ranges:
                if start <= arg1 and arg1 + 16 <= limit:
                    data = (user_memory or {}).get(start, bytes(limit - start))[arg1 - start:arg1 - start + 16].ljust(16, b"\0")
                    break
            else:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            seconds = int.from_bytes(data[:8], "little", signed=True)
            nanoseconds = int.from_bytes(data[8:], "little")
            if seconds < 0 or nanoseconds >= 1_000_000_000:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not self.cap_effective >> LINUX_CAP_SYS_TIME & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if self.monotonic_ns is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            self.boot_epoch_seconds = max(1, seconds - self.monotonic_ns // 1_000_000_000)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_CLOCK_GETTIME:
            offset = 0
            if arg0 == LINUX_CLOCK_REALTIME:
                if not self.boot_epoch_seconds:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                offset = self.boot_epoch_seconds
            elif arg0 not in LINUX_MONOTONIC_CLOCKS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if self.monotonic_ns is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            for start, limit in writable_ranges:
                if start <= arg1 and arg1 + 16 <= limit:
                    seconds, nanoseconds = divmod(self.monotonic_ns, 1_000_000_000)
                    seconds += offset
                    data = seconds.to_bytes(8, "little") + nanoseconds.to_bytes(8, "little")
                    return BootstrapSyscallResult(True, return_value=0, output=data)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_SET_TID_ADDRESS:
            self.clear_child_tid = arg0
            return BootstrapSyscallResult(True, return_value=LINUX_INIT_PID)
        if syscall_number == LINUX_SYS_SET_ROBUST_LIST:
            if arg1 != 24:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            self.robust_list_head = arg0
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_GETRANDOM:
            if arg2 & ~7:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            if not self.rdrand_available:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
            count = min(arg1, LINUX_WRITE_MAX_BYTES)
            for start, limit in writable_ranges:
                if start <= arg0 and arg0 + count <= limit:
                    return BootstrapSyscallResult(True, return_value=count)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number in (LINUX_SYS_RT_SIGACTION, LINUX_SYS_RT_SIGPROCMASK):
            if arg3 != 8:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            def inside(ranges, start, length):
                return any(low <= start and start + length <= high for low, high in ranges)
            if syscall_number == LINUX_SYS_RT_SIGACTION:
                # arg1 carries the new action tuple directly in this model.
                if not 1 <= arg0 <= 64:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if arg1 and arg0 in (9, 19):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if arg2 and not inside(writable_ranges, arg2, 32):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                old = self.sigactions.get(arg0, (0, 0, 0, 0))
                if arg1:
                    self.sigactions[arg0] = arg1
                output = b"".join(v.to_bytes(8, "little") for v in old) if arg2 else b""
                return BootstrapSyscallResult(True, return_value=0, output=output)
            # rt_sigprocmask: arg1 is the new set value (None for NULL).
            if arg1 is not None and arg0 > 2:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg2 and not inside(writable_ranges, arg2, 8):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            old = self.sigmask
            if arg1 is not None:
                new = arg1 & ~LINUX_UNBLOCKABLE_MASK
                self.sigmask = (old | new) if arg0 == 0 else (old & ~new) if arg0 == 1 else new
            return BootstrapSyscallResult(True, return_value=0, output=old.to_bytes(8, "little") if arg2 else b"")
        if syscall_number == LINUX_SYS_SCHED_YIELD:
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_KILL, LINUX_SYS_TKILL, LINUX_SYS_TGKILL):
            if syscall_number == LINUX_SYS_TGKILL:
                targets, signal = (arg0, arg1), arg2
            else:
                targets, signal = (arg0,), arg1
            if signal > LINUX_NSIG:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            allowed = (LINUX_INIT_PID,) if syscall_number != LINUX_SYS_KILL else (0, LINUX_INIT_PID)
            if any(target not in allowed for target in targets):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if signal == 0:
                return BootstrapSyscallResult(True, return_value=0)
            handler = self.sigactions.get(signal, (0, 0, 0, 0))[0]
            if handler == LINUX_SIG_IGN:
                return BootstrapSyscallResult(True, return_value=0)
            if handler != 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
            if signal in LINUX_DEFAULT_NO_TERMINATE:
                return BootstrapSyscallResult(True, return_value=0)
            self.exited = True
            self.exit_status = 128 + signal
            return BootstrapSyscallResult(True, return_value=0, exit_status=self.exit_status)
        if syscall_number == LINUX_SYS_TRUNCATE:
            if not 0 <= arg1 < (1 << 63):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if self.namespace is None:
                return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
            inode = self._snapshot_path_inode(arg0, LINUX_AT_FDCWD, True, readable_ranges, user_memory)
            if inode < 0:
                return BootstrapSyscallResult(True, return_value=inode)
            if self.namespace[inode].kind == 2:
                return BootstrapSyscallResult(True, return_value=-LINUX_EISDIR)
            if self.namespace[inode].kind != 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            denied = self._snapshot_permission(self.namespace[inode], 2)
            if denied:
                return BootstrapSyscallResult(True, return_value=denied)
            return BootstrapSyscallResult(True, return_value=self._resize_snapshot_file(inode, arg1))
        if syscall_number in (LINUX_SYS_SYMLINK, LINUX_SYS_SYMLINKAT) and self.namespace is not None:
            target = bytearray()
            for offset in range(LINUX_PATH_MAX):
                pointer = arg0 + offset
                for low, high in readable_ranges:
                    if low <= pointer < high:
                        segment = (user_memory or {}).get(low, bytes(high - low))
                        byte = segment[pointer - low] if pointer - low < len(segment) else 0
                        break
                else:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                if not byte:
                    break
                target.append(byte)
            else:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENAMETOOLONG)
            if not target:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
            if syscall_number == LINUX_SYS_SYMLINKAT:
                dirfd = arg1 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
                address = arg2
            else:
                address, dirfd = arg1, LINUX_AT_FDCWD
            result = self._snapshot_path_inode(address, dirfd, True, readable_ranges, user_memory,
                                               parent=True, trim=True, with_trailing=True)
            if isinstance(result, int):
                return BootstrapSyscallResult(True, return_value=result)
            parent_inode, name, trailing = result
            if trailing:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
            if self.namespace[parent_inode].kind != 2:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOTDIR)
            existing = ext4_namespace_lookup(self.namespace, parent_inode, name, follow=False,
                                             block_size=self.root_block_size)
            if existing != -LINUX_ENOENT:
                return BootstrapSyscallResult(True, return_value=existing if existing < 0 else -LINUX_EEXIST)
            result = self._create_snapshot_file(parent_inode, name, 0o777, symlink_target=bytes(target))
            return BootstrapSyscallResult(True, return_value=min(result, 0))
        if syscall_number in (LINUX_SYS_MKDIR, LINUX_SYS_MKDIRAT) and self.namespace is not None:
            if syscall_number == LINUX_SYS_MKDIRAT:
                address, mode = arg1, arg2
                dirfd = arg0 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
            else:
                address, mode, dirfd = arg0, arg1, LINUX_AT_FDCWD
            result = self._snapshot_path_inode(address, dirfd, True, readable_ranges, user_memory,
                                               parent=True, trim=True)
            if isinstance(result, int):
                return BootstrapSyscallResult(True, return_value=result)
            parent_inode, name = result
            if self.namespace[parent_inode].kind != 2:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOTDIR)
            existing = ext4_namespace_lookup(self.namespace, parent_inode, name, follow=False,
                                             block_size=self.root_block_size)
            if existing != -LINUX_ENOENT:
                return BootstrapSyscallResult(True, return_value=existing if existing < 0 else -LINUX_EEXIST)
            result = self._create_snapshot_file(parent_inode, name, mode, is_dir=True)
            return BootstrapSyscallResult(True, return_value=min(result, 0))
        if syscall_number in (LINUX_SYS_UNLINK, LINUX_SYS_UNLINKAT, LINUX_SYS_RMDIR) and self.namespace is not None:
            is_dir = syscall_number == LINUX_SYS_RMDIR
            if syscall_number == LINUX_SYS_UNLINKAT:
                flags = arg2 & 0xFFFFFFFF
                if flags & ~0x200:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                is_dir = bool(flags & 0x200)
                address = arg1
                dirfd = arg0 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
            else:
                address, dirfd = arg0, LINUX_AT_FDCWD
            return BootstrapSyscallResult(True, return_value=self._unlink_snapshot_file(
                address, dirfd, readable_ranges, user_memory, is_dir=is_dir))
        if syscall_number in (LINUX_SYS_LINK, LINUX_SYS_LINKAT) and self.namespace is not None:
            flags = (arg4 & 0xFFFFFFFF) if syscall_number == LINUX_SYS_LINKAT else 0
            if flags & ~0x1400:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            def signed_fd(value):
                value &= 0xFFFFFFFF
                return value - 0x100000000 if value & 0x80000000 else value
            if syscall_number == LINUX_SYS_LINK:
                old, oldfd, new, newfd = arg0, LINUX_AT_FDCWD, arg1, LINUX_AT_FDCWD
            else:
                old, oldfd, new, newfd = arg1, signed_fd(arg0), arg3, signed_fd(arg2)
            return BootstrapSyscallResult(True, return_value=self._link_snapshot_file(
                old, oldfd, new, newfd, flags, readable_ranges, user_memory))
        if syscall_number in (LINUX_SYS_CHOWN, LINUX_SYS_LCHOWN, LINUX_SYS_FCHOWN, LINUX_SYS_FCHOWNAT) and self.namespace is not None:
            direct = syscall_number == LINUX_SYS_FCHOWN
            flags = (arg4 & 0xFFFFFFFF) if syscall_number == LINUX_SYS_FCHOWNAT else (0x100 if syscall_number == LINUX_SYS_LCHOWN else 0)
            if flags & ~0x1100:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if direct:
                address, dirfd, uid, gid = 0, arg0 & 0xFFFFFFFF, arg1, arg2
            elif syscall_number == LINUX_SYS_FCHOWNAT:
                address, uid, gid = arg1, arg2, arg3
                dirfd = arg0 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
            else:
                address, dirfd, uid, gid = arg0, LINUX_AT_FDCWD, arg1, arg2
            return BootstrapSyscallResult(True, return_value=self._chown_snapshot_file(
                address, dirfd, uid, gid, flags, readable_ranges, user_memory, direct=direct))
        if syscall_number in (LINUX_SYS_CHMOD, LINUX_SYS_FCHMOD, LINUX_SYS_FCHMODAT, LINUX_SYS_FCHMODAT2) and self.namespace is not None:
            direct = syscall_number == LINUX_SYS_FCHMOD
            flags = (arg3 & 0xFFFFFFFF) if syscall_number == LINUX_SYS_FCHMODAT2 else 0
            if flags & ~0x1100:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if direct:
                address, dirfd, mode = 0, arg0 & 0xFFFFFFFF, arg1
            elif syscall_number == LINUX_SYS_CHMOD:
                address, dirfd, mode = arg0, LINUX_AT_FDCWD, arg1
            else:
                address, mode = arg1, arg2
                dirfd = arg0 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
            return BootstrapSyscallResult(True, return_value=self._chmod_snapshot_file(
                address, dirfd, mode, flags, readable_ranges, user_memory, direct=direct))
        if syscall_number in (LINUX_SYS_RENAME, LINUX_SYS_RENAMEAT, LINUX_SYS_RENAMEAT2) and self.namespace is not None:
            flags = (arg4 & 0xFFFFFFFF) if syscall_number == LINUX_SYS_RENAMEAT2 else 0
            if flags & ~7 or flags & 3 == 3:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if flags & ~1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP)
            def signed_fd(value):
                value &= 0xFFFFFFFF
                return value - 0x100000000 if value & 0x80000000 else value
            if syscall_number == LINUX_SYS_RENAME:
                old, oldfd, new, newfd = arg0, LINUX_AT_FDCWD, arg1, LINUX_AT_FDCWD
            else:
                old, oldfd, new, newfd = arg1, signed_fd(arg0), arg3, signed_fd(arg2)
            return BootstrapSyscallResult(True, return_value=self._rename_snapshot_file(
                old, oldfd, new, newfd, flags, readable_ranges, user_memory))
        if syscall_number in (LINUX_SYS_RENAME, LINUX_SYS_MKDIR, LINUX_SYS_RMDIR, LINUX_SYS_LINK, LINUX_SYS_UNLINK, LINUX_SYS_CHMOD, LINUX_SYS_CHOWN, LINUX_SYS_LCHOWN):
            # M377: legacy path-mutating calls; their path (first) does not resolve.
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_GETITIMER:
            # M383: no interval timer is ever armed; the itimerval reads zero.
            if arg0 > 2:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not any(low <= arg1 and arg1 + 32 <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_STAT, LINUX_SYS_LSTAT):
            stat = self._path_stat(arg0, LINUX_AT_FDCWD, syscall_number == LINUX_SYS_STAT,
                                   readable_ranges, user_memory, statx=False)
            if isinstance(stat, int):
                return BootstrapSyscallResult(True, return_value=stat)
            for start, limit in writable_ranges:
                if start <= arg1 and arg1 + LINUX_STAT_SIZE <= limit:
                    return BootstrapSyscallResult(True, return_value=0, output=stat)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number in (LINUX_SYS_FCHMOD, LINUX_SYS_FCHOWN):
            # M388: ext4 descriptors refer to the read-only mounted filesystem.
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if self.fd_kind[arg0] != "console" and self.fd_kind[arg0][0] in ("f", "d"):
                return BootstrapSyscallResult(True, return_value=-LINUX_EROFS)
            if syscall_number == LINUX_SYS_FCHOWN and (arg1 & arg2 & 0xFFFFFFFF) == 0xFFFFFFFF:
                return BootstrapSyscallResult(True, return_value=0)
            return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
        if self.namespace is not None and syscall_number in (LINUX_SYS_UTIME, LINUX_SYS_UTIMES, LINUX_SYS_FUTIMESAT):
            if syscall_number == LINUX_SYS_FUTIMESAT:
                dirfd = arg0 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
                address, times = arg1, arg2
            else:
                dirfd, address, times = LINUX_AT_FDCWD, arg0, arg1
                if not address:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            legacy = "seconds" if syscall_number == LINUX_SYS_UTIME else "microseconds"
            return BootstrapSyscallResult(True, return_value=self._utimens_snapshot(
                dirfd, address, times, 0, readable_ranges, user_memory, legacy=legacy))
        if syscall_number in (LINUX_SYS_UTIME, LINUX_SYS_UTIMES):
            # M379: timestamp setters without a mounted namespace.
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_FUTIMESAT:
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg1, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_UTIMENSAT:
            if self.namespace is not None:
                dirfd = arg0 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
                return BootstrapSyscallResult(True, return_value=self._utimens_snapshot(
                    dirfd, arg1, arg2, arg3 & 0xFFFFFFFF, readable_ranges, user_memory))
            if (arg3 & 0xFFFFFFFF) & ~0x1100:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0 if arg0 in self.fds else -LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg1, readable_ranges, user_memory))
        if syscall_number in (LINUX_SYS_MKDIRAT, LINUX_SYS_FCHMODAT, LINUX_SYS_RENAMEAT, LINUX_SYS_UNLINKAT, LINUX_SYS_RENAMEAT2, LINUX_SYS_LINKAT, LINUX_SYS_FCHOWNAT, LINUX_SYS_SYMLINKAT):
            # M378: *at path-mutating calls: flags, then the path lookup.
            bad = {
                LINUX_SYS_UNLINKAT: (arg2 & 0xFFFFFFFF) & ~0x200,
                LINUX_SYS_RENAMEAT2: (arg4 & 0xFFFFFFFF) & ~7 or (arg4 & 3) == 3,
                LINUX_SYS_LINKAT: (arg4 & 0xFFFFFFFF) & ~0x1400,
                LINUX_SYS_FCHOWNAT: (arg4 & 0xFFFFFFFF) & ~0x1100,
            }.get(syscall_number, 0)
            if bad:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            path = arg2 if syscall_number == LINUX_SYS_SYMLINKAT else arg1
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(path, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_SYMLINK:
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg1, readable_ranges, user_memory))
        if syscall_number in (LINUX_SYS_IOPL, LINUX_SYS_IOPERM):
            # M376: argument checks; port I/O is never granted to user space.
            if syscall_number == LINUX_SYS_IOPL:
                level = arg0 & 0xFFFFFFFF
                if level > 3:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                turn_on = level
            else:
                end = arg0 + arg1
                if end >= 1 << 64 or end <= arg0 or end > 65536:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                turn_on = arg2 & 0xFFFFFFFF
            if not turn_on:
                return BootstrapSyscallResult(True, return_value=0)
            if not self.cap_effective >> LINUX_CAP_SYS_RAWIO & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP)
        if syscall_number in (LINUX_SYS_SOCKET, LINUX_SYS_SOCKETPAIR):
            # M375: no network stack; type must be 1,2,3,5,6 plus NONBLOCK/CLOEXEC.
            base = arg1 & 0xFFFFFFFF
            if base & ~0x8080F or (base & 0xF) in (0, 4) or (base & 0xF) >= 7:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_EAFNOSUPPORT)
        if syscall_number in (LINUX_SYS_CONNECT, LINUX_SYS_ACCEPT, LINUX_SYS_SENDTO, LINUX_SYS_RECVFROM, LINUX_SYS_SENDMSG, LINUX_SYS_RECVMSG, LINUX_SYS_SHUTDOWN, LINUX_SYS_BIND, LINUX_SYS_LISTEN, LINUX_SYS_GETSOCKNAME, LINUX_SYS_GETPEERNAME, LINUX_SYS_SETSOCKOPT, LINUX_SYS_GETSOCKOPT, LINUX_SYS_ACCEPT4, LINUX_SYS_RECVMMSG, LINUX_SYS_SENDMMSG):
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOTSOCK)
        if syscall_number == LINUX_SYS_MQ_OPEN and arg1 & 0x40:
            # M374: no message queue storage.
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSPC)
        if syscall_number in (LINUX_SYS_MQ_OPEN, LINUX_SYS_MQ_UNLINK):
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
        if syscall_number in (LINUX_SYS_MQ_TIMEDSEND, LINUX_SYS_MQ_TIMEDRECEIVE, LINUX_SYS_MQ_NOTIFY, LINUX_SYS_MQ_GETSETATTR):
            return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
        if syscall_number in (LINUX_SYS_SHMGET, LINUX_SYS_SEMGET, LINUX_SYS_MSGGET):
            # M373: no SysV IPC objects; creation has no storage.
            if syscall_number == LINUX_SYS_SEMGET and (arg1 & 0xFFFFFFFF) > 32000:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            flags = arg1 if syscall_number == LINUX_SYS_MSGGET else arg2
            if (arg0 & 0xFFFFFFFF) == 0 or flags & 0x200:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOSPC)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
        if syscall_number in (LINUX_SYS_SHMAT, LINUX_SYS_SHMCTL, LINUX_SYS_SEMOP, LINUX_SYS_SEMCTL, LINUX_SYS_SHMDT, LINUX_SYS_MSGSND, LINUX_SYS_MSGRCV, LINUX_SYS_MSGCTL, LINUX_SYS_SEMTIMEDOP):
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_FUTEX_WAITV:
            # M372: validate every waiter, then compare; one thread times out.
            nr = arg1 & 0xFFFFFFFF
            if arg2 & 0xFFFFFFFF or not 1 <= nr <= 128 or (arg3 and arg4 > 1):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)

            def read(address, size):
                for start, limit in readable_ranges:
                    if start <= address and address + size <= limit:
                        data = (user_memory or {}).get(start, b"")
                        return int.from_bytes(data[address - start:address - start + size].ljust(size, b"\0"), "little")
                return None

            if not any(low <= arg0 and arg0 + nr * 24 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            entries = [(read(arg0 + 24 * i, 8), read(arg0 + 24 * i + 8, 8), read(arg0 + 24 * i + 16, 4), read(arg0 + 24 * i + 20, 4)) for i in range(nr)]
            if any(flags & ~128 != 2 or reserved or uaddr & 3 for _, uaddr, flags, reserved in entries):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            for val, uaddr, _, _ in entries:
                word = read(uaddr, 4)
                if word is None:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                if word != val & 0xFFFFFFFF:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EAGAIN)
            return BootstrapSyscallResult(True, return_value=-LINUX_ETIMEDOUT)
        if syscall_number == LINUX_SYS_FUTEX2_WAIT:
            # M371: futex_wake rules plus clockid; one thread, so a match times out.
            if arg3 & ~128 != 2 or arg0 & 3 or not arg2 & 0xFFFFFFFF or arg5 > 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            for start, limit in readable_ranges:
                if start <= arg0 and arg0 + 4 <= limit:
                    data = (user_memory or {}).get(start, b"")
                    word = int.from_bytes(data[arg0 - start:arg0 - start + 4].ljust(4, b"\0"), "little")
                    if word != (arg1 & 0xFFFFFFFF):
                        return BootstrapSyscallResult(True, return_value=-LINUX_EAGAIN)
                    return BootstrapSyscallResult(True, return_value=-LINUX_ETIMEDOUT)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number in (LINUX_SYS_ADD_KEY, LINUX_SYS_REQUEST_KEY):
            # M370: payload and type checks; no keyrings yet.
            if syscall_number == LINUX_SYS_ADD_KEY:
                if arg3 > 0xFFFFF:
                    return BootstrapSyscallResult(True, return_value=-LINUX_E2BIG)
                if arg3 and not any(low <= arg2 and arg2 + arg3 <= high for low, high in readable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if not any(low <= arg0 < high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if syscall_number == LINUX_SYS_KEYCTL:
            if arg0 & 0xFFFFFFFF > 32:
                return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if syscall_number == LINUX_SYS_IO_URING_SETUP:
            # M369: entries and params checks; rings not implemented yet.
            entries = arg0 & 0xFFFFFFFF
            if not entries:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if entries > 32768:
                if not any(low <= arg1 and arg1 + 120 <= high for low, high in readable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                low = next(low for low, high in readable_ranges if low <= arg1 and arg1 + 120 <= high)
                segment = (user_memory or {}).get(low, b"")
                flags = int.from_bytes(segment[arg1 - low + 8:arg1 - low + 12].ljust(4, b"\0"), "little")
                if not flags & 0x10:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not any(low <= arg1 and arg1 + 120 <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if syscall_number in (LINUX_SYS_IO_URING_ENTER, LINUX_SYS_IO_URING_REGISTER):
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP)
        if syscall_number == LINUX_SYS_BPF:
            # M368: capability, attr size and access; no BPF support.
            if not (self.cap_effective >> LINUX_CAP_BPF & 1 or self.cap_effective >> LINUX_CAP_SYS_ADMIN & 1):
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            size = arg2 & 0xFFFFFFFF
            if size > 4096:
                return BootstrapSyscallResult(True, return_value=-LINUX_E2BIG)
            if not any(low <= arg1 and arg1 + size <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if LINUX_SYS_SETXATTRAT <= syscall_number <= LINUX_SYS_REMOVEXATTRAT:
            # M367: at_flags, then AT_EMPTY_PATH on dfd or a path lookup.
            if arg2 & 0xFFFFFFFF & ~0x1100:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg2 & 0x1000:
                for low, high in readable_ranges:
                    if low <= arg1 < high:
                        segment = (user_memory or {}).get(low, bytes(high - low))
                        empty = (segment[arg1 - low] if arg1 - low < len(segment) else 0) == 0
                        break
                else:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                if empty:
                    if arg0 not in self.fds:
                        return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
                    return BootstrapSyscallResult(True, return_value=0 if syscall_number == LINUX_SYS_LISTXATTRAT else -LINUX_EOPNOTSUPP)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg1, readable_ranges, user_memory))
        if LINUX_SYS_SETXATTR <= syscall_number <= LINUX_SYS_FREMOVEXATTR:
            # M366: path forms look the path up; fds carry no xattrs.
            if (syscall_number - LINUX_SYS_SETXATTR) % 3 != 2:
                return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=0 if syscall_number == LINUX_SYS_FLISTXATTR else -LINUX_EOPNOTSUPP)
        if syscall_number in (LINUX_SYS_CLONE, LINUX_SYS_FORK, LINUX_SYS_VFORK):
            # M365: flag rules, then the task limit (no second task yet).
            if syscall_number == LINUX_SYS_CLONE:
                flags = arg0 & 0xFFFFFFFF
                if (flags & 0x10000 and not flags & 0x800) or (flags & 0x800 and not flags & 0x100) or (flags & 0x200 and flags & 0x10020000):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_EAGAIN)
        if syscall_number == LINUX_SYS_CLONE3:
            # M364: size and struct checks; no new tasks yet.
            if arg1 < 64:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 > 4096:
                return BootstrapSyscallResult(True, return_value=-LINUX_E2BIG)
            if not any(low <= arg0 and arg0 + arg1 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if syscall_number == LINUX_SYS_PIDFD_OPEN:
            # M363: one process; pidfds not implemented yet.
            pid = (arg0 & 0xFFFFFFFF) - (1 << 32 if arg0 & 0x80000000 else 0)
            if arg1 & 0xFFFFFFFF & ~(LINUX_O_NONBLOCK | 0x80) or pid <= 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if pid != LINUX_INIT_PID:
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if syscall_number == LINUX_SYS_FANOTIFY_INIT:
            # M362: CAP_SYS_ADMIN, flags; groups not implemented yet.
            if not self.cap_effective >> LINUX_CAP_SYS_ADMIN & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if arg0 & 0xFFFFFFFF & ~0x3FFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if syscall_number == LINUX_SYS_FANOTIFY_MARK:
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number in (LINUX_SYS_INOTIFY_INIT, LINUX_SYS_INOTIFY_INIT1):
            # M361: argument checks; instances not implemented yet.
            if syscall_number == LINUX_SYS_INOTIFY_INIT1 and arg0 & 0xFFFFFFFF & ~(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if syscall_number in (LINUX_SYS_INOTIFY_ADD_WATCH, LINUX_SYS_INOTIFY_RM_WATCH):
            if syscall_number == LINUX_SYS_INOTIFY_ADD_WATCH and not arg2 & 0xFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number in (LINUX_SYS_EPOLL_CREATE, LINUX_SYS_EPOLL_CREATE1):
            # M360: argument checks; instances not implemented yet.
            bad = (arg0 & 0xFFFFFFFF) - (1 << 32 if arg0 & 0x80000000 else 0) <= 0 if syscall_number == LINUX_SYS_EPOLL_CREATE else arg0 & 0xFFFFFFFF & ~LINUX_O_CLOEXEC
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL if bad else -LINUX_ENOSYS)
        if syscall_number == LINUX_SYS_EPOLL_CTL:
            if arg0 not in self.fds or arg2 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number in (LINUX_SYS_EPOLL_WAIT, LINUX_SYS_EPOLL_PWAIT, LINUX_SYS_EPOLL_PWAIT2):
            maxevents = (arg2 & 0xFFFFFFFF) - (1 << 32 if arg2 & 0x80000000 else 0)
            if not 0 < maxevents <= 0x7FFFFFFF // 12:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number in (LINUX_SYS_PREADV2, LINUX_SYS_PWRITEV2):
            # M359: RWF flags, then pos -1 is readv/writev, else preadv/pwritev.
            if arg5 & ~0x7F:
                return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP)
            if arg3 == (1 << 64) - 1:
                number = LINUX_SYS_READV if syscall_number == LINUX_SYS_PREADV2 else LINUX_SYS_WRITEV
            else:
                number = LINUX_SYS_PREADV if syscall_number == LINUX_SYS_PREADV2 else LINUX_SYS_PWRITEV
            return self.dispatch(syscall_number=number, arg0=arg0, arg1=arg1, arg2=arg2, arg3=arg3, process_root_pa=process_root_pa, live_cr3=live_cr3, readable_ranges=readable_ranges, user_memory=user_memory, writable_ranges=writable_ranges)
        if syscall_number in (LINUX_SYS_PREADV, LINUX_SYS_PWRITEV):
            # M312/M386: validate the position; positional I/O remains separate
            # from lseek and is not implemented for regular ext4 files yet.
            if arg3 >= 1 << 63:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[arg0]
            return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP if kind != "console" and kind[0] == "f" else -LINUX_ESPIPE)
        if syscall_number == LINUX_SYS_PREAD64:
            # M398: read at a signed file position, never advancing the
            # open description's shared offset.
            if not 0 <= arg3 < (1 << 63):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            fd = arg0 & 0xFFFFFFFF
            if fd not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[fd]
            if kind == "console" or kind[0] not in ("f", "d"):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESPIPE)
            if kind[0] == "d":
                return BootstrapSyscallResult(True, return_value=-LINUX_EISDIR)
            opened = self.regular_files[kind[1]]
            if opened.status_flags & 3 == 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            count = min(arg2, max(0, len(opened.data) - arg3))
            if count == 0:
                return BootstrapSyscallResult(True, return_value=0)
            if not any(start <= arg1 and arg1 + count <= limit for start, limit in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            self._touch_snapshot_atime(opened.inode)
            return BootstrapSyscallResult(True, return_value=count, output=opened.data[arg3:arg3 + count])
        if syscall_number == LINUX_SYS_PWRITE64:
            if not 0 <= arg3 < (1 << 63):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            fd = arg0 & 0xFFFFFFFF
            if fd not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[fd]
            if kind == "console" or kind[0] not in ("f", "d"):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESPIPE)
            if kind[0] == "d":
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            opened = self.regular_files[kind[1]]
            count = self._write_snapshot_file(opened, arg1, arg2, arg3,
                                              readable_ranges, user_memory)
            return BootstrapSyscallResult(True, return_value=count)
        if syscall_number == LINUX_SYS_READV:
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[arg0]
            if kind != "console" and kind[0] == "d":
                return BootstrapSyscallResult(True, return_value=-LINUX_EISDIR)
            if kind != "console" and kind[0] != "r":
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if arg2 > 1024:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg2 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            # M307: the iovec array is read before any data moves, so an
            # unreadable one is -EFAULT even at end of input.
            table = None
            for low, high in readable_ranges:
                if low <= arg1 and arg1 + arg2 * 16 <= high:
                    table = (user_memory or {}).get(low, bytes(high - low))[arg1 - low:arg1 - low + arg2 * 16].ljust(arg2 * 16, b"\0")
            if table is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if kind == "console":
                return BootstrapSyscallResult(True, return_value=0)
            # M287: scatter pipe bytes over the iovecs in order.
            pipe = self.pipes[kind[1]]
            if not pipe.data:
                return BootstrapSyscallResult(True, return_value=0 if pipe.writers == 0 else -LINUX_EAGAIN)
            copied = 0
            for index in range(arg2):
                base = int.from_bytes(table[index * 16:index * 16 + 8], "little")
                length = int.from_bytes(table[index * 16 + 8:index * 16 + 16], "little")
                count = min(length, len(pipe.data) - copied)
                if count == 0:
                    continue
                if not any(low <= base and base + count <= high for low, high in writable_ranges):
                    if copied == 0:
                        return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                    break
                copied += count
                if copied == len(pipe.data):
                    break
            output = bytes(pipe.data[:copied])
            del pipe.data[:copied]
            return BootstrapSyscallResult(True, return_value=copied, output=output)
        if syscall_number == LINUX_SYS_CLOCK_NANOSLEEP:
            # arg2 is (tv_sec, tv_nsec) as signed values, as for nanosleep.
            if arg0 != LINUX_CLOCK_REALTIME and arg0 not in LINUX_MONOTONIC_CLOCKS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 & ~LINUX_TIMER_ABSTIME:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            seconds, nanoseconds = arg2
            if seconds < 0 or not 0 <= nanoseconds < 1_000_000_000:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 & LINUX_TIMER_ABSTIME and arg0 == LINUX_CLOCK_REALTIME:
                if seconds < self.boot_epoch_seconds:
                    return BootstrapSyscallResult(True, return_value=0)
                seconds -= self.boot_epoch_seconds
            if seconds > 1_000_000_000:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if self.monotonic_ns is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            requested = seconds * 1_000_000_000 + nanoseconds
            if arg1 & LINUX_TIMER_ABSTIME:
                self.monotonic_ns = max(self.monotonic_ns, requested)
            else:
                self.monotonic_ns += requested
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_NANOSLEEP:
            # arg0 is (tv_sec, tv_nsec) as signed values in this model.
            seconds, nanoseconds = arg0
            if not 0 <= seconds <= 1_000_000_000 or not 0 <= nanoseconds < 1_000_000_000:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if self.monotonic_ns is not None:
                self.monotonic_ns += seconds * 1_000_000_000 + nanoseconds
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_IOCTL:
            # M283: fds 0-2 are a serial terminal (24x80, sane termios).
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if self.fd_kind[arg0] != "console":
                # M287: FIONREAD counts the bytes buffered in the pipe.
                if arg1 & 0xFFFFFFFF == LINUX_FIONREAD and self.fd_kind[arg0][0] in ("r", "w"):
                    if not any(low <= arg2 and arg2 + 4 <= high for low, high in writable_ranges):
                        return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                    count = len(self.pipes[self.fd_kind[arg0][1]].data)
                    return BootstrapSyscallResult(True, return_value=0, output=count.to_bytes(4, "little"))
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOTTY)
            request = arg1 & 0xFFFFFFFF
            def writable(size):
                return any(low <= arg2 and arg2 + size <= high for low, high in writable_ranges)
            if request == LINUX_TCGETS:
                if not writable(LINUX_TERMIOS_SIZE):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                return BootstrapSyscallResult(True, return_value=0, output=self.termios)
            if LINUX_TCSETS <= request <= LINUX_TCSETSF:
                for low, high in readable_ranges:
                    if low <= arg2 and arg2 + LINUX_TERMIOS_SIZE <= high:
                        self.termios = (user_memory or {}).get(low, bytes(high - low))[arg2 - low:arg2 - low + LINUX_TERMIOS_SIZE].ljust(LINUX_TERMIOS_SIZE, b"\0")
                        return BootstrapSyscallResult(True, return_value=0)
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if request == LINUX_TIOCGWINSZ:
                if not writable(8):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                return BootstrapSyscallResult(True, return_value=0, output=self.winsize)
            def read_user(size):
                for low, high in readable_ranges:
                    if low <= arg2 and arg2 + size <= high:
                        return (user_memory or {}).get(low, bytes(high - low))[arg2 - low:arg2 - low + size].ljust(size, b"\0")
                return None
            if request == LINUX_TIOCSWINSZ:
                # M284: the window size is stored as given.
                data = read_user(8)
                if data is None:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                self.winsize = data
                return BootstrapSyscallResult(True, return_value=0)
            if request == LINUX_TIOCSPGRP:
                data = read_user(4)
                if data is None:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                group = int.from_bytes(data, "little", signed=True)
                if group < 0:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                return BootstrapSyscallResult(True, return_value=0 if group == LINUX_INIT_PID else -LINUX_EPERM)
            if request in (LINUX_FIONREAD, LINUX_TIOCGSID):
                if not writable(4):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                value = 0 if request == LINUX_FIONREAD else LINUX_INIT_PID
                return BootstrapSyscallResult(True, return_value=0, output=value.to_bytes(4, "little"))
            if request == LINUX_TIOCGPGRP:
                if not writable(4):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                return BootstrapSyscallResult(True, return_value=0, output=LINUX_INIT_PID.to_bytes(4, "little"))
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOTTY)
        if syscall_number == LINUX_SYS_WRITEV:
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[arg0]
            if kind != "console" and kind[0] != "w":
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if arg2 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            if arg2 > 1024:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            def readable(start: int, length: int) -> bytes | None:
                for low, high in readable_ranges:
                    if low <= start and start + length <= high:
                        return (user_memory or {}).get(low, bytes(high - low))[start - low:start - low + length]
                return None
            table = readable(arg1, arg2 * 16)
            if table is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            output = b""
            for index in range(arg2):
                base = int.from_bytes(table[index * 16:index * 16 + 8], "little")
                length = int.from_bytes(table[index * 16 + 8:index * 16 + 16], "little")
                if length:
                    chunk = readable(base, length)
                    if chunk is None:
                        return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                    output += chunk
            if kind != "console":
                # M287: gather into the pipe, as write does (M286).
                pipe = self.pipes[kind[1]]
                if not output:
                    return BootstrapSyscallResult(True, return_value=0)
                if pipe.readers == 0:
                    if self.sigactions.get(LINUX_SIGPIPE, (0, 0, 0, 0))[0] == 0:
                        self.exited = True
                        self.exit_status = 128 + LINUX_SIGPIPE
                        return BootstrapSyscallResult(True, return_value=0, exit_status=self.exit_status)
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPIPE)
                count = min(len(output), LINUX_PIPE_CAPACITY - len(pipe.data))
                if len(output) <= LINUX_PIPE_CAPACITY and count < len(output):
                    count = 0  # M310: up to PIPE_BUF is all or -EAGAIN
                if count == 0:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EAGAIN)
                pipe.data += output[:count]
                return BootstrapSyscallResult(True, return_value=count)
            if output:
                self.write_count += 1
            return BootstrapSyscallResult(True, return_value=len(output), output=output)
        if syscall_number == LINUX_SYS_MMAP:
            if arg2 & ~3 or arg3 != 0x22 or arg5 != 0 or arg1 == 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            length = (arg1 + 0xFFF) & ~0xFFF
            address = self.mmap_next or self.mmap_base
            if arg1 > self.mmap_limit - self.mmap_base or length > self.mmap_limit - address:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOMEM)
            self.mmap_next = address + length
            return BootstrapSyscallResult(True, return_value=address)
        if syscall_number == LINUX_SYS_MUNMAP:
            if arg0 & 0xFFF or arg1 == 0 or arg0 < self.mmap_base or arg0 + arg1 > self.mmap_limit:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_BRK:
            # The break moves inside the pre-mapped heap reserve; anything
            # else leaves it unchanged, Linux's failure convention.
            if not self.current_break:
                self.current_break = self.initial_break
            if self.heap_base <= arg0 <= self.heap_limit:
                self.current_break = arg0
            return BootstrapSyscallResult(True, return_value=self.current_break)
        if syscall_number == LINUX_SYS_CHDIR:
            return BootstrapSyscallResult(
                True,
                return_value=self._chdir_path_result(arg0, readable_ranges, user_memory),
            )
        if syscall_number in (89, 267) and self.namespace is not None:
            if syscall_number == 89:  # readlink
                address, dirfd, buffer, count = arg0, LINUX_AT_FDCWD, arg1, arg2
            else:                    # readlinkat
                dirfd = arg0 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
                address, buffer, count = arg1, arg2, arg3
            count &= 0xFFFFFFFF
            if not 0 < count < 0x80000000:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            inode = self._snapshot_path_inode(address, dirfd, False, readable_ranges, user_memory)
            if inode < 0:
                return BootstrapSyscallResult(True, return_value=inode)
            node = self.namespace[inode]
            if node.kind != 7:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            data = node.data[:count]
            if not any(low <= buffer and buffer + len(data) <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if data:
                self._touch_snapshot_atime(inode)
            return BootstrapSyscallResult(True, return_value=len(data), output=data)
        if syscall_number in (21, 269, LINUX_SYS_FACCESSAT2) and self.namespace is not None:
            if syscall_number == 21:
                address, dirfd, mode, flags = arg0, LINUX_AT_FDCWD, arg1, 0
            else:
                address, mode = arg1, arg2
                flags = (arg3 & 0xFFFFFFFF) if syscall_number == LINUX_SYS_FACCESSAT2 else 0
                dirfd = arg0 & 0xFFFFFFFF
                if dirfd & 0x80000000:
                    dirfd -= 0x100000000
            mode &= 0xFFFFFFFF
            if mode & ~7 or flags & ~0x1300:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=self._access_snapshot_file(
                address, dirfd, mode, flags, readable_ranges, user_memory))
        if syscall_number in LINUX_NO_FS_PATH_SYSCALLS:
            # M309: the path is read to its NUL first (EFAULT/ENAMETOOLONG).
            path = arg1 if syscall_number in (257, 267, 269) else arg0
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(path, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_CLOCK_GETRES:
            if arg0 != LINUX_CLOCK_REALTIME and arg0 not in LINUX_MONOTONIC_CLOCKS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            for start, limit in writable_ranges:
                if start <= arg1 and arg1 + 16 <= limit:
                    return BootstrapSyscallResult(True, return_value=0, output=bytes(8) + (1).to_bytes(8, "little"))
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_CLOCK_ADJTIME:
            # M329: only CLOCK_REALTIME is adjustable (as adjtimex).
            if arg0 > 11 or arg0 == 10:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP)
            syscall_number, arg0 = LINUX_SYS_ADJTIMEX, arg1
        if syscall_number == LINUX_SYS_ADJTIMEX:
            # M328: read-only clock state; the clock is unsynchronized.
            for start, limit in writable_ranges:
                if start <= arg0 and arg0 + LINUX_TIMEX_SIZE <= limit:
                    modes = int.from_bytes((user_memory or {}).get(start, bytes(limit - start))[arg0 - start:arg0 - start + 4].ljust(4, b"\0"), "little")
                    break
            else:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if modes:
                if not self.cap_effective >> LINUX_CAP_SYS_TIME & 1:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            seconds, nanoseconds = divmod(self.monotonic_ns or 0, 1_000_000_000)
            timex = bytearray(LINUX_TIMEX_SIZE)
            for offset, value in ((24, 16000000), (32, 16000000), (40, 0x40), (48, 2), (56, 1), (64, 500 << 16),
                                  (72, seconds + self.boot_epoch_seconds), (80, nanoseconds // 1000), (88, 10000)):
                timex[offset:offset + 8] = value.to_bytes(8, "little")
            return BootstrapSyscallResult(True, return_value=LINUX_TIME_ERROR, output=bytes(timex))
        if syscall_number == LINUX_SYS_SETTIMEOFDAY:
            # M327: Linux's order: EFAULT, EINVAL (tv), EPERM, EINVAL (tz).
            def read(address, size):
                for start, limit in readable_ranges:
                    if start <= address and address + size <= limit:
                        return (user_memory or {}).get(start, bytes(limit - start))[address - start:address - start + size].ljust(size, b"\0")
                return None
            tv = read(arg0, 16) if arg0 else b""
            tz = read(arg1, 8) if arg1 else b""
            if tv is None or tz is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if tv and (int.from_bytes(tv[8:], "little") >= 1_000_000 or int.from_bytes(tv[:8], "little", signed=True) < 0):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not self.cap_effective >> LINUX_CAP_SYS_TIME & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if tz:
                if not -900 <= int.from_bytes(tz[:4], "little", signed=True) <= 900:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                self.timezone = tz
            if tv:
                if self.monotonic_ns is None:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                self.boot_epoch_seconds = max(1, int.from_bytes(tv[:8], "little") - self.monotonic_ns // 1_000_000_000)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_GETTIMEOFDAY:
            def writable(address: int, size: int) -> bool:
                return any(start <= address and address + size <= limit for start, limit in writable_ranges)
            if (arg0 and not writable(arg0, 16)) or (arg1 and not writable(arg1, 8)):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            output = b""
            if arg0:
                seconds, nanoseconds = divmod(self.monotonic_ns or 0, 1_000_000_000)
                seconds += self.boot_epoch_seconds
                output = seconds.to_bytes(8, "little") + (nanoseconds // 1000).to_bytes(8, "little")
            if arg1:
                output += self.timezone
            return BootstrapSyscallResult(True, return_value=0, output=output)
        if syscall_number == LINUX_SYS_TIME:
            seconds = self.boot_epoch_seconds + (self.monotonic_ns or 0) // 1_000_000_000
            if arg0 == 0:
                return BootstrapSyscallResult(True, return_value=seconds)
            for start, limit in writable_ranges:
                if start <= arg0 and arg0 + 8 <= limit:
                    return BootstrapSyscallResult(True, return_value=seconds, output=seconds.to_bytes(8, "little"))
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_TIMES:
            output = b""
            if arg0:
                if not any(start <= arg0 and arg0 + LINUX_TMS_SIZE <= limit for start, limit in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                output = bytes(LINUX_TMS_SIZE)
            ticks = (self.monotonic_ns or 0) // (1_000_000_000 // LINUX_USER_HZ)
            return BootstrapSyscallResult(True, return_value=ticks, output=output)
        if syscall_number == LINUX_SYS_GETPGRP:
            return BootstrapSyscallResult(True, return_value=LINUX_INIT_PID)
        if syscall_number in (LINUX_SYS_GETPGID, LINUX_SYS_GETSID):
            if arg0 not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            return BootstrapSyscallResult(True, return_value=LINUX_INIT_PID)
        if syscall_number == LINUX_SYS_SYSINFO:
            for start, limit in writable_ranges:
                if start <= arg0 and arg0 + LINUX_SYSINFO_SIZE <= limit:
                    uptime = (self.monotonic_ns or 0) // 1_000_000_000
                    return BootstrapSyscallResult(True, return_value=0, output=linux_sysinfo_bytes(uptime, self.total_pages, self.free_pages))
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_FCNTL:
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if arg1 == LINUX_F_GETFL:
                kind = self.fd_kind[arg0]
                if kind == "console":
                    return BootstrapSyscallResult(True, return_value=LINUX_O_RDWR)
                if kind[0] == "f":
                    return BootstrapSyscallResult(True, return_value=self.regular_files[kind[1]].status_flags)
                if kind[0] == "d":
                    return BootstrapSyscallResult(True, return_value=self.directories[kind[1]].status_flags)
                if kind[0] == "e":
                    return BootstrapSyscallResult(True, return_value=LINUX_O_RDWR | (LINUX_O_NONBLOCK if self.eventfds[kind[1]].nonblock else 0))
                pipe = self.pipes[kind[1]]
                if kind[0] == "r":
                    return BootstrapSyscallResult(True, return_value=LINUX_O_NONBLOCK if pipe.nonblock_read else 0)
                return BootstrapSyscallResult(True, return_value=1 | (LINUX_O_NONBLOCK if pipe.nonblock_write else 0))
            if arg1 == LINUX_F_SETFL:
                # M287/M388: only O_NONBLOCK changes; ext4 flags live on the shared description.
                kind = self.fd_kind[arg0]
                if kind != "console" and kind[0] == "f":
                    opened = self.regular_files[kind[1]]
                    opened.status_flags = (opened.status_flags & ~LINUX_O_NONBLOCK) | (arg2 & LINUX_O_NONBLOCK)
                elif kind != "console" and kind[0] == "d":
                    opened = self.directories[kind[1]]
                    opened.status_flags = (opened.status_flags & ~LINUX_O_NONBLOCK) | (arg2 & LINUX_O_NONBLOCK)
                elif kind != "console" and kind[0] == "e":
                    self.eventfds[kind[1]].nonblock = bool(arg2 & LINUX_O_NONBLOCK)
                elif kind != "console":
                    pipe = self.pipes[kind[1]]
                    if kind[0] == "r":
                        pipe.nonblock_read = bool(arg2 & LINUX_O_NONBLOCK)
                    else:
                        pipe.nonblock_write = bool(arg2 & LINUX_O_NONBLOCK)
                return BootstrapSyscallResult(True, return_value=0)
            if arg1 == LINUX_F_GETFD:
                return BootstrapSyscallResult(True, return_value=LINUX_FD_CLOEXEC if self.fds[arg0] else 0)
            if arg1 == LINUX_F_SETFD:
                self.fds[arg0] = bool(arg2 & LINUX_FD_CLOEXEC)
                return BootstrapSyscallResult(True, return_value=0)
            if arg1 in (LINUX_F_DUPFD, LINUX_F_DUPFD_CLOEXEC):
                # M285: lowest free descriptor at or above arg.
                if arg2 >= LINUX_NOFILE_LIMIT:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                new = next((fd for fd in range(arg2, LINUX_NOFILE_LIMIT) if fd not in self.fds), None)
                if new is None:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EMFILE)
                self._fd_open(new, self.fd_kind[arg0], arg1 == LINUX_F_DUPFD_CLOEXEC)
                return BootstrapSyscallResult(True, return_value=new)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_UMASK:
            previous, self.umask = self.umask, arg0 & 0o777
            return BootstrapSyscallResult(True, return_value=previous)
        if syscall_number == LINUX_SYS_GETRUSAGE:
            if arg0 not in LINUX_RUSAGE_WHO:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            for start, limit in writable_ranges:
                if start <= arg1 and arg1 + LINUX_RUSAGE_SIZE <= limit:
                    return BootstrapSyscallResult(True, return_value=0, output=bytes(LINUX_RUSAGE_SIZE))
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_SCHED_GETAFFINITY:
            if arg0 not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if arg1 < LINUX_CPUMASK_BYTES or arg1 & 7:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            for start, limit in writable_ranges:
                if start <= arg2 and arg2 + LINUX_CPUMASK_BYTES <= limit:
                    return BootstrapSyscallResult(True, return_value=LINUX_CPUMASK_BYTES, output=(1).to_bytes(8, "little"))
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_POLL:
            if arg1 > LINUX_POLL_MAX_FDS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            size = arg1 * 8
            for start, limit in writable_ranges:
                if start <= arg0 and arg0 + size <= limit:
                    data = (user_memory or {}).get(start, bytes(limit - start))[arg0 - start:arg0 - start + size].ljust(size, b"\0")
                    out = bytearray(data)
                    ready = 0
                    for index in range(arg1):
                        fd = int.from_bytes(data[index * 8:index * 8 + 4], "little", signed=True)
                        events = int.from_bytes(data[index * 8 + 4:index * 8 + 6], "little")
                        revents = 0
                        if fd >= 0 and fd not in self.fds:
                            revents = LINUX_POLLNVAL
                        elif fd >= 0 and self.fd_kind[fd] == "console":
                            revents = events & LINUX_POLLOUT
                        elif fd >= 0 and self.fd_kind[fd][0] in ("f", "d"):
                            revents = events & (LINUX_POLLIN | LINUX_POLLOUT)
                        elif fd >= 0 and self.fd_kind[fd][0] == "e":
                            event = self.eventfds[self.fd_kind[fd][1]]
                            revents = (events & LINUX_POLLIN if event.counter else 0) | (events & LINUX_POLLOUT if event.counter < LINUX_EVENTFD_MAX else 0)
                        elif fd >= 0 and self.fd_kind[fd][0] == "r":
                            pipe = self.pipes[self.fd_kind[fd][1]]
                            revents = (events & LINUX_POLLIN if pipe.data else 0) | (LINUX_POLLHUP if pipe.writers == 0 else 0)
                        elif fd >= 0:
                            pipe = self.pipes[self.fd_kind[fd][1]]
                            space = len(pipe.data) < LINUX_PIPE_CAPACITY
                            revents = (events & LINUX_POLLOUT if space else 0) | (LINUX_POLLERR if pipe.readers == 0 else 0)
                        out[index * 8 + 6:index * 8 + 8] = revents.to_bytes(2, "little")
                        ready += 1 if revents else 0
                    return BootstrapSyscallResult(True, return_value=ready, output=bytes(out))
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_SIGALTSTACK:
            new = None
            if arg0:
                for start, limit in readable_ranges:
                    if start <= arg0 and arg0 + LINUX_STACK_T_SIZE <= limit:
                        data = (user_memory or {}).get(start, b"")[arg0 - start:arg0 - start + LINUX_STACK_T_SIZE].ljust(LINUX_STACK_T_SIZE, b"\0")
                        new = (int.from_bytes(data[0:8], "little"), int.from_bytes(data[8:12], "little"), int.from_bytes(data[16:24], "little"))
                        break
                else:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                if new[1] not in (0, LINUX_SS_DISABLE):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if new[1] == 0 and new[2] < LINUX_MINSIGSTKSZ:
                    return BootstrapSyscallResult(True, return_value=-LINUX_ENOMEM)
            output = b""
            if arg1:
                if not any(start <= arg1 and arg1 + LINUX_STACK_T_SIZE <= limit for start, limit in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                sp, flags, size = self.altstack
                output = sp.to_bytes(8, "little") + flags.to_bytes(4, "little") + bytes(4) + size.to_bytes(8, "little")
            if new is not None:
                self.altstack = new if new[1] == 0 else (0, LINUX_SS_DISABLE, 0)
            return BootstrapSyscallResult(True, return_value=0, output=output)
        if syscall_number == LINUX_SYS_FUTEX:
            command = arg1 & LINUX_FUTEX_CMD_MASK
            if command == LINUX_FUTEX_WAKE:
                # M306: the address must be 4-aligned; a shared (non-private)
                # futex must also be readable.
                if arg0 & 3:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if not arg1 & 128 and not any(low <= arg0 and arg0 + 4 <= high for low, high in readable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                return BootstrapSyscallResult(True, return_value=0)
            if command != LINUX_FUTEX_WAIT:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
            if arg0 & 3:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            for start, limit in readable_ranges:
                if start <= arg0 and arg0 + 4 <= limit:
                    data = (user_memory or {}).get(start, b"")
                    word = int.from_bytes(data[arg0 - start:arg0 - start + 4].ljust(4, b"\0"), "little")
                    if word != (arg2 & 0xFFFFFFFF):
                        return BootstrapSyscallResult(True, return_value=-LINUX_EAGAIN)
                    return BootstrapSyscallResult(True, return_value=-LINUX_ETIMEDOUT)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_READ:
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[arg0]
            if kind != "console":
                if kind[0] == "f":
                    # Regular-file reads advance a shared open description.
                    opened = self.regular_files[kind[1]]
                    if opened.status_flags & 3 == 1:
                        return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
                    if arg2 == 0:
                        return BootstrapSyscallResult(True, return_value=0)
                    count = min(arg2, max(0, len(opened.data) - opened.offset))
                    if count == 0:
                        return BootstrapSyscallResult(True, return_value=0)
                    if not any(start <= arg1 and arg1 + count <= limit for start, limit in writable_ranges):
                        return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                    output = opened.data[opened.offset:opened.offset + count]
                    opened.offset += count
                    self._touch_snapshot_atime(opened.inode)
                    return BootstrapSyscallResult(True, return_value=count, output=output)
                if kind[0] == "d":
                    return BootstrapSyscallResult(True, return_value=-LINUX_EISDIR)
                # M286: read from a pipe; an empty pipe with writers left
                # would block forever (one thread), so it reports -EAGAIN.
                if kind[0] != "r":
                    return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
                pipe = self.pipes[kind[1]]
                if arg2 == 0:
                    return BootstrapSyscallResult(True, return_value=0)
                if not pipe.data:
                    return BootstrapSyscallResult(True, return_value=0 if pipe.writers == 0 else -LINUX_EAGAIN)
                count = min(arg2, len(pipe.data))
                if not any(start <= arg1 and arg1 + count <= limit for start, limit in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                output = bytes(pipe.data[:count])
                del pipe.data[:count]
                return BootstrapSyscallResult(True, return_value=count, output=output)
            if arg2 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            for start, limit in writable_ranges:
                if start <= arg1 and arg1 + 1 <= limit:
                    return BootstrapSyscallResult(True, return_value=0)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_PKEY_ALLOC:
            # M313: no protection keys are available.
            if arg0 != 0 or not 0 <= arg1 <= 3:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSPC)
        if syscall_number == LINUX_SYS_PKEY_FREE:
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_PKEY_MPROTECT:
            if arg3 != 0xFFFFFFFFFFFFFFFF and arg3 != -1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            syscall_number = LINUX_SYS_MPROTECT
        if syscall_number in (LINUX_SYS_MPROTECT, LINUX_SYS_MADVISE):
            if arg0 & 0xFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_CAPGET, LINUX_SYS_CAPSET):
            # M280: root holds every capability (0..40) effective and
            # permitted, none inheritable. Header: {u32 version, s32 pid}.
            # M281: capset may only drop capabilities, as Linux allows.
            header = None
            for low, high in writable_ranges:
                if low <= arg0 and arg0 + 8 <= high:
                    header = (user_memory or {}).get(low, bytes(high - low))[arg0 - low:arg0 - low + 8].ljust(8, b"\0")
                    break
            if header is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            version = int.from_bytes(header[0:4], "little")
            pid = int.from_bytes(header[4:8], "little", signed=True)
            if version != LINUX_CAPABILITY_VERSION_3:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL, output=LINUX_CAPABILITY_VERSION_3.to_bytes(4, "little"))
            if syscall_number == LINUX_SYS_CAPSET:
                if pid not in (0, LINUX_INIT_PID):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
                raw = None
                for low, high in readable_ranges:
                    if low <= arg1 and arg1 + 24 <= high:
                        raw = (user_memory or {}).get(low, bytes(high - low))[arg1 - low:arg1 - low + 24].ljust(24, b"\0")
                        break
                if raw is None:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                w = [int.from_bytes(raw[i:i + 4], "little") for i in range(0, 24, 4)]
                effective = ((w[3] << 32) | w[0]) & LINUX_CAP_ALL
                permitted = ((w[4] << 32) | w[1]) & LINUX_CAP_ALL
                inheritable = ((w[5] << 32) | w[2]) & LINUX_CAP_ALL
                if not self.cap_effective >> LINUX_CAP_SETPCAP & 1 and inheritable & ~(self.cap_inheritable | self.cap_permitted):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
                if permitted & ~self.cap_permitted or effective & ~permitted:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
                self.cap_effective, self.cap_permitted, self.cap_inheritable = effective, permitted, inheritable
                return BootstrapSyscallResult(True, return_value=0)
            if pid < 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if pid not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            if not any(low <= arg1 and arg1 + 24 <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            mask = 0xFFFFFFFF
            data = b"".join(value.to_bytes(4, "little") for value in (
                self.cap_effective & mask, self.cap_permitted & mask, self.cap_inheritable & mask,
                self.cap_effective >> 32, self.cap_permitted >> 32, self.cap_inheritable >> 32))
            return BootstrapSyscallResult(True, return_value=0, output=data)
        if syscall_number == LINUX_SYS_MSYNC:
            # M279: all user memory is anonymous, so there is nothing to
            # write back once the arguments are valid.
            flags = arg2 & 0xFFFFFFFF
            if arg0 & 0xFFF or flags & ~7 or flags & 5 == 5:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            end = arg0 + arg1 + 0xFFF
            if end >= 1 << 64:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOMEM)
            end &= ~0xFFF
            if not any(low <= arg0 and end <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOMEM)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_MUNLOCKALL:
            # M278: nothing is ever paged out, so locking is a checked no-op.
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_MLOCKALL:
            flags = arg0 & 0xFFFFFFFF
            if flags & ~7 or not flags & 3:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_MLOCK, LINUX_SYS_MUNLOCK, LINUX_SYS_MLOCK2):
            if syscall_number == LINUX_SYS_MLOCK2 and arg2 & 0xFFFFFFFF & ~1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            start = arg0 & ~0xFFF
            end = arg0 + arg1 + 0xFFF
            if end >= 1 << 64:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            end &= ~0xFFF
            if not any(low <= start and end <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOMEM)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_FSYNC, LINUX_SYS_FDATASYNC):
            # M388: the read-only ext4 superblock is already synchronized.
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if self.fd_kind[arg0] != "console" and self.fd_kind[arg0][0] in ("f", "d"):
                return BootstrapSyscallResult(True, return_value=self._sync_snapshot())
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_RSEQ:
            # M300: rseq(ptr, len, flags, sig) registers one 32-byte-aligned
            # area of at least 32 bytes; flag 1 unregisters it. On register
            # cpu_id_start and cpu_id (CPU 0) are written: output is 8 zeros.
            ptr, length, flags, sig = arg0, arg1 & 0xFFFFFFFF, arg2 & 0xFFFFFFFF, arg3 & 0xFFFFFFFF
            if flags & ~1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if flags:
                if self.rseq[0] == 0 or self.rseq[0] != ptr or self.rseq[1] != length:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if self.rseq[2] != sig:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
                self.rseq = (0, 0, 0)
                return BootstrapSyscallResult(True, return_value=0)
            if self.rseq[0]:
                if self.rseq[0] != ptr or self.rseq[1] != length:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if self.rseq[2] != sig:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
                return BootstrapSyscallResult(True, return_value=-LINUX_EBUSY)
            if length < 32 or ptr & 31 or ptr == 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not any(low <= ptr and ptr + length <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            self.rseq = (ptr, length, sig)
            return BootstrapSyscallResult(True, return_value=0, output=bytes(8))
        if syscall_number in (LINUX_SYS_SETFSUID, LINUX_SYS_SETFSGID):
            # M299: setfsuid/setfsgid(id) always return the old filesystem
            # ID. It changes with CAP_SETUID/CAP_SETGID or when id is the
            # real, effective, saved or current fs ID; set*id calls reset it
            # to the effective ID.
            is_uid = syscall_number == LINUX_SYS_SETFSUID
            slot = 0 if is_uid else 1
            ident, old = arg0 & 0xFFFFFFFF, self.fsids[slot]
            if ident == 0xFFFFFFFF:
                return BootstrapSyscallResult(True, return_value=old)
            ids = self.uids if is_uid else self.gids
            if self.cap_effective >> (LINUX_CAP_SETUID if is_uid else LINUX_CAP_SETGID) & 1 or ident in ids + [old]:
                self.fsids[slot] = ident
            return BootstrapSyscallResult(True, return_value=old)
        if syscall_number in (LINUX_SYS_SETREUID, LINUX_SYS_SETREGID):
            # M298: setreuid/setregid(r, e); -1 keeps an ID. Unprivileged:
            # real only to old real/effective, effective to any old ID. The
            # saved ID follows the new effective when real is set or the
            # effective ID moves away from the old real ID.
            r, e = arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF
            if r == e == 0xFFFFFFFF:
                return BootstrapSyscallResult(True, return_value=0)
            is_uid = syscall_number == LINUX_SYS_SETREUID
            ids = self.uids if is_uid else self.gids
            old = list(ids)
            if not self.cap_effective >> (LINUX_CAP_SETUID if is_uid else LINUX_CAP_SETGID) & 1:
                if r != 0xFFFFFFFF and r not in old[:2] or e != 0xFFFFFFFF and e not in old:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if r != 0xFFFFFFFF:
                ids[0] = r
            if e != 0xFFFFFFFF:
                ids[1] = e
            if r != 0xFFFFFFFF or e != 0xFFFFFFFF and e != old[0]:
                ids[2] = ids[1]
            self.fsids[0 if is_uid else 1] = ids[1]
            if is_uid:
                if 0 in old and 0 not in ids:
                    if not self.keepcaps:
                        self.cap_permitted = 0
                    self.cap_effective = 0
                elif old[1] == 0 and ids[1] != 0:
                    self.cap_effective = 0
                elif old[1] != 0 and ids[1] == 0:
                    self.cap_effective = self.cap_permitted
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_SETRESUID, LINUX_SYS_SETRESGID):
            # M297: setresuid/setresgid(r, e, s); -1 keeps an ID. Without
            # CAP_SETUID/CAP_SETGID each new ID must be one of the current
            # three. Capabilities follow the setuid rules.
            new = [a & 0xFFFFFFFF for a in (arg0, arg1, arg2)]
            if new == [0xFFFFFFFF] * 3:
                return BootstrapSyscallResult(True, return_value=0)
            is_uid = syscall_number == LINUX_SYS_SETRESUID
            ids = self.uids if is_uid else self.gids
            old = list(ids)
            privileged = self.cap_effective >> (LINUX_CAP_SETUID if is_uid else LINUX_CAP_SETGID) & 1
            for v in new:
                if v != 0xFFFFFFFF and not privileged and v not in old:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            for i, v in enumerate(new):
                if v != 0xFFFFFFFF:
                    ids[i] = v
            self.fsids[0 if is_uid else 1] = ids[1]
            if is_uid:
                if 0 in old and 0 not in ids:
                    if not self.keepcaps:
                        self.cap_permitted = 0
                    self.cap_effective = 0
                elif old[1] == 0 and ids[1] != 0:
                    self.cap_effective = 0
                elif old[1] != 0 and ids[1] == 0:
                    self.cap_effective = self.cap_permitted
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_SETUID, LINUX_SYS_SETGID):
            # M295: with CAP_SETUID/CAP_SETGID the real, effective and saved
            # IDs all change; without it only the effective ID may move, and
            # only to the real or saved ID. Leaving uid 0 drops capabilities
            # as Linux does (no keep-caps yet).
            ident = arg0 & 0xFFFFFFFF
            if ident == 0xFFFFFFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            is_uid = syscall_number == LINUX_SYS_SETUID
            ids = self.uids if is_uid else self.gids
            old = list(ids)
            if self.cap_effective >> (LINUX_CAP_SETUID if is_uid else LINUX_CAP_SETGID) & 1:
                ids[:] = [ident] * 3
            elif ident in (ids[0], ids[2]):
                ids[1] = ident
            else:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            self.fsids[0 if is_uid else 1] = ids[1]
            if is_uid:
                if 0 in old and 0 not in ids:
                    if not self.keepcaps:
                        self.cap_permitted = 0
                    self.cap_effective = 0
                elif old[1] == 0 and ids[1] != 0:
                    self.cap_effective = 0
                elif old[1] != 0 and ids[1] == 0:
                    self.cap_effective = self.cap_permitted
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_GET_ROBUST_LIST:
            # M294: report the head set_robust_list recorded and its 24-byte
            # size; output is the head then the size, 8 bytes each.
            if arg0 & 0xFFFFFFFF not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            for pointer in (arg2, arg1):
                if not any(low <= pointer and pointer + 8 <= high for low, high in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(
                True, return_value=0,
                output=self.robust_list_head.to_bytes(8, "little") + (24).to_bytes(8, "little"))
        if syscall_number in (LINUX_SYS_IOPRIO_GET, LINUX_SYS_IOPRIO_SET):
            # M293: one I/O priority for the one process. which is PROCESS 1,
            # PGRP 2 or USER 3; who 0 or the process (pid/pgid 1, uid 0).
            which, who = arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF
            if which not in (1, 2, 3):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if who not in ((0, 1) if which != 3 else (0,)):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if syscall_number == LINUX_SYS_IOPRIO_GET:
                return BootstrapSyscallResult(True, return_value=self.ioprio)
            value = arg2 & 0xFFFFFFFF
            klass, data = value >> 13, value & 0x1FFF
            if klass == 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if klass > 3 or (klass == 2 and data > 7) or (klass in (0, 3) and data):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            self.ioprio = value
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_SCHED_RR_GET_INTERVAL:
            # M292: there is no round-robin class and no preemption tick
            # between tasks of one process, so the quantum reads as zero.
            if arg0 >= 1 << 63:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if not any(low <= arg1 and arg1 + 16 <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=0, output=bytes(16))
        if syscall_number == LINUX_SYS_FCHDIR:
            # M388: root directory fds name the process's existing cwd (/).
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if self.fd_kind[arg0][0] == "d":
                opened = self.directories[self.fd_kind[arg0][1]]
                if self.namespace is not None:
                    denied = self._snapshot_permission(self.namespace[opened.inode], 1)
                    if denied:
                        return BootstrapSyscallResult(True, return_value=denied)
                self.cwd_inode = opened.inode
                return BootstrapSyscallResult(True, return_value=0)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOTDIR)
        if syscall_number == LINUX_SYS_FTRUNCATE:
            fd = arg0 & 0xFFFFFFFF
            if fd not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[fd]
            if not 0 <= arg1 < (1 << 63) or kind == "console" or kind[0] != "f":
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            opened = self.regular_files[kind[1]]
            if not opened.status_flags & 3:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=self._resize_snapshot_file(opened.inode, arg1))
        if syscall_number == LINUX_SYS_MINCORE:
            # M290: nothing is paged out, so every mapped page is resident.
            if arg0 & 0xFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            end = arg0 + arg1 + 0xFFF
            if end >= 1 << 64:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOMEM)
            pages = (end & ~0xFFF) - arg0 >> 12
            if pages == 0:
                return BootstrapSyscallResult(True, return_value=0)
            if not any(low <= arg2 and arg2 + pages <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if not any(low <= arg0 and arg0 + (pages << 12) <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOMEM)
            return BootstrapSyscallResult(True, return_value=0, output=b"\x01" * pages)
        if syscall_number == LINUX_SYS_SYNC:
            return BootstrapSyscallResult(True, return_value=self._sync_snapshot())
        if syscall_number == LINUX_SYS_SYNCFS:
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=self._sync_snapshot())
        if syscall_number == LINUX_SYS_FLOCK:
            # M289: one process, so every lock is granted at once. The
            # operation is LOCK_SH 1, LOCK_EX 2 or LOCK_UN 8, plus LOCK_NB 4.
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if (arg1 & 0xFFFFFFFF) & ~4 not in (1, 2, 8):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_PERSONALITY:
            # M277: store any 32-bit persona and return the previous one;
            # 0xFFFFFFFF only queries. PER_LINUX (0) at start.
            previous, persona = self.personality, arg0 & 0xFFFFFFFF
            if persona != LINUX_PERSONALITY_QUERY:
                self.personality = persona
            return BootstrapSyscallResult(True, return_value=previous)
        if syscall_number == LINUX_SYS_SETSID:
            # M276: the process already leads session and group 1.
            return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
        if syscall_number == LINUX_SYS_SETPGID:
            pid, pgid = arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF
            if pgid >= 1 << 31:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if pid not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
        if syscall_number in (LINUX_SYS_SCHED_SETSCHEDULER, LINUX_SYS_SCHED_SETPARAM):
            # M275: OTHER, BATCH and IDLE (priority 0) are recorded; there is
            # no real-time class yet, so a valid FIFO/RR request is -EPERM.
            if arg0 >= 1 << 63:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if syscall_number == LINUX_SYS_SCHED_SETSCHEDULER:
                policy, param = arg1 & 0xFFFFFFFF & ~LINUX_SCHED_RESET_ON_FORK, arg2
                if policy >= 1 << 31:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            else:
                policy, param = self.sched_policy, arg1
            if param == 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            priority = None
            for low, high in readable_ranges:
                if low <= param and param + 4 <= high:
                    raw = (user_memory or {}).get(low, bytes(high - low))[param - low:param - low + 4].ljust(4, b"\0")
                    priority = int.from_bytes(raw, "little", signed=True)
                    break
            if priority is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if policy in (1, LINUX_SCHED_RR):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL if not 1 <= priority <= LINUX_RT_PRIORITY_MAX else -LINUX_EPERM)
            if policy not in (0, 3, LINUX_SCHED_IDLE) or priority != 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            self.sched_policy = policy
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_SCHED_SETAFFINITY:
            # M274: only CPU 0 exists; a mask that includes it is accepted.
            if arg0 not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            size = min(arg1, LINUX_CPUMASK_BYTES)
            for low, high in readable_ranges:
                if low <= arg2 and arg2 + size <= high:
                    first = (user_memory or {}).get(low, bytes(high - low))[arg2 - low:arg2 - low + 1].ljust(1, b"\0")[0]
                    return BootstrapSyscallResult(True, return_value=0 if first & 1 else -LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_MEMBARRIER:
            # M273: one CPU, so every barrier is already satisfied once the
            # command is valid. QUERY lists GLOBAL and PRIVATE_EXPEDITED.
            command, flags = arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF
            if flags:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if command == 0:
                return BootstrapSyscallResult(True, return_value=LINUX_MEMBARRIER_SUPPORTED)
            if command == 1:
                return BootstrapSyscallResult(True, return_value=0)
            if command == 16:
                self.membarrier_registered = True
                return BootstrapSyscallResult(True, return_value=0)
            if command == 8:
                return BootstrapSyscallResult(True, return_value=0 if self.membarrier_registered else -LINUX_EPERM)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_GETCPU:
            # M272: the process runs on CPU 0, NUMA node 0; NULL pointers skip.
            output = b""
            for pointer in (arg0, arg1):
                if pointer == 0:
                    continue
                if not any(low <= pointer and pointer + 4 <= high for low, high in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT, output=output)
                output += bytes(4)
            return BootstrapSyscallResult(True, return_value=0, output=output)
        if syscall_number == LINUX_SYS_STATX:
            # M271: statx(dirfd, path, flags, mask, buf); same rules as M270.
            flags = arg2 & 0xFFFFFFFF
            if flags & ~LINUX_STATX_VALID_FLAGS or flags & LINUX_AT_STATX_SYNC_TYPE == LINUX_AT_STATX_SYNC_TYPE or arg3 & LINUX_STATX_RESERVED:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            first = None
            for low, high in readable_ranges:
                if low <= arg1 < high:
                    first = (user_memory or {}).get(low, bytes(high - low))[arg1 - low:arg1 - low + 1].ljust(1, b"\0")[0]
                    break
            if first is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if first != 0:
                raw_dirfd = arg0 & 0xFFFFFFFF
                dirfd = raw_dirfd - 0x100000000 if raw_dirfd & 0x80000000 else raw_dirfd
                statx = self._path_stat(arg1, dirfd, not flags & LINUX_AT_SYMLINK_NOFOLLOW,
                                        readable_ranges, user_memory, statx=True)
                if isinstance(statx, int):
                    return BootstrapSyscallResult(True, return_value=statx)
                for start, limit in writable_ranges:
                    if start <= arg4 and arg4 + LINUX_STATX_SIZE <= limit:
                        return BootstrapSyscallResult(True, return_value=0, output=statx)
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if not flags & LINUX_AT_EMPTY_PATH:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
            raw_dirfd = arg0 & 0xFFFFFFFF
            dirfd = raw_dirfd - 0x100000000 if raw_dirfd & 0x80000000 else raw_dirfd
            if dirfd != LINUX_AT_FDCWD and raw_dirfd not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            for start, limit in writable_ranges:
                if start <= arg4 and arg4 + LINUX_STATX_SIZE <= limit:
                    if dirfd == LINUX_AT_FDCWD:
                        statx = (linux_ext4_node_statx_bytes(self.namespace[self.cwd_inode], self.root_block_size)
                                 if self.namespace is not None else
                                 linux_ext4_dir_statx_bytes(self._root_directory(inode=self.cwd_inode)))
                    else:
                        kind = self.fd_kind[raw_dirfd]
                        statx = (
                            linux_tty_statx_bytes() if kind == "console"
                            else linux_anon_statx_bytes() if kind[0] == "e"
                            else linux_ext4_node_statx_bytes(self.namespace[self.regular_files[kind[1]].inode], self.root_block_size)
                            if kind[0] == "f" and self.namespace is not None
                            else linux_ext4_node_statx_bytes(self.namespace[self.directories[kind[1]].inode], self.root_block_size)
                            if kind[0] == "d" and self.namespace is not None
                            else linux_ext4_file_statx_bytes(self.regular_files[kind[1]]) if kind[0] == "f"
                            else linux_ext4_dir_statx_bytes(self.directories[kind[1]]) if kind[0] == "d"
                            else linux_fifo_statx_bytes()
                        )
                    return BootstrapSyscallResult(True, return_value=0, output=statx)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_NEWFSTATAT:
            # M270/M388: AT_EMPTY_PATH is fstat(dirfd); nonempty paths resolve
            # against AT_FDCWD or a root-directory fd.
            flags = arg3 & 0xFFFFFFFF
            if flags & ~LINUX_NEWFSTATAT_VALID_FLAGS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            # M390: Linux treats a NULL pathname like an empty string when
            # AT_EMPTY_PATH is set.
            first = 0 if arg1 == 0 and flags & LINUX_AT_EMPTY_PATH else None
            for low, high in readable_ranges if first is None else ():
                if low <= arg1 < high:
                    first = (user_memory or {}).get(low, bytes(high - low))[arg1 - low:arg1 - low + 1].ljust(1, b"\0")[0]
                    break
            if first is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if first != 0:
                raw_dirfd = arg0 & 0xFFFFFFFF
                dirfd = raw_dirfd - 0x100000000 if raw_dirfd & 0x80000000 else raw_dirfd
                stat = self._path_stat(arg1, dirfd, not flags & LINUX_AT_SYMLINK_NOFOLLOW,
                                       readable_ranges, user_memory, statx=False)
                if isinstance(stat, int):
                    return BootstrapSyscallResult(True, return_value=stat)
                for start, limit in writable_ranges:
                    if start <= arg2 and arg2 + LINUX_STAT_SIZE <= limit:
                        return BootstrapSyscallResult(True, return_value=0, output=stat)
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if not flags & LINUX_AT_EMPTY_PATH:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
            raw_dirfd = arg0 & 0xFFFFFFFF
            dirfd = raw_dirfd - 0x100000000 if raw_dirfd & 0x80000000 else raw_dirfd
            if dirfd == LINUX_AT_FDCWD:
                stat = (linux_ext4_node_stat_bytes(self.namespace[self.cwd_inode], self.root_block_size)
                        if self.namespace is not None else
                        linux_ext4_dir_stat_bytes(self._root_directory(inode=self.cwd_inode)))
                for start, limit in writable_ranges:
                    if start <= arg2 and arg2 + LINUX_STAT_SIZE <= limit:
                        return BootstrapSyscallResult(True, return_value=0, output=stat)
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            arg0, arg1 = raw_dirfd, arg2
            syscall_number = LINUX_SYS_FSTAT
        if syscall_number == LINUX_SYS_FSTAT:
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            for start, limit in writable_ranges:
                if start <= arg1 and arg1 + LINUX_STAT_SIZE <= limit:
                    kind = self.fd_kind[arg0]
                    stat = (
                        linux_tty_stat_bytes() if kind == "console"
                        else linux_anon_stat_bytes() if kind[0] == "e"
                        else linux_ext4_node_stat_bytes(self.namespace[self.regular_files[kind[1]].inode], self.root_block_size)
                        if kind[0] == "f" and self.namespace is not None
                        else linux_ext4_node_stat_bytes(self.namespace[self.directories[kind[1]].inode], self.root_block_size)
                        if kind[0] == "d" and self.namespace is not None
                        else linux_ext4_stat_bytes(self.regular_files[kind[1]]) if kind[0] == "f"
                        else linux_ext4_dir_stat_bytes(self.directories[kind[1]]) if kind[0] == "d"
                        else linux_fifo_stat_bytes()
                    )
                    return BootstrapSyscallResult(True, return_value=0, output=stat)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_LSEEK:
            # Linux declares fd and whence as unsigned int; offset stays 64-bit.
            fd = arg0 & 0xFFFFFFFF
            whence = arg2 & 0xFFFFFFFF
            if fd not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            kind = self.fd_kind[fd]
            if kind == "console" or kind[0] not in ("d", "f"):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESPIPE)
            if whence not in (LINUX_SEEK_SET, LINUX_SEEK_CUR, LINUX_SEEK_END):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            offset = arg1 - (1 << 64) if arg1 >= (1 << 63) else arg1

            if kind[0] == "d":
                opened = self.directories[kind[1]]
                data, size = self._directory_source(opened.inode)
                try:
                    records = ext4_directory_records(
                        data, size,
                        has_filetype=self.root_dirent_has_filetype,
                        inode_count=self.root_inode_count, block_size=self.root_block_size,
                    )
                except ValueError:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EIO)
                boundaries = {row[0] for row in records} | {size}
                if whence == LINUX_SEEK_SET:
                    base = 0
                elif whence == LINUX_SEEK_CUR:
                    base = opened.offset
                else:
                    base = size
                position = base + offset
                if position < 0:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if position >= (1 << 63):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EOVERFLOW)
                if position > size:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)

                # Directory cookies are record-boundary positions. Include
                # deleted inode-zero records because they occupy source bytes.
                if position not in boundaries:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                opened.offset = position
                return BootstrapSyscallResult(True, return_value=position)

            if kind[0] != "f":
                return BootstrapSyscallResult(True, return_value=-LINUX_ESPIPE)
            opened = self.regular_files[kind[1]]
            if whence == LINUX_SEEK_SET:
                base = 0
            elif whence == LINUX_SEEK_CUR:
                base = opened.offset
            else:
                base = len(opened.data)
            position = base + offset
            if position < 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if position >= (1 << 63):
                return BootstrapSyscallResult(True, return_value=-LINUX_EOVERFLOW)
            opened.offset = position
            return BootstrapSyscallResult(True, return_value=position)
        if syscall_number == LINUX_SYS_WAIT4:
            # M269: the one process has no children.
            if arg2 & 0xFFFFFFFF & ~LINUX_WAIT4_VALID_OPTIONS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_ECHILD)
        if syscall_number == LINUX_SYS_WAITID:
            options = arg3 & 0xFFFFFFFF
            if (arg0 & 0xFFFFFFFF) > LINUX_P_PIDFD or options & ~LINUX_WAITID_VALID_OPTIONS or not options & LINUX_WAITID_EVENT_OPTIONS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_ECHILD)
        if syscall_number in (LINUX_SYS_GETRLIMIT, LINUX_SYS_SETRLIMIT):
            # M268: the old rlimit calls share prlimit64's fixed limits.
            if arg0 >= LINUX_RLIM_NLIMITS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if syscall_number == LINUX_SYS_SETRLIMIT:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            for start, limit in writable_ranges:
                if start <= arg1 and arg1 + 16 <= limit:
                    return BootstrapSyscallResult(True, return_value=0, output=linux_rlimit(arg0, self.stack_bytes).to_bytes(8, "little") * 2)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_GETGROUPS:
            # M267/M296: the supplementary groups setgroups stored.
            size, count = arg0 & 0xFFFFFFFF, len(self.groups)
            if size >= 1 << 31:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if size == 0:
                return BootstrapSyscallResult(True, return_value=count)
            if size < count:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if count and not any(low <= arg1 and arg1 + 4 * count <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(
                True, return_value=count, output=b"".join(g.to_bytes(4, "little") for g in self.groups))
        if syscall_number == LINUX_SYS_SETGROUPS:
            # M296: needs CAP_SETGID; at most 32 groups are kept (more is
            # -ENOMEM), above NGROUPS_MAX (65536) is -EINVAL.
            size = arg0 & 0xFFFFFFFF
            if size > 65536:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not self.cap_effective >> LINUX_CAP_SETGID & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if size > LINUX_GROUPS_CAPACITY:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOMEM)
            data = b""
            if size:
                for low, high in readable_ranges:
                    if low <= arg1 and arg1 + 4 * size <= high:
                        segment = (user_memory or {}).get(low, bytes(high - low))
                        data = segment[arg1 - low:arg1 - low + 4 * size].ljust(4 * size, b"\0")
                        break
                else:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            groups = [int.from_bytes(data[i:i + 4], "little") for i in range(0, len(data), 4)]
            if 0xFFFFFFFF in groups:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            self.groups = groups
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_GETRESUID, LINUX_SYS_GETRESGID):
            # M267: real, effective and saved IDs (M295: as setuid/setgid left them).
            for pointer in (arg0, arg1, arg2):
                if not any(low <= pointer and pointer + 4 <= high for low, high in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            ids = self.uids if syscall_number == LINUX_SYS_GETRESUID else self.gids
            return BootstrapSyscallResult(True, return_value=0, output=b"".join(i.to_bytes(4, "little") for i in ids))
        if syscall_number == LINUX_SYS_PRCTL and arg0 in (1, 2, 3, 4, 7, 8, 21, 23, 29, 30, 36, 37, 38, 39, 41, 42):
            # M282: the prctl options browser sandboxes use.
            if arg0 == 21:
                # M303: PR_GET_SECCOMP: no seccomp filter mode yet.
                return BootstrapSyscallResult(True, return_value=0)
            if arg0 == 41:
                # M303: PR_SET_THP_DISABLE / PR_GET_THP_DISABLE; unused
                # arguments must be zero.
                if arg2 or arg3 or arg4:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                self.thp_disable = int(arg1 != 0)
                return BootstrapSyscallResult(True, return_value=0)
            if arg0 == 42:
                if arg1 or arg2 or arg3 or arg4:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                return BootstrapSyscallResult(True, return_value=self.thp_disable)
            if arg0 == 29:
                # M302: PR_SET_TIMERSLACK (0 restores the 50 us default) and
                # PR_GET_TIMERSLACK.
                self.timer_slack = arg1 or 50000
                return BootstrapSyscallResult(True, return_value=0)
            if arg0 == 30:
                return BootstrapSyscallResult(True, return_value=self.timer_slack)
            if arg0 == 36:
                # M302: PR_SET_CHILD_SUBREAPER / PR_GET_CHILD_SUBREAPER (an
                # int written to arg2).
                self.child_subreaper = int(arg1 != 0)
                return BootstrapSyscallResult(True, return_value=0)
            if arg0 == 37:
                if not any(low <= arg1 and arg1 + 4 <= high for low, high in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                return BootstrapSyscallResult(True, return_value=0, output=self.child_subreaper.to_bytes(4, "little"))
            if arg0 == 7:
                # M301: PR_GET_KEEPCAPS / PR_SET_KEEPCAPS (0 or 1). With it
                # set, losing every 0 uid keeps the permitted capabilities.
                return BootstrapSyscallResult(True, return_value=self.keepcaps)
            if arg0 == 8:
                if arg1 > 1:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                self.keepcaps = arg1
                return BootstrapSyscallResult(True, return_value=0)
            if arg0 == 1:
                if arg1 > 64:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                self.pdeathsig = arg1
                return BootstrapSyscallResult(True, return_value=0)
            if arg0 == 2:
                if not any(low <= arg1 and arg1 + 4 <= high for low, high in writable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                return BootstrapSyscallResult(True, return_value=0, output=self.pdeathsig.to_bytes(4, "little"))
            if arg0 == 3:
                return BootstrapSyscallResult(True, return_value=self.dumpable)
            if arg0 == 4:
                if arg1 > 1:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                self.dumpable = arg1
                return BootstrapSyscallResult(True, return_value=0)
            if arg0 == 23:
                return BootstrapSyscallResult(True, return_value=1 if arg1 <= LINUX_CAP_LAST_CAP else -LINUX_EINVAL)
            if arg0 == 38:
                if arg1 != 1 or arg2 or arg3 or arg4:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                self.no_new_privs = 1
                return BootstrapSyscallResult(True, return_value=0)
            if arg1 or arg2 or arg3 or arg4:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=self.no_new_privs)
        if syscall_number == LINUX_SYS_PRCTL:
            # M266: PR_SET_NAME / PR_GET_NAME on a 16-byte task name.
            if arg0 == LINUX_PR_SET_NAME:
                for low, high in readable_ranges:
                    if low <= arg1 and arg1 + LINUX_TASK_COMM_LEN <= high:
                        raw = (user_memory or {}).get(low, bytes(high - low))[arg1 - low:arg1 - low + LINUX_TASK_COMM_LEN]
                        self.comm = raw.ljust(LINUX_TASK_COMM_LEN, b"\0")[:LINUX_TASK_COMM_LEN - 1].split(b"\0")[0]
                        return BootstrapSyscallResult(True, return_value=0)
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if arg0 == LINUX_PR_GET_NAME:
                for low, high in writable_ranges:
                    if low <= arg1 and arg1 + LINUX_TASK_COMM_LEN <= high:
                        return BootstrapSyscallResult(True, return_value=0, output=self.comm.ljust(LINUX_TASK_COMM_LEN, b"\0"))
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number in (LINUX_SYS_SCHED_GET_PRIORITY_MAX, LINUX_SYS_SCHED_GET_PRIORITY_MIN):
            # M265: SCHED_OTHER/BATCH/IDLE have static priority 0; FIFO/RR 1-99.
            if arg0 in (1, LINUX_SCHED_RR):
                return BootstrapSyscallResult(True, return_value=LINUX_RT_PRIORITY_MAX if syscall_number == LINUX_SYS_SCHED_GET_PRIORITY_MAX else 1)
            if arg0 in (0, 3, LINUX_SCHED_IDLE):
                return BootstrapSyscallResult(True, return_value=0)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number in (LINUX_SYS_SCHED_GETSCHEDULER, LINUX_SYS_SCHED_GETPARAM):
            # M265: the one process runs under SCHED_OTHER, static priority 0.
            if arg0 >= 1 << 63:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if syscall_number == LINUX_SYS_SCHED_GETSCHEDULER:
                return BootstrapSyscallResult(True, return_value=self.sched_policy)
            for start, limit in writable_ranges:
                if start <= arg1 and arg1 + 4 <= limit:
                    return BootstrapSyscallResult(True, return_value=0, output=bytes(4))
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL if arg1 == 0 else -LINUX_EFAULT)
        if syscall_number in (LINUX_SYS_GETPRIORITY, LINUX_SYS_SETPRIORITY):
            # M264: one process (pid/pgrp 1, uid 0) with one nice value.
            if arg0 > LINUX_PRIO_USER:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            allowed = (0,) if arg0 == LINUX_PRIO_USER else (0, LINUX_INIT_PID)
            if arg1 not in allowed:
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if syscall_number == LINUX_SYS_GETPRIORITY:
                return BootstrapSyscallResult(True, return_value=20 - self.nice)
            value = arg2 & 0xFFFFFFFF
            value = value - (1 << 32) if value & 0x80000000 else value
            self.nice = max(LINUX_NICE_MIN, min(LINUX_NICE_MAX, value))
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_RT_SIGPENDING:
            # M263: self-sent signals act at once, so nothing is ever pending.
            if arg1 > LINUX_SIGSET_BYTES:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            for start, limit in writable_ranges:
                if start <= arg0 and arg0 + arg1 <= limit:
                    return BootstrapSyscallResult(True, return_value=0, output=bytes(arg1))
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number in (LINUX_SYS_DUP, LINUX_SYS_DUP2, LINUX_SYS_DUP3):
            # M285: real descriptor numbers over the one console.
            if syscall_number == LINUX_SYS_DUP3:
                if arg2 & ~LINUX_O_CLOEXEC & 0xFFFFFFFFFFFFFFFF or arg0 == arg1:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if syscall_number == LINUX_SYS_DUP:
                new = next((fd for fd in range(LINUX_NOFILE_LIMIT) if fd not in self.fds), None)
                if new is None:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EMFILE)
                self._fd_open(new, self.fd_kind[arg0], False)
                return BootstrapSyscallResult(True, return_value=new)
            if arg1 >= LINUX_NOFILE_LIMIT:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if arg0 != arg1:
                kind = self.fd_kind[arg0]
                self._fd_open(-1, kind, False)      # take the new reference first
                if arg1 in self.fds:
                    self._fd_close(arg1)
                self.fds[arg1] = syscall_number == LINUX_SYS_DUP3 and bool(arg2 & LINUX_O_CLOEXEC)
                self.fd_kind[arg1] = self.fd_kind.pop(-1)
                del self.fds[-1]
            return BootstrapSyscallResult(True, return_value=arg1)
        if syscall_number in (LINUX_SYS_EVENTFD, LINUX_SYS_EVENTFD2):
            # M288: up to 8 eventfd counters (initial value is 32-bit).
            flags = arg1 & 0xFFFFFFFF if syscall_number == LINUX_SYS_EVENTFD2 else 0
            if flags & ~(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK | LINUX_EFD_SEMAPHORE):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            new = next((fd for fd in range(LINUX_NOFILE_LIMIT) if fd not in self.fds), None)
            if new is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EMFILE)
            index = next((i for i in range(LINUX_EVENTFD_COUNT) if i not in self.eventfds), None)
            if index is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENFILE)
            self.eventfds[index] = BootstrapEventfd(counter=arg0 & 0xFFFFFFFF, semaphore=bool(flags & LINUX_EFD_SEMAPHORE), nonblock=bool(flags & LINUX_O_NONBLOCK))
            self._fd_open(new, ("e", index), bool(flags & LINUX_O_CLOEXEC))
            return BootstrapSyscallResult(True, return_value=new)
        if syscall_number in (LINUX_SYS_PIPE, LINUX_SYS_PIPE2):
            # M286: up to 8 pipes of 4096 bytes. pipe2 takes O_CLOEXEC and
            # O_NONBLOCK; other flags are -EINVAL.
            flags = arg1 & 0xFFFFFFFF if syscall_number == LINUX_SYS_PIPE2 else 0
            if flags & ~(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not any(low <= arg0 and arg0 + 8 <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            index = next((i for i in range(LINUX_PIPE_COUNT) if i not in self.pipes), None)
            free = [fd for fd in range(LINUX_NOFILE_LIMIT) if fd not in self.fds][:2]
            if len(free) < 2:
                return BootstrapSyscallResult(True, return_value=-LINUX_EMFILE)
            if index is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_ENFILE)
            nonblock = bool(flags & LINUX_O_NONBLOCK)
            self.pipes[index] = BootstrapPipe(readers=0, writers=0, nonblock_read=nonblock, nonblock_write=nonblock)
            cloexec = bool(flags & LINUX_O_CLOEXEC)
            self._fd_open(free[0], ("r", index), cloexec)
            self._fd_open(free[1], ("w", index), cloexec)
            output = free[0].to_bytes(4, "little") + free[1].to_bytes(4, "little")
            return BootstrapSyscallResult(True, return_value=0, output=output)
        if syscall_number == LINUX_SYS_CLOSE_RANGE:
            # M311: close_range(first, last, flags): close (or with
            # CLOSE_RANGE_CLOEXEC mark close-on-exec) every open fd in
            # [first, last]. UNSHARE is a no-op with one process.
            first, last, flags = arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF, arg2 & 0xFFFFFFFF
            if flags & ~(LINUX_CLOSE_RANGE_UNSHARE | LINUX_CLOSE_RANGE_CLOEXEC) or first > last:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            for fd in sorted(self.fds):
                if first <= fd <= last:
                    if flags & LINUX_CLOSE_RANGE_CLOEXEC:
                        self.fds[fd] = True
                    else:
                        self._fd_close(fd)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_CLOSE:
            if arg0 in self.fds:
                self._fd_close(arg0)
                return BootstrapSyscallResult(True, return_value=0)
            return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
        if syscall_number == LINUX_SYS_GETCWD:
            path = self._cwd_path()
            if isinstance(path, int):
                return BootstrapSyscallResult(True, return_value=path)
            if arg1 < len(path):
                return BootstrapSyscallResult(True, return_value=-LINUX_ERANGE)
            for start, limit in writable_ranges:
                if start <= arg0 and arg0 + len(path) <= limit:
                    return BootstrapSyscallResult(True, return_value=len(path), output=path)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_PRLIMIT64:
            if arg0 not in (0, LINUX_INIT_PID):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if arg1 >= LINUX_RLIM_NLIMITS:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg2 != 0:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if arg3 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            for start, limit in writable_ranges:
                if start <= arg3 and arg3 + 16 <= limit:
                    value = linux_rlimit(arg1, self.stack_bytes).to_bytes(8, "little")
                    return BootstrapSyscallResult(True, return_value=0, output=value * 2)
            return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
        if syscall_number == LINUX_SYS_SET_MEMPOLICY_HOME_NODE:
            # M335: node 0 only; no range has a bind policy to update.
            if arg3 or arg2 or arg0 & 0xFFF or arg0 + arg1 >= 1 << 64:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=0)
        pidfd_flags = {LINUX_SYS_PIDFD_SEND_SIGNAL: arg3, LINUX_SYS_PIDFD_GETFD: arg2, LINUX_SYS_PROCESS_MRELEASE: arg1}
        if syscall_number in pidfd_flags:
            # M336: no descriptor is a pidfd yet.
            if pidfd_flags[syscall_number] & 0xFFFFFFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
        if syscall_number == LINUX_SYS_USELIB:
            # M339: there are no library files.
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg0, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_NAME_TO_HANDLE_AT:
            # M341: there are no files to name.
            if arg4 & 0xFFFFFFFF & ~0x1400:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg1, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_OPEN_BY_HANDLE_AT:
            if not self.cap_effective >> LINUX_CAP_DAC_READ_SEARCH & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if not any(low <= arg1 and arg1 + 8 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_ESTALE)
        if syscall_number in (LINUX_SYS_LSM_GET_SELF_ATTR, LINUX_SYS_LSM_LIST_MODULES):
            # M345: no security modules; *size becomes 0.
            get = syscall_number == LINUX_SYS_LSM_GET_SELF_ATTR
            flags, size = (arg3, arg2) if get else (arg2, arg1)
            if flags & 0xFFFFFFFF & ~(1 if get else 0):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not any(low <= size and size + 4 <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=0, output=bytes(4))
        if LINUX_SYS_LANDLOCK_CREATE_RULESET <= syscall_number <= LINUX_SYS_LANDLOCK_RESTRICT_SELF or syscall_number == LINUX_SYS_MAP_SHADOW_STACK:
            # M351: Landlock is not built in. M352: no user shadow stacks.
            return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP)
        if syscall_number == LINUX_SYS_REMAP_FILE_PAGES:
            # M358: no shared file mappings to rearrange.
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_USERFAULTFD:
            # M357: no fault-handling descriptor yet.
            if arg0 & ~0x80801:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not arg0 & 1 and not self.cap_effective >> LINUX_CAP_SYS_PTRACE & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if syscall_number in (LINUX_SYS_PROCESS_VM_READV, LINUX_SYS_PROCESS_VM_WRITEV):
            # M356: one process; no cross-address-space copy yet.
            if arg5 or arg2 > 1024 or arg4 > 1024:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 & 0xFFFFFFFF != LINUX_INIT_PID:
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if not arg2 or not arg4:
                return BootstrapSyscallResult(True, return_value=0)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)
        if syscall_number in (LINUX_SYS_KEXEC_LOAD, LINUX_SYS_KEXEC_FILE_LOAD):
            # M355: no kexec image loader.
            if not self.cap_effective >> LINUX_CAP_SYS_BOOT & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if syscall_number == LINUX_SYS_KEXEC_LOAD:
                if arg1 > 16:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            else:
                if arg4 & ~0x1F:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if arg0 not in self.fds:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=-LINUX_EOPNOTSUPP)
        if syscall_number == LINUX_SYS_PERF_EVENT_OPEN:
            # M354: no perf event sources.
            if arg4 & ~0xF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not any(low <= arg0 and arg0 + 8 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
        if syscall_number == LINUX_SYS_COPY_FILE_RANGE:
            # M353: no copy offload; callers fall back to read/write.
            if arg5 & 0xFFFFFFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 not in self.fds or arg2 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=-LINUX_EXDEV)
        if syscall_number == LINUX_SYS_CACHESTAT:
            # M350: nothing is in a page cache.
            if not any(low <= arg1 and arg1 + 16 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            if arg3 & 0xFFFFFFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg0 not in self.fds:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            if not any(low <= arg2 and arg2 + 40 <= high for low, high in writable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=0, output=bytes(40))
        if syscall_number == LINUX_SYS_PROCESS_MADVISE:
            # M349: no descriptor is a pidfd.
            if arg4 & 0xFFFFFFFF or arg2 > 1024:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg2 and not any(low <= arg1 and arg1 + arg2 * 16 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
        if syscall_number == LINUX_SYS_FUTEX_REQUEUE:
            # M348: validate both futex_waitv entries; nobody waits.
            if arg1 & 0xFFFFFFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not any(low <= arg0 and arg0 + 48 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            data = bytes(48)
            for base, chunk in (user_memory or {}).items():
                if base <= arg0 and arg0 + 48 <= base + len(chunk):
                    data = chunk[arg0 - base:arg0 - base + 48]
            for entry in (data[:24], data[24:]):
                uaddr = int.from_bytes(entry[8:16], "little")
                flags = int.from_bytes(entry[16:20], "little")
                if flags & ~128 != 2 or entry[20:24] != bytes(4) or uaddr & 3:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_FUTEX_WAKE:
            # M347: one thread, so there is never a waiter to wake.
            if arg3 & ~128 != 2 or arg0 & 3 or not arg1 & 0xFFFFFFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_STATMOUNT, LINUX_SYS_LISTMOUNT):
            # M346: nothing is mounted.
            if arg3 & ~(1 if syscall_number == LINUX_SYS_LISTMOUNT else 0):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if not any(low <= arg0 and arg0 + 24 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            size = 0
            for base, data in (user_memory or {}).items():
                if base <= arg0 and arg0 + 4 <= base + len(data):
                    size = int.from_bytes(data[arg0 - base:arg0 - base + 4], "little")
            if size < 24:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=-LINUX_ENOENT)
        if syscall_number == LINUX_SYS_OPENAT2:
            # M344: open_how checks, then the path finds no file.
            if arg3 < 24:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg3 > 4096:
                return BootstrapSyscallResult(True, return_value=-LINUX_E2BIG)
            if not any(low <= arg2 and arg2 + arg3 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            how = b""
            for base, data in (user_memory or {}).items():
                if base <= arg2 and arg2 + 24 <= base + len(data):
                    how = data[arg2 - base:arg2 - base + 24]
            how = how.ljust(24, b"\0")
            flags, mode, resolve = (int.from_bytes(how[i:i + 8], "little") for i in (0, 8, 16))
            if flags >> 32 or resolve & ~0x3F or (mode and not flags & 0x40 and flags & 0x410000 != 0x410000):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg1, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_MOUNT_SETATTR:
            # M343: nothing is mounted.
            if arg2 & 0xFFFFFFFF & ~0x9900 or arg4 < 32:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if arg4 > 4096:
                return BootstrapSyscallResult(True, return_value=-LINUX_E2BIG)
            if not any(low <= arg3 and arg3 + arg4 <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg1, readable_ranges, user_memory))
        if syscall_number in (LINUX_SYS_FACCESSAT2, LINUX_SYS_FCHMODAT2):
            # M342: flag checks, then the path finds no file.
            access = syscall_number == LINUX_SYS_FACCESSAT2
            if (access and arg2 & 0xFFFFFFFF & ~7) or arg3 & 0xFFFFFFFF & ~(0x1300 if access else 0x1100):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg1, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_SYSFS:
            # M340: no filesystem types are registered.
            option = arg0 & 0xFFFFFFFF
            if option == 3:
                return BootstrapSyscallResult(True, return_value=0)
            if option == 1 and not any(low <= arg1 < high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_USTAT:
            # M339: no mounted block device matches any dev.
            return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
        if syscall_number == LINUX_SYS_QUOTACTL:
            # M338: no block devices, so no filesystem has quotas.
            command = arg0 & 0xFFFFFFFF
            if command & 0xFF >= 3:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if command >> 8 == 0x800001 and arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            return BootstrapSyscallResult(True, return_value=self._nonempty_path_error(arg1, readable_ranges, user_memory))
        if syscall_number == LINUX_SYS_MSEAL:
            # M337: seal a mapped range; nothing is ever remapped.
            length = (arg1 + 0xFFF) & ~0xFFF
            if arg2 or arg0 & 0xFFF or arg1 + 0xFFF >= 1 << 64 or arg0 + length >= 1 << 64:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if length and not any(low <= arg0 and arg0 + length <= high for low, high in readable_ranges):
                return BootstrapSyscallResult(True, return_value=-LINUX_ENOMEM)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_MOVE_PAGES:
            # M334: one NUMA node; reports where pages are, moves nothing.
            flags = arg5 & 0xFFFFFFFF
            if flags & ~6:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if flags & 4 and not self.cap_effective >> LINUX_CAP_SYS_NICE & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EPERM)
            if arg0 & 0xFFFFFFFF not in (0, 1):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if arg1 == 0:
                return BootstrapSyscallResult(True, return_value=0)
            inside = lambda ranges, a, n: any(low <= a and a + n <= high for low, high in ranges)
            if arg1 >> 28 or not inside(readable_ranges, arg2, arg1 * 8) or (arg3 and not inside(readable_ranges, arg3, arg1 * 4)) or not inside(writable_ranges, arg4, arg1 * 4):
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            memory = user_memory or {}
            def load(address: int, size: int) -> int:
                for base, data in memory.items():
                    if base <= address and address + size <= base + len(data):
                        return int.from_bytes(data[address - base:address - base + size], "little")
                return 0
            output = b""
            for index in range(arg1):
                if arg3 and load(arg3 + index * 4, 4):
                    status = -LINUX_ENODEV
                else:
                    status = 0 if inside(readable_ranges, load(arg2 + index * 8, 8), 1) else -LINUX_EFAULT
                output += (status & 0xFFFFFFFF).to_bytes(4, "little")
            return BootstrapSyscallResult(True, return_value=0, output=output)
        if syscall_number == LINUX_SYS_MIGRATE_PAGES:
            # M333: one NUMA node, so nothing ever moves.
            if arg0 & 0xFFFFFFFF not in (0, 1):
                return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            if arg1 > 1:
                for mask in (arg2, arg3):
                    if mask and not any(low <= mask and mask + 8 <= high for low, high in readable_ranges):
                        return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_MBIND:
            # M332: mbind with one NUMA node; the task policy is unchanged.
            if arg0 & 0xFFF:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            saved = self.mempolicy
            if arg1 and not any(low <= arg0 and arg0 + arg1 <= high for low, high in readable_ranges):
                mode = arg2 & 0xFFFFFFFF
                if (mode & ~0xE000) > 6 or mode & 0xC000 == 0xC000:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            result = self.dispatch(syscall_number=LINUX_SYS_SET_MEMPOLICY, process_root_pa=process_root_pa, live_cr3=live_cr3, arg0=arg2, arg1=arg3, arg2=arg4, readable_ranges=readable_ranges, user_memory=user_memory)
            self.mempolicy = saved
            return result
        if syscall_number == LINUX_SYS_SET_MEMPOLICY:
            # M331: one NUMA node (0).
            mode = arg0 & 0xFFFFFFFF
            base = mode & ~0xE000
            if base > 6 or mode & 0xC000 == 0xC000:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            nodes = 0
            if arg1 and arg2 > 1:
                if not any(low <= arg1 and arg1 + 8 <= high for low, high in readable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                low = next(low for low, high in readable_ranges if low <= arg1 and arg1 + 8 <= high)
                high = next(high for l, high in readable_ranges if l == low)
                nodes = int.from_bytes((user_memory or {}).get(low, bytes(high - low))[arg1 - low:arg1 - low + 8].ljust(8, b"\0"), "little")
                if arg2 - 1 < 64:
                    nodes &= (1 << (arg2 - 1)) - 1
            if base in (0, 4):
                if nodes:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            elif base != 1 and not nodes & 1:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            self.mempolicy = base
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number == LINUX_SYS_GET_MEMPOLICY:
            flags = arg4 & 0xFFFFFFFF
            if flags & ~7 or (arg1 and not 0 < arg2 <= 4096 * 8):
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            policy, mask = 0, 0
            if flags & 4:
                if flags & 3:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                mask = 1
            elif flags & 2:
                if not any(low <= arg3 and arg3 + 1 <= high for low, high in readable_ranges):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
            else:
                if flags & 1 or arg3:
                    return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
                if self.mempolicy not in (0, 4):
                    policy, mask = self.mempolicy, 1
            writable = lambda a, n: any(low <= a and a + n <= high for low, high in writable_ranges)
            output = b""
            if arg0:
                if not writable(arg0, 4):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                output += policy.to_bytes(4, "little")
            if arg1:
                size = (arg2 + 63) // 64 * 8
                if not writable(arg1, size):
                    return BootstrapSyscallResult(True, return_value=-LINUX_EFAULT)
                output += mask.to_bytes(size, "little")
            return BootstrapSyscallResult(True, return_value=0, output=output)
        if syscall_number == LINUX_SYS_KCMP:
            # M330: one process; KCMP_FILE orders descriptors by the kernel's
            # descriptor state (console 1, pipe 0x10/0x20|i, eventfd 0x40|i).
            for pid in (arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF):
                if pid not in (0, LINUX_INIT_PID):
                    return BootstrapSyscallResult(True, return_value=-LINUX_ESRCH)
            kind = arg2 & 0xFFFFFFFF
            if kind >= 7:
                return BootstrapSyscallResult(True, return_value=-LINUX_EINVAL)
            if kind:
                return BootstrapSyscallResult(True, return_value=0)
            def state(fd):
                if fd not in self.fds:
                    return None
                k = self.fd_kind[fd]
                return 1 if k == "console" else {"r": 0x10, "w": 0x20, "e": 0x40}[k[0]] | k[1]
            a, b = state(arg3), state(arg4)
            if a is None or b is None:
                return BootstrapSyscallResult(True, return_value=-LINUX_EBADF)
            return BootstrapSyscallResult(True, return_value=0 if a == b else (1 if a < b else 2))
        if syscall_number in (LINUX_SYS_GETPID, LINUX_SYS_GETTID):
            return BootstrapSyscallResult(True, return_value=LINUX_INIT_PID)
        if syscall_number == LINUX_SYS_GETPPID:
            return BootstrapSyscallResult(True, return_value=0)
        if syscall_number in (LINUX_SYS_GETUID, LINUX_SYS_GETEUID):
            return BootstrapSyscallResult(True, return_value=self.uids[syscall_number == LINUX_SYS_GETEUID])
        if syscall_number in (LINUX_SYS_GETGID, LINUX_SYS_GETEGID):
            return BootstrapSyscallResult(True, return_value=self.gids[syscall_number == LINUX_SYS_GETEGID])

        return BootstrapSyscallResult(True, return_value=-LINUX_ENOSYS)


def process_syscall_state(layout: ProcessLayout) -> BootstrapSyscallState:
    """M470: the syscall state kernel_run_init gives a process it starts:
    brk starts at the heap base, the page after the image, and mmap,
    munmap and RLIMIT_STACK use the process's own reserves."""
    return BootstrapSyscallState(
        initial_break=layout.heap_base,
        heap_base=layout.heap_base,
        heap_limit=layout.heap_limit,
        mmap_base=layout.mmap_base,
        mmap_limit=layout.mmap_limit,
        stack_bytes=layout.stack_top - layout.stack_base,
    )


# M472: an /init that starts with "#!" names its interpreter. Linux's
# binfmt_script reads the line from the first BINPRM_BUF_SIZE bytes.
LINUX_BINPRM_BUF_SIZE = 256


class ScriptError(ValueError):
    """A #! line Linux would refuse; errno is the execve error."""

    def __init__(self, errno: int, message: str):
        super().__init__(message)
        self.errno = errno


def parse_script_interpreter(data: bytes | bytearray | memoryview) -> tuple[bytes, bytes | None] | None:
    """Model of kernel_init_parse_script, which follows Linux's load_script.

    Returns None when the file does not start with "#!", else the interpreter
    path and the optional argument: the rest of the line after the path and
    its blanks, trailing blanks removed, as one argument. Raises ScriptError
    (ENOEXEC) when no interpreter is named or the name may be truncated.
    """
    if len(data) < 2 or bytes(data[:2]) != b"#!":
        return None
    buf = bytearray(LINUX_BINPRM_BUF_SIZE)
    head = bytes(data[:LINUX_BINPRM_BUF_SIZE])
    buf[:len(head)] = head
    last = LINUX_BINPRM_BUF_SIZE - 1

    def blank(index: int) -> bool:
        return buf[index] in (0x20, 0x09)

    def non_blank(first: int, end: int) -> int | None:
        return next((i for i in range(first, end + 1) if not blank(i)), None)

    def terminator(first: int, end: int) -> int | None:
        return next((i for i in range(first, end + 1) if blank(i) or buf[i] == 0), None)

    line_end = None
    for index in range(LINUX_BINPRM_BUF_SIZE):  # strnchr stops at a NUL
        if buf[index] == 0:
            break
        if buf[index] == 0x0A:
            line_end = index
            break
    if line_end is None:
        word = non_blank(2, last)
        if word is None or terminator(word, last) is None:
            raise ScriptError(LINUX_ENOEXEC, "the #! line has no complete interpreter path")
        line_end = last
    while blank(line_end - 1):
        line_end -= 1
    name = non_blank(2, line_end)
    if name is None or name == line_end:
        raise ScriptError(LINUX_ENOEXEC, "the #! line names no interpreter")
    separator = terminator(name, line_end)
    argument = None
    if separator is not None and buf[separator] != 0:
        argument = non_blank(separator, line_end)
    buf[line_end] = 0
    if argument is not None:
        buf[separator] = 0

    def c_string(start: int) -> bytes:
        return bytes(buf[start:buf.index(0, start)])

    return c_string(name), None if argument is None else c_string(argument)


def script_argv(interpreter: bytes, argument: bytes | None, filename: bytes) -> tuple[bytes, ...]:
    """argv Linux gives the interpreter of a script started as argv {filename}."""
    if argument is None:
        return (interpreter, filename)
    return (interpreter, argument, filename)


@dataclass(frozen=True)
class ElfImageMetadata:
    """Bounded ELF64 metadata needed to diagnose dynamic interpreter images."""

    elf_type: int
    machine: int
    entry_point: int
    load_segment_count: int
    has_dynamic_segment: bool
    interpreter_path: bytes | None


def inspect_elf64_metadata(image: bytes | bytearray | memoryview) -> ElfImageMetadata:
    """Inspect ET_EXEC/ET_DYN program headers without accepting them for execution.

    This is intentionally separate from build_load_plan: it identifies the
    actual interpreter contract of a dynamic image while the kernel loader
    remains static-ET_EXEC-only. Every table and file range is bounded before
    the corresponding bytes are read.
    """
    data = memoryview(image)
    if len(data) < ELF64_EHDR_SIZE:
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "truncated ELF64 header")
    if bytes(data[:4]) != b"\x7fELF":
        raise ElfPlanError(ELF64_STATUS_INVALID, "bad ELF magic")
    if (
        bytes(data[4:7]) != bytes((2, 1, 1))
        or data[7] not in (ELF64_OSABI_SYSV, ELF64_OSABI_GNU)
        or data[8] != 0
    ):
        raise ElfPlanError(ELF64_STATUS_INVALID, "unsupported ELF identity")

    (
        elf_type, machine, version, entry, phoff, _shoff, flags,
        ehsize, phentsize, phnum, _shentsize, _shnum, _shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    if elf_type not in (ELF64_ET_EXEC, ELF64_ET_DYN) or machine != ELF64_EM_X86_64:
        raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "only x86-64 ET_EXEC/ET_DYN images can be inspected")
    if version != ELF64_EV_CURRENT or flags != 0 or ehsize != ELF64_EHDR_SIZE:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 header fields")
    if phentsize != ELF64_PHDR_SIZE or phoff < ELF64_EHDR_SIZE or phnum == 0:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid program-header table")
    if phnum > ELF64_MAX_PHDRS:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "too many program headers")
    ph_end = phoff + phnum * ELF64_PHDR_SIZE
    if ph_end < phoff or ph_end > len(data):
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "program-header table exceeds image")

    interpreter: bytes | None = None
    dynamic_count = 0
    load_count = 0
    for index in range(phnum):
        offset = phoff + index * ELF64_PHDR_SIZE
        p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", data, offset)
        )
        if p_type not in (ELF64_PT_INTERP, ELF64_PT_DYNAMIC, ELF64_PT_LOAD):
            continue
        file_end = p_offset + p_filesz
        if p_offset > len(data) or file_end < p_offset or file_end > len(data):
            raise ElfPlanError(ELF64_STATUS_BOUNDS, "program-header file range exceeds image")
        if p_type == ELF64_PT_LOAD:
            if p_memsz == 0 or p_filesz > p_memsz:
                raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_LOAD file/memory size")
            load_count += 1
        elif p_type == ELF64_PT_DYNAMIC:
            dynamic_count += 1
            if dynamic_count > 1 or p_memsz < p_filesz:
                raise ElfPlanError(ELF64_STATUS_INVALID, "invalid or duplicate PT_DYNAMIC")
        else:
            if interpreter is not None:
                raise ElfPlanError(ELF64_STATUS_INVALID, "duplicate PT_INTERP")
            if p_filesz < 2 or p_filesz > 4096 or p_memsz != p_filesz:
                raise ElfPlanError(ELF64_STATUS_INVALID, "invalid PT_INTERP size")
            raw_path = bytes(data[p_offset:file_end])
            if raw_path[-1] != 0 or b"\x00" in raw_path[:-1]:
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_INTERP is not one NUL-terminated path")
            interpreter = raw_path[:-1]
            if not interpreter.startswith(b"/"):
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_INTERP path is not absolute")
            if any(part in (b".", b"..") for part in interpreter.split(b"/")):
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_INTERP path contains dot components")

    if load_count == 0:
        raise ElfPlanError(ELF64_STATUS_INVALID, "image has no PT_LOAD segments")
    if interpreter is not None and dynamic_count == 0:
        raise ElfPlanError(ELF64_STATUS_INVALID, "PT_INTERP image has no PT_DYNAMIC")
    return ElfImageMetadata(
        elf_type=elf_type,
        machine=machine,
        entry_point=entry,
        load_segment_count=load_count,
        has_dynamic_segment=dynamic_count == 1,
        interpreter_path=interpreter,
    )


def copy_interpreter_path(metadata: ElfImageMetadata, capacity: int) -> bytes:
    """Return the parser-validated PT_INTERP string as a bounded NUL path."""
    if metadata.interpreter_path is None:
        raise ValueError("ELF image has no PT_INTERP path")
    path = metadata.interpreter_path + b"\0"
    if len(path) > capacity:
        raise ValueError("PT_INTERP path exceeds destination capacity")
    return path
