"""Reference model for the bounded ELF64 static-executable load-plan validator."""

from __future__ import annotations

from dataclasses import dataclass
import struct

ELF64_EHDR_SIZE = 64
ELF64_PHDR_SIZE = 56
ELF64_MAX_PHDRS = 32
ELF64_MAX_LOAD_SEGMENTS = 16
ELF64_ET_EXEC = 2
ELF64_EM_X86_64 = 62
ELF64_EV_CURRENT = 1
ELF64_PT_LOAD = 1
ELF64_PT_DYNAMIC = 2
ELF64_PT_INTERP = 3
ELF64_PT_TLS = 7
ELF64_PF_X = 1
ELF64_PF_W = 2
ELF64_PF_R = 4
ELF64_USER_MIN_ADDRESS = 0x0000000000010000
ELF64_USER_ADDRESS_LIMIT = 0x0000800000000000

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


def build_load_plan(image: bytes | bytearray | memoryview) -> LoadPlan:
    """Validate an ET_EXEC image and return ordered, non-overlapping PT_LOAD segments."""
    data = memoryview(image)
    if len(data) < ELF64_EHDR_SIZE:
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "truncated ELF64 header")
    if bytes(data[:4]) != b"\x7fELF":
        raise ElfPlanError(ELF64_STATUS_INVALID, "bad ELF magic")
    if bytes(data[4:9]) != bytes((2, 1, 1, 0, 0)):
        raise ElfPlanError(ELF64_STATUS_INVALID, "unsupported ELF identity")

    (
        e_type, e_machine, e_version, e_entry, e_phoff, _e_shoff, e_flags,
        e_ehsize, e_phentsize, e_phnum, _e_shentsize, _e_shnum, _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    if e_type != ELF64_ET_EXEC or e_machine != ELF64_EM_X86_64:
        raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "only x86-64 ET_EXEC is supported")
    if e_version != ELF64_EV_CURRENT or e_flags != 0 or e_ehsize != ELF64_EHDR_SIZE:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid ELF64 header fields")
    if e_phentsize != ELF64_PHDR_SIZE or e_phoff < ELF64_EHDR_SIZE or e_phnum == 0:
        raise ElfPlanError(ELF64_STATUS_INVALID, "invalid program-header table")
    if e_phnum > ELF64_MAX_PHDRS:
        raise ElfPlanError(ELF64_STATUS_CAPACITY, "too many program headers")
    ph_end = e_phoff + e_phnum * ELF64_PHDR_SIZE
    if ph_end > len(data) or ph_end < e_phoff:
        raise ElfPlanError(ELF64_STATUS_BOUNDS, "program-header table exceeds image")
    if not (ELF64_USER_MIN_ADDRESS <= e_entry < ELF64_USER_ADDRESS_LIMIT):
        raise ElfPlanError(ELF64_STATUS_INVALID, "entry point is outside user address space")

    segments: list[LoadSegment] = []
    entry_is_executable = False
    for index in range(e_phnum):
        phoff = e_phoff + index * ELF64_PHDR_SIZE
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from("<IIQQQQQQ", data, phoff)
        )
        if p_type in (ELF64_PT_DYNAMIC, ELF64_PT_INTERP, ELF64_PT_TLS):
            raise ElfPlanError(ELF64_STATUS_UNSUPPORTED, "dynamic, interpreter, and TLS segments are unsupported")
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
        memory_end = p_vaddr + p_memsz
        if (
            p_vaddr < ELF64_USER_MIN_ADDRESS
            or p_vaddr >= ELF64_USER_ADDRESS_LIMIT
            or memory_end <= p_vaddr
            or memory_end > ELF64_USER_ADDRESS_LIMIT
        ):
            raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD memory range is not a user range")
        if p_align > 1:
            if p_align & (p_align - 1):
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD alignment is not a power of two")
            if (p_offset & (p_align - 1)) != (p_vaddr & (p_align - 1)):
                raise ElfPlanError(ELF64_STATUS_INVALID, "PT_LOAD offset and VA are incongruent")
        for prior in segments:
            prior_end = prior.virtual_address + prior.memory_size
            if p_vaddr < prior_end and prior.virtual_address < memory_end:
                raise ElfPlanError(ELF64_STATUS_INVALID, "overlapping PT_LOAD memory ranges")
        if (p_flags & ELF64_PF_X) and p_vaddr <= e_entry < memory_end:
            entry_is_executable = True
        segments.append(LoadSegment(p_offset, p_vaddr, p_filesz, p_memsz, p_flags, p_align))

    if not segments:
        raise ElfPlanError(ELF64_STATUS_INVALID, "no PT_LOAD segments")
    if not entry_is_executable:
        raise ElfPlanError(ELF64_STATUS_INVALID, "entry point is not in an executable PT_LOAD segment")
    return LoadPlan(len(data), e_entry, tuple(segments))
