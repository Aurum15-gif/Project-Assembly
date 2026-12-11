#!/usr/bin/env python3
"""Reference tests for the fail-closed UEFI identity page-table resolver."""
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGING_ASM = (ROOT / "kernel/mm/paging.asm").read_text(encoding="utf-8")

PAGE_SIZE = 4096
MAX_MAP_BYTES = 0x0010_0000
MIN_DESCRIPTOR_SIZE = 40
MAX_DESCRIPTOR_SIZE = 4096

EFI_LOADER_CODE = 1
EFI_LOADER_DATA = 2
EFI_BOOT_SERVICES_CODE = 3
EFI_BOOT_SERVICES_DATA = 4
EFI_RUNTIME_SERVICES_CODE = 5
EFI_RUNTIME_SERVICES_DATA = 6
EFI_CONVENTIONAL_MEMORY = 7
EFI_ACPI_RECLAIM_MEMORY = 9
EFI_ACPI_MEMORY_NVS = 10

EFI_MEMORY_UC = 1 << 0
EFI_MEMORY_WC = 1 << 1
EFI_MEMORY_WT = 1 << 2
EFI_MEMORY_WB = 1 << 3
EFI_MEMORY_UCE = 1 << 4
EFI_MEMORY_NV = 1 << 11
EFI_MEMORY_RP = 1 << 9
EFI_MEMORY_SP = 1 << 14
EFI_MEMORY_CPU_CRYPTO = 1 << 15
EFI_MEMORY_HOT_PLUGGABLE = 1 << 16
EFI_MEMORY_WP = 1 << 8
EFI_MEMORY_XP = 1 << 10
EFI_MEMORY_RO = 1 << 13
EFI_MEMORY_MORE_RELIABLE = 1 << 12
EFI_MEMORY_ISA_VALID = 1 << 62

ERR_ALIGNMENT = 9
ERR_UNSUPPORTED = 4
ERR_OVERFLOW = 10
ERR_MAP = 11
ERR_MEMORY_TYPE = 12
ERR_CACHE = 13
ERR_READ_PROTECTED = 14
ERR_IDENTITY_RANGE = 15

SAFE_TYPES = {
    EFI_LOADER_CODE,
    EFI_LOADER_DATA,
    EFI_BOOT_SERVICES_CODE,
    EFI_BOOT_SERVICES_DATA,
    EFI_RUNTIME_SERVICES_CODE,
    EFI_RUNTIME_SERVICES_DATA,
    EFI_CONVENTIONAL_MEMORY,
    EFI_ACPI_RECLAIM_MEMORY,
    EFI_ACPI_MEMORY_NVS,
}


@dataclass(frozen=True)
class PagingContext:
    virtual_bits: int = 48
    levels: int = 4
    valid: bool = True


@dataclass(frozen=True)
class Descriptor:
    memory_type: int
    physical_start: int
    pages: int
    attributes: int = EFI_MEMORY_WB


class ResolverError(Exception):
    def __init__(self, code: int):
        super().__init__(f"UEFI identity resolver error {code}")
        self.code = code


def resolve_identity(
    physical_page: int,
    paging: PagingContext,
    descriptors: list[Descriptor],
    *,
    descriptor_size: int = MIN_DESCRIPTOR_SIZE,
    map_bytes: int | None = None,
    map_pointer: int = 0x8000,
    descriptor_version: int = 1,
) -> int:
    """Return the UEFI-guaranteed identity alias only for eligible RAM."""
    if physical_page <= 0 or physical_page & (PAGE_SIZE - 1):
        raise ResolverError(ERR_ALIGNMENT)
    if not paging.valid or paging.virtual_bits not in (48, 57):
        raise ResolverError(ERR_UNSUPPORTED)
    if paging.levels != (4 if paging.virtual_bits == 48 else 5):
        raise ResolverError(ERR_UNSUPPORTED)
    lower_limit = 1 << (paging.virtual_bits - 1)
    if physical_page >= lower_limit:
        raise ResolverError(ERR_IDENTITY_RANGE)
    page_end = physical_page + PAGE_SIZE
    if page_end > (1 << 64):
        raise ResolverError(ERR_OVERFLOW)
    if page_end > lower_limit:
        raise ResolverError(ERR_IDENTITY_RANGE)

    if descriptor_version != 1:
        raise ResolverError(ERR_MAP)
    if (
        map_pointer <= 0
        or map_pointer & 7
        or descriptor_size < MIN_DESCRIPTOR_SIZE
        or descriptor_size > MAX_DESCRIPTOR_SIZE
        or descriptor_size & 7
    ):
        raise ResolverError(ERR_MAP)
    if map_bytes is None:
        map_bytes = descriptor_size * len(descriptors)
    if map_bytes <= 0 or map_bytes > MAX_MAP_BYTES or map_bytes % descriptor_size:
        raise ResolverError(ERR_MAP)
    if map_pointer + map_bytes > (1 << 64):
        raise ResolverError(ERR_OVERFLOW)
    lower_limit = 1 << (paging.virtual_bits - 1)
    if map_pointer >= lower_limit or map_pointer + map_bytes > lower_limit:
        raise ResolverError(ERR_MAP)
    if map_bytes // descriptor_size != len(descriptors):
        raise ResolverError(ERR_MAP)

    for desc in descriptors:
        if desc.memory_type not in SAFE_TYPES:
            continue
        # UEFI cacheability fields are capabilities and may be ORed together.
        if not (desc.attributes & EFI_MEMORY_WB):
            continue
        if desc.attributes & EFI_MEMORY_RP:
            continue
        if desc.attributes & (EFI_MEMORY_NV | EFI_MEMORY_SP |
                              EFI_MEMORY_CPU_CRYPTO | EFI_MEMORY_HOT_PLUGGABLE |
                              EFI_MEMORY_ISA_VALID):
            continue
        if desc.physical_start < 0 or desc.physical_start & (PAGE_SIZE - 1):
            continue
        if desc.pages <= 0 or desc.pages >= (1 << 52):
            continue
        length = desc.pages * PAGE_SIZE
        descriptor_end = desc.physical_start + length
        if descriptor_end > (1 << 64):
            continue
        if physical_page >= desc.physical_start and page_end <= descriptor_end:
            return physical_page
    raise ResolverError(ERR_MEMORY_TYPE)


def expect_error(code: int, *args, **kwargs) -> None:
    try:
        resolve_identity(*args, **kwargs)
    except ResolverError as exc:
        assert exc.code == code, (exc.code, code)
    else:
        raise AssertionError(f"expected resolver error {code}")


def run() -> None:
    page = 0x0020_0000
    paging4 = PagingContext()
    paging5 = PagingContext(virtual_bits=57, levels=5)

    # UEFI loader/boot-service/runtime/conventional and ACPI RAM types can be
    # identity-resolved when marked WB and not read-protected.
    for memory_type in sorted(SAFE_TYPES):
        desc = Descriptor(memory_type, page, 1)
        assert resolve_identity(page, paging4, [desc]) == page

    # The five-level lower canonical range safely admits the tested address.
    high_page = 1 << 48
    assert resolve_identity(
        high_page, paging5, [Descriptor(EFI_BOOT_SERVICES_DATA, high_page, 1)]
    ) == high_page

    # Reserved, unusable, MMIO, persistent, unaccepted, and unknown types fail.
    for memory_type in (0, 8, 11, 12, 13, 14, 15, 99):
        expect_error(
            ERR_MEMORY_TYPE,
            page,
            paging4,
            [Descriptor(memory_type, page, 1)],
        )

    # WB must be supported; other cacheability capabilities may coexist.
    for attributes in (0, EFI_MEMORY_UC, EFI_MEMORY_WC, EFI_MEMORY_WT, EFI_MEMORY_UCE):
        expect_error(
            ERR_MEMORY_TYPE,
            page,
            paging4,
            [Descriptor(EFI_BOOT_SERVICES_DATA, page, 1, attributes)],
        )
    for attributes in (
        EFI_MEMORY_WB | EFI_MEMORY_UC,
        EFI_MEMORY_WB | EFI_MEMORY_WC | EFI_MEMORY_WT,
        EFI_MEMORY_WB | EFI_MEMORY_UC | EFI_MEMORY_WC | EFI_MEMORY_WT | EFI_MEMORY_UCE,
    ):
        assert resolve_identity(
            page, paging4,
            [Descriptor(EFI_BOOT_SERVICES_DATA, page, 1, attributes)],
        ) == page

    assert "test rax, EFI_MEMORY_WB" in PAGING_ASM
    assert "cmp edx, EFI_MEMORY_WB" not in PAGING_ASM

    # Read-only, execute-protected, and write-protected capabilities do not
    # prevent this resolver from reading page-table bytes.
    for capability in (EFI_MEMORY_WP, EFI_MEMORY_XP, EFI_MEMORY_RO,
                       EFI_MEMORY_MORE_RELIABLE):
        assert resolve_identity(
            page, paging4,
            [Descriptor(EFI_BOOT_SERVICES_DATA, page, 1, EFI_MEMORY_WB | capability)],
        ) == page

    # Read-protected descriptors are not valid page-table sources.
    expect_error(
        ERR_MEMORY_TYPE,
        page,
        paging4,
        [Descriptor(EFI_BOOT_SERVICES_DATA, page, 1, EFI_MEMORY_WB | EFI_MEMORY_RP)],
    )
    for unsupported_attribute in (EFI_MEMORY_NV, EFI_MEMORY_SP,
                                  EFI_MEMORY_CPU_CRYPTO, EFI_MEMORY_HOT_PLUGGABLE,
                                  EFI_MEMORY_ISA_VALID):
        expect_error(
            ERR_MEMORY_TYPE,
            page,
            paging4,
            [Descriptor(EFI_BOOT_SERVICES_DATA, page, 1,
                        EFI_MEMORY_WB | unsupported_attribute)],
        )

    # A full 4 KiB page must be contained in one descriptor, not span two.
    expect_error(
        ERR_MEMORY_TYPE,
        page,
        paging4,
        [Descriptor(EFI_BOOT_SERVICES_DATA, page, 0)],
    )
    expect_error(
        ERR_MEMORY_TYPE,
        page,
        paging4,
        [Descriptor(EFI_BOOT_SERVICES_DATA, page + PAGE_SIZE, 1)],
    )

    expect_error(ERR_ALIGNMENT, page + 1, paging4, [Descriptor(4, page, 1)])
    expect_error(ERR_ALIGNMENT, 0, paging4, [Descriptor(4, page, 1)])
    expect_error(ERR_IDENTITY_RANGE, 1 << 47, paging4, [Descriptor(4, 1 << 47, 1)])
    boundary_page = (1 << 47) - PAGE_SIZE
    assert resolve_identity(
        boundary_page, paging4, [Descriptor(4, boundary_page, 1)]
    ) == boundary_page  # Last byte remains in the lower canonical half.
    expect_error(ERR_UNSUPPORTED, page, PagingContext(valid=False), [Descriptor(4, page, 1)])
    expect_error(ERR_UNSUPPORTED, page, PagingContext(levels=5), [Descriptor(4, page, 1)])

    # Malformed descriptor metadata, non-integral map sizes, and pointer wrap.
    for size in (0, 39, 41, 4104):
        expect_error(ERR_MAP, page, paging4, [Descriptor(4, page, 1)], descriptor_size=size)
    expect_error(ERR_MAP, page, paging4, [Descriptor(4, page, 1)], map_bytes=41)
    expect_error(ERR_MAP, page, paging4, [Descriptor(4, page, 1)], map_pointer=0x8001)
    expect_error(ERR_MAP, page, paging4, [Descriptor(4, page, 1)], map_pointer=1 << 47)
    expect_error(ERR_MAP, page, paging4, [Descriptor(4, page, 1)],
                 map_pointer=(1 << 47) - 8, map_bytes=40)
    expect_error(ERR_MAP, page, paging4, [Descriptor(4, page, 1)], descriptor_version=0)
    expect_error(ERR_MAP, page, paging4, [Descriptor(4, page, 1)], descriptor_version=2)
    expect_error(
        ERR_OVERFLOW,
        page,
        paging4,
        [Descriptor(4, page, 1)],
        map_pointer=(1 << 64) - 8,
        map_bytes=40,
    )

    # Invalid descriptor alignment and end overflow are ignored, never resolved.
    expect_error(
        ERR_MEMORY_TYPE,
        page,
        paging4,
        [Descriptor(EFI_BOOT_SERVICES_DATA, page + 1, 2)],
    )
    expect_error(
        ERR_IDENTITY_RANGE,
        0xFFFF_FFFF_FFFF_F000,
        PagingContext(virtual_bits=57, levels=5),
        [Descriptor(EFI_BOOT_SERVICES_DATA, 0xFFFF_FFFF_FFFF_F000, 1)],
    )

    print(
        "UEFI paging resolver reference tests passed: identity-map contract, "
        "RAM types, WB/protection capability filters, descriptor version, page containment, canonical range, "
        "descriptor bounds, malformed maps, and overflow guards."
    )


if __name__ == "__main__":
    run()
