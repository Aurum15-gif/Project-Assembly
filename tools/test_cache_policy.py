#!/usr/bin/env python3
"""Reference tests for read-only PAT/MTRR cache-policy validation.

These vectors model the policy contract. They do not execute RDMSR or the
NASM implementation and do not change platform cache state.
"""

from dataclasses import dataclass
from pathlib import Path

PAGE = 4096
U64_MAX = (1 << 64) - 1
TYPE_UC, TYPE_WC, TYPE_WT, TYPE_WP, TYPE_WB, TYPE_UC_MINUS = 0, 1, 4, 5, 6, 7
PAT_TYPES = {TYPE_UC, TYPE_WC, TYPE_WT, TYPE_WP, TYPE_WB, TYPE_UC_MINUS}
MTRR_TYPES = {TYPE_UC, TYPE_WC, TYPE_WT, TYPE_WP, TYPE_WB}

ERR_INPUT = 1
ERR_LEDGER = 10
ERR_NOT_WB = 9
ERR_OVERFLOW = 5


class CachePolicyError(Exception):
    def __init__(self, code):
        super().__init__(f"cache policy error {code}")
        self.code = code


@dataclass(frozen=True)
class VariableMtrr:
    base: int
    end: int
    memory_type: int
    valid: bool = True


@dataclass(frozen=True)
class CachePolicy:
    pat: tuple[int, ...]
    pat_current: tuple[int, ...] | None = None
    default_type: int = TYPE_WB
    mtrr_enabled: bool = True
    fixed_enabled: bool = False
    fixed_types: tuple[int, ...] = ()  # 88 bytes in architectural order
    variable: tuple[VariableMtrr, ...] = ()
    wc_supported: bool = True
    physical_bits: int = 46
    cr0: int = 1 << 31  # captured CR0: paging on; CD and NW clear
    cr0_current: int | None = None


def _valid_pat_type(memory_type: int) -> bool:
    return memory_type in PAT_TYPES


def _valid_mtrr_type(memory_type: int, wc_supported: bool) -> bool:
    return memory_type in MTRR_TYPES and (memory_type != TYPE_WC or wc_supported)


def normalize_variable_mtrr(base_raw: int, mask_raw: int, physical_bits: int,
                            wc_supported: bool) -> VariableMtrr | None:
    if physical_bits < 32 or physical_bits > 52 or base_raw < 0 or mask_raw < 0:
        raise CachePolicyError(ERR_LEDGER)
    physical_mask = ((1 << physical_bits) - 1) & ~(PAGE - 1)
    if not (mask_raw & (1 << 11)):
        return None
    if base_raw & ~(physical_mask | 0xFF):
        raise CachePolicyError(ERR_LEDGER)
    if mask_raw & ~(physical_mask | (1 << 11)):
        raise CachePolicyError(ERR_LEDGER)
    memory_type = base_raw & 0xFF
    if not _valid_mtrr_type(memory_type, wc_supported):
        raise CachePolicyError(ERR_LEDGER)
    mask_address = mask_raw & physical_mask
    size = ((~mask_address) & physical_mask) + PAGE
    if size <= 0 or size & (size - 1):
        raise CachePolicyError(ERR_LEDGER)
    expected_mask = physical_mask & ~(size - 1)
    if mask_address != expected_mask:
        raise CachePolicyError(ERR_LEDGER)
    base = base_raw & physical_mask
    if base & (size - 1):
        raise CachePolicyError(ERR_LEDGER)
    end = base + size
    if end > 1 << physical_bits or end > U64_MAX:
        raise CachePolicyError(ERR_OVERFLOW)
    return VariableMtrr(base, end, memory_type)


def _fixed_type(policy: CachePolicy, address: int) -> tuple[int, int]:
    """Return fixed type and next segment boundary."""
    if address < 0x80000:
        slot = address >> 16
        boundary = (slot + 1) << 16
    elif address < 0xA0000:
        slot = 8 + ((address - 0x80000) >> 14)
        boundary = 0x80000 + (((address - 0x80000) >> 14) + 1) * 0x4000
    elif address < 0xC0000:
        slot = 16 + ((address - 0xA0000) >> 14)
        boundary = 0xA0000 + (((address - 0xA0000) >> 14) + 1) * 0x4000
    else:
        slot = 24 + ((address - 0xC0000) >> 12)
        boundary = (address & ~(PAGE - 1)) + PAGE
    assert len(policy.fixed_types) == 88
    return policy.fixed_types[slot], boundary


def _combine_mtrr_types(types: list[int]) -> int:
    if not types:
        raise AssertionError("combine requires at least one matching MTRR")
    current = types[0]
    for other in types[1:]:
        if current == other:
            continue
        if current == TYPE_UC or other == TYPE_UC:
            current = TYPE_UC
        elif {current, other} == {TYPE_WB, TYPE_WT}:
            current = TYPE_WT
        else:
            raise CachePolicyError(ERR_LEDGER)  # architecturally undefined overlap
    return current


def _type_at_segment(policy: CachePolicy, address: int) -> tuple[int, int]:
    if policy.fixed_enabled and address < 0x100000:
        return _fixed_type(policy, address)
    matches: list[int] = []
    next_boundary = U64_MAX
    for item in policy.variable:
        if not item.valid:
            continue
        if item.base <= address < item.end:
            matches.append(item.memory_type)
            next_boundary = min(next_boundary, item.end)
        elif address < item.base:
            next_boundary = min(next_boundary, item.base)
    effective = _combine_mtrr_types(matches) if matches else policy.default_type
    return effective, next_boundary


def validate_policy(policy: CachePolicy) -> None:
    if not policy.mtrr_enabled or policy.physical_bits < 32 or policy.physical_bits > 52:
        raise CachePolicyError(ERR_LEDGER)
    current_cr0 = policy.cr0 if policy.cr0_current is None else policy.cr0_current
    cache_mode_mask = (1 << 31) | (1 << 30) | (1 << 29)  # PG, NW, CD
    if ((policy.cr0 ^ current_cr0) & cache_mode_mask
            or not (current_cr0 & (1 << 31))
            or (current_cr0 & ((1 << 29) | (1 << 30)))):
        raise CachePolicyError(ERR_LEDGER)
    if len(policy.pat) != 8 or any(not _valid_pat_type(t) for t in policy.pat):
        raise CachePolicyError(ERR_LEDGER)
    if policy.pat_current is not None and policy.pat_current != policy.pat:
        raise CachePolicyError(ERR_LEDGER)
    if policy.pat[0] != TYPE_WB:
        raise CachePolicyError(ERR_NOT_WB)
    if not _valid_mtrr_type(policy.default_type, policy.wc_supported):
        raise CachePolicyError(ERR_LEDGER)
    if policy.fixed_enabled:
        if len(policy.fixed_types) != 88 or any(not _valid_mtrr_type(t, policy.wc_supported) for t in policy.fixed_types):
            raise CachePolicyError(ERR_LEDGER)
    elif policy.fixed_types and len(policy.fixed_types) != 88:
        raise CachePolicyError(ERR_LEDGER)
    physical_limit = 1 << policy.physical_bits
    for item in policy.variable:
        if not item.valid:
            continue
        if (item.base < 0 or item.end <= item.base or item.base % PAGE or item.end > physical_limit
                or not _valid_mtrr_type(item.memory_type, policy.wc_supported)):
            raise CachePolicyError(ERR_LEDGER)
        size = item.end - item.base
        if size & (size - 1) or item.base & (size - 1):
            raise CachePolicyError(ERR_LEDGER)


def range_is_wb(policy: CachePolicy, base: int, length: int) -> None:
    _range_has_mtrr_type(policy, base, length, TYPE_WB)


def range_is_mtrr_uc(policy: CachePolicy, base: int, length: int) -> None:
    """Every byte must have effective MTRR type UC, which forces UC for any PAT type.

    Mirrors cache_policy_range_is_mtrr_uc, which shares the WB checker's
    validation and reports a mismatch with the same NOT_WB error code.
    """
    _range_has_mtrr_type(policy, base, length, TYPE_UC)


def _range_has_mtrr_type(policy: CachePolicy, base: int, length: int, wanted: int) -> None:
    validate_policy(policy)
    if base < 0 or length <= 0 or base % PAGE or length % PAGE:
        raise CachePolicyError(ERR_INPUT)
    if base > U64_MAX - length:
        raise CachePolicyError(ERR_OVERFLOW)
    end = base + length
    if end > 1 << policy.physical_bits:
        raise CachePolicyError(ERR_OVERFLOW)
    cursor = base
    while cursor < end:
        memory_type, boundary = _type_at_segment(policy, cursor)
        if memory_type != wanted:
            raise CachePolicyError(ERR_NOT_WB)
        if boundary <= cursor:
            boundary = end
        cursor = min(boundary, end)


def verify_direct_map(policy: CachePolicy, ranges: list[tuple[int, int]]) -> bool:
    validate_policy(policy)
    for base, length in ranges:
        range_is_wb(policy, base, length)
    return True


def expect_error(code, fn, *args):
    try:
        fn(*args)
    except CachePolicyError as exc:
        assert exc.code == code, (exc.code, code)
    else:
        raise AssertionError(f"expected cache-policy error {code}")


def base_policy(**kwargs) -> CachePolicy:
    pat = kwargs.pop("pat", (TYPE_WB, TYPE_WT, TYPE_UC_MINUS, TYPE_UC,
                              TYPE_WB, TYPE_WT, TYPE_UC_MINUS, TYPE_UC))
    return CachePolicy(pat=pat, **kwargs)


def main() -> None:
    wb = base_policy()
    range_is_wb(wb, 0x100000, 0x100000)

    # Variable MTRRs segment the interval; an all-WB region succeeds.
    policy = base_policy(variable=(VariableMtrr(0x200000, 0x400000, TYPE_WB),))
    range_is_wb(policy, 0x200000, 0x200000)
    # Default UC can be overridden by a matching WB variable MTRR.
    policy = base_policy(default_type=TYPE_UC,
                         variable=(VariableMtrr(0x200000, 0x400000, TYPE_WB),))
    range_is_wb(policy, 0x200000, 0x200000)
    # A request crossing a WB -> UC boundary is rejected.
    policy = base_policy(default_type=TYPE_UC,
                         variable=(VariableMtrr(0x200000, 0x300000, TYPE_WB),))
    expect_error(ERR_NOT_WB, range_is_wb, policy, 0x200000, 0x200000)
    # MTRR-UC proof: a UC variable range over WB default is UC (xAPIC page),
    # a WB range is not, and a request crossing UC -> WB is rejected.
    policy = base_policy(variable=(VariableMtrr(0xFEE00000, 0xFEE01000, TYPE_UC),))
    range_is_mtrr_uc(policy, 0xFEE00000, PAGE)
    expect_error(ERR_NOT_WB, range_is_mtrr_uc, policy, 0x100000, PAGE)
    expect_error(ERR_NOT_WB, range_is_mtrr_uc, policy, 0xFEE00000, 2 * PAGE)
    range_is_mtrr_uc(base_policy(default_type=TYPE_UC), 0xE0000000, 0x200000)
    source = (Path(__file__).resolve().parents[1] / "kernel/mm/cache_policy.asm").read_text(encoding="utf-8")
    assert "GLOBAL cache_policy_range_is_mtrr_uc" in source
    assert "mov ebp, CACHE_TYPE_UC" in source and "mov ebp, CACHE_TYPE_WB" in source
    assert "cmp eax, ebp" in source

    # Non-WB variable type and default types are not eligible.
    expect_error(ERR_NOT_WB, range_is_wb,
                 base_policy(variable=(VariableMtrr(0x200000, 0x300000, TYPE_WT),)),
                 0x200000, 0x1000)
    expect_error(ERR_NOT_WB, range_is_wb, base_policy(default_type=TYPE_WP), 0x800000, 0x1000)

    # Fixed MTRRs override variable/default rules below 1 MiB.
    fixed = [TYPE_WB] * 88
    fixed[0] = TYPE_UC
    policy = base_policy(fixed_enabled=True, fixed_types=tuple(fixed),
                         variable=(VariableMtrr(0, 0x100000, TYPE_WB),))
    expect_error(ERR_NOT_WB, range_is_wb, policy, 0, 0x1000)
    range_is_wb(policy, 0x10000, 0x1000)
    fixed = [TYPE_WB] * 88
    fixed[24 + 5] = TYPE_UC
    policy = base_policy(fixed_enabled=True, fixed_types=tuple(fixed))
    expect_error(ERR_NOT_WB, range_is_wb, policy, 0xC5000, 0x1000)

    # Distinct fixed slots: a selected UC byte must not alias any other byte.
    fixed_bounds = ([(i * 0x10000, (i + 1) * 0x10000) for i in range(8)]
                    + [(0x80000 + i * 0x4000, 0x80000 + (i + 1) * 0x4000) for i in range(16)]
                    + [(0xC0000 + i * PAGE, 0xC0000 + (i + 1) * PAGE) for i in range(64)])
    for slot, (lo, hi) in enumerate(fixed_bounds):
        fixed = [TYPE_WB] * 88
        fixed[slot] = TYPE_UC
        policy = base_policy(fixed_enabled=True, fixed_types=tuple(fixed))
        assert _fixed_type(policy, lo) == (TYPE_UC, hi)
        assert _fixed_type(policy, hi - 1) == (TYPE_UC, hi)
        expect_error(ERR_NOT_WB, range_is_wb, policy, lo, PAGE)
        if slot + 1 < len(fixed_bounds):
            range_is_wb(policy, hi, PAGE)

    # Defined MTRR overlap rules: identical types and UC dominance; WB+WT=>WT.
    policy = base_policy(variable=(VariableMtrr(0x400000, 0x800000, TYPE_WB),
                                   VariableMtrr(0x600000, 0x800000, TYPE_WB)))
    range_is_wb(policy, 0x600000, 0x1000)
    policy = base_policy(variable=(VariableMtrr(0x400000, 0x800000, TYPE_WB),
                                   VariableMtrr(0x600000, 0x800000, TYPE_UC)))
    expect_error(ERR_NOT_WB, range_is_wb, policy, 0x600000, 0x1000)
    policy = base_policy(variable=(VariableMtrr(0x400000, 0x800000, TYPE_WB),
                                   VariableMtrr(0x600000, 0x800000, TYPE_WT)))
    expect_error(ERR_NOT_WB, range_is_wb, policy, 0x600000, 0x1000)
    policy = base_policy(variable=(VariableMtrr(0x400000, 0x800000, TYPE_WB),
                                   VariableMtrr(0x600000, 0x800000, TYPE_WP)))
    expect_error(ERR_LEDGER, range_is_wb, policy, 0x600000, 0x1000)
    policy = base_policy(variable=(VariableMtrr(0x400000, 0x800000, TYPE_WB),
                                   VariableMtrr(0x600000, 0x800000, TYPE_UC_MINUS)))
    expect_error(ERR_LEDGER, range_is_wb, policy, 0x600000, 0x1000)

    # PAT and feature policy are conservative.
    bad_pat = (TYPE_UC, TYPE_WT, TYPE_UC_MINUS, TYPE_UC, TYPE_WB, TYPE_WT, TYPE_UC_MINUS, TYPE_UC)
    expect_error(ERR_NOT_WB, range_is_wb, base_policy(pat=bad_pat), 0x100000, PAGE)
    expect_error(ERR_LEDGER, range_is_wb,
                 base_policy(pat=(TYPE_WB, 2, TYPE_UC_MINUS, TYPE_UC, TYPE_WB, TYPE_WT, TYPE_UC_MINUS, TYPE_UC)),
                 0x100000, PAGE)
    expect_error(ERR_LEDGER, range_is_wb, base_policy(mtrr_enabled=False), 0x100000, PAGE)
    expect_error(ERR_LEDGER, range_is_wb, base_policy(wc_supported=False, variable=(VariableMtrr(0x100000, 0x200000, TYPE_WC),)), 0x100000, PAGE)
    expect_error(ERR_LEDGER, range_is_wb,
                 base_policy(wc_supported=False, default_type=TYPE_WC), 0x100000, PAGE)
    fixed_wc = [TYPE_WB] * 88
    fixed_wc[0] = TYPE_WC
    expect_error(ERR_LEDGER, range_is_wb,
                 base_policy(wc_supported=False, fixed_enabled=True, fixed_types=tuple(fixed_wc)),
                 0, PAGE)
    # PAT WC is legal even when MTRR WC is not supported; the unused PAT slot
    # must not be confused with an MTRR type/capability check.
    pat_wc_without_mtrr_wc = base_policy(wc_supported=False,
        pat=(TYPE_WB, TYPE_WC, TYPE_UC_MINUS, TYPE_UC, TYPE_WB, TYPE_WT, TYPE_UC_MINUS, TYPE_UC))
    range_is_wb(pat_wc_without_mtrr_wc, 0x100000, PAGE)
    # UC- (7) is legal in PAT, but reserved in every MTRR field.
    expect_error(ERR_LEDGER, range_is_wb,
                 base_policy(default_type=TYPE_UC_MINUS), 0x100000, PAGE)
    fixed_uc_minus = [TYPE_WB] * 88
    fixed_uc_minus[7] = TYPE_UC_MINUS
    expect_error(ERR_LEDGER, range_is_wb,
                 base_policy(fixed_enabled=True, fixed_types=tuple(fixed_uc_minus)), 0, PAGE)
    # A WB mapping commit rejects a PAT snapshot that no longer matches IA32_PAT.
    expect_error(ERR_LEDGER, range_is_wb,
                 base_policy(pat_current=(TYPE_UC, TYPE_WT, TYPE_UC_MINUS, TYPE_UC,
                                          TYPE_WB, TYPE_WT, TYPE_UC_MINUS, TYPE_UC)),
                 0x100000, PAGE)

    # WB proof requires normal caching: PG=1, CD=0, NW=0.
    expect_error(ERR_LEDGER, range_is_wb, base_policy(cr0=(1 << 31) | (1 << 29)), 0x100000, PAGE)
    expect_error(ERR_LEDGER, range_is_wb, base_policy(cr0=(1 << 31) | (1 << 30)), 0x100000, PAGE)
    expect_error(ERR_LEDGER, range_is_wb, base_policy(cr0=0), 0x100000, PAGE)
    expect_error(ERR_LEDGER, range_is_wb,
                 base_policy(cr0=(1 << 31), cr0_current=(1 << 31) | (1 << 29)),
                 0x100000, PAGE)

    # Hardware MTRR normalization validates V, mask contiguity and base alignment.
    phys_bits = 36
    phys_mask = ((1 << phys_bits) - 1) & ~(PAGE - 1)
    one_mb = 1 << 20
    mask_addr = phys_mask & ~(one_mb - 1)
    base_raw = 0x200000 | TYPE_WB
    mask_raw = mask_addr | (1 << 11)
    assert normalize_variable_mtrr(base_raw, mask_raw, phys_bits, True) == VariableMtrr(0x200000, 0x300000, TYPE_WB)
    assert normalize_variable_mtrr(base_raw, mask_addr, phys_bits, True) is None
    expect_error(ERR_LEDGER, normalize_variable_mtrr, 0x210000 | TYPE_WB, mask_raw, phys_bits, True)
    expect_error(ERR_LEDGER, normalize_variable_mtrr, base_raw, (phys_mask & ~(1 << 14)) | (1 << 11), phys_bits, True)
    expect_error(ERR_LEDGER, normalize_variable_mtrr, base_raw | (1 << 60), mask_raw, phys_bits, True)
    expect_error(ERR_LEDGER, normalize_variable_mtrr, base_raw, mask_raw | (1 << 60), phys_bits, True)

    # Direct-map plan eligibility is all-or-nothing across discontiguous extents.
    assert verify_direct_map(wb, [(0x100000, 0x2000), (0x400000, 0x4000)])
    expect_error(ERR_NOT_WB, verify_direct_map,
                 base_policy(variable=(VariableMtrr(0x400000, 0x401000, TYPE_UC),)),
                 [(0x100000, PAGE), (0x400000, PAGE)])
    expect_error(ERR_INPUT, range_is_wb, wb, 0x100001, PAGE)
    expect_error(ERR_OVERFLOW, range_is_wb, wb, U64_MAX - PAGE + 1, PAGE)
    expect_error(ERR_OVERFLOW, range_is_wb, base_policy(physical_bits=32), 0xFFFFF000, PAGE * 2)

    cache_source = (Path(__file__).resolve().parents[1] / "kernel/mm/cache_policy.asm").read_text(encoding="utf-8")
    assert "test eax, (1 << 31)" in cache_source
    assert "test edx, (1 << 31)" in cache_source
    assert "test rax, (1 << 31)" not in cache_source
    assert "test rdx, (1 << 31)" not in cache_source
    wb_source = cache_source[cache_source.index("cache_policy_range_is_wb:"):cache_source.index("; ---------------------------------------------------------------------------\n; Prove that a complete page-aligned physical interval")]
    assert "mov ecx, 0x277\n    rdmsr" in wb_source
    assert "cmp rax, [rbx + CACHE_POLICY_INFO.pat_msr]" in wb_source
    print("Cache-policy reference checks passed: PAT[0], live IA32_PAT revalidation, PAT legality, MTRR capture normalization, fixed/variable/default memory types, overlap rules, range segmentation, direct-map coverage, address-width and corruption guards.")
    print("Note: these are Python reference vectors. They do not execute RDMSR or the NASM cache-policy implementation.")


if __name__ == "__main__":
    main()
