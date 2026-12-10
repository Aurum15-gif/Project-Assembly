#!/usr/bin/env python3
"""Reference tests for bounded DSDT/SSDT namespace inventory aggregation.

These tests exercise the Python reference model, not the NASM implementation.
"""

from dataclasses import dataclass, field

from test_aml_namespace import walk_namespace_terms
from test_aml_walker import STATUS_COMPLETE, STATUS_LIMIT, STATUS_MALFORMED, STATUS_UNSUPPORTED

MAX_TABLES = 32
MAX_TABLE_LENGTH = 0x00100000
MAX_TOTAL_BYTES = 0x00400000

FLAG_DSDT_FOUND = 1 << 0
FLAG_SSDT_FOUND = 1 << 1
FLAG_TABLES_TRUNCATED = 1 << 2
FLAG_BYTE_BUDGET = 1 << 3
FLAG_PARTIAL = 1 << 4

COUNT_FIELDS = (
    "term_count", "scope_count", "method_count", "device_count",
    "processor_count", "power_resource_count", "thermal_zone_count",
    "alias_count", "name_count", "external_count", "nested_container_count",
)


@dataclass
class SystemSummary:
    flags: int = 0
    table_count: int = 0
    complete_count: int = 0
    unsupported_count: int = 0
    malformed_count: int = 0
    limit_count: int = 0
    total_bytes: int = 0
    max_depth: int = 0
    counts: dict[str, int] = field(default_factory=lambda: {key: 0 for key in COUNT_FIELDS})


def make_sdt(signature: bytes, aml: bytes, *, declared_length: int | None = None) -> bytes:
    assert len(signature) == 4
    length = 36 + len(aml) if declared_length is None else declared_length
    return signature + length.to_bytes(4, "little") + bytes(28) + aml


def inventory_tables(dsdt: bytes | None, ssdts: list[bytes], *, source_truncated: bool = False) -> SystemSummary:
    result = SystemSummary()
    if dsdt is not None:
        result.flags |= FLAG_DSDT_FOUND
    if ssdts:
        result.flags |= FLAG_SSDT_FOUND
    if source_truncated:
        result.flags |= FLAG_TABLES_TRUNCATED | FLAG_PARTIAL

    tables = []
    if dsdt is not None:
        tables.append((b"DSDT", dsdt))
    if len(ssdts) > MAX_TABLES:
        result.flags |= FLAG_TABLES_TRUNCATED | FLAG_PARTIAL
    tables.extend((b"SSDT", table) for table in ssdts[:MAX_TABLES])

    for expected_signature, table in tables:
        if len(table) < 36:
            result.table_count += 1
            result.malformed_count += 1
            result.flags |= FLAG_PARTIAL
            continue
        if table[:4] != expected_signature:
            result.table_count += 1
            result.malformed_count += 1
            result.flags |= FLAG_PARTIAL
            continue

        declared = int.from_bytes(table[4:8], "little")
        if declared < 36 or declared > MAX_TABLE_LENGTH or declared > len(table):
            result.table_count += 1
            result.malformed_count += 1
            result.flags |= FLAG_PARTIAL
            continue

        aml = table[36:declared]
        if result.total_bytes + len(aml) > MAX_TOTAL_BYTES:
            result.flags |= FLAG_BYTE_BUDGET | FLAG_TABLES_TRUNCATED | FLAG_PARTIAL
            break

        walk = walk_namespace_terms(aml)
        result.table_count += 1
        result.total_bytes += len(aml)
        if walk.status == STATUS_COMPLETE:
            result.complete_count += 1
        elif walk.status == STATUS_UNSUPPORTED:
            result.unsupported_count += 1
            result.flags |= FLAG_PARTIAL
        elif walk.status == STATUS_MALFORMED:
            result.malformed_count += 1
            result.flags |= FLAG_PARTIAL
        elif walk.status == STATUS_LIMIT:
            result.limit_count += 1
            result.flags |= FLAG_PARTIAL
        else:
            raise AssertionError(f"unexpected AML status {walk.status}")

        result.counts["term_count"] += walk.term_count
        for kind, count in walk.counts.items():
            target = "nested_container_count" if kind == "nested_container" else f"{kind}_count"
            result.counts[target] += count
        result.max_depth = max(result.max_depth, walk.max_depth)

    return result


def main() -> None:
    # Fully understood DSDT and SSDT terms aggregate into one summary.
    name = b"\x08VALU\x00"
    # Use the common AML package builder for the nested Scope/Device fixture.
    from test_aml_walker import aml_package
    nested = aml_package(b"\x10", b"_SB_" + aml_package(b"\x5B\x82", b"DEV0" + b"\x08DATA\x0a\x2a"))
    complete = inventory_tables(make_sdt(b"DSDT", name), [make_sdt(b"SSDT", nested)])
    assert complete.table_count == 2 and complete.complete_count == 2
    assert complete.counts["name_count"] == 2
    assert complete.counts["scope_count"] == 1 and complete.counts["device_count"] == 1
    assert complete.max_depth == 2 and not (complete.flags & FLAG_PARTIAL)

    # Unsupported AML in one table is contained; the next SSDT is still scanned.
    mixed = inventory_tables(make_sdt(b"DSDT", b"\xA3"), [make_sdt(b"SSDT", name)])
    assert mixed.unsupported_count == 1 and mixed.complete_count == 1
    assert mixed.counts["name_count"] == 1 and mixed.flags & FLAG_PARTIAL

    # A malformed table envelope is counted without preventing later tables.
    malformed = inventory_tables(make_sdt(b"DSDT", name), [make_sdt(b"DSDT", name), make_sdt(b"SSDT", name)])
    assert malformed.complete_count == 2 and malformed.malformed_count == 1
    assert malformed.table_count == 3 and malformed.counts["name_count"] == 2

    # Each individual table and the aggregate have independent byte limits.
    large_payload = b"\xA3" * (MAX_TABLE_LENGTH - 36)
    large = make_sdt(b"SSDT", large_payload)
    budget = inventory_tables(None, [large, large, large, large, large])
    assert budget.table_count == 4 and budget.unsupported_count == 4
    assert budget.total_bytes == 4 * (MAX_TABLE_LENGTH - 36)
    assert budget.flags & FLAG_BYTE_BUDGET
    assert budget.flags & FLAG_TABLES_TRUNCATED and budget.flags & FLAG_PARTIAL

    too_large = make_sdt(b"SSDT", b"\xA3" * MAX_TABLE_LENGTH)
    oversized = inventory_tables(None, [too_large])
    assert oversized.malformed_count == 1 and oversized.table_count == 1

    empty = make_sdt(b"SSDT", b"")
    capped = inventory_tables(None, [empty] * (MAX_TABLES + 2))
    assert capped.table_count == MAX_TABLES and capped.complete_count == MAX_TABLES
    assert capped.flags & FLAG_TABLES_TRUNCATED and capped.flags & FLAG_PARTIAL

    truncated_source = inventory_tables(None, [make_sdt(b"SSDT", name)], source_truncated=True)
    assert truncated_source.complete_count == 1
    assert truncated_source.flags & FLAG_TABLES_TRUNCATED
    assert truncated_source.flags & FLAG_PARTIAL

    print("AML system inventory reference checks passed: DSDT/SSDT aggregation, per-table failure isolation, 1 MiB table cap, 4 MiB aggregate cap, and 32-SSDT source cap.")
    print("Note: these tests exercise Python reference models, not the NASM implementation.")


if __name__ == "__main__":
    main()
