#!/usr/bin/env python3
"""Reference tests for the intentionally narrow, non-executing AML term walker.

These tests exercise a Python model of the accepted AML subset. They do not
execute or assemble the NASM implementation; the source contract is checked
separately by tools/check_source.py.
"""

from dataclasses import dataclass

STATUS_COMPLETE = 1
STATUS_UNSUPPORTED = 2
STATUS_MALFORMED = 4
STATUS_LIMIT = 8
MAX_TERMS = 256


@dataclass(frozen=True)
class WalkResult:
    status: int
    consumed: int
    counts: dict[str, int]


def decode_pkg_length(data: bytes, start: int, end: int) -> tuple[int, int]:
    if start < 0 or start >= end or end > len(data):
        raise ValueError("PkgLength start is outside the enclosing range")
    lead = data[start]
    following = lead >> 6
    width = following + 1
    if end - start < width:
        raise ValueError("truncated PkgLength field")
    if following == 0:
        total = lead & 0x3F
    else:
        if lead & 0x30:
            raise ValueError("reserved PkgLength lead bits are nonzero")
        total = lead & 0x0F
        for index in range(following):
            total |= data[start + 1 + index] << (4 + 8 * index)
    if total < width:
        raise ValueError("PkgLength shorter than its encoding")
    package_end = start + total
    if package_end > end:
        raise ValueError("package exceeds enclosing range")
    return start + width, package_end


def encode_pkg_length(total: int) -> bytes:
    if not 1 <= total <= 0x0FFFFFFF:
        raise ValueError("PkgLength outside 28-bit range")
    if total <= 0x3F:
        return bytes([total])
    if total <= 0x0FFF:
        return bytes([0x40 | (total & 0x0F), (total >> 4) & 0xFF])
    if total <= 0x0FFFFF:
        return bytes([0x80 | (total & 0x0F), (total >> 4) & 0xFF,
                      (total >> 12) & 0xFF])
    return bytes([0xC0 | (total & 0x0F), (total >> 4) & 0xFF,
                  (total >> 12) & 0xFF, (total >> 20) & 0xFF])


def aml_package(opcode: bytes, body: bytes) -> bytes:
    for width in range(1, 5):
        encoded = encode_pkg_length(len(body) + width)
        if len(encoded) == width:
            return opcode + encoded + body
    raise ValueError("unable to encode AML package")


def parse_namestring(data: bytes, start: int, end: int) -> int:
    if start < 0 or start >= end or end > len(data):
        raise ValueError("NameString starts outside package")
    cursor = start
    if data[cursor] == 0x5C:  # RootChar
        cursor += 1
    elif data[cursor] == 0x5E:  # ParentPrefixChar (repeatable)
        while cursor < end and data[cursor] == 0x5E:
            cursor += 1

    if cursor >= end:
        raise ValueError("missing NameString body")
    lead = data[cursor]
    if lead == 0x00:  # NullName
        return cursor + 1
    if lead == 0x2E:  # DualNamePrefix
        count = 2
        cursor += 1
    elif lead == 0x2F:  # MultiNamePrefix
        cursor += 1
        if cursor >= end or data[cursor] == 0:
            raise ValueError("invalid MultiNamePrefix count")
        count = data[cursor]
        cursor += 1
    else:
        count = 1

    for _ in range(count):
        if end - cursor < 4:
            raise ValueError("truncated NameSeg")
        segment = data[cursor:cursor + 4]
        first = segment[0]
        if not (first == 0x5F or 0x41 <= first <= 0x5A):
            raise ValueError("invalid NameSeg lead character")
        for char in segment[1:]:
            if not (char == 0x5F or 0x30 <= char <= 0x39
                    or 0x41 <= char <= 0x5A):
                raise ValueError("invalid NameSeg character")
        cursor += 4
    return cursor


def walk_package_terms(data: bytes) -> WalkResult:
    counts = {
        "scope": 0,
        "method": 0,
        "device": 0,
        "processor": 0,
        "power_resource": 0,
        "thermal_zone": 0,
    }
    cursor = 0
    term_count = 0
    simple = {0x10: ("scope", 1), 0x14: ("method", 1)}
    extended = {
        0x82: ("device", 2, 0),
        0x83: ("processor", 2, 6),
        0x84: ("power_resource", 2, 3),
        0x85: ("thermal_zone", 2, 0),
    }
    while cursor < len(data):
        opcode = data[cursor]
        if opcode in simple:
            kind, opcode_width = simple[opcode]
        elif opcode == 0x5B:
            if len(data) - cursor < 2:
                return WalkResult(STATUS_MALFORMED, cursor, counts)
            extended_opcode = data[cursor + 1]
            if extended_opcode not in extended:
                return WalkResult(STATUS_UNSUPPORTED, cursor, counts)
            kind, opcode_width, fixed_header = extended[extended_opcode]
        else:
            return WalkResult(STATUS_UNSUPPORTED, cursor, counts)

        try:
            name_start, package_end = decode_pkg_length(data, cursor + opcode_width, len(data))
            name_end = parse_namestring(data, name_start, package_end)
            fixed = 1 if kind == "method" else (fixed_header if kind == "processor" or kind == "power_resource" else 0)
            if name_end + fixed > package_end:
                raise ValueError("fixed package header exceeds package end")
        except ValueError:
            return WalkResult(STATUS_MALFORMED, cursor, counts)

        if term_count >= MAX_TERMS:
            return WalkResult(STATUS_LIMIT, cursor, counts)
        term_count += 1
        counts[kind] += 1
        cursor = package_end

    return WalkResult(STATUS_COMPLETE, cursor, counts)


def expect_status(data: bytes, expected: int, label: str) -> WalkResult:
    result = walk_package_terms(data)
    assert result.status == expected, (label, result)
    return result


def main() -> None:
    valid = b"".join((
        aml_package(b"\x10", b"TEST"),
        aml_package(b"\x14", b"MTHD\x09"),
        aml_package(b"\x5B\x82", b"DEV0"),
        aml_package(b"\x5B\x83", b"CPU0\x01\x00\x00\x00\x00\x06"),
        aml_package(b"\x5B\x84", b"PWR0\x05\x34\x12"),
        aml_package(b"\x5B\x85", b"TZ00"),
    ))
    result = expect_status(valid, STATUS_COMPLETE, "all supported package forms")
    assert result.consumed == len(valid)
    assert result.counts == {
        "scope": 1, "method": 1, "device": 1,
        "processor": 1, "power_resource": 1, "thermal_zone": 1,
    }

    # Root, parent, dual-name and multi-name prefixes are accepted.
    named = b"".join((
        aml_package(b"\x10", b"\\_SB_"),
        aml_package(b"\x10", b"^^ABCD"),
        aml_package(b"\x10", b"\x2EABCDWXYZ"),
        aml_package(b"\x10", b"\x2F\x03ABCDWXYZTEST"),
    ))
    result = expect_status(named, STATUS_COMPLETE, "NameString prefixes")
    assert result.counts["scope"] == 4

    expect_status(b"", STATUS_COMPLETE, "empty term list")
    expect_status(b"\x08ABCD", STATUS_UNSUPPORTED, "unsupported top-level opcode")
    expect_status(b"\x5B", STATUS_MALFORMED, "truncated extended opcode")
    expect_status(b"\x10\x40", STATUS_MALFORMED, "truncated PkgLength")
    expect_status(b"\x10\x70\x01", STATUS_MALFORMED, "reserved PkgLength bits")
    expect_status(b"\x10\x06ABCD", STATUS_MALFORMED, "package range overrun")
    expect_status(aml_package(b"\x10", b"1BCD"), STATUS_MALFORMED, "invalid NameSeg")
    expect_status(aml_package(b"\x10", b"abcd"), STATUS_MALFORMED, "lowercase NameSeg lead")
    expect_status(aml_package(b"\x10", b"ABCd"), STATUS_MALFORMED, "lowercase NameSeg character")
    expect_status(aml_package(b"\x14", b"MTHD"), STATUS_MALFORMED, "missing MethodFlags")
    expect_status(aml_package(b"\x5B\x83", b"CPU0\x01\x00"), STATUS_MALFORMED,
                  "short Processor header")
    expect_status(aml_package(b"\x5B\x84", b"PWR0\x01"), STATUS_MALFORMED,
                  "short PowerResource header")
    expect_status(aml_package(b"\x10", b"\x2F\x00"), STATUS_MALFORMED,
                  "zero MultiNamePrefix count")

    many = b"".join(aml_package(b"\x10", b"TEST") for _ in range(MAX_TERMS + 1))
    result = expect_status(many, STATUS_LIMIT, "term-count cap")
    assert result.counts["scope"] == MAX_TERMS
    assert result.consumed < len(many)

    print("AML package-term walker reference checks passed: 6 package types, NameString variants, malformed bounds, unsupported stop, and 256-term cap.")
    print("Note: these tests exercise a Python reference model, not the NASM implementation.")


if __name__ == "__main__":
    main()
