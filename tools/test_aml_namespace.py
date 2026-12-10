#!/usr/bin/env python3
"""Reference tests for the bounded AML namespace inventory walker.

These exercise a Python model of the accepted AML subset, not NASM execution.
The Assembly source contract is independently checked by check_source.py.
"""

from dataclasses import dataclass

from test_aml_walker import (
    MAX_TERMS,
    STATUS_COMPLETE,
    STATUS_LIMIT,
    STATUS_MALFORMED,
    STATUS_UNSUPPORTED,
    aml_package,
    decode_pkg_length,
    encode_pkg_length,
    parse_namestring,
)

MAX_DEPTH = 16


class WalkFailure(Exception):
    def __init__(self, status: int, cursor: int):
        super().__init__(f"AML walk stopped with status {status} at {cursor}")
        self.status = status
        self.cursor = cursor


class UnsupportedData(Exception):
    pass


@dataclass(frozen=True)
class NamespaceResult:
    status: int
    consumed: int
    counts: dict[str, int]
    term_count: int
    max_depth: int


def skip_scalar_data(data: bytes, cursor: int, end: int) -> int:
    if cursor >= end:
        raise ValueError("missing DataObject")
    opcode = data[cursor]
    widths = {0x00: 1, 0x01: 1, 0xFF: 1, 0x0A: 2,
              0x0B: 3, 0x0C: 5, 0x0E: 9}
    if opcode in widths:
        next_cursor = cursor + widths[opcode]
        if next_cursor > end:
            raise ValueError("truncated integer DataObject")
        return next_cursor
    if opcode == 0x0D:  # StringPrefix: NUL terminator is part of the object.
        terminator = data.find(b"\0", cursor + 1, end)
        if terminator < 0:
            raise ValueError("unterminated AML string")
        if any(value > 0x7F for value in data[cursor + 1:terminator]):
            raise ValueError("AML string contains a non-ASCII byte")
        return terminator + 1
    raise UnsupportedData("DataRefObject is outside the supported scalar subset")


def walk_namespace_terms(data: bytes) -> NamespaceResult:
    counts = {
        "scope": 0,
        "method": 0,
        "device": 0,
        "processor": 0,
        "power_resource": 0,
        "thermal_zone": 0,
        "alias": 0,
        "name": 0,
        "external": 0,
        "nested_container": 0,
    }
    state = {"terms": 0, "max_depth": 0}

    def walk_list(start: int, end: int, depth: int) -> None:
        cursor = start
        while cursor < end:
            if state["terms"] >= MAX_TERMS:
                raise WalkFailure(STATUS_LIMIT, cursor)
            opcode = data[cursor]

            if opcode in (0x10, 0x14):
                kind = "scope" if opcode == 0x10 else "method"
                opcode_width = 1
                fixed = 1 if kind == "method" else 0
            elif opcode == 0x5B:
                if end - cursor < 2:
                    raise WalkFailure(STATUS_MALFORMED, cursor)
                extended = data[cursor + 1]
                mapping = {
                    0x82: ("device", 0),
                    0x83: ("processor", 6),
                    0x84: ("power_resource", 3),
                    0x85: ("thermal_zone", 0),
                }
                if extended not in mapping:
                    raise WalkFailure(STATUS_UNSUPPORTED, cursor)
                kind, fixed = mapping[extended]
                opcode_width = 2
            elif opcode == 0x06:  # AliasOp
                try:
                    next_cursor = parse_namestring(data, cursor + 1, end)
                    next_cursor = parse_namestring(data, next_cursor, end)
                except ValueError:
                    raise WalkFailure(STATUS_MALFORMED, cursor) from None
                counts["alias"] += 1
                state["terms"] += 1
                cursor = next_cursor
                continue
            elif opcode == 0x08:  # NameOp with a scalar DataRefObject
                try:
                    value_start = parse_namestring(data, cursor + 1, end)
                    next_cursor = skip_scalar_data(data, value_start, end)
                except UnsupportedData:
                    raise WalkFailure(STATUS_UNSUPPORTED, cursor) from None
                except ValueError:
                    raise WalkFailure(STATUS_MALFORMED, cursor) from None
                counts["name"] += 1
                state["terms"] += 1
                cursor = next_cursor
                continue
            elif opcode == 0x15:  # ExternalOp
                try:
                    next_cursor = parse_namestring(data, cursor + 1, end)
                except ValueError:
                    raise WalkFailure(STATUS_MALFORMED, cursor) from None
                if end - next_cursor < 2:
                    raise WalkFailure(STATUS_MALFORMED, cursor)
                # ObjectType is raw ByteData; ArgumentCount is constrained 0..7.
                if data[next_cursor + 1] > 7:
                    raise WalkFailure(STATUS_MALFORMED, cursor)
                counts["external"] += 1
                state["terms"] += 1
                cursor = next_cursor + 2
                continue
            else:
                raise WalkFailure(STATUS_UNSUPPORTED, cursor)

            try:
                name_start, package_end = decode_pkg_length(
                    data, cursor + opcode_width, end
                )
                name_end = parse_namestring(data, name_start, package_end)
                body_start = name_end + fixed
                if body_start > package_end:
                    raise ValueError("fixed package header exceeds package")
            except ValueError:
                raise WalkFailure(STATUS_MALFORMED, cursor) from None

            counts[kind] += 1
            state["terms"] += 1
            if kind != "method":
                if body_start < package_end:
                    if depth >= MAX_DEPTH:
                        raise WalkFailure(STATUS_LIMIT, cursor)
                    counts["nested_container"] += 1
                    state["max_depth"] = max(state["max_depth"], depth + 1)
                    walk_list(body_start, package_end, depth + 1)
            cursor = package_end

    try:
        walk_list(0, len(data), 0)
        status, consumed = STATUS_COMPLETE, len(data)
    except WalkFailure as failure:
        status, consumed = failure.status, failure.cursor
    return NamespaceResult(status, consumed, counts, state["terms"], state["max_depth"])


def expect(data: bytes, status: int, label: str) -> NamespaceResult:
    result = walk_namespace_terms(data)
    assert result.status == status, (label, result)
    return result


def main() -> None:
    scalar_names = b"".join((
        b"\x08" + b"ZERO" + b"\x00",
        b"\x08" + b"ONE_" + b"\x01",
        b"\x08" + b"ONES" + b"\xFF",
        b"\x08" + b"BYTE" + b"\x0A\x7F",
        b"\x08" + b"WORD" + b"\x0B\x34\x12",
        b"\x08" + b"DWRD" + b"\x0C\x78\x56\x34\x12",
        b"\x08" + b"QWRD" + b"\x0E" + b"\x01\x02\x03\x04\x05\x06\x07\x08",
        b"\x08" + b"STR0" + b"\x0DHello\0",
    ))
    result = expect(scalar_names, STATUS_COMPLETE, "scalar Name declarations")
    assert result.counts["name"] == 8
    assert result.term_count == 8

    alias = b"\x06" + b"ALIA" + b"TARG"
    external = b"\x15" + b"MTHD" + bytes((0xF0, 3))
    nested = aml_package(
        b"\x5B\x82",
        b"DEV0" + alias + b"\x08HID0\x0DTEST0001\0" + external,
    )
    scope = aml_package(
        b"\x10",
        b"\\_SB_" + nested + b"\x08FLAG\x01",
    )
    result = expect(scope, STATUS_COMPLETE, "nested Scope and Device namespace")
    assert result.counts["scope"] == 1
    assert result.counts["device"] == 1
    assert result.counts["alias"] == 1
    assert result.counts["name"] == 2
    assert result.counts["external"] == 1
    assert result.counts["nested_container"] == 2
    assert result.max_depth == 2

    # Method bodies are opaque, so opcode-looking bytes inside are not parsed.
    method = aml_package(b"\x14", b"MTHD\x00\x08bad\x00\x5B\xFF")
    result = expect(method, STATUS_COMPLETE, "method body skip")
    assert result.counts["method"] == 1 and result.term_count == 1

    # Other namespace containers and their fixed headers are bounded as before.
    containers = b"".join((
        aml_package(b"\x5B\x83", b"CPU0\x01\x00\x00\x00\x00\x06"),
        aml_package(b"\x5B\x84", b"PWR0\x05\x34\x12"),
        aml_package(b"\x5B\x85", b"TZ00"),
    ))
    result = expect(containers, STATUS_COMPLETE, "processor power thermal")
    assert result.counts["processor"] == 1
    assert result.counts["power_resource"] == 1
    assert result.counts["thermal_zone"] == 1

    expect(b"\x06ABCD", STATUS_MALFORMED, "truncated AliasOp")
    expect(b"\x15ABCD\x08", STATUS_MALFORMED, "truncated ExternalOp")
    expect(b"\x15ABCD\x10\x08", STATUS_MALFORMED, "invalid External argument count")
    expect(b"\x08NAME\x0A", STATUS_MALFORMED, "truncated BytePrefix")
    expect(b"\x08NAME\x11\x00", STATUS_UNSUPPORTED, "complex Name initializer")
    expect(b"\x08NAME\x0Dunterminated", STATUS_MALFORMED, "unterminated string")
    expect(b"\x08NAME\x0Dbad\x80\0", STATUS_MALFORMED, "non-ASCII string byte")
    expect(b"\x08NAME\x00\x08BAD", STATUS_MALFORMED, "truncated next NameString")
    expect(b"\x08NAME\x00\x99", STATUS_UNSUPPORTED, "unknown top-level opcode")

    deep = b"\x08LEAF\x00"
    for index in range(MAX_DEPTH + 1):
        deep = aml_package(b"\x10", b"SCOP" + deep)
    expect(deep, STATUS_LIMIT, "namespace nesting depth cap")

    many = (b"\x06ALIA TARG".replace(b" ", b"")) * (MAX_TERMS + 1)
    result = expect(many, STATUS_LIMIT, "namespace term cap")
    assert result.term_count == MAX_TERMS

    print("AML namespace reference checks passed: nested containers, Alias/Name/External, scalar literals, opaque methods, malformed bounds, and depth/term caps.")
    print("Note: these tests exercise a Python reference model, not the NASM implementation.")


if __name__ == "__main__":
    main()
