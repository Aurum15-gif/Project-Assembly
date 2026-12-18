#!/usr/bin/env python3
"""Reference-vector checks for the AML PkgLength wire format.

This exercises a Python reference decoder, not the NASM implementation. The
NASM source is separately covered by source-contract checks and still needs an
assembler build plus execution-level tests before being trusted on hardware.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Decoded:
    total_length: int
    field_width: int
    content_offset: int
    package_end: int


def decode_pkg_length(data: bytes, start: int = 0) -> Decoded:
    if start < 0 or start >= len(data):
        raise ValueError("PkgLength pointer is outside enclosing AML range")
    lead = data[start]
    following = lead >> 6
    width = following + 1
    if len(data) - start < width:
        raise ValueError("truncated PkgLength encoding")

    if following == 0:
        total = lead & 0x3F
    else:
        if lead & 0x30:
            raise ValueError("reserved PkgLength lead bits are nonzero")
        total = lead & 0x0F
        for index in range(following):
            total |= data[start + 1 + index] << (4 + 8 * index)

    if total < width:
        raise ValueError("PkgLength is shorter than its own encoding")
    end = start + total
    if end > len(data):
        raise ValueError("package exceeds enclosing AML range")
    return Decoded(total, width, start + width, end)


def encode_pkg_length(total: int) -> bytes:
    if not 1 <= total <= 0x0FFFFFFF:
        raise ValueError("outside AML 28-bit PkgLength domain")
    if total <= 0x3F:
        return bytes([total])
    if total <= 0x0FFF:
        return bytes([0x40 | (total & 0x0F), (total >> 4) & 0xFF])
    if total <= 0x0FFFFF:
        return bytes([0x80 | (total & 0x0F), (total >> 4) & 0xFF,
                      (total >> 12) & 0xFF])
    return bytes([0xC0 | (total & 0x0F), (total >> 4) & 0xFF,
                  (total >> 12) & 0xFF, (total >> 20) & 0xFF])


def expect_reject(data: bytes, start: int = 0) -> None:
    try:
        decode_pkg_length(data, start)
    except ValueError:
        return
    raise AssertionError(f"malformed PkgLength accepted: {data.hex()} at {start}")


def main() -> None:
    vectors = (1, 2, 0x3F, 0x40, 0x41, 0x0FFF, 0x1000,
               0x12345, 0x0FFFFF, 0x100000, 0x1234567, 0x0FFFFFFF)
    for total in vectors:
        encoded = encode_pkg_length(total)
        fixture = encoded + bytes(total - len(encoded))
        decoded = decode_pkg_length(fixture)
        assert decoded.total_length == total
        assert decoded.field_width == len(encoded)
        assert decoded.content_offset == len(encoded)
        assert decoded.package_end == total

    # A non-zero start offset must still be bounded by the caller's range.
    prefix = b"prefix!"
    encoded = encode_pkg_length(64)
    fixture = prefix + encoded + bytes(64 - len(encoded)) + b"outside"
    decoded = decode_pkg_length(fixture, len(prefix))
    assert decoded.package_end == len(prefix) + 64

    expect_reject(b"")
    expect_reject(b"\x40")                 # missing second encoding byte
    expect_reject(b"\x40\x00")             # length shorter than 2-byte field
    expect_reject(b"\x80\x00")             # truncated three-byte field
    expect_reject(b"\xC0\x00\x00")         # truncated four-byte field
    expect_reject(b"\x05abc")               # package range overruns input
    expect_reject(b"\x01", 1)               # pointer at exclusive end
    expect_reject(b"\x00")                  # zero-length package
    expect_reject(b"\x70\x01")              # reserved bits in two-byte form

    print(f"AML PkgLength reference vectors passed: {len(vectors)} valid, 9 invalid")
    print("Note: reference vectors do not execute the NASM decoder.")


if __name__ == "__main__":
    main()
