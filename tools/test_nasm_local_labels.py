#!/usr/bin/env python3
"""Regression tests for the NASM local-label scope source audit."""
from check_nasm_local_labels import unresolved_local_branches


def test_forward_local_label_is_valid():
    source = """\
worker:
    jz .failure
    ret
.failure:
    xor eax, eax
    ret
"""
    assert unresolved_local_branches(source) == []


def test_local_label_cannot_cross_nonlocal_scope():
    source = """\
worker:
    jz .failure
other_worker:
    ret
.failure:
    ret
"""
    assert unresolved_local_branches(source) == [(2, "worker", ".failure")]


def test_macro_body_is_deferred_to_invocation_scope():
    source = """\
%macro CHECK_VALUE 0
    jz .macro_failure
%endmacro
worker:
    CHECK_VALUE
.macro_failure:
    ret
"""
    assert unresolved_local_branches(source) == []


def test_comment_does_not_create_reference():
    source = """\
worker:
    ret ; jmp .missing
"""
    assert unresolved_local_branches(source) == []


def main():
    tests = [value for name, value in globals().items() if name.startswith("test_") and callable(value)]
    for test in tests:
        test()
    print(f"NASM local-label scope tests: PASS ({len(tests)} tests)")


if __name__ == "__main__":
    main()
