#!/usr/bin/env python3
"""Regression tests for NASM-to-linker manifest validation."""
from pathlib import Path
import tempfile
import unittest

from check_build_manifest import audit_build_manifest


VALID_BUILD = r'''#!/usr/bin/env bash
nasm -f win64 -I "$ROOT/boot/uefi/" "$ROOT/boot/uefi/bootloader.asm" -o "$BUILD/obj/bootloader.obj"
rustc --crate-type=lib --emit=obj "$ROOT/boot/ap_trampoline.rs" -o "$BUILD/obj/ap-trampoline.o"
ld.lld --oformat=binary -Ttext=0 -e 0 -o "$BUILD/obj/ap-trampoline.bin" "$BUILD/obj/ap-trampoline.o"
TRAMPOLINE_BYTES="$(wc -c < "$BUILD/obj/ap-trampoline.bin")"
if (( TRAMPOLINE_BYTES != 4096 )); then exit 1; fi
cp "$BUILD/obj/ap-trampoline.bin" "$ESP/EFI/PROJECT/APTRAMP.BIN"
lld-link /subsystem:efi_application /out:"$ESP/EFI/BOOT/BOOTX64.EFI" "$BUILD/obj/bootloader.obj"
(cd "$ROOT/kernel/rust" && CARGO_TARGET_DIR="$BUILD/rust-target" cargo build --release --locked --target x86_64-unknown-none)
ld.lld -T "$ROOT/kernel/linker.ld" --oformat=binary -Map "$BUILD/kernel.map" -o "$ESP/EFI/PROJECT/KERNEL.BIN" "$BUILD/obj/kernel-rust.a"
ld.lld -T "$ROOT/kernel/linker.ld" --emit-relocs -Map "$BUILD/kernel-reloc.map" -o "$BUILD/kernel-reloc.elf" "$BUILD/obj/kernel-rust.a"
python3 "$ROOT/tools/check_relocations.py" "$BUILD/kernel-reloc.elf"
python3 "$ROOT/tools/verify_artifacts.py"
'''


class BuildManifestTests(unittest.TestCase):
    def make_root(self) -> Path:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / "boot/uefi").mkdir(parents=True)
        (root / "boot/ap_trampoline.rs").write_text("// AP trampoline fixture\n")
        (root / "kernel").mkdir()
        (root / "include").mkdir()
        (root / "tools").mkdir()
        (root / "kernel/rust").mkdir()
        for path in ("boot/uefi/bootloader.asm", "kernel/linker.ld",
                     "kernel/rust/Cargo.toml", "kernel/rust/rust-toolchain.toml"):
            (root / path).write_text("; fixture\n")
        return root

    def test_valid_manifest(self) -> None:
        root = self.make_root()
        self.assertEqual(audit_build_manifest(root, VALID_BUILD), [])

    def test_missing_source_is_reported(self) -> None:
        root = self.make_root()
        (root / "boot/uefi/bootloader.asm").unlink()
        errors = audit_build_manifest(root, VALID_BUILD)
        self.assertTrue(any("boot/uefi/bootloader.asm" in item for item in errors))

    def test_unlinked_assembled_object_is_reported(self) -> None:
        root = self.make_root()
        script = "\n".join(
            line.replace(' "$BUILD/obj/bootloader.obj"', "") if line.startswith("lld-link ") else line
            for line in VALID_BUILD.splitlines()
        )
        errors = audit_build_manifest(root, script)
        self.assertTrue(any("not linked" in item for item in errors))

    def test_kernel_links_must_include_the_rust_archive(self) -> None:
        root = self.make_root()
        script = VALID_BUILD.replace(
            '"$BUILD/obj/kernel-rust.a"\npython3',
            '\npython3',
        )
        self.assertNotEqual(script, VALID_BUILD)
        errors = audit_build_manifest(root, script)
        self.assertTrue(any("Rust kernel archive" in item for item in errors))

    def test_missing_rust_build_is_reported(self) -> None:
        root = self.make_root()
        script = "\n".join(line for line in VALID_BUILD.splitlines() if "cargo build" not in line)
        errors = audit_build_manifest(root, script)
        self.assertTrue(any("Rust kernel crate" in item for item in errors))
        (root / "kernel/rust/rust-toolchain.toml").unlink()
        errors = audit_build_manifest(root, VALID_BUILD)
        self.assertTrue(any("rust-toolchain.toml" in item for item in errors))

    def test_trampoline_must_be_linked_flat_at_zero(self) -> None:
        root = self.make_root()
        for old, new in (("-Ttext=0 ", ""), ("--oformat=binary -Ttext", "-Ttext")):
            errors = audit_build_manifest(root, VALID_BUILD.replace(old, new))
            self.assertTrue(any("flat image at address zero" in item for item in errors))

    def test_missing_trampoline_source_is_reported(self) -> None:
        root = self.make_root()
        (root / "boot/ap_trampoline.rs").unlink()
        self.assertTrue(any("ap_trampoline.rs is missing" in item for item in audit_build_manifest(root, VALID_BUILD)))

    def test_unfinished_shell_continuation_is_reported(self) -> None:
        root = self.make_root()
        errors = audit_build_manifest(root, VALID_BUILD + "\nnasm -f elf64 " + chr(92))
        self.assertTrue(any("continued tool command" in item for item in errors))

    def test_unproduced_linker_object_is_reported(self) -> None:
        root = self.make_root()
        script = VALID_BUILD.replace(
            '"$BUILD/obj/kernel-rust.a"\npython3 "$ROOT/tools/check_relocations.py"',
            '"$BUILD/obj/kernel-rust.a" "$BUILD/obj/missing.o"\npython3 "$ROOT/tools/check_relocations.py"',
        )
        errors = audit_build_manifest(root, script)
        self.assertTrue(any("not produced by NASM" in item for item in errors))

    def test_nested_literal_includes_are_resolved(self) -> None:
        root = self.make_root()
        (root / "boot/uefi/bootloader.asm").write_text('%include "bootinfo.inc"\n')
        (root / "boot/uefi/bootinfo.inc").write_text('%include "nested.inc"\n')
        (root / "boot/uefi/nested.inc").write_text("; nested fixture\n")
        self.assertEqual(audit_build_manifest(root, VALID_BUILD), [])

    def test_missing_nested_include_is_reported(self) -> None:
        root = self.make_root()
        (root / "boot/uefi/bootloader.asm").write_text('%include "bootinfo.inc"\n')
        (root / "boot/uefi/bootinfo.inc").write_text('%include "missing.inc"\n')
        errors = audit_build_manifest(root, VALID_BUILD)
        self.assertTrue(any("missing.inc" in item for item in errors))


if __name__ == "__main__":
    unittest.main(verbosity=2)
