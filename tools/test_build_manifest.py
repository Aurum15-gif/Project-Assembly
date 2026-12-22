#!/usr/bin/env python3
"""Regression tests for the build.sh compile and link audit."""
from pathlib import Path
import tempfile
import unittest

from check_build_manifest import audit_build_manifest


VALID_BUILD = r'''#!/usr/bin/env bash
rustc --crate-type=bin --target=x86_64-unknown-uefi "$ROOT/boot/uefi/main.rs" -o "$BUILD/obj/BOOTX64.EFI"
cp "$BUILD/obj/BOOTX64.EFI" "$ESP/EFI/BOOT/BOOTX64.EFI"
rustc --crate-type=lib --emit=obj --target=x86_64-unknown-none "$ROOT/boot/ap_trampoline.rs" -o "$BUILD/obj/ap-trampoline.o"
ld.lld --oformat=binary -Ttext=0 -e 0 -o "$BUILD/obj/ap-trampoline.bin" "$BUILD/obj/ap-trampoline.o"
TRAMPOLINE_BYTES="$(wc -c < "$BUILD/obj/ap-trampoline.bin")"
if (( TRAMPOLINE_BYTES != 4096 )); then exit 1; fi
cp "$BUILD/obj/ap-trampoline.bin" "$ESP/EFI/PROJECT/APTRAMP.BIN"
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
        (root / "kernel").mkdir()
        (root / "tools").mkdir()
        (root / "kernel/rust").mkdir()
        for path in ("boot/uefi/main.rs", "boot/ap_trampoline.rs", "kernel/linker.ld",
                     "kernel/rust/Cargo.toml", "kernel/rust/rust-toolchain.toml"):
            (root / path).write_text("; fixture\n")
        return root

    def test_valid_manifest(self) -> None:
        root = self.make_root()
        self.assertEqual(audit_build_manifest(root, VALID_BUILD), [])

    def test_missing_source_is_reported(self) -> None:
        for source in ("boot/uefi/main.rs", "boot/ap_trampoline.rs"):
            root = self.make_root()
            (root / source).unlink()
            self.assertIn(f"{source} is missing", audit_build_manifest(root, VALID_BUILD))

    def test_each_program_must_be_compiled_once_for_its_target(self) -> None:
        root = self.make_root()
        lines = VALID_BUILD.splitlines()
        loader = next(line for line in lines if "main.rs" in line)
        for script in (
            VALID_BUILD.replace("x86_64-unknown-uefi", "x86_64-unknown-none"),
            VALID_BUILD.replace(loader + "\n", ""),
            VALID_BUILD + loader + "\n",
        ):
            errors = audit_build_manifest(root, script)
            self.assertTrue(any("must compile boot/uefi/main.rs exactly once" in item for item in errors))

    def test_loader_must_be_packaged(self) -> None:
        root = self.make_root()
        script = "\n".join(line for line in VALID_BUILD.splitlines() if "EFI/BOOT/" not in line)
        self.assertTrue(any("package the UEFI loader" in item for item in audit_build_manifest(root, script)))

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

    def test_unfinished_shell_continuation_is_reported(self) -> None:
        root = self.make_root()
        errors = audit_build_manifest(root, VALID_BUILD + "\nrustc --emit=obj " + chr(92))
        self.assertTrue(any("continued tool command" in item for item in errors))

    def test_unproduced_linker_object_is_reported(self) -> None:
        root = self.make_root()
        script = VALID_BUILD.replace(
            '"$BUILD/obj/kernel-rust.a"\npython3 "$ROOT/tools/check_relocations.py"',
            '"$BUILD/obj/kernel-rust.a" "$BUILD/obj/missing.o"\npython3 "$ROOT/tools/check_relocations.py"',
        )
        errors = audit_build_manifest(root, script)
        self.assertTrue(any("only the Rust kernel archive" in item for item in errors))


if __name__ == "__main__":
    unittest.main(verbosity=2)
