#!/usr/bin/env python3
"""Exercise build-directory promotion with deterministic fake native tools.

These tests validate output preservation and rollback behavior only. They do
not assemble Project Assembly source or validate produced machine code.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class TransactionalBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="assembly-build-transaction-")
        self.addCleanup(self.temporary.cleanup)
        self.temp_root = Path(self.temporary.name)
        self.project = self.temp_root / "project"
        shutil.copytree(
            ROOT,
            self.project,
            ignore=shutil.ignore_patterns(
                ".git", "build", ".build.lock", ".build-staging.*", ".build-backup.*",
                "__pycache__", "*.pyc", ".debian-fixture",
                # Cargo output may be written concurrently by other check groups.
                "target",
            ),
        )
        self.fake_bin = self.temp_root / "fake-bin"
        self.fake_bin.mkdir()
        self.log_path = self.temp_root / "tool-args.log"
        self._install_fake_tools()

    def _write_tool(self, name: str, source: str) -> None:
        path = self.fake_bin / name
        path.write_text(source, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def _install_fake_tools(self) -> None:
        self._write_tool(
            "python3",
            "#!/bin/sh\n"
            "case \"${1##*/}\" in\n"
            "  check_relocations.py)\n"
            "    if [ \"${FAKE_RELOC_FAIL:-0}\" = 1 ]; then exit 43; fi\n"
            "    exit 0 ;;\n"
            "  verify_artifacts.py)\n"
            "    printf '%s\\n' \"$@\" >> \"$FAKE_TOOL_LOG\"\n"
            "    if [ \"${FAKE_VERIFY_FAIL:-0}\" = 1 ]; then exit 42; fi\n"
            "    exit 0 ;;\n"
            "esac\n"
            f"exec {sys.executable!s} \"$@\"\n",
        )
        self._write_tool(
            "nasm",
            "#!/bin/sh\n"
            "out='' source='' previous=''\n"
            "for arg in \"$@\"; do\n"
            "  if [ \"$previous\" = '-o' ]; then out=$arg; fi\n"
            "  case \"$arg\" in *.asm) source=$arg ;; esac\n"
            "  previous=$arg\n"
            "done\n"
            "printf 'nasm %s\\n' \"$source\" >> \"$FAKE_TOOL_LOG\"\n"
            "if [ -n \"${FAKE_NASM_FAIL_SOURCE:-}\" ] && [ \"${source##*/}\" = \"$FAKE_NASM_FAIL_SOURCE\" ]; then\n"
            "  echo 'simulated NASM failure' >&2; exit 41\n"
            "fi\n"
            "mkdir -p \"$(dirname \"$out\")\"\n"
            "printf 'fake object' > \"$out\"\n",
        )
        self._write_tool(
            "rustc",
            "#!/bin/sh\n"
            "out='' previous=''\n"
            "for arg in \"$@\"; do\n"
            "  if [ \"$previous\" = '-o' ]; then out=$arg; fi\n"
            "  previous=$arg\n"
            "done\n"
            "printf 'fake object' > \"$out\"\n",
        )
        self._write_tool(
            "cargo",
            "#!/bin/sh\n"
            "printf 'cargo %s\\n' \"$*\" >> \"$FAKE_TOOL_LOG\"\n"
            "if [ \"${FAKE_CARGO_FAIL:-0}\" = 1 ]; then echo 'simulated cargo failure' >&2; exit 46; fi\n"
            "archive=\"$CARGO_TARGET_DIR/x86_64-unknown-none/release/libproject_assembly_kernel.a\"\n"
            "mkdir -p \"$(dirname \"$archive\")\"\n"
            "printf 'fake rust archive' > \"$archive\"\n",
        )
        self._write_tool(
            "lld-link",
            "#!/bin/sh\n"
            "out=''\n"
            "for arg in \"$@\"; do case \"$arg\" in /out:*) out=${arg#/out:} ;; esac; done\n"
            "mkdir -p \"$(dirname \"$out\")\"\n"
            "printf 'fake PE image' > \"$out\"\n",
        )
        self._write_tool(
            "ld.lld",
            "#!/bin/sh\n"
            "out='' map='' previous=''\n"
            "for arg in \"$@\"; do\n"
            "  if [ \"$previous\" = '-o' ]; then out=$arg; fi\n"
            "  if [ \"$previous\" = '-Map' ]; then map=$arg; fi\n"
            "  previous=$arg\n"
            "done\n"
            "mkdir -p \"$(dirname \"$out\")\"\n"
            "case \"$out\" in\n"
            "  */ap-trampoline.bin) dd if=/dev/zero of=\"$out\" bs=4096 count=1 2>/dev/null ;;\n"
            "  *) printf 'fake linked image' > \"$out\"\n"
            "     printf 'fake linker map\\n' > \"$map\" ;;\n"
            "esac\n",
        )
        self._write_tool(
            "mv",
            "#!/bin/sh\n"
            "source=$1 destination=$2\n"
            "case \"$source\" in \"$PWD\"/.build-staging.*)\n"
            "  if [ \"${FAKE_PROMOTE_FAIL:-0}\" = 1 ] && [ ! -e \"$FAKE_PROMOTE_FAIL_MARKER\" ]; then\n"
            "    : > \"$FAKE_PROMOTE_FAIL_MARKER\"\n"
            "    echo 'simulated staging promotion failure' >&2\n"
            "    exit 45\n"
            "  fi ;;\n"
            "esac\n"
            "exec /bin/mv \"$@\"\n",
        )

    def _run_build(self, **extra_env: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{self.fake_bin}:{env.get('PATH', '')}",
                "FAKE_TOOL_LOG": str(self.log_path),
            }
        )
        env.update(extra_env)
        return subprocess.run(
            ["bash", "build.sh"],
            cwd=self.project,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
            check=False,
        )

    def _assert_no_temporary_build_paths(self, *, keep_lock: bool = False) -> None:
        self.assertEqual(list(self.project.glob(".build-staging.*")), [])
        self.assertEqual(list(self.project.glob(".build-backup.*")), [])
        if not keep_lock:
            self.assertFalse((self.project / ".build.lock").exists())

    def test_assembly_failure_preserves_previous_build(self) -> None:
        build = self.project / "build"
        build.mkdir()
        sentinel = build / "previous-build.txt"
        sentinel.write_text("known-good", encoding="utf-8")

        result = self._run_build(FAKE_NASM_FAIL_SOURCE="bootloader.asm")

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "known-good")
        self._assert_no_temporary_build_paths()

    def test_rust_build_failure_preserves_previous_build(self) -> None:
        build = self.project / "build"
        build.mkdir()
        sentinel = build / "previous-build.txt"
        sentinel.write_text("known-good", encoding="utf-8")

        result = self._run_build(FAKE_CARGO_FAIL="1")

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Building the Rust kernel crate", result.stdout)
        self.assertNotIn("Linking flat kernel image", result.stdout)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "known-good")
        self._assert_no_temporary_build_paths()

    def test_relocation_audit_failure_preserves_previous_build(self) -> None:
        build = self.project / "build"
        build.mkdir()
        sentinel = build / "previous-build.txt"
        sentinel.write_text("known-good", encoding="utf-8")

        result = self._run_build(FAKE_RELOC_FAIL="1")

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Linking relocation-preserving kernel ELF", result.stdout)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "known-good")
        self._assert_no_temporary_build_paths()

    def test_post_link_verifier_failure_preserves_previous_build(self) -> None:
        build = self.project / "build"
        build.mkdir()
        sentinel = build / "previous-build.txt"
        sentinel.write_text("known-good", encoding="utf-8")

        result = self._run_build(FAKE_VERIFY_FAIL="1")

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "known-good")
        self.assertIn("--build-dir", self.log_path.read_text(encoding="utf-8"))
        self._assert_no_temporary_build_paths()

    def test_failed_promotion_restores_previous_build(self) -> None:
        build = self.project / "build"
        build.mkdir()
        sentinel = build / "previous-build.txt"
        sentinel.write_text("known-good", encoding="utf-8")
        marker = self.temp_root / "promotion-failure-used"

        result = self._run_build(
            FAKE_PROMOTE_FAIL="1",
            FAKE_PROMOTE_FAIL_MARKER=str(marker),
        )

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("simulated staging promotion failure", result.stdout)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "known-good")
        self._assert_no_temporary_build_paths()

    def test_successful_verified_build_replaces_previous_output(self) -> None:
        build = self.project / "build"
        build.mkdir()
        (build / "previous-build.txt").write_text("old", encoding="utf-8")

        result = self._run_build()

        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertFalse((build / "previous-build.txt").exists())
        self.assertTrue((build / "esp/EFI/BOOT/BOOTX64.EFI").is_file())
        self.assertTrue((build / "esp/EFI/PROJECT/KERNEL.BIN").is_file())
        self.assertTrue((build / "kernel-reloc.elf").is_file())
        verifier_args = self.log_path.read_text(encoding="utf-8")
        self.assertIn("--build-dir", verifier_args)
        self.assertIn(".build-staging.", verifier_args)
        self._assert_no_temporary_build_paths()

    def test_debian_fixture_survives_make_debian_test(self) -> None:
        # Exercise the actual make target and harness through fixture validation.
        # The native tools are deterministic fakes; intentionally invalid OVMF
        # paths stop the harness before copying the image or starting QEMU.
        cache = self.project / ".debian-fixture"
        cache.mkdir()
        fixture = cache / "nvme-ext4-debian.img"
        with fixture.open("wb") as stream:
            stream.write(b"fixture sentinel")
            stream.truncate(512 * 1024 * 1024)
        self._write_tool("qemu-system-x86_64", "#!/bin/sh\nexit 99\n")
        env = os.environ.copy()
        env.update({
            "PATH": f"{self.fake_bin}:{env.get('PATH', '')}",
            "FAKE_TOOL_LOG": str(self.log_path),
            "OVMF_CODE": str(self.temp_root / "missing-code.fd"),
            "OVMF_VARS": str(self.temp_root / "missing-vars.fd"),
        })
        result = subprocess.run(
            ["make", "debian-test"], cwd=self.project, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=60, check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Debian QEMU test: MISSING_FIRMWARE", result.stdout)
        self.assertTrue((self.project / "build/esp/EFI/BOOT/BOOTX64.EFI").is_file())
        self.assertEqual(fixture.stat().st_size, 512 * 1024 * 1024)
        with fixture.open("rb") as stream:
            self.assertEqual(stream.read(16), b"fixture sentinel")
        self._assert_no_temporary_build_paths()

    def test_symbolic_build_path_is_rejected_without_touching_target(self) -> None:
        target = self.temp_root / "target"
        target.mkdir()
        sentinel = target / "keep.txt"
        sentinel.write_text("protected", encoding="utf-8")
        (self.project / "build").symlink_to(target, target_is_directory=True)

        result = self._run_build()

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("symbolic-link build path", result.stdout)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "protected")
        self.assertTrue((self.project / "build").is_symlink())
        self._assert_no_temporary_build_paths()

    def test_make_clean_cannot_remove_build_while_locked(self) -> None:
        build = self.project / "build"
        build.mkdir()
        sentinel = build / "previous-build.txt"
        sentinel.write_text("known-good", encoding="utf-8")
        (self.project / ".build.lock").mkdir()

        result = subprocess.run(
            ["make", "clean"],
            cwd=self.project,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=10,
            check=False,
        )

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Cannot clean while a native build", result.stdout)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "known-good")

    def test_existing_lock_blocks_concurrent_build_without_touching_output(self) -> None:
        build = self.project / "build"
        build.mkdir()
        sentinel = build / "previous-build.txt"
        sentinel.write_text("known-good", encoding="utf-8")
        (self.project / ".build.lock").mkdir()

        result = self._run_build()

        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("build", result.stdout)
        self.assertIn("lock", result.stdout)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "known-good")
        self.assertTrue((self.project / ".build.lock").is_dir())
        self._assert_no_temporary_build_paths(keep_lock=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
