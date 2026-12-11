# Native Build and Virtual Boot Validation Status

## Milestone 43 audit

This milestone records the first native-validation attempt after the startup
safety contract. It does not claim that the UEFI application or kernel has
been assembled, linked, or booted.

### Host-side checks

- `make check`: PASS.
- `python3 tools/check_environment.py`: PASS as a diagnostic command; it
  reports missing prerequisites and returns normally unless a strict mode is
  requested.
- `make build`: BLOCKED during prerequisite preflight because NASM is absent.
- Build-directory preservation probe: PASS. A sentinel placed in `build/`
  remained intact after the failed build preflight, confirming that the build
  script does not remove existing output before checking prerequisites.
- Package-index refresh (`apt-get update`): TIMED OUT while contacting the
  configured Debian mirrors. No packages were installed.
- `git status`: clean after the audit.

### Missing prerequisites

| Component | Status | Purpose |
|---|---|---|
| NASM | Missing | Assemble UEFI loader and kernel objects |
| `lld-link` | Present | Link the UEFI PE/COFF application |
| `ld.lld` | Present | Link the flat kernel image |
| Python 3 | Present | Source checks and test harness |
| `qemu-system-x86_64` | Missing | Execute the UEFI boot test |
| OVMF_CODE | Missing | UEFI firmware executable image |
| OVMF_VARS | Missing | Writable UEFI variable-store template |

On Debian/Ubuntu, install the missing components with:

```sh
sudo apt-get install nasm qemu-system-x86 ovmf
```

LLVM linker tools are already available in the audited environment. If they
are absent on another build host, install the distribution's `lld` package as
well.

### Required validation sequence

After the prerequisites are installed:

1. Run `make doctor` and confirm native-build and VM readiness.
2. Run `make check`.
3. Run `make build` and inspect the generated EFI and kernel artifacts.
4. Run `make boot-test` and require the explicit kernel-idle marker.
5. Investigate all serial and QEMU stderr output on failure; do not treat a
   fake-QEMU regression test as a firmware boot result.
6. Only after repeatable VM success should a separate physical-hardware test
   plan be considered. Do not write to the user's USB drive or SSD as part of
   this validation stage.

### Paging safety gate

Address-space activation remains disconnected from startup. The readiness
ledger is not permission to load CR3. No paging-root activation, TLB
invalidation, USB write, or target-SSD write is authorized by this milestone.

**Result:** Host-side source/reference validation is green. Native assembly and
linking, real QEMU/OVMF boot, and physical-hardware validation remain blocked
or unperformed. This project is not an installable desktop operating system.
