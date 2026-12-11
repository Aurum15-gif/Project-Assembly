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

## Milestone 45 — Native assembly verification attempt

The native build was retried after Milestone 44. The toolchain bootstrap was
explicitly invoked with `--apply`, but `apt-get update` timed out while
contacting the configured Debian trixie, trixie-updates, and security mirrors.
The package manager did not reach the installation step; NASM, QEMU, and OVMF
remain unavailable.

Validation performed in this milestone:

- Full `make check`: PASS, including the toolchain bootstrap regression tests.
- Build-manifest audit: all 23 NASM source/object pairs are accounted for and
  each declared object is linked exactly once.
- `make build`: BLOCKED by the environment preflight because NASM and VM
  firmware/emulator prerequisites are absent. No assembly or link step ran.
- Build preservation probe: PASS; a pre-existing sentinel in `build/` remained
  unchanged after the blocked build attempt.
- `git diff --check`: PASS.

No claim is made that NASM syntax, object generation, PE/COFF linking, UEFI
firmware behavior, or kernel execution has been validated. The next required
step is to restore package-repository access or provide NASM through a trusted
local package source, then run the actual assembly and link pipeline before
attempting QEMU/OVMF.

No USB drive or target SSD was accessed. Paging activation remains disconnected
from startup. The project remains an early OS bootstrap, not an installable
desktop operating system.


## Milestone 46 — Pre-assembly dependency audit

A trusted NASM package could not be downloaded in this execution environment.
The official Debian Trixie package index identifies NASM 2.16.03-1 for amd64,
but direct HTTPS requests to Debian package mirrors failed because DNS
resolution is unavailable in the build container. The configured apt sources
remain unchanged, and no packages were installed.

To improve validation while native assembly remains blocked, the build-manifest
audit now recursively checks every literal NASM `%include` reachable from all
23 assembled source files. It resolves include paths using each command's explicit
`-I` directories, and reports missing
nested includes before the build can remove prior output. Regression tests
cover valid nested includes and missing nested includes.

Validation performed:

- Full `make check`: PASS.
- Build manifest: 23 NASM source/object pairs and both linker invocations
  verified; every produced object is linked exactly once.
- Recursive include dependency audit: PASS for the current source tree.
- Build-manifest regression tests: 7 PASS.
- Python compilation and shell syntax checks: PASS.
- `git diff --check`: PASS.
- Native assembly/link: BLOCKED; NASM is not installed and Debian mirror
  hostnames cannot be resolved from this container.
- QEMU/OVMF: still unavailable; no VM boot performed.

This dependency audit is static validation only. It does not parse NASM syntax,
produce object files, or prove linker compatibility. No USB or target SSD was
accessed; paging activation remains disconnected from startup.

## Milestone 47 — Hosted native-build and VM-boot workflow

This execution environment cannot resolve Debian package hosts and cannot
establish outbound HTTPS connections. The official Debian Trixie amd64 NASM
package page identifies version 2.16.03-1, but the package cannot be fetched
from this container. No package was installed.

To create a route to actual assembler/linker and firmware validation, a hosted
CI workflow was added at `.github/workflows/native-validation.yml`. It runs on
push, pull request, or manual dispatch using an Ubuntu 24.04 runner. It installs
NASM, LLVM lld, QEMU, OVMF, Python, and Make; then runs `make doctor`, `make
check`, `make build`, and the real QEMU/OVMF boot harness. Build artifacts and
serial/QEMU diagnostics are retained as workflow artifacts even when a later
step fails.

A host-side regression test checks that the workflow retains its triggers,
prerequisite packages, native build gate, real VM boot gate, diagnostic upload,
and lack of physical-disk write commands. The workflow file was also parsed
locally as YAML.

Validation performed in this container:

- Full `make check`: PASS, including five workflow guard tests.
- Workflow YAML parse: PASS.
- Shell syntax and Python compilation: PASS.
- Native assembly/link: BLOCKED; NASM is unavailable and outbound network
  access is disabled at DNS/connection level.
- Real QEMU/OVMF boot: NOT RUN; QEMU and OVMF are unavailable.
- Hosted CI execution: NOT RUN; this checkout has no external GitHub remote.

The workflow provides an external validation path once this repository is
pushed to a GitHub repository; it is not evidence that assembly, linking, or
boot have succeeded. No USB or target SSD was accessed. Paging activation
remains disconnected from startup. This remains an early OS bootstrap, not an
installable desktop operating system.


## Milestone 48 — Assembly ABI and linker-symbol audit

A source-level interface audit found and corrected one System V AMD64 stack
alignment defect in `aml_parse_namestring`. The routine calls its local
NameSeg-character validator. Its entry stack is now adjusted by eight bytes
before those calls, and all three parser return paths unwind with `lea rsp,
[rsp + 8]` so the carry flag (the parser's status result) is not modified.

Added `tools/check_abi.py`, integrated into `make check`. It verifies that
every declared `GLOBAL` has a label, exported names are unique, every `EXTERN`
resolves to another assembly export or a linker-script symbol, and the first
call in exported routines/callable helpers has a provably aligned stack. It
also checks the Win64 UEFI entry/helper call frames reserve the required
32-byte shadow space. Five focused regression tests cover alignment checks,
misalignment detection, Win64 shadow space, and carry-preserving stack unwind.

Validation in this environment:

- `make check`: PASS.
- ABI/linkage audit: PASS; 60 exported symbols, all `EXTERN` references
  resolved, 49 call-entry stack checks.
- ABI regression tests: 5 PASS.
- Python compilation and shell syntax checks: PASS.
- Native NASM assembly/link: BLOCKED; NASM remains unavailable.
- QEMU/OVMF boot: NOT RUN; QEMU and OVMF remain unavailable.
- No USB or target SSD was accessed; paging activation remains disconnected
  from startup.

This is static source validation only. The ABI audit does not prove instruction
encoding, relocations, linker output, firmware behavior, or execution. Native
assembly/link and real VM boot are still required.
