# Stage 7 Debian login-shell acceptance test

Build on an amd64 Debian/Ubuntu host with mmdebstrap, e2fsprogs, standard
coreutils, the repository toolchain, QEMU and OVMF. Access to the Debian
snapshot archive is required. Run from the repository root:

```sh
sudo make debian-fixture
make debian-test
```

The fixture is cached at `.debian-fixture/nvme-ext4-debian.img` outside
`build/`, which native builds replace transactionally. `make clean` removes
build outputs, not this fixture; remove the cache separately when desired.
If an image was generated before M474, move it out of build before rebuilding.

The 512 MiB ext4 fixture uses Debian bookworm amd64 minbase at archive snapshot
20250115T000000Z, with stock sysvinit, getty, login and shell binaries. Only
the fixture configuration is changed: /init points to /sbin/init, inittab
starts a serial getty, and a disposable non-root account is provisioned.
The image pins the package source and filesystem geometry/IDs, but password
salt and host-tool-generated metadata are not byte-reproducible. Do not
deploy this fixture as a real system. QEMU has no network device.

The harness copies the disk and firmware variable store before booting;
it never modifies the source image. It responds to login and password
prompts, waits for a shell prompt, then sends a printf command whose literal
text does not contain the expected output marker. Only a complete
PA_DEBIAN_LOGIN_OK output line following those transitions passes.
Kernel READY alone, a timeout, a failed login, or a missing fixture fails.
Serial and QEMU stderr are retained in build/debian-test.*.log.

## First measured baseline

On 2026-12-18, `make debian-test` returned **KERNEL_FATAL** with the
M589 kernel (unchanged in M588), QEMU 10.0.13, OVMF 2025.02 and the
pinned bookworm image. The kernel mounted `PA-STAGE7`, read and rewrote
`/hello.txt`, loaded two inodes and entered the CPL3 smoke test. It printed
`hello` and halted before starting `/init`.

A second boot of a fresh copy retained the complete exception frame.
Vector 6 at CS `0x23`, RIP `0x400280` was the deliberate `UD2` after
the root `fstat` check in `kernel/elf64.asm`. R14 held 18, matching
`debugfs -R 'stat /'` on the image. The probe accepted only 3 or 5.
The fault establishes the first blocker. It says nothing about whether
dynamic init, authentication or a shell can run.

## Interpreting CI

The hosted native workflow supports two opt-in modes:

- Set the repository variable `PA_DEBIAN_IMAGE` to a prebuilt image path
  accessible on the runner.
- Set `PA_BUILD_DEBIAN_FIXTURE=true` to install `mmdebstrap` and the Debian
  archive signing keyring through the guarded toolchain bootstrap, run
  `sudo make debian-fixture`, and test the
  resulting `.debian-fixture/nvme-ext4-debian.img`.

The M595 pull request also exercises fixture construction once after the
M590 root-link-count correction. The Debian step is diagnostic and uses
`continue-on-error` while Stage 7 remains incomplete; its outcome is recorded
in the native validation report and its serial/QEMU logs are uploaded. Only
the complete login, shell-prompt and `PA_DEBIAN_LOGIN_OK` output sequence
counts as success. A kernel READY marker alone is not Debian acceptance.
The host protocol tests continue to exercise fragmented prompts, missing
login, failed authentication and rejection of echoed or partial markers.


## M590 — root link-count cross-check

The original CPL3 probe accepted only root link counts 3 and 5, matching
small earlier fixtures. The pinned Debian image's root reports 18. The
fixture builder now counts the immediate child directories in the unpacked
Debian root tree, adds the mkfs-created lost+found directory and the two
mandatory dot entries, then compares that expected value with the on-disk
root inode's Links field from debugfs stat <2>. For this pinned fixture the
expected value is 18. This validates ext4's i_links_count = 2 + immediate
child directories against the directory set that mkfs.ext4 receives.

The CPL3 probe now accepts the root link-count range 3 through 18, covering
the Debian fixture as well as the existing small QEMU fixtures. Its existing
directory enumeration, record geometry, monotonic d_off, directory-size and
hello.txt assertions remain unchanged. The probe's fixed-address byte layout
is preserved by using a same-length pair of range branches and local failure
label. The exact Debian count is checked when the fixture is built, not by
adding code to the fixed-size CPL3 image.

The owner-run make debian-fixture step must pass its debugfs cross-check
before make debian-test is run. The M595 hosted baseline now provisions the fixture with the Debian
archive keyring. The fixture build succeeds, but the unmodified Debian
`/init` currently fails in the kernel's static-only ELF loader with
`ELF64_STATUS_UNSUPPORTED` (serial status `0x403`) before a login prompt.
M596 records the exact `PT_INTERP` and `PT_DYNAMIC` metadata of `/sbin/init`
and its `ET_DYN` interpreter. M597 adds bounded ET_DYN load-bias planning and linked parser/page-plan QEMU
coverage. M600 copies the validated PT_INTERP path; M601 resolves the path
through ext4, checks executable-file permissions, materializes and validates
the non-nested ET_DYN/PT_DYNAMIC interpreter image. The M601 optional Debian measurement reached status `0x463` after validating
the actual Debian interpreter. M602 adds a synthetic PT_INTERP QEMU case that
exercises disjoint placement and interpreter page-plan construction, expecting
status `0x473`; the optional real-Debian measurement has not been rerun on
M602. The loader does not yet allocate/populate or map either image as one
process, apply relocations, enter the interpreter, or publish `AT_BASE`.
Those dynamic-execution steps remain open Stage 7 work.


M603 advances the synthetic dynamic-interpreter init case to status `0x483`:
the main process reserves and page plan are built and combined with the
separately placed interpreter page plan. This is a page-planning boundary,
not a Debian login-shell result; physical backing, mapping, relocations and
interpreter entry remain unimplemented. The optional real-Debian measurement
has not been rerun for M603.

M605 advances the synthetic dynamic-interpreter init case to status 0x48B.
The kernel now prepares the main executable's Linux entry stack over the
combined multi-source backing and maps the main image, interpreter, heap,
stack and mmap reserve into one verified inactive process root. The root's
mapping ledger is sealed, but the process is not entered: relocations,
interpreter entry and nonzero AT_BASE remain later work. This synthetic
QEMU boundary is not a Debian login-shell result; the optional real-Debian
measurement has not been rerun for M605.

M606 advances the synthetic dynamic-interpreter init case to status 0x48E.
Both source images now parse a bounded DT_RELA table, accept only
symbol-free R_X86_64_RELATIVE entries, reject duplicate targets and
unsupported REL/RELR/PLT formats, and apply the rebased qword through a
writable owner-verified page-access alias. The relocation table and all
targets are preflighted while allocator mutations are locked, before any
backing is changed. This synthetic case exercises the actual linked caller
and relocation routine for both main and interpreter images; it still stops
before interpreter entry and nonzero AT_BASE. The optional Debian login-shell
measurement has not been rerun for M606.


## M607 — Synthetic interpreter handoff

The dynamic `/init` fixture now enters a separately validated and relocated
ET_DYN interpreter. Its initial stack carries the interpreter load bias as
nonzero `AT_BASE` while retaining the main executable's entry in `AT_ENTRY`.
The interpreter checks both auxiliary-vector values and exits with status
zero only when they match. This is a synthetic handoff test, not a real
ld-linux or Debian login-shell test. Symbol relocations and shared-library
loading remain unsupported.

## M609 — Measured pinned Debian dynamic-linking contract

The M608 inspector was run against the pinned Debian snapshot dated
2025-01-15. The fixture was built successfully. The exact dynamic metadata is:

- `/sbin/init` needs `libselinux.so.1` and `libc.so.6`; its `DT_RELA` table
  contains 4 `R_X86_64_COPY`, 5 `R_X86_64_GLOB_DAT` and 27
  `R_X86_64_RELATIVE` entries. Its `DT_JMPREL` table contains 104
  `R_X86_64_JUMP_SLOT` entries. It uses a 24-byte dynamic symbol table and
  GNU hash; its largest relocation symbol index is 114. It has no REL, RELR,
  TEXTREL or PT_TLS metadata.
- `/lib64/ld-linux-x86-64.so.2` has no `DT_NEEDED` entries. Its `DT_RELA`
  table contains one `R_X86_64_IRELATIVE`; its `DT_JMPREL` table contains
  four `R_X86_64_JUMP_SLOT` entries. It uses a 24-byte dynamic symbol table,
  SysV hash (`nchain=40`) and GNU hash; its largest relocation symbol index
  is 35. It uses RELR, but not REL, TEXTREL or PT_TLS.

The Debian QEMU login-shell diagnostic still reports `KERNEL_FATAL`; the
serial log reports init startup status `0x58F`. The dynamic startup path marks
main-image relocation stage `0x48C`, adds `0x100` for a relocation-helper
failure, and `ELF64_STATUS_UNSUPPORTED` is `0x03`. The helper explicitly
rejects `DT_PLTRELSZ`, so `0x58F` identifies rejection before the interpreter
is entered. This establishes the next ABI correction: the kernel must hand
unrelocated main and interpreter images to ld-linux, rather than applying
`R_X86_64_RELATIVE` itself. The interpreter is responsible for dynamic
relocation and shared-library loading.

## M608 — Dynamic relocation and dependency inventory

The Debian ELF inspector now parses each image's bounded PT_DYNAMIC array and
reports DT_NEEDED names, DT_RELA and DT_JMPREL relocation-type counts, the
largest referenced dynamic-symbol index, DT_SYMTAB/DT_SYMENT, SysV/GNU hash
metadata, REL/RELR/TEXTREL presence and PT_TLS. Dynamic strings and relocation
tables must resolve through exactly one file-backed PT_LOAD; duplicate tags,
unterminated strings, malformed table sizes, and out-of-range pointers fail
the inspection. The report covers both the unmodified /sbin/init and its
resolved ld-linux interpreter.

This is diagnostic inventory, not loader support. The inspector does not
resolve symbols, apply GLOB_DAT/JUMP_SLOT, load DT_NEEDED objects or claim
that the Debian login-shell test passes. The pinned fixture build prints the
actual metadata when run; ordinary CI unit tests use bounded synthetic ELF
images and do not substitute synthetic counts for the Debian binaries.
