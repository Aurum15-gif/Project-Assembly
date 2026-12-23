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

The 2 GiB ext4 fixture uses Debian bookworm amd64 minbase at archive snapshot
20250115T000000Z, with stock sysvinit, getty, login, shell, udev, weston and Firefox ESR binaries. Only
the fixture configuration is changed: /init points to /sbin/init, inittab
runs `/etc/device-news` and starts a serial getty, and a disposable non-root
account is provisioned. `device-news` lets `udevadm monitor` listen for news about
the screen while `udevadm trigger` announces all devices. Then it starts
Debian's udev service and lets it look at the screen, the keyboard and the mouse. `/etc/window` starts
the Wayland compositor weston as root, with software drawing, and a program that
draws in a window all the time. When the test names a page in `/tmp/page`, Firefox
takes that program's place.
`/etc/resolv.conf` leads to `/proc/net/pnp`, where the kernel names the name servers.
The image pins the package source and filesystem geometry/IDs, but password
salt and host-tool-generated metadata are not byte-reproducible. Do not
deploy this fixture as a real system. QEMU's network card (RTL8139C+) is connected to QEMU's
own small network; nothing can reach the guest from outside.

The harness copies the disk and firmware variable store before booting;
it never modifies the source image. It responds to login and password
prompts, and waits for a shell prompt. There `udevadm` has to find the screen
through `/sys`, with the same library that window programs use. The news from
the start must be about the screen and not about input devices. Debian's udev
service must have marked the keyboard and the mouse as such; if not, the end of
its log is shown. A program must have lost the keyboard after `EVIOCREVOKE`. `/etc/process-check`
compares what `/proc` says about running programs with the truth. Then follows a printf command whose literal
text does not contain the expected output marker. Only a complete
PA_DEBIAN_LOGIN_OK output line following those transitions passes. After that the
harness looks at QEMU's screen twice: the middle must have many colors and must
have changed. If not, the test ends with NO_WINDOW and shows what the compositor
said. Then QEMU plugs in a second mouse and pulls it out again. The udev service
and the compositor must notice both; if not, the test ends with NOT_PLUGGED_IN or
NOT_PULLED_OUT. Last, `/etc/resolv.conf` must name QEMU's name server, and a program
sends a UDP datagram to the harness and prints the answer; if that fails, the test
ends with NO_NETWORK. Then `curl` gets the certificate of a server in the harness,
downloads 8 MB from it with HTTPS and sends them back; both sides compare the
contents, and a difference ends the test with NO_DOWNLOAD. Then Firefox opens a page
of the harness. The page's script asks the harness for a color, a new one in each
test, and the middle of the screen must take exactly this color within five
minutes (`--page-timeout`); if not, the test ends with NO_PAGE. By then some minutes have passed, and the
guest's clock must still agree with QEMU's clock chip, where the kernel got the time, and may
be at most 0.3 seconds behind it; if not, the test ends with
WRONG_CLOCK. The programs of Firefox that show pages must have limited their own system
calls with `seccomp`; if none has, the test ends with NOT_RESTRICTED. Finally `curl` tries
`https://example.com`. The harness prints whether that worked, and if not what `curl` said, but the result of
the test does not depend on it, because the internet can fail.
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
the root `fstat` check of the embedded test program. R14 held 18, matching
`debugfs -R 'stat /'` on the image. The probe accepted only 3 or 5.
The fault establishes the first blocker. It says nothing about whether
dynamic init, authentication or a shell can run.

## Interpreting CI

If `/dev/kvm` can be used, the real processor runs the guest, which is much faster
and closer to the target PC. The test says which way it runs. All other tests
emulate the processor. While Firefox starts, the test looks 20 times a second at
what the first processor does. Afterwards it prints how often it saw programs and
each function of the kernel, which shows what makes them wait.

The hosted native workflow runs this test in a job of its own, next to the other
emulator tests, once the kernel is built. It
builds the fixture once with `mmdebstrap` and caches the image; the repository
variable `PA_DEBIAN_IMAGE` can name a prebuilt image on the runner instead.
A change passes only if this test does. On any
other result it prints the end of the serial log. `INIT_EXITED` means `/sbin/init` or its
dynamic linker ended. Only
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
stack into one verified inactive process root. The root's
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

## Packed relative relocation inventory (M614)

The inspector reports RELR presence and RELR_targets, the expanded
count. An address entry selects one word and starts a cursor eight
bytes later. Bitmap bits 1 through 63 select the next 63 words, then
the cursor advances 504 bytes even for an empty bitmap. The table
must be file-backed. Targets may include zero-filled PT_LOAD memory.
The bounded inspection profile requires complete descriptors, eight-byte
entries and aligned, unique targets. It limits both encoded entries and
expanded targets to 4,096 per image. The kernel does not read these tables;
Debian's dynamic linker applies them.
