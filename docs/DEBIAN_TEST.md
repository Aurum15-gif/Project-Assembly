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

The standard hosted CI jobs do not build this fixture. The optional
`PA_DEBIAN_IMAGE` workflow step needs an image at a path accessible on
that job's VM. A path on another computer is insufficient. Check the
Debian step's result and its serial log independently of the required
native job. The host tests exercise fragmented prompts, missing login,
failed authentication and rejection of echoed or partial markers.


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
before make debian-test is run. The hosted native job does not provision the
optional Debian fixture, so Debian login-shell success remains unverified.
