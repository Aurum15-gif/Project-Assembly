# Stage 7 Debian login-shell acceptance test

Build on an amd64 Debian/Ubuntu host with mmdebstrap, e2fsprogs, standard
coreutils, the repository toolchain, QEMU and OVMF. Access to the Debian
snapshot archive is required. Run from the repository root:

```sh
sudo make debian-fixture
make debian-test
```

The fixture is cached at `.debian-fixture/nvme-ext4-debian.img` outside
`build/`, which native builds replace transactionally. The fixture's sysinit wrapper removes stale nologin lock files, ensures
`ttyS0` is allowed by `/etc/securetty`, and prepares writable `/run/utmp`,
`/var/log/wtmp`, and `/var/log/btmp` records that Debian login expects.
Mounting tmpfs and procfs remains unsupported by this kernel, so the fixture
does not run the stock rcS/runlevel scripts; it starts the stock serial getty
after the focused preparation and account probe. The probe prints
`PA_DEBIAN_NSS_PROBE_STARTED`, verifies the account's passwd and shadow lookups,
reports the resolved UID/home/shell and shadow aging fields, checks that the
shell is executable and listed in `/etc/shells`, and tests `runuser`. It prints
`PA_DEBIAN_NSS_OK` or a specific account-validation failure marker. A small fixture-only login handoff tracer records the arguments passed
by agetty, confirms whether `stage7` was passed and remains in NSS, and prints
the terminal name, device metadata, login mode and active PAM login/auth/
account policy before execing the unmodified `/bin/login`. It verifies
both that stdin is a tty and that the controlling-terminal path `/dev/tty`
opens read/write and accepts `TCGETS`/`TCSETS` operations through that
descriptor, briefly disabling and restoring terminal echo. The handoff
removes agetty's `--` argument separator and forwards its single username
argument to stock login. It verifies that the stock `pam_unix`, `pam_deny`,
and `pam_permit` modules can be opened and export
`pam_sm_authenticate`. The diagnostic client keeps those module references
loaded while it exercises the same PAM service; this confirms the disposable
password through the stock PAM policy. Before starting stock `/bin/login`,
the fixture sets `LD_PRELOAD` to the same unmodified `pam_unix.so` and
`pam_permit.so` modules so the ELF loader places the common-auth modules,
including `pam_unix.so`'s `libcrypt` dependency, in the global link namespace
before libpam dispatches the authentication stack. Other authentication and
session modules are still loaded normally by stock libpam. The diagnostic
client records both `pam_authenticate` and `pam_acct_mgmt` results using the
same stock `login` PAM service, so password verification can be distinguished
from account-policy rejection. A fixture-only ELF interposer also records the
numeric return codes from stock login's PAM authenticate, account, credential,
and session calls while forwarding each call unchanged; it never inspects
credential contents. Stock login, PAM configuration, and credential
verification remain unchanged. If the custom getty login hook inherits the serial
descriptor without a controlling session, it uses util-linux
`setsid --ctty --wait` to establish a session and acquire that already-open
terminal through the kernel before execing stock login. The fixture leaves
Debian's PAM policy untouched; the acceptance test exercises its stock
authentication and account modules without adding diagnostic PAM commands. `make clean` removes
build outputs, not this fixture; remove the cache separately when desired.
If the cached image is stale, remove it before rebuilding.

The 512 MiB ext4 fixture uses Debian bookworm amd64 minbase at archive snapshot
20250115T000000Z, with stock sysvinit, getty, login and shell binaries. Only
the fixture configuration is changed: /init points to /sbin/init, inittab
starts a serial getty, and a disposable non-root account is provisioned.
The image pins the package source and filesystem geometry/IDs, but password
salt and host-tool-generated metadata are not byte-reproducible. Do not
deploy this fixture as a real system. QEMU has no network device.

The fixture builder installs a fixed SHA-512-crypt password hash for the
disposable account, disables password/account expiry for the fixture user,
and verifies the exact passwd and shadow records in the completed ext4 image.
It also writes the `ttyS0` entry to `/etc/securetty` before creating the
filesystem and verifies that entry in the packed image; creating a new file
inside Debian's large `/etc` directory during boot is not supported yet.
Because procfs is not mounted, the fixture creates the `/dev/ttyS0` character
device directory entry (major 4, minor 64) so libc can resolve the serial
terminal name by scanning `/dev`; kernel open/stat handling still supplies
the virtual terminal implementation.
The harness copies the disk and firmware variable store before booting; it never
modifies the source image. After the login
prompt, it queues the username and password as separate newline-terminated lines, allowing getty to hand off to login before the password is
consumed. It then waits for a shell prompt and sends a printf command whose
literal text does not contain the expected output marker. An explicit
`Login incorrect` response is reported as authentication failure. Only a complete
PA_DEBIAN_LOGIN_OK output line following those transitions passes.
Kernel READY alone, a timeout, a failed login, or a missing fixture fails.
Serial and QEMU stderr are retained in build/debian-test.*.log.

## First measured baseline

On 2026-12-18, `make debian-test` returned **KERNEL_FATAL** with the
kernel revision used at that time, QEMU 10.0.13, OVMF 2025.02 and the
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

The hosted native workflow runs this test after every successful QEMU boot. It
builds the fixture once with `mmdebstrap` and caches the image; the repository
variable `PA_DEBIAN_IMAGE` can name a prebuilt image on the runner instead.
A change passes only if this test does. On any
other result it prints the end of the serial log, and the outcome is recorded
in the native validation report. `INIT_EXITED` means `/sbin/init` or its
dynamic linker ended. Only
the complete login, shell-prompt and `PA_DEBIAN_LOGIN_OK` output sequence
counts as success. A kernel READY marker alone is not Debian acceptance.
The host protocol tests continue to exercise fragmented prompts, missing
login, failed authentication and rejection of echoed or partial markers.


## Root link-count cross-check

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

The `make debian-fixture` step must pass its debugfs cross-check before
`make debian-test` runs. The hosted fixture builder uses Debian's archive
keyring and validates the disposable account's password state before packing
the image.

## Dynamic executable boundary

The inspector records the `PT_INTERP` and `PT_DYNAMIC` metadata of the
unmodified Debian `/sbin/init` and its `ET_DYN` interpreter. The kernel has
bounded load-bias planning for both images, resolves the interpreter path
through ext4, validates executable permissions and the non-nested interpreter,
combines disjoint page plans, creates the Linux entry stack, maps both images
into one inactive process root, and applies supported symbol-free
`R_X86_64_RELATIVE` relocations from `DT_RELA`.

The synthetic QEMU fixture exercises the interpreter handoff with nonzero
`AT_BASE` and the main executable's `AT_ENTRY`. It is not a real Debian
login-shell result. Symbol resolution, `GLOB_DAT`/`JUMP_SLOT`, loading
`DT_NEEDED` shared objects, and full TLS setup remain unsupported.

The ELF inspector parses each image's bounded `PT_DYNAMIC` array and
reports `DT_NEEDED` names, `DT_RELA` and `DT_JMPREL` relocation-type
counts, the largest referenced dynamic-symbol index, `DT_SYMTAB`/
`DT_SYMENT`, SysV/GNU hash metadata, `REL`/`RELR`/`TEXTREL` presence
and `PT_TLS`. Dynamic strings and relocation tables must resolve through
exactly one file-backed `PT_LOAD`; duplicate tags, unterminated strings,
malformed table sizes and out-of-range pointers fail inspection. This is
diagnostic inventory, not symbol-resolution or shared-library loading
support.

The inspector also reports packed relative relocation (`RELR`) presence and
the expanded target count. An address entry selects one word and starts a
cursor eight bytes later. Bitmap bits 1 through 63 select the next 63 words,
then the cursor advances 504 bytes even for an empty bitmap. The table must
be file-backed. Targets may include zero-filled `PT_LOAD` memory. The bounded
inspection profile requires complete descriptors, eight-byte entries, and
aligned unique targets; it limits both encoded entries and expanded targets
to 4,096 per image. The kernel does not apply `RELR` entries.


The fixture-only PAM client also checks the dynamic loader's ability to open each stock authentication module and resolve its `pam_sm_authenticate` function before calling the same `login` service directly.