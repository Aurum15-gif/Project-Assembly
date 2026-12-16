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

Baseline: **not measured yet**. M472 supports only a 4 MiB snapshot and 128
nodes and static ELF execution. A Debian-size image and dynamic /sbin/init
are outside that contract; the first actual failure must be determined
from a real serial log. The normal CI boot suite does not build Debian
or claim Stage 7 success. To run the actual baseline on the self-hosted runner,
provision the image once outside the checkout and set the repository Actions
variable `PA_DEBIAN_IMAGE` to its absolute path. Native validation then runs
the Debian test after the normal boot checks, without installing packages or
using sudo. It retains serial/stderr artifacts; this optional diagnostic is
not a required native gate while Stage 7 is unfinished. Check its actual exit
status and serial log, not the overall native workflow result. Its host checks exercise the serial state machine,
including fragmented prompts, missing login, failed authentication, and
echoed/partial marker rejection.
