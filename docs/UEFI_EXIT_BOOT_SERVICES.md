# UEFI ExitBootServices and kernel handoff contract

The bootloader has a narrow transition between firmware ownership and the
kernel. The `GetMemoryMap`/`ExitBootServices` sequence is sensitive to memory
map key changes: a stale key can make `ExitBootServices` fail. The retry path
therefore performs a fresh `GetMemoryMap` and retries `ExitBootServices` with
the returned key. It does not allocate/free memory, print to the console, close
protocols, or call arbitrary helper routines inside that retry window.

The current implementation (`stop_firmware` in `boot/uefi/loader.rs`) allows
three `ExitBootServices` attempts. A failed sequence enters a `CLI`/`HLT` loop; it does not try to use firmware services
after the exit attempt sequence is exhausted.

After a successful `ExitBootServices`, the loader performs no further calls.
It disables interrupts, clears the direction flag, places the boot-information
block pointer in `RDI`, computes the validated kernel entry address in `RAX`,
clears `RBP`, and transfers control with `JMP`. This is the custom kernel entry
contract documented in `BOOT_PROTOCOL.md`.

`boot/uefi/loader_tests.rs` runs this sequence against a pretend firmware. The
tests confirm that each attempt uses the newest memory-map key, that nothing is
called between the two firmware calls, and that no firmware call follows a
successful exit or the third failed one. The final jump and real firmware are
covered by the QEMU/OVMF boot test.
