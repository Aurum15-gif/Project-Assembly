# UEFI ExitBootServices and kernel handoff contract

The bootloader has a narrow transition between firmware ownership and the
kernel. The `GetMemoryMap`/`ExitBootServices` sequence is sensitive to memory
map key changes: a stale key can make `ExitBootServices` fail. The retry path
therefore performs a fresh `GetMemoryMap` and retries `ExitBootServices` with
the returned key. It does not allocate/free memory, print to the console, close
protocols, or call arbitrary helper routines inside that retry window.

The current implementation allows three `ExitBootServices` attempts. The
`GetMemoryMap` call passes its fifth parameter (`DescriptorVersion`) in the
Microsoft x64 ABI stack argument slot at `[rsp + 32]`. `ExitBootServices` gets
the image handle in `RCX` and the current memory-map key in `RDX`. A failed
sequence enters a `CLI`/`HLT` loop; it does not try to use firmware services
after the exit attempt sequence is exhausted.

After a successful `ExitBootServices`, the loader performs no further calls.
It disables interrupts, clears the direction flag, places the boot-information
block pointer in `RDI`, computes the validated kernel entry address in `RAX`,
clears `RBP`, and transfers control with `JMP`. This is the custom kernel entry
contract documented in `BOOT_PROTOCOL.md`.

`tools/check_uefi_handoff.py` checks the source-level ordering and call contract.
Its regression tests mutate the source to confirm that incorrect memory-map
keys, wrong stack argument placement, unexpected calls in the retry window,
firmware calls after exit, missing interrupt disable, or a broken failure halt
path are rejected. These checks do not prove instruction encoding, firmware
conformance, or actual execution. NASM assembly, PE/COFF linking, and QEMU/OVMF
boot remain required.
