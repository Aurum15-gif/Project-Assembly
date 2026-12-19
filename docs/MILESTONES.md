# Milestone index

This is the canonical chronological index of milestones merged to `main`. It records each milestone number and title once; the **Record** column links to the primary milestone detail.

- A **progress note** is the milestone's contemporaneous implementation and validation record.
- The implementation and native-validation archives are older technical snapshots, not current status.
- **main commits** means the Git history is the only surviving record.

Use [`../ROADMAP.md`](../ROADMAP.md) for the current stage, done-when test, and next implementation order. This index is not a status tracker for open pull requests. New milestones add one row and one `progress/assembly-m<N>-progress-info.txt` note. That note is the primary implementation and validation record.

Notes:
- M0, M52, M77 and M78 had no milestone write-up; their titles are reconstructed from commit history.
- M104–M139 and M162 were boot/build repair milestones whose only surviving record is their (now deleted) branch name, kept below in the `work/mNNN-...` form.
- **Rule:** every new milestone adds its row here in the same PR.

| # | Title | Record |
|---|---|---|
| M0 | Project start: repository and UEFI/kernel skeleton (first commit "Start UEFI bootloader and kernel foundation") | main commits |
| M1 | UEFI bootloader and kernel handoff source | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M2 | GDT and 256-entry IDT foundation | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M3 | TSS and dedicated IST stacks | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M4 | Bounded COM1 diagnostics | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M5 | Guarded CPUID capability discovery | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M6 | ACPI table discovery and read-only PCI inventory | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M7 | MADT processor and interrupt-controller topology inventory | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M8 | MADT NMI-source and processor-local NMI inventory | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M9 | FADT metadata discovery and DSDT SDT-envelope validation | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M10 | Bounded SSDT inventory and DSDT AML payload range discovery | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M11 | Bounded AML PkgLength decoder foundation | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M12 | Bounded AML package-term inventory and NameString parser | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M13 | Bounded AML namespace inventory with nested containers | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M14 | Startup DSDT/SSDT namespace inventory with per-table failure | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M15 | UEFI memory-map validation for firmware tables | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M16 | Typed physical-memory inventory and boot reservations | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M17 | Physical usable-range planning | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M18 | Bounded physical allocator metadata and range-granular ownership | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M19 | Owner-checked page release, partial-release splitting and coalescing | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M20 | Verified physical access contract and guarded zeroing | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M21 | Read-only x86-64 paging inspection | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M22 | UEFI identity resolver for x86-64 paging | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M23 | Read-only 4-KiB mapping preflight and edit-plan ABI | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M24 | Inactive-root 4-KiB page-table commit | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M25 | Transactional missing-table page-map commit | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M26 | Verified address-space mapping lifecycle ledger | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M27 | One-page inactive address-space unmap and table reclamation | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M28 | Allocator-RAM direct-map layout planning | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M29 | Effective PAT/MTRR cache policy verification | main commits |
| M30 | 2-MiB PDE leaf mapping support | main commits |
| M31 | Permanent RAM direct-map installer | main commits |
| M32 | Boot-continuity mapping plan | main commits |
| M33 | Boot-map installer callback-state preservation | main commits |
| M34 | Original ordered inactive address-space construction (startup integration completed by M175) | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M35 | Inactive address-space accounting seal (native/startup integration completed by M175) | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M36 | Verified mapping-ledger integration | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M37 | Mapping permission and cache-selector re-verification | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M38 | Activation-readiness assessment | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M39 | Native-build manifest and environment preflight | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M40 | Toolchain and OVMF preflight hardening | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M41 | Automated UEFI/QEMU boot-test harness | main commits |
| M42 | Kernel startup safety contract regression tests | main commits |
| M43 | Native validation blocker audit | main commits |
| M44 | Safe native toolchain bootstrap | main commits |
| M45 | Native assembly verification attempt | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M46 | Pre-assembly dependency audit | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M47 | Hosted native-build and VM-boot workflow | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M48 | Assembly ABI and linkage audit | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M49 | Linker and binary-layout audit | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M50 | Kernel position-independence audit | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M51 | Finalized ELF relocation verification | main commits |
| M52 | ELF relocation auditor metadata hardening (no milestone doc; from commit "Harden ELF relocation auditor metadata validation") | main commits |
| M53 | ELF metadata and table-boundary hardening | docs/ELF_RELOCATION_AUDIT.md |
| M54 | ELF symbol binding boundary validation | docs/ELF_RELOCATION_AUDIT.md |
| M55 | Bounded UEFI kernel-file reads | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M56 | Bounded host-validation groups | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M57 | Non-duplicating native CI build gate | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M58 | Transactional native build output | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M59 | UEFI handoff contract | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M60 | PCIe ECAM allocation metadata | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M61 | PCIe ECAM address calculation | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M62 | CPU physical-address-width validation for PCIe ECAM | main commits |
| M63 | PCIe ECAM UC aperture-policy preflight | [implementation archive](IMPLEMENTATION_STATUS.md) |
| M64 | PCIe ECAM UEFI MMIO ownership preflight | [progress note](progress/assembly-m64-progress-info.txt) |
| M65 | Ownership claims, release, and generation validation | [progress note](progress/assembly-m65-progress-info.txt) |
| M66 | Ordered preflight and exclusive claim transaction | [progress note](progress/assembly-m66-progress-info.txt) |
| M67 | Exhaustive alias scan under one mutation lock | docs/PAGING_ALIAS_GUARD.md |
| M68 | Gate mapping publication on MMIO registry and cache policy | main commits |
| M69 | Initialize boot-time page-table root inventory | [progress note](progress/assembly-m69-progress-info.txt) |
| M70 | Quarantine inactive address-space roots | main commits |
| M71 | Finalize empty retired address spaces | [progress note](progress/assembly-m71-progress-info.txt) |
| M72 | Bounded retired address-space teardown orchestration | main commits |
| M73 | SMP paging coordination and TLB shootdown | main commits |
| M74 | BSP APIC discovery and AP-start planning | main commits |
| M75 | AP trampoline image and launch mailbox | main commits |
| M76 | Load AP trampoline into reserved low memory | [progress note](progress/assembly-m76-progress-info.txt) |
| M77 | AP trampoline ownership and target-mapping validation | main commits |
| M78 | Complete AP stack and CPU-local ownership validation | main commits |
| M79 | AP code extents and per-AP cache policy validation | main commits |
| M80 | Transactional AP resource allocation | [progress note](progress/assembly-m80-progress-info.txt) |
| M81 | Transactional AP resource mapping recovery specification | [progress note](progress/assembly-m81-progress-info.txt) |
| M82 | Pagewise AP mapping ownership and rollback model | [progress note](progress/assembly-m82-progress-info.txt) |
| M83 | AP mapping transaction orchestration model | [progress note](progress/assembly-m83-progress-info.txt) |
| M84 | AP mapping adapter callback ABI | [progress note](progress/assembly-m84-progress-info.txt) |
| M85 | NASM mapping transaction adapter | docs/AP_RESOURCE_MAPPING.md |
| M86 | Runtime AP mapping recovery entry points | [progress note](progress/assembly-m86-progress-info.txt) |
| M87 | AP resource alias verification and initialization (source-contract validation) | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M88 | AP stack guard-page reservation | [progress note](progress/assembly-m88-progress-info.txt) |
| M89 | AP resource lifecycle coordinator | [progress note](progress/assembly-m89-progress-info.txt) |
| M90 | Concrete AP resource lifecycle dispatcher (source-contract validation) | [progress note](progress/assembly-m90-progress-info.txt) |
| M91 | Native prerequisite preflight regression | [native validation archive](NATIVE_VALIDATION_STATUS.md) |
| M92 | Paired OVMF firmware preflight | [progress note](progress/assembly-m92-progress-info.txt) |
| M93 | Isolated QEMU firmware-variable overlays | [progress note](progress/assembly-m93-progress-info.txt) |
| M94 | OVMF firmware file-identity preflight | [progress note](progress/assembly-m94-progress-info.txt) |
| M95 | Interactive QEMU firmware safety | [progress note](progress/assembly-m95-progress-info.txt) |
| M96 | Fail-closed native toolchain bootstrap preflight | [progress note](progress/assembly-m96-progress-info.txt) |
| M97 | CI uses the guarded native toolchain bootstrap | [progress note](progress/assembly-m97-progress-info.txt) |
| M98 | Always-run native validation report and artifact provenance | [progress note](progress/assembly-m98-progress-info.txt) |
| M99 | Independent native build attempt and final CI gate | [progress note](progress/assembly-m99-progress-info.txt) |
| M100 | Read-only GitHub publication readiness | [progress note](progress/assembly-m100-progress-info.txt) |
| M101 | Optional read-only GitHub remote access probe | [progress note](progress/assembly-m101-progress-info.txt) |
| M102 | Conservative exact-ref publication plan | [progress note](progress/assembly-m102-progress-info.txt) |
| M103 | Atomic create-only publication plan | [progress note](progress/assembly-m103-progress-info.txt) |
| M104 | Hosted validation repair | branch work/m104-hosted-validation-repair |
| M105 | Cpuid and bootstrap test repair | branch work/m105-cpuid-and-bootstrap-test-repair |
| M106 | Ap trampoline cpu abi and cr3 bound | branch work/m106-ap-trampoline-cpu-abi-and-cr3-bound |
| M107 | Link and bss assembly repair | branch work/m107-link-and-bss-assembly-repair |
| M108 | Page allocator store width | branch work/m108-page-allocator-store-width |
| M109 | Direct map preprocessor and extern fix | branch work/m109-direct-map-preprocessor-and-extern-fix |
| M110 | Direct map install memory abi | branch work/m110-direct-map-install-memory-abi |
| M111 | Paging symbols and mask encoding | branch work/m111-paging-symbols-and-mask-encoding |
| M112 | Update cache audit cr0 width | branch work/m112-update-cache-audit-cr0-width |
| M113 | Root set resolver and mask encoding | branch work/m113-root-set-resolver-and-mask-encoding |
| M114 | Paging unmap and smp operand fixes | branch work/m114-paging-unmap-and-smp-operand-fixes |
| M115 | Address space memory abi and boot magic | branch work/m115-address-space-memory-abi-and-boot-magic |
| M116 | Relocation diagnostic and memory test fix | branch work/m116-relocation-diagnostic-and-memory-test-fix |
| M117 | Relocation symbol diagnostic | branch work/m117-relocation-symbol-diagnostic |
| M118 | Allow validated text section header reloc | branch work/m118-allow-validated-text-section-header-reloc |
| M119 | Preserve addend audit diagnostic | branch work/m119-preserve-addend-audit-diagnostic |
| M120 | Classify uefi resolver bootstrap failure | branch work/m120-classify-uefi-resolver-bootstrap-failure |
| M121 | Uefi resolver descriptor diagnostics | branch work/m121-uefi-resolver-descriptor-diagnostics |
| M122 | Accept wb capable uefi descriptors | branch work/m122-accept-wb-capable-uefi-descriptors |
| M123 | Audit wb capability filter | branch work/m123-audit-wb-capability-filter |
| M124 | Startup progress around direct map and root init | branch work/m124-startup-progress-around-direct-map-and-root-init |
| M125 | Instrument direct map builder control flow | branch work/m125-instrument-direct-map-builder-control-flow |
| M126 | Abi clean direct map diagnostics | branch work/m126-abi-clean-direct-map-diagnostics |
| M127 | Restore direct map overlap macros | branch work/m127-restore-direct-map-overlap-macros |
| M128 | Preserve direct map range count | branch work/m128-preserve-direct-map-range-count |
| M129 | Compare direct map range count as 32bit | branch work/m129-compare-direct-map-range-count-as-32bit |
| M130 | Report pat mtrr cache gate error | branch work/m130-report-pat-mtrr-cache-gate-error |
| M131 | Locate effective wb ledger failure | branch work/m131-locate-effective-wb-ledger-failure |
| M132 | Fix plan address stack local overlap | branch work/m132-fix-plan-address-stack-local-overlap |
| M133 | Report smp root admission failure | branch work/m133-report-smp-root-admission-failure |
| M134 | Accept valid madt optional flags | branch work/m134-accept-valid-madt-optional-flags |
| M135 | Identify boot map descriptor stage | branch work/m135-identify-boot-map-descriptor-stage |
| M136 | Diagnose gop framebuffer descriptor | branch work/m136-diagnose-gop-framebuffer-descriptor |
| M137 | Gop framebuffer unlisted map exception | branch work/m137-gop-framebuffer-unlisted-map-exception |
| M138 | Isolate boot map normalize or estimate failure | branch work/m138-isolate-boot-map-normalize-or-estimate-failure |
| M139 | Fix boot map empty plan test | branch work/m139-fix-boot-map-empty-plan-test |
| M140 | Boot-map regression scope and native validation | [progress note](progress/assembly-m140-progress-info.txt) |
| M141 | Ordered startup milestones required before QEMU boot readiness | [progress note](progress/assembly-m141-progress-info.txt) |
| M142 | QEMU readiness milestones bound to kernel serial call order | [progress note](progress/assembly-m142-progress-info.txt) |
| M143 | Activation readiness commit ordering tests | [progress note](progress/assembly-m143-progress-info.txt) |
| M144 | Startup call-graph guard against premature address-space activation | [progress note](progress/assembly-m144-progress-info.txt) |
| M145 | Add transition continuity source audit | [progress note](progress/assembly-m145-progress-info.txt) |
| M146 | Define BSP transition state snapshot ABI | [progress note](progress/assembly-m146-progress-info.txt) |
| M147 | Define live transition mapping policies | [progress note](progress/assembly-m147-progress-info.txt) |
| M148 | Define shared BSP descriptor ABI constants | [progress note](progress/assembly-m148-progress-info.txt) |
| M149 | Extend live BSP transition snapshot with paging and segment base state | [progress note](progress/assembly-m149-progress-info.txt) |
| M150 | Add incompatible CPU mode error code | [progress note](progress/assembly-m150-progress-info.txt) |
| M151 | Revalidate live PAT and MTRR registers against captured cache policy | [progress note](progress/assembly-m151-progress-info.txt) |
| M152 | Expose exact emergency exception path code and data extents | [progress note](progress/assembly-m152-progress-info.txt) |
| M153 | Emit explicit serial marker when hardware NMI vector 2 is dispatched | [progress note](progress/assembly-m153-progress-info.txt) |
| M154 | Identify vector-18 machine-check fatal dispatch | [progress note](progress/assembly-m154-progress-info.txt) |
| M155 | Integrate sealed transition precondition generation snapshot | [progress note](progress/assembly-m155-progress-info.txt) |
| M156 | Identify vector-8 double-fault fatal dispatch | [progress note](progress/assembly-m156-progress-info.txt) |
| M157 | Add isolated double-fault trigger instruction sequence | [progress note](progress/assembly-m157-progress-info.txt) |
| M158 | Reconcile README with current native and QEMU validation | [progress note](progress/assembly-m158-progress-info.txt) |
| M159 | Gate activation readiness on sealed transition preconditions | [progress note](progress/assembly-m159-progress-info.txt) |
| M160 | Compose fatal exception-path audit into activation preconditions | [progress note](progress/assembly-m160-progress-info.txt) |
| M161 | Add aligned contiguous physical page allocation | [progress note](progress/assembly-m161-progress-info.txt) |
| M162 | Qemu page allocation runtime smoke | branch work/m162-qemu-page-allocation-runtime-smoke |
| M163 | Zero-extend boot-map range capacity | main commits |
| M164 | Exercise live allocator allocation and release | [progress note](progress/assembly-m164-progress-info.txt) |
| M165 | Add live AP resource reservation smoke | [progress note](progress/assembly-m165-progress-info.txt) |
| M166 | Preflight access registry storage for AP zero gate | [progress note](progress/assembly-m166-progress-info.txt) |
| M167 | Runtime-check inactive-space active-root rejection | [progress note](progress/assembly-m167-progress-info.txt) |
| M168 | Define inactive-root runtime smoke context | [progress note](progress/assembly-m168-progress-info.txt) |
| M169 | Commit first verified mapping in inactive root | [progress note](progress/assembly-m169-progress-info.txt) |
| M170 | Verify contiguous two-page inactive mappings | [progress note](progress/assembly-m170-progress-info.txt) |
| M171 | Unmap two-page inactive root and reclaim tables | [progress note](progress/assembly-m171-progress-info.txt) |
| M172 | Verify three-page interior unmap split and table reclamation | [progress note](progress/assembly-m172-progress-info.txt) |
| M173 | Map disjoint ranges and unmap them independently | [progress note](progress/assembly-m173-progress-info.txt) |
| M174 | Strengthen direct-map installer assembly contract tests | [progress note](progress/assembly-m174-progress-info.txt) |
| M175 | Add composite mapping-owner context for boot ledger | [progress note](progress/assembly-m175-progress-info.txt) |
| M176 | Gate startup on software activation readiness | [progress note](progress/assembly-m176-progress-info.txt) |
| M177 | Correct direct-map range record validation | [progress note](progress/assembly-m177-progress-info.txt) |
| M178 | Kernel-root inventory handoff preflight | [progress note](progress/assembly-m178-progress-info.txt) |
| M179 | BSP kernel-root CR3 activation | [progress note](progress/assembly-m179-progress-info.txt) |
| M180 | Post-activation kernel-root self-walk | [progress note](progress/assembly-m180-progress-info.txt) |
| M181 | Firmware isolation after activation | [progress note](progress/assembly-m181-progress-info.txt) |
| M182 | Firmware-table aperture (hash-slot model, resolver, verification) — CLOSED, not required by the roadmap; #61/#63/#64/#71 reverted for failing checks | main commits |

| M183 | BSP APIC timer-vector dispatch and one-second serial tick gate | [progress note](progress/assembly-m183-progress-info.txt) |
| M184 | Bound PIT channel-2 polling in the APIC timer reference window | docs/progress + main commits |
| M185 | Recoverable kernel breakpoint exception and QEMU IRETQ smoke | [progress note](progress/assembly-m185-progress-info.txt) |
| M186 | Remove GitHub CLI dependency from hourly auto-merge workflow | [progress note](progress/assembly-m186-progress-info.txt) |
| M187 | Preemptive BSP scheduler with two alternating kernel threads | [progress note](progress/assembly-m187-progress-info.txt) |
| M188 | Bounded BSP TLB IPI transport and real self-delivery smoke | [progress note](progress/assembly-m188-progress-info.txt) |
| M189 | Bounded AP INIT assert/deassert transport and QEMU delivery smoke | [progress note](progress/assembly-m189-progress-info.txt) |
| M190 | Bounded xAPIC/x2APIC SIPI delivery for a prepared trampoline mailbox | [progress note](progress/assembly-m190-progress-info.txt) |
| M191 | Retain first AP stack and CPU-local extents during BSP startup | [progress note](progress/assembly-m191-progress-info.txt) |
| M192 | Map and initialize first AP startup resources in inactive kernel root | [progress note](progress/assembly-m192-progress-info.txt) |
| M193 | Bind AP resources to a real entry and publish a validated READY trampoline mailbox | [progress note](progress/assembly-m193-progress-info.txt) |
| M194 | Launch the first AP with SIPI and verify its long-mode ARRIVED record | [progress note](progress/assembly-m194-progress-info.txt) |
| M195 | Install AP-local GDT/TSS/IST state and load the shared IDT | [progress note](progress/assembly-m195-progress-info.txt) |
| M196 | Require AP-local PAT/MTRR and root/resource qualification before ARRIVED | [progress note](progress/assembly-m196-progress-info.txt) |
| M197 | Initialize AP-local scheduler context before CPU admission | [progress note](progress/assembly-m197-progress-info.txt) |
| M198 | Build and enter the AP-local initial idle-thread IRET frame | [progress note](progress/assembly-m198-progress-info.txt) |
| M199 | Admit the first AP online after TLB-IPI readiness and enable interrupts | [progress note](progress/assembly-m199-progress-info.txt) |
| M200 | Deliver a real remote global TLB invalidation and verify AP acknowledgement | [progress note](progress/assembly-m200-progress-info.txt) |
| M201 | Deliver and count a real AP-local periodic timer interrupt on vector 33 | [progress note](progress/assembly-m201-progress-info.txt) |
| M202 | Run two AP-local kernel threads with preemptive vector-33 dispatch | [progress note](progress/assembly-m202-progress-info.txt) |
| M203 | Reserve distinct startup stacks and CPU-local extents for every enabled AP | [progress note](progress/assembly-m203-progress-info.txt) |
| M204 | Map, launch, admit, and schedule every enabled AP | [progress note](progress/assembly-m204-progress-info.txt) |
| M205 | Validate bounded static ELF64 ET_EXEC load plans | [progress note](progress/assembly-m205-progress-info.txt) |
| M206 | Build disjoint 4-KiB user mapping extents from validated ELF64 segments | [progress note](progress/assembly-m206-progress-info.txt) |
| M207 | Verify user RX and RW+NX mappings in a private inactive root | [progress note](progress/assembly-m207-progress-info.txt) |
| M208 | Allocate and populate physical backing for validated ELF64 page plans | [progress note](progress/assembly-m208-progress-info.txt) |
| M209 | Map populated ELF64 backing in a private inactive process root and reclaim it | [progress note](progress/assembly-m209-progress-info.txt) |
| M210 | Prepare guarded stack and SysV process ABI; retain a process root with verified supervisor direct/identity mappings; prepare DPL3 descriptors/TSS | [progress note](progress/assembly-m210-progress-info.txt) |
| M211 | In progress: execute a BSP-only CPL3 entry/exit round trip through vector 0x80, return to the kernel root, and prove root-set/SMP ownership remains coherent | [progress note](progress/assembly-m211-progress-info.txt) |
| M212 | In progress: print the fixed hello buffer from CPL3, then exit with status 42; require literal output and restored kernel-root proof for QEMU READY | [progress note](progress/assembly-m212-progress-info.txt) |
| M213 | In progress: make the CPL3 fixture validate the returned write byte count before exit; update the exit return-site contract | [progress note](progress/assembly-m213-progress-info.txt) |
| M214 | In progress: QEMU-test the CPL3 bad write-return branch using an isolated patched ESP; require #UD at the expected user RIP before exit | [progress note](progress/assembly-m214-progress-info.txt) |
| M215 | In progress: prove the M214 #UD originated at CPL3 by requiring saved CS selector 0x23; include the CS diagnostic in the candidate-root fault-path audit | [progress note](progress/assembly-m215-progress-info.txt) |
| M216 | In progress: QEMU-test rejection of an invalid CPL3 exit status using an isolated patched ESP; require #UD at user RIP 0x400024 with saved CS 0x23 | [progress note](progress/assembly-m216-progress-info.txt) |
| M217 | Repair main after red merges: CPL0 user-exit return frame, exit-status rejection to CPL3, CRLF-safe report reads, stale tests; Stage 4 done | main commits |
| M218 | Discover the NVMe controller and report its 64-bit BAR0; QEMU gets an emulated NVMe drive | main commits |
| M219 | Run NVMe discovery before the MMIO registry and claim BAR0 register/doorbell pages as exclusive UC MMIO (alias-guarded, mapping pre-authorized) | main commits |
| M220 | Map the claimed NVMe BAR0 register page UC in the kernel root (guarded ledger transaction) and read CAP/VS after CR3 handoff | main commits |
| M221 | Map the NVMe doorbell page, enable bus mastering, reset/enable the controller with a 16-entry admin queue pair, and complete Identify Controller by polling | main commits |
| M222 | Create polled NVMe I/O queue pair 1 and read LBA 0 of namespace 1; the boot test checks a known signature from a raw NVMe test image | main commits |
| M223 | Write a known pattern to NVMe LBA 1, read it back into a cleared buffer, and verify it byte-for-byte | main commits |
| M224 | Attach a reproducible 16 MiB ext4 fixture as the NVMe namespace and validate its superblock (magic, block size, label) from the kernel | main commits |
| M225 | Reusable polled NVMe reader; walk ext4 group descriptor, root inode extent, and directory entries to read /hello.txt; pin fixture ctime for byte-identical regeneration | main commits |
| M226 | Overwrite /hello.txt in place through ext4 (data block only), re-walk the filesystem, and verify the new contents; Stage 5 done | main commits |
| M227 | Enable the Linux x86-64 SYSCALL entry (EFER.SCE/STAR/LSTAR/SFMASK) on the TSS.RSP0 stack; the user fixture now calls write/exit with SYSCALL (Stage 6 start) | main commits |
| M228 | Generic Linux x86-64 syscall table: write(1/2) with PT_LOAD range check (-EBADF/-EFAULT), exit/exit_group with 8-bit status reporting, -ENOSYS for the rest; fixture now uses the real Linux ABI | main commits |
| M229 | Identity syscalls for the single process: getpid/gettid return 1; getppid, getuid, getgid, geteuid, getegid return 0 | main commits |
| M230 | brk query: returns the page-aligned end of the image PT_LOADs (stack excluded); growth requests get the unchanged break, the Linux failure convention | main commits |
| M231 | The CPL3 fixture now calls getpid and traps unless it returns 1, so QEMU boot tests exercise the identity syscalls end to end | main commits |
| M232 | uname writes a Linux struct utsname (sysname Linux, machine x86_64) into a writable user PT_LOAD, else -EFAULT; the fixture calls it on its stack | main commits |
| M233 | arch_prctl ARCH_SET_FS/ARCH_GET_FS for libc TLS (user-half check, -EPERM/-EFAULT/-EINVAL); kernel FS base restored at exit; the fixture sets FS to its stack and reads fs:[0] back | main commits |
| M234 | TSC calibrated against 50 ms of PIT channel 2 at boot; clock_gettime(CLOCK_MONOTONIC/RAW/BOOTTIME) returns a timespec from the TSC (-EINVAL/-EFAULT otherwise); the fixture checks tv_nsec < 1e9 | main commits |
| M235 | CLOCK_REALTIME: the CMOS RTC (BCD or binary, 12- or 24-hour, assumed UTC, years 2000-2099) is read at boot and added to the monotonic clock; the fixture checks the wall clock is past 2023 | main commits |
| M236 | Thread-startup bookkeeping: set_tid_address records clear_child_tid and returns TID 1; set_robust_list records the head (size must be 24, else -EINVAL); the fixture calls set_tid_address | main commits |
| M237 | getrandom from RDRAND (10 retries per word; short reads at 4096 bytes; -EINVAL bad flags, -EFAULT, -ENOSYS without RDRAND, -EAGAIN if RDRAND stays empty); the fixture requests 16 bytes | main commits |
| M238 | brk grows and shrinks inside a 64 KiB zero-fill heap PT_LOAD mapped at load time (growth zero-fills; out-of-range requests keep the break); the fixture grows the break one page and writes to it | main commits |
| M239 | Anonymous mmap (MAP_PRIVATE|MAP_ANONYMOUS, RW) bump-allocates zeroed pages from a 256 KiB reserve PT_LOAD (-EINVAL/-ENOMEM otherwise); munmap validates ranges without reuse yet; the fixture maps a page and writes to it | main commits |
| M240 | writev to the console (fd 1/2; every iovec and buffer validated before output; -EBADF/-EINVAL/-EFAULT) and ioctl -ENOTTY for fds 0-2; the fixture calls writev with an empty iovec | main commits |
| M241 | Signal bookkeeping: rt_sigaction stores 64 per-signal k_sigaction records (old copied out first; SIGKILL/SIGSTOP refused) and rt_sigprocmask tracks BLOCK/UNBLOCK/SETMASK with KILL/STOP unblockable; delivery is still to come; the fixture queries the mask | main commits |
| M242 | sched_yield returns 0; nanosleep validates the timespec (-EFAULT/-EINVAL) and spins on the calibrated TSC until the deadline (single user process, no user scheduler yet); the fixture sleeps 1 ms | main commits |
| M243 | prlimit64 reports fixed resource limits for the single process (RLIMIT_STACK = the mapped stack, RLIMIT_NOFILE = 1024, others RLIM_INFINITY); other pids get -ESRCH, bad resources -EINVAL, setting limits -EPERM, a bad old-limit buffer -EFAULT | main commits |
| M244 | getcwd reports "/" (no filesystem yet) with length 2 including the NUL; a size below 2 gets -ERANGE and a buffer outside writable segments -EFAULT | main commits |
| M245 | With no filesystem yet, open, openat, access, faccessat, readlink and readlinkat report -ENOENT; close accepts fds 0-2 (they stay usable) and returns -EBADF for anything else | main commits |
| M246 | fstat on fds 0-2 reports a terminal (S_IFCHR, /dev/pts/0 rdev, 1024-byte blksize) so libc line-buffers stdout; lseek on them returns -ESPIPE; other fds get -EBADF and a bad stat buffer -EFAULT | main commits |
| M247 | read on fds 0-2 reports end of input (no input device yet; the buffer must start in a writable segment); mprotect and madvise accept page-aligned requests as no-ops (-EINVAL if unaligned) | main commits |
| M248 | futex for the single user thread: FUTEX_WAKE wakes nobody (0); FUTEX_WAIT returns -EAGAIN when the word differs and -ETIMEDOUT when it matches (no other thread could wake it), with -EINVAL/-EFAULT for unaligned or unreadable words; other ops -ENOSYS | main commits |
| M249 | sigaltstack records the alternate signal stack (disabled until set; SS_DISABLE clears it) and reports the previous one; unknown flags -EINVAL, a stack below MINSIGSTKSZ -ENOMEM, unreadable or unwritable stack_t -EFAULT (signals are still not delivered) | main commits |
| M250 | poll reports stdout/stderr as writable (POLLOUT), stdin as never ready (no input device, so the timeout is not waited out), POLLNVAL for fds above 2 and ignores negative fds; returns the ready count, -EINVAL above 1024 fds, -EFAULT for an unwritable array | main commits |
| M251 | getrusage (SELF/CHILDREN/THREAD) reports zeroed usage (no CPU-time accounting yet); sched_getaffinity reports CPU 0 only and returns the 8 mask bytes written; -EINVAL for bad who or a mask length that is short or not a multiple of 8, -ESRCH for other pids, -EFAULT for bad buffers | main commits |
| M252 | fcntl on fds 0-2: F_GETFL reports O_RDWR, F_GETFD/F_SETFD succeed, other commands -EINVAL, other fds -EBADF; umask swaps the file-creation mask (default 022) and returns the previous one | main commits |
| M253 | sysinfo reports uptime from the calibrated TSC, total/free RAM from the page allocator (mem_unit = one 4 KiB page) and one process; load averages, swap and shared/buffer RAM are zero; a bad buffer gets -EFAULT | main commits |
| M254 | times zeroes struct tms (no CPU accounting) and returns USER_HZ ticks since TSC calibration; getpgrp, getpgid and getsid report pid 1 (the process leads its own group and session), -ESRCH for other pids | main commits |
| M255 | clock_getres reports 1 ns for REALTIME, MONOTONIC, MONOTONIC_RAW and BOOTTIME (-EINVAL otherwise); time returns RTC boot epoch plus TSC uptime in seconds and stores it at a non-null tloc; bad buffers get -EFAULT | main commits |
| M256 | gettimeofday reports RTC boot epoch plus TSC uptime as seconds and microseconds; a non-null timezone is zeroed (UTC); either pointer outside writable segments gets -EFAULT | main commits |
| M257 | clock_nanosleep on REALTIME/MONOTONIC/MONOTONIC_RAW/BOOTTIME: relative requests reuse the nanosleep TSC spin; TIMER_ABSTIME spins until the clock reaches the deadline (returns at once if it has passed); bad clocks, flags or timespecs -EINVAL | main commits |
| M258 | pread64 and pwrite64 on fds 0-2 return -ESPIPE (a terminal cannot seek); readv on fds 0-2 reports end of input (-EINVAL above 1024 iovecs); other fds -EBADF | main commits |
| M259 | kill, tkill and tgkill accept only the single process (pid/tid 1; kill also 0 and -1): signal 0 probes existence and returns 0, real signals return -ENOSYS until delivery exists, signals above 64 -EINVAL, other targets -ESRCH | main commits |
| M260 | Signals sent to self take their default action: SIG_IGN and default-ignore signals (SIGCHLD, SIGCONT, SIGURG, SIGWINCH) and stop signals (no job control yet) are discarded; default-terminate signals end the process with exit status 128+signal; signals with an installed handler still return -ENOSYS; kill(-1) now finds no target (-ESRCH), as it excludes the caller | main commits |
| M261 | Fix an intermittent boot-test failure (about 1 in 40 runs): the A-B scheduler proof counted output changes in total, so a repeated line (A B B A B) could still reach four changes and report A-B-A-B while the log held no such run; a repeated line now restarts the count, so the report requires five strictly alternating lines | main commits |
| M262 | dup, dup2, dup3: descriptors 0-2 are one console, so dup2/dup3 among them return newfd; dup and targets above 2 return -EMFILE (no descriptor table yet); bad oldfd returns -EBADF; dup3 rejects oldfd == newfd and flags other than O_CLOEXEC with -EINVAL | main commits |
| M263 | rt_sigpending: self-sent signals take effect at once, so the pending set is always empty; writes sigsetsize zero bytes (0 to 8), -EINVAL above 8, -EFAULT for an unwritable set | main commits |
| M264 | getpriority, setpriority: one process (pid and pgrp 1 or 0, uid 0 for PRIO_USER) with one nice value clamped to [-20, 19]; getpriority returns 20 - nice; bad which is -EINVAL, other targets -ESRCH | main commits |
| M265 | sched_getscheduler, sched_getparam, sched_get_priority_max/min: the one process runs under SCHED_OTHER with static priority 0; FIFO/RR report 1..99, OTHER/BATCH/IDLE 0, unknown policies -EINVAL; other pids -ESRCH, negative pid or NULL param -EINVAL | main commits |
| M266 | prctl PR_SET_NAME / PR_GET_NAME: a 16-byte task name (at most 15 characters, NUL-padded, default "init"); unreadable or unwritable name buffers return -EFAULT, other options -EINVAL | main commits |
| M267 | getresuid, getresgid, getgroups: real, effective and saved IDs are all 0 (root), with every pointer checked before any write (-EFAULT); root has no supplementary groups, so getgroups returns 0 (negative size -EINVAL) | main commits |
| M268 | getrlimit, setrlimit: the old rlimit calls share the fixed prlimit64 limits from M243 (stack size, NOFILE 1024, the rest RLIM_INFINITY); setrlimit returns -EPERM as limits cannot change yet; bad resource -EINVAL, unwritable rlim -EFAULT | main commits |
| M269 | wait4, waitid: the one process has no children, so valid calls return -ECHILD; unknown option bits, an idtype above P_PIDFD, or waitid without WEXITED/WSTOPPED/WCONTINUED return -EINVAL | main commits |
| M270 | newfstatat: an empty path with AT_EMPTY_PATH is fstat(dirfd) (the terminal stat for fds 0-2, -EBADF otherwise), which is how current glibc implements fstat; any other path is -ENOENT (no filesystem yet); unknown flags -EINVAL, unreadable path -EFAULT | main commits |
| M271 | statx: same path rules as newfstatat (empty path with AT_EMPTY_PATH on fds 0-2, else -ENOENT/-EBADF); fills the 256-byte statx with the basic stats of the terminal (mode 020620, rdev 136:0, blksize 1024, nlink 1); bad flags, AT_STATX_SYNC_TYPE 0x6000 or the reserved mask bit -EINVAL | main commits |
| M272 | getcpu: the process runs on CPU 0, NUMA node 0; each non-NULL pointer receives 0 and an unwritable one returns -EFAULT | main commits |
| M273 | membarrier: one CPU, so a valid barrier is already satisfied; QUERY returns GLOBAL and PRIVATE_EXPEDITED (25), PRIVATE_EXPEDITED needs REGISTER_PRIVATE_EXPEDITED first (-EPERM before), other commands or non-zero flags -EINVAL | main commits |
| M274 | sched_setaffinity: only CPU 0 exists, so a mask that includes it is accepted and one without it (or len 0) is -EINVAL; other pids -ESRCH; at most 8 bytes of the mask are read (-EFAULT if unreadable) | main commits |
| M275 | sched_setscheduler, sched_setparam: SCHED_OTHER, BATCH and IDLE with priority 0 are recorded and reported by sched_getscheduler (SCHED_RESET_ON_FORK accepted); there is no real-time class yet, so a valid FIFO/RR request (priority 1..99) is -EPERM; bad policy, priority or NULL param -EINVAL, other pids -ESRCH | main commits |
| M276 | setsid, setpgid: the one process (pid 1) already leads its session and group, and a session leader can neither start a new session nor change group, so both return -EPERM; setpgid with another pid is -ESRCH, a negative pgid -EINVAL | main commits |
| M277 | personality: any 32-bit persona is stored and the previous one returned (PER_LINUX at start); 0xFFFFFFFF only queries | main commits |
| M278 | mlock, munlock, mlock2, mlockall, munlockall: nothing is ever paged out, so every user page is already resident and these are validated no-ops; the page-rounded range must be mapped (-ENOMEM), wrap-around or bad flags are -EINVAL, and mlockall needs MCL_CURRENT or MCL_FUTURE | main commits |
| M279 | msync: all user memory is anonymous, so a valid request has nothing to write back; addr must be page-aligned and MS_ASYNC excludes MS_SYNC (-EINVAL), and the page-rounded range must be mapped (-ENOMEM) | main commits |
| M280 | capget: root holds every capability (0..40) effective and permitted, none inheritable; only version 3 headers are served (another version gets version 3 written back and -EINVAL, the libcap probe); NULL data is a valid probe; other pids -ESRCH, negative pid -EINVAL | main commits |
| M281 | capset: the process may only drop capabilities, as Linux allows root: permitted can only shrink, effective must stay within the new permitted set, and without CAP_SETPCAP inheritable stays within the old inheritable or permitted (-EPERM otherwise); other pids -EPERM; capget reports the current sets | main commits |
| M282 | prctl PDEATHSIG, DUMPABLE, NO_NEW_PRIVS, CAPBSET_READ (the options browser sandboxes use): PDEATHSIG stores a signal 0..64 and reads it back, DUMPABLE starts at 1 and takes 0 or 1, NO_NEW_PRIVS is sticky and needs its unused arguments zero, CAPBSET_READ reports capabilities 0..40 in the bounding set; out-of-range values -EINVAL | main commits |
| M283 | Terminal ioctls on fds 0-2, matching the fstat terminal (M246) so isatty and line buffering agree: TCGETS/TCSETS/TCSETSW/TCSETSF read and replace a stored termios (sane serial defaults: ICRNL, IXON, OPOST, ONLCR, B38400 CS8, ICANON, ECHO, ISIG), TIOCGWINSZ reports 24x80, TIOCGPGRP group 1; other requests -ENOTTY, bad pointers -EFAULT | main commits |
| M284 | More terminal ioctls: TIOCSWINSZ stores the window size that TIOCGWINSZ then reports, TIOCSPGRP accepts the one group (1) and refuses others with -EPERM (negative -EINVAL), TIOCGSID reports session 1, FIONREAD reports no pending input | main commits |
| M285 | Descriptor table: descriptors are real numbers 0-1023 (the RLIMIT_NOFILE limit) over the one console terminal; dup takes the lowest free number, dup2/dup3 replace newfd, close frees the number for reuse, fcntl F_DUPFD/F_DUPFD_CLOEXEC allocate from arg upward and F_GETFD/F_SETFD keep each descriptor's close-on-exec flag; every syscall that takes a descriptor (read, write, readv, writev, lseek, fstat, newfstatat, statx, ioctl, fcntl, poll) checks the table, and fd 0 now accepts writes like a real O_RDWR terminal | main commits |
| M286 | pipe, pipe2: up to 8 pipes of 4096 bytes over the descriptor table, each end shared by dup/dup2/dup3/F_DUPFD and freed with its last descriptor; read drains bytes (end of file once no writer is left), write appends (short when nearly full); a read end refuses writes and a write end reads (-EBADF); with no reader, write raises SIGPIPE (default action ends the process with 141, ignored or handled gives -EPIPE); an empty or full pipe that would block forever (one thread) reports -EAGAIN; pipe2 takes O_CLOEXEC and O_NONBLOCK, F_GETFL reports O_RDONLY/O_WRONLY and O_NONBLOCK, pipes are not terminals (-ENOTTY) | main commits |
| M287 | Pipes complete: fstat, newfstatat and statx report a pipe end as a FIFO (S_IFIFO 0600, blksize 4096); poll reports a read end readable with buffered bytes and POLLHUP once no writer is left, a write end writable with free space and POLLERR once no reader is left; readv scatters pipe bytes over the iovecs and writev gathers into the pipe (with SIGPIPE, -EAGAIN and short counts as write); FIONREAD counts buffered bytes; F_SETFL sets or clears O_NONBLOCK on a pipe end | main commits |
| M288 | eventfd/eventfd2: 8 counter objects as descriptors (read/write, EFD_SEMAPHORE, EFD_NONBLOCK, poll, fstat/statx anon inode, F_GETFL/F_SETFL, ENOTTY ioctl, EINVAL readv/writev) | main commits |
| M289 | fsync/fdatasync (EINVAL on tty, pipe, eventfd), sync, syncfs, flock (single-process locks always granted) | main commits |
| M290 | ftruncate (EINVAL on non-files) and mincore (every mapped page resident; EINVAL/EFAULT/ENOMEM checks) | main commits |
| M291 | chdir (ENOENT, no filesystem yet) and fchdir (ENOTDIR on every descriptor) | main commits |
| M292 | sched_rr_get_interval (zero quantum; EINVAL/ESRCH/EFAULT checks) | main commits |
| M293 | ioprio_get/ioprio_set (one I/O priority; NONE/BE/IDLE classes, RT is EPERM; EINVAL/ESRCH checks) | main commits |
| M294 | get_robust_list (recorded head and 24-byte size for this process; ESRCH/EFAULT) | main commits |
| M295 | Credentials: setuid/setgid with real/effective/saved IDs, getuid/geteuid/getgid/getegid/getresuid/getresgid read them, Linux capability drop on leaving uid 0 | main commits |
| M296 | setgroups 116 stores up to 32 supplementary groups (CAP_SETGID, EINVAL/ENOMEM/EFAULT); getgroups returns them | main commits |
| M297 | setresuid 117 / setresgid 119 set real/effective/saved IDs (-1 keeps; unprivileged only to current IDs, else EPERM) with setuid capability rules | main commits |
| M298 | setreuid 113 / setregid 114 with Linux permission and saved-ID rules plus setuid capability drops | main commits |
| M299 | setfsuid 122 / setfsgid 123 return the old fs ID; change with capability or to a current ID; set*id resets fs ID to effective | main commits |
| M300 | rseq 334 registers one 32-byte-aligned area (EINVAL/EFAULT/EBUSY/EPERM rules, flag 1 unregisters) and writes cpu_id_start/cpu_id = 0 | main commits |
| M301 | prctl PR_GET_KEEPCAPS 7 / PR_SET_KEEPCAPS 8; with keepcaps set, losing every 0 uid keeps permitted capabilities | main commits |
| M302 | prctl PR_SET/GET_TIMERSLACK 29/30 (50 us default) and PR_SET/GET_CHILD_SUBREAPER 36/37 | main commits |
| M303 | prctl PR_SET/GET_THP_DISABLE 41/42 (unused args must be 0) and PR_GET_SECCOMP 21 = 0 | main commits |
| M304 | ID validation from review: setfsuid/setfsgid(-1) is a no-op, setgroups rejects -1 gids, setres*id/setre*id with all -1 keep the fs ID | main commits |
| M305 | Pipe write fixes from review: zero-byte write succeeds without readers; writes up to PIPE_BUF are atomic (all or EAGAIN) | main commits |
| M306 | futex FUTEX_WAKE validates the address: unaligned EINVAL, unreadable shared futex EFAULT (private skips the check, as Linux) | main commits |
| M307 | readv reads the iovec array before reporting end of input or EAGAIN; an unreadable array is EFAULT | main commits |
| M308 | newfstatat/statx read a nonempty path to its NUL before ENOENT: unreadable byte EFAULT, no NUL in PATH_MAX ENAMETOOLONG | main commits |
| M309 | open/access/chdir/readlink/openat/readlinkat/faccessat read their path to its NUL before ENOENT (EFAULT/ENAMETOOLONG) | main commits |
| M310 | writev to a pipe: a total up to PIPE_BUF is all or EAGAIN, like write (M305) | main commits |
| M311 | close_range 436: close (or CLOSE_RANGE_CLOEXEC mark) every open fd in [first, last]; UNSHARE no-op; bad flags or first > last EINVAL | main commits |
| M312 | preadv 295 / pwritev 296: negative position EINVAL, closed fd EBADF, else ESPIPE (no seekable files yet) | main commits |
| M313 | pkey_alloc returns ENOSPC (EINVAL for bad flags/rights), pkey_free returns EINVAL, pkey_mprotect with pkey -1 behaves as mprotect and otherwise EINVAL | main commits |
| M314 | sethostname/setdomainname (CAP_SYS_ADMIN, at most 64 bytes, EFAULT on unreadable name) update a live utsname that uname returns | main commits |
| M315 | syslog over an empty kernel log: SIZE_BUFFER returns 4096, READ_ALL is unprivileged and validates buf/len, other actions need CAP_SYSLOG, unknown actions EINVAL | main commits |
| M316 | vhangup needs CAP_SYS_TTY_CONFIG (else EPERM) and otherwise succeeds on the single-session console | main commits |
| M317 | acct needs CAP_SYS_PACCT; acct(NULL) returns 0; a path is scanned (EFAULT/ENAMETOOLONG) and otherwise ENOENT | main commits |
| M318 | swapon/swapoff/umount2 need CAP_SYS_ADMIN (umount2 rejects unknown flags first) and scan their path to ENOENT | main commits |
| M319 | chroot scans its path to ENOENT; pivot_root needs CAP_SYS_ADMIN then scans new_root to ENOENT | main commits |
| M320 | fadvise64 returns ESPIPE on pipes and EINVAL on the console/eventfds; readahead returns EBADF for closed or write-only fds and otherwise EINVAL (no regular files) | main commits |
| M321 | sync_file_range (EBADF, EINVAL for bad flags/range, else ESPIPE) and fallocate (EBADF, EINVAL, EOPNOTSUPP, pipe EBADF/ESPIPE, else ENODEV) with no regular files | main commits |
| M322 | unshare accepts the no-op VM/FS/FILES/SIGHAND/THREAD/SYSVSEM flags and rejects namespace or unknown bits with EINVAL; setns returns EBADF or EINVAL (no namespace fds) | main commits |
| M323 | init_module/finit_module/delete_module need CAP_SYS_MODULE; with no loader they return ENOEXEC (after length/EFAULT checks), EINVAL/EBADF, and EFAULT/ENOENT | main commits |
| M324 | reboot needs CAP_SYS_BOOT and the Linux magic numbers; CAD_ON/CAD_OFF set the Ctrl-Alt-Del flag; KEXEC is EINVAL; restart/halt/power-off/suspend return ENOSYS for now | main commits |
| M325 | mknod/mknodat check the file type first (directory EPERM, unknown EINVAL), then scan the path to ENOENT | main commits |
| M326 | clock_settime(CLOCK_REALTIME) with CAP_SYS_TIME moves the boot epoch so the realtime clock reads the new time (whole seconds); other clocks, bad timespecs EINVAL; unreadable EFAULT | main commits |
| M327 | settimeofday checks EFAULT, tv EINVAL, CAP_SYS_TIME, then tz_minuteswest within +-15h; tv sets CLOCK_REALTIME, tz is stored and returned by gettimeofday | main commits |
| M328 | adjtimex reads the clock state (STA_UNSYNC, max errors, 10 ms tick, current wall time) and returns TIME_ERROR; nonzero modes need CAP_SYS_TIME and are EINVAL for now | main commits |
| M329 | clock_adjtime: CLOCK_REALTIME behaves as adjtimex; other clocks EOPNOTSUPP; invalid ids EINVAL | main commits |
| M330 | kcmp: pids other than 0/1 ESRCH, bad type EINVAL, non-file resources equal (0), KCMP_FILE compares descriptor state (0 same file, 1/2 ordered, EBADF closed) | main commits |
| M331 | get_mempolicy and set_mempolicy for one NUMA node | main commits |
| M332 | mbind for one NUMA node (validates range and nodemask, keeps task policy) | main commits |
| M333 | migrate_pages for one NUMA node (pid and nodemask checks, moves nothing) | main commits |
| M334 | move_pages for one NUMA node (per-page status, MOVE_ALL needs CAP_SYS_NICE) | main commits |
| M335 | set_mempolicy_home_node for one NUMA node | main commits |
| M336 | pidfd_send_signal, pidfd_getfd and process_mrelease (flags -EINVAL, no pidfds so -EBADF) | main commits |
| M337 | mseal (flags and alignment -EINVAL, unmapped range -ENOMEM) | main commits |
| M338 | quotactl (bad quota type -EINVAL, Q_SYNC all is 0, device path -ENOENT) | main commits |
| M339 | uselib (path lookup to -ENOENT) and ustat (-EINVAL, no block devices) | main commits |
| M340 | sysfs with no registered filesystem types | main commits |
| M341 | name_to_handle_at (-ENOENT) and open_by_handle_at (CAP_DAC_READ_SEARCH, -EBADF, -ESTALE) | main commits |
| M342 | faccessat2 and fchmodat2 (mode/flag -EINVAL, then path -ENOENT) | main commits |
| M343 | mount_setattr (flag/size checks, E2BIG, then path -ENOENT) | main commits |
| M344 | openat2 (open_how size, flags, mode and resolve checks, then path -ENOENT) | main commits |
| M345 | lsm_get_self_attr and lsm_list_modules with no security modules | main commits |
| M346 | statmount and listmount with nothing mounted | main commits |
| M347 | futex_wake (futex2 flag, alignment and mask checks; no waiters) | main commits |
| M348 | futex_requeue (futex_waitv validation; no waiters) | main commits |
| M349 | process_madvise (flags/vlen -EINVAL, iovec -EFAULT, no pidfds -EBADF) | main commits |
| M350 | cachestat (range/flags/fd checks, all counters 0) | main commits |
| M351 | Landlock syscalls report -EOPNOTSUPP (not built in) | main commits |
| M352 | map_shadow_stack reports -EOPNOTSUPP (no user shadow stacks) | main commits |
| M353 | copy_file_range (flags -EINVAL, closed fds -EBADF, else -EXDEV so callers fall back to read/write) | main commits |
| M354 | perf_event_open (flags -EINVAL, attr -EFAULT, no event sources so -ENOENT) | main commits |
| M355 | kexec_load / kexec_file_load (CAP_SYS_BOOT -EPERM, argument checks, no image loader so -EOPNOTSUPP) | main commits |
| M356 | process_vm_readv / process_vm_writev (flags and counts -EINVAL, other pids -ESRCH, empty vectors 0; copy not yet, -ENOSYS) | main commits |
| M357 | userfaultfd (flags -EINVAL, kernel faults need CAP_SYS_PTRACE -EPERM; descriptor not yet, -ENOSYS) | main commits |
| M358 | remap_file_pages (no shared file mappings, so -EINVAL) | main commits |
| M359 | preadv2 / pwritev2 (unknown RWF flags -EOPNOTSUPP, pos -1 is readv/writev, else preadv/pwritev rules) | main commits |
| M360 | epoll argument checks (create size/flags -EINVAL, fds -EBADF, non-epoll fd -EINVAL; instances not yet, -ENOSYS) | main commits |
| M361 | inotify argument checks (init1 flags and empty masks -EINVAL, fds -EBADF, non-inotify fd -EINVAL; instances not yet, -ENOSYS) | main commits |
| M362 | fanotify argument checks (CAP_SYS_ADMIN -EPERM, init flags -EINVAL, mark fds -EBADF/-EINVAL; groups not yet, -ENOSYS) | main commits |
| M363 | pidfd_open (flags and pid -EINVAL, other pids -ESRCH; pidfds not yet, -ENOSYS) | main commits |
| M364 | clone3 (size -EINVAL/-E2BIG, struct -EFAULT; new tasks not yet, -ENOSYS) | main commits |
| M365 | clone / fork / vfork (bad clone flag combinations -EINVAL; no second task yet, -EAGAIN) | main commits |
| M366 | xattr calls (path forms look up the path, fd forms -EBADF; no xattrs: flistxattr 0, others -EOPNOTSUPP) | main commits |
| M367 | setxattrat/getxattrat/listxattrat/removexattrat (at_flags -EINVAL, AT_EMPTY_PATH acts on dfd, else path lookup) | main commits |
| M368 | bpf (CAP_BPF or CAP_SYS_ADMIN -EPERM, attr size -E2BIG, attr -EFAULT; no BPF, -ENOSYS) | main commits |
| M369 | io_uring_setup/enter/register (entries and params checks; rings not yet, -ENOSYS; non-ring fds -EOPNOTSUPP) | main commits |
| M370 | add_key / request_key / keyctl (payload -E2BIG/-EFAULT, type -EFAULT, unknown keyctl op -EOPNOTSUPP; no keyrings, -ENOSYS) | main commits |
| M371 | futex_wait (futex2 flag/mask/clock -EINVAL, -EFAULT, changed value -EAGAIN, else -ETIMEDOUT on the only thread) | main commits |
| M372 | futex_waitv (flags/nr/clock and per-waiter checks -EINVAL, -EFAULT, changed value -EAGAIN, else -ETIMEDOUT) | main commits |
| M373 | SysV IPC (shm/sem/msg get/ctl/op, semtimedop): no objects, create → ENOSPC, lookup → ENOENT, id ops → EINVAL | main commits |
| M374 | POSIX mqueue (mq_open/unlink/timedsend/timedreceive/notify/getsetattr): no queues, O_CREAT → ENOSPC, lookup → ENOENT, fd ops → EBADF | main commits |
| M375 | Socket syscalls without a network stack: socket/socketpair type checks then EAFNOSUPPORT; fd socket ops EBADF/ENOTSOCK | main commits |
| M376 | iopl/ioperm: range/level EINVAL, dropping is a no-op, raising needs CAP_SYS_RAWIO (EPERM) and is never granted (EOPNOTSUPP) | main commits |
| M377 | Legacy path-mutating calls (truncate/rename/mkdir/rmdir/link/unlink/symlink/chmod/chown/lchown): path read then ENOENT/EFAULT | main commits |
| M378 | *at path-mutating calls (mkdirat/fchmodat/fchownat/unlinkat/renameat/renameat2/linkat/symlinkat): flag EINVAL then path lookup ENOENT/EFAULT | main commits |
| M379 | utime/utimes/futimesat/utimensat: flags EINVAL, path lookup ENOENT/EFAULT, NULL path updates dfd (EBADF if closed) | main commits |
| M380 | fchmod/fchown: closed fd EBADF, fchown(-1,-1) no-op, otherwise EPERM (console/pipe attributes are fixed) | main commits |
| M381 | creat: path read then ENOENT/EFAULT, like open (no writable filesystem yet) | main commits |
| M382 | stat/lstat: path read then ENOENT/EFAULT (no filesystem yet) | main commits |
| M383 | getitimer: which ≤ 2, writable 32-byte itimerval (EFAULT), reads all-zero since no interval timer is armed | main commits |
| M384 | Pin/build static x86-64 BusyBox 1.37.0; generate ext4 NVMe image with `/bin/busybox` and a scripted shell test; add opt-in QEMU runner that records BUSYBOX_NOT_RUN until ext4 path lookup and execve are implemented | [progress note](progress/assembly-m384-progress-info.txt) |
| M385 | Read-only `open`/`openat(AT_FDCWD)` and `read` for ext4 `/hello.txt`; shared open-file offset/refcounts; CPL3 byte-for-byte read regression | [progress note](progress/assembly-m385-progress-info.txt) |
| M386 | `lseek` with SEEK_SET/CUR/END for ext4 `/hello.txt`; negative/overflow handling; CPL3 seek-and-reread regression | [progress note](progress/assembly-m386-progress-info.txt) |
| M387 | `fstat` for opened ext4 `/hello.txt` reports cached inode number, mode, owner, links, size, block size and sector count; CPL3 metadata regression | [progress note](progress/assembly-m387-progress-info.txt) |
| M388 | Validate ext4 root-directory inode type and first-block dirent record lengths, alignment, bounds and exact component names; reject malformed dirent chains in the Python reference tests | [progress note](progress/assembly-m388-progress-info.txt) |
| M389 | Map logical blocks through multiple initialized extents in a validated inline depth-zero ext4 extent leaf, including sparse holes; reject invalid extents and out-of-range logical blocks | [progress note](progress/assembly-m389-progress-info.txt) |
| M390 | Resolve `stat`, `lstat`, and nonempty-path `newfstatat` for cached ext4 `/hello.txt`; support root-relative and absolute path spellings, preserve descriptor-based `AT_EMPTY_PATH` including NULL pathnames, and test stat metadata/path/dirfd errors in the Python model | [progress note](progress/assembly-m390-progress-info.txt) |
| M391 | Open the cached ext4 root directory as a reference-counted fd; resolve the existing `hello.txt` root entry with relative `openat` and bounded slash/dot-component normalization with malformed-dirent `EIO` reporting; root `fstat`, Linux-creator-validated full 32-bit ext4 UID/GID and 48-bit `i_blocks`/`HUGE_FILE` metadata through `fstat`/`statx(AT_EMPTY_PATH)`, general root-path `stat`/`lstat`/`newfstatat`/`statx` replacing the M390 fixed-path slice, explicit ext4 feature gating (`EXTENTS` required; `BIGALLOC` rejected; `CSUM_SEED` requires `METADATA_CSUM`; checksum verification remains unsupported), directory error handling/readiness, shared ext4 open-description status flags through `fcntl(F_GETFL/F_SETFL)`, descriptor-pool exhaustion/reuse, and CPL3 fcntl flag, duplicate-sharing, and lifetime regression, plus bounded `getdents64` enumeration of the single cached root block with Linux dirent64 encoding, shared duplicate cursors, and a CPL3 first-entry regression, plus directory `lseek` for validated root record-boundary cookies | [progress note](progress/assembly-m391-progress-info.txt) |
| M392 | Restore NVMe boot on QEMU 10 and build the pinned BusyBox ext4 fixture on current Linux headers | [progress note](progress/assembly-m392-progress-info.txt) |
| M393 | Walk indexed ext4 extent trees and validate the selected path against parent keys and physical bounds | [progress note](progress/assembly-m393-progress-info.txt) |
| M394 | Read multi-block ext4 root directories with validated lookup, shared getdents64 cookies and directory seeks | [progress note](progress/assembly-m394-progress-info.txt) |
| M395 | Snapshot nested ext4 directories, sparse files and symbolic links in verified driver-owned memory | [progress note](progress/assembly-m395-progress-info.txt) |
| M396 | Resolve paths through the ext4 snapshot: dot components, parents, symlink expansion and Linux path errors, checked against a reference model | [progress note](progress/assembly-m396-progress-info.txt) |
| M397 | Route `stat`, `lstat`, `newfstatat` and `statx` paths through the ext4 snapshot with Linux symlink-follow rules; CPL3 nested-path regression | [progress note](progress/assembly-m397-progress-info.txt) |
| M398 | Open regular files at nested snapshot paths; descriptor-specific read, seek, stat and positional read | [progress note](progress/assembly-m398-progress-info.txt) |

| M399 | Open nested snapshot directories; directory-relative path lookup, metadata, enumeration and seek | [progress note](progress/assembly-m399-progress-info.txt) |

| M400 | Track bootstrap process cwd; chdir, fchdir, getcwd and cwd-relative open/stat | [progress note](progress/assembly-m400-progress-info.txt) |

| M401 | Bounded volatile regular-file write/pwrite64, access modes and shared snapshot contents | [progress note](progress/assembly-m401-progress-info.txt) |

| M402 | Grow and truncate volatile snapshot files with bounded arena backing, zero-filled gaps and O_TRUNC | [progress note](progress/assembly-m402-progress-info.txt) |

| M403 | Bounded volatile regular-file creation via open/openat and creat with O_EXCL, umask and stable directory records | [progress note](progress/assembly-m403-progress-info.txt) |

| M404 | Grow full snapshot directories by a block, preserving directory cookies and rebasing child entries | [progress note](progress/assembly-m404-progress-info.txt) |

| M405 | Unlink individual volatile file/symlink names while preserving hard links, directory cookies and open inode lifetime | [progress note](progress/assembly-m405-progress-info.txt) |

| M406 | Create volatile directories with mkdir/mkdirat, dot records, parent link counts and atomic capacity checks | [progress note](progress/assembly-m406-progress-info.txt) |

| M407 | Remove empty snapshot directories, preserving detached descriptions and parent link counts | [progress note](progress/assembly-m407-progress-info.txt) |

| M408 | Reuse detached inode rows after descriptor, cwd and directory ancestry pins are gone | [progress note](progress/assembly-m408-progress-info.txt) |

| M409 | Reuse detached inode backing with zero-filled replacement files and initialized directories | [progress note](progress/assembly-m409-progress-info.txt) |

| M410 | Reclaim contiguous superseded snapshot relocation ranges for subsequent growth | [progress note](progress/assembly-m410-progress-info.txt) |

| M411 | Integrate directory creation with reclaimed backing and transactional parent/child allocation planning | [progress note](progress/assembly-m411-progress-info.txt) |

| M412 | Rename regular-file and symlink names while preserving open inode descriptions | [progress note](progress/assembly-m412-progress-info.txt) |

| M413 | Rename directories with ancestry checks, parent link updates and retained descriptors | [progress note](progress/assembly-m413-progress-info.txt) |

| M414 | Create hard links with shared inode identity, link counts and bounded directory growth | [progress note](progress/assembly-m414-progress-info.txt) |

| M415 | Create symbolic links and read their targets with bounded transactional backing allocation | [progress note](progress/assembly-m415-progress-info.txt) |

| M416 | Check snapshot inode access using real or filesystem credentials, mode bits and DAC capabilities | [progress note](progress/assembly-m416-progress-info.txt) |

| M417 | Modify shared snapshot inode modes with owner and capability checks | [progress note](progress/assembly-m417-progress-info.txt) |

| M418 | Modify shared snapshot ownership with credential checks and special-bit handling | [progress note](progress/assembly-m418-progress-info.txt) |

| M419 | Enforce snapshot permissions for open, create, truncate and cwd changes | [progress note](progress/assembly-m419-progress-info.txt) |

| M420 | Enforce directory search during snapshot path traversal and symlink expansion | [progress note](progress/assembly-m420-progress-info.txt) |

| M421 | Enforce parent write/search and sticky-directory permissions for namespace mutations | [progress note](progress/assembly-m421-progress-info.txt) |

| M422 | Synchronize in-place writes to the boot-validated file using NVMe FUA and readback | [progress note](progress/assembly-m422-progress-info.txt) |

| M423 | Synchronize multiple mapped regular files through a bounded preflight and NVMe FUA plan | [progress note](progress/assembly-m423-progress-info.txt) |

| M424 | Persist size changes within existing mapped file blocks and update inode CRC32C | [progress note](progress/assembly-m424-progress-info.txt) |

| M425 | Persist sparse zero-filled growth without allocating disk blocks | [progress note](progress/assembly-m425-progress-info.txt) |

| M426 | Allocate one initialized appended extent block and publish checksummed allocation metadata | [progress note](progress/assembly-m426-progress-info.txt) |

| M427 | Stage multiple appended initialized blocks and coalesce adjacent inline extents | [progress note](progress/assembly-m427-progress-info.txt) |

| M428 | Persist a one-block tail release with checked allocation metadata and inode-before-free ordering | [progress note](progress/assembly-m428-progress-info.txt) |

| M429 | Persist multiple mapped tail-block releases in one staged transaction | [progress note](progress/assembly-m429-progress-info.txt) |

| M430 | Persist zero-length and sparse-tail release and grow from an empty inline extent root | [progress note](progress/assembly-m430-progress-info.txt) |

| M431 | Append initialized blocks to an existing single-child depth-one extent tree | [progress note](progress/assembly-m431-progress-info.txt) |

| M432 | Release indexed tail data while retaining a nonempty external leaf | [progress note](progress/assembly-m432-progress-info.txt) |

| M433 | Collapse an emptied single-child external extent leaf into an inline root | [progress note](progress/assembly-m433-progress-info.txt) |

| M434 | Append to the existing rightmost leaf of a multi-child depth-one extent tree | [progress note](progress/assembly-m434-progress-info.txt) |

| M435 | Release data from the rightmost multi-child indexed leaf without removing it | [progress note](progress/assembly-m435-progress-info.txt) |

| M436 | Unlink an emptied rightmost indexed child and release its metadata block | [progress note](progress/assembly-m436-progress-info.txt) |

| M437 | Release initialized tail blocks across multiple indexed extent leaves in one sync | [progress note](progress/assembly-m437-progress-info.txt) |

| M438 | Promote a full inline extent root into a newly allocated checksummed external leaf | [progress note](progress/assembly-m438-progress-info.txt) |

| M439 | Add a rightmost indexed child when an external extent leaf fills | [progress note](progress/assembly-m439-progress-info.txt) |

| M440 | Promote a full depth-one extent root to depth two on fifth-child append | [progress note](progress/assembly-m440-progress-info.txt) |

| M441 | Append within the rightmost leaf of an existing depth-two extent tree | [progress note](progress/assembly-m441-progress-info.txt) |

| M442 | Grow an existing depth-two external index with a new rightmost leaf | [progress note](progress/assembly-m442-progress-info.txt) |

| M443 | Release tails across a single-parent depth-two extent tree, including full collapse | [progress note](progress/assembly-m443-progress-info.txt) |

| M444 | Append within the rightmost leaf of a multiple-parent depth-two extent tree | [progress note](progress/assembly-m444-progress-info.txt) |

| M445 | Grow the last existing parent in a multiple-parent depth-two extent tree | [progress note](progress/assembly-m445-progress-info.txt) |

| M446 | Release mapped tails within the last external parent while retaining all parents | [progress note](progress/assembly-m446-progress-info.txt) |

| M447 | Release emptied external parents and collapse a multiple-parent extent tree | [progress note](progress/assembly-m447-progress-info.txt) |

| M448 | Append a new external parent when the previous parent is full | [progress note](progress/assembly-m448-progress-info.txt) |

| M449 | Persist ordinary regular-file permission changes | [progress note](progress/assembly-m449-progress-info.txt) |

| M450 | Persist ordinary regular-file ownership | [progress note](progress/assembly-m450-progress-info.txt) |

| M451 | Persist ordinary directory permissions | [progress note](progress/assembly-m451-progress-info.txt) |

| M452 | Persist ordinary directory ownership | [progress note](progress/assembly-m452-progress-info.txt) |

| M453 | Persist inline symlink ownership | [progress note](progress/assembly-m453-progress-info.txt) |

| M454 | Persist single-block symlink ownership | [progress note](progress/assembly-m454-progress-info.txt) |

| M455 | Persist sticky directory permissions | [progress note](progress/assembly-m455-progress-info.txt) |

| M456 | Persist removal of regular-file set-ID bits | [progress note](progress/assembly-m456-progress-info.txt) |

| M457 | Inherit group and setgid from parent directories | [progress note](progress/assembly-m457-progress-info.txt) |

| M458 | Persist setgid directory permissions | [progress note](progress/assembly-m458-progress-info.txt) |

| M459 | Expose snapshot inode timestamps | [progress note](progress/assembly-m459-progress-info.txt) |

| M460 | Update snapshot inode timestamps via utimensat | [progress note](progress/assembly-m460-progress-info.txt) |

| M461 | Implement legacy timestamp setters | [progress note](progress/assembly-m461-progress-info.txt) |

| M462 | Persist regular-file timestamps | [progress note](progress/assembly-m462-progress-info.txt) |

| M463 | Persist directory timestamps | [progress note](progress/assembly-m463-progress-info.txt) |

| M464 | Persist symlink timestamps | [progress note](progress/assembly-m464-progress-info.txt) |

| M465 | Automatically update metadata ctime | [progress note](progress/assembly-m465-progress-info.txt) |

| M466 | Automatic regular-file data timestamps | [progress note](progress/assembly-m466-progress-info.txt) |

| M467 | Automatic namespace timestamps | [progress note](progress/assembly-m467-progress-info.txt) |

| M468 | Automatic access timestamps | [progress note](progress/assembly-m468-progress-info.txt) |
| M469 | Accept `PT_TLS` in static ELF load plans; the boot fixture carries a TLS header | [progress note](progress/assembly-m469-progress-info.txt) |
| M470 | Start `/init` from the ext4 snapshot with per-process reserves and a Linux entry stack | [progress note](progress/assembly-m470-progress-info.txt) |
| M471 | Accept GNU `EI_OSABI` static executables such as the pinned BusyBox | [progress note](progress/assembly-m471-progress-info.txt) |
| M472 | `#!` script `/init`; the BusyBox image's `/init` runs its test under BusyBox `sh` (Stage 6 done) | [progress note](progress/assembly-m472-progress-info.txt) |
| M473 | Pinned Debian userland fixture and interactive serial login acceptance test | [progress note](progress/assembly-m473-progress-info.txt) |
| M474 | Preserve the Debian fixture across native build promotion and enable opt-in runner baseline | [progress note](progress/assembly-m474-progress-info.txt) |
| M475 | Demand-read ext4 group descriptors and inode-table blocks | [progress note](progress/assembly-m475-progress-info.txt) |
| M476 | Stream bootstrap ext4 directory lookup through a single block | [progress note](progress/assembly-m476-progress-info.txt) |
| M477 | Cache demand-read ext4 blocks with write invalidation | [progress note](progress/assembly-m477-progress-info.txt) |
| M478 | Read regular-file byte ranges from inode-backed blocks | [progress note](progress/assembly-m478-progress-info.txt) |
| M479 | Route clean regular-file read and pread64 through inode-backed I/O | [progress note](progress/assembly-m479-progress-info.txt) |
| M480 | Defer regular-file backing allocation and materialization until needed | [progress note](progress/assembly-m480-progress-info.txt) |
| M481 | Remove the fixed 16-block directory ceiling from the mounted namespace | [progress note](progress/assembly-m481-progress-info.txt) |
| M482 | Stream clean namespace path-component lookup from original directory inodes | [progress note](progress/assembly-m482-progress-info.txt) |
| M483 | Share inode metadata decoding with demand regular-row discovery | [progress note](progress/assembly-m483-progress-info.txt) |
| M484 | Retry capacity-limited mounts with deferred regular-file rows | [progress note](progress/assembly-m484-progress-info.txt) |
| M485 | Reclaim clean unbacked regular metadata rows at syscall boundaries | [progress note](progress/assembly-m485-progress-info.txt) |
| M486 | Stream clean directory enumeration and seek validation | [progress note](progress/assembly-m486-progress-info.txt) |
| M487 | Transactional original directory materialization | [progress note](progress/assembly-m487-progress-info.txt) |
| M488 | Parent-relative canonical directory entry cookies | [progress note](progress/assembly-m488-progress-info.txt) |
| M489 | Stream clean canonical directory names for getcwd | [progress note](progress/assembly-m489-progress-info.txt) |
| M490 | Stream directory reference accounting | [progress note](progress/assembly-m490-progress-info.txt) |
| M491 | Stream mount queue and sparse validation | [progress note](progress/assembly-m491-progress-info.txt) |
| M492 | On-demand directory mutation backing | [progress note](progress/assembly-m492-progress-info.txt) |
| M493 | Mixed-view directory reads | [progress note](progress/assembly-m493-progress-info.txt) |
| M494 | Enable deferred directory backing at kernel mount | [progress note](progress/assembly-m494-progress-info.txt) |
| M495 | Demand directory metadata discovery | [progress note](progress/assembly-m495-progress-info.txt) |
| M496 | Stream original symlink targets | [progress note](progress/assembly-m496-progress-info.txt) |
| M497 | Bounded exhaustive verification of demand directory discovery | [progress note](progress/assembly-m497-progress-info.txt) |
| M498 | Metadata-only symlink mount and discovery | [progress note](progress/assembly-m498-progress-info.txt) |
| M499 | Expand bounded demand-directory verification to five inodes | [progress note](progress/assembly-m499-progress-info.txt) |
| M500 | Enable metadata-only kernel mount and unbacked symlink metadata writeback | [progress note](progress/assembly-m500-progress-info.txt) |
| M501 | Global inode-link accounting and safe metadata reclamation | [progress note](progress/assembly-m501-progress-info.txt) |
| M502 | Machine-checked reference/reclamation model and mandatory proof gate | [progress note](progress/assembly-m502-progress-info.txt) |
| M503 | Machine-checked byte-level ext4 directory parser specification | [progress note](progress/assembly-m503-progress-info.txt) |
| M504 | Prove NASM ext4 directory block-bound arithmetic refinement | [progress note](progress/assembly-m504-progress-info.txt) |
| M505 | Prove ext4 FILETYPE and legacy name-length decoding refinement | [progress note](progress/assembly-m505-progress-info.txt) |
| M506 | Prove ext4 record-length geometry refinement | [progress note](progress/assembly-m506-progress-info.txt) |
| M507 | Prove ext4 name-byte scanning refinement | [progress note](progress/assembly-m507-progress-info.txt) |
| M508 | Prove active inode/type guards and compose the one-record validator | [progress note](progress/assembly-m508-progress-info.txt) |
| M509 | Prove ext4 directory scan and validator result refinement | [progress note](progress/assembly-m509-progress-info.txt) |
| M510 | Bind the linked ext4 validator to its Lean instruction listing | [progress note](progress/assembly-m510-progress-info.txt) |
| M511 | Prove linked validator pointer and overflow guards | [progress note](progress/assembly-m511-progress-info.txt) |
| M512 | Execute and refine linked ext4 block-size guard | [progress note](progress/assembly-m512-progress-info.txt) |
| M513 | Execute and refine linked validator cache-size guard | [progress note](progress/assembly-m513-progress-info.txt) |
| M514 | Execute and refine linked validator FILETYPE guard | [progress note](progress/assembly-m514-progress-info.txt) |
| M515 | Prove linked validator prologue stack effects | [progress note](progress/assembly-m515-progress-info.txt) |
| M516 | Prove linked validator epilogue and return paths | [progress note](progress/assembly-m516-progress-info.txt) |
| M517 | Execute linked validator cursor and EOF prelude | [progress note](progress/assembly-m517-progress-info.txt) |
| M518 | Execute linked validator remaining-block macro | [progress note](progress/assembly-m518-progress-info.txt) |
| M519 | Prove linked validator header guard and record address | [progress note](progress/assembly-m519-progress-info.txt) |
| M520 | Refine linked remaining span at every in-range offset | [progress note](progress/assembly-m520-progress-info.txt) |
| M521 | Refine linked bounded header loads | [progress note](progress/assembly-m521-progress-info.txt) |
| M522 | Execute linked name decoder and record geometry | [progress note](progress/assembly-m522-progress-info.txt) |
| M523 | Verify linked active-entry checks and reverse name scan | [progress note](progress/assembly-m523-progress-info.txt) |
| M524 | Verify one linked directory record and its back edge | [progress note](progress/assembly-m524-progress-info.txt) |
| M525 | Verify the complete linked directory scan | [progress note](progress/assembly-m525-progress-info.txt) |
| M526 | Compose linked validator prologue, scan and epilogue | [progress note](progress/assembly-m526-progress-info.txt) |
| M527 | Verify the linked entry guard sequence | [progress note](progress/assembly-m527-progress-info.txt) |
| M528 | Compose the linked validator and modeled return | [progress note](progress/assembly-m528-progress-info.txt) |
| M529 | Verify original directory validator caller buffer | [progress note](progress/assembly-m529-progress-info.txt) |
| M530 | Verify linked kernel-data mapping request geometry | [progress note](progress/assembly-m530-progress-info.txt) |
| M531 | Verify linked boot-map range publication | [progress note](progress/assembly-m531-progress-info.txt) |
| M532 | Verify linked boot-map range entry guards | [progress note](progress/assembly-m532-progress-info.txt) |
| M533 | Verify linked range-emission stack frame | [progress note](progress/assembly-m533-progress-info.txt) |
| M534 | Refine linked range publication to byte stores | [progress note](progress/assembly-m534-progress-info.txt) |
| M535 | Verify range-emission byte stack round trip | [progress note](progress/assembly-m535-progress-info.txt) |
| M536 | Verify startup boot-map allocation separation | [progress note](progress/assembly-m536-progress-info.txt) |
| M537 | Verify startup boot-map output context initialization | [progress note](progress/assembly-m537-progress-info.txt) |
| M538 | Preserve startup context across linked range emission | [progress note](progress/assembly-m538-progress-info.txt) |
| M539 | Verify complete linked planner overlap helper | [progress note](progress/assembly-m539-progress-info.txt) |
| M540 | Verify first three linked planner overlap calls | [progress note](progress/assembly-m540-progress-info.txt) |
| M541 | Verify planner entry frame and context input loads | [progress note](progress/assembly-m541-progress-info.txt) |
| M542 | Verify planner source-pointer and range-array preflight | [progress note](progress/assembly-m542-progress-info.txt) |
| M543 | Verify remaining planner overlap calls | [progress note](progress/assembly-m543-progress-info.txt) |
| M544 | Verify BootInfo and raw UEFI map header | [progress note](progress/assembly-m544-progress-info.txt) |
| M545 | Certify seven raw-map overlap calls | [progress note](progress/assembly-m545-progress-info.txt) |
| M546 | Certify descriptor-array preflight and checked bounds | [progress note](progress/assembly-m546-progress-info.txt) |
| M547 | Certify descriptor-array overlap calls | [progress note](progress/assembly-m547-progress-info.txt) |
| M548 | Certify paging metadata validation | [progress note](progress/assembly-m548-progress-info.txt) |
| M549 | Certify cache and kernel-image preflight | [progress note](progress/assembly-m549-progress-info.txt) |
| M550 | Certify plan and output-range initialization | [progress note](progress/assembly-m550-progress-info.txt) |
| M551 | Certify four kernel-section emission calls | [progress note](progress/assembly-m551-progress-info.txt) |
| M552 | Certify BootInfo-page emission sequence | [progress note](progress/assembly-m552-progress-info.txt) |
| M553 | Certify raw memory-map page extent and emission | [progress note](progress/assembly-m553-progress-info.txt) |
| M554 | Certify optional AP trampoline page emission | [progress note](progress/assembly-m554-progress-info.txt) |
| M555 | Certify ACPI descriptor enumeration and emission | [progress note](progress/assembly-m555-progress-info.txt) |
| M556 | Certify framebuffer mapping sequence | [progress note](progress/assembly-m556-progress-info.txt) |
| M557 | Certify planner normalization and sealing | [progress note](progress/assembly-m557-progress-info.txt) |
| M558 | Certify planner rejection and return epilogue | [progress note](progress/assembly-m558-progress-info.txt) |
| M559 | Certify descriptor lookup preflight | [progress note](progress/assembly-m559-progress-info.txt) |
| M560 | Certify descriptor scan and helper return | [progress note](progress/assembly-m560-progress-info.txt) |
| M561 | Certify linked write-back cache wrapper | [progress note](progress/assembly-m561-progress-info.txt) |
| M562 | Certify linked WB cache range preflight | [progress note](progress/assembly-m562-progress-info.txt) |
| M563 | Certify WB cache CR0 and width guards | [progress note](progress/assembly-m563-progress-info.txt) |
| M564 | Certify PAT validation and live PAT read | [progress note](progress/assembly-m564-progress-info.txt) |
| M565 | Certify MTRR default-type and capability guards | [progress note](progress/assembly-m565-progress-info.txt) |
| M566 | Certify WB cache array storage and disjointness | [progress note](progress/assembly-m566-progress-info.txt) |
| M567 | Certify fixed MTRR type scan | [progress note](progress/assembly-m567-progress-info.txt) |
| M568 | Certify variable MTRR record validation | [progress note](progress/assembly-m568-progress-info.txt) |
| M569 | Certify WB requested range and segment loop | [progress note](progress/assembly-m569-progress-info.txt) |
| M570 | Certify WB range error dispatcher and return | [progress note](progress/assembly-m570-progress-info.txt) |
| M571 | Certify UC range entry and preflight | [progress note](progress/assembly-m571-progress-info.txt) |
| M572 | Certify UC CR0 and range endpoint validation | [progress note](progress/assembly-m572-progress-info.txt) |
| M573 | Certify UC live PAT validation and return | [progress note](progress/assembly-m573-progress-info.txt) |
| M574 | Certify cache segment helper entry and routing | [progress note](progress/assembly-m574-progress-info.txt) |
| M575 | Correct fixed MTRR low-slot selection and certify fixed branches | [progress note](progress/assembly-m575-progress-info.txt) |
| M576 | Certify cache segment variable selection and membership | [progress note](progress/assembly-m576-progress-info.txt) |
| M577 | Certify cache segment variable overlap resolution | [progress note](progress/assembly-m577-progress-info.txt) |
| M578 | Certify cache segment boundary updates and variable exits | [progress note](progress/assembly-m578-progress-info.txt) |
| M579 | Certify cache segment helper five-register return | [progress note](progress/assembly-m579-progress-info.txt) |
| M580 | Compose linked ordered variable traversal slices | [progress note](progress/assembly-m580-progress-info.txt) |
| M581 | Derive variable traversal frame and count invariant | [progress note](progress/assembly-m581-progress-info.txt) |
| M582 | Prove variable traversal totality and sufficient fuel | [progress note](progress/assembly-m582-progress-info.txt) |
| M583 | Compose linked variable traversal and return | [progress note](progress/assembly-m583-progress-info.txt) |
| M584 | Certify linked cache-policy capture prologue | [progress note](progress/assembly-m584-progress-info.txt) |
| M585 | Certify cache-policy capture pointer and capacity guards | [progress note](progress/assembly-m585-progress-info.txt) |
| M586 | Certify cache capture extents and pairwise disjointness | [progress note](progress/assembly-m586-progress-info.txt) |
| M587 | Certify cache capture CPU and paging metadata guards | [progress note](progress/assembly-m587-progress-info.txt) |
| M588 | Certify live CR0 guards and cache-policy output initialization | [progress note](progress/assembly-m588-progress-info.txt) |
| M589 | Move CI to GitHub-hosted Ubuntu | [progress note](progress/assembly-m589-progress-info.txt) |
| M590 | Validate Debian root link count against directory entries | [progress note](progress/assembly-m590-progress-info.txt) |
| M591 | Certify linked variable-MTRR raw pair capture | [progress note](progress/assembly-m591-progress-info.txt) |
| M592 | Certify variable-MTRR mask normalization | [progress note](progress/assembly-m592-progress-info.txt) |
| M593 | Parallelize hosted validation feedback | [progress note](progress/assembly-m593-progress-info.txt) |
| M594 | Compose linked fixed-MTRR selection through the epilogue | [progress note](progress/assembly-m594-progress-info.txt) |
| M595 | Rerun Stage 7 Debian login-shell gate on hosted CI | [progress note](progress/assembly-m595-progress-info.txt) |
| M596 | Inspect the pinned Debian init ELF contract | [progress note](progress/assembly-m596-progress-info.txt) |
| M597 | Plan bounded PIE images and dynamic ELF metadata | [progress note](progress/assembly-m597-progress-info.txt) |
| M598 | Certify linked ELF initial-stack AT_BASE store | [progress note](progress/assembly-m598-progress-info.txt) |
| M599 | Carry interpreter base through the initial-stack AT_BASE field | [progress note](progress/assembly-m599-progress-info.txt) |
| M600 | Copy the validated PT_INTERP path into kernel memory | [progress note](progress/assembly-m600-progress-info.txt) |
| M601 | Resolve and validate PT_INTERP target through ext4 | [progress note](progress/assembly-m601-progress-info.txt) |
| M602 | Place the dynamic interpreter in a disjoint user arena | [progress note](progress/assembly-m602-progress-info.txt) |
| M603 | Combine main and interpreter process page plans | [progress note](progress/assembly-m603-progress-info.txt) |
| M604 | Materialize main and interpreter image backing from separate sources | [progress note](progress/assembly-m604-progress-info.txt) |
| M605 | Map combined main and interpreter images into one process root | [progress note](progress/assembly-m605-progress-info.txt) |
| M606 | Apply bounded symbol-free relative relocations to both images | [progress note](progress/assembly-m606-progress-info.txt) |
| M607 | Enter relocated dynamic interpreter with nonzero AT_BASE | [progress note](progress/assembly-m607-progress-info.txt) |
| M608 | Inventory pinned Debian dynamic-linking contract | [progress note](progress/assembly-m608-progress-info.txt) |
| M609 | Measure the pinned Debian dynamic-linking contract | [progress note](progress/assembly-m609-progress-info.txt) |
| M610 | Route process identity syscalls through a task record | [progress note](progress/assembly-m610-progress-info.txt) |
| M611 | Derive task identity fields from the linked record | [progress note](progress/assembly-m611-progress-info.txt) |
| M612 | Isolate main-image DT_JMPREL refusal | [progress note](progress/assembly-m612-progress-info.txt) |
| M613 | Check both relocated words from user mode | [progress note](progress/assembly-m613-progress-info.txt) |
| M614 | Decode bounded packed ELF relocations during inspection | [progress note](progress/assembly-m614-progress-info.txt) |
| M615 | Compose linked relocation stores and comparisons | [progress note](progress/assembly-m615-progress-info.txt) |
| M616 | Certify backing descriptor operand width | [progress note](progress/assembly-m616-progress-info.txt) |
| M617 | Generate the per-symbol production certificate coverage ledger | [progress note](progress/assembly-m617-progress-info.txt) |
| M618 | Prove the ECAM physical-width check | [progress note](progress/assembly-m618-progress-info.txt) |
| M619 | Prove the linked paging canonical-address check | [progress note](progress/assembly-m619-progress-info.txt) |
| M620 | Bind the direct-map overlap helper to its certificate | [progress note](progress/assembly-m620-progress-info.txt) |
| M647 | Port PCIe ECAM resource authorization to Rust | [progress note](progress/assembly-m647-progress-info.txt) |
