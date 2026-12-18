import ProjectAssembly.BootRangeBytes
import ProjectAssembly.X86Subset

/-!
# `page_allocator_process_root_release` (kernel/mm/page_allocator.asm)

The complete linked function, 10 instructions and 32 bytes. For the page-table
owner (ESI = 2) it tail-calls `page_allocator_release` with RDI = allocator
info, RSI = root PA, EDX = 1 page and ECX = owner 2; for any other owner it
returns 0. The verifier checks that the JMP lands on `page_allocator_release`.
-/


-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

namespace ProjectAssembly.ProcessRootRelease

open ProjectAssembly.X86Subset

def listing : List (List Nat) :=
  [[0x83, 0xFE, 0x02],              -- 0x00 cmp esi,2
   [0x75, 0x18],                    -- 0x03 jne bad
   [0x49, 0x89, 0xF8],              -- 0x05 mov r8,rdi
   [0x48, 0x89, 0xD7],              -- 0x08 mov rdi,rdx
   [0x4C, 0x89, 0xC6],              -- 0x0b mov rsi,r8
   [0xBA, 0x01, 0x00, 0x00, 0x00],  -- 0x0e mov edx,1
   [0xB9, 0x02, 0x00, 0x00, 0x00],  -- 0x13 mov ecx,2
   [0xE9, 0xD8, 0xE3, 0xFF, 0xFF],  -- 0x18 jmp page_allocator_release
   [0x31, 0xC0],                    -- 0x1d bad: xor eax,eax
   [0xC3]]                          -- 0x1f ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ProcessRootRelease.hex") := by
  decide +kernel

theorem image_length : image.length = 32 := by
  decide +kernel

theorem decode_00 : fetch image 0 = some (.cmpR32Imm8 6 2, 3) := by decide +kernel
theorem decode_03 : fetch image 3 = some (.jcc .nz 24, 2) := by decide +kernel
theorem decode_05 : fetch image 5 = some (.movR64R64 8 7, 3) := by decide +kernel
theorem decode_08 : fetch image 8 = some (.movR64R64 7 2, 3) := by decide +kernel
theorem decode_11 : fetch image 11 = some (.movR64R64 6 8, 3) := by decide +kernel
theorem decode_14 : fetch image 14 = some (.movR32Imm 2 1, 5) := by decide +kernel
theorem decode_19 : fetch image 19 = some (.movR32Imm 1 2, 5) := by decide +kernel
theorem decode_24 : fetch image 24 = some (.jmpRel32 4294960088, 5) := by decide +kernel
theorem decode_29 : fetch image 29 = some (.xorR32R32 0 0, 2) := by decide +kernel
theorem decode_31 : fetch image 31 = some (.ret, 1) := by decide +kernel

/-- Page-table owner: transfer with the release arguments. -/
theorem owner_transfers (reg : Nat → Nat) (zf cf : Bool) (h : reg 6 % W32 = 2) :
    (run image 9 (entry reg zf cf)).exited = true ∧
      (run image 9 (entry reg zf cf)).fault = false ∧
      (run image 9 (entry reg zf cf)).pc = 4294960117 ∧
      (run image 9 (entry reg zf cf)).reg 7 = reg 2 % W64 ∧
      (run image 9 (entry reg zf cf)).reg 6 = reg 7 % W64 ∧
      (run image 9 (entry reg zf cf)).reg 2 = 1 ∧
      (run image 9 (entry reg zf cf)).reg 1 = 2 := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [run, step, entry, taken, setReg, image_length, decode_00, decode_03, decode_05,
      decode_08, decode_11, decode_14, decode_19, decode_24, h]

/-- Any other owner: return 0. -/
theorem other_returns_zero (reg : Nat → Nat) (zf cf : Bool) (h : ¬ reg 6 % W32 = 2) :
    (run image 9 (entry reg zf cf)).halted = true ∧
      (run image 9 (entry reg zf cf)).exited = false ∧
      (run image 9 (entry reg zf cf)).fault = false ∧
      (run image 9 (entry reg zf cf)).reg 0 = 0 := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;>
    simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_29, decode_31, h]

end ProjectAssembly.ProcessRootRelease
