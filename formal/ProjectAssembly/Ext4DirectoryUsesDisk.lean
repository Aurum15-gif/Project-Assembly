import ProjectAssembly.BootRangeBytes
import ProjectAssembly.X86Subset

/-!
# `ext4_directory_uses_disk` (kernel/fs/ext4_namespace.asm)

The complete linked function, 12 instructions and 32 bytes. RDI is a
directory row, ESI the dirty state and EDX the writeback failure. EAX is 0
for a null row or a row whose kind (DWORD at +0x38) is not 2; 1 when the row
has no RAM backing (QWORD at +0x20 is 0); otherwise 1 exactly when the dirty
state and failure OR to zero.
-/

namespace ProjectAssembly.Ext4DirectoryUsesDisk

open ProjectAssembly.X86Subset
open ProjectAssembly.BootRangeBytes

-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

def listing : List (List Nat) :=
  [[0x31, 0xC0],                    -- 0x00 xor eax,eax
   [0x48, 0x85, 0xFF],              -- 0x02 test rdi,rdi
   [0x74, 0x12],                    -- 0x05 je done
   [0x83, 0x7F, 0x38, 0x02],        -- 0x07 cmp dword [rdi+0x38],2
   [0x75, 0x0C],                    -- 0x0b jne done
   [0x48, 0x83, 0x7F, 0x20, 0x00],  -- 0x0d cmp qword [rdi+0x20],0
   [0x74, 0x06],                    -- 0x12 je original
   [0x09, 0xD6],                    -- 0x14 or esi,edx
   [0x0F, 0x94, 0xC0],              -- 0x16 setz al
   [0xC3],                          -- 0x19 done: ret
   [0xB8, 0x01, 0x00, 0x00, 0x00],  -- 0x1a original: mov eax,1
   [0xC3]]                          -- 0x1f ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "Ext4DirectoryUsesDisk.hex") := by
  decide +kernel

theorem image_length : image.length = 32 := by
  decide +kernel

def spec (mem : ByteMemory) (row dirty failure : Nat) : Nat :=
  if row = 0 then 0
  else if readLE mem ((row + 56) % W64) 4 ≠ 2 then 0
  else if readLE mem ((row + 32) % W64) 8 = 0 then 1
  else if (dirty % W32) ||| (failure % W32) = 0 then 1 else 0

theorem decode_00 : fetch image 0 = some (.xorR32R32 0 0, 2) := by decide +kernel
theorem decode_02 : fetch image 2 = some (.testR64R64 7 7, 3) := by decide +kernel
theorem decode_05 : fetch image 5 = some (.jcc .z 18, 2) := by decide +kernel
theorem decode_07 : fetch image 7 = some (.cmpMImm 7 56 2 4, 4) := by decide +kernel
theorem decode_11 : fetch image 11 = some (.jcc .nz 12, 2) := by decide +kernel
theorem decode_13 : fetch image 13 = some (.cmpMImm 7 32 0 8, 5) := by decide +kernel
theorem decode_18 : fetch image 18 = some (.jcc .z 6, 2) := by decide +kernel
theorem decode_20 : fetch image 20 = some (.orR32R32 6 2, 2) := by decide +kernel
theorem decode_22 : fetch image 22 = some (.setzR8 0, 3) := by decide +kernel
theorem decode_25 : fetch image 25 = some (.ret, 1) := by decide +kernel
theorem decode_26 : fetch image 26 = some (.movR32Imm 0 1, 5) := by decide +kernel
theorem decode_31 : fetch image 31 = some (.ret, 1) := by decide +kernel

theorem refines_spec (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory)
    (hrdi : reg 7 < 2 ^ 64) :
    (run image 10 (entry reg zf cf mem)).halted = true ∧
      (run image 10 (entry reg zf cf mem)).fault = false ∧
      (run image 10 (entry reg zf cf mem)).reg 0 = spec mem (reg 7) (reg 6) (reg 2) := by
  have h7 : reg 7 % W64 = reg 7 := Nat.mod_eq_of_lt hrdi
  unfold spec
  by_cases h0 : reg 7 = 0
  · simp [run, step, entry, taken, setReg, decode_00, decode_02, decode_05, decode_25, h0]
  · by_cases h1 : readLE mem ((reg 7 + 56) % W64) 4 = 2
    · by_cases h2 : readLE mem ((reg 7 + 32) % W64) 8 = 0
      · simp [run, step, entry, taken, setReg, decode_00, decode_02, decode_05, decode_07,
          decode_11, decode_13, decode_18, decode_26, decode_31, h7, h0, h1, h2]
      · by_cases h3 : (reg 6 % W32) ||| (reg 2 % W32) = 0
        · simp [run, step, entry, taken, setReg, decode_00, decode_02, decode_05, decode_07,
            decode_11, decode_13, decode_18, decode_20, decode_22, decode_25, h7, h0, h1, h2, h3]
        · simp [run, step, entry, taken, setReg, decode_00, decode_02, decode_05, decode_07,
            decode_11, decode_13, decode_18, decode_20, decode_22, decode_25, h7, h0, h1, h2, h3]
    · simp [run, step, entry, taken, setReg, decode_00, decode_02, decode_05, decode_07,
        decode_11, decode_25, h7, h0, h1]

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 32 = image

theorem linked_refines_spec {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) (hrdi : reg 7 < 2 ^ 64) :
    (run ((kernel.drop offset).take 32) 10 (entry reg zf cf mem)).reg 0 =
      spec mem (reg 7) (reg 6) (reg 2) := by
  rw [linked.bytes]
  exact (refines_spec reg zf cf mem hrdi).2.2

end ProjectAssembly.Ext4DirectoryUsesDisk
