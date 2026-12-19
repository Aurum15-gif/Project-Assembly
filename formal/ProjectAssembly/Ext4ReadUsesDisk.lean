import ProjectAssembly.BootRangeBytes
import ProjectAssembly.X86Subset

/-!
# `ext4_read_uses_disk` (kernel/fs/ext4_namespace.asm)

The complete linked function, four instructions and eight bytes. EDI is the
snapshot dirty state and ESI the latched writeback failure; EAX is 1 (read
from disk) exactly when both 32-bit values are zero, otherwise 0 (use the
RAM view).
-/


-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

namespace ProjectAssembly.Ext4ReadUsesDisk

open ProjectAssembly.X86Subset

def listing : List (List Nat) :=
  [[0x31, 0xC0],        -- xor eax,eax
   [0x09, 0xF7],        -- or edi,esi
   [0x0F, 0x94, 0xC0],  -- setz al
   [0xC3]]              -- ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "Ext4ReadUsesDisk.hex") := by
  decide +kernel

theorem image_length : image.length = 8 := by
  decide +kernel

def spec (dirty failure : Nat) : Nat :=
  if (dirty % 2 ^ 32) ||| (failure % 2 ^ 32) = 0 then 1 else 0

theorem decode_0 : fetch image 0 = some (.xorR32R32 0 0, 2) := by decide +kernel
theorem decode_2 : fetch image 2 = some (.orR32R32 7 6, 2) := by decide +kernel
theorem decode_4 : fetch image 4 = some (.setzR8 0, 3) := by decide +kernel
theorem decode_7 : fetch image 7 = some (.ret, 1) := by decide +kernel

theorem refines_spec (reg : Nat → Nat) (zf cf : Bool) :
    (run image 4 (entry reg zf cf)).halted = true ∧
      (run image 4 (entry reg zf cf)).fault = false ∧
      (run image 4 (entry reg zf cf)).reg 0 = spec (reg 7) (reg 6) := by
  unfold spec
  by_cases z : (reg 7 % W32) ||| (reg 6 % W32) = 0
  · have z' : (reg 7 % 2 ^ 32) ||| (reg 6 % 2 ^ 32) = 0 := z
    have z'' : (reg 7 % 4294967296) ||| (reg 6 % 4294967296) = 0 := z
    simp [run, step, entry, setReg, decode_0, decode_2, decode_4, decode_7, z, z', z'']
  · have z' : ¬ (reg 7 % 2 ^ 32) ||| (reg 6 % 2 ^ 32) = 0 := z
    have z'' : ¬ (reg 7 % 4294967296) ||| (reg 6 % 4294967296) = 0 := z
    simp [run, step, entry, setReg, decode_0, decode_2, decode_4, decode_7, z, z', z'']

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 8 = image

theorem linked_refines_spec {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (reg : Nat → Nat) (zf cf : Bool) :
    (run ((kernel.drop offset).take 8) 4 (entry reg zf cf)).halted = true ∧
      (run ((kernel.drop offset).take 8) 4 (entry reg zf cf)).fault = false ∧
      (run ((kernel.drop offset).take 8) 4 (entry reg zf cf)).reg 0 = spec (reg 7) (reg 6) := by
  rw [linked.bytes]
  exact refines_spec reg zf cf

end ProjectAssembly.Ext4ReadUsesDisk
