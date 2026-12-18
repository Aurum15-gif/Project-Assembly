import ProjectAssembly.Ext4Dirent

namespace ProjectAssembly.Ext4

/-- The modulus used by 32-bit general-purpose register writes. -/
def word32Modulus : Nat := 4294967296

/-- x86-64 writes to a 32-bit register keep the low 32 bits and clear the high half. -/
def truncate32 (value : Nat) : Nat :=
  value % word32Modulus

/-- Unsigned 32-bit AND, including the architectural result truncation. -/
def and32 (left right : Nat) : Nat :=
  truncate32 (left &&& right)

/-- Unsigned 32-bit subtraction, including wraparound. -/
def sub32 (left right : Nat) : Nat :=
  truncate32 (left % word32Modulus + word32Modulus - right % word32Modulus)

/-- CMOVA after CMP destination, source, using unsigned condition flags. -/
def cmovaAfterUnsignedCompare (destination source : Nat) : Nat :=
  if destination > source then source else destination

/--
The instruction-level arithmetic effect of the eight-instruction sequence
used by ext4_validate_directory:

  lea eax, [edx - 1]
  and eax, r10d
  mov ebx, edx
  sub ebx, eax
  mov eax, esi
  sub eax, r10d
  cmp ebx, eax
  cmova ebx, eax

Inputs are the zero-extended 32-bit values in ESI (directory size), EDX
(block size), and R10D (record offset). The result is EBX.
-/
def ext4RemainingInBlockInstructions
    (directorySize blockSize offset : Nat) : Nat :=
  let eax0 := truncate32 (blockSize - 1)
  let eax1 := and32 eax0 offset
  let ebx1 := sub32 blockSize eax1
  let eax2 := sub32 directorySize offset
  cmovaAfterUnsignedCompare ebx1 eax2

theorem truncate32_of_lt {value : Nat}
    (h : value < word32Modulus) :
    truncate32 value = value := by
  unfold truncate32 word32Modulus
  exact Nat.mod_eq_of_lt h

theorem and32_of_mask_lt (left right : Nat)
    (hRight : right < word32Modulus) :
    and32 left right = left &&& right := by
  unfold and32 truncate32 word32Modulus
  change right < 2 ^ 32 at hRight
  exact Nat.mod_eq_of_lt (Nat.and_lt_two_pow left hRight)

theorem sub32_of_no_borrow {left right : Nat}
    (hLeft : left < word32Modulus)
    (hRight : right ≤ left) :
    sub32 left right = left - right := by
  unfold sub32
  rw [Nat.mod_eq_of_lt hLeft, Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt hRight hLeft)]
  unfold truncate32 word32Modulus
  change left < 4294967296 at hLeft
  have hArithmetic :
      left + 4294967296 - right = (left - right) + 4294967296 := by omega
  have hDifference : left - right < 4294967296 := by omega
  rw [hArithmetic]
  simp [Nat.mod_eq_of_lt hDifference]

theorem cmovaAfterUnsignedCompare_eq_min (destination source : Nat) :
    cmovaAfterUnsignedCompare destination source = min destination source := by
  by_cases h : destination > source
  · have hMin : min destination source = source := Nat.min_eq_right (by omega)
    simp [cmovaAfterUnsignedCompare, h, hMin]
  · have hLe : destination ≤ source := by omega
    have hMin : min destination source = destination := Nat.min_eq_left hLe
    simp [cmovaAfterUnsignedCompare, h, hMin]

theorem supportedDirectoryMask_eq_mod (offset blockSize : Nat)
    (hBlock : blockSize = 1024 ∨ blockSize = 2048 ∨ blockSize = 4096) :
    offset &&& (blockSize - 1) = offset % blockSize := by
  rcases hBlock with h | h | h
  · subst blockSize
    simpa using (Nat.and_two_pow_sub_one_eq_mod offset 10)
  · subst blockSize
    simpa using (Nat.and_two_pow_sub_one_eq_mod offset 11)
  · subst blockSize
    simpa using (Nat.and_two_pow_sub_one_eq_mod offset 12)

/--
The exact 32-bit arithmetic sequence used by the NASM macro computes the
specification's minimum of the bytes remaining in the directory and in the
current filesystem block. Preconditions are the validator's supported block
sizes, its 4 MiB cache bound, and a reachable record offset.
-/
theorem ext4RemainingInBlockInstructions_refines
    (directorySize blockSize offset : Nat)
    (hBlock : blockSize = 1024 ∨ blockSize = 2048 ∨ blockSize = 4096)
    (hDirectory : directorySize ≤ 4194304)
    (hOffset : offset ≤ directorySize) :
    ext4RemainingInBlockInstructions directorySize blockSize offset =
      remainingInBlock directorySize blockSize offset := by
  have hBlockPositive : 0 < blockSize := by
    rcases hBlock with h | h | h <;> omega
  have hBlockLt : blockSize < word32Modulus := by
    change blockSize < 4294967296
    rcases hBlock with h | h | h <;> omega
  have hMaskLt : blockSize - 1 < word32Modulus := by
    change blockSize - 1 < 4294967296
    omega
  have hDirectoryLt : directorySize < word32Modulus := by
    change directorySize < 4294967296
    omega
  have hOffsetLt : offset < word32Modulus := by
    change offset < 4294967296
    omega
  have hMask := supportedDirectoryMask_eq_mod offset blockSize hBlock
  have hAnd : and32 (blockSize - 1) offset = offset % blockSize := by
    rw [and32_of_mask_lt (blockSize - 1) offset hOffsetLt]
    rw [Nat.and_comm]
    exact hMask
  have hWithinBlock : offset % blockSize < blockSize :=
    Nat.mod_lt offset hBlockPositive
  have hBlockSub := sub32_of_no_borrow hBlockLt (Nat.le_of_lt hWithinBlock)
  have hDirectorySub := sub32_of_no_borrow hDirectoryLt hOffset
  dsimp only [ext4RemainingInBlockInstructions]
  rw [truncate32_of_lt hMaskLt, hAnd, hBlockSub, hDirectorySub,
    cmovaAfterUnsignedCompare_eq_min]
  exact Nat.min_comm _ _

end ProjectAssembly.Ext4
