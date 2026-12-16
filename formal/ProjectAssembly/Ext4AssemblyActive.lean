import ProjectAssembly.Ext4AssemblyHeader
import ProjectAssembly.Ext4AssemblyActiveMetadata
import ProjectAssembly.Ext4AssemblyNameBytes

namespace ProjectAssembly.Ext4

theorem readLE32_lt (bytes : Ext4Bytes) (offset : Nat) :
    readLE32 bytes offset < word32Modulus := by
  have := byteAt_lt_256 bytes offset
  have := byteAt_lt_256 bytes (offset + 1)
  have := byteAt_lt_256 bytes (offset + 2)
  have := byteAt_lt_256 bytes (offset + 3)
  unfold readLE32 word32Modulus
  omega

theorem readLE16_lt (bytes : Ext4Bytes) (offset : Nat) :
    readLE16 bytes offset < 65536 := by
  have := byteAt_lt_256 bytes offset
  have := byteAt_lt_256 bytes (offset + 1)
  unfold readLE16
  omega

/--
The validator compares byte 7 even in legacy mode. On an active legacy
record, decoding can have succeeded only with a zero high byte. In particular,
the deleted checksum-tail exception cannot justify a nonzero type here.
-/
theorem active_raw_type_eq (bytes : Ext4Bytes) (offset remaining : Nat)
    (hasFiletype : Bool) (active : readLE32 bytes offset ≠ 0)
    (decoded : recordNameLength bytes offset hasFiletype remaining ≤ 255) :
    byteAt bytes (offset + 7) = recordFileType bytes offset hasFiletype := by
  cases hasFiletype with
  | true => rfl
  | false =>
      simp [recordNameLength, legacyChecksumTail, active] at decoded
      unfold recordFileType
      simp only [Bool.false_eq_true, ↓reduceIte]
      omega

/--
Control flow at ext4_validate_directory_impl.name. JE skips both upper bounds
and all name loads for unused entries. JA uses the memory operand on the left
in both comparisons. EAX is the decoded length, ECX the unsigned inode limit.
-/
def ext4ActiveInstructions (bytes : Ext4Bytes) (offset inodeCount nameLen : Nat) : Bool :=
  let inode := readLE32 bytes offset
  if (x86Cmp32 inode 0).zero then true
  else ext4ActiveMetadataMacroAccepts inode inodeCount (byteAt bytes (offset + 7)) &&
    ext4ValidateNameBytesInstructions bytes (offset + 8) nameLen nameLen

theorem ext4ActiveInstructions_refines (bytes : Ext4Bytes)
    (offset remaining inodeCount : Nat) (hasFiletype : Bool)
    (hc : inodeCount < word32Modulus)
    (decoded : recordNameLength bytes offset hasFiletype remaining ≤ 255) :
    ext4ActiveInstructions bytes offset inodeCount
        (recordNameLength bytes offset hasFiletype remaining) = true ↔
      if readLE32 bytes offset = 0 then True else
        readLE32 bytes offset ≤ inodeCount ∧
        recordFileType bytes offset hasFiletype ≤ 7 ∧
        recordNameLength bytes offset hasFiletype remaining > 0 ∧
        nameBytesValid bytes (offset + 8)
          (recordNameLength bytes offset hasFiletype remaining) = true := by
  have hi := readLE32_lt bytes offset
  have hz : (x86Cmp32 (readLE32 bytes offset) 0).zero =
      decide (readLE32 bytes offset = 0) := by
    simp [x86Cmp32, Nat.mod_eq_of_lt hi]
  unfold ext4ActiveInstructions
  dsimp only
  rw [hz, ext4ValidateNameBytesInstructions_refines _ _ _ _ (Nat.le_refl _)]
  by_cases active : readLE32 bytes offset = 0
  · simp [active]
  · have h := ext4ActiveMetadataMacroAccepts_refines _ _ _ hi hc
      (byteAt_lt_256 bytes (offset + 7))
    simp only [decide_eq_true_eq, active, ↓reduceIte, Bool.and_eq_true_iff, h,
      ← active_raw_type_eq bytes offset remaining hasFiletype active decoded, and_assoc]

end ProjectAssembly.Ext4
