import ProjectAssembly.Ext4AssemblyHeader
import ProjectAssembly.Ext4AssemblyRecordLength

namespace ProjectAssembly.Ext4

/-- The decrement-before-load loop visits each name byte in reverse order.
    Its zero case is reached only after all requested bytes were checked. -/
def ext4ReverseNameScan (bytes : Ext4Bytes) (start : Nat) : Nat → Bool
  | 0 => true
  | n + 1 =>
      (byteAt bytes (start + n) != 0 && byteAt bytes (start + n) != 47) &&
        ext4ReverseNameScan bytes start n

theorem ext4ReverseNameScan_eq (bytes : Ext4Bytes) (start length : Nat) :
    ext4ReverseNameScan bytes start length = nameBytesValid bytes start length := by
  induction length with
  | zero => rfl
  | succ n ih =>
      rw [ext4ReverseNameScan, ih]
      unfold nameBytesValid
      rw [List.range_succ]
      simp [Bool.and_comm]

/-- Every little-endian dword read fits an unsigned 32-bit operand. -/
theorem readLE32_lt_word32 (bytes : Ext4Bytes) (offset : Nat) :
    readLE32 bytes offset < word32Modulus := by
  have h0 := byteAt_lt_256 bytes offset
  have h1 := byteAt_lt_256 bytes (offset + 1)
  have h2 := byteAt_lt_256 bytes (offset + 2)
  have h3 := byteAt_lt_256 bytes (offset + 3)
  unfold readLE32
  change byteAt bytes offset + 256 * byteAt bytes (offset + 1) +
    65536 * byteAt bytes (offset + 2) +
    16777216 * byteAt bytes (offset + 3) < 4294967296
  omega

/-- A successful legacy decoder on a live entry cannot have a nonzero
    high name-length byte: only a deleted checksum tail permits one. -/
theorem recordFileType_eq_raw_of_active_decode
    (bytes : Ext4Bytes) (offset remaining nameLen : Nat) (hasFiletype : Bool)
    (hActive : readLE32 bytes offset ≠ 0)
    (hDecode : ext4DecodeNameLengthInstructions bytes offset hasFiletype remaining =
      some nameLen) :
    recordFileType bytes offset hasFiletype = byteAt bytes (offset + 7) := by
  cases hasFiletype with
  | true => rfl
  | false =>
      by_cases hHigh : byteAt bytes (offset + 7) = 0
      · simp [recordFileType, hHigh]
      · simp [ext4DecodeNameLengthInstructions, hHigh, hActive] at hDecode

/-- The active-entry macro skips deleted entries, compares the unsigned
    inode to the inode count, checks the raw type and nonempty name, then
    visits the name bytes in descending order. -/
def ext4ActiveEntryMacroAccepts
    (bytes : Ext4Bytes) (offset inodeCount nameLen : Nat) : Bool :=
  if readLE32 bytes offset = 0 then true
  else
    !(x86Ja (x86Cmp32 (readLE32 bytes offset) inodeCount)) &&
    decide (byteAt bytes (offset + 7) ≤ 7) &&
    decide (0 < nameLen) &&
    ext4ReverseNameScan bytes (offset + 8) nameLen

/-- Equivalence with the active-entry clause of directoryRecordValid.
    Decoding success and a 32-bit inode count are explicit prerequisites.
    Real load addresses and buffer readability are separate obligations. -/
theorem ext4ActiveEntryMacroAccepts_refines
    (bytes : Ext4Bytes) (offset remaining inodeCount nameLen : Nat)
    (hasFiletype : Bool)
    (hCount : inodeCount < word32Modulus)
    (hDecode : ext4DecodeNameLengthInstructions bytes offset hasFiletype remaining =
      some nameLen) :
    ext4ActiveEntryMacroAccepts bytes offset inodeCount nameLen = true ↔
      (if readLE32 bytes offset = 0 then True else
        readLE32 bytes offset ≤ inodeCount ∧
        recordFileType bytes offset hasFiletype ≤ 7 ∧
        nameLen > 0 ∧
        nameBytesValid bytes (offset + 8) nameLen = true) := by
  by_cases hInode : readLE32 bytes offset = 0
  · simp [ext4ActiveEntryMacroAccepts, hInode]
  · have hType := recordFileType_eq_raw_of_active_decode bytes offset remaining
      nameLen hasFiletype hInode hDecode
    have hJa := x86Ja_cmp32_eq (readLE32 bytes offset) inodeCount
      (readLE32_lt_word32 bytes offset) hCount
    unfold ext4ActiveEntryMacroAccepts
    rw [hJa, ext4ReverseNameScan_eq, ← hType]
    simp [hInode, and_assoc]

/-- A descending loop index is in bounds, and the decrement is exact
    in the 32-bit register under the decoded 255-byte name limit. -/
theorem ext4NameScanStep_safe (length index : Nat)
    (hLength : length ≤ 255) (hIndex : 0 < index ∧ index ≤ length) :
    sub32 index 1 = index - 1 ∧ index - 1 < length := by
  have hWord : index < word32Modulus := by
    change index < 4294967296
    omega
  exact ⟨sub32_of_no_borrow hWord (by omega), by omega⟩

end ProjectAssembly.Ext4
