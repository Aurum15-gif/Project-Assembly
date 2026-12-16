import ProjectAssembly.Ext4Assembly

namespace ProjectAssembly.Ext4

/--
The name-length decoder's instruction-level effect. In FILETYPE format the
low byte is the name length. In legacy format a nonzero high byte is rejected
except for the exact deleted checksum-tail record at the end of a block.
-/
def ext4DecodeNameLengthInstructions
    (bytes : Ext4Bytes) (offset : Nat) (hasFiletype : Bool)
    (remaining : Nat) : Option Nat :=
  let low := byteAt bytes (offset + 6)
  let high := byteAt bytes (offset + 7)
  if hasFiletype then some low
  else if high = 0 then some low
  else if readLE32 bytes offset = 0 ∧
      readLE32 bytes (offset + 4) = 0xDE00000C ∧ remaining = 12 then some low
  else none

theorem byteAt_lt_256 (bytes : Ext4Bytes) (index : Nat) :
    byteAt bytes index < 256 := by
  unfold byteAt
  exact (bytes.getD index 0).isLt

/--
The legacy checksum-tail dword comparison is exactly the little-endian
combination of rec_len=12, name_len=0 and file_type=0xDE.
-/
theorem legacyChecksumWord_eq_iff (bytes : Ext4Bytes) (offset : Nat) :
    readLE32 bytes (offset + 4) = 0xDE00000C ↔
      readLE16 bytes (offset + 4) = 12 ∧
      byteAt bytes (offset + 6) = 0 ∧
      byteAt bytes (offset + 7) = 0xDE := by
  have h0 := byteAt_lt_256 bytes (offset + 4)
  have h1 := byteAt_lt_256 bytes (offset + 5)
  have h2 := byteAt_lt_256 bytes (offset + 6)
  have h3 := byteAt_lt_256 bytes (offset + 7)
  have hIndex1 : offset + 4 + 1 = offset + 5 := by omega
  have hIndex2 : offset + 4 + 2 = offset + 6 := by omega
  have hIndex3 : offset + 4 + 3 = offset + 7 := by omega
  constructor
  · intro h
    have hWord :
        byteAt bytes (offset + 4) +
        256 * byteAt bytes (offset + 5) +
        65536 * byteAt bytes (offset + 6) +
        16777216 * byteAt bytes (offset + 7) = 0xDE00000C := by
      unfold readLE32 at h
      simpa only [hIndex1, hIndex2, hIndex3] using h
    have hRec : byteAt bytes (offset + 4) +
        256 * byteAt bytes (offset + 5) = 12 := by omega
    have hLow : byteAt bytes (offset + 6) = 0 := by omega
    have hHigh : byteAt bytes (offset + 7) = 0xDE := by omega
    exact ⟨by simpa [readLE16, hIndex1] using hRec, hLow, hHigh⟩
  · rintro ⟨hRecLen, hLow, hHigh⟩
    have hRec : byteAt bytes (offset + 4) +
        256 * byteAt bytes (offset + 5) = 12 := by
      simpa [readLE16] using hRecLen
    change
      byteAt bytes (offset + 4) +
      256 * byteAt bytes (offset + 4 + 1) +
      65536 * byteAt bytes (offset + 4 + 2) +
      16777216 * byteAt bytes (offset + 4 + 3) = 0xDE00000C
    rw [hIndex1, hIndex2, hIndex3]
    omega

theorem legacyChecksumTail_eq_iff (bytes : Ext4Bytes)
    (offset remaining : Nat) :
    legacyChecksumTail bytes offset remaining = true ↔
      readLE32 bytes offset = 0 ∧
      readLE32 bytes (offset + 4) = 0xDE00000C ∧
      remaining = 12 := by
  simp only [legacyChecksumTail, Bool.and_eq_true_iff, beq_iff_eq]
  constructor
  · rintro ⟨⟨⟨⟨hInode, hRecLen⟩, hLow⟩, hHigh⟩, hRemaining⟩
    exact ⟨hInode,
      (legacyChecksumWord_eq_iff bytes offset).2 ⟨hRecLen, hLow, hHigh⟩,
      hRemaining⟩
  · rintro ⟨hInode, hWord, hRemaining⟩
    rcases (legacyChecksumWord_eq_iff bytes offset).1 hWord with
      ⟨hRecLen, hLow, hHigh⟩
    exact ⟨⟨⟨⟨hInode, hRecLen⟩, hLow⟩, hHigh⟩, hRemaining⟩

/--
The shared NASM name-length macro accepts exactly the lengths that the
M503 recordNameLength model accepts under its 255-byte limit. This covers
FILETYPE bytes, legacy 16-bit lengths, and the checksum-tail exception.
-/
theorem ext4DecodeNameLengthInstructions_refines
    (bytes : Ext4Bytes) (offset : Nat) (hasFiletype : Bool)
    (remaining : Nat) :
    ext4DecodeNameLengthInstructions bytes offset hasFiletype remaining =
      if recordNameLength bytes offset hasFiletype remaining ≤ 255
      then some (recordNameLength bytes offset hasFiletype remaining)
      else none := by
  let low := byteAt bytes (offset + 6)
  let high := byteAt bytes (offset + 7)
  have hLowLt : low < 256 := by
    dsimp [low]
    exact byteAt_lt_256 bytes (offset + 6)
  have hLowLe : low ≤ 255 := by omega
  have hTail :
      legacyChecksumTail bytes offset remaining = true ↔
        readLE32 bytes offset = 0 ∧
        readLE32 bytes (offset + 4) = 0xDE00000C ∧ remaining = 12 :=
    legacyChecksumTail_eq_iff bytes offset remaining
  cases hasFiletype with
  | true =>
      simp [ext4DecodeNameLengthInstructions, recordNameLength, low, hLowLe]
  | false =>
      by_cases hHigh : high = 0
      · have hTailFalse :
            legacyChecksumTail bytes offset remaining ≠ true := by
          simp [legacyChecksumTail, high, hHigh]
        simp [ext4DecodeNameLengthInstructions, recordNameLength,
          low, high, hHigh, hLowLe, hTailFalse]
      · by_cases hTailSpec :
            legacyChecksumTail bytes offset remaining = true
        · have hTailAsm :
              readLE32 bytes offset = 0 ∧
              readLE32 bytes (offset + 4) = 0xDE00000C ∧ remaining = 12 :=
            hTail.mp hTailSpec
          have hTailParts :
              readLE32 bytes offset = 0 ∧
              readLE16 bytes (offset + 4) = 12 ∧
              low = 0 ∧ high = 0xDE ∧ remaining = 12 := by
            simp only [legacyChecksumTail, Bool.and_eq_true_iff, beq_iff_eq] at hTailSpec
            rcases hTailSpec with
              ⟨⟨⟨⟨hInode, hRecLen⟩, hLowZero⟩, hHighDE⟩, hRemaining⟩
            exact ⟨hInode, hRecLen, hLowZero, hHighDE, hRemaining⟩
          rcases hTailParts with ⟨_, _, hLowZero, hHighDE, hRemaining⟩
          have hTailSpec12 : legacyChecksumTail bytes offset 12 = true := by
            simpa [hRemaining] using hTailSpec
          simp [ext4DecodeNameLengthInstructions, recordNameLength,
            low, high, hTailSpec12, hTailAsm, hLowZero, hHighDE, hRemaining]
        · have hTailAsmFalse : ¬ (readLE32 bytes offset = 0 ∧
              readLE32 bytes (offset + 4) = 0xDE00000C ∧ remaining = 12) := by
            intro h
            exact hTailSpec (hTail.mpr h)
          have hTooLong : ¬ low + 256 * high ≤ 255 := by omega
          simp [ext4DecodeNameLengthInstructions, recordNameLength,
            low, high, hHigh, hTailSpec, hTailAsmFalse, hTooLong]

end ProjectAssembly.Ext4
