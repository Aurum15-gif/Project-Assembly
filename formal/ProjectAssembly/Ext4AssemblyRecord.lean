import ProjectAssembly.Ext4AssemblyActive

namespace ProjectAssembly.Ext4

/--
One record from the block-remaining LEA to .next (R12D) or .bad (none).
The validator needs only the length to advance. It never allocates a list
of decoded records or reads a header when fewer than eight bytes remain.
-/
def ext4DirentInstructions (bytes : Ext4Bytes)
    (size block count : Nat) (typed : Bool) (offset : Nat) : Option Nat :=
  let span := ext4RemainingInBlockInstructions size block offset
  if x86Jb (x86Cmp32 span 8) then none
  else
    match ext4DecodeNameLengthInstructions bytes offset typed span with
    | none => none
    | some length =>
        let recLen := readLE16 bytes (offset + 4)
        if ext4RecordLengthMacroAccepts recLen length span then
          if ext4ActiveInstructions bytes offset count length then some recLen else none
        else none

theorem remainingInBlock_lt (size block offset : Nat) (hs : size ≤ 4194304) :
    remainingInBlock size block offset < word32Modulus := by
  unfold remainingInBlock word32Modulus
  omega

/--
No extra layout assumptions on the bytes, including for malformed headers.
Four-byte alignment is a loop invariant, not an instruction in this fragment.
-/
theorem ext4DirentInstructions_refines (bytes : Ext4Bytes)
    (size block count : Nat) (typed : Bool) (offset : Nat)
    (hb : block = 1024 ∨ block = 2048 ∨ block = 4096) (hs : size ≤ 4194304)
    (hc : count < word32Modulus) (ho : offset ≤ size) (ha : offset % 4 = 0) :
    ext4DirentInstructions bytes size block count typed offset =
      (parseDirentAt bytes size block count typed offset).map DirectoryRecord.recLen := by
  have ft : (if typed then True else recordFileType bytes offset typed = 0) := by
    cases typed <;> simp [recordFileType]
  have hr := remainingInBlock_lt size block offset hs
  simp only [ext4DirentInstructions,
    ext4RemainingInBlockInstructions_refines size block offset hb hs ho,
    x86Jb_cmp32_eq _ 8 hr (by decide), decide_eq_true_eq,
    ext4DecodeNameLengthInstructions_refines, parseDirentAt,
    directoryRecordValidB_eq_true_iff, directoryRecordValid, ha, ft, true_and]
  by_cases header : remainingInBlock size block offset < 8
  · rw [ite_eq_left header, ite_eq_right (by omega)]
    rfl
  rw [ite_eq_right header]
  by_cases decoded : recordNameLength bytes offset typed
      (remainingInBlock size block offset) ≤ 255
  · simp only [↓reduceIte, ext4ActiveInstructions_refines _ _ _ _ _ hc decoded,
      ext4RecordLengthMacroAccepts_refines _ _ _ (readLE16_lt bytes _) decoded hr,
      decoded, true_and]
    have combine (p q : Prop) [Decidable p] [Decidable q] (n : Nat) :
        (if p then (if q then some n else none) else none) =
          (if p ∧ q then some n else none) := by by_cases h : p <;> simp [h]
    simp only [apply_ite (Option.map DirectoryRecord.recLen),
      Option.map_some, Option.map_none, combine, and_assoc]
  · simp [decoded]

/--
After the header span check every header load (including the checksum
comparison) is in range. Once geometry passes, every reverse scan index is
in range too, even when the active checks subsequently reject the entry.
-/
theorem ext4RecordRead_bounds (bytes : Ext4Bytes) (size block offset length : Nat)
    (hs : size ≤ 4194304) (buf : size ≤ bytes.size)
    (header : 8 ≤ remainingInBlock size block offset)
    (decoded : length ≤ 255) :
    offset + 8 ≤ size ∧ offset + 8 ≤ bytes.size ∧
    (ext4RecordLengthMacroAccepts (readLE16 bytes (offset + 4)) length
        (remainingInBlock size block offset) = true →
      ∀ i, i < length → offset + 8 + i < size ∧ offset + 8 + i < bytes.size ∧
        offset % block + 8 + i < block) := by
  rw [ext4RecordLengthMacroAccepts_refines _ _ _ (readLE16_lt bytes _) decoded
      (remainingInBlock_lt size block offset hs)]
  unfold remainingInBlock at *
  refine ⟨by omega, by omega, ?_⟩
  intro geometry i hi
  omega

/-- The ADD at .next cannot wrap or cross either boundary. -/
theorem ext4DirentInstructions_progress (bytes : Ext4Bytes)
    (size block count : Nat) (typed : Bool) (offset length : Nat)
    (hb : block = 1024 ∨ block = 2048 ∨ block = 4096) (hs : size ≤ 4194304)
    (hc : count < word32Modulus) (ho : offset ≤ size) (ha : offset % 4 = 0)
    (ok : ext4DirentInstructions bytes size block count typed offset = some length) :
    offset + 8 ≤ offset + length ∧ offset + length ≤ size ∧
    offset % block + length ≤ block ∧ (offset + length) % 4 = 0 ∧
    truncate32 (offset + length) = offset + length := by
  rw [ext4DirentInstructions_refines _ _ _ _ _ _ hb hs hc ho ha] at ok
  cases h : parseDirentAt bytes size block count typed offset with
  | none => simp [h] at ok
  | some row =>
      simp [h] at ok
      have valid := parseDirentAt_sound _ _ _ _ _ _ h
      have pos := parseDirentAt_offset _ _ _ _ _ _ h
      unfold directoryRecordValid remainingInBlock at valid
      rw [pos] at valid
      refine ⟨by omega, by omega, by omega, by omega, truncate32_of_lt ?_⟩
      unfold word32Modulus
      omega

end ProjectAssembly.Ext4
