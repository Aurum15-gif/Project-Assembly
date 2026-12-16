import ProjectAssembly.Ext4AssemblyRecord

namespace ProjectAssembly.Ext4

/--
Model of .record through .done. R10 holds the offset, EBP the status (2
until a matching offset changes it to 0). The R9 cursor comparison is full
width, even at EOF. No match can bypass validation of the remaining bytes.
The outer option distinguishes running out of proof fuel from returning 1.
-/
def ext4ScanStep (bytes : Ext4Bytes) (size block count : Nat) (typed : Bool)
    (cursor : Nat) (next : Nat → Nat → Option Nat) (offset status : Nat) : Option Nat :=
  let saved := if offset = cursor then 0 else status
  if offset = size then some saved
  else match ext4DirentInstructions bytes size block count typed offset with
    | none => some 1
    | some len => next (truncate32 (offset + len)) saved

def ext4ScanInstructions (bytes : Ext4Bytes) (size block count : Nat)
    (typed : Bool) (cursor : Nat) : Nat → Nat → Nat → Option Nat
  | 0 => fun _ _ => none
  | fuel + 1 => ext4ScanStep bytes size block count typed cursor
      (ext4ScanInstructions bytes size block count typed cursor fuel)

/-- The specification for a suffix when a previous record may already have matched. -/
def cursorResult (status cursor size : Nat) (parsed : Option (List DirectoryRecord)) : Nat :=
  match parsed with
  | none => 1
  | some rows => if cursorIsBoundary cursor size rows then 0 else status

theorem cursorResult_cons (status cursor size : Nat) (row : DirectoryRecord)
    (suffix : Option (List DirectoryRecord)) :
    cursorResult status cursor size (suffix.map (row :: ·)) =
      cursorResult (if row.offset = cursor then 0 else status) cursor size suffix := by
  cases suffix with
  | none => rfl
  | some rows =>
      by_cases matchHere : row.offset = cursor
      · simp [cursorResult, cursorIsBoundary, matchHere]
      · simp [cursorResult, cursorIsBoundary, matchHere]

/--
One pass over the assembly loop implements parsing the whole suffix and
searching the resulting boundaries. The two fuel bounds are independent.
At most one iteration per eight bytes plus one final test suffices, even
if the last record is malformed or the buffer ends in a partial header.
-/
theorem ext4ScanInstructions_refines (bytes : Ext4Bytes) (size block count : Nat)
    (typed : Bool) (cursor : Nat)
    (hb : block = 1024 ∨ block = 2048 ∨ block = 4096)
    (hs : size ≤ 4194304) (hc : count < word32Modulus)
    (fuel specFuel offset status : Nat) (ho : offset ≤ size) (ha : offset % 4 = 0)
    (hf : size - offset < 8 * fuel) (hp : size - offset < specFuel) :
    ext4ScanInstructions bytes size block count typed cursor fuel offset status =
      some (cursorResult status cursor size
        (parseDirentsFuel specFuel bytes size block count typed offset)) := by
  induction fuel generalizing specFuel offset status with
  | zero => omega
  | succ fuel ih =>
      cases specFuel with
      | zero => omega
      | succ specFuel =>
          rw [ext4ScanInstructions, ext4ScanStep, parseDirentsFuel]
          by_cases eof : offset = size
          · simp [eof, cursorResult, cursorIsBoundary, eq_comm (a := size) (b := cursor)]
          simp only [ite_eq_right eof, ite_eq_right (Nat.not_lt.mpr ho)]
          have step := ext4DirentInstructions_refines bytes size block count typed
            offset hb hs hc ho ha
          cases parsed : parseDirentAt bytes size block count typed offset with
          | none =>
              rw [parsed, Option.map_none] at step
              rw [step]
              rfl
          | some row =>
              rw [parsed, Option.map_some] at step
              obtain ⟨hmin, hend, _, aligned, advance⟩ :=
                ext4DirentInstructions_progress _ _ _ _ _ _ _ hb hs hc ho ha step
              have pos := parseDirentAt_offset _ _ _ _ _ _ parsed
              rw [step]
              dsimp only
              rw [advance, ih specFuel _ _ hend aligned (by omega) (by omega)]
              cases tail : parseDirentsFuel specFuel bytes size block count typed
                  (offset + row.recLen) with
              | none => rfl
              | some rows =>
                  have h := cursorResult_cons status cursor size row (some rows)
                  rw [pos] at h
                  exact congrArg some h.symm

theorem ext4ScanInstructions_complete (bytes : Ext4Bytes) (size block count : Nat)
    (typed : Bool) (cursor : Nat)
    (hb : block = 1024 ∨ block = 2048 ∨ block = 4096)
    (hs : size ≤ 4194304) (hc : count < word32Modulus) (buf : size ≤ bytes.size) :
    ext4ScanInstructions bytes size block count typed cursor (size / 8 + 1) 0 2 =
      some (validateDirectory bytes size block count typed cursor) := by
  have supported : supportedDirectoryBlockSize block = true := by
    rcases hb with rfl | rfl | rfl <;> decide
  have countBound : count ≤ 0xFFFFFFFF := by unfold word32Modulus at hc; omega
  rw [ext4ScanInstructions_refines _ _ _ _ _ _ hb hs hc _ (size + 1) _ _
        (Nat.zero_le size) rfl (by omega) (by omega)]
  simp only [validateDirectory, parseDirectory, supported, buf, hs, countBound,
    decide_true, Bool.and_self, ↓reduceIte]
  rfl

end ProjectAssembly.Ext4
