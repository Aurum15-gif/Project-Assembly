import ProjectAssembly.Ext4Assembly

namespace ProjectAssembly.Ext4

/-- The condition-code facts produced by an unsigned 32-bit CMP. -/
structure X86UnsignedCmp where
  carry : Bool
  zero : Bool
  deriving DecidableEq, Repr

/--
Unsigned 32-bit CMP: CF is set exactly when the left operand is below the
right operand, and ZF exactly when the operands are equal.
-/
def x86Cmp32 (left right : Nat) : X86UnsignedCmp :=
  let lhs := left % word32Modulus
  let rhs := right % word32Modulus
  { carry := decide (lhs < rhs), zero := decide (lhs = rhs) }

def x86Jb (flags : X86UnsignedCmp) : Bool := flags.carry

/-- JA is CF=0 and ZF=0 after an unsigned CMP. -/
def x86Ja (flags : X86UnsignedCmp) : Bool := !flags.carry && !flags.zero

theorem x86Jb_cmp32_eq (left right : Nat)
    (hLeft : left < word32Modulus) (hRight : right < word32Modulus) :
    x86Jb (x86Cmp32 left right) = decide (left < right) := by
  simp [x86Jb, x86Cmp32, Nat.mod_eq_of_lt hLeft, Nat.mod_eq_of_lt hRight]

theorem x86Ja_cmp32_eq (left right : Nat)
    (hLeft : left < word32Modulus) (hRight : right < word32Modulus) :
    x86Ja (x86Cmp32 left right) = decide (right < left) := by
  unfold x86Ja x86Cmp32
  simp only [Nat.mod_eq_of_lt hLeft, Nat.mod_eq_of_lt hRight]
  by_cases hBelow : left < right
  · have hNotAbove : ¬ right < left := by omega
    have hNotEqual : left ≠ right := by omega
    simp [hBelow, hNotAbove, hNotEqual]
  · by_cases hEqual : left = right
    · simp [hBelow, hEqual]
    · have hAbove : right < left := by omega
      simp [hBelow, hEqual, hAbove]

/--
Boolean acceptance condition for EXT4_VALIDATE_DIRENT_LENGTH:
CMP/JB rec_len >= 8, TEST alignment, CMP/JA rec_len <= remaining,
and CMP/JA name_len+8 <= rec_len.
-/
def ext4RecordLengthMacroAccepts
    (recLen nameLen remaining : Nat) : Bool :=
  !(x86Jb (x86Cmp32 recLen 8)) &&
  (recLen % 4 == 0) &&
  !(x86Ja (x86Cmp32 recLen remaining)) &&
  !(x86Ja (x86Cmp32 (nameLen + 8) recLen))

/--
The production macro accepts exactly the M503 record-length geometry
predicate when the 16-bit load, 255-byte name bound, and 32-bit remaining
span preconditions hold.
-/
theorem ext4RecordLengthMacroAccepts_refines
    (recLen nameLen remaining : Nat)
    (hRecLen : recLen < 65536)
    (hNameLen : nameLen ≤ 255)
    (hRemaining : remaining < word32Modulus) :
    ext4RecordLengthMacroAccepts recLen nameLen remaining = true ↔
      8 ≤ recLen ∧
      recLen % 4 = 0 ∧
      recLen ≤ remaining ∧
      nameLen + 8 ≤ recLen := by
  have hRec32 : recLen < word32Modulus := by
    change recLen < 4294967296
    omega
  have hNameEnd32 : nameLen + 8 < word32Modulus := by
    change nameLen + 8 < 4294967296
    omega
  have hEight32 : 8 < word32Modulus := by
    change 8 < 4294967296
    omega
  have hJb := x86Jb_cmp32_eq recLen 8 hRec32 hEight32
  have hJaRemaining := x86Ja_cmp32_eq recLen remaining hRec32 hRemaining
  have hJaName := x86Ja_cmp32_eq (nameLen + 8) recLen hNameEnd32 hRec32
  simp [ext4RecordLengthMacroAccepts, hJb, hJaRemaining, hJaName,
    Bool.and_eq_true_iff, beq_iff_eq, and_assoc, and_left_comm, and_comm]

end ProjectAssembly.Ext4
