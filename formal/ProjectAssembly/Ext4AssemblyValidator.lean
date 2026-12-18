import ProjectAssembly.Ext4AssemblyScan

namespace ProjectAssembly.Ext4

def word64Modulus : Nat := 18446744073709551616

/-- JB/JA limit EDX before the power-of-two test with EAX = EDX - 1. -/
def ext4BlockGuard (block : Nat) : Bool :=
  !x86Jb (x86Cmp32 block 1024) && !x86Ja (x86Cmp32 block 4096) &&
    (and32 block (truncate32 (block - 1)) == 0)

theorem ext4BlockGuard_refines (block : Nat) (hb : block < word32Modulus) :
    ext4BlockGuard block = true ↔ supportedDirectoryBlockSize block = true := by
  have lower : 1024 < word32Modulus := by decide
  have upper : 4096 < word32Modulus := by decide
  have hsub : block - 1 < word32Modulus := by omega
  simp only [ext4BlockGuard, x86Jb_cmp32_eq _ _ hb lower,
    x86Ja_cmp32_eq _ _ hb upper, truncate32_of_lt hsub,
    and32_of_mask_lt _ _ hsub, Bool.and_eq_true_iff, Bool.not_eq_true',
    decide_eq_false_iff_not, Nat.not_lt, beq_iff_eq, supportedDirectoryBlockSize,
    Bool.or_eq_true]
  constructor
  · rintro ⟨⟨lo, hi⟩, mask⟩
    obtain ⟨k, rfl⟩ := (Nat.and_sub_one_eq_zero_iff_isPowerOfTwo (by omega)).mp mask
    have lk : 10 ≤ k := (Nat.pow_le_pow_iff_right (by decide : 1 < 2)).mp lo
    have uk : k ≤ 12 := (Nat.pow_le_pow_iff_right (by decide : 1 < 2)).mp hi
    have : k = 10 ∨ k = 11 ∨ k = 12 := by omega
    rcases this with rfl | rfl | rfl <;> decide
  · rintro ((rfl | rfl) | rfl) <;> decide

/-- Unsigned ADD RAX, RSI sets carry exactly when the end address wraps. -/
def addCarry64 (left right : Nat) : Bool :=
  decide (word64Modulus ≤ left % word64Modulus + right % word64Modulus)

/-- The base and size use full registers. The block and flag use low 32 bits. -/
def ext4EntryGuard (base size block flag : Nat) : Bool :=
  base != 0 && ext4BlockGuard block && decide (size ≤ 4194304) &&
    !addCarry64 base size && !x86Ja (x86Cmp32 flag 1)

theorem ext4EntryGuard_refines (base size block flag : Nat)
    (hp : base < word64Modulus) (hs : size < word64Modulus)
    (hb : block < word32Modulus) (hf : flag < word32Modulus) :
    ext4EntryGuard base size block flag = true ↔
      (base ≠ 0 ∧ base + size < word64Modulus ∧ flag ≤ 1) ∧
      (supportedDirectoryBlockSize block = true ∧ size ≤ 4194304) := by
  simp [ext4EntryGuard, addCarry64, Nat.mod_eq_of_lt hp, Nat.mod_eq_of_lt hs,
    x86Ja_cmp32_eq _ 1 hf (by decide), ext4BlockGuard_refines block hb,
    and_comm, and_left_comm, and_assoc]

/-- Every in-range byte address is representable, including in a high-half buffer. -/
theorem ext4EntryGuard_address (base size block flag : Nat)
    (hp : base < word64Modulus) (hs : size < word64Modulus)
    (hb : block < word32Modulus) (hf : flag < word32Modulus)
    (entry : ext4EntryGuard base size block flag = true)
    (i : Nat) (hi : i < size) :
    (base + i) % word64Modulus = base + i ∧ base ≤ base + i ∧
    base + i < base + size ∧ base + size < word64Modulus := by
  have h := (ext4EntryGuard_refines _ _ _ _ hp hs hb hf).mp entry
  exact ⟨Nat.mod_eq_of_lt (by omega), by omega, by omega, h.1.2.1⟩

/-- Entry through .invalid or the EBP=2, R10D=0 initialization and scan. -/
def ext4ValidatorInstructions (bytes : Ext4Bytes)
    (base size block count flag cursor : Nat) : Option Nat :=
  if ext4EntryGuard base size block flag then
    ext4ScanInstructions bytes size block count (flag != 0) cursor (size / 8 + 1) 0 2
  else some 1

/-- Extend M503 by the three ABI conditions its byte array and Bool cannot express. -/
def validateDirectoryABI (bytes : Ext4Bytes) (base size block count flag cursor : Nat) : Nat :=
  if base ≠ 0 ∧ base + size < word64Modulus ∧ flag ≤ 1 then
    validateDirectory bytes size block count (flag == 1) cursor
  else 1

theorem ext4ValidatorInstructions_refines (bytes : Ext4Bytes)
    (base size block count flag cursor : Nat)
    (hp : base < word64Modulus) (hs : size < word64Modulus)
    (hb : block < word32Modulus) (hc : count < word32Modulus) (hf : flag < word32Modulus)
    (buf : ext4EntryGuard base size block flag = true → size ≤ bytes.size) :
    ext4ValidatorInstructions bytes base size block count flag cursor =
      some (validateDirectoryABI bytes base size block count flag cursor) := by
  have guard := ext4EntryGuard_refines _ _ _ _ hp hs hb hf
  unfold ext4ValidatorInstructions validateDirectoryABI
  by_cases abi : base ≠ 0 ∧ base + size < word64Modulus ∧ flag ≤ 1
  · rw [ite_eq_left abi]
    by_cases geom : supportedDirectoryBlockSize block = true ∧ size ≤ 4194304
    · have ok := guard.mpr ⟨abi, geom⟩
      have sizes : block = 1024 ∨ block = 2048 ∨ block = 4096 := by
        simpa [supportedDirectoryBlockSize, or_assoc] using geom.1
      have typed : (flag != 0) = (flag == 1) := by
        have : flag = 0 ∨ flag = 1 := by omega
        rcases this with rfl | rfl <;> rfl
      rw [ite_eq_left ok, typed]
      exact ext4ScanInstructions_complete _ _ _ _ _ _ sizes geom.2 hc (buf ok)
    · have fail := mt guard.mp (fun h => geom h.2)
      rw [ite_eq_right fail]
      unfold validateDirectory parseDirectory
      rw [ite_eq_right (by simp only [Bool.and_eq_true_iff, decide_eq_true_eq]
                           exact fun h => geom ⟨h.1.1.1, h.1.2⟩)]
  · rw [ite_eq_right abi, ite_eq_right (mt guard.mp (fun h => abi h.1))]

/-- A zero result always has a complete parse as witness, even for cursor zero. -/
theorem ext4ValidatorInstructions_success_iff (bytes : Ext4Bytes)
    (base size block count flag cursor : Nat)
    (hp : base < word64Modulus) (hs : size < word64Modulus)
    (hb : block < word32Modulus) (hc : count < word32Modulus) (hf : flag < word32Modulus)
    (buf : ext4EntryGuard base size block flag = true → size ≤ bytes.size) :
    ext4ValidatorInstructions bytes base size block count flag cursor = some 0 ↔
      (base ≠ 0 ∧ base + size < word64Modulus ∧ flag ≤ 1) ∧
      ∃ rows, parseDirectory bytes size block count (flag == 1) = some rows ∧
        RecordsCover size 0 rows ∧ cursorIsBoundary cursor size rows = true := by
  rw [ext4ValidatorInstructions_refines _ _ _ _ _ _ _ hp hs hb hc hf buf]
  unfold validateDirectoryABI
  split
  · rename_i accepted
    unfold validateDirectory
    cases h : parseDirectory bytes size block count (flag == 1) with
    | none => simp
    | some rows =>
        have covered := parseDirectory_covers _ _ _ _ _ h
        cases hcurs : cursorIsBoundary cursor size rows <;> simp [accepted, covered, hcurs]
  · rename_i rejected
    simp [rejected]

end ProjectAssembly.Ext4
