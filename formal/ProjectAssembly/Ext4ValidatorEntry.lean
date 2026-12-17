import ProjectAssembly.Ext4ValidatorComposition

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

@[simp] theorem executeGuardAt_test_rdi (s : GuardState) :
    executeGuardAt 0 s =
      some (3, { s with carry := false, zero := decide (s.rdi = 0) }) := by
  simp [executeGuardAt, fetch_test_rdi, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_je_null (s : GuardState) :
    executeGuardAt 3 s = some (if s.zero then 0x110 else 0x09, s) := by
  simp [executeGuardAt, fetch_null_je, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, little32, displacement, Distance.modulus]

@[simp] theorem executeGuardAt_move_base (s : GuardState) :
    executeGuardAt 0x39 s = some (0x3c, { s with rax := s.rdi }) := by
  simp [executeGuardAt, fetch_move_base, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_add_size (s : GuardState) :
    executeGuardAt 0x3c s =
      some (0x3f, { s with
        rax := (s.rax + s.rsi) % word64Modulus
        carry := decide (word64Modulus ≤ s.rax + s.rsi)
        zero := decide ((s.rax + s.rsi) % word64Modulus = 0) }) := by
  simp [executeGuardAt, fetch_add_size, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_jc_end (s : GuardState) :
    executeGuardAt 0x3f s = some (if s.carry then 0x110 else 0x45, s) := by
  simp [executeGuardAt, fetch_add_jc, guardBranchTaken, x86Jb,
    Line.after, Line.bytes, Op.encode, little32, displacement, Distance.modulus]

/-- The upper half of EDX's containing register does not contribute to
the block-size bit test. The mask is itself a 32-bit value. -/
theorem blockMask_low32 (s : GuardState) (lower : 1024 ≤ s.block) :
    and32 s.rdx (sub32 s.rdx 1) =
      and32 s.block (truncate32 (s.block - 1)) := by
  have hb : s.block < word32Modulus := Nat.mod_lt _ (by decide)
  have sub : sub32 s.rdx 1 = sub32 s.block 1 := by
    unfold sub32
    rw [Nat.mod_eq_of_lt hb]
  rw [sub, sub32_of_no_borrow hb (by omega),
    truncate32_of_lt (by omega : s.block - 1 < word32Modulus)]
  have small : s.block - 1 < 2 ^ 32 := by
    change s.block - 1 < 4294967296
    omega
  have lo : s.rdx &&& (2 ^ 32 - 1) = s.block := by
    simpa [GuardState.block, word32Modulus] using
      (Nat.and_two_pow_sub_one_eq_mod s.rdx 32)
  have mask : (2 ^ 32 - 1) &&& (s.block - 1) = s.block - 1 := by
    rw [Nat.and_comm, Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt small]
  have same : s.block &&& (s.block - 1) = s.rdx &&& (s.block - 1) := by
    calc
      s.block &&& (s.block - 1) =
          (s.rdx &&& (2 ^ 32 - 1)) &&& (s.block - 1) :=
        congrArg (fun n => n &&& (s.block - 1)) lo.symm
      _ = s.rdx &&& (s.block - 1) := by rw [Nat.and_assoc, mask]
  unfold and32
  rw [same]

theorem guardJa64 (a b : Nat) : x86Ja (guardCmp64 a b) = decide (b < a) := by
  by_cases lo : a < b
  · have notGt : ¬ b < a := by omega
    simp [guardCmp64, x86Ja, lo, notGt]
  · by_cases eq : a = b
    · simp [guardCmp64, x86Ja, eq]
    · have gt : b < a := by omega
      simp [guardCmp64, x86Ja, lo, eq, gt]

def GuardState.entryScratch (s : GuardState) (ax : Nat) (cf zf : Bool) : GuardState :=
  { s with rax := ax, carry := cf, zero := zf }

/-- The actual entry path stops before the first PUSH or the invalid
return's MOV. All six arguments and the entire save frame are preserved. -/
theorem entryGuardExecution_refines (s : GuardState)
    (hp : s.rdi < word64Modulus) (hs : s.rsi < word64Modulus) :
    ∃ ax cf zf, runGuardUntilBoundary 0x4f 16 0 s =
      some (if ext4EntryGuard s.rdi s.rsi s.block s.flag then 0x4f else 0x110,
        s.entryScratch ax cf zf) := by
  have hb : s.block < word32Modulus := Nat.mod_lt _ (by decide)
  have hf : s.flag < word32Modulus := Nat.mod_lt _ (by decide)
  have cmpBlock (n : Nat) : x86Cmp32 s.rdx n = x86Cmp32 s.block n := by
    simp [x86Cmp32, GuardState.block, Nat.mod_mod]
  have cmpFlag (n : Nat) : x86Cmp32 s.r8 n = x86Cmp32 s.flag n := by
    simp [x86Cmp32, GuardState.flag, Nat.mod_mod]
  have jb := x86Jb_cmp32_eq s.block 1024 hb (by decide)
  have ja := x86Ja_cmp32_eq s.block 4096 hb (by decide)
  have jf := x86Ja_cmp32_eq s.flag 1 hf (by decide)
  have js := guardJa64 s.rsi 4194304
  have carry : addCarry64 s.rdi s.rsi =
      decide (word64Modulus ≤ s.rdi + s.rsi) := by
    simp [addCarry64, Nat.mod_eq_of_lt hp, Nat.mod_eq_of_lt hs]
  by_cases null : s.rdi = 0
  · refine ⟨s.rax, false, true, ?_⟩
    simp [runGuardUntilBoundary, GuardState.entryScratch, ext4EntryGuard, null]
  by_cases low : s.block < 1024
  · refine ⟨s.rax, (x86Cmp32 s.rdx 1024).carry, (x86Cmp32 s.rdx 1024).zero, ?_⟩
    simp [runGuardUntilBoundary, GuardState.entryScratch, ext4EntryGuard,
      ext4BlockGuard, null, cmpBlock, jb, low]
  by_cases high : 4096 < s.block
  · refine ⟨s.rax, (x86Cmp32 s.rdx 4096).carry, (x86Cmp32 s.rdx 4096).zero, ?_⟩
    simp [runGuardUntilBoundary, GuardState.entryScratch, ext4EntryGuard,
      ext4BlockGuard, null, cmpBlock, jb, ja, low, high]
  have maskEq := blockMask_low32 s (by omega)
  by_cases mask : and32 s.block (truncate32 (s.block - 1)) = 0
  · by_cases large : 4194304 < s.rsi
    · refine ⟨sub32 s.rdx 1, (guardCmp64 s.rsi 4194304).carry,
        (guardCmp64 s.rsi 4194304).zero, ?_⟩
      simp [runGuardUntilBoundary, GuardState.entryScratch, ext4EntryGuard,
        ext4BlockGuard, null, cmpBlock, jb, ja, low, high, maskEq, mask, js, large,
        show ¬ s.rsi ≤ 4194304 by omega]
    · have size : s.rsi ≤ 4194304 := by omega
      by_cases wrap : word64Modulus ≤ s.rdi + s.rsi
      · refine ⟨(s.rdi + s.rsi) % word64Modulus, true,
          decide ((s.rdi + s.rsi) % word64Modulus = 0), ?_⟩
        simp [runGuardUntilBoundary, GuardState.entryScratch, ext4EntryGuard,
          ext4BlockGuard, null, cmpBlock, jb, ja, low, high, maskEq, mask, js,
          large, size, carry, wrap]
      · by_cases flag : 1 < s.flag
        · refine ⟨(s.rdi + s.rsi) % word64Modulus, (x86Cmp32 s.r8 1).carry,
            (x86Cmp32 s.r8 1).zero, ?_⟩
          simp [runGuardUntilBoundary, GuardState.entryScratch, ext4EntryGuard,
            ext4BlockGuard, null, cmpBlock, jb, ja, low, high, maskEq, mask, js,
            large, size, carry, wrap, cmpFlag, jf, flag]
        · refine ⟨(s.rdi + s.rsi) % word64Modulus, (x86Cmp32 s.r8 1).carry,
            (x86Cmp32 s.r8 1).zero, ?_⟩
          simp [runGuardUntilBoundary, GuardState.entryScratch, ext4EntryGuard,
            ext4BlockGuard, null, cmpBlock, jb, ja, low, high, maskEq, mask, js,
            large, size, carry, wrap, cmpFlag, jf, flag]
  · refine ⟨sub32 s.rdx 1, false, false, ?_⟩
    simp [runGuardUntilBoundary, GuardState.entryScratch, ext4EntryGuard,
      ext4BlockGuard, null, cmpBlock, jb, ja, low, high, maskEq, mask]

/-- Entry accepts exactly M509's ABI guard, using the actual instruction
trace on the certified linked image and preserving every non-scratch
register in the model. The rejected path needs no directory memory. -/
theorem linkedEntryGuards_refines {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState)
    (hp : s.rdi < word64Modulus) (hs : s.rsi < word64Modulus) :
    ∃ ax cf zf, Trace (linkedStep kernel base m) 0 s
      (if ext4EntryGuard s.rdi s.rsi s.block s.flag then 0x4f else 0x110)
      (s.entryScratch ax cf zf) := by
  obtain ⟨ax, cf, zf, run⟩ := entryGuardExecution_refines s hp hs
  exact ⟨ax, cf, zf, (boundarySteps m 0x4f 16 0 s run).linked linked⟩

end ProjectAssembly.Ext4.Validator
