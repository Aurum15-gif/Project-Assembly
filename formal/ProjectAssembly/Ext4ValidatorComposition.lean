import ProjectAssembly.Ext4ValidatorScan

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

/-- Successful scalar runs lift to actual instruction traces. -/
theorem boundarySteps (m : HeaderMemory) (boundary fuel pc : Nat) (s : GuardState) :
    Follows m pc s (runGuardUntilBoundary boundary fuel pc s) := by
  induction fuel generalizing pc s with
  | zero =>
    rw [runGuardUntilBoundary]
    split
    · exact .here
    · intro q t h; cases h
  | succ fuel ih =>
    rw [runGuardUntilBoundary]
    split
    · exact .here
    · intro q t h
      cases e : executeGuardAt pc s with
      | none => simp [e] at h
      | some v =>
        obtain ⟨next, u⟩ := v
        rw [e] at h
        exact .cons (guardStep m e) (ih next u h)

/-- The shared epilogue restores the actual abstract save frame for every
status, not merely the initial status two. -/
theorem epilogueFromState_refines (s : GuardState) (entryRsp bx bp len : Nat)
    (rest : List (Saved × Nat)) (hRsp : entryRsp < word64Modulus)
    (hStack : 24 ≤ entryRsp) (stack : s.rsp = entryRsp - 24)
    (frame : s.saved = [(.r12, len), (.rbp, bp), (.rbx, bx)] ++ rest) :
    validEpilogueExecution s =
      some (0x10f, { s with
        rax := s.rbp % word32Modulus
        rsp := entryRsp
        rbx := bx
        rbp := bp
        r12 := len
        saved := rest }) := by
  have hInc1 : incRsp64 (entryRsp - 24) = entryRsp - 16 := by
    rw [incRsp64_of_lt (entryRsp - 24) (by omega)]
    omega
  have hInc2 : incRsp64 (entryRsp - 16) = entryRsp - 8 := by
    rw [incRsp64_of_lt (entryRsp - 16) (by omega)]
    omega
  have hInc3 : incRsp64 (entryRsp - 8) = entryRsp := by
    rw [incRsp64_of_lt (entryRsp - 8) (by omega)]
    omega
  simp [validEpilogueExecution, runGuardUntilBoundary, stack, frame,
    hInc1, hInc2, hInc3]

/-- From the accepted entry's prologue through every scan outcome to RET.
No assumption on the record contents, cursor match, or scan fuel is needed.
The caller's abstract stack frame and modeled buffer are still assumptions. -/
theorem linkedPrologueScanEpilogue_refines {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState)
    (input : ScanInput m s) (hRsp : s.rsp < word64Modulus)
    (hStack : 24 ≤ s.rsp) :
    ∃ t, Trace (linkedStep kernel base m) 0x4f s 0x10f t ∧
      t.rax = validateDirectory m.bytes s.rsi s.block s.count s.typed s.r9 ∧
      t.rsp = s.rsp ∧ t.rbx = s.rbx ∧ t.rbp = s.rbp ∧ t.r12 = s.r12 ∧
      t.saved = s.saved := by
  let start : GuardState := { s with
    rsp := s.rsp - 24
    rbp := 2
    r10 := 0
    saved := [(.r12, s.r12), (.rbp, s.rbp), (.rbx, s.rbx)] ++ s.saved }
  have pro : Steps m 0x4f s 0x5b start :=
    boundarySteps m 0x5b 5 0x4f s (prologueExecutionFromState_refines s hRsp hStack)
  have inv : ScanInput m start :=
    ⟨input.base, input.size, input.small, input.endAddr, input.block, input.flag⟩
  let result := validateDirectory m.bytes s.rsi s.block s.count s.typed s.r9
  have run : ScanRun (linkedStep kernel base m) m start result :=
    linkedScan_refines linked m start inv rfl rfl
  obtain ⟨ax, bx, ptr, len, cf, zf, last, stop, scan⟩ := run
  let scanned : GuardState :=
    { start.scratch ax bx ptr len cf zf with rbp := result, r10 := last }
  have status : result = 0 ∨ result = 1 ∨ result = 2 := by
    obtain ⟨rows, cover, valid, progress, aligned, final⟩ := stop
    rcases final with good | bad
    · rcases good.2 with zero | two
      · exact .inl zero
      · exact .inr (.inr two)
    · exact .inr (.inl bad.2.1)
  have small : result < word32Modulus := by
    rcases status with zero | one | two
    · rw [zero]; decide
    · rw [one]; decide
    · rw [two]; decide
  let restored : GuardState := { scanned with
    rax := result
    rsp := s.rsp
    rbx := s.rbx
    rbp := s.rbp
    r12 := s.r12
    saved := s.saved }
  have ep : Steps m 0x109 scanned 0x10f restored := by
    apply boundarySteps m 0x10f 4 0x109 scanned
    have h := epilogueFromState_refines scanned s.rsp s.rbx s.rbp s.r12
      s.saved hRsp hStack rfl rfl
    change validEpilogueExecution scanned =
      some (0x10f, { scanned with
        rax := result % word32Modulus
        rsp := s.rsp
        rbx := s.rbx
        rbp := s.rbp
        r12 := s.r12
        saved := s.saved }) at h
    rw [Nat.mod_eq_of_lt small] at h
    exact h
  exact ⟨restored, (pro.linked linked).trans (scan.trans (ep.linked linked)),
    rfl, rfl, rfl, rfl, rfl, rfl⟩

end ProjectAssembly.Ext4.Validator
