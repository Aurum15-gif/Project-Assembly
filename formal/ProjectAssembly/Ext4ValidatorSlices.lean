import ProjectAssembly.Ext4ValidatorTrace

namespace ProjectAssembly.Ext4.Validator

/-! Lift earlier straight-line and short-circuit runners into traces.
The certificates below prove that the runners neither skip an instruction
nor replace the PC, registers or flags at an internal boundary. -/

variable {m : HeaderMemory} {pc q : Nat} {s t : GuardState}

/-- Every successful result of the earlier scalar interpreter is also a
step of the extended interpreter. Unsupported operations had no result. -/
theorem guardStep (m : HeaderMemory) (h : executeGuardAt pc s = some (q, t)) :
    executeValidatorAt m pc s = some (q, t) := by
  cases f : fetch pc with
  | none => simp [executeGuardAt, f] at h
  | some line =>
    cases op : line.op <;>
      simp only [executeGuardAt, executeValidatorAt, f, op, executeValidatorScalar,
        executeGuardScalar, Option.map_none, reduceCtorEq] at h ⊢ <;>
      exact h

def Follows (m : HeaderMemory) (pc : Nat) (s : GuardState)
    (out : Option (Nat × GuardState)) : Prop :=
  ∀ ⦃q t⦄, out = some (q, t) → Steps m pc s q t

theorem Follows.here : Follows m pc s (some (pc, s)) := by
  intro q t h
  cases h
  exact .refl

theorem Follows.one : Follows m pc s (executeValidatorAt m pc s) :=
  fun _ _ h => .single h

theorem Follows.guard : Follows m pc s (executeGuardAt pc s) :=
  fun _ _ h => .single (guardStep m h)

theorem Follows.bind {out : Option (Nat × GuardState)}
    {k : Nat × GuardState → Option (Nat × GuardState)}
    (prefixRun : Follows m pc s out)
    (nextRun : ∀ next u, Follows m next u (k (next, u))) :
    Follows m pc s (out >>= k) := by
  intro q t h
  cases e : out with
  | none => simp [e] at h
  | some v =>
    obtain ⟨next, u⟩ := v
    rw [e] at h
    exact (prefixRun e).trans (nextRun next u h)

theorem remainingSteps (m : HeaderMemory) (fuel pc : Nat) (s : GuardState) :
    Follows m pc s (runGuardUntilMacroBoundary fuel pc s) := by
  induction fuel generalizing pc s with
  | zero =>
    rw [runGuardUntilMacroBoundary]
    split
    · exact .here
    · intro q t h; cases h
  | succ fuel ih =>
    rw [runGuardUntilMacroBoundary]
    split
    · exact .here
    · intro q t h
      cases e : executeGuardAt pc s with
      | none => simp [e] at h
      | some v =>
        obtain ⟨next, u⟩ := v
        rw [e] at h
        exact .cons (guardStep m e) (ih next u h)

theorem headerSteps (m : HeaderMemory) (s : GuardState) :
    Follows m 0x80 s (headerGuardExecution s) := by
  unfold headerGuardExecution
  apply Follows.bind .guard
  intro a u
  apply Follows.bind .guard
  intro b v
  dsimp only
  split
  · exact .here
  · exact .guard

theorem decoderSteps (m : HeaderMemory) (s : GuardState) :
    Follows m 0x89 s (nameLengthDecoderExecution m s) := by
  unfold nameLengthDecoderExecution
  repeat' first
    | exact Follows.one
    | exact Follows.here
    | apply Follows.bind Follows.one; intro _ _; dsimp only
    | split

theorem geometrySteps (m : HeaderMemory) (s : GuardState) :
    Follows m 0xb4 s (recordLengthGeometryExecution m s) := by
  unfold recordLengthGeometryExecution
  repeat' first
    | exact Follows.one
    | exact Follows.here
    | apply Follows.bind Follows.one; intro _ _; dsimp only
    | split

theorem decodeSteps (m : HeaderMemory) (s : GuardState) :
    Follows m 0x89 s (decodeGeometryExecution m s) := by
  unfold decodeGeometryExecution
  apply Follows.bind (decoderSteps m s)
  intro pc decoded
  dsimp only
  split
  · subst pc
    unfold recordLengthExecution
    apply Follows.bind .one
    intro pc loaded
    dsimp only
    split
    · subst pc
      exact geometrySteps m loaded
    · intro q t h; cases h
  · exact .here

end ProjectAssembly.Ext4.Validator
