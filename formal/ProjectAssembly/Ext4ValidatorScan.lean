import ProjectAssembly.Ext4ValidatorRecord
import ProjectAssembly.Ext4AssemblyScan

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

/-- .record updates the saved status before testing for EOF, including
the final visit at exactly RSI. Both compares are full width. -/
def GuardState.checked (s : GuardState) : GuardState :=
  { s with rbp := if s.r10 = s.r9 then 0 else s.rbp,
           carry := decide (s.r10 < s.rsi), zero := decide (s.r10 = s.rsi) }

theorem cursorSteps (m : HeaderMemory) (s : GuardState) :
    Steps m 0x5b s (if s.r10 = s.rsi then 0x109 else 0x6b) s.checked := by
  refine .cons (guardStep m (executeGuardAt_cmp_cursor s))
    (.cons (guardStep m (executeGuardAt_jne_cursor _)) ?_)
  by_cases hit : s.r10 = s.r9
  · simp only [guardCmp64, decide_eq_true hit, Bool.not_true, Bool.false_eq_true,
      ↓reduceIte]
    refine .cons (guardStep m (executeGuardAt_clear_ebp _))
      (.cons (guardStep m (executeGuardAt_cmp_end _)) ?_)
    apply Trace.single
    apply guardStep
    simp [GuardState.checked, guardCmp64, hit]
  · simp only [guardCmp64, decide_eq_false hit, Bool.not_false, ↓reduceIte]
    refine .cons (guardStep m (executeGuardAt_cmp_end _)) ?_
    apply Trace.single
    apply guardStep
    simp [GuardState.checked, guardCmp64, hit]

theorem badSteps (m : HeaderMemory) (s : GuardState) :
    Steps m 0x104 s 0x109 { s with rbp := 1 } := by
  have f : fetch 0x104 = some ⟨0x104, .movEbp 1⟩ := by decide +kernel
  apply Trace.single
  apply guardStep
  simp [executeGuardAt, f, executeGuardScalar, Line.after, Line.bytes, Op.encode, little32]


/-- The offset at .done is either EOF or the first unparseable record.
Even when a tail fails, the prefix has a contiguous sequence of successful
parses. Its length bounds the number of back edges. -/
def ScanStop (m : HeaderMemory) (s : GuardState) (last result : Nat) : Prop :=
  ∃ rows, RecordsCover last s.r10 rows ∧
    (∀ r ∈ rows, parseDirentAt m.bytes s.rsi s.block s.count s.typed r.offset = some r) ∧
    s.r10 + 8 * rows.length ≤ last ∧ last % 4 = 0 ∧
    ((last = s.rsi ∧ (result = 0 ∨ result = 2)) ∨
     (last < s.rsi ∧ result = 1 ∧
      parseDirentAt m.bytes s.rsi s.block s.count s.typed last = none))

/-- The loop preserves the six arguments, RSP and every saved register.
The result is the entire value of RBP, including the zero-extended high half. -/
def ScanRun (step : Nat → GuardState → Option (Nat × GuardState))
    (m : HeaderMemory) (s : GuardState) (result : Nat) : Prop :=
  ∃ ax bx ptr len cf zf last, ScanStop m s last result ∧
    Trace step 0x5b s 0x109 { s.scratch ax bx ptr len cf zf with rbp := result, r10 := last }

theorem ScanInput.checked {m : HeaderMemory} {s : GuardState} (h : ScanInput m s) :
    ScanInput m s.checked :=
  ⟨h.base, h.size, h.small, h.endAddr, h.block, h.flag⟩

/-- Simulation of a terminating M509 run from any aligned suffix. Each
recursive call consumes the actual post-state of M524's backward jump. -/
theorem scanSteps (m : HeaderMemory) (fuel : Nat) (s : GuardState) (result : Nat)
    (input : ScanInput m s) (offset : s.r10 ≤ s.rsi) (aligned : s.r10 % 4 = 0)
    (status : s.rbp = 0 ∨ s.rbp = 2)
    (h : ext4ScanInstructions m.bytes s.rsi s.block s.count s.typed s.r9 fuel s.r10 s.rbp =
      some result) :
    ScanRun (executeValidatorAt m) m s result := by
  induction fuel generalizing s with
  | zero => cases h
  | succ fuel ih =>
    rw [ext4ScanInstructions, ext4ScanStep] at h
    dsimp only at h
    have start := cursorSteps m s
    have saved : s.checked.rbp = 0 ∨ s.checked.rbp = 2 := by
      simp only [GuardState.checked]
      split
      · exact .inl rfl
      · exact status
    by_cases eof : s.r10 = s.rsi
    · rw [ite_eq_left eof] at start h
      have eq : s.checked.rbp = result := Option.some.inj h
      subst result
      exact ⟨s.rax, s.rbx, s.r11, s.r12, s.checked.carry, s.checked.zero, s.r10,
        ⟨[], rfl, by simp, by simp, aligned, .inl ⟨eof, saved⟩⟩, start⟩
    rw [ite_eq_right eof] at start h
    have body := recordStep_refines m s.checked input.checked offset aligned
    change RecordStep (executeValidatorAt m) s.checked
      (ext4DirentInstructions m.bytes s.rsi s.block s.count s.typed s.r10) at body
    have parsed := ext4DirentInstructions_refines m.bytes s.rsi s.block s.count s.typed
      s.r10 input.block input.small s.count_lt offset aligned
    rw [parsed] at body h
    cases row : parseDirentAt m.bytes s.rsi s.block s.count s.typed s.r10 with
    | none =>
      rw [row, Option.map_none] at body h
      cases h
      obtain ⟨ax, bx, ptr, len, c, z, run⟩ := body
      exact ⟨ax, bx, ptr, len, c, z, s.r10,
        ⟨[], rfl, by simp, by simp, aligned, .inr ⟨by omega, rfl, row⟩⟩,
        start.trans (run.trans (badSteps m _))⟩
    | some r =>
      rw [row, Option.map_some] at body h
      dsimp only at h
      obtain ⟨min, stop, _, align, ax, bx, ptr, back⟩ := body
      change 8 ≤ r.recLen at min
      change s.r10 + r.recLen ≤ s.rsi at stop
      have bound : s.r10 + r.recLen < word32Modulus := by
        have := input.small
        unfold word32Modulus
        omega
      rw [truncate32_of_lt bound] at h
      let next := { s.checked.scratch ax bx ptr r.recLen false false with
                    r10 := s.r10 + r.recLen }
      have inv : ScanInput m next :=
        ⟨input.base, input.size, input.small, input.endAddr, input.block, input.flag⟩
      obtain ⟨ax', bx', ptr', len', c', z', last, reached, rest⟩ :=
        ih next inv stop align saved h
      obtain ⟨rows, cover, valid, progress, finalAlign, finalStatus⟩ := reached
      have pos := parseDirentAt_offset _ _ _ _ _ _ row
      refine ⟨ax', bx', ptr', len', c', z', last, ?_, start.trans (back.trans rest)⟩
      refine ⟨r :: rows, ⟨pos, cover⟩, ?_, ?_, finalAlign, finalStatus⟩
      · intro x hx
        rcases List.mem_cons.mp hx with rfl | tail
        · rw [pos]
          exact row
        · exact valid x tail
      · change s.r10 + r.recLen + 8 * rows.length ≤ last at progress
        rw [List.length_cons]
        omega


/-- A suffix execution needs no fuel hypothesis from the caller. The
status can already be zero if the cursor was in the validated prefix. -/
theorem linkedScanSuffix_refines {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState)
    (input : ScanInput m s) (offset : s.r10 ≤ s.rsi) (aligned : s.r10 % 4 = 0)
    (status : s.rbp = 0 ∨ s.rbp = 2) :
    ScanRun (linkedStep kernel base m) m s
      (cursorResult s.rbp s.r9 s.rsi
        (parseDirentsFuel (s.rsi - s.r10 + 1) m.bytes s.rsi s.block s.count s.typed s.r10)) := by
  rw [linkedStep_eq linked]
  apply scanSteps m ((s.rsi - s.r10) / 8 + 1) s _ input offset aligned status
  exact ext4ScanInstructions_refines _ _ _ _ _ _ input.block input.small s.count_lt
    _ _ _ _ offset aligned (by omega) (by omega)

/-- From initialized scan registers to the epilogue, including .bad.
No caller-provided instruction or iteration bound is needed. -/
theorem linkedScan_refines {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState)
    (input : ScanInput m s) (beginning : s.r10 = 0) (initial : s.rbp = 2) :
    ScanRun (linkedStep kernel base m) m s
      (validateDirectory m.bytes s.rsi s.block s.count s.typed s.r9) := by
  rw [linkedStep_eq linked]
  apply scanSteps m (s.rsi / 8 + 1) s _ input (by omega) (by omega) (.inr initial)
  rw [beginning, initial]
  exact ext4ScanInstructions_complete _ _ _ _ _ _ input.block input.small s.count_lt
    (Nat.le_of_eq input.size)

/-- In particular, even a scan with a previous cursor match must execute
the failure path if the remaining byte stream is malformed. -/
theorem linkedScan_malformedTail {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState)
    (input : ScanInput m s) (offset : s.r10 ≤ s.rsi) (aligned : s.r10 % 4 = 0)
    (matched : s.rbp = 0)
    (bad : parseDirentsFuel (s.rsi - s.r10 + 1) m.bytes s.rsi s.block s.count s.typed s.r10 =
      none) :
    ∃ t, Trace (linkedStep kernel base m) 0x5b s 0x109 t ∧ t.rbp = 1 ∧
      s.r10 ≤ t.r10 ∧ t.r10 < s.rsi ∧
      parseDirentAt m.bytes s.rsi s.block s.count s.typed t.r10 = none := by
  have run := linkedScanSuffix_refines linked m s input offset aligned (.inl matched)
  rw [bad] at run
  obtain ⟨ax, bx, ptr, len, cf, zf, last, stop, trace⟩ := run
  obtain ⟨rows, _, _, progress, _, good | fail⟩ := stop
  · simp [cursorResult] at good
  · exact ⟨_, trace, rfl, Nat.le_trans (Nat.le_add_right _ _) progress, fail.1, fail.2.2⟩

end ProjectAssembly.Ext4.Validator
