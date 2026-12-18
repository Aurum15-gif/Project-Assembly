import ProjectAssembly.BootCacheTraversalInvariant

namespace ProjectAssembly.BootCacheTraversalTotality

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheVariableSelection (State)

/-- Byte values are bounded independently of whether addresses have
hardware translations. Mapped memory is still an external premise. -/
def ByteValid (m : ByteMemory) : Prop := ∀ a, m a < 256

theorem read_bound (m : ByteMemory) (valid : ByteValid m) (address width : Nat) :
    readLE m address width < 256 ^ width := by
  induction width generalizing address with
  | zero =>
    change 0 < (1 : Nat)
    decide
  | succ width ih =>
    have head := valid address
    have tail := ih (address + 1)
    rw [readLE, Nat.pow_succ]
    omega

theorem write_valid (m : ByteMemory) (valid : ByteValid m) (address width value : Nat) :
    ByteValid (writeLE m address width value) := by
  intro a
  by_cases outside : a < address ∨ address + width ≤ a
  · rw [writeLE_outside _ _ _ _ _ outside]
    exact valid a
  · rw [writeLE_inside _ _ _ _ _ (by omega) (by omega)]
    exact Nat.mod_lt _ (by decide)

def Valid (s : State) : Prop :=
  ByteValid s.frame.mem ∧ s.frame.regs.r15 < 2^32 ∧ s.r9 < 2^32

theorem initial_valid (s : State) (bytes : ByteValid s.frame.mem)
    (current : s.frame.regs.r15 < 2^32) :
    Valid (BootCacheVariableSelection.initCounters BootCacheVariableSelection.specOperands s) := by
  refine ⟨bytes, current, ?_⟩
  change 0 < (2^32 : Nat)
  decide

set_option maxHeartbeats 10000000 in
theorem row_width (s : State) (valid : Valid s) :
    BootCacheOrderedTraversal.Widths (BootCacheVariableSelection.rowState BootCacheVariableSelection.specOperands s) := by
  change s.frame.regs.r15 < 2^32 ∧
    readLE s.frame.mem (BootCacheVariableSelection.rowAddress BootCacheVariableSelection.specOperands s + 16) 4 < 2^32 ∧ s.r9 < 2^32
  exact ⟨valid.2.1, read_bound s.frame.mem valid.1 _ 4, valid.2.2⟩

theorem combine_width (a b ty : Nat) (current : a < 2^32)
    (h : BootCacheOverlapResolve.combine BootCacheOverlapResolve.specOperands a b = some ty) : ty < 2^32 := by
  unfold BootCacheOverlapResolve.combine at h
  split at h
  · cases h
    exact current
  · split at h
    · cases h
      decide
    · split at h
      · cases h
        decide
      · split at h
        · split at h
          · cases h
            decide
          · contradiction
        · split at h
          · split at h
            · cases h
              decide
            · contradiction
          · contradiction

theorem resolved_width (a b n ty k : Nat) (current : a < 2^32)
    (incoming : b < 2^32)
    (h : BootCacheOverlapResolve.resolved BootCacheOverlapResolve.specOperands a b n = some (ty, k)) :
    ty < 2^32 ∧ k < 2^32 := by
  by_cases zero : n = 0
  · subst n
    rw [BootCacheOverlapResolve.first_match] at h
    cases h
    exact ⟨incoming, by decide⟩
  · rw [BootCacheOverlapResolve.resolved, ite_eq_right zero] at h
    cases hc : BootCacheOverlapResolve.combine BootCacheOverlapResolve.specOperands a b with
    | none => rw [hc] at h; contradiction
    | some t =>
      have width := combine_width a b t current hc
      rw [hc] at h
      cases h
      exact ⟨width, Nat.mod_lt _ (by decide)⟩

theorem minimum_valid (s : State) (candidate : Nat) (bytes : ByteValid s.frame.mem) :
    ByteValid (BootCacheBoundaryUpdate.minimumStore s candidate) := by
  unfold BootCacheBoundaryUpdate.minimumStore
  split
  · exact write_valid _ bytes _ _ _
  · exact bytes

set_option maxHeartbeats 10000000 in
theorem boundary_valid (entry : Nat) (s : State) (d : Nat) (path : BootCacheOrderedTraversal.Path)
    (valid : Valid s) :
    Valid (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) s d path).state := by
  cases path with
  | matching => exact ⟨minimum_valid s s.r10 valid.1, valid.2⟩
  | beforeRange => exact ⟨minimum_valid s s.frame.regs.rbx valid.1, valid.2⟩
  | skip => exact valid
  | done => exact ⟨write_valid _ valid.1 _ _ _, valid.2⟩
  | undefined => exact valid

theorem boundary_target (entry : Nat) (s : State) (d : Nat) (p : BootCacheOrderedTraversal.Path) :
    (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) s d p).target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry ∨
    (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) s d p).target = (BootCacheOrderedTraversal.boundaryLayout entry).ret := by
  cases p
  · exact Or.inl rfl
  · exact Or.inl rfl
  · exact Or.inl rfl
  · exact Or.inr rfl
  · exact Or.inr rfl

theorem overlap_total (entry : Nat) (s : State) (valid : Valid s)
    (incoming : s.rcx < 2^32) :
    ∃ q : State × BootCacheOrderedTraversal.Path,
      (BootCacheOrderedTraversal.checkedOverlap entry s).bind (BootCacheOrderedTraversal.overlapPath entry) = some q ∧ Valid q.1 := by
  have widths : BootCacheOrderedTraversal.Widths s := ⟨valid.2.1, incoming, valid.2.2⟩
  rw [BootCacheOrderedTraversal.checkedOverlap, ite_eq_left widths]
  change ∃ q : State × BootCacheOrderedTraversal.Path, BootCacheOrderedTraversal.overlapPath entry (BootCacheOverlapResolve.run BootCacheOverlapResolve.specOperands (BootCacheOrderedTraversal.overlapLayout entry) s) = some q ∧ Valid q.1
  unfold BootCacheOverlapResolve.run
  cases h : BootCacheOverlapResolve.resolved BootCacheOverlapResolve.specOperands s.frame.regs.r15 s.rcx s.r9 with
  | none =>
    refine ⟨(s, .undefined), ?_, valid⟩
    unfold BootCacheOrderedTraversal.overlapPath
    rw [ite_eq_left (show (BootCacheOrderedTraversal.overlapLayout entry).undefinedEntry = (BootCacheOrderedTraversal.overlapLayout entry).undefinedEntry from rfl)]
    <;> rfl
  | some pair =>
    obtain ⟨ty, n⟩ := pair
    have bounds := resolved_width _ _ _ _ _ valid.2.1 incoming h
    refine ⟨(BootCacheOverlapResolve.update s ty n, .matching), ?_, ⟨valid.1, bounds⟩⟩
    unfold BootCacheOrderedTraversal.overlapPath
    have ne : (BootCacheOrderedTraversal.overlapLayout entry).updateEntry ≠ (BootCacheOrderedTraversal.overlapLayout entry).undefinedEntry := by
      change entry + 455 ≠ entry + 497
      omega
    rw [ite_eq_right ne, ite_eq_left (show (BootCacheOrderedTraversal.overlapLayout entry).updateEntry = (BootCacheOrderedTraversal.overlapLayout entry).updateEntry from rfl)]
    <;> rfl

theorem route_done (entry : Nat) (s : State) :
    BootCacheOrderedTraversal.route entry (BootCacheOrderedTraversal.checkedOverlap entry) ((BootCacheOrderedTraversal.selectionLayout entry).doneEntry, s) = some (s, .done) := by
  unfold BootCacheOrderedTraversal.route
  rw [ite_eq_left (show (BootCacheOrderedTraversal.selectionLayout entry).doneEntry = (BootCacheOrderedTraversal.selectionLayout entry).doneEntry from rfl)]
  <;> rfl

theorem route_skip (entry : Nat) (s : State) :
    BootCacheOrderedTraversal.route entry (BootCacheOrderedTraversal.checkedOverlap entry) ((BootCacheOrderedTraversal.selectionLayout entry).nextEntry, s) = some (s, .skip) := by
  unfold BootCacheOrderedTraversal.route
  have ne : (BootCacheOrderedTraversal.selectionLayout entry).nextEntry ≠ (BootCacheOrderedTraversal.selectionLayout entry).doneEntry := by
    change entry + 477 ≠ entry + 485
    omega
  rw [ite_eq_right ne, ite_eq_left (show (BootCacheOrderedTraversal.selectionLayout entry).nextEntry = (BootCacheOrderedTraversal.selectionLayout entry).nextEntry from rfl)]
  <;> rfl

theorem route_before (entry : Nat) (s : State) :
    BootCacheOrderedTraversal.route entry (BootCacheOrderedTraversal.checkedOverlap entry) ((BootCacheOrderedTraversal.selectionLayout entry).beforeEntry, s) = some (s, .beforeRange) := by
  unfold BootCacheOrderedTraversal.route
  have a : (BootCacheOrderedTraversal.selectionLayout entry).beforeEntry ≠ (BootCacheOrderedTraversal.selectionLayout entry).doneEntry := by
    change entry + 467 ≠ entry + 485
    omega
  have b : (BootCacheOrderedTraversal.selectionLayout entry).beforeEntry ≠ (BootCacheOrderedTraversal.selectionLayout entry).nextEntry := by
    change entry + 467 ≠ entry + 477
    omega
  rw [ite_eq_right a, ite_eq_right b, ite_eq_left (show (BootCacheOrderedTraversal.selectionLayout entry).beforeEntry = (BootCacheOrderedTraversal.selectionLayout entry).beforeEntry from rfl)]
  <;> rfl

theorem route_match (entry : Nat) (s : State) :
    BootCacheOrderedTraversal.route entry (BootCacheOrderedTraversal.checkedOverlap entry) ((BootCacheOrderedTraversal.selectionLayout entry).matching, s) =
      (BootCacheOrderedTraversal.checkedOverlap entry s).bind (BootCacheOrderedTraversal.overlapPath entry) := by
  unfold BootCacheOrderedTraversal.route
  have a : (BootCacheOrderedTraversal.selectionLayout entry).matching ≠ (BootCacheOrderedTraversal.selectionLayout entry).doneEntry := by
    change entry + 376 ≠ entry + 485
    omega
  have b : (BootCacheOrderedTraversal.selectionLayout entry).matching ≠ (BootCacheOrderedTraversal.selectionLayout entry).nextEntry := by
    change entry + 376 ≠ entry + 477
    omega
  have c : (BootCacheOrderedTraversal.selectionLayout entry).matching ≠ (BootCacheOrderedTraversal.selectionLayout entry).beforeEntry := by
    change entry + 376 ≠ entry + 467
    omega
  rw [ite_eq_right a, ite_eq_right b, ite_eq_right c,
    ite_eq_left (show (BootCacheOrderedTraversal.selectionLayout entry).matching = (BootCacheOrderedTraversal.selectionLayout entry).matching from rfl)]
  <;> rfl

set_option maxHeartbeats 10000000 in
theorem route_total (entry : Nat) (s : State) (valid : Valid s) :
    ∃ q : State × BootCacheOrderedTraversal.Path,
      BootCacheOrderedTraversal.route entry (BootCacheOrderedTraversal.checkedOverlap entry) (BootCacheVariableSelection.step BootCacheVariableSelection.specOperands (BootCacheOrderedTraversal.selectionLayout entry) s) =
        some q ∧ Valid q.1 := by
  by_cases ending : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s ≤ s.r8 % (2^32)
  · rw [BootCacheVariableSelection.done _ _ ending]
    exact ⟨(s, .done), route_done entry s, valid⟩
  · have inside : s.r8 % (2^32) < BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s := by omega
    by_cases disabled : BootCacheVariableSelection.rowFlags BootCacheVariableSelection.specOperands s ≠ 1
    · rw [BootCacheVariableSelection.skips_invalid _ _ inside disabled]
      exact ⟨(BootCacheVariableSelection.addressState BootCacheVariableSelection.specOperands s, .skip), route_skip entry _, valid⟩
    · have enabled : BootCacheVariableSelection.rowFlags BootCacheVariableSelection.specOperands s = 1 := by omega
      by_cases before : s.frame.regs.r13 < BootCacheVariableSelection.rowBase BootCacheVariableSelection.specOperands s
      · rw [BootCacheVariableSelection.before_range _ _ inside enabled before]
        exact ⟨(BootCacheVariableSelection.rowState BootCacheVariableSelection.specOperands s, .beforeRange), route_before entry _, valid⟩
      · have base : BootCacheVariableSelection.rowBase BootCacheVariableSelection.specOperands s ≤ s.frame.regs.r13 := by omega
        by_cases after : BootCacheVariableSelection.rowEnd BootCacheVariableSelection.specOperands s ≤ s.frame.regs.r13
        · rw [BootCacheVariableSelection.after_range _ _ inside enabled base after]
          exact ⟨(BootCacheVariableSelection.rowState BootCacheVariableSelection.specOperands s, .skip), route_skip entry _, valid⟩
        · have within : s.frame.regs.r13 < BootCacheVariableSelection.rowEnd BootCacheVariableSelection.specOperands s := by omega
          rw [BootCacheVariableSelection.in_range _ _ inside enabled base within, route_match]
          exact overlap_total entry _ valid (row_width s valid).2.1

set_option maxHeartbeats 10000000 in
theorem tick_total (entry : Nat) (s : State) (d : Nat) (valid : Valid s) :
    ∃ out : BootCacheOrderedTraversal.Result, BootCacheOrderedTraversal.tick entry s d = some out ∧ Valid out.state ∧
      (out.target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry ∨ out.target = (BootCacheOrderedTraversal.boundaryLayout entry).ret) := by
  obtain ⟨q, routed, qvalid⟩ := route_total entry s valid
  refine ⟨BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) q.1 d q.2, ?_,
    boundary_valid entry q.1 d q.2 qvalid, boundary_target entry q.1 d q.2⟩
  change (BootCacheOrderedTraversal.route entry (BootCacheOrderedTraversal.checkedOverlap entry) (BootCacheVariableSelection.step BootCacheVariableSelection.specOperands (BootCacheOrderedTraversal.selectionLayout entry) s)).bind
    (fun p => some (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) p.1 d p.2)) = _
  rw [routed] <;> rfl

theorem linked_tick_total {kernel : List Nat} {entry : Nat} (linked : BootCacheOrderedTraversal.Linked kernel entry)
    (s : State) (d : Nat) (valid : Valid s) :
    ∃ out : BootCacheOrderedTraversal.Result, BootCacheOrderedTraversal.linkedTick kernel entry s d = some out ∧ Valid out.state ∧
      (out.target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry ∨ out.target = (BootCacheOrderedTraversal.boundaryLayout entry).ret) := by
  rw [BootCacheOrderedTraversal.linked_tick_refines linked]
  exact tick_total entry s d valid

/- A nonterminal tick consumes one row, and the separate count word is
unchanged. The budget includes the final DONE visit; undefined overlap
may terminate earlier. -/
set_option maxHeartbeats 10000000 in
theorem iterate_total (entry fuel : Nat) (s : State) (d : Nat)
    (valid : Valid s) (bound : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s ≤ 32)
    (index : s.r8 ≤ BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s) (sep : BootCacheTraversalInvariant.CountSeparate s)
    (budget : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s - s.r8 < fuel) :
    ∃ out : BootCacheOrderedTraversal.Result, BootCacheOrderedTraversal.iterate entry (BootCacheOrderedTraversal.tick entry) fuel s d = some out ∧
      out.target = (BootCacheOrderedTraversal.boundaryLayout entry).ret ∧ Valid out.state := by
  induction fuel generalizing s d with
  | zero => omega
  | succ fuel ih =>
    obtain ⟨out, one, nextValid, target⟩ := tick_total entry s d valid
    simp only [BootCacheOrderedTraversal.iterate, one]
    change (∃ result : BootCacheOrderedTraversal.Result, (if out.target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry then
      BootCacheOrderedTraversal.iterate entry (BootCacheOrderedTraversal.tick entry) fuel out.state out.rdx
      else if out.target = (BootCacheOrderedTraversal.boundaryLayout entry).ret then some out else none) =
        some result ∧ result.target = (BootCacheOrderedTraversal.boundaryLayout entry).ret ∧ Valid result.state)
    rcases target with back | terminal
    · rw [ite_eq_left back]
      have inside := BootCacheTraversalInvariant.tick_backedge_inside entry s d out one back (by omega)
      have advance := BootCacheOrderedTraversal.tick_backedge entry s d out one (by omega) back
      have countEq := BootCacheTraversalInvariant.tick_count entry s d out one back sep
      have nextSep := BootCacheTraversalInvariant.count_separate_preserved (BootCacheTraversalInvariant.tick_geometry entry s d out one) sep
      exact ih out.state out.rdx nextValid (by omega) (by omega) nextSep (by omega)
    · have ne : out.target ≠ (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry := by
        rw [terminal]
        change entry + 502 ≠ entry + 327
        omega
      rw [ite_eq_right ne, ite_eq_left terminal]
      exact ⟨out, rfl, terminal, nextValid⟩

theorem linked_scan_total {kernel : List Nat} {entry : Nat} (linked : BootCacheOrderedTraversal.Linked kernel entry)
    (s : State) (d : Nat) (bytes : ByteValid s.frame.mem)
    (current : s.frame.regs.r15 < 2^32) (bound : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s ≤ 32)
    (sep : BootCacheTraversalInvariant.CountSeparate s) :
    ∃ out : BootCacheOrderedTraversal.Result,
      BootCacheOrderedTraversal.linkedScan kernel entry (BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s + 1) s d = some out ∧
      out.target = (BootCacheOrderedTraversal.boundaryLayout entry).ret ∧ Valid out.state := by
  rw [BootCacheOrderedTraversal.linked_scan_refines linked]
  unfold BootCacheOrderedTraversal.scan
  let initial := BootCacheVariableSelection.initCounters BootCacheVariableSelection.specOperands s
  have c : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands initial = BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s := rfl
  have idx : initial.r8 = 0 := rfl
  have initialSep : BootCacheTraversalInvariant.CountSeparate initial := sep
  exact iterate_total entry _ initial d (initial_valid s bytes current) (by omega)
    (by omega) initialSep (by omega)

end ProjectAssembly.BootCacheTraversalTotality
