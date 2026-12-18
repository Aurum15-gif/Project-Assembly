import ProjectAssembly.BootCacheOrderedTraversal

namespace ProjectAssembly.BootCacheTraversalInvariant

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheVariableSelection (State)
open ProjectAssembly.BootCacheSegmentReturn (SavedSpan)

def Geometry (a b : State) : Prop :=
  a.frame.rsp = b.frame.rsp ∧ a.frame.regs.r12 = b.frame.regs.r12 ∧
  a.frame.regs.r13 = b.frame.regs.r13 ∧ a.frame.regs.r14 = b.frame.regs.r14 ∧
  a.frame.regs.rbp = b.frame.regs.rbp

theorem geometry_refl (s : State) : Geometry s s :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

theorem geometry_trans {a b c : State} (ab : Geometry a b) (bc : Geometry b c) :
    Geometry a c :=
  ⟨ab.1.trans bc.1, ab.2.1.trans bc.2.1, ab.2.2.1.trans bc.2.2.1,
    ab.2.2.2.1.trans bc.2.2.2.1, ab.2.2.2.2.trans bc.2.2.2.2⟩

set_option maxHeartbeats 4000000 in
theorem selection_geometry (entry : Nat) (s : State) :
    Geometry (BootCacheVariableSelection.step BootCacheVariableSelection.specOperands (BootCacheOrderedTraversal.selectionLayout entry) s).2 s := by
  unfold BootCacheVariableSelection.step
  split
  · exact geometry_refl s
  · split
    · exact ⟨rfl, rfl, rfl, rfl, rfl⟩
    · split
      · exact ⟨rfl, rfl, rfl, rfl, rfl⟩
      · split <;> exact ⟨rfl, rfl, rfl, rfl, rfl⟩

set_option maxHeartbeats 4000000 in
theorem overlap_geometry (entry : Nat) (s : State) (p : Nat × State)
    (h : BootCacheOrderedTraversal.checkedOverlap entry s = some p) : Geometry p.2 s := by
  unfold BootCacheOrderedTraversal.checkedOverlap at h
  split at h
  · rw [← Option.some.inj h]
    unfold BootCacheOverlapResolve.run
    cases BootCacheOverlapResolve.resolved BootCacheOverlapResolve.specOperands s.frame.regs.r15 s.rcx s.r9 with
    | none => exact geometry_refl s
    | some v =>
      rcases v with ⟨ty, n⟩
      exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  · contradiction

theorem route_geometry (entry : Nat) (p : Nat × State) (q : State × BootCacheOrderedTraversal.Path)
    (h : BootCacheOrderedTraversal.route entry (BootCacheOrderedTraversal.checkedOverlap entry) p = some q) : Geometry q.1 p.2 := by
  unfold BootCacheOrderedTraversal.route at h
  split at h
  · rw [← Option.some.inj h]
    exact geometry_refl _
  · split at h
    · rw [← Option.some.inj h]
      exact geometry_refl _
    · split at h
      · rw [← Option.some.inj h]
        exact geometry_refl _
      · split at h
        · cases ho : BootCacheOrderedTraversal.checkedOverlap entry p.2 with
          | none =>
            rw [ho] at h
            contradiction
          | some v =>
            rw [ho] at h
            change BootCacheOrderedTraversal.overlapPath entry v = some q at h
            rw [BootCacheOrderedTraversal.overlap_path_state entry v q h]
            exact overlap_geometry entry p.2 v ho
        · contradiction

set_option maxHeartbeats 4000000 in
theorem boundary_geometry (entry : Nat) (s : State) (rdx : Nat) (p : BootCacheOrderedTraversal.Path) :
    Geometry (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) s rdx p).state s := by
  cases p with
  | matching =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.nextState, BootCacheBoundaryUpdate.advance]
    exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  | beforeRange =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.nextState, BootCacheBoundaryUpdate.advance]
    exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  | skip =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.nextState, BootCacheBoundaryUpdate.advance]
    exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  | done =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.publish]
    exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  | undefined =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.reject]
    exact ⟨rfl, rfl, rfl, rfl, rfl⟩

theorem tick_geometry (entry : Nat) (s : State) (rdx : Nat) (out : BootCacheOrderedTraversal.Result)
    (h : BootCacheOrderedTraversal.tick entry s rdx = some out) : Geometry out.state s := by
  obtain ⟨q, routed, _, eq⟩ := BootCacheOrderedTraversal.tick_routed entry s rdx out h
  rw [eq]
  exact geometry_trans (boundary_geometry entry q.1 rdx q.2)
    (geometry_trans (route_geometry entry _ q routed) (selection_geometry entry s))

-- Only the local QWORD may be changed by a backedge. Publication is terminal.
set_option maxHeartbeats 4000000 in
theorem boundary_loop_outside (entry : Nat) (s : State) (rdx a : Nat) (p : BootCacheOrderedTraversal.Path)
    (back : (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) s rdx p).target =
      (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry)
    (outside : a < s.frame.rsp ∨ s.frame.rsp + 8 ≤ a) :
    (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) s rdx p).state.frame.mem a =
      s.frame.mem a := by
  cases p with
  | matching =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.nextState, BootCacheBoundaryUpdate.advance]
    exact BootCacheBoundaryUpdate.minimum_outside s s.r10 a outside
  | beforeRange =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.nextState, BootCacheBoundaryUpdate.advance]
    exact BootCacheBoundaryUpdate.minimum_outside s s.frame.regs.rbx a outside
  | skip =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.nextState, BootCacheBoundaryUpdate.advance]
  | done =>
    change entry + 502 = entry + 327 at back
    omega
  | undefined =>
    change entry + 502 = entry + 327 at back
    omega

theorem tick_loop_outside (entry : Nat) (s : State) (rdx a : Nat) (out : BootCacheOrderedTraversal.Result)
    (h : BootCacheOrderedTraversal.tick entry s rdx = some out)
    (back : out.target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry)
    (outside : a < s.frame.rsp ∨ s.frame.rsp + 8 ≤ a) :
    out.state.frame.mem a = s.frame.mem a := by
  obtain ⟨q, _, stable, eq⟩ := BootCacheOrderedTraversal.tick_routed entry s rdx out h
  rw [eq] at back ⊢
  have sep : a < q.1.frame.rsp ∨ q.1.frame.rsp + 8 ≤ a := by
    rw [stable.2.1]
    exact outside
  exact (boundary_loop_outside entry q.1 rdx a q.2 back sep).trans
    (congrFun stable.1 a)

def CountSeparate (s : State) : Prop :=
  s.frame.regs.r12 + 16 ≤ s.frame.rsp ∨ s.frame.rsp + 8 ≤ s.frame.regs.r12 + 12

theorem tick_count (entry : Nat) (s : State) (rdx : Nat) (out : BootCacheOrderedTraversal.Result)
    (h : BootCacheOrderedTraversal.tick entry s rdx = some out)
    (back : out.target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry)
    (sep : CountSeparate s) :
    BootCacheVariableSelection.count BootCacheVariableSelection.specOperands out.state = BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s := by
  have g := tick_geometry entry s rdx out h
  change readLE out.state.frame.mem (out.state.frame.regs.r12 + 12) 4 =
    readLE s.frame.mem (s.frame.regs.r12 + 12) 4
  rw [g.2.1]
  apply readLE_congr
  intro a lo hi
  exact tick_loop_outside entry s rdx a out h back (by unfold CountSeparate at sep; omega)

theorem count_separate_preserved {a b : State} (g : Geometry a b)
    (sep : CountSeparate b) : CountSeparate a := by
  unfold CountSeparate at *
  rw [g.1, g.2.1]
  exact sep

def ArraySeparate (s : State) : Prop :=
  s.frame.regs.r12 + 32 ≤ s.frame.rsp ∨ s.frame.rsp + 8 ≤ s.frame.regs.r12 + 24

theorem tick_array_pointer (entry : Nat) (s : State) (rdx : Nat) (out : BootCacheOrderedTraversal.Result)
    (h : BootCacheOrderedTraversal.tick entry s rdx = some out)
    (back : out.target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry)
    (sep : ArraySeparate s) :
    BootCacheVariableSelection.arrayPointer BootCacheVariableSelection.specOperands out.state = BootCacheVariableSelection.arrayPointer BootCacheVariableSelection.specOperands s := by
  have g := tick_geometry entry s rdx out h
  change readLE out.state.frame.mem (out.state.frame.regs.r12 + 24) 8 =
    readLE s.frame.mem (s.frame.regs.r12 + 24) 8
  rw [g.2.1]
  apply readLE_congr
  intro a lo hi
  exact tick_loop_outside entry s rdx a out h back (by unfold ArraySeparate at sep; omega)

theorem tick_saved_span (entry : Nat) (saved : ByteMemory) (sp : Nat) (s : State)
    (rdx : Nat) (out : BootCacheOrderedTraversal.Result) (h : BootCacheOrderedTraversal.tick entry s rdx = some out)
    (preserved : SavedSpan saved s.frame.mem sp) (localSep : s.frame.rsp + 8 ≤ sp - 40)
    (outputSep : s.frame.regs.r14 + 8 ≤ sp - 40 ∨ sp + 8 ≤ s.frame.regs.r14) :
    SavedSpan saved out.state.frame.mem sp := by
  apply BootCacheOrderedTraversal.tick_span entry saved sp s rdx out h preserved localSep
  intro q routed _done
  have g := geometry_trans (route_geometry entry _ q routed) (selection_geometry entry s)
  rw [g.2.2.2.1]
  exact outputSep

-- Induction over the actual ordered traversal, including final publication.
set_option maxHeartbeats 4000000 in
theorem iterate_saved_span (entry : Nat) (saved : ByteMemory) (sp fuel : Nat)
    (s : State) (rdx : Nat) (out : BootCacheOrderedTraversal.Result)
    (preserved : SavedSpan saved s.frame.mem sp) (localSep : s.frame.rsp + 8 ≤ sp - 40)
    (outputSep : s.frame.regs.r14 + 8 ≤ sp - 40 ∨ sp + 8 ≤ s.frame.regs.r14)
    (h : BootCacheOrderedTraversal.iterate entry (BootCacheOrderedTraversal.tick entry) fuel s rdx = some out) :
    Geometry out.state s ∧ SavedSpan saved out.state.frame.mem sp := by
  induction fuel generalizing s rdx with
  | zero => contradiction
  | succ n ih =>
    rw [BootCacheOrderedTraversal.iterate] at h
    cases ht : BootCacheOrderedTraversal.tick entry s rdx with
    | none =>
      rw [ht] at h
      contradiction
    | some t =>
      rw [ht] at h
      change (if t.target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry then
        BootCacheOrderedTraversal.iterate entry (BootCacheOrderedTraversal.tick entry) n t.state t.rdx
        else if t.target = (BootCacheOrderedTraversal.boundaryLayout entry).ret then some t else none) = some out at h
      have g := tick_geometry entry s rdx t ht
      have span := tick_saved_span entry saved sp s rdx t ht preserved localSep outputSep
      split at h
      · have nextLocal : t.state.frame.rsp + 8 ≤ sp - 40 := by rw [g.1]; exact localSep
        have nextOutput : t.state.frame.regs.r14 + 8 ≤ sp - 40 ∨
            sp + 8 ≤ t.state.frame.regs.r14 := by rw [g.2.2.2.1]; exact outputSep
        obtain ⟨last, savedLast⟩ := ih t.state t.rdx span nextLocal nextOutput h
        exact ⟨geometry_trans last g, savedLast⟩
      · split at h
        · rw [← Option.some.inj h]
          exact ⟨g, span⟩
        · contradiction

theorem linked_scan_saved_span {kernel : List Nat} {entry : Nat}
    (linked : BootCacheOrderedTraversal.Linked kernel entry) (saved : ByteMemory) (sp fuel : Nat)
    (s : State) (rdx : Nat) (out : BootCacheOrderedTraversal.Result)
    (preserved : SavedSpan saved s.frame.mem sp) (localSep : s.frame.rsp + 8 ≤ sp - 40)
    (outputSep : s.frame.regs.r14 + 8 ≤ sp - 40 ∨ sp + 8 ≤ s.frame.regs.r14)
    (h : BootCacheOrderedTraversal.linkedScan kernel entry fuel s rdx = some out) :
    Geometry out.state s ∧ SavedSpan saved out.state.frame.mem sp := by
  rw [BootCacheOrderedTraversal.linked_scan_refines linked] at h
  have inv := iterate_saved_span entry saved sp fuel
    (BootCacheVariableSelection.initCounters BootCacheVariableSelection.specOperands s) rdx out preserved localSep outputSep h
  exact inv

-- DONE must win at the count.
theorem tick_done (entry : Nat) (s : State) (rdx : Nat)
    (ending : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s ≤ s.r8 % (2^32)) :
    BootCacheOrderedTraversal.tick entry s rdx = some (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) s rdx .done) := by
  change (BootCacheOrderedTraversal.route entry (BootCacheOrderedTraversal.checkedOverlap entry)
    (BootCacheVariableSelection.step BootCacheVariableSelection.specOperands
      (BootCacheOrderedTraversal.selectionLayout entry) s)).bind
    (fun q => some (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) q.1 rdx q.2)) = _
  rw [BootCacheVariableSelection.done (BootCacheOrderedTraversal.selectionLayout entry) s ending]
  change (BootCacheOrderedTraversal.route entry (BootCacheOrderedTraversal.checkedOverlap entry) ((BootCacheOrderedTraversal.selectionLayout entry).doneEntry, s)).bind
    (fun q => some (BootCacheBoundaryUpdate.run 0xffffffff (BootCacheOrderedTraversal.boundaryLayout entry) q.1 rdx q.2)) = _
  unfold BootCacheOrderedTraversal.route
  rw [ite_eq_left (show (BootCacheOrderedTraversal.selectionLayout entry).doneEntry = (BootCacheOrderedTraversal.selectionLayout entry).doneEntry from rfl)] <;> rfl

theorem tick_backedge_inside (entry : Nat) (s : State) (rdx : Nat) (out : BootCacheOrderedTraversal.Result)
    (h : BootCacheOrderedTraversal.tick entry s rdx = some out)
    (back : out.target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry)
    (width : s.r8 < 2^32) :
    s.r8 < BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s := by
  by_cases inside : s.r8 < BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s
  · exact inside
  · exfalso
    have ending : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s ≤ s.r8 % (2^32) := by
      rw [Nat.mod_eq_of_lt width]
      omega
    rw [tick_done entry s rdx ending] at h
    rw [← Option.some.inj h] at back
    change entry + 502 = entry + 327 at back
    omega

/-- A trace of completed backedges of the actual M580 tick model.
This excludes terminal publication and undefined-overlap exits. -/
inductive Backedges (entry : Nat) : Nat → State → Nat → State → Nat → Prop where
  | nil (s : State) (d : Nat) : Backedges entry 0 s d s d
  | cons (n : Nat) (s : State) (d : Nat) (t : State) (e : Nat) (r : BootCacheOrderedTraversal.Result)
      (one : BootCacheOrderedTraversal.tick entry s d = some r) (back : r.target = (BootCacheOrderedTraversal.boundaryLayout entry).loopEntry)
      (rest : Backedges entry n r.state r.rdx t e) :
      Backedges entry (n + 1) s d t e

theorem backedges_geometry (entry n : Nat) (s t : State) (d e : Nat)
    (trace : Backedges entry n s d t e) :
    Geometry t s ∧ (∀ a, a < s.frame.rsp ∨ s.frame.rsp + 8 ≤ a → t.frame.mem a = s.frame.mem a) := by
  induction trace with
  | nil s d => exact ⟨geometry_refl s, fun _ _ => rfl⟩
  | cons n s d t e r one back rest ih =>
    have g := tick_geometry entry s d r one
    refine ⟨geometry_trans ih.1 g, ?_⟩
    intro a sep
    have nextSep : a < r.state.frame.rsp ∨ r.state.frame.rsp + 8 ≤ a := by rw [g.1]; exact sep
    exact (ih.2 a nextSep).trans (tick_loop_outside entry s d a r one back sep)

set_option maxHeartbeats 4000000 in
theorem backedges_bound (entry n : Nat) (s t : State) (d e : Nat)
    (trace : Backedges entry n s d t e)
    (bound : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s ≤ 32) (idx : s.r8 ≤ BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s)
    (sep : CountSeparate s) :
    t.r8 = s.r8 + n ∧ t.r8 ≤ BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s ∧
      BootCacheVariableSelection.count BootCacheVariableSelection.specOperands t = BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s := by
  induction trace with
  | nil s d => exact ⟨by omega, idx, rfl⟩
  | cons n s d t e r one back rest ih =>
    have width : s.r8 < 2^32 := by omega
    have inside := tick_backedge_inside entry s d r one back width
    have advance := BootCacheOrderedTraversal.tick_backedge entry s d r one (by omega) back
    have countEq := tick_count entry s d r one back sep
    have nextBound : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands r.state ≤ 32 := by omega
    have nextIdx : r.state.r8 ≤ BootCacheVariableSelection.count BootCacheVariableSelection.specOperands r.state := by omega
    have nextSep := count_separate_preserved (tick_geometry entry s d r one) sep
    obtain ⟨finalIndex, finalBound, finalCount⟩ := ih nextBound nextIdx nextSep
    exact ⟨by omega, by omega, finalCount.trans countEq⟩

theorem no_extra_backedges (entry n : Nat) (s t : State) (d e : Nat)
    (trace : Backedges entry n s d t e)
    (bound : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s ≤ 32) (idx : s.r8 ≤ BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s)
    (sep : CountSeparate s) :
    n ≤ BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s - s.r8 ∧ n ≤ 32 := by
  obtain ⟨index, finalBound, _⟩ := backedges_bound entry n s t d e trace bound idx sep
  omega

end ProjectAssembly.BootCacheTraversalInvariant
