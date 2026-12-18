import ProjectAssembly.BootCacheSegmentReturn

namespace ProjectAssembly.BootCacheOrderedTraversal

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheVariableSelection (State)
open ProjectAssembly.BootCacheSegmentReturn (SavedSpan)

-- Shared target geometry for the three adjacent variable-helper slices.
def selectionLayout (entry : Nat) : BootCacheVariableSelection.Layout :=
  ⟨entry + 485, entry + 477, entry + 467, entry + 376, entry + 327⟩

def overlapLayout (entry : Nat) : BootCacheOverlapResolve.Layout :=
  ⟨entry + 497, entry + 455⟩

def boundaryLayout (entry : Nat) : BootCacheBoundaryUpdate.Layout :=
  ⟨entry + 327, entry + 502⟩

structure Linked (kernel : List Nat) (entry : Nat) : Prop where
  selection : BootCacheVariableSelection.Linked kernel entry (selectionLayout entry)
  overlap : BootCacheOverlapResolve.Linked kernel entry (overlapLayout entry)
  boundary : BootCacheBoundaryUpdate.Linked kernel entry (boundaryLayout entry)

abbrev Path := BootCacheBoundaryUpdate.Path
abbrev Result := BootCacheBoundaryUpdate.Result

def Widths (s : State) : Prop :=
  s.frame.regs.r15 < 2^32 ∧ s.rcx < 2^32 ∧ s.r9 < 2^32

instance (s : State) : Decidable (Widths s) := by
  unfold Widths
  infer_instance

def checkedOverlap (entry : Nat) (s : State) : Option (Nat × State) :=
  if Widths s then some (BootCacheOverlapResolve.run BootCacheOverlapResolve.specOperands
    (overlapLayout entry) s) else none

theorem overlap_link {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (s : State) :
    BootCacheOverlapResolve.linkedRun kernel entry (overlapLayout entry) s =
      checkedOverlap entry s := by
  by_cases h : Widths s
  · rw [checkedOverlap, ite_eq_left h]
    exact BootCacheOverlapResolve.linked_refines linked.overlap s h.1 h.2.1 h.2.2
  · have bad : ¬ ((kernel.drop (BootCacheOverlapResolve.start entry)).take 79 =
        BootCacheOverlapResolve.image ∧
        BootCacheOverlapResolve.destinations entry =
          BootCacheOverlapResolve.expectedTargets entry (overlapLayout entry) ∧
        BootCacheOverlapResolve.start entry + 79 = (overlapLayout entry).updateEntry ∧
        s.frame.regs.r15 < 2^32 ∧ s.rcx < 2^32 ∧ s.r9 < 2^32) :=
      fun cert => h cert.2.2.2
    rw [BootCacheOverlapResolve.linkedRun, ite_eq_right bad, checkedOverlap, ite_eq_right h]

def overlapPath (entry : Nat) (q : Nat × State) : Option (State × Path) :=
  if q.1 = (overlapLayout entry).undefinedEntry then some (q.2, .undefined)
  else if q.1 = (overlapLayout entry).updateEntry then some (q.2, .matching)
  else none

/-- Dispatch by the certified destinations, not by a second independent
interpretation of row contents. Only a matching row enters overlap resolution.
Unknown destinations and missing width/certificate premises fail closed in
the model, not as extra kernel exit codes. -/
def route (entry : Nat) (overlap : State → Option (Nat × State))
    (p : Nat × State) : Option (State × Path) :=
  if p.1 = (selectionLayout entry).doneEntry then some (p.2, .done)
  else if p.1 = (selectionLayout entry).nextEntry then some (p.2, .skip)
  else if p.1 = (selectionLayout entry).beforeEntry then some (p.2, .beforeRange)
  else if p.1 = (selectionLayout entry).matching then
    (overlap p.2).bind (overlapPath entry)
  else none

def compose (entry : Nat) (select : State → Option (Nat × State))
    (overlap : State → Option (Nat × State))
    (boundary : State → Nat → Path → Option Result)
    (s : State) (rdx : Nat) : Option Result := do
  let p ← select s
  let q ← route entry overlap p
  boundary q.1 rdx q.2

def tick (entry : Nat) : State → Nat → Option Result :=
  compose entry
    (fun s => some (BootCacheVariableSelection.step BootCacheVariableSelection.specOperands
      (selectionLayout entry) s))
    (checkedOverlap entry)
    (fun s d p => some (BootCacheBoundaryUpdate.run 0xffffffff (boundaryLayout entry) s d p))

def linkedTick (kernel : List Nat) (entry : Nat) : State → Nat → Option Result :=
  compose entry
    (BootCacheVariableSelection.linkedStep kernel entry (selectionLayout entry))
    (BootCacheOverlapResolve.linkedRun kernel entry (overlapLayout entry))
    (BootCacheBoundaryUpdate.linkedRun kernel entry (boundaryLayout entry))

theorem linked_tick_refines {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) :
    linkedTick kernel entry = tick entry := by
  have sel : BootCacheVariableSelection.linkedStep kernel entry (selectionLayout entry) =
      (fun s => some (BootCacheVariableSelection.step BootCacheVariableSelection.specOperands
        (selectionLayout entry) s)) :=
    funext (BootCacheVariableSelection.linked_step_refines linked.selection)
  have ov : BootCacheOverlapResolve.linkedRun kernel entry (overlapLayout entry) =
      checkedOverlap entry := funext (overlap_link linked)
  have bound : BootCacheBoundaryUpdate.linkedRun kernel entry (boundaryLayout entry) =
      (fun s d p => some (BootCacheBoundaryUpdate.run 0xffffffff (boundaryLayout entry) s d p)) :=
    funext (fun s => funext (fun d => funext
      (BootCacheBoundaryUpdate.linked_refines linked.boundary s d)))
  unfold linkedTick tick
  rw [sel, ov, bound]

/-- The budget counts visits to the loop head, including DONE.
None is a model-only sentinel for exhausted fuel or an unmatched
certificate/width premise. It is not the assembly's undefined EAX code. -/
def iterate (entry : Nat) (one : State → Nat → Option Result) :
    Nat → State → Nat → Option Result
  | 0, _, _ => none
  | fuel + 1, s, d => do
    let out ← one s d
    if out.target = (boundaryLayout entry).loopEntry then
      iterate entry one fuel out.state out.rdx
    else if out.target = (boundaryLayout entry).ret then some out
    else none

def scan (entry fuel : Nat) (s : State) (rdx : Nat) : Option Result :=
  iterate entry (tick entry) fuel
    (BootCacheVariableSelection.initCounters BootCacheVariableSelection.specOperands s) rdx

def linkedScan (kernel : List Nat) (entry fuel : Nat) (s : State) (rdx : Nat) :
    Option Result := do
  let initial ← BootCacheVariableSelection.linkedEntry kernel entry (selectionLayout entry) s
  iterate entry (linkedTick kernel entry) fuel initial rdx

theorem linked_scan_refines {kernel : List Nat} {entry : Nat} (linked : Linked kernel entry)
    (fuel : Nat) (s : State) (rdx : Nat) :
    linkedScan kernel entry fuel s rdx = scan entry fuel s rdx := by
  unfold linkedScan scan
  rw [BootCacheVariableSelection.linked_entry_refines linked.selection,
    linked_tick_refines linked]
  <;> rfl

def Stable (a b : State) : Prop :=
  a.frame.mem = b.frame.mem ∧ a.frame.rsp = b.frame.rsp ∧ a.r8 = b.r8

theorem stable_refl (s : State) : Stable s s := ⟨rfl, rfl, rfl⟩

theorem stable_trans {a b c : State} (ab : Stable a b) (bc : Stable b c) :
    Stable a c :=
  ⟨ab.1.trans bc.1, ab.2.1.trans bc.2.1, ab.2.2.trans bc.2.2⟩

theorem selection_stable (entry : Nat) (s : State) :
    Stable (BootCacheVariableSelection.step BootCacheVariableSelection.specOperands
      (selectionLayout entry) s).2 s := by
  have h := BootCacheVariableSelection.step_preserves BootCacheVariableSelection.specOperands
    (selectionLayout entry) s
  exact ⟨h.1, h.2.1, h.2.2.1⟩

theorem overlap_stable (entry : Nat) (s : State) (p : Nat × State)
    (h : checkedOverlap entry s = some p) : Stable p.2 s := by
  unfold checkedOverlap at h
  split at h
  · have eq := Option.some.inj h
    rw [← eq]
    have hp := BootCacheOverlapResolve.run_preserved BootCacheOverlapResolve.specOperands
      (overlapLayout entry) s
    exact ⟨hp.1, hp.2.1, hp.2.2.1⟩
  · contradiction

theorem overlap_path_state (entry : Nat) (p : Nat × State) (q : State × Path)
    (h : overlapPath entry p = some q) : q.1 = p.2 := by
  unfold overlapPath at h
  split at h
  · exact congrArg Prod.fst (Option.some.inj h).symm
  · split at h
    · exact congrArg Prod.fst (Option.some.inj h).symm
    · contradiction

theorem route_stable (entry : Nat) (p : Nat × State) (q : State × Path)
    (h : route entry (checkedOverlap entry) p = some q) : Stable q.1 p.2 := by
  unfold route at h
  split at h
  · rw [← Option.some.inj h]
    exact stable_refl _
  · split at h
    · rw [← Option.some.inj h]
      exact stable_refl _
    · split at h
      · rw [← Option.some.inj h]
        exact stable_refl _
      · split at h
        · cases ho : checkedOverlap entry p.2 with
          | none =>
            rw [ho] at h
            contradiction
          | some v =>
            rw [ho] at h
            change overlapPath entry v = some q at h
            rw [overlap_path_state entry v q h]
            exact overlap_stable entry p.2 v ho
        · contradiction

theorem tick_routed (entry : Nat) (s : State) (rdx : Nat) (out : Result)
    (h : tick entry s rdx = some out) :
    ∃ q : State × Path,
      route entry (checkedOverlap entry)
        (BootCacheVariableSelection.step BootCacheVariableSelection.specOperands
          (selectionLayout entry) s) = some q ∧ Stable q.1 s ∧
      out = BootCacheBoundaryUpdate.run 0xffffffff (boundaryLayout entry) q.1 rdx q.2 := by
  let p := BootCacheVariableSelection.step BootCacheVariableSelection.specOperands
    (selectionLayout entry) s
  change (route entry (checkedOverlap entry) p).bind
    (fun q => some (BootCacheBoundaryUpdate.run 0xffffffff (boundaryLayout entry)
      q.1 rdx q.2)) = some out at h
  cases hr : route entry (checkedOverlap entry) p with
  | none =>
    rw [hr] at h
    contradiction
  | some q =>
    rw [hr] at h
    have eq : BootCacheBoundaryUpdate.run 0xffffffff (boundaryLayout entry)
        q.1 rdx q.2 = out := Option.some.inj h
    exact ⟨q, rfl, stable_trans (route_stable entry p q hr) (selection_stable entry s), eq.symm⟩

set_option maxHeartbeats 2000000 in
theorem boundary_backedge (entry : Nat) (s : State) (rdx : Nat) (path : Path)
    (bounded : s.r8 < 32)
    (back : (BootCacheBoundaryUpdate.run 0xffffffff (boundaryLayout entry) s rdx path).target =
      (boundaryLayout entry).loopEntry) :
    (BootCacheBoundaryUpdate.run 0xffffffff (boundaryLayout entry) s rdx path).state.r8 =
      s.r8 + 1 := by
  cases path with
  | matching => exact BootCacheBoundaryUpdate.advance_index s _ bounded
  | beforeRange => exact BootCacheBoundaryUpdate.advance_index s _ bounded
  | skip => exact BootCacheBoundaryUpdate.advance_index s _ bounded
  | done =>
    change entry + 502 = entry + 327 at back
    omega
  | undefined =>
    change entry + 502 = entry + 327 at back
    omega

theorem tick_backedge (entry : Nat) (s : State) (rdx : Nat) (out : Result)
    (h : tick entry s rdx = some out) (bounded : s.r8 < 32)
    (back : out.target = (boundaryLayout entry).loopEntry) :
    out.state.r8 = s.r8 + 1 := by
  obtain ⟨q, _, stable, eq⟩ := tick_routed entry s rdx out h
  rw [eq] at back ⊢
  have b : q.1.r8 < 32 := by rw [stable.2.2]; exact bounded
  rw [boundary_backedge entry q.1 rdx q.2 b back, stable.2.2]

/- Any actual boundary path preserves the saved/return span when
the local NEXT word is below it and the caller's output word is
disjoint. No output separation is assumed for the undefined path. -/
set_option maxHeartbeats 10000000 in
theorem boundary_span (entry : Nat) (saved : ByteMemory) (sp : Nat) (s : State)
    (rdx : Nat) (path : Path) (preserved : SavedSpan saved s.frame.mem sp)
    (localSep : s.frame.rsp + 8 ≤ sp - 40)
    (outputSep : path = .done →
      s.frame.regs.r14 + 8 ≤ sp - 40 ∨ sp + 8 ≤ s.frame.regs.r14) :
    SavedSpan saved
      (BootCacheBoundaryUpdate.run 0xffffffff (boundaryLayout entry) s rdx path).state.frame.mem sp := by
  intro a lo hi
  cases path with
  | matching =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.nextState,
      BootCacheBoundaryUpdate.advance]
    exact (BootCacheBoundaryUpdate.minimum_outside s s.r10 a (Or.inr (by omega))).trans
      (preserved a lo hi)
  | beforeRange =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.nextState,
      BootCacheBoundaryUpdate.advance]
    exact (BootCacheBoundaryUpdate.minimum_outside s s.frame.regs.rbx a (Or.inr (by omega))).trans
      (preserved a lo hi)
  | skip =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.nextState,
      BootCacheBoundaryUpdate.advance]
    exact preserved a lo hi
  | done =>
    simp only [BootCacheBoundaryUpdate.run]
    have sep := outputSep rfl
    exact (BootCacheBoundaryUpdate.done_outside s a (by omega)).trans (preserved a lo hi)
  | undefined =>
    simp only [BootCacheBoundaryUpdate.run, BootCacheBoundaryUpdate.reject]
    exact preserved a lo hi

theorem tick_span (entry : Nat) (saved : ByteMemory) (sp : Nat) (s : State)
    (rdx : Nat) (out : Result) (h : tick entry s rdx = some out)
    (preserved : SavedSpan saved s.frame.mem sp) (localSep : s.frame.rsp + 8 ≤ sp - 40)
    (outputSep : ∀ q : State × Path,
      route entry (checkedOverlap entry)
        (BootCacheVariableSelection.step BootCacheVariableSelection.specOperands
          (selectionLayout entry) s) = some q → q.2 = .done →
      q.1.frame.regs.r14 + 8 ≤ sp - 40 ∨ sp + 8 ≤ q.1.frame.regs.r14) :
    SavedSpan saved out.state.frame.mem sp := by
  obtain ⟨q, routed, stable, eq⟩ := tick_routed entry s rdx out h
  rw [eq]
  apply boundary_span entry saved sp q.1 rdx q.2
  · rw [stable.1]
    exact preserved
  · rw [stable.2.1]
    exact localSep
  · exact outputSep q routed

end ProjectAssembly.BootCacheOrderedTraversal
