import ProjectAssembly.BootCacheTraversalTotality

namespace ProjectAssembly.BootCacheTraversalReturn

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCacheVariableSelection (State)

/-- The variable path begins at the linked selection slice. The other
two destinations are the fixed 512-KiB path and the fixed 64-KiB path. -/
def entryLayout (entry : Nat) : BootCacheSegmentEntry.Layout :=
  ⟨BootCacheVariableSelection.start entry, entry + 120, entry + 87⟩

/-- The linked variable path is certified from the common entry guard,
through the ordered selection/overlap/boundary slices, to the five-pop
return sequence. The fixed-MTRR branches are deliberately separate. -/
structure Linked (kernel : List Nat) (entry : Nat) : Prop where
  prologue : BootCacheSegmentEntry.Linked kernel entry (entryLayout entry)
  traversal : BootCacheOrderedTraversal.Linked kernel entry
  epilogue : BootCacheSegmentReturn.Linked kernel entry (entry + 502) (entry + 516)

/-- State immediately before the linked variable-selection entry. The
loop-register values are arbitrary: the linked entry initializes R8D/R9D,
and the loop overwrites RCX/R10 before using them. -/
def initialState (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs)
    (r8 r9 rcx r10 : Nat) : State :=
  ⟨BootCacheSegmentEntry.frame BootCacheSegmentEntry.specOperands m i, r8, r9, rcx, r10⟩

theorem linked_entry_routes_variable {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs)
    (route : BootCacheSegmentEntry.route BootCacheSegmentEntry.specOperands
      (entryLayout entry) i
      (BootCacheSegmentEntry.frame BootCacheSegmentEntry.specOperands m i).mem =
        BootCacheVariableSelection.start entry) :
    BootCacheSegmentEntry.linkedRun kernel entry (entryLayout entry) m i =
      some (BootCacheVariableSelection.start entry,
        BootCacheSegmentEntry.frame BootCacheSegmentEntry.specOperands m i) := by
  rw [BootCacheSegmentEntry.linked_refines linked.prologue]
  simp [BootCacheSegmentEntry.run, route]

/-- Compose the linked variable route, count-bounded traversal and linked
five-register epilogue. The premises make the byte snapshot, current type,
count word and caller output pointer explicit. The result restores the
complete saved-register/return span and returns with the caller's RSP+8.

This covers the variable route only: fixed-MTRR selection, actual memory
mapping, row-storage provenance and derivation of caller separation remain
separate obligations. -/
theorem linked_variable_scan_restores
    {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry)
    (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs) (rdx r8 r9 rcx r10 : Nat)
    (room : 56 ≤ i.rsp) (abi : i.rsp % 16 = 8)
    (width : SavedWidth i.regs)
    (variablePath :
      (BootCacheSegmentEntry.flags i (initialState m i r8 r9 rcx r10).frame.mem &&& 4) = 0 ∨
        1048576 ≤ i.address)
    (bytes : BootCacheTraversalTotality.ByteValid (initialState m i r8 r9 rcx r10).frame.mem)
    (current : (initialState m i r8 r9 rcx r10).frame.regs.r15 < 2^32)
    (bound : BootCacheVariableSelection.count BootCacheVariableSelection.specOperands
      (initialState m i r8 r9 rcx r10) ≤ 32)
    (countSeparate : BootCacheTraversalInvariant.CountSeparate (initialState m i r8 r9 rcx r10))
    (outputSeparate :
      i.nextPointer + 8 ≤ i.rsp - 40 ∨ i.rsp + 8 ≤ i.nextPointer) :
    ∃ out : BootCacheOrderedTraversal.Result,
      BootCacheSegmentEntry.linkedRun kernel entry (entryLayout entry) m i =
        some (BootCacheVariableSelection.start entry,
          BootCacheSegmentEntry.frame BootCacheSegmentEntry.specOperands m i) ∧
      BootCacheOrderedTraversal.linkedScan kernel entry
        (BootCacheVariableSelection.count BootCacheVariableSelection.specOperands
          (initialState m i r8 r9 rcx r10) + 1) (initialState m i r8 r9 rcx r10) rdx = some out ∧
      out.target = entry + 502 ∧
      BootCacheTraversalTotality.Valid out.state ∧
      BootCacheTraversalInvariant.Geometry out.state (initialState m i r8 r9 rcx r10) ∧
      BootCacheSegmentReturn.linkedRun kernel entry (entry + 502) (entry + 516)
        out.state.frame.mem out.state.frame.rsp i.regs.rbp out.state.frame.rax =
        some ⟨⟨i.rsp + 8, readLE m i.rsp 8, i.regs⟩,
          out.state.frame.rax, out.state.frame.mem⟩ ∧
      (initialState m i r8 r9 rcx r10).frame.rsp % 16 = 0 := by
  let s := initialState m i r8 r9 rcx r10
  have route :
      BootCacheSegmentEntry.route BootCacheSegmentEntry.specOperands
        (entryLayout entry) i s.frame.mem =
        BootCacheVariableSelection.start entry := by
    rcases variablePath with disabled | above
    · simpa [entryLayout] using
        (BootCacheSegmentEntry.route_disabled (entryLayout entry) i s.frame.mem disabled)
    · simpa [entryLayout] using
        (BootCacheSegmentEntry.route_above (entryLayout entry) i s.frame.mem above)
  have entryRun := linked_entry_routes_variable linked m i route
  have stackGeometry := BootCacheSegmentEntry.stack_geometry i room abi
  have localSeparate : s.frame.rsp + 8 ≤ i.rsp - 40 := by
    change BootCacheSegmentEntry.stack BootCacheSegmentEntry.specOperands i + 8 ≤ i.rsp - 40
    rw [stackGeometry.1]
    omega
  have initialSpan :
      BootCacheSegmentReturn.SavedSpan
        (BootCacheSegmentEntry.saveFive m i.rsp i.regs) s.frame.mem i.rsp := by
    change BootCacheSegmentReturn.SavedSpan
      (BootCacheSegmentEntry.saveFive m i.rsp i.regs)
      (BootCacheSegmentEntry.locals BootCacheSegmentEntry.specOperands m i) i.rsp
    exact BootCacheSegmentReturn.locals_preserve_span m i room
  have outputDisjoint :
      s.frame.regs.r14 + 8 ≤ i.rsp - 40 ∨ i.rsp + 8 ≤ s.frame.regs.r14 := by
    change i.nextPointer + 8 ≤ i.rsp - 40 ∨ i.rsp + 8 ≤ i.nextPointer
    exact outputSeparate
  obtain ⟨out, scan, target, valid⟩ :=
    BootCacheTraversalTotality.linked_scan_total linked.traversal s rdx
      bytes current bound countSeparate
  have preservation :=
    BootCacheTraversalInvariant.linked_scan_saved_span linked.traversal
      (BootCacheSegmentEntry.saveFive m i.rsp i.regs) i.rsp
      (BootCacheVariableSelection.count BootCacheVariableSelection.specOperands s + 1)
      s rdx out initialSpan localSeparate outputDisjoint scan
  have rspRestored : out.state.frame.rsp = i.rsp - 56 := by
    calc
      out.state.frame.rsp = s.frame.rsp := preservation.1.1
      _ = BootCacheSegmentEntry.stack BootCacheSegmentEntry.specOperands i := rfl
      _ = i.rsp - 56 := stackGeometry.1
  have aligned : s.frame.rsp % 16 = 0 := by
    change BootCacheSegmentEntry.stack BootCacheSegmentEntry.specOperands i % 16 = 0
    exact stackGeometry.2
  have returned :=
    BootCacheSegmentReturn.linked_restores linked.epilogue m out.state.frame.mem
      i.rsp out.state.frame.rax i.regs room width preservation.2
  rw [← rspRestored] at returned
  refine ⟨out, entryRun, scan, ?_, valid, preservation.1, returned, aligned⟩
  simpa [BootCacheOrderedTraversal.boundaryLayout] using target

end ProjectAssembly.BootCacheTraversalReturn
