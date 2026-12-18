import ProjectAssembly.BootCacheTraversalReturn

namespace ProjectAssembly.BootCacheFixedTraversalReturn

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack

def entryLayout (entry : Nat) : BootCacheSegmentEntry.Layout :=
  BootCacheTraversalReturn.entryLayout entry

def selectionLayout (entry : Nat) : BootCacheFixedSelection.Layout :=
  ⟨entry + 502, entry + 315⟩

def initialFrame (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs) :
    BootCacheSegmentEntry.Frame :=
  BootCacheSegmentEntry.frame BootCacheSegmentEntry.specOperands m i

def chosen (address : Nat) : BootCacheFixedSelection.Selection :=
  BootCacheFixedSelection.select BootCacheFixedSelection.specOperands address

def selectedWord (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs) : Nat :=
  BootCacheFixedSelection.wordAddress BootCacheFixedSelection.specOperands
    (initialFrame m i) (chosen i.address)

/-- The common entry sends addresses below 512 KiB to the first fixed
selection instruction, and addresses from 512 KiB through 1 MiB to
the 512-KiB dispatch inside the same linked selection block. -/
def fixedEntry (entry address : Nat) : Nat :=
  if address < 524288 then entry + 87 else entry + 120

structure Linked (kernel : List Nat) (entry : Nat) : Prop where
  prologue : BootCacheSegmentEntry.Linked kernel entry (entryLayout entry)
  selection : BootCacheFixedSelection.Linked kernel entry (selectionLayout entry)
  epilogue : BootCacheSegmentReturn.Linked kernel entry (entry + 502) (entry + 516)

theorem fixed_entry_offset (entry address : Nat) :
    fixedEntry entry address =
      if address < 524288 then BootCacheFixedSelection.start entry
      else BootCacheFixedSelection.start entry + 33 := by
  by_cases h : address < 524288 <;>
    simp [fixedEntry, h, BootCacheFixedSelection.start] <;> omega

theorem fixed_entry_within_selection (entry address : Nat) :
    BootCacheFixedSelection.start entry ≤ fixedEntry entry address ∧
      fixedEntry entry address < BootCacheFixedSelection.start entry + 228 := by
  by_cases h : address < 524288 <;>
    simp [fixedEntry, h, BootCacheFixedSelection.start] <;> omega

/-- The fixed-MTRR decoder selects the 64-KiB, 16-KiB or 4-KiB
subrange covering the input address. The 768-KiB-to-1-MiB mask
rounding remains an explicit bit-semantics premise. -/
theorem fixed_selection_geometry (a : Nat) (inside : a < 1048576)
    (aligned : a &&& BootCacheSegmentEntry.signExtend32
      BootCacheFixedSelection.specOperands.pageMask = a / 4096 * 4096) :
    (chosen a).reg < 11 ∧ (chosen a).slot < 8 ∧
      a < (chosen a).next ∧ (chosen a).next ≤ 1048576 := by
  by_cases h64 : a < 524288
  · change (BootCacheFixedSelection.select BootCacheFixedSelection.specOperands a).reg < 11 ∧
        (BootCacheFixedSelection.select BootCacheFixedSelection.specOperands a).slot < 8 ∧
        a < (BootCacheFixedSelection.select BootCacheFixedSelection.specOperands a).next ∧
        (BootCacheFixedSelection.select BootCacheFixedSelection.specOperands a).next ≤ 1048576
    rw [BootCacheFixedSelection.low_selection a h64]
    obtain ⟨reg, slot, lower, upper⟩ :=
      BootCacheFixedSelection.fixed64_geometry a h64
    exact ⟨by omega, slot, lower, by omega⟩
  · have first : ¬ a < BootCacheSegmentEntry.specOperands.firstLimit := by
      change ¬ a < 524288
      omega
    by_cases h512 : a < 655360
    · have second : a < BootCacheFixedSelection.specOperands.limit640 := by
        change a < 655360
        exact h512
      have eq : chosen a = BootCacheFixedSelection.select512
          BootCacheFixedSelection.specOperands a := by
        simp only [chosen, BootCacheFixedSelection.select, ite_eq_right first, ite_eq_left second]
      rw [eq]
      obtain ⟨reg, slot, lower, upper⟩ :=
        BootCacheFixedSelection.fixed512_geometry a (by omega) h512
      exact ⟨by omega, slot, lower, by omega⟩
    · have second : ¬ a < BootCacheFixedSelection.specOperands.limit640 := by
        change ¬ a < 655360
        omega
      by_cases h640 : a < 786432
      · have third : a < BootCacheFixedSelection.specOperands.limit768 := by
          change a < 786432
          exact h640
        have eq : chosen a = BootCacheFixedSelection.select640
            BootCacheFixedSelection.specOperands a := by
          simp only [chosen, BootCacheFixedSelection.select, ite_eq_right first,
            ite_eq_right second, ite_eq_left third]
        rw [eq]
        obtain ⟨reg, slot, lower, upper⟩ :=
          BootCacheFixedSelection.fixed640_geometry a (by omega) h640
        exact ⟨by omega, slot, lower, by omega⟩
      · have third : ¬ a < BootCacheFixedSelection.specOperands.limit768 := by
          change ¬ a < 786432
          omega
        have eq : chosen a = BootCacheFixedSelection.select768
            BootCacheFixedSelection.specOperands a := by
          simp only [chosen, BootCacheFixedSelection.select, ite_eq_right first,
            ite_eq_right second, ite_eq_right third]
        rw [eq]
        have index := BootCacheFixedSelection.fixed768_index a (by omega) inside
        have boundary := BootCacheFixedSelection.fixed768_boundary a inside aligned
        exact ⟨index.2.1, index.2.2, boundary.1, boundary.2⟩

theorem linked_entry_routes_fixed64 {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs)
    (on : (BootCacheSegmentEntry.flags i (initialFrame m i).mem &&& 4) ≠ 0)
    (below : i.address < 524288) :
    BootCacheSegmentEntry.linkedRun kernel entry (entryLayout entry) m i =
      some (entry + 87, initialFrame m i) := by
  rw [BootCacheSegmentEntry.linked_refines linked.prologue m i]
  have route := BootCacheSegmentEntry.route_fixed64 (entryLayout entry) i
    (initialFrame m i).mem on below
  simp only [BootCacheSegmentEntry.run, initialFrame,
    Option.some.injEq, Prod.mk.injEq]
  constructor
  · simpa [initialFrame, BootCacheSegmentEntry.frame, entryLayout, BootCacheTraversalReturn.entryLayout] using route
  · trivial

theorem linked_entry_routes_fixed512 {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs)
    (on : (BootCacheSegmentEntry.flags i (initialFrame m i).mem &&& 4) ≠ 0)
    (lo : 524288 ≤ i.address) (inside : i.address < 1048576) :
    BootCacheSegmentEntry.linkedRun kernel entry (entryLayout entry) m i =
      some (entry + 120, initialFrame m i) := by
  rw [BootCacheSegmentEntry.linked_refines linked.prologue m i]
  have route := BootCacheSegmentEntry.route_fixed512 (entryLayout entry) i
    (initialFrame m i).mem on lo inside
  simp only [BootCacheSegmentEntry.run, initialFrame,
    Option.some.injEq, Prod.mk.injEq]
  constructor
  · simpa [initialFrame, BootCacheSegmentEntry.frame, entryLayout, BootCacheTraversalReturn.entryLayout] using route
  · trivial

theorem linked_entry_routes_fixed {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs)
    (on : (BootCacheSegmentEntry.flags i (initialFrame m i).mem &&& 4) ≠ 0)
    (inside : i.address < 1048576) :
    BootCacheSegmentEntry.linkedRun kernel entry (entryLayout entry) m i =
      some (fixedEntry entry i.address, initialFrame m i) := by
  by_cases below : i.address < 524288
  · simpa [fixedEntry, below] using
      linked_entry_routes_fixed64 linked m i on below
  · have lo : 524288 ≤ i.address := by omega
    simpa [fixedEntry, below] using
      linked_entry_routes_fixed512 linked m i on lo inside

theorem linked_selection_refines {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs)
    (inside : i.address < 1048576) :
    BootCacheFixedSelection.linkedRun kernel entry (selectionLayout entry)
      (initialFrame m i) =
      some (BootCacheFixedSelection.run BootCacheFixedSelection.specOperands
        (selectionLayout entry) (initialFrame m i)) := by
  have address : (initialFrame m i).regs.r13 < 1048576 := by
    simpa [initialFrame, BootCacheSegmentEntry.frame] using inside
  exact BootCacheFixedSelection.linked_refines linked.selection (initialFrame m i) address

/-- Compose the fixed-enabled common entry, fixed-MTRR selection block,
and saved-frame epilogue. The fixed word and NEXT pointer must be
separate from the caller's stack span; the high fixed-range mask and
memory mapping remain explicit premises. -/
theorem linked_fixed_scan_restores {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs)
    (room : 56 ≤ i.rsp) (abi : i.rsp % 16 = 8)
    (width : SavedWidth i.regs)
    (fixedEnabled :
      (BootCacheSegmentEntry.flags i (initialFrame m i).mem &&& 4) ≠ 0)
    (inside : i.address < 1048576)
    (aligned : i.address &&& BootCacheSegmentEntry.signExtend32
      BootCacheFixedSelection.specOperands.pageMask = i.address / 4096 * 4096)
    (bytes : BootCacheTraversalTotality.ByteValid (initialFrame m i).mem)
    (outputSeparate :
      i.nextPointer + 8 ≤ i.rsp - 40 ∨ i.rsp + 8 ≤ i.nextPointer)
    (fixedWordSeparate :
      selectedWord m i + 8 ≤ (initialFrame m i).rsp ∨
        i.rsp + 8 ≤ selectedWord m i) :
    ∃ out : BootCacheFixedSelection.Result,
      BootCacheSegmentEntry.linkedRun kernel entry (entryLayout entry) m i =
        some (fixedEntry entry i.address, initialFrame m i) ∧
      BootCacheFixedSelection.linkedRun kernel entry (selectionLayout entry)
        (initialFrame m i) = some out ∧
      BootCacheFixedSelection.start entry ≤ fixedEntry entry i.address ∧
      fixedEntry entry i.address < BootCacheFixedSelection.start entry + 228 ∧
      out.target = entry + 502 ∧
      out.frame.rsp = i.rsp - 56 ∧
      ((chosen i.address).reg < 11 ∧ (chosen i.address).slot < 8 ∧
        i.address < (chosen i.address).next ∧
        (chosen i.address).next ≤ 1048576 ∧
        56 + 8 * (chosen i.address).reg + 8 ≤ 152) ∧
      readLE (initialFrame m i).mem (selectedWord m i) 8 < 256 ^ 8 ∧
      (out.rcx = 8 * (chosen i.address).slot ∧
        out.rdx = (chosen i.address).next) ∧
      out.frame.rax =
        ((readLE (initialFrame m i).mem (selectedWord m i) 8 >>>
          (8 * (chosen i.address).slot)) % (2^32)) &&& 255 ∧
      out.frame.regs.r14 = i.nextPointer ∧
      readLE out.frame.mem i.nextPointer 8 = (chosen i.address).next ∧
      BootCacheTraversalTotality.ByteValid out.frame.mem ∧
      BootCacheSegmentReturn.SavedSpan
        (BootCacheSegmentEntry.saveFive m i.rsp i.regs) out.frame.mem i.rsp ∧
      BootCacheSegmentReturn.linkedRun kernel entry (entry + 502) (entry + 516)
        out.frame.mem out.frame.rsp i.regs.rbp out.frame.rax =
        some ⟨⟨i.rsp + 8, readLE m i.rsp 8, i.regs⟩, out.frame.rax, out.frame.mem⟩ := by
  let f := initialFrame m i
  let sel := chosen i.address
  let word := selectedWord m i
  let out := BootCacheFixedSelection.run BootCacheFixedSelection.specOperands
    (selectionLayout entry) f
  have stackGeometry := BootCacheSegmentEntry.stack_geometry i room abi
  have fRsp : f.rsp = i.rsp - 56 := by
    change BootCacheSegmentEntry.stack BootCacheSegmentEntry.specOperands i = i.rsp - 56
    exact stackGeometry.1
  have bytesF : BootCacheTraversalTotality.ByteValid f.mem := by
    simpa [f] using bytes
  have geometry := fixed_selection_geometry i.address inside aligned
  have nextWidth : sel.next < 2^64 := by
    have upper : sel.next ≤ 1048576 := geometry.2.2.2
    have limit : 1048576 < 2^64 := by decide
    omega
  have separateLocal :
      BootCacheFixedSelection.wordAddress BootCacheFixedSelection.specOperands f sel + 8 ≤ f.rsp ∨
        f.rsp + 8 ≤ BootCacheFixedSelection.wordAddress BootCacheFixedSelection.specOperands f sel := by
    change word + 8 ≤ f.rsp ∨ i.rsp + 8 ≤ word at fixedWordSeparate
    rcases fixedWordSeparate with h | h
    · exact Or.inl h
    · exact Or.inr (by
        rw [fRsp]
        calc
          i.rsp - 56 + 8 ≤ i.rsp + 8 := by omega
          _ ≤ word := h)
  have span0 : BootCacheSegmentReturn.SavedSpan
      (BootCacheSegmentEntry.saveFive m i.rsp i.regs) f.mem i.rsp := by
    simpa [f, initialFrame, BootCacheSegmentEntry.frame] using
      (BootCacheSegmentReturn.locals_preserve_span m i room)
  have entryRun :
      BootCacheSegmentEntry.linkedRun kernel entry (entryLayout entry) m i =
        some (fixedEntry entry i.address, f) := by
    simpa [f] using linked_entry_routes_fixed linked m i fixedEnabled inside
  have selectionRun :
      BootCacheFixedSelection.linkedRun kernel entry (selectionLayout entry) f =
        some out := by
    simpa [f, out, selectionLayout] using
      linked_selection_refines linked m i inside
  have targetBounds := fixed_entry_within_selection entry i.address
  have selEq :
      BootCacheFixedSelection.select BootCacheFixedSelection.specOperands f.regs.r13 = sel := by
    simp [sel, chosen, f, initialFrame, BootCacheSegmentEntry.frame]
  have wordBound : readLE f.mem word 8 < 256 ^ 8 :=
    BootCacheTraversalTotality.read_bound f.mem bytesF word 8
  have fixedWordInside : 56 + 8 * sel.reg + 8 ≤ 152 :=
    BootCacheFixedSelection.fixed_word_inside sel geometry.1
  have shiftExact := BootCacheFixedSelection.exact_shift sel geometry.2.1
  have rcxExact : out.rcx = 8 * sel.slot := by
    change BootCacheFixedSelection.shiftCount BootCacheFixedSelection.specOperands
      (BootCacheFixedSelection.select BootCacheFixedSelection.specOperands f.regs.r13) =
        8 * sel.slot
    rw [selEq]
    exact shiftExact.1
  have rdxExact : out.rdx = sel.next := by
    change BootCacheFixedSelection.nextValue f
      (BootCacheFixedSelection.select BootCacheFixedSelection.specOperands f.regs.r13) = sel.next
    rw [selEq]
    exact BootCacheFixedSelection.next_exact f sel nextWidth
  have wordEq :
      word = BootCacheFixedSelection.wordAddress BootCacheFixedSelection.specOperands f sel := by
    simp [word, selectedWord, chosen, sel, f, initialFrame, BootCacheSegmentEntry.frame]
  have typeSnapshot := BootCacheFixedSelection.typeValue_snapshot f sel geometry.2.1
    separateLocal
  have raxExact :
      out.frame.rax =
        ((readLE f.mem word 8 >>> (8 * sel.slot)) % (2^32)) &&& 255 := by
    change BootCacheFixedSelection.typeValue BootCacheFixedSelection.specOperands f
      (BootCacheFixedSelection.select BootCacheFixedSelection.specOperands f.regs.r13) = _
    rw [selEq, wordEq]
    exact typeSnapshot
  have outMemEq : out.frame.mem = BootCacheFixedSelection.outputWrite f sel := by
    change BootCacheFixedSelection.outputWrite f
      (BootCacheFixedSelection.select BootCacheFixedSelection.specOperands f.regs.r13) =
        BootCacheFixedSelection.outputWrite f sel
    rw [selEq]
  have outRsp : out.frame.rsp = i.rsp - 56 := by
    change f.rsp = i.rsp - 56
    exact fRsp
  have outR14 : out.frame.regs.r14 = i.nextPointer := by
    change f.regs.r14 = i.nextPointer
    rfl
  have outputExact :
      readLE out.frame.mem i.nextPointer 8 = sel.next := by
    rw [outMemEq]
    have h := BootCacheFixedSelection.output_exact f sel nextWidth
    simpa [f, initialFrame, BootCacheSegmentEntry.frame] using h
  have localValid : BootCacheTraversalTotality.ByteValid
      (BootCacheFixedSelection.localWrite f sel) := by
    simpa [BootCacheFixedSelection.localWrite] using
      (BootCacheTraversalTotality.write_valid f.mem bytesF f.rsp 8 sel.next)
  have outputValid : BootCacheTraversalTotality.ByteValid
      (BootCacheFixedSelection.outputWrite f sel) := by
    simpa [BootCacheFixedSelection.outputWrite] using
      (BootCacheTraversalTotality.write_valid (BootCacheFixedSelection.localWrite f sel)
        localValid f.regs.r14 8 (BootCacheFixedSelection.nextValue f sel))
  have memValid : BootCacheTraversalTotality.ByteValid out.frame.mem := by
    rw [outMemEq]
    exact outputValid
  have savedSpan : BootCacheSegmentReturn.SavedSpan
      (BootCacheSegmentEntry.saveFive m i.rsp i.regs) out.frame.mem i.rsp := by
    intro a lo hi
    have localSep : a < f.rsp ∨ f.rsp + 8 ≤ a := by
      right
      rw [fRsp]
      omega
    have outputSep : a < f.regs.r14 ∨ f.regs.r14 + 8 ≤ a := by
      change a < i.nextPointer ∨ i.nextPointer + 8 ≤ a
      rcases outputSeparate with h | h
      · exact Or.inr (by omega)
      · exact Or.inl (by omega)
    rw [outMemEq]
    rw [BootCacheFixedSelection.write_outside f sel a localSep outputSep]
    exact span0 a lo hi
  have epilogue0 := BootCacheSegmentReturn.linked_restores linked.epilogue m
    out.frame.mem i.rsp out.frame.rax i.regs room width savedSpan
  have epilogue :
      BootCacheSegmentReturn.linkedRun kernel entry (entry + 502) (entry + 516)
        out.frame.mem out.frame.rsp i.regs.rbp out.frame.rax =
        some ⟨⟨i.rsp + 8, readLE m i.rsp 8, i.regs⟩, out.frame.rax, out.frame.mem⟩ := by
    rw [outRsp]
    exact epilogue0
  refine ⟨out, entryRun, selectionRun, targetBounds.1, targetBounds.2, ?_⟩
  constructor
  · simp [out, BootCacheFixedSelection.run, selectionLayout]
  constructor
  · exact outRsp
  constructor
  · exact ⟨geometry.1, geometry.2.1, geometry.2.2.1,
      geometry.2.2.2, fixedWordInside⟩
  constructor
  · exact wordBound
  constructor
  · exact ⟨rcxExact, rdxExact⟩
  constructor
  · simpa [f, word, selectedWord, chosen, initialFrame, BootCacheSegmentEntry.frame, sel] using
      raxExact
  constructor
  · exact outR14
  constructor
  · exact outputExact
  constructor
  · exact memValid
  constructor
  · exact savedSpan
  · exact epilogue

end ProjectAssembly.BootCacheFixedTraversalReturn
