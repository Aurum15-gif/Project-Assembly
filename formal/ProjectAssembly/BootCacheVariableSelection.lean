import ProjectAssembly.BootCacheFixedSelection

namespace ProjectAssembly.BootCacheVariableSelection

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheSegmentEntry (Frame)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x41, 0xb8, 0x00, 0x00, 0x00, 0x00],
   [0x41, 0xb9, 0x00, 0x00, 0x00, 0x00],
   [0x45, 0x3b, 0x44, 0x24, 0x0c],
   [0x0f, 0x83, 0x93, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xc0],
   [0x48, 0x6b, 0xc0, 0x18],
   [0x49, 0x03, 0x44, 0x24, 0x18],
   [0x83, 0x78, 0x14, 0x01],
   [0x75, 0x79],
   [0x48, 0x8b, 0x18],
   [0x4c, 0x8b, 0x50, 0x08],
   [0x8b, 0x48, 0x10],
   [0x49, 0x39, 0xdd],
   [0x72, 0x60],
   [0x4d, 0x39, 0xd5],
   [0x73, 0x65]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheVariableSelection.hex") := by decide +kernel

theorem image_length : image.length = 61 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 315

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 23) (dword 19) (2^32),
    signedTarget (p + 41) (byte 40) 256,
    signedTarget (p + 56) (byte 55) 256,
    signedTarget (p + 61) (byte 60) 256]

structure Layout where
  doneEntry : Nat
  nextEntry : Nat
  beforeEntry : Nat
  matching : Nat
  loopEntry : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.doneEntry, l.nextEntry, l.beforeEntry, l.nextEntry]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 61 = image
  targetsMatch : destinations entry = expectedTargets l
  loopEntry : start entry + 12 = l.loopEntry
  matchingEntry : start entry + 61 = l.matching

theorem destination_fixture :
    destinations 0x3083e = expectedTargets ⟨0x30a23, 0x30a1b, 0x30a11, 0x309b6, 0x30985⟩ := by
  decide +kernel

structure Operands where
  indexImm : Nat
  matchesImm : Nat
  countOffset : Nat
  stride : Nat
  arrayOffset : Nat
  flagOffset : Nat
  validFlag : Nat
  endOffset : Nat
  typeOffset : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 2, dword 8, byte 16, byte 29, byte 34, byte 37, byte 38, byte 47, byte 50⟩

def specOperands : Operands := ⟨0, 0, 12, 24, 24, 20, 1, 8, 16⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure State where
  frame : Frame
  r8 : Nat
  r9 : Nat
  rcx : Nat
  r10 : Nat

def initCounters (o : Operands) (s : State) : State :=
  { s with r8 := o.indexImm, r9 := o.matchesImm }

theorem counters_initial (s : State) :
    (initCounters specOperands s).r8 = 0 ∧ (initCounters specOperands s).r9 = 0 ∧
    (initCounters specOperands s).frame = s.frame := ⟨rfl, rfl, rfl⟩

def count (o : Operands) (s : State) : Nat :=
  readLE s.frame.mem (s.frame.regs.r12 + o.countOffset) 4

def arrayPointer (o : Operands) (s : State) : Nat :=
  readLE s.frame.mem (s.frame.regs.r12 + o.arrayOffset) 8

def rowAddress (o : Operands) (s : State) : Nat :=
  ((s.r8 * o.stride) % (2^64) + arrayPointer o s) % (2^64)

def rowFlags (o : Operands) (s : State) : Nat :=
  readLE s.frame.mem (rowAddress o s + o.flagOffset) 4

def rowBase (o : Operands) (s : State) : Nat :=
  readLE s.frame.mem (rowAddress o s) 8

def rowEnd (o : Operands) (s : State) : Nat :=
  readLE s.frame.mem (rowAddress o s + o.endOffset) 8

def rowType (o : Operands) (s : State) : Nat :=
  readLE s.frame.mem (rowAddress o s + o.typeOffset) 4

def addressState (o : Operands) (s : State) : State :=
  { s with frame := { s.frame with rax := rowAddress o s } }

def rowState (o : Operands) (s : State) : State :=
  let f := (addressState o s).frame
  ⟨{ f with regs := { f.regs with rbx := rowBase o s } }, s.r8, s.r9,
    rowType o s, rowEnd o s⟩

/-- One iteration head: the compare uses R8D, while the address
calculation uses R8. The caller/loop invariant supplies the DWORD
index width; the preceding range preflight supplies storage bounds.
Disabled records do not load their base, end or type. -/
def step (o : Operands) (l : Layout) (s : State) : Nat × State :=
  if count o s ≤ s.r8 % (2^32) then (l.doneEntry, s)
  else if rowFlags o s ≠ o.validFlag then (l.nextEntry, addressState o s)
  else if s.frame.regs.r13 < rowBase o s then (l.beforeEntry, rowState o s)
  else if rowEnd o s ≤ s.frame.regs.r13 then (l.nextEntry, rowState o s)
  else (l.matching, rowState o s)

theorem done (l : Layout) (s : State) (h : count specOperands s ≤ s.r8 % (2^32)) :
    step specOperands l s = (l.doneEntry, s) := by
  simp only [step, ite_eq_left h]

theorem skips_invalid (l : Layout) (s : State)
    (inside : s.r8 % (2^32) < count specOperands s)
    (bad : rowFlags specOperands s ≠ 1) :
    step specOperands l s = (l.nextEntry, addressState specOperands s) := by
  have b : rowFlags specOperands s ≠ specOperands.validFlag := bad
  simp only [step, ite_eq_right (Nat.not_le.mpr inside), ite_eq_left b]

theorem before_range (l : Layout) (s : State)
    (inside : s.r8 % (2^32) < count specOperands s)
    (valid : rowFlags specOperands s = 1) (before : s.frame.regs.r13 < rowBase specOperands s) :
    step specOperands l s = (l.beforeEntry, rowState specOperands s) := by
  have h : ¬ rowFlags specOperands s ≠ specOperands.validFlag := fun n => n valid
  simp only [step, ite_eq_right (Nat.not_le.mpr inside), ite_eq_right h, ite_eq_left before]

theorem after_range (l : Layout) (s : State)
    (inside : s.r8 % (2^32) < count specOperands s)
    (valid : rowFlags specOperands s = 1) (base : rowBase specOperands s ≤ s.frame.regs.r13)
    (after : rowEnd specOperands s ≤ s.frame.regs.r13) :
    step specOperands l s = (l.nextEntry, rowState specOperands s) := by
  have h : ¬ rowFlags specOperands s ≠ specOperands.validFlag := fun n => n valid
  simp only [step, ite_eq_right (Nat.not_le.mpr inside), ite_eq_right h,
    ite_eq_right (Nat.not_lt.mpr base), ite_eq_left after]

theorem in_range (l : Layout) (s : State)
    (inside : s.r8 % (2^32) < count specOperands s)
    (valid : rowFlags specOperands s = 1) (base : rowBase specOperands s ≤ s.frame.regs.r13)
    (ending : s.frame.regs.r13 < rowEnd specOperands s) :
    step specOperands l s = (l.matching, rowState specOperands s) := by
  have h : ¬ rowFlags specOperands s ≠ specOperands.validFlag := fun n => n valid
  simp only [step, ite_eq_right (Nat.not_le.mpr inside), ite_eq_right h,
    ite_eq_right (Nat.not_lt.mpr base), ite_eq_right (Nat.not_le.mpr ending)]

theorem exact_index (s : State) (width : s.r8 < 2^32) :
    s.r8 % (2^32) = s.r8 := Nat.mod_eq_of_lt width

theorem exact_address (s : State)
    (nowrap : arrayPointer specOperands s + s.r8 * 24 < 2^64) :
    rowAddress specOperands s = arrayPointer specOperands s + 24 * s.r8 := by
  change ((s.r8 * 24) % (2^64) + arrayPointer specOperands s) % (2^64) = _
  rw [Nat.mod_eq_of_lt (show s.r8 * 24 < 2^64 by omega)]
  have sum : s.r8 * 24 + arrayPointer specOperands s < 2^64 := by omega
  rw [Nat.mod_eq_of_lt sum]
  omega

theorem row_inside_array (s : State) (capacity : Nat)
    (fits : count specOperands s ≤ capacity) (inside : s.r8 < count specOperands s)
    (nowrap : arrayPointer specOperands s + 24 * capacity < 2^64) :
    arrayPointer specOperands s ≤ rowAddress specOperands s ∧
      rowAddress specOperands s + 24 ≤ arrayPointer specOperands s + 24 * capacity := by
  have h : arrayPointer specOperands s + s.r8 * 24 < 2^64 := by omega
  rw [exact_address s h]
  omega

def Preserved (out : Nat × State) (s : State) : Prop :=
  out.2.frame.mem = s.frame.mem ∧ out.2.frame.rsp = s.frame.rsp ∧
    out.2.r8 = s.r8 ∧ out.2.r9 = s.r9

theorem preserved_if (p : Prop) [Decidable p] (a b : Nat × State) (s : State)
    (ha : Preserved a s) (hb : Preserved b s) : Preserved (if p then a else b) s := by
  by_cases h : p
  · rw [ite_eq_left h]; exact ha
  · rw [ite_eq_right h]; exact hb

set_option maxHeartbeats 2000000 in
theorem addr_preserved (o : Operands) (s : State) (pc : Nat) :
    Preserved (pc, addressState o s) s := by
  unfold Preserved addressState
  exact ⟨rfl, rfl, rfl, rfl⟩

set_option maxHeartbeats 2000000 in
theorem row_preserved (o : Operands) (s : State) (pc : Nat) :
    Preserved (pc, rowState o s) s := by
  unfold Preserved rowState addressState
  exact ⟨rfl, rfl, rfl, rfl⟩

set_option maxHeartbeats 1000000 in
theorem step_preserves (o : Operands) (l : Layout) (s : State) :
    Preserved (step o l s) s := by
  unfold step
  apply preserved_if
  · exact ⟨rfl, rfl, rfl, rfl⟩
  · apply preserved_if
    · exact addr_preserved _ _ _
    · apply preserved_if
      · exact row_preserved _ _ _
      · apply preserved_if <;> exact row_preserved _ _ _

def certified (kernel : List Nat) (entry : Nat) (l : Layout) : Prop :=
  (kernel.drop (start entry)).take 61 = image ∧
  destinations entry = expectedTargets l ∧ start entry + 12 = l.loopEntry ∧
  start entry + 61 = l.matching

instance (kernel : List Nat) (entry : Nat) (l : Layout) : Decidable (certified kernel entry l) := by
  unfold certified
  infer_instance

theorem linked_certified {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) : certified kernel entry l :=
  ⟨linked.bytes, linked.targetsMatch, linked.loopEntry, linked.matchingEntry⟩

def linkedEntry (kernel : List Nat) (entry : Nat) (l : Layout) (s : State) : Option State :=
  if certified kernel entry l then some (initCounters decodedOperands s) else none

def linkedStep (kernel : List Nat) (entry : Nat) (l : Layout) (s : State) :
    Option (Nat × State) :=
  if certified kernel entry l then some (step decodedOperands l s) else none

theorem linked_entry_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : State) :
    linkedEntry kernel entry l s = some (initCounters specOperands s) := by
  rw [linkedEntry, ite_eq_left (linked_certified linked), operands_match]

theorem linked_step_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : State) :
    linkedStep kernel entry l s = some (step specOperands l s) := by
  rw [linkedStep, ite_eq_left (linked_certified linked), operands_match]

end ProjectAssembly.BootCacheVariableSelection
