import ProjectAssembly.BootRangeStack

namespace ProjectAssembly.BootRangeBytes

open ProjectAssembly.Ext4
open ProjectAssembly.BootRange
open ProjectAssembly.BootRangeStack

/-- Byte-addressed snapshot, with physical mapping and nonaliasing
of the modeled addresses still external premises. -/
abbrev ByteMemory := Nat → Nat

def digit (value offset : Nat) : Nat :=
  (value / 256 ^ offset) % 256

def writeLE (m : ByteMemory) (address width value : Nat) : ByteMemory :=
  fun a => if a < address ∨ address + width ≤ a then m a
    else digit value (a - address)

theorem writeLE_outside (m : ByteMemory) (address width value a : Nat)
    (outside : a < address ∨ address + width ≤ a) :
    writeLE m address width value a = m a := by
  simp [writeLE, outside]

theorem writeLE_inside (m : ByteMemory) (address width value a : Nat)
    (lo : address ≤ a) (hi : a < address + width) :
    writeLE m address width value a = digit value (a - address) := by
  have inside : ¬ (a < address ∨ address + width ≤ a) := by omega
  simp [writeLE, inside]

/-- The four MOV stores in M531's linked tail, followed by the DWORD
INC of the plan count. The incoming count is supplied by the abstract
state; the initial byte encoding of that count is a premise. -/
def publishAt (m : ByteMemory) (slot countAddr count : Nat) (row : RangeRow) :
    ByteMemory :=
  let a := writeLE m slot 8 row.base
  let b := writeLE a (slot + 8) 8 row.length
  let c := writeLE b (slot + 16) 4 row.flags
  let d := writeLE c (slot + 20) 4 row.owner
  writeLE d countAddr 4 (count + 1)

def rowByte (row : RangeRow) (i : Nat) : Nat :=
  if i < 8 then digit row.base i
  else if i < 16 then digit row.length (i - 8)
  else if i < 20 then digit row.flags (i - 16)
  else digit row.owner (i - 20)

theorem publishAt_outside (m : ByteMemory) (slot countAddr count : Nat)
    (row : RangeRow) (a : Nat)
    (outsideSlot : a < slot ∨ slot + 24 ≤ a)
    (outsideCount : a < countAddr ∨ countAddr + 4 ≤ a) :
    publishAt m slot countAddr count row a = m a := by
  unfold publishAt
  rw [writeLE_outside _ countAddr 4 (count + 1) a outsideCount,
    writeLE_outside _ (slot + 20) 4 row.owner a (by omega),
    writeLE_outside _ (slot + 16) 4 row.flags a (by omega),
    writeLE_outside _ (slot + 8) 8 row.length a (by omega),
    writeLE_outside _ slot 8 row.base a (by omega)]

theorem publishAt_count (m : ByteMemory) (slot countAddr count : Nat)
    (row : RangeRow) (i : Nat) (hi : i < 4) :
    publishAt m slot countAddr count row (countAddr + i) = digit (count + 1) i := by
  unfold publishAt
  rw [writeLE_inside _ countAddr 4 (count + 1) (countAddr + i) (by omega) (by omega),
    show countAddr + i - countAddr = i by omega]

theorem publishAt_slot (m : ByteMemory) (slot countAddr count : Nat)
    (row : RangeRow) (i : Nat) (hi : i < 24)
    (separate : slot + 24 ≤ countAddr ∨ countAddr + 4 ≤ slot) :
    publishAt m slot countAddr count row (slot + i) = rowByte row i := by
  unfold publishAt
  rw [writeLE_outside _ countAddr 4 (count + 1) (slot + i) (by omega)]
  by_cases h8 : i < 8
  · rw [writeLE_outside _ (slot + 20) 4 row.owner (slot + i) (by omega),
      writeLE_outside _ (slot + 16) 4 row.flags (slot + i) (by omega),
      writeLE_outside _ (slot + 8) 8 row.length (slot + i) (by omega),
      writeLE_inside _ slot 8 row.base (slot + i) (by omega) (by omega),
      show slot + i - slot = i by omega]
    simp [rowByte, h8]
  · by_cases h16 : i < 16
    · rw [writeLE_outside _ (slot + 20) 4 row.owner (slot + i) (by omega),
        writeLE_outside _ (slot + 16) 4 row.flags (slot + i) (by omega),
        writeLE_inside _ (slot + 8) 8 row.length (slot + i) (by omega) (by omega),
        show slot + i - (slot + 8) = i - 8 by omega]
      simp [rowByte, h8, h16]
    · by_cases h20 : i < 20
      · rw [writeLE_outside _ (slot + 20) 4 row.owner (slot + i) (by omega),
          writeLE_inside _ (slot + 16) 4 row.flags (slot + i) (by omega) (by omega),
          show slot + i - (slot + 16) = i - 16 by omega]
        simp [rowByte, h8, h16, h20]
      · rw [writeLE_inside _ (slot + 20) 4 row.owner (slot + i) (by omega) (by omega),
          show slot + i - (slot + 20) = i - 20 by omega]
        simp [rowByte, h8, h16, h20]

def publishBytes (m : ByteMemory) (ctx : Context) (s : PlanState)
    (row : RangeRow) : ByteMemory :=
  publishAt m (slotAddress ctx s.count) (ctx.planPointer + 8) s.count row

/-- Exact low-width little-endian encodings of the count and every
allocated record, including records beyond the currently published count.
Full-width values and valid readable mapped memory are external premises. -/
structure PlanBytes (m : ByteMemory) (ctx : Context) (s : PlanState) : Prop where
  countBytes : ∀ i, i < 4 → m (ctx.planPointer + 8 + i) = digit s.count i
  rowBytes : ∀ j, j < ctx.capacity → ∀ i, i < 24 →
    m (slotAddress ctx j + i) = rowByte (s.rows j) i

def CountSeparate (ctx : Context) : Prop :=
  ctx.rangesPointer + 24 * ctx.capacity ≤ ctx.planPointer + 8 ∨
    ctx.planPointer + 12 ≤ ctx.rangesPointer

theorem publishBytes_refines (m : ByteMemory) (ctx : Context) (s : PlanState)
    (row : RangeRow) (before : PlanBytes m ctx s) (capacity : s.count < ctx.capacity)
    (separate : CountSeparate ctx) :
    PlanBytes (publishBytes m ctx s row) ctx (publish s row) := by
  unfold CountSeparate at separate
  constructor
  · intro i hi
    rw [publish_count]
    exact publishAt_count m (slotAddress ctx s.count) (ctx.planPointer + 8) s.count row i hi
  · intro j hj i hi
    by_cases same : j = s.count
    · subst j
      rw [publish_row]
      have disjoint : slotAddress ctx s.count + 24 ≤ ctx.planPointer + 8 ∨
          ctx.planPointer + 8 + 4 ≤ slotAddress ctx s.count := by
        unfold slotAddress
        omega
      exact publishAt_slot m (slotAddress ctx s.count) (ctx.planPointer + 8) s.count row i hi disjoint
    · rw [publish_preserves s row j same]
      have outsideSlot : slotAddress ctx j + i < slotAddress ctx s.count ∨
          slotAddress ctx s.count + 24 ≤ slotAddress ctx j + i := by
        unfold slotAddress
        omega
      have outsideCount : slotAddress ctx j + i < ctx.planPointer + 8 ∨
          ctx.planPointer + 8 + 4 ≤ slotAddress ctx j + i := by
        unfold slotAddress
        omega
      change publishAt m (slotAddress ctx s.count) (ctx.planPointer + 8)
        s.count row (slotAddress ctx j + i) = rowByte (s.rows j) i
      rw [publishAt_outside _ _ _ _ _ _ outsideSlot outsideCount]
      exact before.rowBytes j hj i hi

/-- Decode a little-endian byte interval. This is a view of byte memory,
not an assumption that all addresses have valid hardware translations. -/
def readLE (m : ByteMemory) (address : Nat) : Nat → Nat
  | 0 => 0
  | width + 1 => m address + 256 * readLE m (address + 1) width

theorem readLE_congr (before after : ByteMemory) (width address : Nat)
    (same : ∀ a, address ≤ a → a < address + width → after a = before a) :
    readLE after address width = readLE before address width := by
  induction width generalizing address with
  | zero => rfl
  | succ width ih =>
    have h0 := same address (by omega) (by omega)
    have tail := ih (address + 1) (by
      intro a lo hi
      exact same a (by omega) (by omega))
    simp only [readLE]
    rw [h0, tail]

def wordView (m : ByteMemory) : WordMemory :=
  fun a => readLE m a 8

/-- The complete saved-register/return-word span must not overlap either
the selected record or the count field. This derives M533's abstract
PreservesFrame premise from concrete byte-store footprints. -/
def FrameSeparate (ctx : Context) (s : PlanState) (sp : Nat) : Prop :=
  (slotAddress ctx s.count + 24 ≤ sp - 48 ∨ sp + 8 ≤ slotAddress ctx s.count) ∧
  (ctx.planPointer + 12 ≤ sp - 48 ∨ sp + 8 ≤ ctx.planPointer + 8)

theorem publishBytes_preservesFrame (m : ByteMemory) (ctx : Context) (s : PlanState)
    (row : RangeRow) (sp : Nat) (separate : FrameSeparate ctx s sp) :
    PreservesFrame (wordView m) (wordView (publishBytes m ctx s row)) sp := by
  obtain ⟨slotSeparate, countSeparate⟩ := separate
  intro a low high _aligned
  change readLE (publishBytes m ctx s row) a 8 = readLE m a 8
  apply readLE_congr
  intro b lo hi
  have outsideSlot : b < slotAddress ctx s.count ∨ slotAddress ctx s.count + 24 ≤ b := by omega
  have outsideCount : b < ctx.planPointer + 8 ∨ ctx.planPointer + 8 + 4 ≤ b := by omega
  exact publishAt_outside m (slotAddress ctx s.count) (ctx.planPointer + 8)
    s.count row b outsideSlot outsideCount

/-- Connect the existing linked tail and epilogue certificates to a
byte-addressed publication and its preserved return state. Count
increment and address arithmetic do not wrap by the supplied bounds.
The stack snapshot is the memory at the publication boundary; linking
it to the physical PUSH stores remains a separate proof obligation. -/
theorem linkedPublicationBytes_refines {kernel : List Nat} {entry sectionEntry : Nat}
    (tailLinked : BootRange.Linked kernel entry sectionEntry)
    (stackLinked : BootRangeStack.Linked kernel entry)
    (m : ByteMemory) (ctx : Context) (s : PlanState) (row : RangeRow) (sp : Nat)
    (before : PlanBytes m ctx s) (countSeparate : CountSeparate ctx)
    (frameSeparate : FrameSeparate ctx s sp)
    (room : 56 ≤ sp) (stackAlign : sp % 8 = 0)
    (owner : row.owner ≠ 0) (plan : ctx.planPointer ≠ 0) (ranges : ctx.rangesPointer ≠ 0)
    (align : ctx.rangesPointer % 8 = 0)
    (capacity : s.count < ctx.capacity) (limit : s.count < 520)
    (noWrap : ctx.rangesPointer + 24 * ctx.capacity < word64Modulus)
    (countWrap : ctx.planPointer + 12 < word64Modulus) :
    linkedTail kernel entry ctx s row = some (0, publish s row) ∧
    PlanBytes (publishBytes m ctx s row) ctx (publish s row) ∧
    PreservesFrame (wordView m) (wordView (publishBytes m ctx s row)) sp ∧
    linkedRestore kernel entry (wordView (publishBytes m ctx s row)) (sp - 56) =
      some (restoreWords (wordView m) (sp - 56)) ∧
    slotAddress ctx s.count + 24 < word64Modulus ∧
    (publish s row).count < word32Modulus ∧ ctx.planPointer + 12 < word64Modulus := by
  have frame := publishBytes_preservesFrame m ctx s row sp frameSeparate
  have restored := restore_preserved (wordView m) (wordView (publishBytes m ctx s row))
    sp room stackAlign frame
  have geom := slot_geometry ctx s capacity limit noWrap
  refine ⟨linkedTail_success tailLinked ctx s row owner plan ranges align capacity limit,
    publishBytes_refines m ctx s row before capacity countSeparate, frame, ?_,
    geom.2.1, ?_, countWrap⟩
  · simp [linkedRestore, stackLinked.restoreBytes, restored]
  · rw [publish_count]
    exact geom.2.2

end ProjectAssembly.BootRangeBytes
