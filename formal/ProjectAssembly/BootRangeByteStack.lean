import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.BootRangeByteStack

open ProjectAssembly.Ext4
open ProjectAssembly.BootRange
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeBytes

/-- Removing the low byte shifts every remaining little-endian digit. -/
theorem digit_shift (value i : Nat) :
    digit (value / 256) i = digit value (i + 1) := by
  unfold digit
  rw [Nat.div_div_eq_div_mul, Nat.pow_succ, Nat.mul_comm 256 (256 ^ i)]

/-- Exact little-endian reconstruction, provided the value fits its
encoded width. This also applies to the incoming DWORD count load. -/
theorem readLE_of_digits (m : ByteMemory) (address width value : Nat)
    (bound : value < 256 ^ width)
    (encoded : ∀ i, i < width → m (address + i) = digit value i) :
    readLE m address width = value := by
  induction width generalizing address value with
  | zero =>
    have zero : value = 0 := by
      simp at bound
      omega
    simp [readLE, zero]
  | succ width ih =>
    have divBound : value / 256 < 256 ^ width := by
      have divLe := Nat.div_mul_le_self value 256
      rw [Nat.pow_succ] at bound
      omega
    have first : m address = value % 256 := by
      simpa [digit] using encoded 0 (by omega)
    have tailEncoded : ∀ i, i < width →
        m (address + 1 + i) = digit (value / 256) i := by
      intro i hi
      rw [digit_shift, show address + 1 + i = address + (i + 1) by omega]
      exact encoded (i + 1) (by omega)
    have tail := ih (address + 1) (value / 256) divBound tailEncoded
    simp only [readLE, first, tail]
    exact Nat.mod_add_div value 256

theorem readLE_writeLE (m : ByteMemory) (address width value : Nat)
    (bound : value < 256 ^ width) :
    readLE (writeLE m address width value) address width = value := by
  apply readLE_of_digits _ _ _ _ bound
  intro i hi
  rw [writeLE_inside _ address width value (address + i) (by omega) (by omega),
    show address + i - address = i by omega]

theorem count_read (m : ByteMemory) (ctx : Context) (s : PlanState)
    (encoded : PlanBytes m ctx s) (limit : s.count < 520) :
    readLE m (ctx.planPointer + 8) 4 = s.count := by
  have bound : s.count < 256 ^ 4 := by
    change s.count < 4294967296
    omega
  exact readLE_of_digits m (ctx.planPointer + 8) 4 s.count bound encoded.countBytes

/-- Aligned eight-byte stores refine word stores at every aligned
address. No physical translation or concurrent access is modeled. -/
theorem wordView_writeLE8 (m : ByteMemory) (address value a : Nat)
    (bound : value < 256 ^ 8) (addressAlign : address % 8 = 0)
    (aAlign : a % 8 = 0) :
    wordView (writeLE m address 8 value) a = writeWord (wordView m) address value a := by
  by_cases same : a = address
  · subst a
    simpa [wordView, writeWord] using readLE_writeLE m address 8 value bound
  · have unchanged : readLE (writeLE m address 8 value) a 8 = readLE m a 8 := by
      apply readLE_congr
      intro b lo hi
      exact writeLE_outside m address 8 value b (by omega)
    simpa [wordView, writeWord, same] using unchanged

theorem writeLE8_preservesView (m : ByteMemory) (w : WordMemory) (address value : Nat)
    (bound : value < 256 ^ 8) (align : address % 8 = 0)
    (view : ∀ a, a % 8 = 0 → wordView m a = w a) :
    ∀ a, a % 8 = 0 →
      wordView (writeLE m address 8 value) a = writeWord w address value a := by
  intro a ha
  rw [wordView_writeLE8 m address value a bound align ha]
  unfold writeWord
  rw [view a ha]

def SavedWidth (r : SavedRegisters) : Prop :=
  r.rbx < 256 ^ 8 ∧ r.rbp < 256 ^ 8 ∧ r.r12 < 256 ^ 8 ∧
  r.r13 < 256 ^ 8 ∧ r.r14 < 256 ^ 8 ∧ r.r15 < 256 ^ 8

/-- The six linked PUSH stores at their byte addresses. SUB RSP,8
reserves a local slot without writing it. -/
def saveBytes (m : ByteMemory) (sp : Nat) (r : SavedRegisters) : ByteMemory :=
  let a := writeLE m (sp - 8) 8 r.rbx
  let b := writeLE a (sp - 16) 8 r.rbp
  let c := writeLE b (sp - 24) 8 r.r12
  let d := writeLE c (sp - 32) 8 r.r13
  let e := writeLE d (sp - 40) 8 r.r14
  writeLE e (sp - 48) 8 r.r15

theorem saveBytes_view (m : ByteMemory) (sp : Nat) (r : SavedRegisters)
    (room : 56 ≤ sp) (align : sp % 8 = 0) (width : SavedWidth r) :
    ∀ a, a % 8 = 0 →
      wordView (saveBytes m sp r) a = saveWords (wordView m) sp r a := by
  obtain ⟨hbx, hbp, h12, h13, h14, h15⟩ := width
  unfold saveBytes saveWords
  apply writeLE8_preservesView _ _ (sp - 48) r.r15 h15 (by omega)
  apply writeLE8_preservesView _ _ (sp - 40) r.r14 h14 (by omega)
  apply writeLE8_preservesView _ _ (sp - 32) r.r13 h13 (by omega)
  apply writeLE8_preservesView _ _ (sp - 24) r.r12 h12 (by omega)
  apply writeLE8_preservesView _ _ (sp - 16) r.rbp hbp (by omega)
  apply writeLE8_preservesView _ _ (sp - 8) r.rbx hbx (by omega)
  intro a _ha
  rfl

theorem saveBytes_outside (m : ByteMemory) (sp : Nat) (r : SavedRegisters)
    (a : Nat) (outside : a < sp - 48 ∨ sp ≤ a) (room : 56 ≤ sp) :
    saveBytes m sp r a = m a := by
  unfold saveBytes
  rw [writeLE_outside _ (sp - 48) 8 r.r15 a (by omega),
    writeLE_outside _ (sp - 40) 8 r.r14 a (by omega),
    writeLE_outside _ (sp - 32) 8 r.r13 a (by omega),
    writeLE_outside _ (sp - 24) 8 r.r12 a (by omega),
    writeLE_outside _ (sp - 16) 8 r.rbp a (by omega),
    writeLE_outside _ (sp - 8) 8 r.rbx a (by omega)]

/-- All allocated records and the count field are separate from the
saved register and return-word span. This is an allocation premise,
stronger than separation of just the selected slot. -/
def PlanFrameSeparate (ctx : Context) (sp : Nat) : Prop :=
  (ctx.rangesPointer + 24 * ctx.capacity ≤ sp - 48 ∨ sp + 8 ≤ ctx.rangesPointer) ∧
  (ctx.planPointer + 12 ≤ sp - 48 ∨ sp + 8 ≤ ctx.planPointer + 8)

theorem saveBytes_preservesPlan (m : ByteMemory) (sp : Nat) (r : SavedRegisters)
    (ctx : Context) (s : PlanState) (room : 56 ≤ sp)
    (separate : PlanFrameSeparate ctx sp) (encoded : PlanBytes m ctx s) :
    PlanBytes (saveBytes m sp r) ctx s := by
  obtain ⟨arraySep, countSep⟩ := separate
  constructor
  · intro i hi
    rw [saveBytes_outside _ _ _ _ (by omega) room]
    exact encoded.countBytes i hi
  · intro j hj i hi
    have outside : slotAddress ctx j + i < sp - 48 ∨ sp ≤ slotAddress ctx j + i := by
      unfold slotAddress
      omega
    rw [saveBytes_outside _ _ _ _ outside room]
    exact encoded.rowBytes j hj i hi

theorem frameSeparate_of_plan (ctx : Context) (s : PlanState) (sp : Nat)
    (capacity : s.count < ctx.capacity) (separate : PlanFrameSeparate ctx sp) :
    FrameSeparate ctx s sp := by
  obtain ⟨arraySep, countSep⟩ := separate
  refine ⟨?_, countSep⟩
  unfold slotAddress
  omega

/-- Compose the certified PUSH and POP/RET windows and the publication
tail, using a single byte snapshot. The incoming return word is read
from that snapshot, not supplied as a separate symbolic value. The
count load is reconstructed from the original four encoded bytes.
Actual virtual-to-physical memory correspondence and caller allocation
separation are still external obligations. -/
theorem linkedBytePublicationFrame {kernel : List Nat} {entry sectionEntry : Nat}
    (tailLinked : BootRange.Linked kernel entry sectionEntry)
    (stackLinked : BootRangeStack.Linked kernel entry)
    (m : ByteMemory) (ctx : Context) (s : PlanState) (row : RangeRow)
    (sp : Nat) (r : SavedRegisters) (width : SavedWidth r)
    (encoded : PlanBytes m ctx s) (countSeparate : CountSeparate ctx)
    (frameSeparate : PlanFrameSeparate ctx sp)
    (room : 56 ≤ sp) (abi : sp % 16 = 8) (stackWrap : sp + 8 < word64Modulus)
    (owner : row.owner ≠ 0) (plan : ctx.planPointer ≠ 0) (ranges : ctx.rangesPointer ≠ 0)
    (align : ctx.rangesPointer % 8 = 0)
    (capacity : s.count < ctx.capacity) (limit : s.count < 520)
    (noWrap : ctx.rangesPointer + 24 * ctx.capacity < word64Modulus)
    (countWrap : ctx.planPointer + 12 < word64Modulus) :
    let saved := saveBytes m sp r
    let out := publishBytes saved ctx s row
    linkedSave kernel entry (wordView m) sp r =
      some (sp - 56, saveWords (wordView m) sp r) ∧
    readLE saved (ctx.planPointer + 8) 4 = s.count ∧
    linkedTail kernel entry ctx s row = some (0, publish s row) ∧
    PlanBytes out ctx (publish s row) ∧
    linkedRestore kernel entry (wordView out) (sp - 56) =
      some ⟨sp + 8, readLE m sp 8, r⟩ ∧ sp + 8 < word64Modulus := by
  let saved := saveBytes m sp r
  have stackAlign : sp % 8 = 0 := by omega
  have planSaved : PlanBytes saved ctx s :=
    saveBytes_preservesPlan m sp r ctx s room frameSeparate encoded
  have slotSep := frameSeparate_of_plan ctx s sp capacity frameSeparate
  have result := linkedPublicationBytes_refines tailLinked stackLinked saved ctx s row
    sp planSaved countSeparate slotSep room stackAlign owner plan ranges align capacity limit
    noWrap countWrap
  obtain ⟨tail, bytes, _frame, restored, _slotBound, _countBound, _countWrap⟩ := result
  have view : PreservesFrame (saveWords (wordView m) sp r) (wordView saved) sp := by
    intro a _lo _hi ha
    exact saveBytes_view m sp r room stackAlign width a ha
  have restoreView := restore_preserved (saveWords (wordView m) sp r) (wordView saved)
    sp room stackAlign view
  rw [restore_savedWords (wordView m) sp r room] at restoreView
  refine ⟨?_, count_read saved ctx s planSaved limit, tail, bytes, ?_, stackWrap⟩
  · simp [linkedSave, stackLinked.saveBytes]
  · rw [restored, restoreView]
    rfl

end ProjectAssembly.BootRangeByteStack
