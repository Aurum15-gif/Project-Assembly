import ProjectAssembly.BootCacheBoundaryUpdate

namespace ProjectAssembly.BootCacheSegmentReturn

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCacheSegmentEntry (saveFive)

def listing : List (List Nat) :=
  [[0x48, 0x83, 0xc4, 0x10],
   [0x41, 0x5f],
   [0x41, 0x5e],
   [0x41, 0x5d],
   [0x41, 0x5c],
   [0x5b],
   [0xc3]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheSegmentReturn.hex") := by decide +kernel

theorem image_length : image.length = 14 := by decide +kernel

def start (entry : Nat) : Nat := entry + 502

def localSize : Nat := (image[3]?).getD 0

theorem local_size : localSize = 16 := by decide +kernel

structure Linked (kernel : List Nat) (entry ret following : Nat) : Prop where
  bytes : (kernel.drop (start entry)).take 14 = image
  retEntry : start entry = ret
  endEntry : start entry + 14 = following

/-- The five POPs restore R15, R14, R13, R12 and RBX in that
order. RBP is never pushed or popped by this helper. The caller's
return word is loaded after the five POPs. -/
def restore (locals : Nat) (m : ByteMemory) (rsp rbp : Nat) : ReturnState :=
  let p := rsp + locals
  ⟨p + 48, readLE m (p + 40) 8,
    ⟨readLE m (p + 32) 8, rbp, readLE m (p + 24) 8,
      readLE m (p + 16) 8, readLE m (p + 8) 8, readLE m p 8⟩⟩

structure Result where
  returned : ReturnState
  rax : Nat
  mem : ByteMemory

def run (locals : Nat) (m : ByteMemory) (rsp rbp rax : Nat) : Result :=
  ⟨restore locals m rsp rbp, rax, m⟩

theorem read_other (m : ByteMemory) (a b v : Nat)
    (sep : a + 8 ≤ b ∨ b + 8 ≤ a) :
    readLE (writeLE m b 8 v) a 8 = readLE m a 8 := by
  apply readLE_congr
  intro x lo hi
  exact writeLE_outside _ _ _ _ _ (by omega)

/-- The exact saved words, proved from the ordered byte stores.
The return word is outside every save. No alignment is needed for
the byte arithmetic itself; architectural mapping remains external. -/
theorem saved_words (m : ByteMemory) (sp : Nat) (r : SavedRegisters)
    (room : 56 ≤ sp) (width : SavedWidth r) :
    readLE (saveFive m sp r) (sp - 40) 8 = r.r15 ∧
    readLE (saveFive m sp r) (sp - 32) 8 = r.r14 ∧
    readLE (saveFive m sp r) (sp - 24) 8 = r.r13 ∧
    readLE (saveFive m sp r) (sp - 16) 8 = r.r12 ∧
    readLE (saveFive m sp r) (sp - 8) 8 = r.rbx := by
  obtain ⟨hbx, _hbp, h12, h13, h14, h15⟩ := width
  unfold saveFive
  refine ⟨readLE_writeLE _ _ _ _ h15, ?_, ?_, ?_, ?_⟩
  · rw [read_other _ _ (sp - 40) _ (by omega)]
    exact readLE_writeLE _ _ _ _ h14
  · rw [read_other _ _ (sp - 40) _ (by omega),
      read_other _ _ (sp - 32) _ (by omega)]
    exact readLE_writeLE _ _ _ _ h13
  · rw [read_other _ _ (sp - 40) _ (by omega),
      read_other _ _ (sp - 32) _ (by omega),
      read_other _ _ (sp - 24) _ (by omega)]
    exact readLE_writeLE _ _ _ _ h12
  · rw [read_other _ _ (sp - 40) _ (by omega),
      read_other _ _ (sp - 32) _ (by omega),
      read_other _ _ (sp - 24) _ (by omega),
      read_other _ _ (sp - 16) _ (by omega)]
    exact readLE_writeLE _ _ _ _ hbx

/-- Saved and return bytes must be preserved by the intervening
body. The premise covers the entire 48-byte saved/return span,
not merely the registers that happen to be used by a caller. -/
def SavedSpan (saved middle : ByteMemory) (sp : Nat) : Prop :=
  ∀ a, sp - 40 ≤ a → a < sp + 8 → middle a = saved a

theorem span_read (saved middle : ByteMemory) (sp a : Nat)
    (preserved : SavedSpan saved middle sp)
    (lo : sp - 40 ≤ a) (hi : a + 8 ≤ sp + 8) :
    readLE middle a 8 = readLE saved a 8 := by
  apply readLE_congr
  intro b blo bhi
  exact preserved b (by omega) (by omega)

theorem saved_return_word (m : ByteMemory) (sp : Nat) (r : SavedRegisters)
    (room : 56 ≤ sp) :
    readLE (saveFive m sp r) sp 8 = readLE m sp 8 := by
  apply readLE_congr
  intro a lo hi
  exact BootCacheSegmentEntry.saveFive_outside m sp r a (by omega) (by omega)

set_option maxHeartbeats 2000000 in
theorem restore_saved (m middle : ByteMemory) (sp : Nat) (r : SavedRegisters)
    (room : 56 ≤ sp) (width : SavedWidth r)
    (preserved : SavedSpan (saveFive m sp r) middle sp) :
    restore 16 middle (sp - 56) r.rbp = ⟨sp + 8, readLE m sp 8, r⟩ := by
  obtain ⟨h15, h14, h13, h12, hbx⟩ := saved_words m sp r room width
  unfold restore
  have a0 : sp - 56 + 16 = sp - 40 := by omega
  rw [a0]
  dsimp only
  rw [show sp - 40 + 48 = sp + 8 by omega,
    show sp - 40 + 40 = sp by omega,
    show sp - 40 + 32 = sp - 8 by omega,
    show sp - 40 + 24 = sp - 16 by omega,
    show sp - 40 + 16 = sp - 24 by omega,
    show sp - 40 + 8 = sp - 32 by omega]
  rw [span_read _ _ sp sp preserved (by omega) (by omega),
    saved_return_word m sp r room,
    span_read _ _ sp (sp - 8) preserved (by omega) (by omega), hbx,
    span_read _ _ sp (sp - 16) preserved (by omega) (by omega), h12,
    span_read _ _ sp (sp - 24) preserved (by omega) (by omega), h13,
    span_read _ _ sp (sp - 32) preserved (by omega) (by omega), h14,
    span_read _ _ sp (sp - 40) preserved (by omega) (by omega), h15]
  cases r
  rfl

theorem locals_preserve_span (m : ByteMemory) (i : BootCacheSegmentEntry.Inputs)
    (room : 56 ≤ i.rsp) :
    SavedSpan (saveFive m i.rsp i.regs)
      (BootCacheSegmentEntry.locals BootCacheSegmentEntry.specOperands m i) i.rsp := by
  intro a lo _hi
  exact BootCacheSegmentEntry.locals_preserve_saved m i a room lo

/-- Every subsequent store disjoint from the saved span preserves
the same restoration premise. This is useful for NEXT publication
and local minimum stores but does not assume caller separation. -/
theorem store_preserves_span (saved middle : ByteMemory) (sp dst n v : Nat)
    (preserved : SavedSpan saved middle sp)
    (sep : dst + n ≤ sp - 40 ∨ sp + 8 ≤ dst) :
    SavedSpan saved (writeLE middle dst n v) sp := by
  intro a lo hi
  rw [writeLE_outside _ _ _ _ _ (by omega)]
  exact preserved a lo hi

def linkedRun (kernel : List Nat) (entry ret following : Nat)
    (m : ByteMemory) (rsp rbp rax : Nat) : Option Result :=
  if (kernel.drop (start entry)).take 14 = image ∧ start entry = ret ∧
    start entry + 14 = following then
    some (run localSize m rsp rbp rax)
  else none

theorem linked_refines {kernel : List Nat} {entry ret following : Nat}
    (linked : Linked kernel entry ret following) (m : ByteMemory) (rsp rbp rax : Nat) :
    linkedRun kernel entry ret following m rsp rbp rax = some (run 16 m rsp rbp rax) := by
  have h : (kernel.drop (start entry)).take 14 = image ∧ start entry = ret ∧
      start entry + 14 = following := ⟨linked.bytes, linked.retEntry, linked.endEntry⟩
  rw [linkedRun, ite_eq_left h, local_size]

theorem linked_restores {kernel : List Nat} {entry ret following : Nat}
    (linked : Linked kernel entry ret following) (m middle : ByteMemory)
    (sp rax : Nat) (r : SavedRegisters) (room : 56 ≤ sp) (width : SavedWidth r)
    (preserved : SavedSpan (saveFive m sp r) middle sp) :
    linkedRun kernel entry ret following middle (sp - 56) r.rbp rax =
      some ⟨⟨sp + 8, readLE m sp 8, r⟩, rax, middle⟩ := by
  rw [linked_refines linked, run, restore_saved m middle sp r room width preserved]

end ProjectAssembly.BootCacheSegmentReturn
