import ProjectAssembly.BootRangeGuard

namespace ProjectAssembly.BootRangeStack

open ProjectAssembly.Ext4

/-- PUSH RBX/RBP/R12/R13/R14/R15, SUB RSP,8 and the matching
ADD RSP,8, POP R15/R14/R13/R12/RBP/RBX, RET. -/
def saveListing : List (List Nat) :=
  [[0x53],
   [0x55],
   [0x41, 0x54],
   [0x41, 0x55],
   [0x41, 0x56],
   [0x41, 0x57],
   [0x48, 0x83, 0xec, 0x08]]

def restoreListing : List (List Nat) :=
  [[0x48, 0x83, 0xc4, 0x08],
   [0x41, 0x5f],
   [0x41, 0x5e],
   [0x41, 0x5d],
   [0x41, 0x5c],
   [0x5d],
   [0x5b],
   [0xc3]]

def saveImage := saveListing.flatten
def restoreImage := restoreListing.flatten

theorem certificate_matches :
    String.ofList ((saveListing ++ restoreListing).flatMap BootSection.renderLine) =
      (include_str "BootRangeStack.hex") := by decide +kernel

theorem window_lengths : saveImage.length = 14 ∧ restoreImage.length = 15 := by
  decide +kernel

structure Linked (kernel : List Nat) (entry : Nat) : Prop where
  saveBytes : (kernel.drop (entry + 0x16)).take 14 = saveImage
  restoreBytes : (kernel.drop (entry + 0x175)).take 15 = restoreImage

/-- Address-indexed QWORD view of stack memory. All relevant addresses
must be eight-byte aligned, mapped and nonaliasing. Correspondence with
physical little-endian bytes and page translations is not assumed proved. -/
abbrev WordMemory := Nat → Nat

structure SavedRegisters where
  rbx : Nat
  rbp : Nat
  r12 : Nat
  r13 : Nat
  r14 : Nat
  r15 : Nat
  deriving DecidableEq, Repr

def writeWord (m : WordMemory) (address value : Nat) : WordMemory :=
  fun a => if a = address then value else m a

/-- Six descending QWORD stores; the final SUB reserves the local slot
without writing it. All addresses are computed in the nonwrapping domain. -/
def saveWords (m : WordMemory) (sp : Nat) (r : SavedRegisters) : WordMemory :=
  let a := writeWord m (sp - 8) r.rbx
  let b := writeWord a (sp - 16) r.rbp
  let c := writeWord b (sp - 24) r.r12
  let d := writeWord c (sp - 32) r.r13
  let e := writeWord d (sp - 40) r.r14
  writeWord e (sp - 48) r.r15

def linkedSave (kernel : List Nat) (entry : Nat) (m : WordMemory)
    (sp : Nat) (r : SavedRegisters) : Option (Nat × WordMemory) :=
  if (kernel.drop (entry + 0x16)).take 14 = saveImage then
    some (sp - 56, saveWords m sp r)
  else none

structure ReturnState where
  rsp : Nat
  pc : Nat
  regs : SavedRegisters
  deriving DecidableEq, Repr

/-- The ADD skips the untouched local slot. Six POPs consume the six
saved words, followed by the caller's return address. -/
def restoreWords (m : WordMemory) (sp : Nat) : ReturnState :=
  ⟨sp + 64, m (sp + 56),
    ⟨m (sp + 48), m (sp + 40), m (sp + 32),
     m (sp + 24), m (sp + 16), m (sp + 8)⟩⟩

def linkedRestore (kernel : List Nat) (entry : Nat) (m : WordMemory)
    (sp : Nat) : Option ReturnState :=
  if (kernel.drop (entry + 0x175)).take 15 = restoreImage then
    some (restoreWords m sp)
  else none

theorem saveWords_outside (m : WordMemory) (sp : Nat) (r : SavedRegisters)
    (a : Nat) (outside : a < sp - 48 ∨ sp ≤ a) (room : 56 ≤ sp) :
    saveWords m sp r a = m a := by
  have n8 : a ≠ sp - 8 := by omega
  have n16 : a ≠ sp - 16 := by omega
  have n24 : a ≠ sp - 24 := by omega
  have n32 : a ≠ sp - 32 := by omega
  have n40 : a ≠ sp - 40 := by omega
  have n48 : a ≠ sp - 48 := by omega
  simp [saveWords, writeWord, n8, n16, n24, n32, n40, n48]

/-- The loaded registers, return address and final RSP agree with the
incoming state. The caller's return word is never written. -/
theorem restore_savedWords (m : WordMemory) (sp : Nat)
    (r : SavedRegisters) (room : 56 ≤ sp) :
    restoreWords (saveWords m sp r) (sp - 56) =
      ⟨sp + 8, m sp, r⟩ := by
  have a8 : sp - 56 + 8 = sp - 48 := by omega
  have a16 : sp - 56 + 16 = sp - 40 := by omega
  have a24 : sp - 56 + 24 = sp - 32 := by omega
  have a32 : sp - 56 + 32 = sp - 24 := by omega
  have a40 : sp - 56 + 40 = sp - 16 := by omega
  have a48 : sp - 56 + 48 = sp - 8 := by omega
  have a56 : sp - 56 + 56 = sp := by omega
  have a64 : sp - 56 + 64 = sp + 8 := by omega
  have read8 : saveWords m sp r (sp - 8) = r.rbx := by
    simp only [saveWords,
      writeWord,
      ite_eq_right (show sp - 8 ≠ sp - 48 by omega),
      ite_eq_right (show sp - 8 ≠ sp - 40 by omega),
      ite_eq_right (show sp - 8 ≠ sp - 32 by omega),
      ite_eq_right (show sp - 8 ≠ sp - 24 by omega),
      ite_eq_right (show sp - 8 ≠ sp - 16 by omega),
      ite_eq_left (show sp - 8 = sp - 8 by rfl)]
  have read16 : saveWords m sp r (sp - 16) = r.rbp := by
    simp only [saveWords,
      writeWord,
      ite_eq_right (show sp - 16 ≠ sp - 48 by omega),
      ite_eq_right (show sp - 16 ≠ sp - 40 by omega),
      ite_eq_right (show sp - 16 ≠ sp - 32 by omega),
      ite_eq_right (show sp - 16 ≠ sp - 24 by omega),
      ite_eq_left (show sp - 16 = sp - 16 by rfl)]
  have read24 : saveWords m sp r (sp - 24) = r.r12 := by
    simp only [saveWords,
      writeWord,
      ite_eq_right (show sp - 24 ≠ sp - 48 by omega),
      ite_eq_right (show sp - 24 ≠ sp - 40 by omega),
      ite_eq_right (show sp - 24 ≠ sp - 32 by omega),
      ite_eq_left (show sp - 24 = sp - 24 by rfl)]
  have read32 : saveWords m sp r (sp - 32) = r.r13 := by
    simp only [saveWords,
      writeWord,
      ite_eq_right (show sp - 32 ≠ sp - 48 by omega),
      ite_eq_right (show sp - 32 ≠ sp - 40 by omega),
      ite_eq_left (show sp - 32 = sp - 32 by rfl)]
  have read40 : saveWords m sp r (sp - 40) = r.r14 := by
    simp only [saveWords,
      writeWord,
      ite_eq_right (show sp - 40 ≠ sp - 48 by omega),
      ite_eq_left (show sp - 40 = sp - 40 by rfl)]
  have read48 : saveWords m sp r (sp - 48) = r.r15 := by
    simp only [saveWords,
      writeWord,
      ite_eq_left (show sp - 48 = sp - 48 by rfl)]
  have readReturn := saveWords_outside m sp r sp (Or.inr (Nat.le_refl sp)) room
  rw [restoreWords, a64, a56, a48, a40, a32, a24, a16, a8, readReturn,
    read8, read16, read24, read32, read40, read48]

/-- A middle execution may modify any other word, including the local
slot, but must preserve the saved register words and the return word. -/
def PreservesFrame (before after : WordMemory) (sp : Nat) : Prop :=
  ∀ a, sp - 48 ≤ a → a ≤ sp → a % 8 = 0 → after a = before a

theorem restore_preserved (before after : WordMemory) (sp : Nat)
    (room : 56 ≤ sp) (align : sp % 8 = 0)
    (preserved : PreservesFrame before after sp) :
    restoreWords after (sp - 56) = restoreWords before (sp - 56) := by
  have a8 := preserved (sp - 56 + 8) (by omega) (by omega) (by omega)
  have a16 := preserved (sp - 56 + 16) (by omega) (by omega) (by omega)
  have a24 := preserved (sp - 56 + 24) (by omega) (by omega) (by omega)
  have a32 := preserved (sp - 56 + 32) (by omega) (by omega) (by omega)
  have a40 := preserved (sp - 56 + 40) (by omega) (by omega) (by omega)
  have a48 := preserved (sp - 56 + 48) (by omega) (by omega) (by omega)
  have a56 := preserved (sp - 56 + 56) (by omega) (by omega) (by omega)
  simp [restoreWords, a8, a16, a24, a32, a40, a48, a56]

/-- Conditional linked stack refinement, including the entire reserved
frame's geometry. The abstract middle execution supplies frame
preservation. The actual context/plan/array stores must be proved disjoint
from this frame before eliminating that premise. -/
theorem linkedFrame_refines {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (m after : WordMemory) (sp : Nat)
    (r : SavedRegisters) (room : 56 ≤ sp) (abi : sp % 16 = 8)
    (noWrap : sp + 8 < word64Modulus)
    (preserved : PreservesFrame (saveWords m sp r) after sp) :
    linkedSave kernel entry m sp r = some (sp - 56, saveWords m sp r) ∧
    linkedRestore kernel entry after (sp - 56) = some ⟨sp + 8, m sp, r⟩ ∧
    (sp - 56) % 16 = 0 ∧ sp - 56 < sp ∧ sp + 8 < word64Modulus ∧
    saveWords m sp r (sp - 56) = m (sp - 56) ∧
    saveWords m sp r sp = m sp := by
  have align : sp % 8 = 0 := by omega
  have restored := restore_preserved (saveWords m sp r) after sp room align preserved
  rw [restore_savedWords m sp r room] at restored
  refine ⟨?_, ?_, by omega, by omega, noWrap, ?_, ?_⟩
  · simp [linkedSave, linked.saveBytes]
  · simp [linkedRestore, linked.restoreBytes, restored]
  · exact saveWords_outside m sp r (sp - 56) (Or.inl (by omega)) room
  · exact saveWords_outside m sp r sp (Or.inr (by omega)) room

end ProjectAssembly.BootRangeStack
