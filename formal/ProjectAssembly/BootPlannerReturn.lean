import ProjectAssembly.BootPlannerSeal
import ProjectAssembly.BootRangeByteStack

namespace ProjectAssembly.BootPlannerReturn

open ProjectAssembly.Ext4
open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack

def listing : List (List Nat) :=
  [[0xeb, 0x44],
   [0xb8, 0x01, 0x00, 0x00, 0x00],
   [0xeb, 0x3d],
   [0xb8, 0x02, 0x00, 0x00, 0x00],
   [0xeb, 0x36],
   [0xb8, 0x09, 0x00, 0x00, 0x00],
   [0xeb, 0x2f],
   [0xb8, 0x03, 0x00, 0x00, 0x00],
   [0xeb, 0x28],
   [0xb8, 0x05, 0x00, 0x00, 0x00],
   [0xeb, 0x21],
   [0xb8, 0x04, 0x00, 0x00, 0x00],
   [0xeb, 0x1a],
   [0xb8, 0x0b, 0x00, 0x00, 0x00],
   [0xeb, 0x13],
   [0xb8, 0x06, 0x00, 0x00, 0x00],
   [0xeb, 0x0c],
   [0xb8, 0x08, 0x00, 0x00, 0x00],
   [0xeb, 0x05],
   [0xb8, 0x11, 0x00, 0x00, 0x00],
   [0x48, 0x85, 0xed],
   [0x74, 0x0a],
   [0x89, 0x45, 0x04],
   [0xc7, 0x45, 0x00, 0x09, 0x00, 0x00, 0x00],
   [0x48, 0x83, 0xc4, 0x38],
   [0x41, 0x5f],
   [0x41, 0x5e],
   [0x41, 0x5d],
   [0x41, 0x5c],
   [0x5d],
   [0x5b],
   [0xc3],
   [0xb8, 0x01, 0x00, 0x00, 0x00],
   [0xc3]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerReturn.hex") := by decide +kernel

theorem image_length : image.length = 106 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0xc30

def byte (offset : Nat) : Nat := (image[offset]?).getD 0
def dword (offset : Nat) : Nat :=
  byte offset + 256 * byte (offset + 1) + 65536 * byte (offset + 2) +
    16777216 * byte (offset + 3)

def relative (planner pos next : Nat) : Nat :=
  let d := byte pos
  let pc := start planner + next
  if d < 128 then pc + d else pc - (256 - d)

def destinations (planner : Nat) : List Nat :=
  [relative planner 1 2,
   relative planner 8 9,
   relative planner 15 16,
   relative planner 22 23,
   relative planner 29 30,
   relative planner 36 37,
   relative planner 43 44,
   relative planner 50 51,
   relative planner 57 58,
   relative planner 64 65,
   relative planner 74 75]

theorem destination_fixture :
    destinations 0x3e38c = List.replicate 10 0x3f002 ++ [0x3f011] := by
  decide +kernel

structure Linked (kernel : List Nat) (planner fail returnPc : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 106 = image
  branches : destinations planner = List.replicate 10 fail ++ [returnPc]

def decodedErrors : List (Nat × Nat) :=
  [(0xc32, dword 3),
   (0xc39, dword 10),
   (0xc40, dword 17),
   (0xc47, dword 24),
   (0xc4e, dword 31),
   (0xc55, dword 38),
   (0xc5c, dword 45),
   (0xc63, dword 52),
   (0xc6a, dword 59),
   (0xc71, dword 66)]

def specErrors : List (Nat × Nat) :=
  [(0xc32, 1), (0xc39, 2), (0xc40, 9), (0xc47, 3), (0xc4e, 5), (0xc55, 4), (0xc5c, 11), (0xc63, 6), (0xc6a, 8), (0xc71, 17)]

theorem errors_match : decodedErrors = specErrors := by decide +kernel

structure Operands where
  flagsOffset : Nat
  errorOffset : Nat
  failedFlags : Nat
  localSize : Nat
  earlyError : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands := ⟨byte 80, byte 77, dword 81, byte 88, dword 101⟩
def specOperands : Operands := ⟨0, 4, 9, 56, 1⟩
theorem operands_match : decodedOperands = specOperands := by decide +kernel

def errorCode (errors : List (Nat × Nat)) (pc : Nat) (eax : Fin (2^32)) : Option Nat :=
  if pc = 0xc30 then some eax.val
  else ((errors.find? (fun e => e.1 == pc)).map Prod.snd)

def failMemory (o : Operands) (m : ByteMemory) (rbp code : Nat) : ByteMemory :=
  if rbp = 0 then m
  else writeLE (writeLE m (rbp + o.errorOffset) 4 code)
    (rbp + o.flagsOffset) 4 o.failedFlags

theorem null_plan (m : ByteMemory) (code : Nat) :
    failMemory specOperands m 0 code = m := by
  simp [failMemory]

theorem failed_flags_byte (m : ByteMemory) (rbp code off : Nat)
    (nonzero : rbp ≠ 0) (inside : off < 4) :
    failMemory specOperands m rbp code (rbp + off) = digit 9 off := by
  simp only [failMemory, ite_eq_right nonzero, specOperands, Nat.add_zero]
  rw [writeLE_inside _ _ _ _ _ (by omega) (by omega)]
  congr 1 <;> omega

theorem failed_error_byte (m : ByteMemory) (rbp code off : Nat)
    (nonzero : rbp ≠ 0) (inside : off < 4) :
    failMemory specOperands m rbp code (rbp + 4 + off) = digit code off := by
  simp only [failMemory, ite_eq_right nonzero, specOperands, Nat.add_zero]
  rw [writeLE_outside _ _ _ _ _ (by omega),
    writeLE_inside _ _ _ _ _ (by omega) (by omega)]
  congr 1 <;> omega

theorem failure_outside (m : ByteMemory) (rbp code a : Nat)
    (outside : a < rbp ∨ rbp + 8 ≤ a) :
    failMemory specOperands m rbp code a = m a := by
  by_cases zero : rbp = 0
  · simp [failMemory, zero]
  · simp only [failMemory, ite_eq_right zero, specOperands, Nat.add_zero]
    rw [writeLE_outside _ _ _ _ _ (by omega),
      writeLE_outside _ _ _ _ _ (by omega)]

/-- The existing six-POP/RET model has an eight-byte local slot.
Shifting its input by 48 accounts for this planner's 56-byte local
reservation. The saved QWORD and RET addresses coincide exactly. -/
def restore (o : Operands) (m : ByteMemory) (rsp : Nat) : ReturnState :=
  restoreWords (wordView m) (rsp + o.localSize - 8)

structure Result where
  eax : Nat
  returned : ReturnState
  mem : ByteMemory

def run (o : Operands) (errors : List (Nat × Nat)) (pc : Nat)
    (eax : Fin (2^32)) (rbp rsp : Nat) (regs : SavedRegisters)
    (m : ByteMemory) : Option Result :=
  if pc = 0xc94 then some ⟨o.earlyError, ⟨rsp + 8, readLE m rsp 8, regs⟩, m⟩
  else if pc = 0xc85 then some ⟨eax.val, restore o m rsp, m⟩
  else match errorCode errors pc eax with
    | none => none
    | some code =>
      let out := failMemory o m rbp code
      some ⟨code, restore o out rsp, out⟩

def linkedRun (kernel : List Nat) (planner pc : Nat) (eax : Fin (2^32))
    (rbp rsp : Nat) (regs : SavedRegisters) (m : ByteMemory) : Option Result :=
  if (kernel.drop (start planner)).take 106 = image then
    run decodedOperands decodedErrors pc eax rbp rsp regs m
  else none

theorem linked_refines {kernel : List Nat} {planner fail returnPc : Nat}
    (linked : Linked kernel planner fail returnPc) (pc : Nat) (eax : Fin (2^32))
    (rbp rsp : Nat) (regs : SavedRegisters) (m : ByteMemory) :
    linkedRun kernel planner pc eax rbp rsp regs m =
      run specOperands specErrors pc eax rbp rsp regs m := by
  simp [linkedRun, linked.bytes, operands_match, errors_match]

theorem linked_early {kernel : List Nat} {planner fail returnPc : Nat}
    (linked : Linked kernel planner fail returnPc) (eax : Fin (2^32))
    (rbp rsp : Nat) (regs : SavedRegisters) (m : ByteMemory) :
    linkedRun kernel planner 0xc94 eax rbp rsp regs m =
      some ⟨1, ⟨rsp + 8, readLE m rsp 8, regs⟩, m⟩ := by
  rw [linked_refines linked]
  rfl

theorem linked_helper_error {kernel : List Nat} {planner fail returnPc : Nat}
    (linked : Linked kernel planner fail returnPc) (eax : Fin (2^32))
    (rbp rsp : Nat) (regs : SavedRegisters) (m : ByteMemory) :
    linkedRun kernel planner 0xc30 eax rbp rsp regs m =
      some ⟨eax.val, restore specOperands (failMemory specOperands m rbp eax.val) rsp,
        failMemory specOperands m rbp eax.val⟩ := by
  rw [linked_refines linked]
  rfl

theorem fixed_codes (eax : Fin (2^32)) :
    errorCode specErrors 0xc32 eax = some 1 ∧
    errorCode specErrors 0xc39 eax = some 2 ∧
    errorCode specErrors 0xc40 eax = some 9 ∧
    errorCode specErrors 0xc47 eax = some 3 ∧
    errorCode specErrors 0xc4e eax = some 5 ∧
    errorCode specErrors 0xc55 eax = some 4 ∧
    errorCode specErrors 0xc5c eax = some 11 ∧
    errorCode specErrors 0xc63 eax = some 6 ∧
    errorCode specErrors 0xc6a eax = some 8 ∧
    errorCode specErrors 0xc71 eax = some 17 :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem failure_preserves_frame (m : ByteMemory) (rbp code sp : Nat)
    (separate : rbp = 0 ∨ rbp + 8 ≤ sp - 48 ∨ sp + 8 ≤ rbp) :
    PreservesFrame (wordView m) (wordView (failMemory specOperands m rbp code)) sp := by
  intro a low high _aligned
  change readLE (failMemory specOperands m rbp code) a 8 = readLE m a 8
  apply readLE_congr
  intro b lo hi
  rcases separate with zero | separate
  · rw [zero, null_plan]
  · exact failure_outside m rbp code b (by omega)

/-- Compose the original PUSH-byte encoding, preservation by the middle
of the planner, and the decoded epilogue. The original return word is
read from the incoming byte snapshot. -/
theorem restore_saved (before middle : ByteMemory) (sp : Nat)
    (regs : SavedRegisters) (room : 104 ≤ sp) (align : sp % 8 = 0)
    (width : BootRangeByteStack.SavedWidth regs)
    (preserved : PreservesFrame
      (wordView (BootRangeByteStack.saveBytes before sp regs)) (wordView middle) sp) :
    restore specOperands middle (sp - 104) =
      ⟨sp + 8, readLE before sp 8, regs⟩ := by
  have view : PreservesFrame (saveWords (wordView before) sp regs) (wordView middle) sp := by
    intro a low high aligned
    rw [preserved a low high aligned]
    exact BootRangeByteStack.saveBytes_view before sp regs (by omega) align width a aligned
  have eq := restore_preserved (saveWords (wordView before) sp regs) (wordView middle)
    sp (by omega) align view
  rw [restore_savedWords (wordView before) sp regs (by omega)] at eq
  have stack : sp - 104 + 56 - 8 = sp - 56 := by omega
  change restoreWords (wordView middle) (sp - 104 + 56 - 8) = _
  rw [stack]
  exact eq

theorem restore_failed (before middle : ByteMemory) (sp rbp code : Nat)
    (regs : SavedRegisters) (room : 104 ≤ sp) (align : sp % 8 = 0)
    (width : BootRangeByteStack.SavedWidth regs)
    (preserved : PreservesFrame
      (wordView (BootRangeByteStack.saveBytes before sp regs)) (wordView middle) sp)
    (separate : rbp = 0 ∨ rbp + 8 ≤ sp - 48 ∨ sp + 8 ≤ rbp) :
    restore specOperands (failMemory specOperands middle rbp code) (sp - 104) =
      ⟨sp + 8, readLE before sp 8, regs⟩ := by
  apply restore_saved before _ sp regs room align width
  intro a low high aligned
  rw [failure_preserves_frame middle rbp code sp separate a low high aligned]
  exact preserved a low high aligned

theorem linked_success_restore {kernel : List Nat} {planner fail returnPc : Nat}
    (linked : Linked kernel planner fail returnPc) (before middle : ByteMemory)
    (sp rbp : Nat) (regs : SavedRegisters) (room : 104 ≤ sp) (align : sp % 8 = 0)
    (width : BootRangeByteStack.SavedWidth regs)
    (preserved : PreservesFrame
      (wordView (BootRangeByteStack.saveBytes before sp regs)) (wordView middle) sp) :
    linkedRun kernel planner 0xc85 0 rbp (sp - 104) regs middle =
      some ⟨0, ⟨sp + 8, readLE before sp 8, regs⟩, middle⟩ := by
  rw [linked_refines linked]
  change some (Result.mk 0 (restore specOperands middle (sp - 104)) middle) = _
  rw [restore_saved before middle sp regs room align width preserved]

end ProjectAssembly.BootPlannerReturn
