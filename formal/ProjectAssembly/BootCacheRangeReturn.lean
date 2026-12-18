import ProjectAssembly.BootCacheSegmentLoop

namespace ProjectAssembly.BootCacheRangeReturn

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0xb8, 0x09, 0x00, 0x00, 0x00],
   [0xeb, 0x1a],
   [0xb8, 0x08, 0x00, 0x00, 0x00],
   [0xeb, 0x13],
   [0xb8, 0x0a, 0x00, 0x00, 0x00],
   [0xeb, 0x0c],
   [0xb8, 0x05, 0x00, 0x00, 0x00],
   [0xeb, 0x05],
   [0xb8, 0x01, 0x00, 0x00, 0x00],
   [0x48, 0x83, 0xc4, 0x28],
   [0x41, 0x5f],
   [0x41, 0x5e],
   [0x41, 0x5d],
   [0x41, 0x5c],
   [0x5d],
   [0x5b],
   [0xc3]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheRangeReturn.hex") := by decide +kernel

theorem image_length : image.length = 48 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 996

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 7) (byte 6) 256,
    signedTarget (p + 14) (byte 13) 256,
    signedTarget (p + 21) (byte 20) 256,
    signedTarget (p + 28) (byte 27) 256]

structure Linked (kernel : List Nat) (entry ret : Nat) : Prop where
  bytes : (kernel.drop (start entry)).take 48 = image
  targets : destinations entry = List.replicate 4 ret
  retEntry : start entry + 33 = ret

theorem destination_fixture :
    destinations 0x30f78 = List.replicate 4 0x3137d := by decide +kernel

structure Operands where
  notWB : Nat
  flagsError : Nat
  ledgerError : Nat
  overflow : Nat
  inputError : Nat
  locals : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands := ⟨dword 1, dword 8, dword 15, dword 22, dword 29, byte 36⟩
def specOperands : Operands := ⟨9, 8, 10, 5, 1, 40⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

/-- The five MOV EAX,imm32 entries zero-extend the error code.
The common return entry preserves the incoming RAX, including
the zero produced by the preceding success path. -/
def code (o : Operands) (offset rax : Nat) : Option Nat :=
  if offset = 0 then some o.notWB
  else if offset = 7 then some o.flagsError
  else if offset = 14 then some o.ledgerError
  else if offset = 21 then some o.overflow
  else if offset = 28 then some o.inputError
  else if offset = 33 then some rax
  else none

theorem error_codes (rax : Nat) :
    code specOperands 0 rax = some 9 ∧
    code specOperands 7 rax = some 8 ∧
    code specOperands 14 rax = some 10 ∧
    code specOperands 21 rax = some 5 ∧
    code specOperands 28 rax = some 1 ∧
    code specOperands 33 rax = some rax :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- Reuse the six-POP/RET semantics whose original local slot is eight
bytes. ADD RSP,40 gives the same saved-word addresses after shifting
the abstract restore input by 32. Mapped, aligned, nonwrapping stack
addresses and architectural POP/RET behavior remain premises. -/
def restore (o : Operands) (m : ByteMemory) (rsp : Nat) : ReturnState :=
  restoreWords (wordView m) (rsp + o.locals - 8)

structure Result where
  rax : Nat
  returned : ReturnState
  mem : ByteMemory

def run (o : Operands) (offset rax rsp : Nat) (m : ByteMemory) : Option Result :=
  (code o offset rax).map (fun value => ⟨value, restore o m rsp, m⟩)

def linkedRun (kernel : List Nat) (entry ret offset rax rsp : Nat)
    (m : ByteMemory) : Option Result :=
  if (kernel.drop (start entry)).take 48 = image ∧
    destinations entry = List.replicate 4 ret ∧ start entry + 33 = ret then
    run decodedOperands offset rax rsp m
  else none

theorem linked_refines {kernel : List Nat} {entry ret : Nat}
    (linked : Linked kernel entry ret) (offset rax rsp : Nat) (m : ByteMemory) :
    linkedRun kernel entry ret offset rax rsp m = run specOperands offset rax rsp m := by
  have h : (kernel.drop (start entry)).take 48 = image ∧
      destinations entry = List.replicate 4 ret ∧ start entry + 33 = ret :=
    ⟨linked.bytes, linked.targets, linked.retEntry⟩
  rw [linkedRun, ite_eq_left h, operands_match]

theorem restore_saved (before middle : ByteMemory) (sp : Nat)
    (regs : SavedRegisters) (room : 88 ≤ sp) (align : sp % 8 = 0)
    (width : SavedWidth regs)
    (preserved : PreservesFrame
      (wordView (saveBytes before sp regs)) (wordView middle) sp) :
    restore specOperands middle (sp - 88) =
      ⟨sp + 8, readLE before sp 8, regs⟩ := by
  have view : PreservesFrame (saveWords (wordView before) sp regs) (wordView middle) sp := by
    intro a low high aligned
    rw [preserved a low high aligned]
    exact saveBytes_view before sp regs (by omega) align width a aligned
  have eq := restore_preserved (saveWords (wordView before) sp regs) (wordView middle)
    sp (by omega) align view
  rw [restore_savedWords (wordView before) sp regs (by omega)] at eq
  have stack : sp - 88 + 40 - 8 = sp - 56 := by omega
  change restoreWords (wordView middle) (sp - 88 + 40 - 8) = _
  rw [stack]
  exact eq

/-- Any certified dispatcher entry composes with preserved incoming
saved words. The epilogue itself performs no memory stores. The
preservation premise is not a proof of the entire intervening callee. -/
theorem linked_restores {kernel : List Nat} {entry ret : Nat}
    (linked : Linked kernel entry ret) (offset rax value : Nat)
    (before middle : ByteMemory) (sp : Nat) (regs : SavedRegisters)
    (room : 88 ≤ sp) (align : sp % 8 = 0) (width : SavedWidth regs)
    (preserved : PreservesFrame
      (wordView (saveBytes before sp regs)) (wordView middle) sp)
    (selected : code specOperands offset rax = some value) :
    linkedRun kernel entry ret offset rax (sp - 88) middle =
      some ⟨value, ⟨sp + 8, readLE before sp 8, regs⟩, middle⟩ := by
  rw [linked_refines linked, run, selected]
  change some (Result.mk value (restore specOperands middle (sp - 88)) middle) = _
  rw [restore_saved before middle sp regs room align width preserved]

theorem no_stores (o : Operands) (offset rax rsp : Nat) (m : ByteMemory)
    (out : Result) (h : run o offset rax rsp m = some out) : out.mem = m := by
  unfold run at h
  cases hc : code o offset rax with
  | none => simp [hc] at h
  | some value =>
    have eq : ⟨value, restore o m rsp, m⟩ = out := by simpa only [hc, Option.map_some, Option.some.injEq] using h
    rw [← eq]

end ProjectAssembly.BootCacheRangeReturn
