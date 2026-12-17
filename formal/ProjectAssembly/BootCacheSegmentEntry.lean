import ProjectAssembly.BootCacheUcPatReturn

namespace ProjectAssembly.BootCacheSegmentEntry

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x53],
   [0x41, 0x54],
   [0x41, 0x55],
   [0x41, 0x56],
   [0x41, 0x57],
   [0x48, 0x83, 0xec, 0x10],
   [0x49, 0x89, 0xfc],
   [0x49, 0x89, 0xf5],
   [0x49, 0x89, 0xd6],
   [0x48, 0xc7, 0x04, 0x24, 0xff, 0xff, 0xff, 0xff],
   [0xc7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00],
   [0x41, 0x8b, 0x44, 0x24, 0x30],
   [0x25, 0xff, 0x00, 0x00, 0x00],
   [0x41, 0x89, 0xc7],
   [0x41, 0xf7, 0x04, 0x24, 0x04, 0x00, 0x00, 0x00],
   [0x0f, 0x84, 0xfa, 0x00, 0x00, 0x00],
   [0x49, 0x81, 0xfd, 0x00, 0x00, 0x10, 0x00],
   [0x0f, 0x83, 0xed, 0x00, 0x00, 0x00],
   [0x49, 0x81, 0xfd, 0x00, 0x00, 0x08, 0x00],
   [0x73, 0x21]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheSegmentEntry.hex") := by decide +kernel

theorem image_length : image.length = 87 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def destinations (entry : Nat) : List Nat :=
  [signedTarget (entry + 65) (dword 61) (2^32),
    signedTarget (entry + 78) (dword 74) (2^32),
    signedTarget (entry + 87) (byte 86) 256]

structure Layout where
  variableEntry : Nat
  fixed512 : Nat
  fixed64 : Nat

def expectedTargets (l : Layout) : List Nat := [l.variableEntry, l.variableEntry, l.fixed512]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop entry).take 87 = image
  targetsMatch : destinations entry = expectedTargets l
  fallthrough : entry + 87 = l.fixed64

theorem destination_fixture :
    destinations 0x3083e = expectedTargets ⟨0x30979, 0x308b6, 0x30895⟩ := by decide +kernel

structure Operands where
  localSize : Nat
  nextImm : Nat
  countOffset : Nat
  countImm : Nat
  defaultOffset : Nat
  typeMask : Nat
  fixedMask : Nat
  fixedLimit : Nat
  firstLimit : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨byte 12, dword 26, byte 33, dword 34, byte 42, dword 44, dword 55, dword 68, dword 81⟩

def specOperands : Operands := ⟨16, 0xffffffff, 8, 0, 48, 255, 4, 1048576, 524288⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Inputs where
  context : Nat
  address : Nat
  nextPointer : Nat
  rsp : Nat
  regs : SavedRegisters

structure Frame where
  rsp : Nat
  rax : Nat
  regs : SavedRegisters
  mem : ByteMemory

/-- This helper pushes five registers (not RBP). Each write uses the
incoming register value. The 16-byte reservation itself is unwritten. -/
def saveFive (m : ByteMemory) (sp : Nat) (r : SavedRegisters) : ByteMemory :=
  writeLE (writeLE (writeLE (writeLE (writeLE m (sp - 8) 8 r.rbx)
    (sp - 16) 8 r.r12) (sp - 24) 8 r.r13) (sp - 32) 8 r.r14)
    (sp - 40) 8 r.r15

def stack (o : Operands) (i : Inputs) : Nat := i.rsp - 40 - o.localSize

def signExtend32 (n : Nat) : Nat := if n < 2^31 then n else n + (2^64 - 2^32)

def locals (o : Operands) (m : ByteMemory) (i : Inputs) : ByteMemory :=
  writeLE (writeLE (saveFive m i.rsp i.regs) (stack o i) 8 (signExtend32 o.nextImm))
    (stack o i + o.countOffset) 4 o.countImm

def defaultType (o : Operands) (i : Inputs) (m : ByteMemory) : Nat :=
  readLE m (i.context + o.defaultOffset) 4 &&& o.typeMask

def flags (i : Inputs) (m : ByteMemory) : Nat := readLE m i.context 4

def frame (o : Operands) (m : ByteMemory) (i : Inputs) : Frame :=
  let mem := locals o m i
  let ty := defaultType o i mem
  ⟨stack o i, ty, ⟨i.regs.rbx, i.regs.rbp, i.context, i.address, i.nextPointer, ty⟩, mem⟩

/-- Routing reads the actual post-stack-store snapshot. The three
unsigned branches are selected by fixed enable and address bounds. -/
def route (o : Operands) (l : Layout) (i : Inputs) (m : ByteMemory) : Nat :=
  if (flags i m &&& o.fixedMask) = 0 then l.variableEntry
  else if o.fixedLimit ≤ i.address then l.variableEntry
  else if o.firstLimit ≤ i.address then l.fixed512
  else l.fixed64

def run (o : Operands) (l : Layout) (m : ByteMemory) (i : Inputs) : Nat × Frame :=
  let f := frame o m i
  (route o l i f.mem, f)

theorem route_disabled (l : Layout) (i : Inputs) (m : ByteMemory)
    (off : (flags i m &&& 4) = 0) :
    route specOperands l i m = l.variableEntry := by
  have h : (flags i m &&& specOperands.fixedMask) = 0 := off
  simp only [route, ite_eq_left h]

theorem route_above (l : Layout) (i : Inputs) (m : ByteMemory)
    (above : 1048576 ≤ i.address) :
    route specOperands l i m = l.variableEntry := by
  have h : specOperands.fixedLimit ≤ i.address := above
  by_cases off : (flags i m &&& specOperands.fixedMask) = 0
  · simp only [route, ite_eq_left off]
  · simp only [route, ite_eq_right off, ite_eq_left h]

theorem route_fixed512 (l : Layout) (i : Inputs) (m : ByteMemory)
    (on : (flags i m &&& 4) ≠ 0) (lo : 524288 ≤ i.address)
    (hi : i.address < 1048576) :
    route specOperands l i m = l.fixed512 := by
  have h : (flags i m &&& specOperands.fixedMask) ≠ 0 := on
  have a : specOperands.firstLimit ≤ i.address := lo
  have b : ¬ specOperands.fixedLimit ≤ i.address := Nat.not_le.mpr hi
  simp only [route, ite_eq_right h, ite_eq_right b, ite_eq_left a]

theorem route_fixed64 (l : Layout) (i : Inputs) (m : ByteMemory)
    (on : (flags i m &&& 4) ≠ 0) (hi : i.address < 524288) :
    route specOperands l i m = l.fixed64 := by
  have h : (flags i m &&& specOperands.fixedMask) ≠ 0 := on
  have a : ¬ specOperands.firstLimit ≤ i.address := Nat.not_le.mpr hi
  have b : ¬ specOperands.fixedLimit ≤ i.address := by
    change ¬ 1048576 ≤ i.address
    omega
  simp only [route, ite_eq_right h, ite_eq_right b, ite_eq_right a]

theorem stack_geometry (i : Inputs) (room : 56 ≤ i.rsp) (abi : i.rsp % 16 = 8) :
    stack specOperands i = i.rsp - 56 ∧ stack specOperands i % 16 = 0 := by
  change i.rsp - 40 - 16 = i.rsp - 56 ∧ (i.rsp - 40 - 16) % 16 = 0
  omega

theorem next_initial (m : ByteMemory) (i : Inputs) :
    readLE (locals specOperands m i) (stack specOperands i) 8 = 2^64 - 1 := by
  let sp := stack specOperands i
  let first := writeLE (saveFive m i.rsp i.regs) sp 8 (2^64 - 1)
  have same : readLE (locals specOperands m i) sp 8 = readLE first sp 8 := by
    apply readLE_congr
    intro a lo hi
    change writeLE first (sp + 8) 4 0 a = first a
    exact writeLE_outside _ _ _ _ _ (by omega)
  rw [same]
  exact readLE_writeLE _ _ _ _ (by decide)

theorem count_initial (m : ByteMemory) (i : Inputs) :
    readLE (locals specOperands m i) (stack specOperands i + 8) 4 = 0 := by
  change readLE (writeLE (writeLE (saveFive m i.rsp i.regs) (stack specOperands i) 8
    (2^64 - 1)) (stack specOperands i + 8) 4 0) (stack specOperands i + 8) 4 = 0
  exact readLE_writeLE _ _ _ _ (by decide)

theorem saveFive_outside (m : ByteMemory) (sp : Nat) (r : SavedRegisters) (a : Nat)
    (room : 40 ≤ sp) (outside : a < sp - 40 ∨ sp ≤ a) :
    saveFive m sp r a = m a := by
  unfold saveFive
  rw [writeLE_outside _ (sp - 40) 8 r.r15 a (by omega),
    writeLE_outside _ (sp - 32) 8 r.r14 a (by omega),
    writeLE_outside _ (sp - 24) 8 r.r13 a (by omega),
    writeLE_outside _ (sp - 16) 8 r.r12 a (by omega),
    writeLE_outside _ (sp - 8) 8 r.rbx a (by omega)]

theorem locals_preserve_saved (m : ByteMemory) (i : Inputs) (a : Nat)
    (room : 56 ≤ i.rsp) (above : i.rsp - 40 ≤ a) :
    locals specOperands m i a = saveFive m i.rsp i.regs a := by
  change writeLE (writeLE (saveFive m i.rsp i.regs) (i.rsp - 40 - 16) 8
    (2^64 - 1)) (i.rsp - 40 - 16 + 8) 4 0 a = _
  rw [writeLE_outside _ _ _ _ _ (by omega), writeLE_outside _ _ _ _ _ (by omega)]

theorem frame_outside (m : ByteMemory) (i : Inputs) (a : Nat)
    (room : 56 ≤ i.rsp) (outside : a < i.rsp - 56 ∨ i.rsp ≤ a) :
    locals specOperands m i a = m a := by
  change writeLE (writeLE (saveFive m i.rsp i.regs) (i.rsp - 40 - 16) 8
    (2^64 - 1)) (i.rsp - 40 - 16 + 8) 4 0 a = _
  rw [writeLE_outside _ _ _ _ _ (by omega), writeLE_outside _ _ _ _ _ (by omega)]
  exact saveFive_outside m i.rsp i.regs a (by omega) (by omega)

theorem return_word (m : ByteMemory) (i : Inputs) (room : 56 ≤ i.rsp) :
    readLE (locals specOperands m i) i.rsp 8 = readLE m i.rsp 8 := by
  apply readLE_congr
  intro a lo hi
  exact frame_outside m i a room (by omega)

theorem context_preserved (m : ByteMemory) (i : Inputs) (room : 56 ≤ i.rsp)
    (separate : i.context + 152 ≤ i.rsp - 56 ∨ i.rsp ≤ i.context) (a : Nat)
    (lo : i.context ≤ a) (hi : a < i.context + 152) :
    locals specOperands m i a = m a :=
  frame_outside m i a room (by omega)

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (m : ByteMemory) (i : Inputs) : Option (Nat × Frame) :=
  if (kernel.drop entry).take 87 = image ∧
    destinations entry = expectedTargets l ∧ entry + 87 = l.fixed64 then
    some (run decodedOperands l m i)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (m : ByteMemory) (i : Inputs) :
    linkedRun kernel entry l m i = some (run specOperands l m i) := by
  have h : (kernel.drop entry).take 87 = image ∧
      destinations entry = expectedTargets l ∧ entry + 87 = l.fixed64 :=
    ⟨linked.bytes, linked.targetsMatch, linked.fallthrough⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCacheSegmentEntry
