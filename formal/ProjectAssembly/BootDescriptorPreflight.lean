import ProjectAssembly.BootPlannerReturn

namespace ProjectAssembly.BootDescriptorPreflight

open ProjectAssembly.Ext4
open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack

def listing : List (List Nat) :=
  [[0x48, 0x85, 0xff],
   [0x0f, 0x84, 0x92, 0x01, 0x00, 0x00],
   [0x48, 0xf7, 0xc7, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x85, 0x01, 0x00, 0x00],
   [0x48, 0xf7, 0xc6, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0x78, 0x01, 0x00, 0x00],
   [0x48, 0x85, 0xd2],
   [0x0f, 0x84, 0x6f, 0x01, 0x00, 0x00],
   [0x53],
   [0x55],
   [0x41, 0x54],
   [0x41, 0x55],
   [0x41, 0x56],
   [0x41, 0x57],
   [0x48, 0x83, 0xec, 0x08],
   [0x48, 0x89, 0xfb],
   [0x49, 0x89, 0xf4],
   [0x49, 0x89, 0xd5],
   [0x41, 0x89, 0xce],
   [0x4c, 0x89, 0x25, 0x1a, 0x3d, 0x23, 0x00],
   [0x4c, 0x89, 0x2d, 0x1b, 0x3d, 0x23, 0x00],
   [0x44, 0x89, 0x35, 0x1c, 0x3d, 0x23, 0x00],
   [0xc7, 0x05, 0x16, 0x3d, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0xc7, 0x05, 0x10, 0x3d, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0x48, 0xc7, 0x05, 0x0d, 0x3d, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0x48, 0xc7, 0x05, 0x0a, 0x3d, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0xc7, 0x05, 0xf4, 0x3c, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0x49, 0x89, 0xf7],
   [0x49, 0x01, 0xd7],
   [0x0f, 0x82, 0xef, 0x00, 0x00, 0x00],
   [0x83, 0x3b, 0x00],
   [0x0f, 0x84, 0xe6, 0x00, 0x00, 0x00],
   [0xf7, 0x03, 0x01, 0x00, 0x00, 0x00],
   [0x0f, 0x84, 0xda, 0x00, 0x00, 0x00],
   [0xf7, 0x03, 0x3e, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0xce, 0x00, 0x00, 0x00],
   [0x8b, 0x4b, 0x10],
   [0x3b, 0x4b, 0x04],
   [0x0f, 0x85, 0xc2, 0x00, 0x00, 0x00],
   [0x3b, 0x4b, 0x58],
   [0x0f, 0x87, 0xb9, 0x00, 0x00, 0x00],
   [0x81, 0xf9, 0x00, 0x02, 0x00, 0x00],
   [0x0f, 0x87, 0xad, 0x00, 0x00, 0x00],
   [0x4c, 0x8b, 0x53, 0x48],
   [0x4d, 0x85, 0xd2],
   [0x0f, 0x84, 0xa0, 0x00, 0x00, 0x00],
   [0x49, 0xf7, 0xc2, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x93, 0x00, 0x00, 0x00],
   [0x45, 0x31, 0xdb]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootDescriptorPreflight.hex") := by decide +kernel

theorem image_length : image.length = 250 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def relative (entry p next : Nat) : Nat :=
  let d := dword p
  if d < 2^31 then entry + next + d else entry + next - (2^32 - d)

def destinations (entry : Nat) : List Nat :=
  [relative entry 5 9,
   relative entry 18 22,
   relative entry 31 35,
   relative entry 40 44,
   relative entry 151 155,
   relative entry 160 164,
   relative entry 172 176,
   relative entry 184 188,
   relative entry 196 200,
   relative entry 205 209,
   relative entry 217 221,
   relative entry 230 234,
   relative entry 243 247,
   relative entry 73 77,
   relative entry 80 84,
   relative entry 87 91,
   relative entry 93 101,
   relative entry 103 111,
   relative entry 114 122,
   relative entry 125 133,
   relative entry 135 143]

structure Layout where
  earlyReject : Nat
  framedReject : Nat
  requestedBase : Nat
  requestedLength : Nat
  requestedType : Nat
  overlapCount : Nat
  lastType : Nat
  lastBase : Nat
  lastLength : Nat
  lastFlags : Nat

def expectedTargets (l : Layout) : List Nat :=
  List.replicate 4 l.earlyReject ++ List.replicate 9 l.framedReject ++
    [l.requestedBase, l.requestedLength, l.requestedType, l.overlapCount,
     l.lastType, l.lastBase, l.lastLength, l.lastFlags]

theorem destination_fixture :
    destinations 0x3da79 = [0x3dc14, 0x3dc14, 0x3dc14, 0x3dc14, 0x3dc03, 0x3dc03, 0x3dc03, 0x3dc03, 0x3dc03, 0x3dc03, 0x3dc03, 0x3dc03, 0x3dc03, 0x2717e0, 0x2717e8, 0x2717f0, 0x2717f4, 0x2717f8, 0x271800, 0x271808, 0x2717fc] := by
  decide +kernel

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop entry).take 250 = image
  destinationsMatch : destinations entry = expectedTargets l

structure Operands where
  contextMask : Nat
  baseMask : Nat
  localSize : Nat
  validMask : Nat
  badMask : Nat
  maximum : Nat
  arrayMask : Nat
  storedOffset : Nat
  countOffset : Nat
  capacityOffset : Nat
  pointerOffset : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 12, dword 25, byte 57, dword 166, dword 178, dword 211, dword 237, byte 190, byte 193, byte 202, byte 224⟩
def specOperands : Operands := ⟨7, 4095, 8, 1, 62, 512, 7, 16, 4, 88, 72⟩
theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Inputs where
  info : Fin word64Modulus
  base : Fin word64Modulus
  length : Fin word64Modulus
  requiredType : Fin (2^32)
  flags : Fin (2^32)
  stored : Fin (2^32)
  count : Fin (2^32)
  capacity : Fin (2^32)
  array : Fin word64Modulus

def earlyValid (o : Operands) (i : Inputs) : Prop :=
  i.info.val ≠ 0 ∧ (i.info.val &&& o.contextMask) = 0 ∧
    (i.base.val &&& o.baseMask) = 0 ∧ i.length.val ≠ 0

def requestEnd (i : Inputs) : Nat := i.base.val + i.length.val

def metadataValid (o : Operands) (i : Inputs) : Prop :=
  i.flags.val ≠ 0 ∧ (i.flags.val &&& o.validMask) ≠ 0 ∧
    (i.flags.val &&& o.badMask) = 0 ∧ i.stored.val = i.count.val ∧
    i.stored.val ≤ i.capacity.val ∧ i.stored.val ≤ o.maximum ∧
    i.array.val ≠ 0 ∧ (i.array.val &&& o.arrayMask) = 0

instance (o : Operands) (i : Inputs) : Decidable (earlyValid o i) := by
  unfold earlyValid
  infer_instance

instance (o : Operands) (i : Inputs) : Decidable (metadataValid o i) := by
  unfold metadataValid
  infer_instance

/-- Eight actual diagnostic stores in their instruction order. The
addresses are the linker-bound destinations, interpreted in the
flat byte snapshot. Relocation and mapping are external premises. -/
def initDiagnostics (l : Layout) (i : Inputs) (m : ByteMemory) : ByteMemory :=
  let a := writeLE m l.requestedBase 8 i.base.val
  let b := writeLE a l.requestedLength 8 i.length.val
  let c := writeLE b l.requestedType 4 i.requiredType.val
  let d := writeLE c l.overlapCount 4 0
  let e := writeLE d l.lastType 4 0
  let f := writeLE e l.lastBase 8 0
  let g := writeLE f l.lastLength 8 0
  writeLE g l.lastFlags 4 0

def OutsideDiagnostics (l : Layout) (a : Nat) : Prop :=
  (a < l.requestedBase ∨ l.requestedBase + 8 ≤ a) ∧
  (a < l.requestedLength ∨ l.requestedLength + 8 ≤ a) ∧
  (a < l.requestedType ∨ l.requestedType + 4 ≤ a) ∧
  (a < l.overlapCount ∨ l.overlapCount + 4 ≤ a) ∧
  (a < l.lastType ∨ l.lastType + 4 ≤ a) ∧
  (a < l.lastBase ∨ l.lastBase + 8 ≤ a) ∧
  (a < l.lastLength ∨ l.lastLength + 8 ≤ a) ∧
  (a < l.lastFlags ∨ l.lastFlags + 4 ≤ a)

theorem initialize_outside (l : Layout) (i : Inputs) (m : ByteMemory) (a : Nat)
    (outside : OutsideDiagnostics l a) : initDiagnostics l i m a = m a := by
  obtain ⟨h1,h2,h3,h4,h5,h6,h7,h8⟩ := outside
  unfold initDiagnostics
  rw [writeLE_outside _ _ _ _ _ h8, writeLE_outside _ _ _ _ _ h7,
    writeLE_outside _ _ _ _ _ h6, writeLE_outside _ _ _ _ _ h5,
    writeLE_outside _ _ _ _ _ h4, writeLE_outside _ _ _ _ _ h3,
    writeLE_outside _ _ _ _ _ h2, writeLE_outside _ _ _ _ _ h1]

structure Ready where
  requestedEnd : Nat
  arrayBase : Nat
  count : Nat
  index : Nat

inductive Outcome where
  | earlyReject (mem : ByteMemory)
  | framedReject (mem : ByteMemory) (rsp : Nat)
  | ready (mem : ByteMemory) (rsp : Nat) (state : Ready)

/-- Rejections before PUSH do not initDiagnostics diagnostics. All framed
paths first save six registers, reserve the decoded local slot and
initDiagnostics diagnostics before checking the requested end and metadata.
No array dereference takes place in this slice. -/
def run (o : Operands) (l : Layout) (i : Inputs) (m : ByteMemory)
    (sp : Nat) (regs : SavedRegisters) : Outcome :=
  if earlyValid o i then
    let saved := BootRangeByteStack.saveBytes m sp regs
    let out := initDiagnostics l i saved
    let rsp := sp - 48 - o.localSize
    if requestEnd i < word64Modulus ∧ metadataValid o i then
      .ready out rsp ⟨requestEnd i, i.array.val, i.stored.val, 0⟩
    else .framedReject out rsp
  else .earlyReject m

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (i : Inputs)
    (m : ByteMemory) (sp : Nat) (regs : SavedRegisters) : Option Outcome :=
  if (kernel.drop entry).take 250 = image then
    some (run decodedOperands l i m sp regs)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (i : Inputs) (m : ByteMemory)
    (sp : Nat) (regs : SavedRegisters) :
    linkedRun kernel entry l i m sp regs = some (run specOperands l i m sp regs) := by
  simp [linkedRun, linked.bytes, operands_match]

theorem early_reject {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (i : Inputs) (m : ByteMemory)
    (sp : Nat) (regs : SavedRegisters) (bad : ¬ earlyValid specOperands i) :
    linkedRun kernel entry l i m sp regs = some (.earlyReject m) := by
  rw [linked_refines linked]
  simp [run, bad]

theorem framed_reject {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (i : Inputs) (m : ByteMemory)
    (sp : Nat) (regs : SavedRegisters) (early : earlyValid specOperands i)
    (bad : ¬ (requestEnd i < word64Modulus ∧ metadataValid specOperands i)) :
    linkedRun kernel entry l i m sp regs =
      some (.framedReject (initDiagnostics l i (BootRangeByteStack.saveBytes m sp regs)) (sp - 48 - 8)) := by
  rw [linked_refines linked]
  simp only [run, ite_eq_left early, ite_eq_right bad]
  rfl

theorem accepts {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (i : Inputs) (m : ByteMemory)
    (sp : Nat) (regs : SavedRegisters) (early : earlyValid specOperands i)
    (safe : requestEnd i < word64Modulus) (valid : metadataValid specOperands i) :
    linkedRun kernel entry l i m sp regs =
      some (.ready (initDiagnostics l i (BootRangeByteStack.saveBytes m sp regs))
        (sp - 48 - 8) ⟨requestEnd i, i.array.val, i.stored.val, 0⟩) := by
  rw [linked_refines linked]
  have ready : requestEnd i < word64Modulus ∧ metadataValid specOperands i := ⟨safe, valid⟩
  simp only [run, ite_eq_left early, ite_eq_left ready]
  rfl

/-- M546 supplies the additional no-wrap premise that this helper does
not check independently. The loop may use it only for the same stable
array metadata. -/
theorem scan_bounds (i : Inputs) (_valid : metadataValid specOperands i)
    (noWrap : i.array.val + 32 * i.stored.val < word64Modulus)
    (index : Nat) (inside : index < i.stored.val) :
    i.array.val + 32 * index + 32 ≤ i.array.val + 32 * i.stored.val ∧
    i.array.val + 32 * index + 32 < word64Modulus ∧ index + 1 < 2^32 := by
  have count := i.stored.isLt
  omega

theorem initialize_preserves_frame (l : Layout) (i : Inputs) (m : ByteMemory) (sp : Nat)
    (separate : ∀ a, sp - 48 ≤ a → a < sp + 8 → OutsideDiagnostics l a) :
    PreservesFrame (wordView m) (wordView (initDiagnostics l i m)) sp := by
  intro a low high _aligned
  change readLE (initDiagnostics l i m) a 8 = readLE m a 8
  apply readLE_congr
  intro b lo hi
  exact initialize_outside l i m b (separate b (by omega) (by omega))

end ProjectAssembly.BootDescriptorPreflight
