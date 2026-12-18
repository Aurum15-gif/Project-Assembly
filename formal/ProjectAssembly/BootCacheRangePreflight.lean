import ProjectAssembly.BootCacheWrapper

namespace ProjectAssembly.BootCacheRangePreflight

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeByteStack

def listing : List (List Nat) :=
  [[0x53],
   [0x55],
   [0xbd, 0x06, 0x00, 0x00, 0x00],
   [0x41, 0x54],
   [0x41, 0x55],
   [0x41, 0x56],
   [0x41, 0x57],
   [0x48, 0x83, 0xec, 0x28],
   [0x48, 0x89, 0xfb],
   [0x49, 0x89, 0xf4],
   [0x49, 0x89, 0xd5],
   [0x48, 0x85, 0xdb],
   [0x0f, 0x84, 0xdb, 0x03, 0x00, 0x00],
   [0x48, 0xf7, 0xc3, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0xce, 0x03, 0x00, 0x00],
   [0x4d, 0x85, 0xed],
   [0x0f, 0x84, 0xc5, 0x03, 0x00, 0x00],
   [0x49, 0xf7, 0xc4, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0xb8, 0x03, 0x00, 0x00],
   [0x49, 0xf7, 0xc5, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0xab, 0x03, 0x00, 0x00],
   [0x8b, 0x03],
   [0x83, 0xe0, 0x0b],
   [0x83, 0xf8, 0x0b],
   [0x0f, 0x85, 0x88, 0x03, 0x00, 0x00],
   [0xf7, 0x03, 0xe0, 0xff, 0xff, 0xff],
   [0x0f, 0x85, 0x83, 0x03, 0x00, 0x00],
   [0x83, 0x7b, 0x14, 0x00],
   [0x0f, 0x85, 0x79, 0x03, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheRangePreflight.hex") := by decide +kernel

theorem image_length : image.length = 121 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0

def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def relative (entry p next : Nat) : Nat := entry + next + dword p

def destinations (entry : Nat) : List Nat :=
  [relative entry 33 37, relative entry 46 50, relative entry 55 59,
    relative entry 68 72, relative entry 81 85, relative entry 95 99,
    relative entry 107 111, relative entry 117 121]

theorem destination_fixture :
    destinations 0x30f78 =
      [0x31378, 0x31378, 0x31378, 0x31378, 0x31378,
        0x31363, 0x3136a, 0x3136a] := by decide +kernel

structure Layout where
  inputError : Nat
  flagsError : Nat
  ledgerError : Nat
  ready : Nat

def expectedTargets (l : Layout) : List Nat :=
  List.replicate 5 l.inputError ++ [l.flagsError, l.ledgerError, l.ledgerError]

structure Linked (kernel : List Nat) (entry common : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop entry).take 121 = image
  targetsMatch : destinations entry = expectedTargets l
  commonEntry : entry + 7 = common
  readyEntry : entry + 121 = l.ready

structure Operands where
  requiredType : Nat
  localSize : Nat
  pointerMask : Nat
  baseMask : Nat
  lengthMask : Nat
  flagsMask : Nat
  requiredFlags : Nat
  badMask : Nat
  reservedOffset : Nat
  zero : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 3, byte 18, dword 40, dword 62, dword 75, byte 89, byte 92,
    dword 101, byte 113, byte 114⟩

def specOperands : Operands := ⟨6, 40, 7, 4095, 4095, 11, 11, 0xffffffe0, 20, 0⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Inputs where
  context : Nat
  base : Nat
  length : Nat
  rsp : Nat
  rax : Nat
  regs : SavedRegisters

structure Frame where
  rsp : Nat
  rax : Nat
  regs : SavedRegisters
  mem : ByteMemory

/-- The WB entry saves the incoming RBX and RBP before setting EBP to
6, then saves R12-R15. The SUB reserves 40 unwritten bytes. The three
MOVs copy arguments into RBX, R12 and R13. The shared UC entry is not
covered. All arithmetic is interpreted under nonwrapping stack and
register-width premises. -/
def frame (o : Operands) (m : ByteMemory) (i : Inputs) : Frame :=
  ⟨i.rsp - 48 - o.localSize, i.rax,
    ⟨i.context, o.requiredType, i.base, i.length, i.regs.r14, i.regs.r15⟩,
    saveBytes m i.rsp i.regs⟩

def flags (f : Frame) (i : Inputs) : Nat := readLE f.mem i.context 4

/-- Metadata reads are from the post-PUSH snapshot. The AND zero-extends
the masked DWORD into RAX; TEST and CMP preserve RAX. -/
def metadata (o : Operands) (l : Layout) (f : Frame) (i : Inputs) : Nat × Frame :=
  let value := flags f i
  let masked := value &&& o.flagsMask
  let out := { f with rax := masked }
  if masked = o.requiredFlags then
    if (value &&& o.badMask) = 0 then
      if readLE f.mem (i.context + o.reservedOffset) 4 = o.zero then
        (l.ready, out)
      else (l.ledgerError, out)
    else (l.ledgerError, out)
  else (l.flagsError, out)

def run (o : Operands) (l : Layout) (m : ByteMemory) (i : Inputs) : Nat × Frame :=
  let f := frame o m i
  if i.context = 0 then (l.inputError, f)
  else if (i.context &&& o.pointerMask) = 0 then
    if i.length = 0 then (l.inputError, f)
    else if (i.base &&& o.baseMask) = 0 then
      if (i.length &&& o.lengthMask) = 0 then metadata o l f i
      else (l.inputError, f)
    else (l.inputError, f)
  else (l.inputError, f)

def InputValid (i : Inputs) : Prop :=
  i.context ≠ 0 ∧ (i.context &&& 7) = 0 ∧ i.length ≠ 0 ∧
    (i.base &&& 4095) = 0 ∧ (i.length &&& 4095) = 0

instance (i : Inputs) : Decidable (InputValid i) := by
  unfold InputValid
  infer_instance

theorem run_refines (l : Layout) (m : ByteMemory) (i : Inputs) :
    run specOperands l m i =
      if InputValid i then metadata specOperands l (frame specOperands m i) i
      else (l.inputError, frame specOperands m i) := by
  by_cases h0 : i.context = 0
  · simp [run, specOperands, InputValid, h0]
  · by_cases h1 : (i.context &&& 7) = 0
    · by_cases h2 : i.length = 0
      · simp [run, specOperands, InputValid, h0, h1, h2]
      · by_cases h3 : (i.base &&& 4095) = 0
        · by_cases h4 : (i.length &&& 4095) = 0
          · simp [run, specOperands, InputValid, h0, h1, h2, h3, h4]
          · simp [run, specOperands, InputValid, h0, h1, h2, h3, h4]
        · simp [run, specOperands, InputValid, h0, h1, h2, h3]
    · simp [run, specOperands, InputValid, h0, h1]

theorem invalid_input (l : Layout) (m : ByteMemory) (i : Inputs)
    (h : ¬ InputValid i) :
    run specOperands l m i = (l.inputError, frame specOperands m i) := by
  rw [run_refines, ite_eq_right h]

theorem metadata_missing_bits (l : Layout) (f : Frame) (i : Inputs)
    (bad : (flags f i &&& 11) ≠ 11) :
    metadata specOperands l f i =
      (l.flagsError, { f with rax := flags f i &&& 11 }) := by
  simp [metadata, specOperands, bad]

theorem metadata_extra_bits (l : Layout) (f : Frame) (i : Inputs)
    (bits : (flags f i &&& 11) = 11)
    (bad : (flags f i &&& 0xffffffe0) ≠ 0) :
    metadata specOperands l f i = (l.ledgerError, { f with rax := 11 }) := by
  simp [metadata, specOperands, bits, bad]

theorem metadata_reserved (l : Layout) (f : Frame) (i : Inputs)
    (bits : (flags f i &&& 11) = 11)
    (extra : (flags f i &&& 0xffffffe0) = 0)
    (bad : readLE f.mem (i.context + 20) 4 ≠ 0) :
    metadata specOperands l f i = (l.ledgerError, { f with rax := 11 }) := by
  simp [metadata, specOperands, bits, extra, bad]

theorem metadata_ready (l : Layout) (f : Frame) (i : Inputs)
    (bits : (flags f i &&& 11) = 11)
    (extra : (flags f i &&& 0xffffffe0) = 0)
    (reserved : readLE f.mem (i.context + 20) 4 = 0) :
    metadata specOperands l f i = (l.ready, { f with rax := 11 }) := by
  simp [metadata, specOperands, bits, extra, reserved]

theorem frame_geometry (m : ByteMemory) (i : Inputs)
    (room : 88 ≤ i.rsp) (abi : i.rsp % 16 = 8) :
    (frame specOperands m i).rsp = i.rsp - 88 ∧
    (frame specOperands m i).rsp % 16 = 0 ∧
    (frame specOperands m i).regs =
      ⟨i.context, 6, i.base, i.length, i.regs.r14, i.regs.r15⟩ := by
  refine ⟨?_, ?_, rfl⟩
  · change i.rsp - 48 - 40 = i.rsp - 88
    omega
  · change (i.rsp - 48 - 40) % 16 = 0
    omega

theorem saved_frame_view (m : ByteMemory) (i : Inputs)
    (room : 88 ≤ i.rsp) (align : i.rsp % 8 = 0) (width : SavedWidth i.regs)
    (a : Nat) (aAlign : a % 8 = 0) :
    wordView (frame specOperands m i).mem a =
      saveWords (wordView m) i.rsp i.regs a :=
  saveBytes_view m i.rsp i.regs (by omega) align width a aAlign

theorem frame_preserves_return (m : ByteMemory) (i : Inputs)
    (room : 88 ≤ i.rsp) :
    readLE (frame specOperands m i).mem i.rsp 8 = readLE m i.rsp 8 := by
  change readLE (saveBytes m i.rsp i.regs) i.rsp 8 = readLE m i.rsp 8
  apply readLE_congr
  intro b lo hi
  exact saveBytes_outside m i.rsp i.regs b (by omega) (by omega)

theorem frame_preserves_metadata (m : ByteMemory) (i : Inputs)
    (room : 88 ≤ i.rsp)
    (separate : i.context + 24 ≤ i.rsp - 48 ∨ i.rsp ≤ i.context) :
    flags (frame specOperands m i) i = readLE m i.context 4 ∧
    readLE (frame specOperands m i).mem (i.context + 20) 4 =
      readLE m (i.context + 20) 4 := by
  constructor
  · change readLE (saveBytes m i.rsp i.regs) i.context 4 = readLE m i.context 4
    apply readLE_congr
    intro b lo hi
    exact saveBytes_outside m i.rsp i.regs b (by omega) (by omega)
  · change readLE (saveBytes m i.rsp i.regs) (i.context + 20) 4 =
      readLE m (i.context + 20) 4
    apply readLE_congr
    intro b lo hi
    exact saveBytes_outside m i.rsp i.regs b (by omega) (by omega)

def linkedRun (kernel : List Nat) (entry common : Nat) (l : Layout)
    (m : ByteMemory) (i : Inputs) : Option (Nat × Frame) :=
  if (kernel.drop entry).take 121 = image ∧ destinations entry = expectedTargets l ∧
      entry + 7 = common ∧ entry + 121 = l.ready then
    some (run decodedOperands l m i)
  else none

theorem linked_refines {kernel : List Nat} {entry common : Nat} {l : Layout}
    (linked : Linked kernel entry common l) (m : ByteMemory) (i : Inputs) :
    linkedRun kernel entry common l m i =
      some (if InputValid i then metadata specOperands l (frame specOperands m i) i
        else (l.inputError, frame specOperands m i)) := by
  have certified : (kernel.drop entry).take 121 = image ∧
      destinations entry = expectedTargets l ∧ entry + 7 = common ∧
      entry + 121 = l.ready :=
    ⟨linked.bytes, linked.targetsMatch, linked.commonEntry, linked.readyEntry⟩
  rw [linkedRun, ite_eq_left certified, operands_match, run_refines]

end ProjectAssembly.BootCacheRangePreflight
