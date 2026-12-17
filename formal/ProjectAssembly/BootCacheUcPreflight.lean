import ProjectAssembly.BootCacheRangeReturn

namespace ProjectAssembly.BootCacheUcPreflight

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCacheRangePreflight (Inputs Frame Layout InputValid)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x53],
   [0x55],
   [0x41, 0x54],
   [0x41, 0x55],
   [0x41, 0x56],
   [0x41, 0x57],
   [0x48, 0x89, 0xfb],
   [0x49, 0x89, 0xf4],
   [0x49, 0x89, 0xd5],
   [0x48, 0x85, 0xdb],
   [0x0f, 0x84, 0xe0, 0x00, 0x00, 0x00],
   [0x48, 0xf7, 0xc3, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0xd3, 0x00, 0x00, 0x00],
   [0x4d, 0x85, 0xed],
   [0x0f, 0x84, 0xca, 0x00, 0x00, 0x00],
   [0x49, 0xf7, 0xc4, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0xbd, 0x00, 0x00, 0x00],
   [0x49, 0xf7, 0xc5, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0xb0, 0x00, 0x00, 0x00],
   [0x8b, 0x03],
   [0x83, 0xe0, 0x0b],
   [0x83, 0xf8, 0x0b],
   [0x0f, 0x85, 0xa9, 0x00, 0x00, 0x00],
   [0xf7, 0x03, 0xe0, 0xff, 0xff, 0xff],
   [0x0f, 0x85, 0xa4, 0x00, 0x00, 0x00],
   [0x83, 0x7b, 0x14, 0x00],
   [0x0f, 0x85, 0x9a, 0x00, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheUcPreflight.hex") := by decide +kernel

theorem image_length : image.length = 112 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def destinations (entry : Nat) : List Nat :=
  [signedTarget (entry + 28) (dword 24) (2^32),
    signedTarget (entry + 41) (dword 37) (2^32),
    signedTarget (entry + 50) (dword 46) (2^32),
    signedTarget (entry + 63) (dword 59) (2^32),
    signedTarget (entry + 76) (dword 72) (2^32),
    signedTarget (entry + 90) (dword 86) (2^32),
    signedTarget (entry + 102) (dword 98) (2^32),
    signedTarget (entry + 112) (dword 108) (2^32)]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop entry).take 112 = image
  targetsMatch : destinations entry = BootCacheRangePreflight.expectedTargets l
  readyEntry : entry + 112 = l.ready

theorem destination_fixture :
    destinations 0x3138c =
      BootCacheRangePreflight.expectedTargets ⟨0x31488, 0x3148f, 0x31496, 0x313fc⟩ := by
  decide +kernel

structure Operands where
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
  ⟨dword 31, dword 53, dword 66, byte 80, byte 83, dword 92, byte 104, byte 105⟩

def specOperands : Operands := ⟨7, 4095, 4095, 11, 11, 0xffffffe0, 20, 0⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

/-- The metadata instruction sequence is identical to the WB preflight.
Its requiredType and localSize parameters are unused by metadata.
Reusing the WB guard model does not reuse the distinct WB frame. -/
def guardOperands (o : Operands) : BootCacheRangePreflight.Operands :=
  ⟨6, 40, o.pointerMask, o.baseMask, o.lengthMask, o.flagsMask,
    o.requiredFlags, o.badMask, o.reservedOffset, o.zero⟩

theorem guard_operands_match :
    guardOperands specOperands = BootCacheRangePreflight.specOperands := by decide +kernel

/-- UC performs the same six pushes, but neither assigns EBP nor reserves
a local frame. The saved bytes encode the incoming register values. -/
def frame (m : ByteMemory) (i : Inputs) : Frame :=
  ⟨i.rsp - 48, i.rax,
    ⟨i.context, i.regs.rbp, i.base, i.length, i.regs.r14, i.regs.r15⟩,
    saveBytes m i.rsp i.regs⟩

def metadata (o : Operands) (l : Layout) (f : Frame) (i : Inputs) : Nat × Frame :=
  BootCacheRangePreflight.metadata (guardOperands o) l f i

def run (o : Operands) (l : Layout) (m : ByteMemory) (i : Inputs) : Nat × Frame :=
  let f := frame m i
  if i.context = 0 then (l.inputError, f)
  else if (i.context &&& o.pointerMask) = 0 then
    if i.length = 0 then (l.inputError, f)
    else if (i.base &&& o.baseMask) = 0 then
      if (i.length &&& o.lengthMask) = 0 then metadata o l f i
      else (l.inputError, f)
    else (l.inputError, f)
  else (l.inputError, f)

theorem run_refines (l : Layout) (m : ByteMemory) (i : Inputs) :
    run specOperands l m i =
      if InputValid i then metadata specOperands l (frame m i) i
      else (l.inputError, frame m i) := by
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
    run specOperands l m i = (l.inputError, frame m i) := by
  rw [run_refines, ite_eq_right h]

def flags (f : Frame) (i : Inputs) : Nat := BootCacheRangePreflight.flags f i

theorem metadata_missing_bits (l : Layout) (f : Frame) (i : Inputs)
    (bad : (flags f i &&& 11) ≠ 11) :
    metadata specOperands l f i =
      (l.flagsError, { f with rax := flags f i &&& 11 }) := by
  unfold metadata
  rw [guard_operands_match]
  exact BootCacheRangePreflight.metadata_missing_bits l f i bad

theorem metadata_extra_bits (l : Layout) (f : Frame) (i : Inputs)
    (bits : (flags f i &&& 11) = 11)
    (bad : (flags f i &&& 0xffffffe0) ≠ 0) :
    metadata specOperands l f i = (l.ledgerError, { f with rax := 11 }) := by
  unfold metadata
  rw [guard_operands_match]
  exact BootCacheRangePreflight.metadata_extra_bits l f i bits bad

theorem metadata_reserved (l : Layout) (f : Frame) (i : Inputs)
    (bits : (flags f i &&& 11) = 11)
    (extra : (flags f i &&& 0xffffffe0) = 0)
    (bad : readLE f.mem (i.context + 20) 4 ≠ 0) :
    metadata specOperands l f i = (l.ledgerError, { f with rax := 11 }) := by
  unfold metadata
  rw [guard_operands_match]
  exact BootCacheRangePreflight.metadata_reserved l f i bits extra bad

theorem metadata_ready (l : Layout) (f : Frame) (i : Inputs)
    (bits : (flags f i &&& 11) = 11)
    (extra : (flags f i &&& 0xffffffe0) = 0)
    (reserved : readLE f.mem (i.context + 20) 4 = 0) :
    metadata specOperands l f i = (l.ready, { f with rax := 11 }) := by
  unfold metadata
  rw [guard_operands_match]
  exact BootCacheRangePreflight.metadata_ready l f i bits extra reserved

theorem frame_geometry (m : ByteMemory) (i : Inputs)
    (room : 48 ≤ i.rsp) (abi : i.rsp % 16 = 8) :
    (frame m i).rsp = i.rsp - 48 ∧
    (frame m i).rsp % 16 = 8 ∧
    (frame m i).regs =
      ⟨i.context, i.regs.rbp, i.base, i.length, i.regs.r14, i.regs.r15⟩ := by
  refine ⟨rfl, ?_, rfl⟩
  change (i.rsp - 48) % 16 = 8
  omega

theorem saved_frame_view (m : ByteMemory) (i : Inputs)
    (room : 48 ≤ i.rsp) (align : i.rsp % 8 = 0) (width : SavedWidth i.regs)
    (a : Nat) (aAlign : a % 8 = 0) :
    wordView (frame m i).mem a = saveWords (wordView m) i.rsp i.regs a :=
  saveBytes_view m i.rsp i.regs room align width a aAlign

theorem frame_preserves_return (m : ByteMemory) (i : Inputs)
    (room : 48 ≤ i.rsp) :
    readLE (frame m i).mem i.rsp 8 = readLE m i.rsp 8 := by
  change readLE (saveBytes m i.rsp i.regs) i.rsp 8 = readLE m i.rsp 8
  apply readLE_congr
  intro b lo hi
  exact saveBytes_outside m i.rsp i.regs b (by omega) (by omega)

theorem frame_preserves_context (m : ByteMemory) (i : Inputs)
    (room : 48 ≤ i.rsp)
    (separate : i.context + 152 ≤ i.rsp - 48 ∨ i.rsp ≤ i.context)
    (a : Nat) (lo : i.context ≤ a) (hi : a < i.context + 152) :
    (frame m i).mem a = m a := by
  change saveBytes m i.rsp i.regs a = m a
  exact saveBytes_outside m i.rsp i.regs a room (by omega)

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (m : ByteMemory) (i : Inputs) : Option (Nat × Frame) :=
  if (kernel.drop entry).take 112 = image ∧
      destinations entry = BootCacheRangePreflight.expectedTargets l ∧ entry + 112 = l.ready then
    some (run decodedOperands l m i)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (m : ByteMemory) (i : Inputs) :
    linkedRun kernel entry l m i =
      some (if InputValid i then metadata specOperands l (frame m i) i
        else (l.inputError, frame m i)) := by
  have certified : (kernel.drop entry).take 112 = image ∧
      destinations entry = BootCacheRangePreflight.expectedTargets l ∧ entry + 112 = l.ready :=
    ⟨linked.bytes, linked.targetsMatch, linked.readyEntry⟩
  rw [linkedRun, ite_eq_left certified, operands_match, run_refines]

end ProjectAssembly.BootCacheUcPreflight
