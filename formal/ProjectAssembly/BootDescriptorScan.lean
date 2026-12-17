import ProjectAssembly.BootDescriptorPreflight

namespace ProjectAssembly.BootDescriptorScan

open ProjectAssembly.Ext4
open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeByteStack

def listing : List (List Nat) :=
  [[0x41, 0x39, 0xcb],
   [0x0f, 0x83, 0x87, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xd8],
   [0x48, 0x6b, 0xc0, 0x20],
   [0x4c, 0x01, 0xd0],
   [0xf7, 0x40, 0x04, 0x01, 0x00, 0x00, 0x00],
   [0x74, 0x6c],
   [0x48, 0x8b, 0x50, 0x08],
   [0x48, 0x8b, 0x70, 0x10],
   [0x48, 0x85, 0xf6],
   [0x74, 0x5f],
   [0x49, 0x89, 0xd0],
   [0x49, 0x01, 0xf0],
   [0x72, 0x57],
   [0x4d, 0x39, 0xc4],
   [0x73, 0x52],
   [0x49, 0x39, 0xd7],
   [0x76, 0x4d],
   [0xff, 0x05, 0x40, 0x3c, 0x23, 0x00],
   [0x44, 0x8b, 0x08],
   [0x44, 0x89, 0x0d, 0x3a, 0x3c, 0x23, 0x00],
   [0x48, 0x89, 0x15, 0x3b, 0x3c, 0x23, 0x00],
   [0x48, 0x89, 0x35, 0x3c, 0x3c, 0x23, 0x00],
   [0x44, 0x8b, 0x48, 0x04],
   [0x44, 0x89, 0x0d, 0x25, 0x3c, 0x23, 0x00],
   [0x44, 0x39, 0x30],
   [0x75, 0x1f],
   [0x48, 0xf7, 0xc2, 0xff, 0x0f, 0x00, 0x00],
   [0x75, 0x16],
   [0x49, 0x39, 0xd4],
   [0x72, 0x11],
   [0x4d, 0x39, 0xc7],
   [0x77, 0x0c],
   [0x4c, 0x89, 0xd8],
   [0x48, 0x6b, 0xc0, 0x20],
   [0x4c, 0x01, 0xd0],
   [0xeb, 0x0a],
   [0x41, 0xff, 0xc3],
   [0xe9, 0x70, 0xff, 0xff, 0xff],
   [0x31, 0xc0],
   [0x48, 0x83, 0xc4, 0x08],
   [0x41, 0x5f],
   [0x41, 0x5e],
   [0x41, 0x5d],
   [0x41, 0x5c],
   [0x5d],
   [0x5b],
   [0xc3],
   [0x31, 0xc0],
   [0xc3]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootDescriptorScan.hex") := by decide +kernel

theorem image_length : image.length = 164 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def relative (entry p width next : Nat) : Nat :=
  let v := if width = 1 then byte p else dword p
  let modulus := if width = 1 then 256 else 2^32
  let pc := entry + 250 + next
  if v < modulus / 2 then pc + v else pc - (modulus - v)

def destinations (entry : Nat) : List Nat :=
  [relative entry 5 4 9,
   relative entry 27 1 28,
   relative entry 40 1 41,
   relative entry 48 1 49,
   relative entry 53 1 54,
   relative entry 58 1 59,
   relative entry 61 4 65,
   relative entry 71 4 75,
   relative entry 78 4 82,
   relative entry 85 4 89,
   relative entry 96 4 100,
   relative entry 104 1 105,
   relative entry 113 1 114,
   relative entry 118 1 119,
   relative entry 123 1 124,
   relative entry 135 1 136,
   relative entry 140 4 144]

structure Layout where
  preflight : BootDescriptorPreflight.Layout
  nextEntry : Nat
  returnEntry : Nat
  loopEntry : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.preflight.framedReject] ++ List.replicate 5 l.nextEntry ++
  [l.preflight.overlapCount, l.preflight.lastType, l.preflight.lastBase,
   l.preflight.lastLength, l.preflight.lastFlags] ++
  List.replicate 4 l.nextEntry ++ [l.returnEntry, l.loopEntry]

theorem target_fixture :
    destinations 0x3da79 = [0x3dc03, 0x3dbfb, 0x3dbfb, 0x3dbfb, 0x3dbfb, 0x3dbfb, 0x2717f4, 0x2717f8, 0x271800, 0x271808, 0x2717fc, 0x3dbfb, 0x3dbfb, 0x3dbfb, 0x3dbfb, 0x3dc05, 0x3db73] := by
  decide +kernel

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (entry + 250)).take 164 = image
  targets : destinations entry = expectedTargets l

structure Operands where
  stride : Nat
  flagsOffset : Nat
  validMask : Nat
  baseOffset : Nat
  lengthOffset : Nat
  diagnosticFlagsOffset : Nat
  alignmentMask : Nat
  returnStride : Nat
  localSize : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨byte 15, byte 21, dword 22, byte 31, byte 35, byte 92, dword 108, byte 130, byte 149⟩
def specOperands : Operands := ⟨32, 4, 1, 8, 16, 4, 4095, 32, 8⟩
theorem operands_match : decodedOperands = specOperands := by decide +kernel

abbrev Inputs := BootDescriptorPreflight.Inputs

structure Descriptor where
  memoryType : Fin (2^32)
  flags : Fin (2^32)
  base : Fin word64Modulus
  length : Fin word64Modulus

def descriptorEnd (d : Descriptor) : Nat := d.base.val + d.length.val

def entryAddress (o : Operands) (i : Inputs) (index : Nat) : Nat :=
  i.array.val + index * o.stride

/-- Stable mapped descriptor reads are a premise of the loop model. -/
def RecordBytes (o : Operands) (i : Inputs) (m : ByteMemory)
    (index : Nat) (d : Descriptor) : Prop :=
  let a := entryAddress o i index
  readLE m a 4 = d.memoryType.val ∧
  readLE m (a + o.flagsOffset) 4 = d.flags.val ∧
  readLE m (a + o.baseOffset) 8 = d.base.val ∧
  readLE m (a + o.lengthOffset) 8 = d.length.val

def overlaps (o : Operands) (i : Inputs) (d : Descriptor) : Prop :=
  (d.flags.val &&& o.validMask) ≠ 0 ∧ d.length.val ≠ 0 ∧
  descriptorEnd d < word64Modulus ∧ i.base.val < descriptorEnd d ∧
  d.base.val < BootDescriptorPreflight.requestEnd i

instance (o : Operands) (i : Inputs) (d : Descriptor) : Decidable (overlaps o i d) := by
  unfold overlaps
  infer_instance

def qualifies (o : Operands) (i : Inputs) (d : Descriptor) : Prop :=
  d.memoryType.val = i.requiredType.val ∧
  (d.base.val &&& o.alignmentMask) = 0 ∧ d.base.val ≤ i.base.val ∧
  BootDescriptorPreflight.requestEnd i ≤ descriptorEnd d

instance (o : Operands) (i : Inputs) (d : Descriptor) : Decidable (qualifies o i d) := by
  unfold qualifies
  infer_instance

/-- Ordered diagnostic writes, including the low four bytes of the
incremented DWORD count read from the current memory snapshot. -/
def recordOverlap (l : BootDescriptorPreflight.Layout) (m : ByteMemory)
    (d : Descriptor) : ByteMemory :=
  let a := writeLE m l.overlapCount 4 (readLE m l.overlapCount 4 + 1)
  let b := writeLE a l.lastType 4 d.memoryType.val
  let c := writeLE b l.lastBase 8 d.base.val
  let e := writeLE c l.lastLength 8 d.length.val
  writeLE e l.lastFlags 4 d.flags.val

theorem record_outside (l : BootDescriptorPreflight.Layout) (m : ByteMemory)
    (d : Descriptor) (a : Nat) (outside : BootDescriptorPreflight.OutsideDiagnostics l a) :
    recordOverlap l m d a = m a := by
  obtain ⟨_,_,_,h1,h2,h3,h4,h5⟩ := outside
  unfold recordOverlap
  rw [writeLE_outside _ _ _ _ _ h5, writeLE_outside _ _ _ _ _ h4,
    writeLE_outside _ _ _ _ _ h3, writeLE_outside _ _ _ _ _ h2,
    writeLE_outside _ _ _ _ _ h1]

structure ScanResult where
  index : Option Nat
  mem : ByteMemory

/-- The loop enumerates a stable snapshot of exactly storedCount records.
Overlapping entries update diagnostics even if they fail qualification. -/
def scan (o : Operands) (l : BootDescriptorPreflight.Layout) (i : Inputs) :
    List Descriptor → Nat → ByteMemory → ScanResult
  | [], _, m => ⟨none, m⟩
  | d :: ds, index, m =>
    if overlaps o i d then
      let out := recordOverlap l m d
      if qualifies o i d then ⟨some index, out⟩
      else scan o l i ds (index + 1) out
    else scan o l i ds (index + 1) m

def firstMatch (o : Operands) (i : Inputs) : List Descriptor → Nat → Option Nat
  | [], _ => none
  | d :: ds, index =>
    if overlaps o i d ∧ qualifies o i d then some index
    else firstMatch o i ds (index + 1)

theorem scan_first (o : Operands) (l : BootDescriptorPreflight.Layout) (i : Inputs)
    (ds : List Descriptor) (index : Nat) (m : ByteMemory) :
    (scan o l i ds index m).index = firstMatch o i ds index := by
  induction ds generalizing index m with
  | nil => rfl
  | cons d ds ih =>
    by_cases ov : overlaps o i d
    · by_cases hit : qualifies o i d
      · simp only [scan, ite_eq_left ov, ite_eq_left hit, firstMatch, ite_eq_left (And.intro ov hit)]
      · have bad : ¬ (overlaps o i d ∧ qualifies o i d) := fun h => hit h.2
        simp only [scan, ite_eq_left ov, ite_eq_right hit, firstMatch, ite_eq_right bad]
        exact ih (index + 1) (recordOverlap l m d)
    · have bad : ¬ (overlaps o i d ∧ qualifies o i d) := fun h => ov h.1
      simp only [scan, ite_eq_right ov, firstMatch, ite_eq_right bad]
      exact ih (index + 1) m

theorem first_bounds (o : Operands) (i : Inputs) (ds : List Descriptor)
    (index found : Nat) (h : firstMatch o i ds index = some found) :
    index ≤ found ∧ found < index + ds.length := by
  induction ds generalizing index with
  | nil => simp [firstMatch] at h
  | cons d ds ih =>
    by_cases hit : overlaps o i d ∧ qualifies o i d
    · simp only [firstMatch, ite_eq_left hit, Option.some.injEq] at h
      simp only [List.length_cons]
      omega
    · have tail : firstMatch o i ds (index + 1) = some found := by
        simpa only [firstMatch, ite_eq_right hit] using h
      have bounds := ih (index + 1) tail
      simp only [List.length_cons]
      omega

theorem scan_hit (o : Operands) (l : BootDescriptorPreflight.Layout) (i : Inputs)
    (d : Descriptor) (ds : List Descriptor) (index : Nat) (m : ByteMemory)
    (ov : overlaps o i d) (hit : qualifies o i d) :
    scan o l i (d :: ds) index m = ⟨some index, recordOverlap l m d⟩ := by
  simp only [scan, ite_eq_left ov, ite_eq_left hit]

theorem scan_overlap_miss (o : Operands) (l : BootDescriptorPreflight.Layout) (i : Inputs)
    (d : Descriptor) (ds : List Descriptor) (index : Nat) (m : ByteMemory)
    (ov : overlaps o i d) (miss : ¬ qualifies o i d) :
    scan o l i (d :: ds) index m =
      scan o l i ds (index + 1) (recordOverlap l m d) := by
  simp only [scan, ite_eq_left ov, ite_eq_right miss]

theorem scan_skip (o : Operands) (l : BootDescriptorPreflight.Layout) (i : Inputs)
    (d : Descriptor) (ds : List Descriptor) (index : Nat) (m : ByteMemory)
    (miss : ¬ overlaps o i d) :
    scan o l i (d :: ds) index m = scan o l i ds (index + 1) m := by
  simp only [scan, ite_eq_right miss]

theorem scan_outside (o : Operands) (l : BootDescriptorPreflight.Layout) (i : Inputs)
    (ds : List Descriptor) (index : Nat) (m : ByteMemory) (a : Nat)
    (outside : BootDescriptorPreflight.OutsideDiagnostics l a) :
    (scan o l i ds index m).mem a = m a := by
  induction ds generalizing index m with
  | nil => rfl
  | cons d ds ih =>
    by_cases ov : overlaps o i d
    · by_cases hit : qualifies o i d
      · rw [scan_hit o l i d ds index m ov hit]
        exact record_outside l m d a outside
      · rw [scan_overlap_miss o l i d ds index m ov hit, ih]
        exact record_outside l m d a outside
    · rw [scan_skip o l i d ds index m ov]
      exact ih (index + 1) m

theorem scan_preserves_frame (o : Operands) (l : BootDescriptorPreflight.Layout)
    (i : Inputs) (ds : List Descriptor) (m : ByteMemory) (sp : Nat)
    (separate : ∀ a, sp - 48 ≤ a → a < sp + 8 →
      BootDescriptorPreflight.OutsideDiagnostics l a) :
    PreservesFrame (wordView m) (wordView (scan o l i ds 0 m).mem) sp := by
  intro a low high _aligned
  change readLE (scan o l i ds 0 m).mem a 8 = readLE m a 8
  apply readLE_congr
  intro b lo hi
  exact scan_outside o l i ds 0 m b (separate b (by omega) (by omega))

structure Result where
  rax : Nat
  returned : ReturnState
  mem : ByteMemory

def finish (o : Operands) (i : Inputs) (rsp : Nat) (s : ScanResult) : Result :=
  ⟨(s.index.map (fun j => i.array.val + j * o.returnStride)).getD 0,
    restoreWords (wordView s.mem) (rsp + o.localSize - 8), s.mem⟩

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (i : Inputs)
    (ds : List Descriptor) (m : ByteMemory) (rsp : Nat) : Option Result :=
  if (kernel.drop (entry + 250)).take 164 = image ∧ ds.length = i.stored.val then
    some (finish decodedOperands i rsp (scan decodedOperands l.preflight i ds 0 m))
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (i : Inputs) (ds : List Descriptor)
    (m : ByteMemory) (rsp : Nat) (count : ds.length = i.stored.val) :
    linkedRun kernel entry l i ds m rsp =
      some (finish specOperands i rsp (scan specOperands l.preflight i ds 0 m)) := by
  simp [linkedRun, linked.bytes, count, operands_match]

theorem selected_pointer (i : Inputs) (l : BootDescriptorPreflight.Layout)
    (ds : List Descriptor) (m : ByteMemory) (rsp found : Nat)
    (hit : firstMatch specOperands i ds 0 = some found) :
    (finish specOperands i rsp (scan specOperands l i ds 0 m)).rax =
      i.array.val + found * 32 := by
  have h := scan_first specOperands l i ds 0 m
  rw [hit] at h
  change ((scan specOperands l i ds 0 m).index.map
    (fun j => i.array.val + j * 32)).getD 0 = _
  rw [h] <;> rfl

theorem no_match_pointer (i : Inputs) (l : BootDescriptorPreflight.Layout)
    (ds : List Descriptor) (m : ByteMemory) (rsp : Nat)
    (miss : firstMatch specOperands i ds 0 = none) :
    (finish specOperands i rsp (scan specOperands l i ds 0 m)).rax = 0 := by
  have h := scan_first specOperands l i ds 0 m
  rw [miss] at h
  change ((scan specOperands l i ds 0 m).index.map
    (fun j => i.array.val + j * 32)).getD 0 = 0
  rw [h] <;> rfl

theorem selected_record_bounds (i : Inputs) (ds : List Descriptor) (found : Nat)
    (hit : firstMatch specOperands i ds 0 = some found)
    (count : ds.length = i.stored.val)
    (valid : BootDescriptorPreflight.metadataValid BootDescriptorPreflight.specOperands i)
    (noWrap : i.array.val + 32 * i.stored.val < word64Modulus) :
    i.array.val + 32 * found + 32 ≤ i.array.val + 32 * i.stored.val ∧
    i.array.val + 32 * found + 32 < word64Modulus ∧ found + 1 < 2^32 := by
  have bounds := first_bounds specOperands i ds 0 found hit
  exact BootDescriptorPreflight.scan_bounds i valid noWrap found (by omega)

/-- Compose preflight diagnostic initialization and scan preservation
with the existing six-POP/RET byte-memory model. Physical mappings,
snapshot correspondence and nonwrapping addresses remain premises. -/
theorem restore_after_scan (i : Inputs) (l : BootDescriptorPreflight.Layout)
    (ds : List Descriptor) (before : ByteMemory) (sp : Nat) (regs : SavedRegisters)
    (room : 56 ≤ sp) (align : sp % 8 = 0) (width : SavedWidth regs)
    (separate : ∀ a, sp - 48 ≤ a → a < sp + 8 →
      BootDescriptorPreflight.OutsideDiagnostics l a) :
    (finish specOperands i (sp - 56) (scan specOperands l i ds 0
      (BootDescriptorPreflight.initDiagnostics l i (saveBytes before sp regs)))).returned =
      ⟨sp + 8, readLE before sp 8, regs⟩ := by
  let saved := saveBytes before sp regs
  let initial := BootDescriptorPreflight.initDiagnostics l i saved
  let final := (scan specOperands l i ds 0 initial).mem
  have initFrame := BootDescriptorPreflight.initialize_preserves_frame l i saved sp separate
  have scanFrame := scan_preserves_frame specOperands l i ds initial sp separate
  have view : PreservesFrame (saveWords (wordView before) sp regs) (wordView final) sp := by
    intro a low high aligned
    change wordView final a = saveWords (wordView before) sp regs a
    calc
      wordView final a = wordView initial a := scanFrame a low high aligned
      _ = wordView saved a := initFrame a low high aligned
      _ = saveWords (wordView before) sp regs a :=
        saveBytes_view before sp regs room align width a aligned
  have restored := restore_preserved (saveWords (wordView before) sp regs) (wordView final)
    sp room align view
  rw [restore_savedWords (wordView before) sp regs room] at restored
  change restoreWords (wordView final) (sp - 56 + 8 - 8) = _
  have stack : sp - 56 + 8 - 8 = sp - 56 := by omega
  rw [stack]
  exact restored

end ProjectAssembly.BootDescriptorScan
