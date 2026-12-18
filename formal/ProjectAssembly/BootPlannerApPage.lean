import ProjectAssembly.BootPlannerRawMapPage

namespace ProjectAssembly.BootPlannerApPage

open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [[0xc7, 0x05, 0x00, 0x2b, 0x23, 0x00, 0x10, 0x00, 0x00, 0x00],
   [0x4c, 0x8b, 0x23],
   [0x49, 0xf7, 0x44, 0x24, 0x10, 0x04, 0x00, 0x00, 0x00],
   [0x0f, 0x84, 0xa3, 0x00, 0x00, 0x00],
   [0x49, 0x8b, 0xb4, 0x24, 0xa0, 0x00, 0x00, 0x00],
   [0x49, 0x8b, 0x94, 0x24, 0xa8, 0x00, 0x00, 0x00],
   [0x48, 0x81, 0xfa, 0x00, 0x10, 0x00, 0x00],
   [0x0f, 0x85, 0xeb, 0x02, 0x00, 0x00],
   [0x48, 0x81, 0xfe, 0x00, 0x10, 0x00, 0x00],
   [0x0f, 0x82, 0xde, 0x02, 0x00, 0x00],
   [0x48, 0x81, 0xfe, 0x00, 0xf0, 0x0f, 0x00],
   [0x0f, 0x87, 0xd1, 0x02, 0x00, 0x00],
   [0x48, 0xf7, 0xc6, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0xc4, 0x02, 0x00, 0x00],
   [0x48, 0x8b, 0x7b, 0x08],
   [0xb9, 0x02, 0x00, 0x00, 0x00],
   [0xe8, 0x55, 0xed, 0xff, 0xff],
   [0x48, 0x85, 0xc0],
   [0x0f, 0x84, 0xad, 0x02, 0x00, 0x00],
   [0x48, 0x8b, 0x7b, 0x10],
   [0x49, 0x8b, 0xb4, 0x24, 0xa0, 0x00, 0x00, 0x00],
   [0xba, 0x00, 0x10, 0x00, 0x00],
   [0xe8, 0xd4, 0xee, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xa4, 0x02, 0x00, 0x00],
   [0x48, 0x89, 0xdf],
   [0x49, 0x8b, 0xb4, 0x24, 0xa0, 0x00, 0x00, 0x00],
   [0xba, 0x00, 0x10, 0x00, 0x00],
   [0xb9, 0x01, 0x00, 0x00, 0x00],
   [0x41, 0xb8, 0x41, 0x54, 0x44, 0x4c],
   [0xe8, 0xd4, 0xee, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x49, 0x02, 0x00, 0x00],
   [0xeb, 0x1e],
   [0x49, 0x83, 0xbc, 0x24, 0xa0, 0x00, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x56, 0x02, 0x00, 0x00],
   [0x49, 0x83, 0xbc, 0x24, 0xa8, 0x00, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x47, 0x02, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerApPage.hex") := by decide +kernel

theorem image_length : image.length = 221 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x92a

def byte (offset : Nat) : Nat := (image[offset]?).getD 0
def dword (offset : Nat) : Nat :=
  byte offset + 256 * byte (offset + 1) + 65536 * byte (offset + 2) +
    16777216 * byte (offset + 3)

def relative (planner pos width next : Nat) : Nat :=
  let d := if width = 1 then byte pos else dword pos
  let modulus := if width = 1 then 256 else 2^32
  let pc := start planner + next
  if d < modulus / 2 then pc + d else pc - (modulus - d)

def targets (planner : Nat) : List Nat :=
  [relative planner 2 4 10,
   relative planner 24 4 28,
   relative planner 53 4 57,
   relative planner 66 4 70,
   relative planner 79 4 83,
   relative planner 92 4 96,
   relative planner 106 4 110,
   relative planner 115 4 119,
   relative planner 137 4 141,
   relative planner 145 4 149,
   relative planner 177 4 181,
   relative planner 185 4 189,
   relative planner 190 1 191,
   relative planner 202 4 206,
   relative planner 217 4 221]

structure Layout where
  stageAddress : Nat
  absentAddress : Nat
  doneAddress : Nat
  descriptorReject : Nat
  descriptorFind : Nat
  cacheCheck : Nat
  cacheReject : Nat
  emitRange : Nat
  helperReject : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.stageAddress, l.absentAddress, l.descriptorReject, l.descriptorReject,
   l.descriptorReject, l.descriptorReject, l.descriptorFind, l.descriptorReject,
   l.cacheCheck, l.cacheReject, l.emitRange, l.helperReject, l.doneAddress,
   l.descriptorReject, l.descriptorReject]

theorem target_fixture :
    targets 0x3e38c = [0x2717c0, 0x3ed75, 0x3efda, 0x3efda, 0x3efda, 0x3efda, 0x3da79, 0x3efda, 0x3dc17, 0x3efef, 0x3dc3f, 0x3efbc, 0x3ed93, 0x3efda, 0x3efda] := by
  decide +kernel

structure Linked (kernel : List Nat) (planner : Nat) (layout : Layout) : Prop where
  bytes : (kernel.drop (start planner)).take 221 = image
  destinations : targets planner = expectedTargets layout

structure Operands where
  stage : Nat
  flagMask : Nat
  requiredSize : Nat
  minBase : Nat
  maxBase : Nat
  alignmentMask : Nat
  memoryType : Nat
  cacheSize : Nat
  emitSize : Nat
  flags : Nat
  owner : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 6, dword 18, dword 47, dword 60, dword 73, dword 86, dword 101, dword 132, dword 161, dword 166, dword 172⟩

def specOperands : Operands := ⟨16, 4, 4096, 4096, 0xff000, 4095, 2, 4096, 4096, 1, 0x4c445441⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Inputs where
  context : Nat
  memoryMap : Nat
  cacheInfo : Nat
  flags : Fin word64Modulus
  page : Fin word64Modulus
  size : Fin word64Modulus

def fromPrior (i : BootPlannerEntry.Inputs) (flags page size : Fin word64Modulus) : Inputs :=
  ⟨i.contextPtr, i.context.memoryMapInfo, i.context.cachePolicyInfo, flags, page, size⟩

def present (o : Operands) (i : Inputs) : Prop :=
  (i.flags.val &&& o.flagMask) ≠ 0

def validPage (o : Operands) (i : Inputs) : Prop :=
  i.size.val = o.requiredSize ∧ o.minBase ≤ i.page.val ∧
  i.page.val ≤ o.maxBase ∧ (i.page.val &&& o.alignmentMask) = 0

def absentFields (i : Inputs) : Prop := i.page.val = 0 ∧ i.size.val = 0

abbrev Callbacks := BootPlannerBootInfoPage.Callbacks

def findArgs (o : Operands) (i : Inputs) : BootPlannerBootInfoPage.FindArgs :=
  ⟨i.memoryMap, i.page.val, i.size.val, o.memoryType⟩
def cacheArgs (o : Operands) (i : Inputs) : BootPlannerBootInfoPage.CacheArgs :=
  ⟨i.cacheInfo, i.page.val, o.cacheSize⟩
def emitArgs (o : Operands) (i : Inputs) : BootPlannerBootInfoPage.EmitArgs :=
  ⟨i.context, i.page.val, o.emitSize, o.flags, o.owner⟩

inductive Outcome (S : Type) where
  | absent (state : S)
  | invalid (state : S)
  | descriptorMissing (state : S)
  | cacheRejected (status : Nat) (state : S)
  | emitRejected (status : Nat) (state : S)
  | continued (state : S)

/-- The optional page uses the same stable context and BootInfo
snapshot across callbacks. Physical memory and callee behavior remain premises. -/
def runCallbacks {S : Type} (o : Operands) (i : Inputs)
    (cb : Callbacks S) (s : S) : Outcome S :=
  let f := cb.find s (findArgs o i)
  if f.1.val = 0 then .descriptorMissing f.2 else
  let c := cb.requireWB f.2 (cacheArgs o i)
  if c.1.val ≠ 0 then .cacheRejected c.1.val c.2 else
  let e := cb.emit c.2 (emitArgs o i)
  if e.1.val ≠ 0 then .emitRejected e.1.val e.2 else .continued e.2

def execute {S : Type} (o : Operands) (i : Inputs)
    (cb : Callbacks S) (s : S) : Outcome S :=
  if (i.flags.val &&& o.flagMask) = 0 then
    if i.page.val = 0 ∧ i.size.val = 0 then .absent s else .invalid s
  else if i.size.val = o.requiredSize ∧ o.minBase ≤ i.page.val ∧
    i.page.val ≤ o.maxBase ∧ (i.page.val &&& o.alignmentMask) = 0 then
    runCallbacks o i cb s
  else .invalid s

def linkedRun {S : Type} (kernel : List Nat) (planner : Nat) (i : Inputs)
    (cb : Callbacks S) (s : S) : Option (Nat × Outcome S) :=
  if (kernel.drop (start planner)).take 221 = image then
    some (decodedOperands.stage, execute decodedOperands i cb s)
  else none

theorem linked_refines {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S) :
    linkedRun kernel planner i cb s = some (16, execute specOperands i cb s) := by
  simp [linkedRun, linked.bytes, operands_match, specOperands]

theorem linked_absent {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (flag : (i.flags.val &&& specOperands.flagMask) = 0)
    (fields : absentFields i) :
    linkedRun kernel planner i cb s = some (16, .absent s) := by
  rw [linked_refines linked i cb s]
  unfold absentFields at fields
  simp [execute, flag, fields]

theorem linked_invalid_absent {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (flag : (i.flags.val &&& specOperands.flagMask) = 0)
    (fields : ¬ absentFields i) :
    linkedRun kernel planner i cb s = some (16, .invalid s) := by
  rw [linked_refines linked i cb s]
  unfold absentFields at fields
  simp [execute, flag, fields]

theorem linked_invalid_present {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (flag : present specOperands i) (bad : ¬ validPage specOperands i) :
    linkedRun kernel planner i cb s = some (16, .invalid s) := by
  rw [linked_refines linked i cb s]
  unfold present at flag
  unfold validPage at bad
  simp [execute, flag, bad]

theorem linked_present {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (flag : present specOperands i) (valid : validPage specOperands i) :
    linkedRun kernel planner i cb s = some (16, runCallbacks specOperands i cb s) := by
  rw [linked_refines linked i cb s]
  unfold present at flag
  unfold validPage at valid
  simp [execute, flag, valid]

theorem pageBounds (i : Inputs) (valid : validPage specOperands i) :
    4096 ≤ i.page.val ∧ i.page.val + 4096 ≤ 0x100000 ∧
    i.size.val = 4096 ∧ (i.page.val &&& 4095) = 0 := by
  change i.size.val = 4096 ∧ 4096 ≤ i.page.val ∧ i.page.val ≤ 0xff000 ∧
    (i.page.val &&& 4095) = 0 at valid
  have upper := valid.2.2.1
  exact ⟨valid.2.1, by omega, valid.1, valid.2.2.2⟩

theorem callback_missing {S : Type} (i : Inputs) (cb : Callbacks S) (s : S)
    (missing : (cb.find s (findArgs specOperands i)).1.val = 0) :
    runCallbacks specOperands i cb s =
      .descriptorMissing (cb.find s (findArgs specOperands i)).2 := by
  simp [runCallbacks, missing]

def afterFind {S : Type} (i : Inputs) (cb : Callbacks S) (s : S) : S :=
  (cb.find s (findArgs specOperands i)).2
def afterCache {S : Type} (i : Inputs) (cb : Callbacks S) (s : S) : S :=
  (cb.requireWB (afterFind i cb s) (cacheArgs specOperands i)).2

theorem callback_cache_reject {S : Type} (i : Inputs) (cb : Callbacks S) (s : S)
    (found : (cb.find s (findArgs specOperands i)).1.val ≠ 0)
    (bad : (cb.requireWB (afterFind i cb s) (cacheArgs specOperands i)).1.val ≠ 0) :
    runCallbacks specOperands i cb s =
      .cacheRejected (cb.requireWB (afterFind i cb s) (cacheArgs specOperands i)).1.val
        (afterCache i cb s) := by
  unfold afterCache afterFind at *
  simp [runCallbacks, found, bad]

theorem callback_emit_reject {S : Type} (i : Inputs) (cb : Callbacks S) (s : S)
    (found : (cb.find s (findArgs specOperands i)).1.val ≠ 0)
    (clear : (cb.requireWB (afterFind i cb s) (cacheArgs specOperands i)).1.val = 0)
    (bad : (cb.emit (afterCache i cb s) (emitArgs specOperands i)).1.val ≠ 0) :
    runCallbacks specOperands i cb s =
      .emitRejected (cb.emit (afterCache i cb s) (emitArgs specOperands i)).1.val
        (cb.emit (afterCache i cb s) (emitArgs specOperands i)).2 := by
  unfold afterCache afterFind at *
  simp [runCallbacks, found, clear, bad]

theorem callback_accepts {S : Type} (i : Inputs) (cb : Callbacks S) (s : S)
    (found : (cb.find s (findArgs specOperands i)).1.val ≠ 0)
    (clear : (cb.requireWB (afterFind i cb s) (cacheArgs specOperands i)).1.val = 0)
    (emitted : (cb.emit (afterCache i cb s) (emitArgs specOperands i)).1.val = 0) :
    runCallbacks specOperands i cb s =
      .continued (cb.emit (afterCache i cb s) (emitArgs specOperands i)).2 := by
  unfold afterCache afterFind at *
  simp [runCallbacks, found, clear, emitted]

end ProjectAssembly.BootPlannerApPage
