import ProjectAssembly.BootPlannerSectionCalls

namespace ProjectAssembly.BootPlannerBootInfoPage

open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [[0xc7, 0x05, 0x36, 0x2c, 0x23, 0x00, 0x05, 0x00, 0x00, 0x00],
   [0x4c, 0x8b, 0x23],
   [0x49, 0xf7, 0xc4, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0x40, 0x04, 0x00, 0x00],
   [0x4c, 0x89, 0xe6],
   [0xba, 0x00, 0x10, 0x00, 0x00],
   [0x48, 0x8b, 0x7b, 0x08],
   [0xb9, 0x02, 0x00, 0x00, 0x00],
   [0xe8, 0xc9, 0xee, 0xff, 0xff],
   [0x48, 0x85, 0xc0],
   [0x0f, 0x84, 0x21, 0x04, 0x00, 0x00],
   [0x48, 0x8b, 0x7b, 0x10],
   [0x4c, 0x89, 0xe6],
   [0xba, 0x00, 0x10, 0x00, 0x00],
   [0xe8, 0x4d, 0xf0, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x1d, 0x04, 0x00, 0x00],
   [0x48, 0x89, 0xdf],
   [0x4c, 0x89, 0xe6],
   [0xba, 0x00, 0x10, 0x00, 0x00],
   [0xb9, 0x04, 0x00, 0x00, 0x00],
   [0x41, 0xb8, 0x41, 0x54, 0x44, 0x4c],
   [0xe8, 0x52, 0xf0, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xc7, 0x03, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerBootInfoPage.hex") := by decide +kernel

theorem image_length : image.length = 117 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x7f4

def byte (offset : Nat) : Nat := (image[offset]?).getD 0
def dword (offset : Nat) : Nat :=
  byte offset + 256 * byte (offset + 1) + 65536 * byte (offset + 2) +
    16777216 * byte (offset + 3)

def relative (planner displacement next : Nat) : Nat :=
  let d := dword displacement
  let pc := start planner + next
  if d < 2^31 then pc + d else pc - (2^32 - d)

def targets (planner : Nat) : List Nat :=
  [relative planner 2 10,
   relative planner 0x16 0x1a,
   relative planner 0x2c 0x30,
   relative planner 0x35 0x39,
   relative planner 0x46 0x4a,
   relative planner 0x4e 0x52,
   relative planner 0x69 0x6d,
   relative planner 0x71 0x75]

structure Layout where
  stageAddress : Nat
  descriptorReject : Nat
  descriptorFind : Nat
  cacheCheck : Nat
  cacheReject : Nat
  emitRange : Nat
  helperReject : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.stageAddress, l.descriptorReject, l.descriptorFind, l.descriptorReject,
   l.cacheCheck, l.cacheReject, l.emitRange, l.helperReject]

theorem target_fixture :
    targets 0x3e38c =
      [0x2717c0, 0x3efda, 0x3da79, 0x3efda, 0x3dc17, 0x3efef,
       0x3dc3f, 0x3efbc] := by decide +kernel

structure Linked (kernel : List Nat) (planner : Nat) (layout : Layout) : Prop where
  bytes : (kernel.drop (start planner)).take 117 = image
  destinations : targets planner = expectedTargets layout

structure Operands where
  stage : Nat
  alignmentMask : Nat
  findLength : Nat
  findType : Nat
  cacheLength : Nat
  emitLength : Nat
  flags : Nat
  owner : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 6, dword 0x10, dword 0x1e, dword 0x27, dword 0x41,
   dword 0x59, dword 0x5e, dword 0x64⟩

def specOperands : Operands := ⟨5, 4095, 4096, 2, 4096, 4096, 4, 0x4c445441⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Inputs where
  context : Nat
  bootInfo : Nat
  memoryMap : Nat
  cacheInfo : Nat

def fromPrior (i : BootPlannerEntry.Inputs) : Inputs :=
  ⟨i.contextPtr, i.context.bootInfo, i.context.memoryMapInfo, i.context.cachePolicyInfo⟩

structure FindArgs where
  memoryMap : Nat
  page : Nat
  length : Nat
  memoryType : Nat

structure CacheArgs where
  cacheInfo : Nat
  page : Nat
  length : Nat

structure EmitArgs where
  context : Nat
  page : Nat
  length : Nat
  flags : Nat
  owner : Nat

def findArgs (o : Operands) (i : Inputs) : FindArgs :=
  ⟨i.memoryMap, i.bootInfo, o.findLength, o.findType⟩
def cacheArgs (o : Operands) (i : Inputs) : CacheArgs :=
  ⟨i.cacheInfo, i.bootInfo, o.cacheLength⟩
def emitArgs (o : Operands) (i : Inputs) : EmitArgs :=
  ⟨i.context, i.bootInfo, o.emitLength, o.flags, o.owner⟩

/-- The caller passes a one-page loader-data request and then R/NX
publication operands. The source pointers are those supplied by the
previously validated context, not fresh unconstrained callback pointers. -/
theorem prior_arguments (i : BootPlannerEntry.Inputs) :
    findArgs decodedOperands (fromPrior i) =
      ⟨i.context.memoryMapInfo, i.context.bootInfo, 4096, 2⟩ ∧
    cacheArgs decodedOperands (fromPrior i) =
      ⟨i.context.cachePolicyInfo, i.context.bootInfo, 4096⟩ ∧
    emitArgs decodedOperands (fromPrior i) =
      ⟨i.contextPtr, i.context.bootInfo, 4096, 4, 0x4c445441⟩ := by
  rw [operands_match]
  exact ⟨rfl, rfl, rfl⟩

structure Callbacks (S : Type) where
  find : S → FindArgs → Fin word64Modulus × S
  requireWB : S → CacheArgs → Fin (2^32) × S
  emit : S → EmitArgs → Fin (2^32) × S

inductive Outcome (S : Type) where
  | unaligned (state : S)
  | descriptorMissing (state : S)
  | cacheRejected (status : Nat) (state : S)
  | emitRejected (status : Nat) (state : S)
  | continued (state : S)

/-- Models the three CALLs and TEST/Jcc guards in order. R12 must
preserve the BootInfo pointer across the two earlier callbacks, and
the callback state includes any externally visible effects. Physical
registers, the actual stage store and callback refinement are premises. -/
def execute {S : Type} (o : Operands) (i : Inputs)
    (cb : Callbacks S) (s : S) : Outcome S :=
  if (i.bootInfo &&& o.alignmentMask) ≠ 0 then .unaligned s else
  let f := cb.find s (findArgs o i)
  if f.1.val = 0 then .descriptorMissing f.2 else
  let c := cb.requireWB f.2 (cacheArgs o i)
  if c.1.val ≠ 0 then .cacheRejected c.1.val c.2 else
  let e := cb.emit c.2 (emitArgs o i)
  if e.1.val ≠ 0 then .emitRejected e.1.val e.2 else .continued e.2

def linkedRun {S : Type} (kernel : List Nat) (planner : Nat) (i : Inputs)
    (cb : Callbacks S) (s : S) : Option (Nat × Outcome S) :=
  if (kernel.drop (start planner)).take 117 = image then
    some (decodedOperands.stage, execute decodedOperands i cb s)
  else none

theorem linked_refines {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs)
    (cb : Callbacks S) (s : S) :
    linkedRun kernel planner i cb s = some (5, execute specOperands i cb s) := by
  simp [linkedRun, linked.bytes, operands_match, specOperands]

theorem linked_unaligned {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (bad : (i.bootInfo &&& specOperands.alignmentMask) ≠ 0) :
    linkedRun kernel planner i cb s = some (5, .unaligned s) := by
  rw [linked_refines linked i cb s]
  simp [execute, bad]

theorem linked_missing {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (aligned : (i.bootInfo &&& specOperands.alignmentMask) = 0)
    (missing : (cb.find s (findArgs specOperands i)).1.val = 0) :
    linkedRun kernel planner i cb s =
      some (5, .descriptorMissing (cb.find s (findArgs specOperands i)).2) := by
  rw [linked_refines linked i cb s]
  simp [execute, aligned, missing]

theorem linked_cache_reject {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (aligned : (i.bootInfo &&& specOperands.alignmentMask) = 0)
    (found : (cb.find s (findArgs specOperands i)).1.val ≠ 0)
    (bad : (cb.requireWB (cb.find s (findArgs specOperands i)).2
      (cacheArgs specOperands i)).1.val ≠ 0) :
    linkedRun kernel planner i cb s =
      some (5, .cacheRejected
        (cb.requireWB (cb.find s (findArgs specOperands i)).2 (cacheArgs specOperands i)).1.val
        (cb.requireWB (cb.find s (findArgs specOperands i)).2 (cacheArgs specOperands i)).2) := by
  rw [linked_refines linked i cb s]
  simp [execute, aligned, found, bad]

def afterCache {S : Type} (i : Inputs) (cb : Callbacks S) (s : S) : S :=
  (cb.requireWB (cb.find s (findArgs specOperands i)).2 (cacheArgs specOperands i)).2

theorem linked_emit_reject {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (aligned : (i.bootInfo &&& specOperands.alignmentMask) = 0)
    (found : (cb.find s (findArgs specOperands i)).1.val ≠ 0)
    (cacheClear : (cb.requireWB (cb.find s (findArgs specOperands i)).2
      (cacheArgs specOperands i)).1.val = 0)
    (bad : (cb.emit (afterCache i cb s) (emitArgs specOperands i)).1.val ≠ 0) :
    linkedRun kernel planner i cb s =
      some (5, .emitRejected (cb.emit (afterCache i cb s) (emitArgs specOperands i)).1.val
        (cb.emit (afterCache i cb s) (emitArgs specOperands i)).2) := by
  rw [linked_refines linked i cb s]
  unfold afterCache at bad ⊢
  simp [execute, aligned, found, cacheClear, bad]

theorem linked_accepts {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (aligned : (i.bootInfo &&& specOperands.alignmentMask) = 0)
    (found : (cb.find s (findArgs specOperands i)).1.val ≠ 0)
    (cacheClear : (cb.requireWB (cb.find s (findArgs specOperands i)).2
      (cacheArgs specOperands i)).1.val = 0)
    (emitted : (cb.emit (afterCache i cb s) (emitArgs specOperands i)).1.val = 0) :
    linkedRun kernel planner i cb s =
      some (5, .continued (cb.emit (afterCache i cb s) (emitArgs specOperands i)).2) := by
  rw [linked_refines linked i cb s]
  unfold afterCache at emitted ⊢
  simp [execute, aligned, found, cacheClear, emitted]

end ProjectAssembly.BootPlannerBootInfoPage
