import ProjectAssembly.BootPlannerBootInfoPage

namespace ProjectAssembly.BootPlannerRawMapPage

open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [[0xc7, 0x05, 0xc1, 0x2b, 0x23, 0x00, 0x06, 0x00, 0x00, 0x00],
   [0x4c, 0x8b, 0x23],
   [0x49, 0x8b, 0x74, 0x24, 0x18],
   [0x49, 0x8b, 0x54, 0x24, 0x20],
   [0x48, 0x85, 0xf6],
   [0x0f, 0x84, 0xc5, 0x03, 0x00, 0x00],
   [0x48, 0x85, 0xd2],
   [0x0f, 0x84, 0xbc, 0x03, 0x00, 0x00],
   [0x48, 0x89, 0xf0],
   [0x48, 0x25, 0x00, 0xf0, 0xff, 0xff],
   [0x48, 0x89, 0x44, 0x24, 0x10],
   [0x48, 0x01, 0xd6],
   [0x0f, 0x82, 0xc1, 0x03, 0x00, 0x00],
   [0x48, 0x81, 0xc6, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x82, 0xb4, 0x03, 0x00, 0x00],
   [0x48, 0x81, 0xe6, 0x00, 0xf0, 0xff, 0xff],
   [0x48, 0x8b, 0x54, 0x24, 0x10],
   [0x48, 0x89, 0xf1],
   [0x48, 0x29, 0xd1],
   [0x48, 0x89, 0x4c, 0x24, 0x18],
   [0x48, 0x8b, 0x7b, 0x08],
   [0x48, 0x89, 0xd6],
   [0x48, 0x89, 0xca],
   [0xb9, 0x02, 0x00, 0x00, 0x00],
   [0xe8, 0x0c, 0xee, 0xff, 0xff],
   [0x48, 0x85, 0xc0],
   [0x0f, 0x84, 0x64, 0x03, 0x00, 0x00],
   [0x48, 0x8b, 0x7b, 0x10],
   [0x48, 0x8b, 0x74, 0x24, 0x10],
   [0x48, 0x8b, 0x54, 0x24, 0x18],
   [0xe8, 0x8e, 0xef, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x5e, 0x03, 0x00, 0x00],
   [0x48, 0x89, 0xdf],
   [0x48, 0x8b, 0x74, 0x24, 0x10],
   [0x48, 0x8b, 0x54, 0x24, 0x18],
   [0xb9, 0x04, 0x00, 0x00, 0x00],
   [0x41, 0xb8, 0x41, 0x54, 0x44, 0x4c],
   [0xe8, 0x91, 0xef, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x06, 0x03, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerRawMapPage.hex") := by decide +kernel

theorem image_length : image.length = 193 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x869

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
   relative planner 0x1c 0x20,
   relative planner 0x25 0x29,
   relative planner 0x3c 0x40,
   relative planner 0x49 0x4d,
   relative planner 0x74 0x78,
   relative planner 0x7d 0x81,
   relative planner 0x90 0x94,
   relative planner 0x98 0x9c,
   relative planner 0xb5 0xb9,
   relative planner 0xbd 0xc1]

structure Layout where
  stageAddress : Nat
  descriptorReject : Nat
  overflowReject : Nat
  descriptorFind : Nat
  cacheCheck : Nat
  cacheReject : Nat
  emitRange : Nat
  helperReject : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.stageAddress, l.descriptorReject, l.descriptorReject, l.overflowReject,
   l.overflowReject, l.descriptorFind, l.descriptorReject,
   l.cacheCheck, l.cacheReject, l.emitRange, l.helperReject]

theorem target_fixture :
    targets 0x3e38c =
      [0x2717c0, 0x3efda, 0x3efda, 0x3eff6, 0x3eff6, 0x3da79,
       0x3efda, 0x3dc17, 0x3efef, 0x3dc3f, 0x3efbc] := by decide +kernel

structure Linked (kernel : List Nat) (planner : Nat) (layout : Layout) : Prop where
  bytes : (kernel.drop (start planner)).take 193 = image
  destinations : targets planner = expectedTargets layout

structure Operands where
  stage : Nat
  firstMask : Nat
  roundAdd : Nat
  limitMask : Nat
  memoryType : Nat
  flags : Nat
  owner : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 6, dword 0x2e, dword 0x43, dword 0x50,
   dword 0x6f, dword 0xaa, dword 0xb0⟩

def specOperands : Operands :=
  ⟨6, 0xfffff000, 4095, 0xfffff000, 2, 4, 0x4c445441⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Inputs where
  context : Nat
  memoryMap : Nat
  cacheInfo : Nat
  rawStart : Nat
  rawSize : Nat

def fromPrior (i : BootPlannerRawMap.Inputs) : Inputs :=
  ⟨i.preflight.entry.contextPtr, i.preflight.entry.context.memoryMapInfo,
   i.preflight.entry.context.cachePolicyInfo,
   i.bootInfo.memoryMapPointer, i.bootInfo.memoryMapSize⟩

def base (i : Inputs) : Nat := BootSection.pageFloor i.rawStart
def rawEnd (i : Inputs) : Nat := i.rawStart + i.rawSize
def limit (i : Inputs) : Nat := BootSection.pageFloor (rawEnd i + 4095)
def length (i : Inputs) : Nat := limit i - base i

inductive Prepared where
  | missing
  | rawCarry (savedBase : Nat)
  | roundCarry (savedBase : Nat)
  | ready (savedBase savedLength : Nat)
  deriving DecidableEq, Repr

/-- Decode the sign-extended AND masks as the supported page-floor
operation. The first saved local is written before either ADD carry
guard, while the length local is only written after both clear. -/
def prepare (o : Operands) (i : Inputs) : Option Prepared :=
  if o.firstMask ≠ 0xfffff000 ∨ o.limitMask ≠ 0xfffff000 then none
  else if i.rawStart = 0 ∨ i.rawSize = 0 then some .missing
  else if word64Modulus ≤ rawEnd i then some (.rawCarry (base i))
  else if word64Modulus ≤ rawEnd i + o.roundAdd then some (.roundCarry (base i))
  else some (.ready (base i) (BootSection.pageFloor (rawEnd i + o.roundAdd) - base i))

theorem prepare_missing (i : Inputs) (missing : i.rawStart = 0 ∨ i.rawSize = 0) :
    prepare specOperands i = some .missing := by
  simp [prepare, specOperands, missing]

theorem prepare_rawCarry (i : Inputs) (pointer : i.rawStart ≠ 0)
    (size : i.rawSize ≠ 0) (carry : word64Modulus ≤ rawEnd i) :
    prepare specOperands i = some (.rawCarry (base i)) := by
  simp [prepare, specOperands, pointer, size, carry]

theorem prepare_roundCarry (i : Inputs) (pointer : i.rawStart ≠ 0)
    (size : i.rawSize ≠ 0) (rawSafe : rawEnd i < word64Modulus)
    (carry : word64Modulus ≤ rawEnd i + 4095) :
    prepare specOperands i = some (.roundCarry (base i)) := by
  have noRawCarry : ¬ word64Modulus ≤ rawEnd i := Nat.not_le.mpr rawSafe
  simp [prepare, specOperands, pointer, size, noRawCarry, carry]

theorem prepare_accepts (i : Inputs) (pointer : i.rawStart ≠ 0)
    (size : i.rawSize ≠ 0) (roundSafe : rawEnd i + 4095 < word64Modulus) :
    prepare specOperands i = some (.ready (base i) (length i)) := by
  have noRawCarry : ¬ word64Modulus ≤ rawEnd i := by omega
  have noRoundCarry : ¬ word64Modulus ≤ rawEnd i + 4095 := Nat.not_le.mpr roundSafe
  simp [prepare, specOperands, pointer, size, noRawCarry, noRoundCarry, length, limit]

/-- M544 proves nonzero raw bounds and no first ADD carry, assuming
the earlier BootInfo snapshot is still the one read here. The new
rounding ADD needs its own guard and is not inferred from M544. -/
theorem prior_prepare (i : BootPlannerRawMap.Inputs) (valid : BootPlannerRawMap.Valid i)
    (roundSafe : i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize + 4095 <
      word64Modulus) :
    prepare specOperands (fromPrior i) =
      some (.ready (base (fromPrior i)) (length (fromPrior i))) :=
  prepare_accepts (fromPrior i) valid.mapPointerNonzero valid.mapSizeNonzero roundSafe

theorem extent_geometry (i : Inputs) (size : i.rawSize ≠ 0)
    (roundSafe : rawEnd i + 4095 < word64Modulus) :
    base i ≤ i.rawStart ∧ rawEnd i ≤ limit i ∧
    0 < length i ∧ base i + length i = limit i ∧
    base i % 4096 = 0 ∧ limit i % 4096 = 0 ∧
    length i % 4096 = 0 ∧ limit i < word64Modulus := by
  have low : base i ≤ i.rawStart := BootSection.floor_le _
  have high : rawEnd i ≤ limit i := BootSection.ceil_ge _
  have upper : limit i ≤ rawEnd i + 4095 := BootSection.floor_le _
  have firstAligned : base i % 4096 = 0 := BootSection.floor_aligned _
  have endAligned : limit i % 4096 = 0 := BootSection.floor_aligned _
  have ordered : base i < limit i := by
    unfold rawEnd at high
    omega
  have positive : 0 < length i := by unfold length; omega
  have exactEnd : base i + length i = limit i := by unfold length; omega
  have lenAligned : length i % 4096 = 0 := by omega
  exact ⟨low, high, positive, exactEnd, firstAligned, endAligned, lenAligned, by omega⟩

abbrev Callbacks := BootPlannerBootInfoPage.Callbacks
abbrev FindArgs := BootPlannerBootInfoPage.FindArgs
abbrev CacheArgs := BootPlannerBootInfoPage.CacheArgs
abbrev EmitArgs := BootPlannerBootInfoPage.EmitArgs

def findArgs (o : Operands) (i : Inputs) (lo span : Nat) : FindArgs :=
  ⟨i.memoryMap, lo, span, o.memoryType⟩
def cacheArgs (i : Inputs) (lo span : Nat) : CacheArgs :=
  ⟨i.cacheInfo, lo, span⟩
def emitArgs (o : Operands) (i : Inputs) (lo span : Nat) : EmitArgs :=
  ⟨i.context, lo, span, o.flags, o.owner⟩

inductive Outcome (S : Type) where
  | missing (state : S)
  | rawCarry (savedBase : Nat) (state : S)
  | roundCarry (savedBase : Nat) (state : S)
  | descriptorMissing (savedBase savedLength : Nat) (state : S)
  | cacheRejected (savedBase savedLength status : Nat) (state : S)
  | emitRejected (savedBase savedLength status : Nat) (state : S)
  | continued (savedBase savedLength : Nat) (state : S)

/-- The two scratch locals are reused for each callback; their physical
stack bytes and callee preservation are explicit refinement premises. -/
def runCallbacks {S : Type} (o : Operands) (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (s : S) : Outcome S :=
  let f := cb.find s (findArgs o i lo span)
  if f.1.val = 0 then .descriptorMissing lo span f.2 else
  let c := cb.requireWB f.2 (cacheArgs i lo span)
  if c.1.val ≠ 0 then .cacheRejected lo span c.1.val c.2 else
  let e := cb.emit c.2 (emitArgs o i lo span)
  if e.1.val ≠ 0 then .emitRejected lo span e.1.val e.2 else .continued lo span e.2

def execute {S : Type} (o : Operands) (i : Inputs) (cb : Callbacks S) (s : S) :
    Option (Outcome S) :=
  match prepare o i with
  | none => none
  | some .missing => some (.missing s)
  | some (.rawCarry lo) => some (.rawCarry lo s)
  | some (.roundCarry lo) => some (.roundCarry lo s)
  | some (.ready lo span) => some (runCallbacks o i lo span cb s)

def linkedRun {S : Type} (kernel : List Nat) (planner : Nat) (i : Inputs)
    (cb : Callbacks S) (s : S) : Option (Nat × Outcome S) :=
  if (kernel.drop (start planner)).take 193 = image then
    (execute decodedOperands i cb s).map (fun result => (decodedOperands.stage, result))
  else none

theorem linked_refines {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S) :
    linkedRun kernel planner i cb s =
      (execute specOperands i cb s).map (fun result => (6, result)) := by
  rw [linkedRun, ite_eq_left linked.bytes, operands_match]
  rfl

theorem linked_missing {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (missing : i.rawStart = 0 ∨ i.rawSize = 0) :
    linkedRun kernel planner i cb s = some (6, .missing s) := by
  rw [linked_refines linked i cb s]
  simp [execute, prepare_missing i missing]

theorem linked_rawCarry {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (pointer : i.rawStart ≠ 0) (size : i.rawSize ≠ 0)
    (carry : word64Modulus ≤ rawEnd i) :
    linkedRun kernel planner i cb s = some (6, .rawCarry (base i) s) := by
  rw [linked_refines linked i cb s]
  simp [execute, prepare_rawCarry i pointer size carry]

theorem linked_roundCarry {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (pointer : i.rawStart ≠ 0) (size : i.rawSize ≠ 0)
    (rawSafe : rawEnd i < word64Modulus) (carry : word64Modulus ≤ rawEnd i + 4095) :
    linkedRun kernel planner i cb s = some (6, .roundCarry (base i) s) := by
  rw [linked_refines linked i cb s]
  simp [execute, prepare_roundCarry i pointer size rawSafe carry]

theorem linked_ready {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (s : S)
    (pointer : i.rawStart ≠ 0) (size : i.rawSize ≠ 0)
    (roundSafe : rawEnd i + 4095 < word64Modulus) :
    linkedRun kernel planner i cb s =
      some (6, runCallbacks specOperands i (base i) (length i) cb s) := by
  rw [linked_refines linked i cb s]
  simp [execute, prepare_accepts i pointer size roundSafe]

theorem callback_missing {S : Type} (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (s : S)
    (missing : (cb.find s (findArgs specOperands i lo span)).1.val = 0) :
    runCallbacks specOperands i lo span cb s =
      .descriptorMissing lo span (cb.find s (findArgs specOperands i lo span)).2 := by
  simp [runCallbacks, missing]

def afterFind {S : Type} (i : Inputs) (lo span : Nat) (cb : Callbacks S) (s : S) : S :=
  (cb.find s (findArgs specOperands i lo span)).2

def afterCache {S : Type} (i : Inputs) (lo span : Nat) (cb : Callbacks S) (s : S) : S :=
  (cb.requireWB (afterFind i lo span cb s) (cacheArgs i lo span)).2

theorem callback_cache_reject {S : Type} (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (s : S)
    (found : (cb.find s (findArgs specOperands i lo span)).1.val ≠ 0)
    (bad : (cb.requireWB (afterFind i lo span cb s) (cacheArgs i lo span)).1.val ≠ 0) :
    runCallbacks specOperands i lo span cb s =
      .cacheRejected lo span
        (cb.requireWB (afterFind i lo span cb s) (cacheArgs i lo span)).1.val
        (afterCache i lo span cb s) := by
  unfold afterCache afterFind at *
  simp [runCallbacks, found, bad]

theorem callback_emit_reject {S : Type} (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (s : S)
    (found : (cb.find s (findArgs specOperands i lo span)).1.val ≠ 0)
    (cacheClear : (cb.requireWB (afterFind i lo span cb s) (cacheArgs i lo span)).1.val = 0)
    (bad : (cb.emit (afterCache i lo span cb s) (emitArgs specOperands i lo span)).1.val ≠ 0) :
    runCallbacks specOperands i lo span cb s =
      .emitRejected lo span
        (cb.emit (afterCache i lo span cb s) (emitArgs specOperands i lo span)).1.val
        (cb.emit (afterCache i lo span cb s) (emitArgs specOperands i lo span)).2 := by
  unfold afterCache afterFind at *
  simp [runCallbacks, found, cacheClear, bad]

theorem callback_accepts {S : Type} (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (s : S)
    (found : (cb.find s (findArgs specOperands i lo span)).1.val ≠ 0)
    (cacheClear : (cb.requireWB (afterFind i lo span cb s) (cacheArgs i lo span)).1.val = 0)
    (emitted : (cb.emit (afterCache i lo span cb s) (emitArgs specOperands i lo span)).1.val = 0) :
    runCallbacks specOperands i lo span cb s =
      .continued lo span (cb.emit (afterCache i lo span cb s) (emitArgs specOperands i lo span)).2 := by
  unfold afterCache afterFind at *
  simp [runCallbacks, found, cacheClear, emitted]

end ProjectAssembly.BootPlannerRawMapPage
