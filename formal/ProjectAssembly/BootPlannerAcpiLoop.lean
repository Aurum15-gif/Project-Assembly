import ProjectAssembly.BootPlannerApPage

namespace ProjectAssembly.BootPlannerAcpiLoop

open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [[0xc7, 0x05, 0x23, 0x2a, 0x23, 0x00, 0x07, 0x00, 0x00, 0x00],
   [0x4c, 0x8b, 0x6b, 0x08],
   [0x4d, 0x8b, 0x75, 0x48],
   [0x45, 0x8b, 0x7d, 0x10],
   [0x45, 0x31, 0xe4],
   [0x45, 0x39, 0xfc],
   [0x0f, 0x83, 0x99, 0x00, 0x00, 0x00],
   [0x44, 0x89, 0xe0],
   [0x48, 0x6b, 0xc0, 0x20],
   [0x49, 0x8d, 0x34, 0x06],
   [0xf7, 0x46, 0x04, 0x01, 0x00, 0x00, 0x00],
   [0x74, 0x7d],
   [0x8b, 0x06],
   [0x83, 0xf8, 0x09],
   [0x74, 0x05],
   [0x83, 0xf8, 0x0a],
   [0x75, 0x71],
   [0x48, 0x8b, 0x56, 0x08],
   [0x48, 0x8b, 0x4e, 0x10],
   [0x48, 0xf7, 0xc2, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0xf0, 0x01, 0x00, 0x00],
   [0x48, 0xf7, 0xc1, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0xe3, 0x01, 0x00, 0x00],
   [0x48, 0x85, 0xc9],
   [0x0f, 0x84, 0xda, 0x01, 0x00, 0x00],
   [0x48, 0x89, 0x54, 0x24, 0x10],
   [0x48, 0x89, 0x4c, 0x24, 0x18],
   [0x48, 0x8b, 0x7b, 0x10],
   [0x48, 0x89, 0xd6],
   [0x48, 0x89, 0xca],
   [0xe8, 0xfe, 0xed, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xce, 0x01, 0x00, 0x00],
   [0x48, 0x89, 0xdf],
   [0x48, 0x8b, 0x74, 0x24, 0x10],
   [0x48, 0x8b, 0x54, 0x24, 0x18],
   [0xb9, 0x04, 0x00, 0x00, 0x00],
   [0x41, 0xb8, 0x49, 0x50, 0x43, 0x41],
   [0xe8, 0x01, 0xee, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x76, 0x01, 0x00, 0x00],
   [0x41, 0xff, 0xc4],
   [0xe9, 0x5e, 0xff, 0xff, 0xff]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerAcpiLoop.hex") := by decide +kernel

theorem image_length : image.length = 187 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0xa07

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
   relative planner 30 4 34,
   relative planner 53 1 54,
   relative planner 60 1 61,
   relative planner 65 1 66,
   relative planner 83 4 87,
   relative planner 96 4 100,
   relative planner 105 4 109,
   relative planner 130 4 134,
   relative planner 138 4 142,
   relative planner 167 4 171,
   relative planner 175 4 179,
   relative planner 183 4 187]

structure Layout where
  stageAddress : Nat
  framebuffer : Nat
  nextEntry : Nat
  acpiType : Nat
  descriptorReject : Nat
  cacheCheck : Nat
  cacheReject : Nat
  emitRange : Nat
  helperReject : Nat
  loopEntry : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.stageAddress, l.framebuffer, l.nextEntry, l.acpiType, l.nextEntry,
   l.descriptorReject, l.descriptorReject, l.descriptorReject, l.cacheCheck,
   l.cacheReject, l.emitRange, l.helperReject, l.loopEntry]

theorem target_fixture :
    targets 0x3e38c = [0x2717c0, 0x3ee4e, 0x3ee46, 0x3edd5, 0x3ee46, 0x3efda, 0x3efda, 0x3efda, 0x3dc17, 0x3efef, 0x3dc3f, 0x3efbc, 0x3edac] := by
  decide +kernel

structure Linked (kernel : List Nat) (planner : Nat) (layout : Layout) : Prop where
  bytes : (kernel.drop (start planner)).take 187 = image
  destinations : targets planner = expectedTargets layout

structure Operands where
  stage : Nat
  stride : Nat
  validMask : Nat
  reclaimType : Nat
  nvsType : Nat
  baseMask : Nat
  lengthMask : Nat
  flags : Nat
  owner : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 6, byte 40, dword 48, byte 58, byte 63, dword 77, dword 90, dword 156, dword 162⟩

def specOperands : Operands := ⟨7, 32, 1, 9, 10, 4095, 4095, 4, 0x41435049⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Descriptor where
  memoryType : Fin (2^32)
  flags : Fin (2^32)
  base : Fin word64Modulus
  length : Fin word64Modulus

structure Inputs where
  context : Nat
  cacheInfo : Nat
  arrayBase : Nat
  storedCount : Nat

def fromPrior (i : BootPlannerDescriptorArray.Inputs) : Inputs :=
  ⟨i.raw.preflight.entry.contextPtr, i.raw.preflight.entry.context.cachePolicyInfo,
   i.pointer, i.storedCount.val⟩

def entryAddress (o : Operands) (i : Inputs) (index : Nat) : Nat :=
  i.arrayBase + index * o.stride

/-- M546 bounds the entire 32-byte descriptor record and the DWORD
increment. This does not establish a physical mapping for the load. -/
theorem prior_entry_bounds (i : BootPlannerDescriptorArray.Inputs)
    (valid : BootPlannerDescriptorArray.Valid i) (index : Nat)
    (inside : index < i.storedCount.val) :
    entryAddress decodedOperands (fromPrior i) index + 32 ≤
      BootPlannerDescriptorArray.endAddress i ∧
    entryAddress decodedOperands (fromPrior i) index + 32 < word64Modulus ∧
    index + 1 < 2^32 := by
  rw [operands_match]
  have hEnd := valid.endNoWrap
  have hCount := valid.withinMaximum
  unfold BootPlannerDescriptorArray.endAddress BootPlannerDescriptorArray.byteCount at hEnd ⊢
  change i.pointer + index * 32 + 32 ≤ i.pointer + i.storedCount.val * 32 ∧
    i.pointer + index * 32 + 32 < word64Modulus ∧ index + 1 < 2^32
  omega

def selected (o : Operands) (d : Descriptor) : Prop :=
  (d.flags.val &&& o.validMask) ≠ 0 ∧
    (d.memoryType.val = o.reclaimType ∨ d.memoryType.val = o.nvsType)

def validExtent (o : Operands) (d : Descriptor) : Prop :=
  (d.base.val &&& o.baseMask) = 0 ∧
  (d.length.val &&& o.lengthMask) = 0 ∧ d.length.val ≠ 0

structure Frame (S : Type) where
  savedBase : Nat
  savedLength : Nat
  state : S

inductive Failure where
  | descriptor
  | cache (status : Nat)
  | emit (status : Nat)
  deriving DecidableEq, Repr

inductive Step (S : Type) where
  | next (frame : Frame S)
  | rejected (reason : Failure) (frame : Frame S)

abbrev Callbacks := BootPlannerBootInfoPage.Callbacks

def cacheArgs (i : Inputs) (d : Descriptor) : BootPlannerBootInfoPage.CacheArgs :=
  ⟨i.cacheInfo, d.base.val, d.length.val⟩

def emitArgs (o : Operands) (i : Inputs) (d : Descriptor) :
    BootPlannerBootInfoPage.EmitArgs :=
  ⟨i.context, d.base.val, d.length.val, o.flags, o.owner⟩

/-- Each selected descriptor stores its extent before calling WB and
emission helpers. Non-selected entries do not touch the saved locals. -/
def iteration {S : Type} (o : Operands) (i : Inputs) (cb : Callbacks S)
    (d : Descriptor) (f : Frame S) : Step S :=
  if (d.flags.val &&& o.validMask) ≠ 0 ∧
      (d.memoryType.val = o.reclaimType ∨ d.memoryType.val = o.nvsType) then
    if (d.base.val &&& o.baseMask) = 0 ∧
        (d.length.val &&& o.lengthMask) = 0 ∧ d.length.val ≠ 0 then
      let c := cb.requireWB f.state (cacheArgs i d)
      if c.1.val ≠ 0 then .rejected (.cache c.1.val) ⟨d.base.val, d.length.val, c.2⟩
      else
        let e := cb.emit c.2 (emitArgs o i d)
        if e.1.val ≠ 0 then .rejected (.emit e.1.val) ⟨d.base.val, d.length.val, e.2⟩
        else .next ⟨d.base.val, d.length.val, e.2⟩
    else .rejected .descriptor f
  else .next f

theorem iteration_skip {S : Type} (i : Inputs) (cb : Callbacks S)
    (d : Descriptor) (f : Frame S) (skip : ¬ selected specOperands d) :
    iteration specOperands i cb d f = .next f := by
  unfold selected at skip
  simp [iteration, skip]

theorem iteration_invalid {S : Type} (i : Inputs) (cb : Callbacks S)
    (d : Descriptor) (f : Frame S) (sel : selected specOperands d)
    (bad : ¬ validExtent specOperands d) :
    iteration specOperands i cb d f = .rejected .descriptor f := by
  unfold selected at sel
  unfold validExtent at bad
  simp [iteration, sel, bad]

theorem iteration_cache_error {S : Type} (i : Inputs) (cb : Callbacks S)
    (d : Descriptor) (f : Frame S) (sel : selected specOperands d)
    (valid : validExtent specOperands d)
    (bad : (cb.requireWB f.state (cacheArgs i d)).1.val ≠ 0) :
    iteration specOperands i cb d f =
      .rejected (.cache (cb.requireWB f.state (cacheArgs i d)).1.val)
        ⟨d.base.val, d.length.val, (cb.requireWB f.state (cacheArgs i d)).2⟩ := by
  unfold selected at sel
  unfold validExtent at valid
  simp [iteration, sel, valid, bad]

def afterCache {S : Type} (i : Inputs) (cb : Callbacks S) (d : Descriptor) (f : Frame S) : S :=
  (cb.requireWB f.state (cacheArgs i d)).2

theorem iteration_emit_error {S : Type} (i : Inputs) (cb : Callbacks S)
    (d : Descriptor) (f : Frame S) (sel : selected specOperands d)
    (valid : validExtent specOperands d)
    (clear : (cb.requireWB f.state (cacheArgs i d)).1.val = 0)
    (bad : (cb.emit (afterCache i cb d f) (emitArgs specOperands i d)).1.val ≠ 0) :
    iteration specOperands i cb d f =
      .rejected (.emit (cb.emit (afterCache i cb d f) (emitArgs specOperands i d)).1.val)
        ⟨d.base.val, d.length.val, (cb.emit (afterCache i cb d f) (emitArgs specOperands i d)).2⟩ := by
  unfold selected at sel
  unfold validExtent at valid
  unfold afterCache at bad ⊢
  simp [iteration, sel, valid, clear, bad]

theorem iteration_accepts {S : Type} (i : Inputs) (cb : Callbacks S)
    (d : Descriptor) (f : Frame S) (sel : selected specOperands d)
    (valid : validExtent specOperands d)
    (clear : (cb.requireWB f.state (cacheArgs i d)).1.val = 0)
    (emitted : (cb.emit (afterCache i cb d f) (emitArgs specOperands i d)).1.val = 0) :
    iteration specOperands i cb d f =
      .next ⟨d.base.val, d.length.val, (cb.emit (afterCache i cb d f) (emitArgs specOperands i d)).2⟩ := by
  unfold selected at sel
  unfold validExtent at valid
  unfold afterCache at emitted ⊢
  simp [iteration, sel, valid, clear, emitted]

inductive Outcome (S : Type) where
  | done (index : Nat) (frame : Frame S)
  | rejected (index : Nat) (reason : Failure) (frame : Frame S)

/-- A stable snapshot contains exactly storedCount records. Recursive
consumption models the CMP, INC DWORD and back edge under the M546
bounds and a physical descriptor-read/callee-preservation premise. -/
def run {S : Type} (o : Operands) (i : Inputs) (cb : Callbacks S) :
    List Descriptor → Nat → Frame S → Outcome S
  | [], index, f => .done index f
  | d :: ds, index, f =>
    match iteration o i cb d f with
    | .next next => run o i cb ds (index + 1) next
    | .rejected reason failed => .rejected index reason failed

theorem run_done_index {S : Type} (o : Operands) (i : Inputs) (cb : Callbacks S)
    (ds : List Descriptor) (index : Nat) (f : Frame S)
    (last : Nat) (final : Frame S) (h : run o i cb ds index f = .done last final) :
    last = index + ds.length := by
  induction ds generalizing index f with
  | nil =>
    simp [run] at h
    simp only [List.length_nil, Nat.add_zero]
    omega
  | cons d ds ih =>
    cases step : iteration o i cb d f with
    | next next =>
      have hNext : run o i cb ds (index + 1) next = .done last final := by
        simpa [run, step] using h
      have hIndex := ih (index + 1) next hNext
      simp only [List.length_cons]
      omega
    | rejected reason failed =>
      simp [run, step] at h

theorem run_stops {S : Type} (o : Operands) (i : Inputs) (cb : Callbacks S)
    (d : Descriptor) (ds : List Descriptor) (index : Nat) (f failed : Frame S)
    (reason : Failure) (h : iteration o i cb d f = .rejected reason failed) :
    run o i cb (d :: ds) index f = .rejected index reason failed := by
  simp [run, h]

def linkedRun {S : Type} (kernel : List Nat) (planner : Nat) (i : Inputs)
    (cb : Callbacks S) (ds : List Descriptor) (f : Frame S) : Option (Nat × Outcome S) :=
  if (kernel.drop (start planner)).take 187 = image ∧ ds.length = i.storedCount then
    some (decodedOperands.stage, run decodedOperands i cb ds 0 f)
  else none

theorem linked_refines {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S)
    (ds : List Descriptor) (f : Frame S) (count : ds.length = i.storedCount) :
    linkedRun kernel planner i cb ds f = some (7, run specOperands i cb ds 0 f) := by
  simp [linkedRun, linked.bytes, count, operands_match, specOperands]

theorem linked_done_count {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S)
    (ds : List Descriptor) (f final : Frame S) (count : ds.length = i.storedCount)
    (last : Nat) (h : linkedRun kernel planner i cb ds f = some (7, .done last final)) :
    last = i.storedCount := by
  rw [linked_refines linked i cb ds f count] at h
  have hr : run specOperands i cb ds 0 f = .done last final := by simpa using h
  have hi := run_done_index specOperands i cb ds 0 f last final hr
  omega

end ProjectAssembly.BootPlannerAcpiLoop
