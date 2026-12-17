import ProjectAssembly.BootPlannerAcpiLoop

namespace ProjectAssembly.BootPlannerFramebuffer

open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [[0xc7, 0x05, 0x68, 0x29, 0x23, 0x00, 0x08, 0x00, 0x00, 0x00],
   [0x4c, 0x8b, 0x23],
   [0x49, 0x8b, 0x74, 0x24, 0x38],
   [0x49, 0x8b, 0x54, 0x24, 0x40],
   [0x48, 0x85, 0xf6],
   [0x0f, 0x84, 0x6c, 0x01, 0x00, 0x00],
   [0x48, 0x85, 0xd2],
   [0x0f, 0x84, 0x63, 0x01, 0x00, 0x00],
   [0x48, 0x89, 0xf0],
   [0x48, 0x25, 0x00, 0xf0, 0xff, 0xff],
   [0x48, 0x89, 0x44, 0x24, 0x10],
   [0x48, 0x01, 0xd6],
   [0x0f, 0x82, 0x68, 0x01, 0x00, 0x00],
   [0x48, 0x81, 0xc6, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x82, 0x5b, 0x01, 0x00, 0x00],
   [0x48, 0x81, 0xe6, 0x00, 0xf0, 0xff, 0xff],
   [0x48, 0x8b, 0x54, 0x24, 0x10],
   [0x48, 0x89, 0xf1],
   [0x48, 0x29, 0xd1],
   [0x48, 0x89, 0x4c, 0x24, 0x18],
   [0x48, 0x8b, 0x7b, 0x08],
   [0x48, 0x89, 0xd6],
   [0x48, 0x89, 0xca],
   [0xb9, 0x0b, 0x00, 0x00, 0x00],
   [0xe8, 0xb3, 0xeb, 0xff, 0xff],
   [0x48, 0x85, 0xc0],
   [0x75, 0x15],
   [0x83, 0x3d, 0x22, 0x29, 0x23, 0x00, 0x00],
   [0x0f, 0x85, 0x02, 0x01, 0x00, 0x00],
   [0xc7, 0x44, 0x24, 0x24, 0x01, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x43, 0x10],
   [0x48, 0x8b, 0x40, 0x20],
   [0x48, 0xc1, 0xe8, 0x18],
   [0x25, 0xff, 0x00, 0x00, 0x00],
   [0x83, 0xf8, 0x00],
   [0x0f, 0x85, 0xf5, 0x00, 0x00, 0x00],
   [0x48, 0x89, 0xdf],
   [0x48, 0x8b, 0x74, 0x24, 0x10],
   [0x48, 0x8b, 0x54, 0x24, 0x18],
   [0xb9, 0x35, 0x00, 0x00, 0x00],
   [0x41, 0xb8, 0x46, 0x42, 0x52, 0x46],
   [0xe8, 0x28, 0xed, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x9d, 0x00, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerFramebuffer.hex") := by decide +kernel

theorem image_length : image.length = 209 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0xac2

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
   relative planner 28 4 32,
   relative planner 37 4 41,
   relative planner 60 4 64,
   relative planner 73 4 77,
   relative planner 116 4 120,
   relative planner 124 1 125,
   relative planner 127 4 132,
   relative planner 134 4 138,
   relative planner 168 4 172,
   relative planner 197 4 201,
   relative planner 205 4 209]

structure Layout where
  stageAddress : Nat
  descriptorReject : Nat
  overflowReject : Nat
  descriptorFind : Nat
  descriptorValid : Nat
  overlapDiag : Nat
  cacheReject : Nat
  emitRange : Nat
  helperReject : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.stageAddress, l.descriptorReject, l.descriptorReject, l.overflowReject,
   l.overflowReject, l.descriptorFind, l.descriptorValid, l.overlapDiag,
   l.descriptorReject, l.cacheReject, l.emitRange, l.helperReject]

theorem target_fixture :
    targets 0x3e38c = [0x2717c0, 0x3efda, 0x3efda, 0x3eff6, 0x3eff6, 0x3da79, 0x3eee0, 0x2717f4, 0x3efda, 0x3efef, 0x3dc3f, 0x3efbc] := by
  decide +kernel

structure Linked (kernel : List Nat) (planner : Nat) (layout : Layout) : Prop where
  bytes : (kernel.drop (start planner)).take 209 = image
  destinations : targets planner = expectedTargets layout

structure Operands where
  stage : Nat
  firstMask : Nat
  roundAdd : Nat
  limitMask : Nat
  memoryType : Nat
  overlapClear : Nat
  absentValue : Nat
  patShift : Nat
  patMask : Nat
  ucType : Nat
  flags : Nat
  owner : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 6, dword 46, dword 67, dword 80, dword 111, byte 131, dword 142, byte 157, dword 159, byte 165, dword 186, dword 192⟩

def specOperands : Operands :=
  ⟨8, 0xfffff000, 4095, 0xfffff000, 11, 0, 1, 24, 255, 0, 53, 0x46524246⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Inputs where
  raw : BootPlannerRawMapPage.Inputs
  pat : Fin word64Modulus

def fromPrior (i : BootPlannerCacheImage.Inputs)
    (framebufferBase framebufferSize : Fin word64Modulus) : Inputs :=
  let entry := i.paging.planner.raw.preflight.entry
  ⟨⟨entry.contextPtr, entry.context.memoryMapInfo, entry.context.cachePolicyInfo,
    framebufferBase.val, framebufferSize.val⟩, i.pat⟩

def roundOperands (o : Operands) : BootPlannerRawMapPage.Operands :=
  { BootPlannerRawMapPage.specOperands with
    firstMask := o.firstMask, roundAdd := o.roundAdd, limitMask := o.limitMask }

theorem round_operands_match :
    roundOperands decodedOperands = BootPlannerRawMapPage.specOperands := by
  rw [operands_match]
  rfl

def prepare (o : Operands) (i : Inputs) : Option BootPlannerRawMapPage.Prepared :=
  BootPlannerRawMapPage.prepare (roundOperands o) i.raw

theorem prepare_accepts (i : Inputs) (pointer : i.raw.rawStart ≠ 0)
    (size : i.raw.rawSize ≠ 0)
    (roundSafe : BootPlannerRawMapPage.rawEnd i.raw + 4095 < word64Modulus) :
    prepare decodedOperands i = some (.ready
      (BootPlannerRawMapPage.base i.raw) (BootPlannerRawMapPage.length i.raw)) := by
  unfold prepare
  rw [round_operands_match]
  exact BootPlannerRawMapPage.prepare_accepts i.raw pointer size roundSafe

def patType (o : Operands) (i : Inputs) : Nat :=
  (i.pat.val >>> o.patShift) &&& o.patMask

theorem prior_pat (i : BootPlannerCacheImage.Inputs)
    (b n : Fin word64Modulus) (h : BootPlannerCacheImage.CacheValid i) :
    patType specOperands (fromPrior i b n) = specOperands.ucType :=
  h.patUC

structure FindResult (S : Type) where
  descriptor : Fin word64Modulus
  overlapCount : Fin (2^32)
  state : S

structure Callbacks (S : Type) where
  find : S → BootPlannerBootInfoPage.FindArgs → FindResult S
  emit : S → BootPlannerBootInfoPage.EmitArgs → Fin (2^32) × S

structure Frame (S : Type) where
  savedBase : Nat
  savedLength : Nat
  absent : Nat
  state : S

inductive Failure where
  | missing
  | rawCarry
  | roundCarry
  | overlappingDescriptor
  | cache
  | emit (status : Nat)
  deriving DecidableEq, Repr

inductive Outcome (S : Type) where
  | rejected (reason : Failure) (frame : Frame S)
  | continued (frame : Frame S)

def findArgs (o : Operands) (i : Inputs) (lo span : Nat) :
    BootPlannerBootInfoPage.FindArgs :=
  ⟨i.raw.memoryMap, lo, span, o.memoryType⟩

def emitArgs (o : Operands) (i : Inputs) (lo span : Nat) :
    BootPlannerBootInfoPage.EmitArgs :=
  ⟨i.raw.context, lo, span, o.flags, o.owner⟩

def afterFind {S : Type} (o : Operands) (f : Frame S) (lo span : Nat)
    (result : FindResult S) : Frame S :=
  ⟨lo, span, if result.descriptor.val = 0 then o.absentValue else f.absent, result.state⟩

/-- A null descriptor may be accepted only when the callback's freshly
read overlap diagnostic is zero. A non-null descriptor leaves the
provenance slot unchanged. PAT is read from the stable cache snapshot
after this callback. Physical frame, diagnostic and helper semantics
remain explicit premises. -/
def runReady {S : Type} (o : Operands) (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (f : Frame S) : Outcome S :=
  let result := cb.find f.state (findArgs o i lo span)
  if result.descriptor.val = 0 ∧ result.overlapCount.val ≠ o.overlapClear then
    .rejected .overlappingDescriptor ⟨lo, span, f.absent, result.state⟩
  else
    let next := afterFind o f lo span result
    if patType o i ≠ o.ucType then .rejected .cache next
    else
      let e := cb.emit next.state (emitArgs o i lo span)
      if e.1.val ≠ 0 then .rejected (.emit e.1.val) { next with state := e.2 }
      else .continued { next with state := e.2 }

theorem reject_overlap {S : Type} (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (f : Frame S)
    (missing : (cb.find f.state (findArgs specOperands i lo span)).descriptor.val = 0)
    (overlap : (cb.find f.state (findArgs specOperands i lo span)).overlapCount.val ≠
      specOperands.overlapClear) :
    runReady specOperands i lo span cb f =
      .rejected .overlappingDescriptor
        ⟨lo, span, f.absent, (cb.find f.state (findArgs specOperands i lo span)).state⟩ := by
  simp [runReady, missing, overlap]

theorem found_preserves_provenance {S : Type} (f : Frame S) (lo span : Nat)
    (result : FindResult S) (found : result.descriptor.val ≠ 0) :
    (afterFind specOperands f lo span result).absent = f.absent := by
  simp [afterFind, found]

theorem absent_sets_provenance {S : Type} (f : Frame S) (lo span : Nat)
    (result : FindResult S) (missing : result.descriptor.val = 0) :
    (afterFind specOperands f lo span result).absent = 1 := by
  simp [afterFind, missing, specOperands]

theorem reject_pat {S : Type} (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (f : Frame S)
    (descriptorOK : ¬ ((cb.find f.state (findArgs specOperands i lo span)).descriptor.val = 0 ∧
      (cb.find f.state (findArgs specOperands i lo span)).overlapCount.val ≠ specOperands.overlapClear))
    (bad : patType specOperands i ≠ specOperands.ucType) :
    runReady specOperands i lo span cb f =
      .rejected .cache (afterFind specOperands f lo span
        (cb.find f.state (findArgs specOperands i lo span))) := by
  simp [runReady, descriptorOK, bad]

def readyFrame {S : Type} (i : Inputs) (lo span : Nat) (cb : Callbacks S) (f : Frame S) :
    Frame S := afterFind specOperands f lo span (cb.find f.state (findArgs specOperands i lo span))

theorem reject_emit {S : Type} (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (f : Frame S)
    (descriptorOK : ¬ ((cb.find f.state (findArgs specOperands i lo span)).descriptor.val = 0 ∧
      (cb.find f.state (findArgs specOperands i lo span)).overlapCount.val ≠ specOperands.overlapClear))
    (uc : patType specOperands i = specOperands.ucType)
    (bad : (cb.emit (readyFrame i lo span cb f).state (emitArgs specOperands i lo span)).1.val ≠ 0) :
    runReady specOperands i lo span cb f =
      .rejected (.emit (cb.emit (readyFrame i lo span cb f).state (emitArgs specOperands i lo span)).1.val)
        { readyFrame i lo span cb f with state :=
          (cb.emit (readyFrame i lo span cb f).state (emitArgs specOperands i lo span)).2 } := by
  unfold readyFrame at bad ⊢
  simp [runReady, descriptorOK, uc, bad]

theorem accept_emit {S : Type} (i : Inputs) (lo span : Nat)
    (cb : Callbacks S) (f : Frame S)
    (descriptorOK : ¬ ((cb.find f.state (findArgs specOperands i lo span)).descriptor.val = 0 ∧
      (cb.find f.state (findArgs specOperands i lo span)).overlapCount.val ≠ specOperands.overlapClear))
    (uc : patType specOperands i = specOperands.ucType)
    (clear : (cb.emit (readyFrame i lo span cb f).state (emitArgs specOperands i lo span)).1.val = 0) :
    runReady specOperands i lo span cb f =
      .continued { readyFrame i lo span cb f with state :=
        (cb.emit (readyFrame i lo span cb f).state (emitArgs specOperands i lo span)).2 } := by
  unfold readyFrame at clear ⊢
  simp [runReady, descriptorOK, uc, clear]

def execute {S : Type} (o : Operands) (i : Inputs) (cb : Callbacks S) (f : Frame S) :
    Option (Outcome S) :=
  match prepare o i with
  | none => none
  | some .missing => some (.rejected .missing f)
  | some (.rawCarry lo) => some (.rejected .rawCarry { f with savedBase := lo })
  | some (.roundCarry lo) => some (.rejected .roundCarry { f with savedBase := lo })
  | some (.ready lo span) => some (runReady o i lo span cb f)

def linkedRun {S : Type} (kernel : List Nat) (planner : Nat) (i : Inputs)
    (cb : Callbacks S) (f : Frame S) : Option (Nat × Outcome S) :=
  if (kernel.drop (start planner)).take 209 = image then
    (execute decodedOperands i cb f).map (fun result => (decodedOperands.stage, result))
  else none

theorem linked_refines {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (f : Frame S) :
    linkedRun kernel planner i cb f =
      (execute specOperands i cb f).map (fun result => (8, result)) := by
  rw [linkedRun, ite_eq_left linked.bytes, operands_match]
  rfl

theorem linked_missing {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (f : Frame S)
    (missing : i.raw.rawStart = 0 ∨ i.raw.rawSize = 0) :
    linkedRun kernel planner i cb f = some (8, .rejected .missing f) := by
  rw [linked_refines linked i cb f]
  have h : prepare specOperands i = some .missing :=
    BootPlannerRawMapPage.prepare_missing i.raw missing
  simp [execute, h]

theorem linked_rawCarry {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (f : Frame S)
    (pointer : i.raw.rawStart ≠ 0) (size : i.raw.rawSize ≠ 0)
    (carry : word64Modulus ≤ BootPlannerRawMapPage.rawEnd i.raw) :
    linkedRun kernel planner i cb f =
      some (8, .rejected .rawCarry { f with savedBase := BootPlannerRawMapPage.base i.raw }) := by
  rw [linked_refines linked i cb f]
  have h : prepare specOperands i = some (.rawCarry (BootPlannerRawMapPage.base i.raw)) :=
    BootPlannerRawMapPage.prepare_rawCarry i.raw pointer size carry
  simp [execute, h]

theorem linked_roundCarry {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (f : Frame S)
    (pointer : i.raw.rawStart ≠ 0) (size : i.raw.rawSize ≠ 0)
    (safe : BootPlannerRawMapPage.rawEnd i.raw < word64Modulus)
    (carry : word64Modulus ≤ BootPlannerRawMapPage.rawEnd i.raw + 4095) :
    linkedRun kernel planner i cb f =
      some (8, .rejected .roundCarry { f with savedBase := BootPlannerRawMapPage.base i.raw }) := by
  rw [linked_refines linked i cb f]
  have h : prepare specOperands i = some (.roundCarry (BootPlannerRawMapPage.base i.raw)) :=
    BootPlannerRawMapPage.prepare_roundCarry i.raw pointer size safe carry
  simp [execute, h]

theorem linked_ready {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (i : Inputs) (cb : Callbacks S) (f : Frame S)
    (pointer : i.raw.rawStart ≠ 0) (size : i.raw.rawSize ≠ 0)
    (safe : BootPlannerRawMapPage.rawEnd i.raw + 4095 < word64Modulus) :
    linkedRun kernel planner i cb f =
      some (8, runReady specOperands i (BootPlannerRawMapPage.base i.raw)
        (BootPlannerRawMapPage.length i.raw) cb f) := by
  rw [linked_refines linked i cb f]
  have h : prepare specOperands i = some (.ready (BootPlannerRawMapPage.base i.raw)
      (BootPlannerRawMapPage.length i.raw)) :=
    BootPlannerRawMapPage.prepare_accepts i.raw pointer size safe
  simp [execute, h]

end ProjectAssembly.BootPlannerFramebuffer
