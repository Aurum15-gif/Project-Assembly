import ProjectAssembly.BootPlannerFramebuffer

namespace ProjectAssembly.BootPlannerSeal

open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [[0xc7, 0x05, 0x97, 0x28, 0x23, 0x00, 0x09, 0x00, 0x00, 0x00],
   [0xc7, 0x05, 0x8d, 0x28, 0x23, 0x00, 0x0a, 0x00, 0x00, 0x00],
   [0x48, 0x89, 0xef],
   [0x48, 0x8b, 0x73, 0x60],
   [0xe8, 0x4e, 0xef, 0xff, 0xff],
   [0x85, 0xc0],
   [0x74, 0x08],
   [0x89, 0x05, 0x7f, 0x28, 0x23, 0x00],
   [0xeb, 0x71],
   [0xc7, 0x05, 0x6b, 0x28, 0x23, 0x00, 0x0b, 0x00, 0x00, 0x00],
   [0x48, 0x89, 0xef],
   [0x48, 0x8b, 0x73, 0x60],
   [0xe8, 0x7b, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x74, 0x08],
   [0x89, 0x05, 0x5d, 0x28, 0x23, 0x00],
   [0xeb, 0x4f],
   [0x48, 0x8b, 0x45, 0x20],
   [0x48, 0x89, 0x05, 0x58, 0x28, 0x23, 0x00],
   [0x8b, 0x45, 0x08],
   [0x89, 0x05, 0x4b, 0x28, 0x23, 0x00],
   [0x48, 0x8b, 0x45, 0x30],
   [0x48, 0x89, 0x05, 0x4c, 0x28, 0x23, 0x00],
   [0x48, 0x83, 0x7d, 0x20, 0x00],
   [0x75, 0x0c],
   [0xc7, 0x05, 0x23, 0x28, 0x23, 0x00, 0x0c, 0x00, 0x00, 0x00],
   [0xeb, 0x5e],
   [0xc7, 0x45, 0x00, 0x03, 0x00, 0x00, 0x00],
   [0x83, 0x7c, 0x24, 0x24, 0x00],
   [0x74, 0x04],
   [0x83, 0x4d, 0x00, 0x20],
   [0xc7, 0x45, 0x04, 0x00, 0x00, 0x00, 0x00],
   [0x31, 0xc0],
   [0xeb, 0x55]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerSeal.hex") := by decide +kernel

theorem image_length : image.length = 157 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0xb93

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
   relative planner 12 4 20,
   relative planner 28 4 32,
   relative planner 35 1 36,
   relative planner 38 4 42,
   relative planner 43 1 44,
   relative planner 46 4 54,
   relative planner 62 4 66,
   relative planner 69 1 70,
   relative planner 72 4 76,
   relative planner 77 1 78,
   relative planner 85 4 89,
   relative planner 94 4 98,
   relative planner 105 4 109,
   relative planner 115 1 116,
   relative planner 118 4 126,
   relative planner 127 1 128,
   relative planner 141 1 142,
   relative planner 156 1 157]

structure Layout where
  stageAddress : Nat
  normalize : Nat
  normalizeOK : Nat
  helperStatus : Nat
  helperError : Nat
  estimate : Nat
  estimateOK : Nat
  pagesDiag : Nat
  rangesDiag : Nat
  tablesDiag : Nat
  nonempty : Nat
  planError : Nat
  provenanceDone : Nat
  returnAddress : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.stageAddress, l.stageAddress, l.normalize, l.normalizeOK, l.helperStatus,
   l.helperError, l.stageAddress, l.estimate, l.estimateOK, l.helperStatus,
   l.helperError, l.pagesDiag, l.rangesDiag, l.tablesDiag, l.nonempty,
   l.stageAddress, l.planError, l.provenanceDone, l.returnAddress]

theorem target_fixture :
    targets 0x3e38c = [0x2717c0, 0x2717c0, 0x3de8d, 0x3ef4b, 0x2717c8, 0x3efbc, 0x2717c0, 0x3e1dc, 0x3ef6d, 0x2717c8, 0x3efbc, 0x2717d0, 0x2717cc, 0x2717d8, 0x3ef9f, 0x2717c0, 0x3effd, 0x3efb1, 0x3f011] := by
  decide +kernel

structure Linked (kernel : List Nat) (planner : Nat) (layout : Layout) : Prop where
  bytes : (kernel.drop (start planner)).take 157 = image
  destinations : targets planner = expectedTargets layout

structure Operands where
  beforeNormalize : Nat
  normalizeStage : Nat
  estimateStage : Nat
  emptyStage : Nat
  validPlanOnly : Nat
  absentFlag : Nat
  successError : Nat
  normalizeRangesOffset : Nat
  estimateRangesOffset : Nat
  totalPagesOffset : Nat
  rangeCountOffset : Nat
  tablePagesOffset : Nat
  provenanceOffset : Nat
  absentClear : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 6, dword 16, dword 50, dword 122, dword 131, byte 145, dword 149, byte 26, byte 60, byte 81, byte 91, byte 101, byte 137, byte 139⟩

def specOperands : Operands :=
  ⟨9, 10, 11, 12, 3, 32, 0, 96, 96, 32, 8, 48, 36, 0⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Args where
  plan : Nat
  ranges : Nat

def fromPrior (i : BootPlannerPagingValidation.Inputs) : Args :=
  ⟨(BootPlannerOutputInit.fromPrior i).plan, (BootPlannerOutputInit.fromPrior i).ranges⟩

theorem prior_plan_pointer (i : BootPlannerPagingValidation.Inputs)
    (s : BootPlannerPagingValidation.Machine) :
    (BootPlannerPagingValidation.acceptedState i s).rbp = (fromPrior i).plan := by
  exact (BootPlannerOutputInit.priorPagingLocals i s).1

structure Plan where
  totalPages : Fin word64Modulus
  rangeCount : Fin (2^32)
  tablePages : Fin word64Modulus
  flags : Nat
  lastError : Nat

structure Frame (S : Type) where
  plan : Plan
  state : S
  absent : Fin (2^32)
  stage : Nat
  helperStatus : Nat
  pagesDiag : Nat
  rangesDiag : Nat
  tablesDiag : Nat

structure HelperResult (S : Type) where
  status : Fin (2^32)
  plan : Plan
  state : S

structure Callbacks (S : Type) where
  normalize : Args → Frame S → HelperResult S
  estimate : Args → Frame S → HelperResult S

inductive Outcome (S : Type) where
  | helperError (status : Nat) (frame : Frame S)
  | planError (frame : Frame S)
  | returned (status : Nat) (frame : Frame S)

/-- The two consecutive stage writes precede the first helper invocation. -/
def normalizeFrame {S : Type} (o : Operands) (f : Frame S) : Frame S :=
  let before := { f with stage := o.beforeNormalize }
  { before with stage := o.normalizeStage }

def normResult {S : Type} (o : Operands) (a : Args) (cb : Callbacks S)
    (f : Frame S) : HelperResult S :=
  cb.normalize a (normalizeFrame o f)

def applyResult {S : Type} (f : Frame S) (r : HelperResult S) : Frame S :=
  { f with plan := r.plan, state := r.state }

def normalized {S : Type} (o : Operands) (a : Args) (cb : Callbacks S)
    (f : Frame S) : Frame S :=
  applyResult (normalizeFrame o f) (normResult o a cb f)

def estimateFrame {S : Type} (o : Operands) (a : Args) (cb : Callbacks S)
    (f : Frame S) : Frame S :=
  { normalized o a cb f with stage := o.estimateStage }

def estResult {S : Type} (o : Operands) (a : Args) (cb : Callbacks S)
    (f : Frame S) : HelperResult S :=
  cb.estimate a (estimateFrame o a cb f)

def estimated {S : Type} (o : Operands) (a : Args) (cb : Callbacks S)
    (f : Frame S) : Frame S :=
  applyResult (estimateFrame o a cb f) (estResult o a cb f)

def published {S : Type} (f : Frame S) : Frame S :=
  { f with
    pagesDiag := f.plan.totalPages.val
    rangesDiag := f.plan.rangeCount.val
    tablesDiag := f.plan.tablePages.val }

def sealFlags (o : Operands) (absent : Nat) : Nat :=
  if absent = o.absentClear then o.validPlanOnly else o.validPlanOnly ||| o.absentFlag

def sealed {S : Type} (o : Operands) (f : Frame S) : Frame S :=
  let plan := { f.plan with flags := sealFlags o f.absent.val, lastError := o.successError }
  { published f with plan := plan }

/-- Diagnostic publication precedes the nonempty check. The common
error dispatcher and physical epilogue are outside this slice. -/
def finish {S : Type} (o : Operands) (f : Frame S) : Outcome S :=
  if f.plan.totalPages.val = 0 then .planError { published f with stage := o.emptyStage }
  else .returned 0 (sealed o f)

/-- Both helpers have abstract plan/state results. Callee preservation,
stable context range pointer, physical plan and scratch accesses and
diagnostic-store semantics are explicit refinement premises. -/
def run {S : Type} (o : Operands) (a : Args) (cb : Callbacks S)
    (f : Frame S) : Outcome S :=
  if (normResult o a cb f).status.val ≠ 0 then
    .helperError (normResult o a cb f).status.val
      { normalized o a cb f with helperStatus := (normResult o a cb f).status.val }
  else if (estResult o a cb f).status.val ≠ 0 then
    .helperError (estResult o a cb f).status.val
      { estimated o a cb f with helperStatus := (estResult o a cb f).status.val }
  else finish o (estimated o a cb f)

theorem norm_error {S : Type} (a : Args) (cb : Callbacks S) (f : Frame S)
    (bad : (normResult specOperands a cb f).status.val ≠ 0) :
    run specOperands a cb f =
      .helperError (normResult specOperands a cb f).status.val
        { normalized specOperands a cb f with helperStatus :=
          (normResult specOperands a cb f).status.val } := by
  simp [run, bad]

theorem estimate_error {S : Type} (a : Args) (cb : Callbacks S) (f : Frame S)
    (normOK : (normResult specOperands a cb f).status.val = 0)
    (bad : (estResult specOperands a cb f).status.val ≠ 0) :
    run specOperands a cb f =
      .helperError (estResult specOperands a cb f).status.val
        { estimated specOperands a cb f with helperStatus :=
          (estResult specOperands a cb f).status.val } := by
  simp [run, normOK, bad]

theorem both_clear {S : Type} (a : Args) (cb : Callbacks S) (f : Frame S)
    (normOK : (normResult specOperands a cb f).status.val = 0)
    (estOK : (estResult specOperands a cb f).status.val = 0) :
    run specOperands a cb f = finish specOperands (estimated specOperands a cb f) := by
  simp [run, normOK, estOK]

theorem finish_empty {S : Type} (f : Frame S) (empty : f.plan.totalPages.val = 0) :
    finish specOperands f = .planError { published f with stage := 12 } := by
  simp [finish, empty, specOperands]

theorem finish_success {S : Type} (f : Frame S) (nonempty : f.plan.totalPages.val ≠ 0) :
    finish specOperands f = .returned 0 (sealed specOperands f) := by
  simp [finish, nonempty]

theorem flags_described (absent : Nat) (clear : absent = 0) :
    sealFlags specOperands absent = 3 := by
  simp [sealFlags, specOperands, clear]

theorem flags_undescribed (absent : Nat) (set : absent ≠ 0) :
    sealFlags specOperands absent = 35 := by
  simp [sealFlags, specOperands, set]

theorem sealed_diagnostics {S : Type} (f : Frame S) :
    (sealed specOperands f).pagesDiag = f.plan.totalPages.val ∧
    (sealed specOperands f).rangesDiag = f.plan.rangeCount.val ∧
    (sealed specOperands f).tablesDiag = f.plan.tablePages.val ∧
    (sealed specOperands f).plan.lastError = 0 ∧
    (sealed specOperands f).absent = f.absent :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

theorem prior_provenance {S : Type} (a : Args) (cb : Callbacks S) (f : Frame S) :
    (estimated specOperands a cb f).absent = f.absent ∧
    (estimated specOperands a cb f).stage = 11 :=
  ⟨rfl, rfl⟩

def linkedRun {S : Type} (kernel : List Nat) (planner : Nat) (a : Args)
    (cb : Callbacks S) (f : Frame S) : Option (Outcome S) :=
  if (kernel.drop (start planner)).take 157 = image then
    some (run decodedOperands a cb f)
  else none

theorem linked_refines {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (a : Args) (cb : Callbacks S) (f : Frame S) :
    linkedRun kernel planner a cb f = some (run specOperands a cb f) := by
  simp [linkedRun, linked.bytes, operands_match]

theorem linked_success {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (a : Args) (cb : Callbacks S) (f : Frame S)
    (normOK : (normResult specOperands a cb f).status.val = 0)
    (estOK : (estResult specOperands a cb f).status.val = 0)
    (nonempty : (estimated specOperands a cb f).plan.totalPages.val ≠ 0) :
    linkedRun kernel planner a cb f = some (.returned 0 (sealed specOperands
      (estimated specOperands a cb f))) := by
  rw [linked_refines linked a cb f, both_clear a cb f normOK estOK,
    finish_success _ nonempty]

end ProjectAssembly.BootPlannerSeal
