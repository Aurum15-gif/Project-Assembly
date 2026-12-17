import ProjectAssembly.BootPlannerDescriptorArray
import ProjectAssembly.BootOverlap

namespace ProjectAssembly.BootPlannerDescriptorOverlap

open ProjectAssembly.Ext4
open ProjectAssembly.BootOverlap

def listing : List (List Nat) :=
  [[0x48, 0x8b, 0x7c, 0x24, 0x20],
   [0xbe, 0x58, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x54, 0x24, 0x10],
   [0x48, 0x8b, 0x4c, 0x24, 0x18],
   [0x48, 0x29, 0xd1],
   [0xe8, 0xb8, 0xf1, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x25, 0x07, 0x00, 0x00],
   [0x48, 0x8b, 0x3c, 0x24],
   [0x48, 0x8b, 0x74, 0x24, 0x08],
   [0x48, 0x29, 0xfe],
   [0x48, 0x8b, 0x54, 0x24, 0x10],
   [0x48, 0x8b, 0x4c, 0x24, 0x18],
   [0x48, 0x29, 0xd1],
   [0xe8, 0x92, 0xf1, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xff, 0x06, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerDescriptorOverlap.hex") := by decide +kernel

theorem image_length : image.length = 74 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x4f0

/-- The two descriptor-array overlap CALLs, their helper destinations,
and both short-circuit branches to the shared planner-context rejection. -/
structure Linked (kernel : List Nat) (planner helper reject : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 74 = image
  call1 : helper + 0xe48 = start planner + 28
  call2 : helper + 0xe6e = start planner + 66
  branch1 : start planner + 36 + 0x725 = reject
  branch2 : start planner + 74 + 0x6ff = reject

abbrev Inputs := BootPlannerDescriptorArray.Inputs

def planStart (i : Inputs) : Nat := i.raw.preflight.entry.context.planInfo
def outputStart (i : Inputs) : Nat := i.raw.preflight.rangesPointer
def outputEnd (i : Inputs) : Nat :=
  outputStart i + i.raw.preflight.rangesCapacity * 24
def descriptorStart (i : Inputs) : Nat := i.pointer
def descriptorEnd (i : Inputs) : Nat := BootPlannerDescriptorArray.endAddress i

/-- The first call checks the plan record against the descriptor array. -/
def firstArgs (i : Inputs) : Args :=
  ⟨planStart i, 88, descriptorStart i, descriptorEnd i - descriptorStart i⟩

/-- The second call checks the caller's output range array against the
same descriptor array. -/
def secondArgs (i : Inputs) : Args :=
  ⟨outputStart i, outputEnd i - outputStart i,
    descriptorStart i, descriptorEnd i - descriptorStart i⟩

structure Valid (i : Inputs) : Prop where
  descriptor : BootPlannerDescriptorArray.Valid i
  entry : BootPlannerPreflight.EntryValid i.raw.preflight.entry
  preflight : BootPlannerPreflight.PointerValid i.raw.preflight
  rangesEndNoWrap : outputEnd i < word64Modulus

theorem outputExtent (i : Inputs) :
    outputEnd i - outputStart i =
      i.raw.preflight.rangesCapacity * 24 := by
  unfold outputEnd outputStart
  omega

theorem outputExtentFitsSigned64 (i : Inputs) (valid : Valid i) :
    outputEnd i - outputStart i < BootPlannerPreflight.signed64Limit := by
  rw [outputExtent]
  exact (BootPlannerPreflight.capacityProductFitsSigned64
    i.raw.preflight.rangesCapacity valid.preflight.capacityFitsDword).1

theorem descriptorExtent (i : Inputs) :
    descriptorEnd i - descriptorStart i =
      BootPlannerDescriptorArray.byteCount i := by
  unfold descriptorEnd descriptorStart
  dsimp [BootPlannerDescriptorArray.endAddress,
    BootPlannerDescriptorArray.byteCount]
  omega

theorem firstEndpoints (i : Inputs) :
    (firstArgs i).a + (firstArgs i).n = planStart i + 88 ∧
    (firstArgs i).b + (firstArgs i).m = descriptorEnd i := by
  constructor
  · rfl
  · unfold firstArgs descriptorStart descriptorEnd
    dsimp [BootPlannerDescriptorArray.endAddress,
      BootPlannerDescriptorArray.byteCount]
    omega

theorem secondEndpoints (i : Inputs) :
    (secondArgs i).a + (secondArgs i).n = outputEnd i ∧
    (secondArgs i).b + (secondArgs i).m = descriptorEnd i := by
  constructor
  · unfold secondArgs outputStart outputEnd
    omega
  · unfold secondArgs descriptorStart descriptorEnd
    dsimp [BootPlannerDescriptorArray.endAddress,
      BootPlannerDescriptorArray.byteCount]
    omega

/-- The call operands are exactly the saved plan/output locals from
M542/M543 and the descriptor-array base/end locals from M546. The actual
stack translations and CALL return-slot effects remain premises. -/
theorem savedCallLocals (i : Inputs) (s : BootPlannerDescriptorArray.Machine)
    (prior : BootPlannerRawMap.AfterM543 i.raw s) :
    (s.rsp + 32, planStart i) ∈
        (BootPlannerDescriptorArray.acceptedState i s).localWrites ∧
    (s.rsp, outputStart i) ∈
        (BootPlannerDescriptorArray.acceptedState i s).localWrites ∧
    (s.rsp + 8, outputEnd i) ∈
        (BootPlannerDescriptorArray.acceptedState i s).localWrites ∧
    (s.rsp + 16, descriptorStart i) ∈
        (BootPlannerDescriptorArray.acceptedState i s).localWrites ∧
    (s.rsp + 24, descriptorEnd i) ∈
        (BootPlannerDescriptorArray.acceptedState i s).localWrites := by
  have preserve (x : Nat × Nat) (hx : x ∈ s.localWrites) :
      x ∈ (BootPlannerDescriptorArray.acceptedState i s).localWrites := by
    simp [BootPlannerDescriptorArray.acceptedState, hx]
  have descriptor := BootPlannerDescriptorArray.acceptedLocals i s
  exact ⟨by simpa [planStart] using preserve _ prior.planLocal,
    by simpa [outputStart] using preserve _ prior.rangesBaseLocal,
    by simpa [outputEnd, outputStart] using preserve _ prior.rangesEndLocal,
    by simpa [descriptorStart] using descriptor.1,
    by simpa [descriptorEnd] using descriptor.2⟩

inductive Outcome where
  | rejected (status : Nat)
  | continued
  deriving DecidableEq, Repr

/-- Execute the two linked calls in order and stop on the first nonzero
helper result, matching the TEST/JNZ pairs. -/
def execute (kernel : List Nat) (helper : Nat) (i : Inputs) (s : State) :
    Option Outcome :=
  match BootOverlap.linkedRun kernel helper (firstArgs i) s with
  | none => none
  | some first =>
    if first ≠ 0 then some (.rejected first)
    else
      match BootOverlap.linkedRun kernel helper (secondArgs i) s with
      | none => none
      | some second =>
        if second ≠ 0 then some (.rejected second)
        else some .continued

def expectedOutcome (i : Inputs) : Outcome :=
  if BootOverlap.spec (firstArgs i) ≠ 0 then
    .rejected (BootOverlap.spec (firstArgs i))
  else if BootOverlap.spec (secondArgs i) ≠ 0 then
    .rejected (BootOverlap.spec (secondArgs i))
  else .continued

def linkedExecute (kernel : List Nat) (planner helper : Nat)
    (i : Inputs) (s : State) : Option Outcome :=
  if (kernel.drop (start planner)).take 74 = image then
    execute kernel helper i s
  else none

theorem execute_refines {kernel : List Nat} {helper : Nat}
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State) :
    execute kernel helper i s = some (expectedOutcome i) := by
  unfold execute expectedOutcome
  rw [BootOverlap.linkedRun_refines callee,
    BootOverlap.linkedRun_refines callee]
  by_cases first : BootOverlap.spec (firstArgs i) ≠ 0
  · simp [first]
  · by_cases second : BootOverlap.spec (secondArgs i) ≠ 0
    · simp [first, second]
    · simp [first, second]

theorem linkedExecute_refines {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State) :
    linkedExecute kernel planner helper i s = some (expectedOutcome i) ∧
    helper + 0xe48 = planner + 0x50c ∧
    helper + 0xe6e = planner + 0x532 ∧
    reject = planner + 0xc39 := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · change (if (kernel.drop (start planner)).take 74 = image then
      execute kernel helper i s else none) = some (expectedOutcome i)
    rw [calls.bytes]
    exact execute_refines callee i s
  · simpa [start] using calls.call1
  · simpa [start] using calls.call2
  · have h := calls.branch1
    unfold start at h
    omega

/-- If both half-open intervals are disjoint, both helper calls clear and
the planner proceeds to its next instruction. -/
theorem linkedExecute_clear {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State)
    (valid : Valid i)
    (planSeparate : planStart i + 88 ≤ descriptorStart i ∨
      descriptorEnd i ≤ planStart i)
    (arraySeparate : outputEnd i ≤ descriptorStart i ∨
      descriptorEnd i ≤ outputStart i) :
    linkedExecute kernel planner helper i s = some .continued := by
  obtain ⟨firstA, firstB⟩ := firstEndpoints i
  obtain ⟨secondA, secondB⟩ := secondEndpoints i
  have firstClear : BootOverlap.spec (firstArgs i) = 0 := by
    have h := BootOverlap.linkedClear callee (firstArgs i) s
      (by rw [firstA]; exact valid.entry.planNoWrap)
      (by rw [firstB]; exact valid.descriptor.endNoWrap)
      (by rw [firstA, firstB]; exact planSeparate)
    rw [BootOverlap.linkedRun_refines callee] at h
    injection h with result
    exact result
  have secondClear : BootOverlap.spec (secondArgs i) = 0 := by
    have h := BootOverlap.linkedClear callee (secondArgs i) s
      (by rw [secondA]; exact valid.rangesEndNoWrap)
      (by rw [secondB]; exact valid.descriptor.endNoWrap)
      (by rw [secondA, secondB]; exact arraySeparate)
    rw [BootOverlap.linkedRun_refines callee] at h
    injection h with result
    exact result
  have hLinked := linkedExecute_refines calls callee i s
  rw [hLinked.1]
  simp [expectedOutcome, firstClear, secondClear]

/-- A plan/descriptor overlap rejects at the first CALL/JNZ pair. -/
theorem linkedExecute_rejects_plan_overlap {kernel : List Nat}
    {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State)
    (valid : Valid i)
    (overlapLeft : planStart i < descriptorEnd i)
    (overlapRight : descriptorStart i < planStart i + 88) :
    linkedExecute kernel planner helper i s = some (.rejected 1) := by
  obtain ⟨firstA, firstB⟩ := firstEndpoints i
  have firstOverlap : BootOverlap.spec (firstArgs i) = 1 := by
    have h := BootOverlap.linkedOverlap callee (firstArgs i) s
      (by rw [firstA]; exact valid.entry.planNoWrap)
      (by rw [firstB]; exact valid.descriptor.endNoWrap)
      (by rw [firstB]; exact overlapLeft)
      (by rw [firstA]; exact overlapRight)
    rw [BootOverlap.linkedRun_refines callee] at h
    injection h with result
    exact result
  have hLinked := linkedExecute_refines calls callee i s
  rw [hLinked.1]
  simp [expectedOutcome, firstOverlap]

/-- An output-array/descriptor overlap rejects at the second CALL/JNZ pair
provided the first plan/descriptor check has cleared. -/
theorem linkedExecute_rejects_array_overlap {kernel : List Nat}
    {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State)
    (valid : Valid i)
    (planSeparate : planStart i + 88 ≤ descriptorStart i ∨
      descriptorEnd i ≤ planStart i)
    (overlapLeft : outputStart i < descriptorEnd i)
    (overlapRight : descriptorStart i < outputEnd i) :
    linkedExecute kernel planner helper i s = some (.rejected 1) := by
  obtain ⟨firstA, firstB⟩ := firstEndpoints i
  obtain ⟨secondA, secondB⟩ := secondEndpoints i
  have firstClear : BootOverlap.spec (firstArgs i) = 0 := by
    have h := BootOverlap.linkedClear callee (firstArgs i) s
      (by rw [firstA]; exact valid.entry.planNoWrap)
      (by rw [firstB]; exact valid.descriptor.endNoWrap)
      (by rw [firstA, firstB]; exact planSeparate)
    rw [BootOverlap.linkedRun_refines callee] at h
    injection h with result
    exact result
  have secondOverlap : BootOverlap.spec (secondArgs i) = 1 := by
    have h := BootOverlap.linkedOverlap callee (secondArgs i) s
      (by rw [secondA]; exact valid.rangesEndNoWrap)
      (by rw [secondB]; exact valid.descriptor.endNoWrap)
      (by rw [secondB]; exact overlapLeft)
      (by rw [secondA]; exact overlapRight)
    rw [BootOverlap.linkedRun_refines callee] at h
    injection h with result
    exact result
  have hLinked := linkedExecute_refines calls callee i s
  rw [hLinked.1]
  simp [expectedOutcome, firstClear, secondOverlap]

end ProjectAssembly.BootPlannerDescriptorOverlap
