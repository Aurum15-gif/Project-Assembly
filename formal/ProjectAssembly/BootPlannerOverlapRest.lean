import ProjectAssembly.BootOverlapCalls
import ProjectAssembly.BootPlannerPreflight

namespace ProjectAssembly.BootPlannerOverlapRest

open ProjectAssembly.Ext4
open ProjectAssembly.BootAllocation
open ProjectAssembly.BootOverlap
open ProjectAssembly.BootOverlapCalls

/-- The eight remaining planner overlap calls, from the saved plan against
the four source records to the output range array against those records. -/
def listing : List (List Nat) :=
  [[0x48, 0x8b, 0x7c, 0x24, 0x20],
   [0xbe, 0x58, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xe2],
   [0xb9, 0xb0, 0x00, 0x00, 0x00],
   [0xe8, 0x00, 0xf5, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x6d, 0x0a, 0x00, 0x00],
   [0x48, 0x8b, 0x7c, 0x24, 0x20],
   [0xbe, 0x58, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xea],
   [0xb9, 0x68, 0x00, 0x00, 0x00],
   [0xe8, 0xe1, 0xf4, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x4e, 0x0a, 0x00, 0x00],
   [0x48, 0x8b, 0x7c, 0x24, 0x20],
   [0xbe, 0x58, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xf2],
   [0xb9, 0x98, 0x00, 0x00, 0x00],
   [0xe8, 0xc2, 0xf4, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x2f, 0x0a, 0x00, 0x00],
   [0x48, 0x8b, 0x7c, 0x24, 0x20],
   [0xbe, 0x58, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xfa],
   [0xb9, 0x40, 0x00, 0x00, 0x00],
   [0xe8, 0xa3, 0xf4, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x10, 0x0a, 0x00, 0x00],
   [0x48, 0x8b, 0x04, 0x24],
   [0x48, 0x89, 0xc7],
   [0x48, 0x8b, 0x74, 0x24, 0x08],
   [0x48, 0x29, 0xfe],
   [0x4c, 0x89, 0xe2],
   [0xb9, 0xb0, 0x00, 0x00, 0x00],
   [0xe8, 0x7f, 0xf4, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xec, 0x09, 0x00, 0x00],
   [0x48, 0x8b, 0x3c, 0x24],
   [0x48, 0x8b, 0x74, 0x24, 0x08],
   [0x48, 0x29, 0xfe],
   [0x4c, 0x89, 0xea],
   [0xb9, 0x68, 0x00, 0x00, 0x00],
   [0xe8, 0x5e, 0xf4, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xcb, 0x09, 0x00, 0x00],
   [0x48, 0x8b, 0x3c, 0x24],
   [0x48, 0x8b, 0x74, 0x24, 0x08],
   [0x48, 0x29, 0xfe],
   [0x4c, 0x89, 0xf2],
   [0xb9, 0x98, 0x00, 0x00, 0x00],
   [0xe8, 0x3d, 0xf4, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xaa, 0x09, 0x00, 0x00],
   [0x48, 0x8b, 0x3c, 0x24],
   [0x48, 0x8b, 0x74, 0x24, 0x08],
   [0x48, 0x29, 0xfe],
   [0x4c, 0x89, 0xfa],
   [0xb9, 0x40, 0x00, 0x00, 0x00],
   [0xe8, 0x1c, 0xf4, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x89, 0x09, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerOverlapRest.hex") := by decide +kernel

theorem image_length : image.length = 259 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x1ad

/-- All eight relative CALLs resolve to boot_map_ranges_overlap, and all
eight JNEs resolve to the planner's shared context-rejection label. -/
structure Linked (kernel : List Nat) (planner helper reject : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 259 = image
  call1 : helper + 0xb00 = start planner + 23
  call2 : helper + 0xb1f = start planner + 54
  call3 : helper + 0xb3e = start planner + 85
  call4 : helper + 0xb5d = start planner + 116
  call5 : helper + 0xb81 = start planner + 152
  call6 : helper + 0xba2 = start planner + 185
  call7 : helper + 0xbc3 = start planner + 218
  call8 : helper + 0xbe4 = start planner + 251
  branch1 : start planner + 31 + 0xa6d = reject
  branch2 : start planner + 62 + 0xa4e = reject
  branch3 : start planner + 93 + 0xa2f = reject
  branch4 : start planner + 124 + 0xa10 = reject
  branch5 : start planner + 160 + 0x9ec = reject
  branch6 : start planner + 193 + 0x9cb = reject
  branch7 : start planner + 226 + 0x9aa = reject
  branch8 : start planner + 259 + 0x989 = reject

structure Inputs where
  arrayStart : Nat
  arrayEnd : Nat
  savedPlan : Nat
  bootInfo : Nat
  memoryMapInfo : Nat
  cachePolicyInfo : Nat
  pagingInfo : Nat

def arrayBytes (i : Inputs) : Nat :=
  (i.arrayEnd + word64Modulus - i.arrayStart) % word64Modulus

def planBootArgs (i : Inputs) : Args := ⟨i.savedPlan, 88, i.bootInfo, 176⟩
def planMemoryMapArgs (i : Inputs) : Args := ⟨i.savedPlan, 88, i.memoryMapInfo, 104⟩
def planCacheArgs (i : Inputs) : Args := ⟨i.savedPlan, 88, i.cachePolicyInfo, 152⟩
def planPagingArgs (i : Inputs) : Args := ⟨i.savedPlan, 88, i.pagingInfo, 64⟩

def rangesBootArgs (i : Inputs) : Args := ⟨i.arrayStart, arrayBytes i, i.bootInfo, 176⟩
def rangesMemoryMapArgs (i : Inputs) : Args := ⟨i.arrayStart, arrayBytes i, i.memoryMapInfo, 104⟩
def rangesCacheArgs (i : Inputs) : Args := ⟨i.arrayStart, arrayBytes i, i.cachePolicyInfo, 152⟩
def rangesPagingArgs (i : Inputs) : Args := ⟨i.arrayStart, arrayBytes i, i.pagingInfo, 64⟩

structure NoOverlap (i : Inputs) : Prop where
  planBoot : spec (planBootArgs i) = 0
  planMemoryMap : spec (planMemoryMapArgs i) = 0
  planCache : spec (planCacheArgs i) = 0
  planPaging : spec (planPagingArgs i) = 0
  rangesBoot : spec (rangesBootArgs i) = 0
  rangesMemoryMap : spec (rangesMemoryMapArgs i) = 0
  rangesCache : spec (rangesCacheArgs i) = 0
  rangesPaging : spec (rangesPagingArgs i) = 0

def execute (kernel : List Nat) (helper : Nat) (i : Inputs) (s : State) :
    Option BootOverlapCalls.Outcome :=
  match linkedRun kernel helper (planBootArgs i) s with
  | none => none
  | some a =>
    if a ≠ 0 then some (.rejected a)
    else
      match linkedRun kernel helper (planMemoryMapArgs i) s with
      | none => none
      | some b =>
        if b ≠ 0 then some (.rejected b)
        else
          match linkedRun kernel helper (planCacheArgs i) s with
          | none => none
          | some c =>
            if c ≠ 0 then some (.rejected c)
            else
              match linkedRun kernel helper (planPagingArgs i) s with
              | none => none
              | some d =>
                if d ≠ 0 then some (.rejected d)
                else
                  match linkedRun kernel helper (rangesBootArgs i) s with
                  | none => none
                  | some e =>
                    if e ≠ 0 then some (.rejected e)
                    else
                      match linkedRun kernel helper (rangesMemoryMapArgs i) s with
                      | none => none
                      | some f =>
                        if f ≠ 0 then some (.rejected f)
                        else
                          match linkedRun kernel helper (rangesCacheArgs i) s with
                          | none => none
                          | some g =>
                            if g ≠ 0 then some (.rejected g)
                            else
                              match linkedRun kernel helper (rangesPagingArgs i) s with
                              | none => none
                              | some h =>
                                if h ≠ 0 then some (.rejected h) else some .continued

theorem execute_refines {kernel : List Nat} {helper : Nat}
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State) :
    execute kernel helper i s =
      some (if spec (planBootArgs i) ≠ 0 then .rejected (spec (planBootArgs i))
        else if spec (planMemoryMapArgs i) ≠ 0 then .rejected (spec (planMemoryMapArgs i))
        else if spec (planCacheArgs i) ≠ 0 then .rejected (spec (planCacheArgs i))
        else if spec (planPagingArgs i) ≠ 0 then .rejected (spec (planPagingArgs i))
        else if spec (rangesBootArgs i) ≠ 0 then .rejected (spec (rangesBootArgs i))
        else if spec (rangesMemoryMapArgs i) ≠ 0 then .rejected (spec (rangesMemoryMapArgs i))
        else if spec (rangesCacheArgs i) ≠ 0 then .rejected (spec (rangesCacheArgs i))
        else if spec (rangesPagingArgs i) ≠ 0 then .rejected (spec (rangesPagingArgs i))
        else .continued) := by
  unfold execute
  rw [linkedRun_refines callee, linkedRun_refines callee,
    linkedRun_refines callee, linkedRun_refines callee,
    linkedRun_refines callee, linkedRun_refines callee,
    linkedRun_refines callee, linkedRun_refines callee]
  by_cases h1 : spec (planBootArgs i) ≠ 0
  · simp [h1]
  · by_cases h2 : spec (planMemoryMapArgs i) ≠ 0
    · simp [h1, h2]
    · by_cases h3 : spec (planCacheArgs i) ≠ 0
      · simp [h1, h2, h3]
      · by_cases h4 : spec (planPagingArgs i) ≠ 0
        · simp [h1, h2, h3, h4]
        · by_cases h5 : spec (rangesBootArgs i) ≠ 0
          · simp [h1, h2, h3, h4, h5]
          · by_cases h6 : spec (rangesMemoryMapArgs i) ≠ 0
            · simp [h1, h2, h3, h4, h5, h6]
            · by_cases h7 : spec (rangesCacheArgs i) ≠ 0
              · simp [h1, h2, h3, h4, h5, h6, h7]
              · by_cases h8 : spec (rangesPagingArgs i) ≠ 0 <;>
                  simp [h1, h2, h3, h4, h5, h6, h7, h8]

theorem execute_clear {kernel : List Nat} {helper : Nat}
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State)
    (disjoint : NoOverlap i) :
    execute kernel helper i s = some .continued := by
  rw [execute_refines callee]
  simp [disjoint.planBoot, disjoint.planMemoryMap, disjoint.planCache,
    disjoint.planPaging, disjoint.rangesBoot, disjoint.rangesMemoryMap,
    disjoint.rangesCache, disjoint.rangesPaging]

def linkedExecute (kernel : List Nat) (planner helper : Nat)
    (i : Inputs) (s : State) : Option BootOverlapCalls.Outcome :=
  if (kernel.drop (start planner)).take 259 = image then
    execute kernel helper i s
  else none

theorem linkedCallTargets {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject) :
    helper + 0xb00 = start planner + 23 ∧
    helper + 0xb1f = start planner + 54 ∧
    helper + 0xb3e = start planner + 85 ∧
    helper + 0xb5d = start planner + 116 ∧
    helper + 0xb81 = start planner + 152 ∧
    helper + 0xba2 = start planner + 185 ∧
    helper + 0xbc3 = start planner + 218 ∧
    helper + 0xbe4 = start planner + 251 := by
  exact ⟨calls.call1, calls.call2, calls.call3, calls.call4,
    calls.call5, calls.call6, calls.call7, calls.call8⟩

theorem linkedBranchTarget {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper) :
    planner + 0xc39 = reject := by
  have h := calls.branch1
  unfold start at h
  omega

theorem linkedExecute_refines {kernel : List Nat}
    {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State) :
    linkedExecute kernel planner helper i s =
      some (if spec (planBootArgs i) ≠ 0 then .rejected (spec (planBootArgs i))
        else if spec (planMemoryMapArgs i) ≠ 0 then .rejected (spec (planMemoryMapArgs i))
        else if spec (planCacheArgs i) ≠ 0 then .rejected (spec (planCacheArgs i))
        else if spec (planPagingArgs i) ≠ 0 then .rejected (spec (planPagingArgs i))
        else if spec (rangesBootArgs i) ≠ 0 then .rejected (spec (rangesBootArgs i))
        else if spec (rangesMemoryMapArgs i) ≠ 0 then .rejected (spec (rangesMemoryMapArgs i))
        else if spec (rangesCacheArgs i) ≠ 0 then .rejected (spec (rangesCacheArgs i))
        else if spec (rangesPagingArgs i) ≠ 0 then .rejected (spec (rangesPagingArgs i))
        else .continued) ∧ planner + 0xc39 = reject := by
  constructor
  · change (if (kernel.drop (start planner)).take 259 = image then
        execute kernel helper i s else none) = _
    rw [calls.bytes]
    exact execute_refines callee i s
  · exact linkedBranchTarget calls

theorem linkedExecute_clear {kernel : List Nat}
    {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State)
    (disjoint : NoOverlap i) :
    linkedExecute kernel planner helper i s = some .continued ∧
    planner + 0xc39 = reject := by
  constructor
  · change (if (kernel.drop (start planner)).take 259 = image then
        execute kernel helper i s else none) = some .continued
    rw [calls.bytes]
    exact execute_clear callee i s disjoint
  · exact linkedBranchTarget calls

def staticInputs (layout : Layout) (base bootInfo memoryMapInfo cachePolicyInfo pagingInfo : Nat) :
    Inputs :=
  ⟨base + layout.arrayOffset, base + layout.arrayOffset + 12480,
    base + layout.planOffset, bootInfo, memoryMapInfo, cachePolicyInfo, pagingInfo⟩

/-- Lift the accepted M542 preflight registers into this call group's
array/plan inputs, retaining the four externally supplied record pointers. -/
def inputsFromPreflight (p : ProjectAssembly.BootPlannerPreflight.Inputs)
    (bootInfo memoryMapInfo cachePolicyInfo pagingInfo : Nat) : Inputs :=
  ⟨(ProjectAssembly.BootPlannerPreflight.readyState p).rax,
    (ProjectAssembly.BootPlannerPreflight.readyState p).rdx,
    p.entry.context.planInfo, bootInfo, memoryMapInfo, cachePolicyInfo, pagingInfo⟩

theorem inputsFromPreflight_static
    (p : ProjectAssembly.BootPlannerPreflight.Inputs) (layout : Layout) (base : Nat)
    (bootInfo memoryMapInfo cachePolicyInfo pagingInfo : Nat)
    (rangesBase : p.rangesPointer = base + layout.arrayOffset)
    (capacity : p.rangesCapacity = 520)
    (planBase : p.entry.context.planInfo = base + layout.planOffset) :
    inputsFromPreflight p bootInfo memoryMapInfo cachePolicyInfo pagingInfo =
      staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo := by
  simp [inputsFromPreflight, ProjectAssembly.BootPlannerPreflight.readyState,
    ProjectAssembly.BootPlannerPreflight.initial, rangesBase, capacity,
    planBase, staticInputs]

theorem staticArgs (layout : Layout) (base bootInfo memoryMapInfo cachePolicyInfo pagingInfo : Nat) :
    planBootArgs (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) =
      ⟨base + layout.planOffset, 88, bootInfo, 176⟩ ∧
    planMemoryMapArgs (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) =
      ⟨base + layout.planOffset, 88, memoryMapInfo, 104⟩ ∧
    planCacheArgs (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) =
      ⟨base + layout.planOffset, 88, cachePolicyInfo, 152⟩ ∧
    planPagingArgs (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) =
      ⟨base + layout.planOffset, 88, pagingInfo, 64⟩ ∧
    rangesBootArgs (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) =
      ⟨base + layout.arrayOffset, 12480, bootInfo, 176⟩ ∧
    rangesMemoryMapArgs (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) =
      ⟨base + layout.arrayOffset, 12480, memoryMapInfo, 104⟩ ∧
    rangesCacheArgs (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) =
      ⟨base + layout.arrayOffset, 12480, cachePolicyInfo, 152⟩ ∧
    rangesPagingArgs (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) =
      ⟨base + layout.arrayOffset, 12480, pagingInfo, 64⟩ := by
  have sub : base + layout.arrayOffset + 12480 + word64Modulus -
      (base + layout.arrayOffset) = 12480 + word64Modulus := by omega
  have bound : 12480 < word64Modulus := by decide
  have h : (base + layout.arrayOffset + 12480 + word64Modulus -
      (base + layout.arrayOffset)) % word64Modulus = 12480 := by
    rw [sub]
    calc
      (12480 + word64Modulus) % word64Modulus =
          (12480 % word64Modulus + word64Modulus % word64Modulus) % word64Modulus :=
        Nat.add_mod 12480 word64Modulus word64Modulus
      _ = 12480 := by
        simp only [Nat.mod_eq_of_lt bound, Nat.mod_self, Nat.add_zero]
  simp [planBootArgs, planMemoryMapArgs, planCacheArgs, planPagingArgs,
    rangesBootArgs, rangesMemoryMapArgs, rangesCacheArgs, rangesPagingArgs,
    staticInputs, arrayBytes, h]

theorem linkedAllOverlapCalls_clear {kernel : List Nat}
    {planner helper reject : Nat}
    (firstCalls : BootOverlapCalls.Linked kernel planner helper reject)
    (remainingCalls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper)
    (layout : Layout) (base bootInfo memoryMapInfo cachePolicyInfo pagingInfo : Nat)
    (s : State) (bound : base + layout.bssEnd < word64Modulus)
    (disjoint : NoOverlap (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo)) :
    BootOverlapCalls.linkedExecute kernel planner helper
      (BootOverlapCalls.staticInputs layout base) s = some .continued ∧
    linkedExecute kernel planner helper
      (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) s =
      some .continued ∧
    planner + 0xc39 = reject := by
  have first := BootOverlapCalls.linkedStaticCalls_clear firstCalls callee layout base s bound
  have rest := linkedExecute_clear remainingCalls callee
    (staticInputs layout base bootInfo memoryMapInfo cachePolicyInfo pagingInfo) s disjoint
  exact ⟨first, rest.1, rest.2⟩

end ProjectAssembly.BootPlannerOverlapRest
