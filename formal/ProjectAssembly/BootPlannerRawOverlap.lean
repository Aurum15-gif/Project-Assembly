import ProjectAssembly.BootPlannerRawMap
import ProjectAssembly.BootOverlapCalls

namespace ProjectAssembly.BootPlannerRawOverlap

open ProjectAssembly.Ext4
open ProjectAssembly.BootOverlap

def listing : List (List Nat) :=
  [[0x48, 0x8b, 0x7c, 0x24, 0x20],
   [0xbe, 0x58, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x54, 0x24, 0x28],
   [0x48, 0x8b, 0x4c, 0x24, 0x30],
   [0x48, 0x29, 0xd1],
   [0xe8, 0x34, 0xf3, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xa1, 0x08, 0x00, 0x00],
   [0x48, 0x8b, 0x3c, 0x24],
   [0x48, 0x8b, 0x74, 0x24, 0x08],
   [0x48, 0x29, 0xfe],
   [0x48, 0x8b, 0x54, 0x24, 0x28],
   [0x48, 0x8b, 0x4c, 0x24, 0x30],
   [0x48, 0x29, 0xd1],
   [0xe8, 0x0e, 0xf3, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x7b, 0x08, 0x00, 0x00],
   [0x48, 0x89, 0xdf],
   [0xbe, 0x78, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x54, 0x24, 0x28],
   [0x48, 0x8b, 0x4c, 0x24, 0x30],
   [0x48, 0x29, 0xd1],
   [0xe8, 0xec, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x59, 0x08, 0x00, 0x00],
   [0x4c, 0x89, 0xe7],
   [0xbe, 0xb0, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x54, 0x24, 0x28],
   [0x48, 0x8b, 0x4c, 0x24, 0x30],
   [0x48, 0x29, 0xd1],
   [0xe8, 0xca, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x37, 0x08, 0x00, 0x00],
   [0x4c, 0x89, 0xef],
   [0xbe, 0x68, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x54, 0x24, 0x28],
   [0x48, 0x8b, 0x4c, 0x24, 0x30],
   [0x48, 0x29, 0xd1],
   [0xe8, 0xa8, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x15, 0x08, 0x00, 0x00],
   [0x4c, 0x89, 0xf7],
   [0xbe, 0x98, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x54, 0x24, 0x28],
   [0x48, 0x8b, 0x4c, 0x24, 0x30],
   [0x48, 0x29, 0xd1],
   [0xe8, 0x86, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xf3, 0x07, 0x00, 0x00],
   [0x4c, 0x89, 0xff],
   [0xbe, 0x40, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x54, 0x24, 0x28],
   [0x48, 0x8b, 0x4c, 0x24, 0x30],
   [0x48, 0x29, 0xd1],
   [0xe8, 0x64, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xd1, 0x07, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerRawOverlap.hex") := by decide +kernel

theorem image_length : image.length = 244 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x374

structure Linked (kernel : List Nat) (planner helper reject : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 244 = image
  call1 : helper + 3276 = start planner + 28
  call2 : helper + 3314 = start planner + 66
  call3 : helper + 3348 = start planner + 100
  call4 : helper + 3382 = start planner + 134
  call5 : helper + 3416 = start planner + 168
  call6 : helper + 3450 = start planner + 202
  call7 : helper + 3484 = start planner + 236
  branch1 : start planner + 36 + 2209 = reject
  branch2 : start planner + 74 + 2171 = reject
  branch3 : start planner + 108 + 2137 = reject
  branch4 : start planner + 142 + 2103 = reject
  branch5 : start planner + 176 + 2069 = reject
  branch6 : start planner + 210 + 2035 = reject
  branch7 : start planner + 244 + 2001 = reject

structure Inputs where
  plan : Nat
  arrayStart : Nat
  arrayEnd : Nat
  context : Nat
  bootInfo : Nat
  memoryMapInfo : Nat
  cacheInfo : Nat
  pagingInfo : Nat
  rawStart : Nat
  rawEnd : Nat

def extent (lo hi : Nat) : Nat :=
  (hi + word64Modulus - lo) % word64Modulus

/-- CALL arguments in linked instruction order; the raw-map length is
recomputed from the two saved locals before every call. -/
def arguments (i : Inputs) : List Args :=
  let n := extent i.rawStart i.rawEnd
  [⟨i.plan, 88, i.rawStart, n⟩,
   ⟨i.arrayStart, extent i.arrayStart i.arrayEnd, i.rawStart, n⟩,
   ⟨i.context, 120, i.rawStart, n⟩,
   ⟨i.bootInfo, 176, i.rawStart, n⟩,
   ⟨i.memoryMapInfo, 104, i.rawStart, n⟩,
   ⟨i.cacheInfo, 152, i.rawStart, n⟩,
   ⟨i.pagingInfo, 64, i.rawStart, n⟩]

def execute (kernel : List Nat) (helper : Nat) (s : State) :
    List Args → Option BootOverlapCalls.Outcome
  | [] => some .continued
  | a :: rest =>
    match linkedRun kernel helper a s with
    | none => none
    | some r => if r ≠ 0 then some (.rejected r) else execute kernel helper s rest

def expected : List Args → BootOverlapCalls.Outcome
  | [] => .continued
  | a :: rest => if spec a ≠ 0 then .rejected (spec a) else expected rest

theorem execute_refines {kernel : List Nat} {helper : Nat}
    (callee : BootOverlap.Linked kernel helper) (s : State) (args : List Args) :
    execute kernel helper s args = some (expected args) := by
  induction args with
  | nil => rfl
  | cons a rest ih =>
    rw [execute, expected, linkedRun_refines callee]
    by_cases h : spec a ≠ 0
    · simp [h]
    · simp [h, ih]

theorem expected_clear (args : List Args)
    (clear : ∀ a ∈ args, spec a = 0) : expected args = .continued := by
  induction args with
  | nil => rfl
  | cons a rest ih =>
    have ha := clear a (by simp)
    have ht : ∀ b ∈ rest, spec b = 0 := by
      intro b hb
      exact clear b (by simp [hb])
    simp [expected, ha, ih ht]

def linkedExecute (kernel : List Nat) (planner helper : Nat)
    (i : Inputs) (s : State) : Option BootOverlapCalls.Outcome :=
  if (kernel.drop (start planner)).take 244 = image then
    execute kernel helper s (arguments i)
  else none

theorem linkedExecute_refines {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State) :
    linkedExecute kernel planner helper i s = some (expected (arguments i)) ∧
    planner + 0xc39 = reject := by
  constructor
  · simp [linkedExecute, calls.bytes, execute_refines callee]
  · have h := calls.branch1
    unfold start at h
    omega

theorem linkedExecute_clear {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State)
    (clear : ∀ a ∈ arguments i, spec a = 0) :
    linkedExecute kernel planner helper i s = some .continued := by
  rw [(linkedExecute_refines calls callee i s).1, expected_clear _ clear]

/-- The saved local and register values supplied by the prior accepted
preflight/header models. Physical stack accesses remain a premise. -/
def fromRaw (i : BootPlannerRawMap.Inputs) : Inputs :=
  ⟨i.preflight.entry.context.planInfo, i.preflight.rangesPointer,
   i.preflight.rangesPointer + i.preflight.rangesCapacity * 24,
   i.preflight.entry.contextPtr, i.preflight.entry.context.bootInfo,
   i.preflight.entry.context.memoryMapInfo, i.preflight.entry.context.cachePolicyInfo,
   i.preflight.entry.context.targetPagingInfo, i.bootInfo.memoryMapPointer,
   i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize⟩

theorem rawExtent (i : BootPlannerRawMap.Inputs) (valid : BootPlannerRawMap.Valid i) :
    extent (fromRaw i).rawStart (fromRaw i).rawEnd = i.bootInfo.memoryMapSize := by
  have bound := valid.mapEndNoWrap
  have sizeBound : i.bootInfo.memoryMapSize < word64Modulus := by omega
  have h : i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize +
      word64Modulus - i.bootInfo.memoryMapPointer =
      i.bootInfo.memoryMapSize + word64Modulus := by omega
  change (i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize +
      word64Modulus - i.bootInfo.memoryMapPointer) % word64Modulus = _
  rw [h]
  calc
    (i.bootInfo.memoryMapSize + word64Modulus) % word64Modulus =
        (i.bootInfo.memoryMapSize % word64Modulus +
          word64Modulus % word64Modulus) % word64Modulus := Nat.add_mod _ _ _
    _ = _ := by simp only [Nat.mod_eq_of_lt sizeBound, Nat.mod_self, Nat.add_zero]

theorem acceptedLocals (i : BootPlannerRawMap.Inputs) (s : BootPlannerRawMap.Machine) :
    ((s.rsp + 40, (fromRaw i).rawStart) ∈ (BootPlannerRawMap.acceptedState i s).localWrites) ∧
    ((s.rsp + 48, (fromRaw i).rawEnd) ∈ (BootPlannerRawMap.acceptedState i s).localWrites) := by
  simp [fromRaw, BootPlannerRawMap.acceptedState]

end ProjectAssembly.BootPlannerRawOverlap
