import ProjectAssembly.BootPlannerPreflight

namespace ProjectAssembly.BootSourceOverlap
open ProjectAssembly.Ext4
open ProjectAssembly.BootOverlap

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
      (include_str "BootSourceOverlap.hex") := by decide +kernel
theorem image_length : image.length = 259 := by decide +kernel
def start (planner : Nat) : Nat := planner + 429

/-- Native post-link checking independently resolves all CALL and JNE targets. -/
structure Linked (kernel : List Nat) (planner helper reject : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 259 = image
  call1 : helper + 2816 = start planner + 23
  branch1 : start planner + 31 + 2669 = reject
  call2 : helper + 2847 = start planner + 54
  branch2 : start planner + 62 + 2638 = reject
  call3 : helper + 2878 = start planner + 85
  branch3 : start planner + 93 + 2607 = reject
  call4 : helper + 2909 = start planner + 116
  branch4 : start planner + 124 + 2576 = reject
  call5 : helper + 2945 = start planner + 152
  branch5 : start planner + 160 + 2540 = reject
  call6 : helper + 2978 = start planner + 185
  branch6 : start planner + 193 + 2507 = reject
  call7 : helper + 3011 = start planner + 218
  branch7 : start planner + 226 + 2474 = reject
  call8 : helper + 3044 = start planner + 251
  branch8 : start planner + 259 + 2441 = reject

structure Inputs where
  plan : Nat
  arrayStart : Nat
  arrayEnd : Nat
  bootInfo : Nat
  memoryMap : Nat
  cachePolicy : Nat
  paging : Nat

def fromPreflight (i : BootPlannerPreflight.Inputs) : Inputs :=
  let s := BootPlannerPreflight.readyState i
  ⟨i.entry.context.planInfo, s.rax, s.rdx, s.r12, s.r13, s.r14, s.r15⟩

def arrayLength (i : Inputs) : Nat :=
  (i.arrayEnd + word64Modulus - i.arrayStart) % word64Modulus

/-- The four plan calls precede the four array calls. Stable locals and
callee-saved source registers across abstract CALL/RET are premises. -/
def arguments (i : Inputs) : List Args :=
  [⟨i.plan, 88, i.bootInfo, 176⟩,
   ⟨i.plan, 88, i.memoryMap, 104⟩,
   ⟨i.plan, 88, i.cachePolicy, 152⟩,
   ⟨i.plan, 88, i.paging, 64⟩,
   ⟨i.arrayStart, arrayLength i, i.bootInfo, 176⟩,
   ⟨i.arrayStart, arrayLength i, i.memoryMap, 104⟩,
   ⟨i.arrayStart, arrayLength i, i.cachePolicy, 152⟩,
   ⟨i.arrayStart, arrayLength i, i.paging, 64⟩]

def execute (kernel : List Nat) (helper : Nat) (s : State) :
    List Args → Option Nat
  | [] => some 0
  | a :: rest =>
    match linkedRun kernel helper a s with
    | none => none
    | some status => if status = 0 then execute kernel helper s rest else some status

def firstStatus : List Args → Nat
  | [] => 0
  | a :: rest => if spec a = 0 then firstStatus rest else spec a

theorem execute_refines {kernel : List Nat} {helper : Nat}
    (callee : BootOverlap.Linked kernel helper) (s : State) (args : List Args) :
    execute kernel helper s args = some (firstStatus args) := by
  induction args with
  | nil => rfl
  | cons a rest ih =>
    simp only [execute, linkedRun_refines callee, firstStatus]
    by_cases h : spec a = 0
    · simp [h, ih]
    · simp [h]

theorem firstStatus_clear (args : List Args) :
    firstStatus args = 0 ↔ ∀ a ∈ args, spec a = 0 := by
  induction args with
  | nil => simp [firstStatus]
  | cons a rest ih =>
    by_cases h : spec a = 0
    · simp [firstStatus, h, ih]
    · simp [firstStatus, h]

def linkedExecute (kernel : List Nat) (planner helper : Nat)
    (i : Inputs) (s : State) : Option Nat :=
  if (kernel.drop (start planner)).take 259 = image then
    execute kernel helper s (arguments i)
  else none

theorem linked_refines {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State) :
    linkedExecute kernel planner helper i s = some (firstStatus (arguments i)) ∧
    reject = planner + 0xc39 := by
  constructor
  · simp [linkedExecute, calls.bytes, execute_refines callee]
  · have h := calls.branch1
    unfold start at h
    omega

theorem linked_clear_iff {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State) :
    linkedExecute kernel planner helper i s = some 0 ↔
      ∀ a ∈ arguments i, spec a = 0 := by
  rw [(linked_refines calls callee i s).1]
  simp only [Option.some.injEq, firstStatus_clear]

theorem preflightArrayLength (i : BootPlannerPreflight.Inputs)
    (bound : i.rangesCapacity * 24 < word64Modulus) :
    arrayLength (fromPreflight i) = i.rangesCapacity * 24 := by
  change (i.rangesPointer + i.rangesCapacity * 24 + word64Modulus -
    i.rangesPointer) % word64Modulus = i.rangesCapacity * 24
  have h : i.rangesPointer + i.rangesCapacity * 24 + word64Modulus -
      i.rangesPointer = i.rangesCapacity * 24 + word64Modulus := by omega
  rw [h, Nat.add_mod]
  simp only [Nat.mod_eq_of_lt bound, Nat.mod_self, Nat.add_zero]

end ProjectAssembly.BootSourceOverlap
