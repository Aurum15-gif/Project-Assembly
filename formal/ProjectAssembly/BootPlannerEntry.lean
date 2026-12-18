import ProjectAssembly.BootOverlapCalls

namespace ProjectAssembly.BootPlannerEntry

open ProjectAssembly.Ext4

/-- The planner entry guards, callee-saved frame, initial context loads,
plan-pointer validation, and the first saved local. -/
def listing : List (List Nat) :=
  [[0x48, 0x85, 0xff],
   [0x0f, 0x84, 0x8b, 0x0c, 0x00, 0x00],
   [0x48, 0xf7, 0xc7, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x7e, 0x0c, 0x00, 0x00],
   [0x53], [0x55], [0x41, 0x54], [0x41, 0x55], [0x41, 0x56], [0x41, 0x57],
   [0x48, 0x83, 0xec, 0x38],
   [0x48, 0x89, 0xfb],
   [0x31, 0xed],
   [0x83, 0x7b, 0x6c, 0x01],
   [0x0f, 0x85, 0x06, 0x0c, 0x00, 0x00],
   [0x48, 0x83, 0x7b, 0x70, 0x00],
   [0x0f, 0x85, 0xfb, 0x0b, 0x00, 0x00],
   [0x4c, 0x8b, 0x23],
   [0x4c, 0x8b, 0x6b, 0x08],
   [0x4c, 0x8b, 0x73, 0x10],
   [0x4c, 0x8b, 0x7b, 0x18],
   [0x48, 0x8b, 0x43, 0x48],
   [0x48, 0x85, 0xc0],
   [0x0f, 0x84, 0xdf, 0x0b, 0x00, 0x00],
   [0x48, 0xa9, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0xd3, 0x0b, 0x00, 0x00],
   [0x48, 0x89, 0xc2],
   [0x48, 0x83, 0xc2, 0x58],
   [0x0f, 0x82, 0xc6, 0x0b, 0x00, 0x00],
   [0x48, 0x89, 0x44, 0x24, 0x20]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerEntry.hex") := by decide +kernel

theorem image_length : image.length = 120 := by decide +kernel

/-- Branch destinations are independently resolved by the native
post-link verifier against the local planner labels. -/
structure Linked (kernel : List Nat) (planner contextReject earlyReject : Nat) : Prop where
  bytes : (kernel.drop planner).take 120 = image
  earlyNull : planner + 9 + 0xc8b = earlyReject
  earlyAlignment : planner + 22 + 0xc7e = earlyReject
  contextFlags : planner + 51 + 0xc06 = contextReject
  contextReserved : planner + 62 + 0xbfb = contextReject
  planNull : planner + 90 + 0xbdf = contextReject
  planAlignment : planner + 102 + 0xbd3 = contextReject
  planOverflow : planner + 115 + 0xbc6 = contextReject

structure Context where
  bootInfo : Nat
  memoryMapInfo : Nat
  cachePolicyInfo : Nat
  targetPagingInfo : Nat
  planInfo : Nat
  flags : Nat
  reserved : Nat

structure Inputs where
  contextPtr : Nat
  entryRsp : Nat
  oldRbx : Nat
  oldRbp : Nat
  oldR12 : Nat
  oldR13 : Nat
  oldR14 : Nat
  oldR15 : Nat
  context : Context

/-- Stack pushes and the planner-pointer local are recorded as abstract
writes. Their physical mapped-byte effects are not part of this model. -/
structure Machine where
  rdi : Nat
  rbx : Nat
  rbp : Nat
  rax : Nat
  rdx : Nat
  r12 : Nat
  r13 : Nat
  r14 : Nat
  r15 : Nat
  rsp : Nat
  saved : List Nat
  localWrites : List (Nat × Nat)
  carry : Bool
  deriving DecidableEq, Repr

def initial (i : Inputs) : Machine :=
  { rdi := i.contextPtr
    rbx := i.oldRbx
    rbp := i.oldRbp
    rax := 0
    rdx := 0
    r12 := i.oldR12
    r13 := i.oldR13
    r14 := i.oldR14
    r15 := i.oldR15
    rsp := i.entryRsp
    saved := []
    localWrites := []
    carry := false }

/-- PC offsets are relative to boot_map_plan_build. TEST/CMP and their
conditional branches are modeled together at the branch boundary; all
register loads, pushes, stack adjustments, arithmetic, and the local
store retain their instruction offsets. -/
def step (i : Inputs) (pc : Nat) (s : Machine) : Option (Nat × Machine) :=
  match pc with
  | 0 => some (3, s)
  | 3 => some (if s.rdi = 0 then 0xc94 else 9, s)
  | 9 => some (16, s)
  | 16 => some (if s.rdi % 8 = 0 then 22 else 0xc94, s)
  | 22 => some (23, { s with rsp := s.rsp - 8, saved := s.rbx :: s.saved })
  | 23 => some (24, { s with rsp := s.rsp - 8, saved := s.rbp :: s.saved })
  | 24 => some (26, { s with rsp := s.rsp - 8, saved := s.r12 :: s.saved })
  | 26 => some (28, { s with rsp := s.rsp - 8, saved := s.r13 :: s.saved })
  | 28 => some (30, { s with rsp := s.rsp - 8, saved := s.r14 :: s.saved })
  | 30 => some (32, { s with rsp := s.rsp - 8, saved := s.r15 :: s.saved })
  | 32 => some (36, { s with rsp := s.rsp - 56 })
  | 36 => some (39, { s with rbx := s.rdi })
  | 39 => some (41, { s with rbp := 0 })
  | 41 => some (45, s)
  | 45 => some (if i.context.flags = 1 then 51 else 0xc39, s)
  | 51 => some (56, s)
  | 56 => some (if i.context.reserved = 0 then 62 else 0xc39, s)
  | 62 => some (65, { s with r12 := i.context.bootInfo })
  | 65 => some (69, { s with r13 := i.context.memoryMapInfo })
  | 69 => some (73, { s with r14 := i.context.cachePolicyInfo })
  | 73 => some (77, { s with r15 := i.context.targetPagingInfo })
  | 77 => some (81, { s with rax := i.context.planInfo })
  | 81 => some (84, s)
  | 84 => some (if s.rax = 0 then 0xc39 else 90, s)
  | 90 => some (96, s)
  | 96 => some (if s.rax % 8 = 0 then 102 else 0xc39, s)
  | 102 => some (105, { s with rdx := s.rax })
  | 105 =>
      let total := s.rdx + 88
      some (109, { s with
        rdx := total % word64Modulus
        carry := decide (word64Modulus ≤ total) })
  | 109 => some (if s.carry then 0xc39 else 115, s)
  | 115 => some (120, { s with
      localWrites := (s.rsp + 32, s.rax) :: s.localWrites })
  | _ => none

/-- Return at the end of this certified slice or at either external
rejection label. The handlers themselves are outside the slice. -/
def run (i : Inputs) : Nat → Nat → Machine → Option (Nat × Machine)
  | 0, _, _ => none
  | fuel + 1, pc, s =>
      if pc = 120 ∨ pc = 0xc94 ∨ pc = 0xc39 then some (pc, s)
      else
        match step i pc s with
        | none => none
        | some (next, t) => run i fuel next t

def finalRsp (sp : Nat) : Nat :=
  sp - 8 - 8 - 8 - 8 - 8 - 8 - 56

def acceptedState (i : Inputs) : Machine :=
  { (initial i) with
    rbx := i.contextPtr
    rbp := 0
    rax := i.context.planInfo
    rdx := i.context.planInfo + 88
    r12 := i.context.bootInfo
    r13 := i.context.memoryMapInfo
    r14 := i.context.cachePolicyInfo
    r15 := i.context.targetPagingInfo
    rsp := finalRsp i.entryRsp
    saved := [i.oldR15, i.oldR14, i.oldR13, i.oldR12, i.oldRbp, i.oldRbx]
    localWrites := [(finalRsp i.entryRsp + 32, i.context.planInfo)]
    carry := false }

theorem run_accepts (i : Inputs)
    (contextNonzero : i.contextPtr ≠ 0)
    (contextAligned : i.contextPtr % 8 = 0)
    (contextValid : i.context.flags = 1)
    (reservedZero : i.context.reserved = 0)
    (planNonzero : i.context.planInfo ≠ 0)
    (planAligned : i.context.planInfo % 8 = 0)
    (planNoWrap : i.context.planInfo + 88 < word64Modulus)
    (stackRoom : 104 ≤ i.entryRsp) :
    run i 40 0 (initial i) = some (120, acceptedState i) ∧
      finalRsp i.entryRsp = i.entryRsp - 104 := by
  have sumMod : (i.context.planInfo + 88) % word64Modulus =
      i.context.planInfo + 88 := Nat.mod_eq_of_lt planNoWrap
  have noCarry : ¬ word64Modulus ≤ i.context.planInfo + 88 := by omega
  have noCarryDecide :
      decide (word64Modulus ≤ i.context.planInfo + 88) = false := by
    simp [noCarry]
  constructor
  · simp [run, step, initial, acceptedState, finalRsp,
      contextNonzero, contextAligned, contextValid, reservedZero,
      planNonzero, planAligned, sumMod, noCarryDecide]
  · unfold finalRsp
    omega

theorem run_null_context (i : Inputs)
    (contextNull : i.contextPtr = 0) :
    run i 3 0 (initial i) = some (0xc94, initial i) := by
  simp [run, step, initial, contextNull]

theorem run_misaligned_context (i : Inputs)
    (contextNonzero : i.contextPtr ≠ 0)
    (contextMisaligned : i.contextPtr % 8 ≠ 0) :
    run i 5 0 (initial i) = some (0xc94, initial i) := by
  simp [run, step, initial, contextNonzero, contextMisaligned]

def linkedRun (kernel : List Nat) (planner : Nat)
    (i : Inputs) : Option (Nat × Machine) :=
  if (kernel.drop planner).take 120 = image then
    run i 40 0 (initial i)
  else none

theorem linkedAccepts {kernel : List Nat} {planner contextReject earlyReject : Nat}
    (linked : Linked kernel planner contextReject earlyReject) (i : Inputs)
    (contextNonzero : i.contextPtr ≠ 0)
    (contextAligned : i.contextPtr % 8 = 0)
    (contextValid : i.context.flags = 1)
    (reservedZero : i.context.reserved = 0)
    (planNonzero : i.context.planInfo ≠ 0)
    (planAligned : i.context.planInfo % 8 = 0)
    (planNoWrap : i.context.planInfo + 88 < word64Modulus)
    (stackRoom : 104 ≤ i.entryRsp) :
    linkedRun kernel planner i = some (120, acceptedState i) ∧
      planner + 0xc94 = earlyReject ∧ planner + 0xc39 = contextReject := by
  have hRun : linkedRun kernel planner i = some (120, acceptedState i) := by
    simp [linkedRun, linked.bytes, (run_accepts i contextNonzero contextAligned
      contextValid reservedZero planNonzero planAligned planNoWrap stackRoom).1]
  have hEarly := linked.earlyNull
  have hContext := linked.contextFlags
  constructor
  · exact hRun
  constructor <;> omega

theorem linkedRejectionTargets {kernel : List Nat}
    {planner contextReject earlyReject : Nat}
    (linked : Linked kernel planner contextReject earlyReject) :
    planner + 0xc94 = earlyReject ∧ planner + 0xc39 = contextReject := by
  have hEarly := linked.earlyNull
  have hContext := linked.contextFlags
  constructor <;> omega

theorem frameLayout (sp : Nat) (stackRoom : 104 ≤ sp)
    (sysvEntry : sp % 16 = 8) :
    finalRsp sp = sp - 104 ∧
    finalRsp sp % 16 = 0 ∧
    finalRsp sp + 32 = sp - 72 ∧
    sp - 104 ≤ sp - 72 ∧
    sp - 72 + 8 ≤ sp - 48 := by
  unfold finalRsp
  omega

end ProjectAssembly.BootPlannerEntry
