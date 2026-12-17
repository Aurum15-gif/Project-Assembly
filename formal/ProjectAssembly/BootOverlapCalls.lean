import ProjectAssembly.BootOverlap

namespace ProjectAssembly.BootOverlapCalls

open ProjectAssembly.Ext4
open ProjectAssembly.BootAllocation
open ProjectAssembly.BootOverlap

/-- Array bounds stores and the first three planner overlap calls,
including each TEST/JNE after the call. -/
def listing : List (List Nat) :=
  [[0x48, 0x89, 0x04, 0x24],
   [0x48, 0x89, 0x54, 0x24, 0x08],
   [0x48, 0x89, 0xc7],
   [0x48, 0x89, 0xd6],
   [0x48, 0x29, 0xfe],
   [0x48, 0x89, 0xda],
   [0xb9, 0x78, 0x00, 0x00, 0x00],
   [0xe8, 0x61, 0xf5, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xce, 0x0a, 0x00, 0x00],
   [0x48, 0x8b, 0x3c, 0x24],
   [0x48, 0x8b, 0x74, 0x24, 0x08],
   [0x48, 0x29, 0xfe],
   [0x48, 0x8b, 0x54, 0x24, 0x20],
   [0xb9, 0x58, 0x00, 0x00, 0x00],
   [0xe8, 0x3e, 0xf5, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xab, 0x0a, 0x00, 0x00],
   [0x48, 0x8b, 0x7c, 0x24, 0x20],
   [0xbe, 0x58, 0x00, 0x00, 0x00],
   [0x48, 0x89, 0xda],
   [0xb9, 0x78, 0x00, 0x00, 0x00],
   [0xe8, 0x1f, 0xf5, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x8c, 0x0a, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootOverlapCalls.hex") := by decide +kernel

theorem image_length : image.length = 105 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x144

structure Linked (kernel : List Nat) (planner helper reject : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 105 = image
  call1 : helper + 0xa9f = start planner + 31
  call2 : helper + 0xac2 = start planner + 66
  call3 : helper + 0xae1 = start planner + 97
  branch1 : start planner + 39 + 0xace = reject
  branch2 : start planner + 74 + 0xaab = reject
  branch3 : start planner + 105 + 0xa8c = reject

/-- Entry registers and the already saved plan pointer at RSP+32.
The initial RAX/RDX hold array start/exclusive end, RBX the context.
The first two stores materialize the array bounds in local slots.
The stable frame and successful CALL/RET stack behavior are premises. -/
structure Inputs where
  arrayStart : Nat
  arrayEnd : Nat
  contextPtr : Nat
  savedPlan : Nat

def firstArgs (i : Inputs) : Args :=
  ⟨i.arrayStart, (i.arrayEnd + word64Modulus - i.arrayStart) % word64Modulus,
    i.contextPtr, 120⟩

def secondArgs (i : Inputs) : Args :=
  ⟨i.arrayStart, (i.arrayEnd + word64Modulus - i.arrayStart) % word64Modulus,
    i.savedPlan, 88⟩

def thirdArgs (i : Inputs) : Args :=
  ⟨i.savedPlan, 88, i.contextPtr, 120⟩

inductive Outcome where
  | rejected (status : Nat)
  | continued
  deriving DecidableEq, Repr

/-- The modeled CALL/TEST/JNE sequence short-circuits on any nonzero
helper result. The result reports the helper status, not the eventual
planner error code. No writes outside the two locals and CALL return
slot are modeled; their physical memory effects are not proved. -/
def execute (kernel : List Nat) (helper : Nat) (i : Inputs) (s : State) :
    Option Outcome :=
  match linkedRun kernel helper (firstArgs i) s with
  | none => none
  | some a =>
    if a ≠ 0 then some (.rejected a)
    else
      match linkedRun kernel helper (secondArgs i) s with
      | none => none
      | some b =>
        if b ≠ 0 then some (.rejected b)
        else
          match linkedRun kernel helper (thirdArgs i) s with
          | none => none
          | some c =>
            if c ≠ 0 then some (.rejected c) else some .continued

def linkedExecute (kernel : List Nat) (planner helper : Nat)
    (i : Inputs) (s : State) : Option Outcome :=
  if (kernel.drop (start planner)).take 105 = image then
    execute kernel helper i s
  else none

theorem execute_refines {kernel : List Nat} {helper : Nat}
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State) :
    execute kernel helper i s =
      some (if spec (firstArgs i) ≠ 0 then .rejected (spec (firstArgs i))
        else if spec (secondArgs i) ≠ 0 then .rejected (spec (secondArgs i))
        else if spec (thirdArgs i) ≠ 0 then .rejected (spec (thirdArgs i))
        else .continued) := by
  unfold execute
  rw [linkedRun_refines callee, linkedRun_refines callee, linkedRun_refines callee]
  by_cases h1 : spec (firstArgs i) ≠ 0
  · simp [h1]
  · by_cases h2 : spec (secondArgs i) ≠ 0
    · simp [h1, h2]
    · by_cases h3 : spec (thirdArgs i) ≠ 0 <;> simp [h1, h2, h3]

theorem execute_clear {kernel : List Nat} {helper : Nat}
    (i : Inputs) (s : State)
    (firstClear : linkedRun kernel helper (firstArgs i) s = some 0)
    (secondClear : linkedRun kernel helper (secondArgs i) s = some 0)
    (thirdClear : linkedRun kernel helper (thirdArgs i) s = some 0) :
    execute kernel helper i s = some .continued := by
  unfold execute
  rw [firstClear, secondClear, thirdClear]
  simp

theorem linkedExecute_refines {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper) (i : Inputs) (s : State) :
    linkedExecute kernel planner helper i s =
      some (if spec (firstArgs i) ≠ 0 then .rejected (spec (firstArgs i))
        else if spec (secondArgs i) ≠ 0 then .rejected (spec (secondArgs i))
        else if spec (thirdArgs i) ≠ 0 then .rejected (spec (thirdArgs i))
        else .continued) := by
  change (if (kernel.drop (start planner)).take 105 = image then
      execute kernel helper i s else none) = _
  rw [calls.bytes]
  exact execute_refines callee i s

def staticInputs (layout : Layout) (base : Nat) : Inputs :=
  ⟨base + layout.arrayOffset, base + layout.arrayOffset + 12480,
    base + layout.contextOffset, base + layout.planOffset⟩

theorem staticArgs (layout : Layout) (base : Nat) :
    firstArgs (staticInputs layout base) =
      ⟨base + layout.arrayOffset, 12480, base + layout.contextOffset, 120⟩ ∧
    secondArgs (staticInputs layout base) =
      ⟨base + layout.arrayOffset, 12480, base + layout.planOffset, 88⟩ ∧
    thirdArgs (staticInputs layout base) =
      ⟨base + layout.planOffset, 88, base + layout.contextOffset, 120⟩ := by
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
  refine ⟨?_, ?_, rfl⟩
  · change Args.mk (base + layout.arrayOffset)
      ((base + layout.arrayOffset + 12480 + word64Modulus -
        (base + layout.arrayOffset)) % word64Modulus)
      (base + layout.contextOffset) 120 =
      Args.mk (base + layout.arrayOffset) 12480
        (base + layout.contextOffset) 120
    rw [h]
  · change Args.mk (base + layout.arrayOffset)
      ((base + layout.arrayOffset + 12480 + word64Modulus -
        (base + layout.arrayOffset)) % word64Modulus)
      (base + layout.planOffset) 88 =
      Args.mk (base + layout.arrayOffset) 12480
        (base + layout.planOffset) 88
    rw [h]

theorem linkedStaticCalls_clear {kernel : List Nat} {planner helper reject : Nat}
    (calls : Linked kernel planner helper reject)
    (callee : BootOverlap.Linked kernel helper)
    (layout : Layout) (base : Nat) (s : State)
    (bound : base + layout.bssEnd < word64Modulus) :
    linkedExecute kernel planner helper (staticInputs layout base) s = some .continued := by
  obtain ⟨a, b, c⟩ := staticArgs layout base
  obtain ⟨ha, hb, hc⟩ := staticChecks_clear callee layout base s bound
  have hclear : execute kernel helper (staticInputs layout base) s = some .continued := by
    apply execute_clear
    · simpa only [a] using ha
    · simpa only [b] using hb
    · simpa only [c] using hc
  change (if (kernel.drop (start planner)).take 105 = image then
      execute kernel helper (staticInputs layout base) s else none) = some .continued
  rw [calls.bytes]
  exact hclear

end ProjectAssembly.BootOverlapCalls
