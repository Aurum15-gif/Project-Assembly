import ProjectAssembly.Ext4ValidatorDecoder

namespace ProjectAssembly.Ext4.Validator

/-- A finite execution, ending just before the instruction at the final PC.
Each step must succeed, and its actual result feeds the next instruction. -/
inductive Trace (step : Nat → GuardState → Option (Nat × GuardState)) :
    Nat → GuardState → Nat → GuardState → Prop
  | refl {pc s} : Trace step pc s pc s
  | cons {pc s next t last u} :
      step pc s = some (next, t) → Trace step next t last u → Trace step pc s last u

variable {step : Nat → GuardState → Option (Nat × GuardState)}
  {pc next last : Nat} {s t u : GuardState}

theorem Trace.single (h : step pc s = some (next, t)) : Trace step pc s next t :=
  .cons h .refl

theorem Trace.trans (first : Trace step pc s next t) (rest : Trace step next t last u) :
    Trace step pc s last u := by
  induction first with
  | refl => exact rest
  | cons h _ ih => exact .cons h (ih rest)

/-- Execute only if the actual bytes of the currently fetched instruction
match the typed listing. The kernel offset is independent of the buffer. -/
def linkedStep (kernel : List Nat) (base : Nat) (memory : HeaderMemory)
    (pc : Nat) (s : GuardState) : Option (Nat × GuardState) := do
  let line ← fetch pc
  if (kernel.drop (base + pc)).take line.bytes.length = line.bytes then
    executeValidatorAt memory pc s
  else none

/-- The post-link certificate justifies the per-step check, including at
every repeated visit to a backward branch. -/
theorem linkedStep_eq {kernel : List Nat} {base : Nat} (h : Linked kernel base)
    (memory : HeaderMemory) :
    linkedStep kernel base memory = executeValidatorAt memory := by
  funext pc state
  unfold linkedStep
  cases hFetch : fetch pc with
  | none => simp [executeValidatorAt, hFetch]
  | some line => simp [linked_fetch h hFetch]

abbrev Steps (memory : HeaderMemory) := Trace (executeValidatorAt memory)

theorem Trace.linked {kernel : List Nat} {base : Nat} {memory : HeaderMemory}
    (run : Steps memory pc s next t) (h : Linked kernel base) :
    Trace (linkedStep kernel base memory) pc s next t := by
  rw [linkedStep_eq h]
  exact run

end ProjectAssembly.Ext4.Validator
