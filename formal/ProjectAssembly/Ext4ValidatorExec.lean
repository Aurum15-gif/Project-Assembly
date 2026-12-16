import ProjectAssembly.Ext4AssemblyValidator
import ProjectAssembly.Ext4ValidatorLayout

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

/--
The subset of architectural state needed by the validator's null-pointer and
exclusive-end overflow guards. Registers are represented as unsigned naturals;
the width hypotheses below restrict the inputs to real x86-64 register values.
Only CF and ZF are retained because these guards use JE and JC/JB.
-/
structure GuardState where
  rdi : Nat
  rsi : Nat
  rax : Nat
  carry : Bool
  zero : Bool
  deriving DecidableEq, Repr

def initialGuardState (base size : Nat) : GuardState :=
  { rdi := base % word64Modulus, rsi := size % word64Modulus,
    rax := 0, carry := false, zero := false }

/-- The condition-code interpretation used by the encoded Jcc instructions. -/
def guardBranchTaken (condition : Condition) (state : GuardState) : Bool :=
  match condition with
  | .below => state.carry
  | .equal => state.zero
  | .notEqual => !state.zero
  | .above => !state.carry && !state.zero

/--
Architectural effects for the three scalar instructions used by the guards.
Unsupported operations deliberately have no semantics in this partial
interpreter; later milestones extend it rather than silently approximating them.
-/
def executeGuardScalar (op : Op) (state : GuardState) : Option GuardState :=
  match op with
  | .testRdi =>
      some { state with carry := false, zero := decide (state.rdi = 0) }
  | .movRaxRdi =>
      some { state with rax := state.rdi }
  | .addRaxRsi =>
      let total := state.rax + state.rsi
      let result := total % word64Modulus
      some { state with
        rax := result
        carry := decide (word64Modulus ≤ total)
        zero := decide (result = 0) }
  | _ => none

/-- Execute one instruction fetched from the M510 typed linked-code listing. -/
def executeGuardAt (pc : Nat) (state : GuardState) :
    Option (Nat × GuardState) :=
  match fetch pc with
  | none => none
  | some line =>
      match line.op with
      | .jcc condition _ target =>
          some (if guardBranchTaken condition state then target else line.after, state)
      | op =>
          (executeGuardScalar op state).map fun next => (line.after, next)

/-- Execute the exact TEST/JZ pair at the validator entry. -/
def nullGuardExecution (base size : Nat) : Option (Nat × GuardState) := do
  let (pc, afterTest) ← executeGuardAt 0 (initialGuardState base size)
  executeGuardAt pc afterTest

/-- Execute MOV RAX,RDI; ADD RAX,RSI; JC .invalid from the linked listing. -/
def endAddressGuardExecution (base size : Nat) :
    Option (Nat × GuardState) := do
  let (pcAfterMove, afterMove) ←
    executeGuardAt 0x39 (initialGuardState base size)
  let (pcAfterAdd, afterAdd) ← executeGuardAt pcAfterMove afterMove
  executeGuardAt pcAfterAdd afterAdd

/-- These are the exact typed instructions at the linked validator offsets. -/
theorem fetch_test_rdi :
    fetch 0 = some ⟨0, .testRdi⟩ := by decide +kernel

theorem fetch_null_je :
    fetch 3 = some ⟨3, .jcc .equal .near 0x110⟩ := by decide +kernel

theorem fetch_move_base :
    fetch 0x39 = some ⟨0x39, .movRaxRdi⟩ := by decide +kernel

theorem fetch_add_size :
    fetch 0x3c = some ⟨0x3c, .addRaxRsi⟩ := by decide +kernel

theorem fetch_add_jc :
    fetch 0x3f = some ⟨0x3f, .jcc .below .near 0x110⟩ := by decide +kernel

/--
TEST RDI,RDI followed by JE .invalid reaches the invalid block exactly for
a null base. The theorem executes the two instructions fetched from M510's
listing; it is not a separately written Boolean guard model.
-/
theorem nullGuardExecution_exact (base size : Nat) :
    nullGuardExecution base size =
      some (if base % word64Modulus = 0 then 0x110 else 0x09,
        { initialGuardState base size with
          carry := false, zero := decide (base % word64Modulus = 0) }) := by
  simp [nullGuardExecution, executeGuardAt, fetch_test_rdi, fetch_null_je,
    executeGuardScalar, guardBranchTaken, initialGuardState,
    Line.after, Line.bytes, Op.encode, little32, displacement, Distance.modulus]

theorem nullGuardExecution_refines (base size : Nat)
    (hbase : base < word64Modulus) :
    (nullGuardExecution base size).map Prod.fst =
      some (if base = 0 then 0x110 else 0x09) := by
  simp [nullGuardExecution_exact, Nat.mod_eq_of_lt hbase]

/--
ADD RAX,RSI sets CF exactly when the unsigned 64-bit exclusive end wraps.
This is the same carry predicate used by M509's entry-guard specification.
-/
theorem addCarry64_machine_flag (base size : Nat) :
    addCarry64 base size =
      decide (word64Modulus ≤ base % word64Modulus + size % word64Modulus) := by
  rfl

/--
The linked MOV/ADD/JC sequence rejects exactly the wrapping exclusive-end
case. The resulting RAX is the architectural low 64-bit sum.
-/
theorem endAddressGuardExecution_exact (base size : Nat) :
    endAddressGuardExecution base size =
      some (if word64Modulus ≤ base % word64Modulus + size % word64Modulus
          then 0x110 else 0x45,
        { initialGuardState base size with
          rax := (base % word64Modulus + size % word64Modulus) % word64Modulus
          carry := decide (word64Modulus ≤ base % word64Modulus + size % word64Modulus)
          zero := decide ((base % word64Modulus + size % word64Modulus) %
            word64Modulus = 0) }) := by
  simp [endAddressGuardExecution, executeGuardAt, fetch_move_base,
    fetch_add_size, fetch_add_jc, executeGuardScalar, guardBranchTaken,
    initialGuardState, Line.after, Line.bytes, Op.encode, little32,
    displacement, Distance.modulus]

theorem endAddressGuardExecution_refines (base size : Nat) :
    (endAddressGuardExecution base size).map Prod.fst =
      some (if addCarry64 base size then 0x110 else 0x45) := by
  simp [endAddressGuardExecution_exact, addCarry64]

/--
The linked-byte premise from M510 applies to each instruction executed above.
Consequently these value-level results concern the certified kernel interval,
not merely an unrelated copy of the opcode sequence.
-/
theorem linked_fetch_test_rdi {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop base).take 3 = [0x48, 0x85, 0xff] := by
  have h := linked_fetch linked fetch_test_rdi
  simpa [Line.bytes, Op.encode] using h

theorem linked_fetch_null_je {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 3)).take 6 =
      (⟨3, .jcc .equal .near 0x110⟩ : Line).bytes := by
  exact linked_fetch linked fetch_null_je

theorem linked_fetch_move_base {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x39)).take 3 = [0x48, 0x89, 0xf8] := by
  have h := linked_fetch linked fetch_move_base
  simpa [Line.bytes, Op.encode] using h

theorem linked_fetch_add_size {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x3c)).take 3 = [0x48, 0x01, 0xf0] := by
  have h := linked_fetch linked fetch_add_size
  simpa [Line.bytes, Op.encode] using h

theorem linked_fetch_add_jc {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x3f)).take 6 =
      (⟨0x3f, .jcc .below .near 0x110⟩ : Line).bytes := by
  exact linked_fetch linked fetch_add_jc

end ProjectAssembly.Ext4.Validator
