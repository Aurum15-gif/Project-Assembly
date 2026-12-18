import ProjectAssembly.Ext4AssemblyValidator
import ProjectAssembly.Ext4ValidatorLayout

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

/--
The subset of architectural state needed by the validator's entry guards,
callee-saved prologue, record-loop prelude, remaining-span macro, header guard,
record address and return paths. Register inputs are unsigned 64-bit values; only CF and ZF are retained because the
modeled conditional branches consume those flags.
-/
structure GuardState where
  rdi : Nat
  rsi : Nat
  rdx : Nat
  rcx : Nat := 0
  r8 : Nat
  r9 : Nat
  rax : Nat
  rsp : Nat
  rbx : Nat
  rbp : Nat
  r12 : Nat
  r10 : Nat
  r11 : Nat
  saved : List (Saved × Nat)
  carry : Bool
  zero : Bool
  deriving DecidableEq, Repr

def initialGuardState (base size : Nat) : GuardState :=
  { rdi := base % word64Modulus, rsi := size % word64Modulus,
    rdx := 0, r8 := 0, r9 := 0, rax := 0, rsp := 0, rbx := 0, rbp := 0,
    r12 := 0, r10 := 0, r11 := 0, saved := [], carry := false, zero := false }

/-- The condition-code interpretation used by the encoded Jcc instructions. -/
def guardBranchTaken (condition : Condition) (state : GuardState) : Bool :=
  match condition with
  | .below => x86Jb { carry := state.carry, zero := state.zero }
  | .equal => state.zero
  | .notEqual => !state.zero
  | .above => x86Ja { carry := state.carry, zero := state.zero }

/--
Architectural effects for the scalar instructions covered by the current
verified validator slices. Unsupported operations deliberately have no
semantics in this partial interpreter; later milestones extend it rather
than silently approximating them.
-/
def decRsp64 (rsp : Nat) : Nat :=
  (rsp + word64Modulus - 8) % word64Modulus

def incRsp64 (rsp : Nat) : Nat :=
  (rsp + 8) % word64Modulus

def guardCmp64 (left right : Nat) : X86UnsignedCmp :=
  { carry := decide (left < right), zero := decide (left = right) }

def restoreSavedRegister (state : GuardState) (register : Saved) (value rsp : Nat)
    (rest : List (Saved × Nat)) : GuardState :=
  match register with
  | .rbx => { state with rsp := rsp, rbx := value, saved := rest }
  | .rbp => { state with rsp := rsp, rbp := value, saved := rest }
  | .r12 => { state with rsp := rsp, r12 := value, saved := rest }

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
  | .cmpRsi immediate =>
      let flags := guardCmp64 state.rsi immediate.val
      some { state with carry := flags.carry, zero := flags.zero }
  | .cmpR8d immediate =>
      let flags := x86Cmp32 state.r8 immediate.val
      some { state with carry := flags.carry, zero := flags.zero }
  | .cmpEdx immediate =>
      let flags := x86Cmp32 state.rdx immediate.val
      some { state with carry := flags.carry, zero := flags.zero }
  | .leaMask _ =>
      some { state with rax := sub32 state.rdx 1 }
  | .testEdxEax =>
      let result := and32 state.rdx state.rax
      some { state with carry := false, zero := decide (result = 0) }
  | .push register =>
      let value := match register with
        | .rbx => state.rbx
        | .rbp => state.rbp
        | .r12 => state.r12
      some { state with rsp := decRsp64 state.rsp, saved := (register, value) :: state.saved }
  | .movEbp immediate =>
      some { state with rbp := immediate.val }
  | .clearR10d =>
      some { state with r10 := 0 }
  | .cmpR10R9 =>
      let flags := guardCmp64 state.r10 state.r9
      some { state with carry := flags.carry, zero := flags.zero }
  | .clearEbp =>
      some { state with rbp := 0, carry := false, zero := true }
  | .cmpR10Rsi =>
      let flags := guardCmp64 state.r10 state.rsi
      some { state with carry := flags.carry, zero := flags.zero }
  | .andEaxR10d =>
      some { state with
        rax := and32 state.rax state.r10
        carry := false
        zero := decide (and32 state.rax state.r10 = 0) }
  | .movEbxEdx =>
      some { state with rbx := state.rdx % word32Modulus }
  | .subEbxEax =>
      some { state with
        rbx := sub32 state.rbx state.rax
        carry := (x86Cmp32 state.rbx state.rax).carry
        zero := (x86Cmp32 state.rbx state.rax).zero }
  | .movEaxEsi =>
      some { state with rax := state.rsi % word32Modulus }
  | .subEaxR10d =>
      some { state with
        rax := sub32 state.rax state.r10
        carry := (x86Cmp32 state.rax state.r10).carry
        zero := (x86Cmp32 state.rax state.r10).zero }
  | .cmpEbxEax =>
      let flags := x86Cmp32 state.rbx state.rax
      some { state with carry := flags.carry, zero := flags.zero }
  | .cmovaEbxEax =>
      let flags : X86UnsignedCmp := { carry := state.carry, zero := state.zero }
      some { state with rbx := if x86Ja flags then state.rax else state.rbx }
  | .cmpEbx immediate =>
      let flags := x86Cmp32 state.rbx immediate.val
      some { state with carry := flags.carry, zero := flags.zero }
  | .leaR11 =>
      some { state with r11 := (state.rdi + state.r10) % word64Modulus }
  | .movEaxEbp =>
      some { state with rax := state.rbp % word32Modulus }
  | .movEax immediate =>
      some { state with rax := immediate.val }
  | .pop register =>
      match state.saved with
      | (top, value) :: rest =>
          if top = register then
            some (restoreSavedRegister state register value (incRsp64 state.rsp) rest)
          else none
      | [] => none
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
  by_cases h : base % word64Modulus = 0 <;>
    simp [nullGuardExecution, executeGuardAt, fetch_test_rdi, fetch_null_je,
      executeGuardScalar, guardBranchTaken, initialGuardState, h,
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
    displacement, Distance.modulus, x86Jb]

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


/--
Run a finite instruction slice until it reaches either the invalid return
block or the next validated phase. A missing instruction or unsupported
operation fails closed with `none`.
-/
def runGuardUntil (fuel pc : Nat) (state : GuardState) :
    Option (Nat × GuardState) :=
  if pc = 0x110 ∨ pc = 0x2c then some (pc, state)
  else
    match fuel with
    | 0 => none
    | fuel + 1 =>
        match executeGuardAt pc state with
        | none => none
        | some (next, nextState) => runGuardUntil fuel next nextState

/-- Execute the actual block-size/power-of-two guard at offsets 0x09–0x2b. -/
def blockGuardExecution (block : Nat) : Option (Nat × GuardState) :=
  runGuardUntil 7 0x09
    { initialGuardState 1 0 with rdx := block % word32Modulus }

/-- Exact instruction identities for the block-size guard in the M510 listing. -/
theorem fetch_cmp_block_min :
    fetch 0x09 = some ⟨0x09, .cmpEdx 1024⟩ := by decide +kernel

theorem fetch_jb_block_min :
    fetch 0x0f = some ⟨0x0f, .jcc .below .near 0x110⟩ := by decide +kernel

theorem fetch_cmp_block_max :
    fetch 0x15 = some ⟨0x15, .cmpEdx 4096⟩ := by decide +kernel

theorem fetch_ja_block_max :
    fetch 0x1b = some ⟨0x1b, .jcc .above .near 0x110⟩ := by decide +kernel

theorem fetch_block_mask_lea :
    fetch 0x21 = some ⟨0x21, .leaMask false⟩ := by decide +kernel

theorem fetch_block_mask_test :
    fetch 0x24 = some ⟨0x24, .testEdxEax⟩ := by decide +kernel

theorem fetch_jne_block_mask :
    fetch 0x26 = some ⟨0x26, .jcc .notEqual .near 0x110⟩ := by decide +kernel

/-- Instruction-step lemmas keep execution tied to the typed listing. -/
@[simp] theorem executeGuardAt_cmp_block_min (state : GuardState) :
    executeGuardAt 0x09 state =
      some (0x0f, { state with
        carry := (x86Cmp32 state.rdx 1024).carry
        zero := (x86Cmp32 state.rdx 1024).zero }) := by
  have hImmediate : (1024 : Fin 4294967296).val = 1024 := by decide +kernel
  simp [executeGuardAt, fetch_cmp_block_min, executeGuardScalar,
    Line.after, Line.bytes, Op.encode, little32, hImmediate]

@[simp] theorem executeGuardAt_jb_block_min (state : GuardState) :
    executeGuardAt 0x0f state =
      some (if x86Jb { carry := state.carry, zero := state.zero }
        then 0x110 else 0x15, state) := by
  simp [executeGuardAt, fetch_jb_block_min, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, little32, displacement, Distance.modulus]

@[simp] theorem executeGuardAt_cmp_block_max (state : GuardState) :
    executeGuardAt 0x15 state =
      some (0x1b, { state with
        carry := (x86Cmp32 state.rdx 4096).carry
        zero := (x86Cmp32 state.rdx 4096).zero }) := by
  have hImmediate : (4096 : Fin 4294967296).val = 4096 := by decide +kernel
  simp [executeGuardAt, fetch_cmp_block_max, executeGuardScalar,
    Line.after, Line.bytes, Op.encode, little32, hImmediate]

@[simp] theorem executeGuardAt_ja_block_max (state : GuardState) :
    executeGuardAt 0x1b state =
      some (if x86Ja { carry := state.carry, zero := state.zero }
        then 0x110 else 0x21, state) := by
  simp [executeGuardAt, fetch_ja_block_max, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, little32, displacement, Distance.modulus]

@[simp] theorem executeGuardAt_block_mask_lea (state : GuardState) :
    executeGuardAt 0x21 state =
      some (0x24, { state with rax := sub32 state.rdx 1 }) := by
  simp [executeGuardAt, fetch_block_mask_lea, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_block_mask_test (state : GuardState) :
    executeGuardAt 0x24 state =
      some (0x26, { state with
        carry := false, zero := decide (and32 state.rdx state.rax = 0) }) := by
  simp [executeGuardAt, fetch_block_mask_test, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_jne_block_mask (state : GuardState) :
    executeGuardAt 0x26 state =
      some (if !state.zero then 0x110 else 0x2c, state) := by
  simp [executeGuardAt, fetch_jne_block_mask, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, little32, displacement, Distance.modulus]

/--
The seven linked instructions implementing EXT4_BLOCK_SIZE validation
reach scan setup exactly when M509's block guard accepts. EDX is the
architectural low 32-bit value. LEA subtraction wraps at 32 bits; the
preceding lower-bound branch proves it cannot underflow on any path reaching
TEST.
-/
theorem blockGuardExecution_refines (block : Nat)
    (hBlock : block < word32Modulus) :
    (blockGuardExecution block).map Prod.fst =
      some (if ext4BlockGuard block then 0x2c else 0x110) := by
  have hMin : 1024 < word32Modulus := by decide
  have hMax : 4096 < word32Modulus := by decide
  have hJb := x86Jb_cmp32_eq block 1024 hBlock hMin
  have hJa := x86Ja_cmp32_eq block 4096 hBlock hMax
  have hSub : block - 1 < word32Modulus := by omega
  have hMaskSub (hLower : 1024 ≤ block) :
      sub32 block 1 = truncate32 (block - 1) := by
    calc
      sub32 block 1 = block - 1 :=
        sub32_of_no_borrow hBlock (by omega)
      _ = truncate32 (block - 1) :=
        (truncate32_of_lt hSub).symm
  by_cases low : block < 1024
  · simp [blockGuardExecution, runGuardUntil, initialGuardState,
      Nat.mod_eq_of_lt hBlock, low, hJb, ext4BlockGuard]
  · by_cases high : 4096 < block
    · simp [blockGuardExecution, runGuardUntil, initialGuardState,
        Nat.mod_eq_of_lt hBlock, low, high, hJb, hJa, ext4BlockGuard]
    · have hLower : 1024 ≤ block := by omega
      have hSubMask := hMaskSub hLower
      by_cases mask : and32 block (truncate32 (block - 1)) = 0
      · simp [blockGuardExecution, runGuardUntil, initialGuardState,
          Nat.mod_eq_of_lt hBlock, low, high, hJb, hJa, hSubMask, mask,
          ext4BlockGuard]
      · simp [blockGuardExecution, runGuardUntil, initialGuardState,
          Nat.mod_eq_of_lt hBlock, low, high, hJb, hJa, hSubMask, mask,
          ext4BlockGuard, beq_iff_eq]

/-- Each instruction in the block guard is covered by M510's linked-byte premise. -/
theorem linked_fetch_cmp_block_min {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x09)).take 6 =
      (⟨0x09, .cmpEdx 1024⟩ : Line).bytes := by
  exact linked_fetch linked fetch_cmp_block_min

theorem linked_fetch_jb_block_min {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x0f)).take 6 =
      (⟨0x0f, .jcc .below .near 0x110⟩ : Line).bytes := by
  exact linked_fetch linked fetch_jb_block_min

theorem linked_fetch_cmp_block_max {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x15)).take 6 =
      (⟨0x15, .cmpEdx 4096⟩ : Line).bytes := by
  exact linked_fetch linked fetch_cmp_block_max

theorem linked_fetch_ja_block_max {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x1b)).take 6 =
      (⟨0x1b, .jcc .above .near 0x110⟩ : Line).bytes := by
  exact linked_fetch linked fetch_ja_block_max

theorem linked_fetch_block_mask_lea {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x21)).take 3 =
      (⟨0x21, .leaMask false⟩ : Line).bytes := by
  exact linked_fetch linked fetch_block_mask_lea

theorem linked_fetch_block_mask_test {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x24)).take 2 =
      (⟨0x24, .testEdxEax⟩ : Line).bytes := by
  exact linked_fetch linked fetch_block_mask_test

theorem linked_fetch_jne_block_mask {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x26)).take 6 =
      (⟨0x26, .jcc .notEqual .near 0x110⟩ : Line).bytes := by
  exact linked_fetch linked fetch_jne_block_mask


/--
A parameterized boundary runner for short linked instruction slices. It
stops at the invalid block or the caller-selected next phase and fails closed
if the instruction slice is incomplete. A separate address-only runner is
used when deliberately executing the invalid return block itself.
-/
def runGuardUntilBoundary (boundary fuel pc : Nat) (state : GuardState) :
    Option (Nat × GuardState) :=
  if pc = 0x110 ∨ pc = boundary then some (pc, state)
  else
    match fuel with
    | 0 => none
    | fuel + 1 =>
        match executeGuardAt pc state with
        | none => none
        | some (next, nextState) =>
            runGuardUntilBoundary boundary fuel next nextState

/-- Run to one exact address without treating the invalid block as a stop. -/
def runGuardUntilAddress (boundary fuel pc : Nat) (state : GuardState) :
    Option (Nat × GuardState) :=
  if pc = boundary then some (pc, state)
  else
    match fuel with
    | 0 => none
    | fuel + 1 =>
        match executeGuardAt pc state with
        | none => none
        | some (next, nextState) =>
            runGuardUntilAddress boundary fuel next nextState

/-- Execute CMP RSI,4194304; JA .invalid from the actual M510 listing. -/
def sizeGuardExecution (size : Nat) : Option (Nat × GuardState) :=
  runGuardUntilBoundary 0x39 2 0x2c (initialGuardState 1 size)

/-- Exact instruction identities for the cache-size guard. -/
theorem fetch_cmp_size_max :
    fetch 0x2c = some ⟨0x2c, .cmpRsi 4194304⟩ := by decide +kernel

theorem fetch_ja_size_max :
    fetch 0x33 = some ⟨0x33, .jcc .above .near 0x110⟩ := by decide +kernel

@[simp] theorem executeGuardAt_cmp_size_max (state : GuardState) :
    executeGuardAt 0x2c state =
      some (0x33, { state with
        carry := (guardCmp64 state.rsi 4194304).carry
        zero := (guardCmp64 state.rsi 4194304).zero }) := by
  have hImmediate : (4194304 : Fin 2147483648).val = 4194304 := by decide +kernel
  simp [executeGuardAt, fetch_cmp_size_max, executeGuardScalar,
    Line.after, Line.bytes, Op.encode, little32, hImmediate]

@[simp] theorem executeGuardAt_ja_size_max (state : GuardState) :
    executeGuardAt 0x33 state =
      some (if x86Ja { carry := state.carry, zero := state.zero }
        then 0x110 else 0x39, state) := by
  simp [executeGuardAt, fetch_ja_size_max, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, little32, displacement, Distance.modulus]

/--
The linked CMP/JA cache-size guard rejects sizes above 4 MiB and reaches the
overflow guard exactly for accepted sizes. The input is an unsigned 64-bit
RSI value, matching the precondition in M509's entry-guard refinement.
-/
theorem sizeGuardExecution_refines (size : Nat)
    (hSize : size < word64Modulus) :
    (sizeGuardExecution size).map Prod.fst =
      some (if size ≤ 4194304 then 0x39 else 0x110) := by
  have hJa : x86Ja (guardCmp64 size 4194304) = decide (4194304 < size) := by
    by_cases hLt : size < 4194304
    · have hNotGt : ¬ 4194304 < size := by omega
      simp [guardCmp64, x86Ja, hLt, hNotGt]
    · by_cases hEq : size = 4194304
      · have hNotGt : ¬ 4194304 < size := by omega
        simp [guardCmp64, x86Ja, hEq]
      · have hGt : 4194304 < size := by omega
        simp [guardCmp64, x86Ja, hLt, hEq, hGt]
  by_cases accepted : size ≤ 4194304
  · simp [sizeGuardExecution, runGuardUntilBoundary, initialGuardState,
      Nat.mod_eq_of_lt hSize, hJa, accepted]
  · have rejected : 4194304 < size := by omega
    simp [sizeGuardExecution, runGuardUntilBoundary, initialGuardState,
      Nat.mod_eq_of_lt hSize, hJa, accepted, rejected]

/-- The cache-size compare and branch are covered by M510's linked-byte premise. -/
theorem linked_fetch_cmp_size_max {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x2c)).take 7 =
      (⟨0x2c, .cmpRsi 4194304⟩ : Line).bytes := by
  exact linked_fetch linked fetch_cmp_size_max

theorem linked_fetch_ja_size_max {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x33)).take 6 =
      (⟨0x33, .jcc .above .near 0x110⟩ : Line).bytes := by
  exact linked_fetch linked fetch_ja_size_max


/-- Execute CMP R8D,1; JA .invalid from the actual M510 listing. -/
def fileTypeGuardExecution (flag : Nat) : Option (Nat × GuardState) :=
  runGuardUntilBoundary 0x4f 2 0x45
    { initialGuardState 1 0 with r8 := flag % word32Modulus }

/-- Exact instruction identities for the R8D FILETYPE guard. -/
theorem fetch_cmp_filetype :
    fetch 0x45 = some ⟨0x45, .cmpR8d 1⟩ := by decide +kernel

theorem fetch_ja_filetype :
    fetch 0x49 = some ⟨0x49, .jcc .above .near 0x110⟩ := by decide +kernel

@[simp] theorem executeGuardAt_cmp_filetype (state : GuardState) :
    executeGuardAt 0x45 state =
      some (0x49, { state with
        carry := (x86Cmp32 state.r8 1).carry
        zero := (x86Cmp32 state.r8 1).zero }) := by
  simp [executeGuardAt, fetch_cmp_filetype, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_ja_filetype (state : GuardState) :
    executeGuardAt 0x49 state =
      some (if x86Ja { carry := state.carry, zero := state.zero }
        then 0x110 else 0x4f, state) := by
  simp [executeGuardAt, fetch_ja_filetype, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, little32, displacement, Distance.modulus]

/--
The linked R8D CMP/JA guard reaches the validator prologue exactly for
FILETYPE values 0 and 1, matching M509's `!x86Ja (x86Cmp32 flag 1)`
entry predicate. The input is the architectural unsigned 32-bit R8D value.
-/
theorem fileTypeGuardExecution_refines (flag : Nat)
    (hFlag : flag < word32Modulus) :
    (fileTypeGuardExecution flag).map Prod.fst =
      some (if flag ≤ 1 then 0x4f else 0x110) := by
  have hJa := x86Ja_cmp32_eq flag 1 hFlag (by decide)
  by_cases accepted : flag ≤ 1
  · simp [fileTypeGuardExecution, runGuardUntilBoundary, initialGuardState,
      Nat.mod_eq_of_lt hFlag, hJa, accepted]
  · have rejected : 1 < flag := by omega
    simp [fileTypeGuardExecution, runGuardUntilBoundary, initialGuardState,
      Nat.mod_eq_of_lt hFlag, hJa, accepted, rejected]

/-- The FILETYPE compare and branch are covered by M510's linked-byte premise. -/
theorem linked_fetch_cmp_filetype {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x45)).take 4 =
      (⟨0x45, .cmpR8d 1⟩ : Line).bytes := by
  exact linked_fetch linked fetch_cmp_filetype

theorem linked_fetch_ja_filetype {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x49)).take 6 =
      (⟨0x49, .jcc .above .near 0x110⟩ : Line).bytes := by
  exact linked_fetch linked fetch_ja_filetype


/-- One 64-bit push decrements RSP with architectural wraparound. -/
theorem decRsp64_of_ge8 (rsp : Nat) (hLow : 8 ≤ rsp)
    (hBound : rsp < word64Modulus) :
    decRsp64 rsp = rsp - 8 := by
  unfold decRsp64
  have hEq : rsp + word64Modulus - 8 = word64Modulus + (rsp - 8) := by omega
  rw [hEq, Nat.add_mod]
  simp [Nat.mod_eq_of_lt (by omega : rsp - 8 < word64Modulus)]

/-- Execute the three callee-saved pushes and the two scan-register initializers. -/
def prologueExecution (entryRsp rbx rbp r12 : Nat) :
    Option (Nat × GuardState) :=
  runGuardUntilBoundary 0x5b 5 0x4f
    { initialGuardState 1 0 with
      rsp := entryRsp % word64Modulus
      rbx := rbx % word64Modulus
      rbp := rbp % word64Modulus
      r12 := r12 % word64Modulus }

/-- Execute the linked prologue from an arbitrary architectural entry state. -/
def prologueExecutionFromState (state : GuardState) :
    Option (Nat × GuardState) :=
  runGuardUntilBoundary 0x5b 5 0x4f state

/-- Exact instruction identities for the validator prologue. -/
theorem fetch_push_rbx :
    fetch 0x4f = some ⟨0x4f, .push .rbx⟩ := by decide +kernel

theorem fetch_push_rbp :
    fetch 0x50 = some ⟨0x50, .push .rbp⟩ := by decide +kernel

theorem fetch_push_r12 :
    fetch 0x51 = some ⟨0x51, .push .r12⟩ := by decide +kernel

theorem fetch_mov_ebp_two :
    fetch 0x53 = some ⟨0x53, .movEbp 2⟩ := by decide +kernel

theorem fetch_clear_r10d :
    fetch 0x58 = some ⟨0x58, .clearR10d⟩ := by decide +kernel

@[simp] theorem executeGuardAt_push_rbx (state : GuardState) :
    executeGuardAt 0x4f state =
      some (0x50, { state with
        rsp := decRsp64 state.rsp
        saved := (.rbx, state.rbx) :: state.saved }) := by
  simp [executeGuardAt, fetch_push_rbx, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_push_rbp (state : GuardState) :
    executeGuardAt 0x50 state =
      some (0x51, { state with
        rsp := decRsp64 state.rsp
        saved := (.rbp, state.rbp) :: state.saved }) := by
  simp [executeGuardAt, fetch_push_rbp, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_push_r12 (state : GuardState) :
    executeGuardAt 0x51 state =
      some (0x53, { state with
        rsp := decRsp64 state.rsp
        saved := (.r12, state.r12) :: state.saved }) := by
  simp [executeGuardAt, fetch_push_r12, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_mov_ebp_two (state : GuardState) :
    executeGuardAt 0x53 state =
      some (0x58, { state with rbp := 2 }) := by
  simp [executeGuardAt, fetch_mov_ebp_two, executeGuardScalar,
    Line.after, Line.bytes, Op.encode, little32]

@[simp] theorem executeGuardAt_clear_r10d (state : GuardState) :
    executeGuardAt 0x58 state =
      some (0x5b, { state with r10 := 0 }) := by
  simp [executeGuardAt, fetch_clear_r10d, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

/--
The actual linked prologue saves the incoming RBX/RBP/R12 values in push
order, adjusts RSP by 24 bytes, sets EBP to 2, and clears R10D. The RSP
precondition rules out underflow in this particular stack frame.
-/
theorem prologueExecution_refines (entryRsp rbx rbp r12 : Nat)
    (hRsp : entryRsp < word64Modulus)
    (hRbx : rbx < word64Modulus)
    (hRbp : rbp < word64Modulus)
    (hR12 : r12 < word64Modulus)
    (hStack : 24 ≤ entryRsp) :
    prologueExecution entryRsp rbx rbp r12 =
      some (0x5b, { initialGuardState 1 0 with
        rsp := entryRsp - 24
        rbx := rbx
        rbp := 2
        r12 := r12
        r10 := 0
        saved := [(.r12, r12), (.rbp, rbp), (.rbx, rbx)] }) := by
  have hDec1 : decRsp64 entryRsp = entryRsp - 8 :=
    decRsp64_of_ge8 entryRsp (by omega) hRsp
  have hDec2 : decRsp64 (entryRsp - 8) = entryRsp - 16 := by
    rw [decRsp64_of_ge8 (entryRsp - 8) (by omega) (by omega)]
    omega
  have hDec3 : decRsp64 (entryRsp - 16) = entryRsp - 24 := by
    rw [decRsp64_of_ge8 (entryRsp - 16) (by omega) (by omega)]
    omega
  simp [prologueExecution, runGuardUntilBoundary, initialGuardState,
    Nat.mod_eq_of_lt hRsp, Nat.mod_eq_of_lt hRbx, Nat.mod_eq_of_lt hRbp,
    Nat.mod_eq_of_lt hR12, hDec1, hDec2, hDec3]

/-- Three 8-byte pushes turn the SysV function-entry RSP alignment into 16-byte alignment. -/
theorem prologue_rsp_alignment (entryRsp : Nat)
    (hStack : 24 ≤ entryRsp) (hEntryAlignment : entryRsp % 16 = 8) :
    (entryRsp - 24) % 16 = 0 := by
  omega

/-- Every prologue instruction is covered by M510's linked-byte premise. -/
theorem linked_fetch_push_rbx {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x4f)).take 1 =
      (⟨0x4f, .push .rbx⟩ : Line).bytes := by
  exact linked_fetch linked fetch_push_rbx

theorem linked_fetch_push_rbp {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x50)).take 1 =
      (⟨0x50, .push .rbp⟩ : Line).bytes := by
  exact linked_fetch linked fetch_push_rbp

theorem linked_fetch_push_r12 {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x51)).take 2 =
      (⟨0x51, .push .r12⟩ : Line).bytes := by
  exact linked_fetch linked fetch_push_r12

theorem linked_fetch_mov_ebp_two {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x53)).take 5 =
      (⟨0x53, .movEbp 2⟩ : Line).bytes := by
  exact linked_fetch linked fetch_mov_ebp_two

theorem linked_fetch_clear_r10d {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x58)).take 3 =
      (⟨0x58, .clearR10d⟩ : Line).bytes := by
  exact linked_fetch linked fetch_clear_r10d


/-- Execute the success epilogue up to (but not including) RET. -/
def validEpilogueExecution (state : GuardState) :
    Option (Nat × GuardState) :=
  runGuardUntilBoundary 0x10f 4 0x109 state

/-- Execute the pre-prologue invalid return path up to (but not including) RET. -/
def invalidReturnExecution (entryRsp : Nat) :
    Option (Nat × GuardState) :=
  runGuardUntilAddress 0x115 1 0x110
    { initialGuardState 1 0 with rsp := entryRsp % word64Modulus }

/-- A RET reads its caller-provided return address and advances RSP. The
memory read itself is an explicit trusted boundary, not part of this model. -/
def executeReturnAt (pc : Nat) (state : GuardState) (returnAddress : Nat) :
    Option (Nat × GuardState) :=
  match fetch pc with
  | some line =>
      match line.op with
      | .ret => some (returnAddress, { state with rsp := incRsp64 state.rsp })
      | _ => none
  | none => none

/-- The full success path: verified prologue, epilogue, then abstract RET. -/
def validatorSuccessReturnExecution
    (entryRsp rbx rbp r12 returnAddress : Nat) :
    Option (Nat × GuardState) :=
  match prologueExecution entryRsp rbx rbp r12 with
  | some (_, prologueState) =>
      match validEpilogueExecution prologueState with
      | some (_, epilogueState) => executeReturnAt 0x10f epilogueState returnAddress
      | none => none
  | none => none

/-- The invalid path returns before any prologue save has occurred. -/
def validatorInvalidReturnExecution (entryRsp returnAddress : Nat) :
    Option (Nat × GuardState) :=
  match invalidReturnExecution entryRsp with
  | some (_, state) => executeReturnAt 0x115 state returnAddress
  | none => none

/-- Exact instruction identities for the success epilogue and both RETs. -/
theorem fetch_mov_eax_ebp :
    fetch 0x109 = some ⟨0x109, .movEaxEbp⟩ := by decide +kernel

theorem fetch_pop_r12 :
    fetch 0x10b = some ⟨0x10b, .pop .r12⟩ := by decide +kernel

theorem fetch_pop_rbp :
    fetch 0x10d = some ⟨0x10d, .pop .rbp⟩ := by decide +kernel

theorem fetch_pop_rbx :
    fetch 0x10e = some ⟨0x10e, .pop .rbx⟩ := by decide +kernel

theorem fetch_ret_success :
    fetch 0x10f = some ⟨0x10f, .ret⟩ := by decide +kernel

theorem fetch_mov_eax_one :
    fetch 0x110 = some ⟨0x110, .movEax 1⟩ := by decide +kernel

theorem fetch_ret_invalid :
    fetch 0x115 = some ⟨0x115, .ret⟩ := by decide +kernel

@[simp] theorem executeGuardAt_mov_eax_ebp (state : GuardState) :
    executeGuardAt 0x109 state =
      some (0x10b, { state with rax := state.rbp % word32Modulus }) := by
  simp [executeGuardAt, fetch_mov_eax_ebp, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_pop_r12 (state : GuardState) :
    executeGuardAt 0x10b state =
      (match state.saved with
       | (.r12, value) :: rest =>
           some (0x10d, { state with rsp := incRsp64 state.rsp, r12 := value, saved := rest })
       | _ => none) := by
  cases hSaved : state.saved with
  | nil =>
      simp [executeGuardAt, fetch_pop_r12, executeGuardScalar, hSaved,
        Line.after, Line.bytes, Op.encode]
  | cons head rest =>
      rcases head with ⟨top, value⟩
      cases top <;>
        simp [executeGuardAt, fetch_pop_r12, executeGuardScalar, hSaved,
          Line.after, Line.bytes, Op.encode] <;> rfl

@[simp] theorem executeGuardAt_pop_rbp (state : GuardState) :
    executeGuardAt 0x10d state =
      (match state.saved with
       | (.rbp, value) :: rest =>
           some (0x10e, { state with rsp := incRsp64 state.rsp, rbp := value, saved := rest })
       | _ => none) := by
  cases hSaved : state.saved with
  | nil =>
      simp [executeGuardAt, fetch_pop_rbp, executeGuardScalar, hSaved,
        Line.after, Line.bytes, Op.encode]
  | cons head rest =>
      rcases head with ⟨top, value⟩
      cases top <;>
        simp [executeGuardAt, fetch_pop_rbp, executeGuardScalar, hSaved,
          Line.after, Line.bytes, Op.encode] <;> rfl

@[simp] theorem executeGuardAt_pop_rbx (state : GuardState) :
    executeGuardAt 0x10e state =
      (match state.saved with
       | (.rbx, value) :: rest =>
           some (0x10f, { state with rsp := incRsp64 state.rsp, rbx := value, saved := rest })
       | _ => none) := by
  cases hSaved : state.saved with
  | nil =>
      simp [executeGuardAt, fetch_pop_rbx, executeGuardScalar, hSaved,
        Line.after, Line.bytes, Op.encode]
  | cons head rest =>
      rcases head with ⟨top, value⟩
      cases top <;>
        simp [executeGuardAt, fetch_pop_rbx, executeGuardScalar, hSaved,
          Line.after, Line.bytes, Op.encode] <;> rfl

@[simp] theorem executeGuardAt_mov_eax_one (state : GuardState) :
    executeGuardAt 0x110 state =
      some (0x115, { state with rax := 1 }) := by
  simp [executeGuardAt, fetch_mov_eax_one, executeGuardScalar,
    Line.after, Line.bytes, Op.encode, little32]

theorem executeReturnAt_success (state : GuardState) (returnAddress : Nat) :
    executeReturnAt 0x10f state returnAddress =
      some (returnAddress, { state with rsp := incRsp64 state.rsp }) := by
  simp [executeReturnAt, fetch_ret_success]

theorem executeReturnAt_invalid (state : GuardState) (returnAddress : Nat) :
    executeReturnAt 0x115 state returnAddress =
      some (returnAddress, { state with rsp := incRsp64 state.rsp }) := by
  simp [executeReturnAt, fetch_ret_invalid]

/-- A 64-bit RSP increment does not wrap when the result remains in range. -/
theorem incRsp64_of_lt (rsp : Nat) (h : rsp + 8 < word64Modulus) :
    incRsp64 rsp = rsp + 8 := by
  unfold incRsp64
  exact Nat.mod_eq_of_lt h

/--
The success path restores the incoming callee-saved values and function-entry
RSP before RET, returns status 2 in RAX, then consumes the return address.
-/
theorem validatorSuccessReturnExecution_refines
    (entryRsp rbx rbp r12 returnAddress : Nat)
    (hRsp : entryRsp < word64Modulus)
    (hRbx : rbx < word64Modulus)
    (hRbp : rbp < word64Modulus)
    (hR12 : r12 < word64Modulus)
    (hStack : 24 ≤ entryRsp) :
    validatorSuccessReturnExecution entryRsp rbx rbp r12 returnAddress =
      some (returnAddress, { initialGuardState 1 0 with
        rsp := incRsp64 entryRsp
        rax := 2
        rbx := rbx
        rbp := rbp
        r12 := r12
        r10 := 0
        saved := [] }) := by
  have hPrologue := prologueExecution_refines entryRsp rbx rbp r12
    hRsp hRbx hRbp hR12 hStack
  have hInc1 : incRsp64 (entryRsp - 24) = entryRsp - 16 := by
    rw [incRsp64_of_lt (entryRsp - 24) (by omega)]
    omega
  have hInc2 : incRsp64 (entryRsp - 16) = entryRsp - 8 := by
    rw [incRsp64_of_lt (entryRsp - 16) (by omega)]
    omega
  have hInc3 : incRsp64 (entryRsp - 8) = entryRsp := by
    rw [incRsp64_of_lt (entryRsp - 8) (by omega)]
    omega
  have hTwoMod : 2 % word32Modulus = 2 :=
    Nat.mod_eq_of_lt (by decide : 2 < word32Modulus)
  simp [validatorSuccessReturnExecution, validEpilogueExecution,
    runGuardUntilBoundary, executeReturnAt, fetch_ret_success,
    hPrologue, hInc1, hInc2, hInc3, hTwoMod]

/-- The invalid return path sets RAX=1 without creating or consuming a save frame. -/
theorem invalidReturnExecution_refines (entryRsp : Nat)
    (hRsp : entryRsp < word64Modulus) :
    invalidReturnExecution entryRsp =
      some (0x115, { initialGuardState 1 0 with rsp := entryRsp, rax := 1 }) := by
  simp [invalidReturnExecution, runGuardUntilAddress, initialGuardState,
    Nat.mod_eq_of_lt hRsp]

theorem validatorInvalidReturnExecution_refines
    (entryRsp returnAddress : Nat) (hRsp : entryRsp < word64Modulus) :
    validatorInvalidReturnExecution entryRsp returnAddress =
      some (returnAddress, { initialGuardState 1 0 with
        rsp := incRsp64 entryRsp, rax := 1 }) := by
  simp [validatorInvalidReturnExecution, invalidReturnExecution_refines entryRsp hRsp,
    executeReturnAt, fetch_ret_invalid]

/-- Linked-byte premises for every instruction in the success epilogue. -/
theorem linked_fetch_mov_eax_ebp {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x109)).take 2 =
      (⟨0x109, .movEaxEbp⟩ : Line).bytes := by
  exact linked_fetch linked fetch_mov_eax_ebp

theorem linked_fetch_pop_r12 {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x10b)).take 2 =
      (⟨0x10b, .pop .r12⟩ : Line).bytes := by
  exact linked_fetch linked fetch_pop_r12

theorem linked_fetch_pop_rbp {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x10d)).take 1 =
      (⟨0x10d, .pop .rbp⟩ : Line).bytes := by
  exact linked_fetch linked fetch_pop_rbp

theorem linked_fetch_pop_rbx {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x10e)).take 1 =
      (⟨0x10e, .pop .rbx⟩ : Line).bytes := by
  exact linked_fetch linked fetch_pop_rbx

theorem linked_fetch_ret_success {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x10f)).take 1 =
      (⟨0x10f, .ret⟩ : Line).bytes := by
  exact linked_fetch linked fetch_ret_success

/-- Linked-byte premises for the pre-prologue invalid return path. -/
theorem linked_fetch_mov_eax_one {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x110)).take 5 =
      (⟨0x110, .movEax 1⟩ : Line).bytes := by
  exact linked_fetch linked fetch_mov_eax_one

theorem linked_fetch_ret_invalid {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x115)).take 1 =
      (⟨0x115, .ret⟩ : Line).bytes := by
  exact linked_fetch linked fetch_ret_invalid


/-- The first record-loop prelude after the callee-saved prologue. -/
def runGuardUntilScanBoundary (fuel pc : Nat) (state : GuardState) :
    Option (Nat × GuardState) :=
  if pc = 0x6b ∨ pc = 0x109 ∨ pc = 0x110 then some (pc, state)
  else
    match fuel with
    | 0 => none
    | fuel + 1 =>
        match executeGuardAt pc state with
        | none => none
        | some (next, nextState) =>
            runGuardUntilScanBoundary fuel next nextState

/--
Execute the linked prologue followed by the cursor/EOF prelude of the
record loop. The run stops at the record parser, successful epilogue, or
invalid return block; it does not interpret the record body.
-/
def validatorScanPreludeExecution (state : GuardState) :
    Option (Nat × GuardState) :=
  match prologueExecutionFromState state with
  | some (_, prologueState) =>
      runGuardUntilScanBoundary 5 0x5b prologueState
  | none => none

/-- Exact instruction identities for the first record-loop prelude. -/
theorem fetch_cmp_cursor :
    fetch 0x5b = some ⟨0x5b, .cmpR10R9⟩ := by decide +kernel

theorem fetch_jne_cursor :
    fetch 0x5e = some ⟨0x5e, .jcc .notEqual .short 0x62⟩ := by decide +kernel

theorem fetch_clear_ebp :
    fetch 0x60 = some ⟨0x60, .clearEbp⟩ := by decide +kernel

theorem fetch_cmp_end :
    fetch 0x62 = some ⟨0x62, .cmpR10Rsi⟩ := by decide +kernel

theorem fetch_je_end :
    fetch 0x65 = some ⟨0x65, .jcc .equal .near 0x109⟩ := by decide +kernel

@[simp] theorem executeGuardAt_cmp_cursor (state : GuardState) :
    executeGuardAt 0x5b state =
      some (0x5e, { state with
        carry := (guardCmp64 state.r10 state.r9).carry
        zero := (guardCmp64 state.r10 state.r9).zero }) := by
  simp [executeGuardAt, fetch_cmp_cursor, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_jne_cursor (state : GuardState) :
    executeGuardAt 0x5e state =
      some (if !state.zero then 0x62 else 0x60, state) := by
  simp [executeGuardAt, fetch_jne_cursor, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeGuardAt_clear_ebp (state : GuardState) :
    executeGuardAt 0x60 state =
      some (0x62, { state with rbp := 0, carry := false, zero := true }) := by
  simp [executeGuardAt, fetch_clear_ebp, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_cmp_end (state : GuardState) :
    executeGuardAt 0x62 state =
      some (0x65, { state with
        carry := (guardCmp64 state.r10 state.rsi).carry
        zero := (guardCmp64 state.r10 state.rsi).zero }) := by
  simp [executeGuardAt, fetch_cmp_end, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_je_end (state : GuardState) :
    executeGuardAt 0x65 state =
      some (if state.zero then 0x109 else 0x6b, state) := by
  simp [executeGuardAt, fetch_je_end, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, little32, displacement, Distance.modulus]

/-- The generic linked prologue has the same stack and register effects as M515. -/
theorem prologueExecutionFromState_refines (state : GuardState)
    (hRsp : state.rsp < word64Modulus) (hStack : 24 ≤ state.rsp) :
    prologueExecutionFromState state =
      some (0x5b, { state with
        rsp := state.rsp - 24
        rbp := 2
        r10 := 0
        saved := [(.r12, state.r12), (.rbp, state.rbp), (.rbx, state.rbx)] ++ state.saved }) := by
  have hDec1 : decRsp64 state.rsp = state.rsp - 8 :=
    decRsp64_of_ge8 state.rsp (by omega) hRsp
  have hDec2 : decRsp64 (state.rsp - 8) = state.rsp - 16 := by
    rw [decRsp64_of_ge8 (state.rsp - 8) (by omega) (by omega)]
    omega
  have hDec3 : decRsp64 (state.rsp - 16) = state.rsp - 24 := by
    rw [decRsp64_of_ge8 (state.rsp - 16) (by omega) (by omega)]
    omega
  simp [prologueExecutionFromState, runGuardUntilBoundary,
    hDec1, hDec2, hDec3]

/--
The linked first loop iteration resets the status to zero exactly when the
cursor equals the initial offset (zero). It branches to the successful
epilogue exactly for an empty directory; otherwise it reaches the record
parser at 0x6b. R9 and RSI are unsigned 64-bit inputs.
-/
theorem validatorScanPreludeExecution_refines (state : GuardState)
    (hRsp : state.rsp < word64Modulus) (hStack : 24 ≤ state.rsp)
    (_hSize : state.rsi < word64Modulus) (_hCursor : state.r9 < word64Modulus) :
    validatorScanPreludeExecution state =
      some (if 0 = state.rsi then 0x109 else 0x6b,
        { state with
          rsp := state.rsp - 24
          rbp := if state.r9 = 0 then 0 else 2
          r10 := 0
          saved := [(.r12, state.r12), (.rbp, state.rbp), (.rbx, state.rbx)] ++ state.saved
          carry := decide (0 < state.rsi)
          zero := decide (0 = state.rsi) }) := by
  have hPrologue := prologueExecutionFromState_refines state hRsp hStack
  unfold validatorScanPreludeExecution
  rw [hPrologue]
  by_cases hCursorZero : state.r9 = 0
  · by_cases hSizeZero : state.rsi = 0
    · simp [runGuardUntilScanBoundary, guardCmp64, hCursorZero, hSizeZero, eq_comm]
    · have hSizePos : 0 < state.rsi := Nat.pos_of_ne_zero hSizeZero
      simp [runGuardUntilScanBoundary, guardCmp64, hCursorZero, hSizeZero, hSizePos, eq_comm]
  · have hCursorPos : 0 < state.r9 := Nat.pos_of_ne_zero hCursorZero
    by_cases hSizeZero : state.rsi = 0
    · simp [runGuardUntilScanBoundary, guardCmp64, hCursorZero, hCursorPos, hSizeZero, eq_comm]
    · have hSizePos : 0 < state.rsi := Nat.pos_of_ne_zero hSizeZero
      simp [runGuardUntilScanBoundary, guardCmp64, hCursorZero, hCursorPos, hSizeZero, hSizePos, eq_comm]

/-- Linked-byte premise for the cursor comparison. -/
theorem linked_fetch_cmp_cursor {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x5b)).take 3 =
      (⟨0x5b, .cmpR10R9⟩ : Line).bytes := by
  exact linked_fetch linked fetch_cmp_cursor

theorem linked_fetch_jne_cursor {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x5e)).take 2 =
      (⟨0x5e, .jcc .notEqual .short 0x62⟩ : Line).bytes := by
  exact linked_fetch linked fetch_jne_cursor

theorem linked_fetch_clear_ebp {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x60)).take 2 =
      (⟨0x60, .clearEbp⟩ : Line).bytes := by
  exact linked_fetch linked fetch_clear_ebp

theorem linked_fetch_cmp_end {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x62)).take 3 =
      (⟨0x62, .cmpR10Rsi⟩ : Line).bytes := by
  exact linked_fetch linked fetch_cmp_end

theorem linked_fetch_je_end {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x65)).take 6 =
      (⟨0x65, .jcc .equal .near 0x109⟩ : Line).bytes := by
  exact linked_fetch linked fetch_je_end


/-- Run the eight linked instructions implementing EXT4_REMAINING_IN_BLOCK. -/
def runGuardUntilMacroBoundary (fuel pc : Nat) (state : GuardState) :
    Option (Nat × GuardState) :=
  if pc = 0x80 then some (pc, state)
  else
    match fuel with
    | 0 => none
    | fuel + 1 =>
        match executeGuardAt pc state with
        | none => none
        | some (next, nextState) =>
            runGuardUntilMacroBoundary fuel next nextState

/--
Execute the production eight-instruction remaining-in-block macro from the
record-loop entry. M517 establishes that R10 is zero on the first record.
-/
def remainingInBlockMacroExecution (state : GuardState) :
    Option (Nat × GuardState) :=
  runGuardUntilMacroBoundary 8 0x6b state

/-- Exact instruction identities for EXT4_REMAINING_IN_BLOCK. -/
theorem fetch_lea_remaining :
    fetch 0x6b = some ⟨0x6b, .leaMask true⟩ := by decide +kernel

theorem fetch_and_remaining :
    fetch 0x6f = some ⟨0x6f, .andEaxR10d⟩ := by decide +kernel

theorem fetch_mov_ebx_edx :
    fetch 0x72 = some ⟨0x72, .movEbxEdx⟩ := by decide +kernel

theorem fetch_sub_ebx_eax :
    fetch 0x74 = some ⟨0x74, .subEbxEax⟩ := by decide +kernel

theorem fetch_mov_eax_esi :
    fetch 0x76 = some ⟨0x76, .movEaxEsi⟩ := by decide +kernel

theorem fetch_sub_eax_r10d :
    fetch 0x78 = some ⟨0x78, .subEaxR10d⟩ := by decide +kernel

theorem fetch_cmp_ebx_eax :
    fetch 0x7b = some ⟨0x7b, .cmpEbxEax⟩ := by decide +kernel

theorem fetch_cmova_ebx_eax :
    fetch 0x7d = some ⟨0x7d, .cmovaEbxEax⟩ := by decide +kernel

@[simp] theorem executeGuardAt_lea_remaining (state : GuardState) :
    executeGuardAt 0x6b state =
      some (0x6f, { state with rax := sub32 state.rdx 1 }) := by
  simp [executeGuardAt, fetch_lea_remaining, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_and_remaining (state : GuardState) :
    executeGuardAt 0x6f state =
      some (0x72, { state with
        rax := and32 state.rax state.r10
        carry := false
        zero := decide (and32 state.rax state.r10 = 0) }) := by
  simp [executeGuardAt, fetch_and_remaining, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_mov_ebx_edx (state : GuardState) :
    executeGuardAt 0x72 state =
      some (0x74, { state with rbx := state.rdx % word32Modulus }) := by
  simp [executeGuardAt, fetch_mov_ebx_edx, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_sub_ebx_eax (state : GuardState) :
    executeGuardAt 0x74 state =
      some (0x76, { state with
        rbx := sub32 state.rbx state.rax
        carry := (x86Cmp32 state.rbx state.rax).carry
        zero := (x86Cmp32 state.rbx state.rax).zero }) := by
  simp [executeGuardAt, fetch_sub_ebx_eax, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_mov_eax_esi (state : GuardState) :
    executeGuardAt 0x76 state =
      some (0x78, { state with rax := state.rsi % word32Modulus }) := by
  simp [executeGuardAt, fetch_mov_eax_esi, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_sub_eax_r10d (state : GuardState) :
    executeGuardAt 0x78 state =
      some (0x7b, { state with
        rax := sub32 state.rax state.r10
        carry := (x86Cmp32 state.rax state.r10).carry
        zero := (x86Cmp32 state.rax state.r10).zero }) := by
  simp [executeGuardAt, fetch_sub_eax_r10d, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_cmp_ebx_eax (state : GuardState) :
    executeGuardAt 0x7b state =
      some (0x7d, { state with
        carry := (x86Cmp32 state.rbx state.rax).carry
        zero := (x86Cmp32 state.rbx state.rax).zero }) := by
  simp [executeGuardAt, fetch_cmp_ebx_eax, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeGuardAt_cmova_ebx_eax (state : GuardState) :
    executeGuardAt 0x7d state =
      some (0x80, { state with
        rbx := if x86Ja { carry := state.carry, zero := state.zero }
          then state.rax else state.rbx }) := by
  simp [executeGuardAt, fetch_cmova_ebx_eax, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

/--
The linked macro computes the M509 remaining span for the first record
(offset zero), including 32-bit register truncation and CMOVA's unsigned
condition. RAX holds the directory size and RBX holds the minimum of the
directory and block spans; CF/ZF retain the preceding CMP result.
-/
theorem remainingInBlockMacroExecution_refines (state : GuardState)
    (hOffset : state.r10 = 0)
    (hSize : state.rsi ≤ 4194304)
    (hBlock : state.rdx = 1024 ∨ state.rdx = 2048 ∨ state.rdx = 4096) :
    remainingInBlockMacroExecution state =
      some (0x80, { state with
        rax := state.rsi
        rbx := remainingInBlock state.rsi state.rdx 0
        carry := (x86Cmp32 state.rdx state.rsi).carry
        zero := (x86Cmp32 state.rdx state.rsi).zero }) := by
  have hSizeLt : state.rsi < word32Modulus := by
    change state.rsi < 4294967296
    omega
  have hBlockLt : state.rdx < word32Modulus := by
    change state.rdx < 4294967296
    rcases hBlock with h | h | h <;> omega
  have hCmovaMin :
      (if x86Ja (x86Cmp32 state.rdx state.rsi) then state.rsi else state.rdx) =
        remainingInBlock state.rsi state.rdx 0 := by
    rw [x86Ja_cmp32_eq state.rdx state.rsi hBlockLt hSizeLt]
    simp only [decide_eq_true_eq]
    change cmovaAfterUnsignedCompare state.rdx state.rsi = _
    rw [cmovaAfterUnsignedCompare_eq_min]
    simp [remainingInBlock, Nat.min_comm]
  simp [remainingInBlockMacroExecution, runGuardUntilMacroBoundary,
    hOffset, and32, sub32, truncate32]
  simp [Nat.mod_eq_of_lt hSizeLt, Nat.mod_eq_of_lt hBlockLt]
  exact hCmovaMin

/-- Every macro instruction is covered by M510's linked-byte premise. -/
theorem linked_fetch_lea_remaining {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x6b)).take 4 =
      (⟨0x6b, .leaMask true⟩ : Line).bytes := by
  exact linked_fetch linked fetch_lea_remaining

theorem linked_fetch_and_remaining {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x6f)).take 3 =
      (⟨0x6f, .andEaxR10d⟩ : Line).bytes := by
  exact linked_fetch linked fetch_and_remaining

theorem linked_fetch_mov_ebx_edx {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x72)).take 2 =
      (⟨0x72, .movEbxEdx⟩ : Line).bytes := by
  exact linked_fetch linked fetch_mov_ebx_edx

theorem linked_fetch_sub_ebx_eax {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x74)).take 2 =
      (⟨0x74, .subEbxEax⟩ : Line).bytes := by
  exact linked_fetch linked fetch_sub_ebx_eax

theorem linked_fetch_mov_eax_esi {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x76)).take 2 =
      (⟨0x76, .movEaxEsi⟩ : Line).bytes := by
  exact linked_fetch linked fetch_mov_eax_esi

theorem linked_fetch_sub_eax_r10d {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x78)).take 3 =
      (⟨0x78, .subEaxR10d⟩ : Line).bytes := by
  exact linked_fetch linked fetch_sub_eax_r10d

theorem linked_fetch_cmp_ebx_eax {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x7b)).take 2 =
      (⟨0x7b, .cmpEbxEax⟩ : Line).bytes := by
  exact linked_fetch linked fetch_cmp_ebx_eax

theorem linked_fetch_cmova_ebx_eax {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x7d)).take 3 =
      (⟨0x7d, .cmovaEbxEax⟩ : Line).bytes := by
  exact linked_fetch linked fetch_cmova_ebx_eax


/-- Execute the linked header-size comparison, conditional branch and record LEA. -/
def headerGuardExecution (state : GuardState) : Option (Nat × GuardState) := do
  let (pc, compared) ← executeGuardAt 0x80 state
  let (next, branched) ← executeGuardAt pc compared
  if next = 0x104 then some (next, branched)
  else executeGuardAt next branched

theorem fetch_cmp_header_size :
    fetch 0x80 = some ⟨0x80, .cmpEbx 8⟩ := by decide +kernel

theorem fetch_jb_header_size :
    fetch 0x83 = some ⟨0x83, .jcc .below .short 0x104⟩ := by decide +kernel

theorem fetch_lea_record :
    fetch 0x85 = some ⟨0x85, .leaR11⟩ := by decide +kernel

@[simp] theorem executeGuardAt_cmp_header_size (state : GuardState) :
    executeGuardAt 0x80 state =
      some (0x83, { state with
        carry := (x86Cmp32 state.rbx 8).carry
        zero := (x86Cmp32 state.rbx 8).zero }) := by
  simp [executeGuardAt, fetch_cmp_header_size, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]
  constructor <;> rfl

@[simp] theorem executeGuardAt_jb_header_size (state : GuardState) :
    executeGuardAt 0x83 state =
      some (if state.carry then 0x104 else 0x85, state) := by
  simp [executeGuardAt, fetch_jb_header_size, guardBranchTaken, x86Jb,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeGuardAt_lea_record (state : GuardState) :
    executeGuardAt 0x85 state =
      some (0x89, { state with r11 := (state.rdi + state.r10) % word64Modulus }) := by
  simp [executeGuardAt, fetch_lea_record, executeGuardScalar,
    Line.after, Line.bytes, Op.encode]

/--
For a zero-extended remaining span, the linked comparison and branch reject
spans shorter than eight bytes before any header load. Otherwise the linked
LEA computes the wrapping 64-bit record address, preserving comparison flags.
-/
theorem headerGuardExecution_refines (state : GuardState)
    (hSpan : state.rbx < word32Modulus) :
    headerGuardExecution state =
      some (if state.rbx < 8 then 0x104 else 0x89,
        { state with
          r11 := if state.rbx < 8 then state.r11
            else (state.rdi + state.r10) % word64Modulus
          carry := (x86Cmp32 state.rbx 8).carry
          zero := (x86Cmp32 state.rbx 8).zero }) := by
  have hCarry : (x86Cmp32 state.rbx 8).carry = decide (state.rbx < 8) :=
    x86Jb_cmp32_eq state.rbx 8 hSpan (by decide)
  by_cases hShort : state.rbx < 8
  · simp [headerGuardExecution, hCarry, hShort]
  · simp [headerGuardExecution, hCarry, hShort]

/--
If the span from the record arithmetic is exact and the caller supplies a
nonwrapping directory interval, acceptance implies all eight header byte
addresses lie inside that interval. This is an address-range theorem, not
a memory mapping or memory-load proof.
-/
theorem headerGuardExecution_header_bounds (state : GuardState)
    (hSpan : state.rbx = remainingInBlock state.rsi state.rdx state.r10)
    (hOffset : state.r10 ≤ state.rsi) (hSize : state.rsi ≤ 4194304)
    (hEnd : state.rdi + state.rsi < word64Modulus)
    (hAccept : 8 ≤ state.rbx) :
    (headerGuardExecution state).map (fun result => (result.1, result.2.r11)) =
      some (0x89, state.rdi + state.r10) ∧
    ∀ i : Nat, i < 8 →
      state.rdi ≤ state.rdi + state.r10 + i ∧
      state.rdi + state.r10 + i < state.rdi + state.rsi := by
  have hRemaining : state.rbx ≤ state.rsi - state.r10 := by
    rw [hSpan]
    exact Nat.min_le_left _ _
  have hSpan32 : state.rbx < word32Modulus := by
    change state.rbx < 4294967296
    omega
  have hNotShort : ¬ state.rbx < 8 := by omega
  have hAddress : state.rdi + state.r10 < word64Modulus := by omega
  constructor
  · simp [headerGuardExecution_refines state hSpan32, hNotShort,
      Nat.mod_eq_of_lt hAddress]
  · intro i hi
    constructor <;> omega

/-- All three header-guard instructions are bound to the linked image. -/
theorem linked_fetch_cmp_header_size {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x80)).take 3 =
      (⟨0x80, .cmpEbx 8⟩ : Line).bytes := by
  exact linked_fetch linked fetch_cmp_header_size

theorem linked_fetch_jb_header_size {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x83)).take 2 =
      (⟨0x83, .jcc .below .short 0x104⟩ : Line).bytes := by
  exact linked_fetch linked fetch_jb_header_size

theorem linked_fetch_lea_record {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x85)).take 4 =
      (⟨0x85, .leaR11⟩ : Line).bytes := by
  exact linked_fetch linked fetch_lea_record

/--
The actual eight-instruction linked macro refines the remaining span at
every in-range record offset using only the low 32 bits of RDX. The two
subtractions cannot borrow under the cache, block-size and offset bounds.
CF/ZF are the flags of the final unsigned comparison.
-/
theorem remainingInBlockMacroExecution_low32 (state : GuardState) (block : Nat)
    (hEdx : state.rdx % word32Modulus = block)
    (hOffset : state.r10 ≤ state.rsi)
    (hSize : state.rsi ≤ 4194304)
    (hBlock : block = 1024 ∨ block = 2048 ∨ block = 4096) :
    remainingInBlockMacroExecution state =
      some (0x80, { state with
        rax := state.rsi - state.r10
        rbx := remainingInBlock state.rsi block state.r10
        carry := (x86Cmp32 (block - state.r10 % block)
          (state.rsi - state.r10)).carry
        zero := (x86Cmp32 (block - state.r10 % block)
          (state.rsi - state.r10)).zero }) := by
  have hSizeLt : state.rsi < word32Modulus := by
    change state.rsi < 4294967296
    omega
  have hBlockLt : block < word32Modulus := by
    change block < 4294967296
    rcases hBlock with h | h | h <;> omega
  have hBlockPositive : 0 < block := by
    rcases hBlock with h | h | h <;> omega
  have hOffsetLt : state.r10 < word32Modulus := by omega
  have hMaskSub : sub32 state.rdx 1 = block - 1 := by
    have eq : sub32 state.rdx 1 = sub32 block 1 := by
      unfold sub32
      rw [hEdx, Nat.mod_eq_of_lt hBlockLt]
    exact eq.trans (sub32_of_no_borrow hBlockLt (by omega))
  have hAnd : and32 (block - 1) state.r10 = state.r10 % block := by
    rw [and32_of_mask_lt (block - 1) state.r10 hOffsetLt, Nat.and_comm]
    exact supportedDirectoryMask_eq_mod state.r10 block hBlock
  have hWithin : state.r10 % block < block :=
    Nat.mod_lt _ hBlockPositive
  have hBlockSub : sub32 block (state.r10 % block) =
      block - state.r10 % block :=
    sub32_of_no_borrow hBlockLt (Nat.le_of_lt hWithin)
  have hDirectorySub : sub32 state.rsi state.r10 = state.rsi - state.r10 :=
    sub32_of_no_borrow hSizeLt hOffset
  have hBlockRemainingLt : block - state.r10 % block < word32Modulus := by
    omega
  have hDirectoryRemainingLt : state.rsi - state.r10 < word32Modulus := by
    omega
  have hCmovaMin :
      (if x86Ja (x86Cmp32 (block - state.r10 % block)
        (state.rsi - state.r10)) then state.rsi - state.r10
        else block - state.r10 % block) =
        remainingInBlock state.rsi block state.r10 := by
    rw [x86Ja_cmp32_eq _ _ hBlockRemainingLt hDirectoryRemainingLt]
    simp only [decide_eq_true_eq]
    change cmovaAfterUnsignedCompare _ _ = _
    rw [cmovaAfterUnsignedCompare_eq_min]
    exact Nat.min_comm _ _
  simp [remainingInBlockMacroExecution, runGuardUntilMacroBoundary,
    Nat.mod_eq_of_lt hSizeLt, hEdx,
    hMaskSub, hAnd, hBlockSub, hDirectorySub]
  exact hCmovaMin

/-- Specialization to callers supplying a zero-extended block size. -/
theorem remainingInBlockMacroExecution_refines_at_offset (state : GuardState)
    (hOffset : state.r10 ≤ state.rsi)
    (hSize : state.rsi ≤ 4194304)
    (hBlock : state.rdx = 1024 ∨ state.rdx = 2048 ∨ state.rdx = 4096) :
    remainingInBlockMacroExecution state =
      some (0x80, { state with
        rax := state.rsi - state.r10
        rbx := remainingInBlock state.rsi state.rdx state.r10
        carry := (x86Cmp32 (state.rdx - state.r10 % state.rdx)
          (state.rsi - state.r10)).carry
        zero := (x86Cmp32 (state.rdx - state.r10 % state.rdx)
          (state.rsi - state.r10)).zero }) := by
  have h : state.rdx < word32Modulus := by
    unfold word32Modulus
    rcases hBlock with h | h | h <;> omega
  exact remainingInBlockMacroExecution_low32 state state.rdx (Nat.mod_eq_of_lt h)
    hOffset hSize hBlock

/--
Compose the linked macro with M519's header guard. The exact-span premise
is now derived from execution at any in-range record offset. An accepted
header's eight byte addresses are within the nonwrapping directory
interval; mapping and actual byte loads remain separate obligations.
-/
theorem remainingInBlockMacroExecution_header_bounds (state : GuardState)
    (hOffset : state.r10 ≤ state.rsi)
    (hSize : state.rsi ≤ 4194304)
    (hBlock : state.rdx = 1024 ∨ state.rdx = 2048 ∨ state.rdx = 4096)
    (hEnd : state.rdi + state.rsi < word64Modulus)
    (hAccept : 8 ≤ remainingInBlock state.rsi state.rdx state.r10) :
    ∃ computed : GuardState,
      remainingInBlockMacroExecution state = some (0x80, computed) ∧
      (headerGuardExecution computed).map (fun result => (result.1, result.2.r11)) =
        some (0x89, state.rdi + state.r10) ∧
      ∀ i : Nat, i < 8 →
        state.rdi ≤ state.rdi + state.r10 + i ∧
        state.rdi + state.r10 + i < state.rdi + state.rsi := by
  let computed : GuardState := { state with
    rax := state.rsi - state.r10
    rbx := remainingInBlock state.rsi state.rdx state.r10
    carry := (x86Cmp32 (state.rdx - state.r10 % state.rdx)
      (state.rsi - state.r10)).carry
    zero := (x86Cmp32 (state.rdx - state.r10 % state.rdx)
      (state.rsi - state.r10)).zero }
  refine ⟨computed, remainingInBlockMacroExecution_refines_at_offset state hOffset hSize hBlock, ?_⟩
  exact headerGuardExecution_header_bounds computed rfl hOffset hSize hEnd hAccept

/--
An explicit, contiguous directory byte-array snapshot. This models readable
bytes in one nonwrapping address interval, not page tables or x86 faults.
-/
structure HeaderMemory where
  base : Nat
  bytes : Ext4Bytes

/-- Fail closed rather than use the specification's out-of-range default. -/
def readHeaderByte (memory : HeaderMemory) (address : Nat) : Option Nat :=
  if memory.base ≤ address ∧
      address - memory.base < memory.bytes.size ∧ address < word64Modulus then
    some (byteAt memory.bytes (address - memory.base))
  else none

theorem readHeaderByte_at_offset (memory : HeaderMemory) (offset : Nat)
    (hBound : offset < memory.bytes.size)
    (hAddress : memory.base + offset < word64Modulus) :
    readHeaderByte memory (memory.base + offset) =
      some (byteAt memory.bytes offset) := by
  have hSub : memory.base + offset - memory.base = offset := by omega
  have hCheck : memory.base ≤ memory.base + offset ∧
      offset < memory.bytes.size ∧ memory.base + offset < word64Modulus :=
    ⟨by omega, hBound, hAddress⟩
  unfold readHeaderByte
  rw [hSub, ite_eq_left hCheck]

/-- Out-of-interval byte accesses do not silently return zero. -/
theorem readHeaderByte_outside (memory : HeaderMemory) (address : Nat)
    (h : address < memory.base ∨ memory.bytes.size ≤ address - memory.base ∨
      word64Modulus ≤ address) :
    readHeaderByte memory address = none := by
  have hCheck : ¬ (memory.base ≤ address ∧
      address - memory.base < memory.bytes.size ∧ address < word64Modulus) := by
    omega
  unfold readHeaderByte
  rw [ite_eq_right hCheck]

/--
Execute the two linked MOVZX header loads in the explicit snapshot.
The word load is little-endian and requires both bytes to be present.
Other memory-reading instructions remain unsupported in this slice.
-/
def executeHeaderLoadAt (memory : HeaderMemory) (pc : Nat) (state : GuardState) :
    Option (Nat × GuardState) :=
  match fetch pc with
  | none => none
  | some line =>
      match line.op with
      | .loadNameLen =>
          (readHeaderByte memory ((state.r11 + 6) % word64Modulus)).map
            fun value => (line.after, { state with rax := value })
      | .loadRecLen => do
          let low ← readHeaderByte memory ((state.r11 + 4) % word64Modulus)
          let high ← readHeaderByte memory ((state.r11 + 5) % word64Modulus)
          some (line.after, { state with r12 := low + 256 * high })
      | _ => none

theorem fetch_load_name_length :
    fetch 0x89 = some ⟨0x89, .loadNameLen⟩ := by decide +kernel

theorem fetch_load_record_length :
    fetch 0xaf = some ⟨0xaf, .loadRecLen⟩ := by decide +kernel

/-- MOVZX EAX, byte [R11+6] agrees with the header specification. -/
theorem executeHeaderLoadAt_name_length (memory : HeaderMemory) (state : GuardState)
    (offset : Nat) (hPointer : state.r11 = memory.base + offset)
    (hHeader : offset + 8 ≤ memory.bytes.size)
    (hEnd : memory.base + memory.bytes.size < word64Modulus) :
    executeHeaderLoadAt memory 0x89 state =
      some (0x8e, { state with rax := byteAt memory.bytes (offset + 6) }) := by
  have hAddress : memory.base + (offset + 6) < word64Modulus := by omega
  have hEffective : (state.r11 + 6) % word64Modulus =
      memory.base + (offset + 6) := by
    rw [hPointer, Nat.add_assoc, Nat.mod_eq_of_lt hAddress]
  unfold executeHeaderLoadAt
  rw [fetch_load_name_length]
  change (readHeaderByte memory ((state.r11 + 6) % word64Modulus)).map
    (fun value => (0x8e, { state with rax := value })) = _
  rw [hEffective, readHeaderByte_at_offset memory (offset + 6) (by omega) hAddress]
  rfl

/-- MOVZX R12D, word [R11+4] agrees with little-endian rec_len decoding. -/
theorem executeHeaderLoadAt_record_length (memory : HeaderMemory) (state : GuardState)
    (offset : Nat) (hPointer : state.r11 = memory.base + offset)
    (hHeader : offset + 8 ≤ memory.bytes.size)
    (hEnd : memory.base + memory.bytes.size < word64Modulus) :
    executeHeaderLoadAt memory 0xaf state =
      some (0xb4, { state with r12 := readLE16 memory.bytes (offset + 4) }) := by
  have hAddress4 : memory.base + (offset + 4) < word64Modulus := by omega
  have hAddress5 : memory.base + (offset + 5) < word64Modulus := by omega
  have hEffective4 : (state.r11 + 4) % word64Modulus =
      memory.base + (offset + 4) := by
    rw [hPointer, Nat.add_assoc, Nat.mod_eq_of_lt hAddress4]
  have hEffective5 : (state.r11 + 5) % word64Modulus =
      memory.base + (offset + 5) := by
    rw [hPointer, Nat.add_assoc, Nat.mod_eq_of_lt hAddress5]
  unfold executeHeaderLoadAt
  rw [fetch_load_record_length]
  change (do
    let low ← readHeaderByte memory ((state.r11 + 4) % word64Modulus)
    let high ← readHeaderByte memory ((state.r11 + 5) % word64Modulus)
    some (0xb4, { state with r12 := low + 256 * high })) = _
  rw [hEffective4, hEffective5,
    readHeaderByte_at_offset memory (offset + 4) (by omega) hAddress4,
    readHeaderByte_at_offset memory (offset + 5) (by omega) hAddress5]
  rfl

theorem linked_fetch_load_name_length {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x89)).take 5 =
      (⟨0x89, .loadNameLen⟩ : Line).bytes := by
  exact linked_fetch linked fetch_load_name_length

theorem linked_fetch_load_record_length {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0xaf)).take 5 =
      (⟨0xaf, .loadRecLen⟩ : Line).bytes := by
  exact linked_fetch linked fetch_load_record_length

/--
The accepted remaining-span and header-guard execution supplies the
pointer and bounds for both MOVZX load theorems. The rec_len load is a
separate instruction slice; this does not prove the intervening decoder
branches reach it or preserve R11.
-/
theorem headerLoads_after_span_guard (memory : HeaderMemory) (state : GuardState)
    (hBase : memory.base = state.rdi)
    (hLength : memory.bytes.size = state.rsi)
    (hOffset : state.r10 ≤ state.rsi)
    (hSize : state.rsi ≤ 4194304)
    (hBlock : state.rdx = 1024 ∨ state.rdx = 2048 ∨ state.rdx = 4096)
    (hEnd : state.rdi + state.rsi < word64Modulus)
    (hAccept : 8 ≤ remainingInBlock state.rsi state.rdx state.r10) :
    ∃ computed headerState : GuardState,
      remainingInBlockMacroExecution state = some (0x80, computed) ∧
      headerGuardExecution computed = some (0x89, headerState) ∧
      executeHeaderLoadAt memory 0x89 headerState =
        some (0x8e, { headerState with rax := byteAt memory.bytes (state.r10 + 6) }) ∧
      executeHeaderLoadAt memory 0xaf headerState =
        some (0xb4, { headerState with r12 := readLE16 memory.bytes (state.r10 + 4) }) := by
  let span := remainingInBlock state.rsi state.rdx state.r10
  let computed : GuardState := { state with
    rax := state.rsi - state.r10
    rbx := span
    carry := (x86Cmp32 (state.rdx - state.r10 % state.rdx)
      (state.rsi - state.r10)).carry
    zero := (x86Cmp32 (state.rdx - state.r10 % state.rdx)
      (state.rsi - state.r10)).zero }
  let headerState : GuardState := { computed with
    r11 := state.rdi + state.r10
    carry := (x86Cmp32 computed.rbx 8).carry
    zero := (x86Cmp32 computed.rbx 8).zero }
  have hSpan : span ≤ state.rsi - state.r10 := Nat.min_le_left _ _
  have hSpan32 : computed.rbx < word32Modulus := by
    change span < 4294967296
    omega
  have hNotShort : ¬ computed.rbx < 8 := by
    change ¬ span < 8
    change 8 ≤ span at hAccept
    omega
  have hAddress : state.rdi + state.r10 < word64Modulus := by omega
  have hMacro : remainingInBlockMacroExecution state = some (0x80, computed) :=
    remainingInBlockMacroExecution_refines_at_offset state hOffset hSize hBlock
  have hComputedAddress : computed.rdi + computed.r10 < word64Modulus := hAddress
  have hGuard : headerGuardExecution computed = some (0x89, headerState) := by
    simpa only [ite_eq_right hNotShort, Nat.mod_eq_of_lt hComputedAddress] using
      headerGuardExecution_refines computed hSpan32
  have hMemoryEnd : memory.base + memory.bytes.size < word64Modulus := by omega
  have hMemoryHeader : state.r10 + 8 ≤ memory.bytes.size := by
    change 8 ≤ span at hAccept
    omega
  have hPointer : headerState.r11 = memory.base + state.r10 := by
    change state.rdi + state.r10 = memory.base + state.r10
    omega
  exact ⟨computed, headerState, hMacro, hGuard,
    executeHeaderLoadAt_name_length memory headerState state.r10
      hPointer hMemoryHeader hMemoryEnd,
    executeHeaderLoadAt_record_length memory headerState state.r10
      hPointer hMemoryHeader hMemoryEnd⟩

end ProjectAssembly.Ext4.Validator
