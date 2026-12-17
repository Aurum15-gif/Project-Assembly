import ProjectAssembly.BootContextPreserve

namespace ProjectAssembly.BootOverlap

open ProjectAssembly.Ext4
open ProjectAssembly.BootAllocation

/-- Entire linked boot_map_ranges_overlap function, including all three RETs. -/
def listing : List (List Nat) :=
  [[0x49, 0x89, 0xf8],
   [0x49, 0x01, 0xf0],
   [0x72, 0x1b],
   [0x49, 0x89, 0xd1],
   [0x49, 0x01, 0xc9],
   [0x72, 0x13],
   [0x4c, 0x39, 0xcf],
   [0x73, 0x0b],
   [0x4c, 0x39, 0xc2],
   [0x73, 0x06],
   [0xb8, 0x01, 0x00, 0x00, 0x00],
   [0xc3],
   [0x31, 0xc0],
   [0xc3],
   [0xb8, 0x02, 0x00, 0x00, 0x00],
   [0xc3]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootOverlap.hex") := by decide +kernel

theorem image_length : image.length = 41 := by decide +kernel

structure Linked (kernel : List Nat) (entry : Nat) : Prop where
  bytes : (kernel.drop entry).take 41 = image

/-- The arguments remain unchanged; only R8/R9, RAX and carry are needed
for this function's control flow. Other flags and RET's stack read are
outside the scalar model. Inputs denote unsigned 64-bit values. -/
structure Args where
  a : Nat
  n : Nat
  b : Nat
  m : Nat

structure State where
  r8 : Nat := 0
  r9 : Nat := 0
  rax : Nat := 0
  cf : Bool := false

/-- PC offsets correspond to the instruction boundaries in the listing.
ADD reduces to the low QWORD and sets carry; CMP sets unsigned carry.
The branches use the literal signed rel8 destinations. -/
def step (arg : Args) (pc : Nat) (s : State) : Option (Nat × State) :=
  match pc with
  | 0 => some (3, { s with r8 := arg.a })
  | 3 => some (6, { s with r8 := (s.r8 + arg.n) % word64Modulus, cf := decide (word64Modulus ≤ s.r8 + arg.n) })
  | 6 => some (if s.cf then 35 else 8, s)
  | 8 => some (11, { s with r9 := arg.b })
  | 11 => some (14, { s with r9 := (s.r9 + arg.m) % word64Modulus, cf := decide (word64Modulus ≤ s.r9 + arg.m) })
  | 14 => some (if s.cf then 35 else 16, s)
  | 16 => some (19, { s with cf := decide (arg.a < s.r9) })
  | 19 => some (if s.cf then 21 else 32, s)
  | 21 => some (24, { s with cf := decide (arg.b < s.r8) })
  | 24 => some (if s.cf then 26 else 32, s)
  | 26 => some (31, { s with rax := 1 })
  | 32 => some (34, { s with rax := 0, cf := false })
  | 35 => some (40, { s with rax := 2 })
  | _ => none

/-- Execute through a RET boundary, returning EAX. Fuel counts
instructions including RET; the longest path has twelve. -/
def run (arg : Args) : Nat → Nat → State → Option Nat
  | 0, _, _ => none
  | fuel + 1, pc, s =>
    if pc = 31 ∨ pc = 34 ∨ pc = 40 then some s.rax
    else
      match step arg pc s with
      | none => none
      | some (next, t) => run arg fuel next t

def spec (arg : Args) : Nat :=
  if word64Modulus ≤ arg.a + arg.n then 2
  else if word64Modulus ≤ arg.b + arg.m then 2
  else if arg.a < arg.b + arg.m then
    if arg.b < arg.a + arg.n then 1 else 0
  else 0

theorem run_refines (arg : Args) (s : State) :
    run arg 12 0 s = some (spec arg) := by
  by_cases wa : word64Modulus ≤ arg.a + arg.n
  · simp [run, step, spec, wa]
  · have ma : (arg.a + arg.n) % word64Modulus = arg.a + arg.n :=
      Nat.mod_eq_of_lt (by omega)
    by_cases wb : word64Modulus ≤ arg.b + arg.m
    · simp [run, step, spec, wa, wb]
    · have mb : (arg.b + arg.m) % word64Modulus = arg.b + arg.m :=
        Nat.mod_eq_of_lt (by omega)
      by_cases left : arg.a < arg.b + arg.m
      · by_cases right : arg.b < arg.a + arg.n
        · simp [run, step, spec, wa, wb, ma, mb, left, right]
        · simp [run, step, spec, wa, wb, ma, mb, left, right]
      · simp [run, step, spec, wa, wb, mb, left]

def linkedRun (kernel : List Nat) (entry : Nat) (arg : Args) (s : State) : Option Nat :=
  if (kernel.drop entry).take 41 = image then run arg 12 0 s else none

theorem linkedRun_refines {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (arg : Args) (s : State) :
    linkedRun kernel entry arg s = some (spec arg) := by
  simp [linkedRun, linked.bytes, run_refines]

/-- A clear result certifies separated half-open endpoint bounds.
The implementation is deliberately not reinterpreted as an empty-range
test: for length zero inside another interval it may return overlap. -/
theorem linkedClear {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (arg : Args) (s : State)
    (aBound : arg.a + arg.n < word64Modulus)
    (bBound : arg.b + arg.m < word64Modulus)
    (separate : arg.a + arg.n ≤ arg.b ∨ arg.b + arg.m ≤ arg.a) :
    linkedRun kernel entry arg s = some 0 := by
  rw [linkedRun_refines linked]
  have wa : ¬ word64Modulus ≤ arg.a + arg.n := by omega
  have wb : ¬ word64Modulus ≤ arg.b + arg.m := by omega
  by_cases left : arg.a < arg.b + arg.m
  · have right : ¬ arg.b < arg.a + arg.n := by omega
    simp [spec, wa, wb, left, right]
  · simp [spec, wa, wb, left]

theorem linkedOverflow {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (arg : Args) (s : State)
    (overflow : word64Modulus ≤ arg.a + arg.n ∨ word64Modulus ≤ arg.b + arg.m) :
    linkedRun kernel entry arg s = some 2 := by
  rw [linkedRun_refines linked]
  by_cases wa : word64Modulus ≤ arg.a + arg.n
  · simp [spec, wa]
  · have wb : word64Modulus ≤ arg.b + arg.m := by omega
    simp [spec, wa, wb]

theorem linkedOverlap {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (arg : Args) (s : State)
    (aBound : arg.a + arg.n < word64Modulus)
    (bBound : arg.b + arg.m < word64Modulus)
    (left : arg.a < arg.b + arg.m) (right : arg.b < arg.a + arg.n) :
    linkedRun kernel entry arg s = some 1 := by
  rw [linkedRun_refines linked]
  have wa : ¬ word64Modulus ≤ arg.a + arg.n := by omega
  have wb : ¬ word64Modulus ≤ arg.b + arg.m := by omega
  simp [spec, wa, wb, left, right]

theorem nonempty_overlap_iff (arg : Args) (n : 0 < arg.n) (m : 0 < arg.m) :
    (arg.a < arg.b + arg.m ∧ arg.b < arg.a + arg.n) ↔
      ∃ x, arg.a ≤ x ∧ x < arg.a + arg.n ∧ arg.b ≤ x ∧ x < arg.b + arg.m := by
  constructor
  · rintro ⟨left, right⟩
    by_cases ab : arg.a ≤ arg.b
    · exact ⟨arg.b, by omega, by omega, by omega, by omega⟩
    · exact ⟨arg.a, by omega, by omega, by omega, by omega⟩
  · rintro ⟨x, a, ae, b, be⟩
    exact ⟨by omega, by omega⟩

/-- The three planner overlap checks among the startup context and
writable plan/array objects clear under the actual linked allocation
geometry. CALL setup and the checks against other input snapshots are
not included in this theorem. -/
theorem staticChecks_clear {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (layout : Layout) (base : Nat) (s : State)
    (bound : base + layout.bssEnd < word64Modulus) :
    linkedRun kernel entry ⟨base + layout.arrayOffset, 12480,
      base + layout.contextOffset, 120⟩ s = some 0 ∧
    linkedRun kernel entry ⟨base + layout.arrayOffset, 12480,
      base + layout.planOffset, 88⟩ s = some 0 ∧
    linkedRun kernel entry ⟨base + layout.planOffset, 88,
      base + layout.contextOffset, 120⟩ s = some 0 := by
  have p := layout.planBeforeContext
  have c := layout.contextBeforeArray
  have a := layout.arrayBeforeStack
  have st := layout.stackSize
  have se := layout.stackInside
  refine ⟨linkedClear linked _ s ?_ ?_ ?_, linkedClear linked _ s ?_ ?_ ?_,
    linkedClear linked _ s ?_ ?_ ?_⟩ <;> dsimp <;> omega

end ProjectAssembly.BootOverlap
