import ProjectAssembly.BootCacheVariableScan

namespace ProjectAssembly.BootCacheSegmentLoop

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCacheCr0Width (Machine)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x4c, 0x89, 0xe0],
   [0x4c, 0x01, 0xe8],
   [0x72, 0x72],
   [0x48, 0x3b, 0x44, 0x24, 0x18],
   [0x77, 0x6b],
   [0x48, 0x89, 0x04, 0x24],
   [0x4c, 0x89, 0x64, 0x24, 0x08],
   [0x48, 0x8b, 0x74, 0x24, 0x08],
   [0x48, 0x8d, 0x54, 0x24, 0x10],
   [0x48, 0x89, 0xdf],
   [0xe8, 0x1d, 0xf5, 0xff, 0xff],
   [0x39, 0xe8],
   [0x75, 0x37],
   [0x48, 0x8b, 0x44, 0x24, 0x10],
   [0x48, 0x3b, 0x44, 0x24, 0x08],
   [0x76, 0x39],
   [0x48, 0x3b, 0x04, 0x24],
   [0x76, 0x04],
   [0x48, 0x8b, 0x04, 0x24],
   [0x48, 0x89, 0x44, 0x24, 0x08],
   [0x48, 0x3b, 0x04, 0x24],
   [0x72, 0xc9],
   [0x31, 0xc0],
   [0xeb, 0x33]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheSegmentLoop.hex") := by decide +kernel

theorem image_length : image.length = 83 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 895

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 8) (byte 7) 256,
    signedTarget (p + 15) (byte 14) 256,
    signedTarget (p + 42) (dword 38) (2^32),
    signedTarget (p + 46) (byte 45) 256,
    signedTarget (p + 58) (byte 57) 256,
    signedTarget (p + 64) (byte 63) 256,
    signedTarget (p + 79) (byte 78) 256,
    signedTarget (p + 83) (byte 82) 256]

structure Layout where
  overflow : Nat
  helper : Nat
  notWB : Nat
  ledger : Nat
  ret : Nat

def expectedTargets (entry : Nat) (l : Layout) : List Nat :=
  [l.overflow, l.overflow, l.helper, l.notWB, l.ledger, start entry + 68,
    start entry + 24, l.ret]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 83 = image
  targetsMatch : destinations entry = expectedTargets entry l

theorem destination_fixture :
    destinations 0x30f78 =
      expectedTargets 0x30f78 ⟨0x31371, 0x3083e, 0x3135c, 0x3136a, 0x3137d⟩ := by
  decide +kernel

structure Operands where
  limitOffset : Nat
  initialCursorOffset : Nat
  cursorLoadOffset : Nat
  nextPointerOffset : Nat
  nextLoadOffset : Nat
  cursorCompareOffset : Nat
  advanceOffset : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨byte 12, byte 23, byte 28, byte 33, byte 50, byte 55, byte 72⟩

def specOperands : Operands := ⟨24, 8, 8, 16, 16, 8, 8⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

def sp (s : Machine) : Nat := s.frame.rsp
def base (s : Machine) : Nat := s.frame.regs.r12
def ending (s : Machine) : Nat := base s + s.frame.regs.r13
def limit (o : Operands) (s : Machine) : Nat :=
  readLE s.frame.mem (sp s + o.limitOffset) 8

def initializeLocals (o : Operands) (s : Machine) : ByteMemory :=
  writeLE (writeLE s.frame.mem (sp s) 8 (ending s))
    (sp s + o.initialCursorOffset) 8 (base s)

structure SetupResult where
  target : Nat
  rax : Nat
  mem : ByteMemory

/-- The unsigned ADD carry guard precedes both local stores.
The successful branch uses the exact sum, not the wrapped result.
The preceding input guard supplies a nonempty requested length. -/
def setup (o : Operands) (entry : Nat) (l : Layout) (s : Machine) : SetupResult :=
  if 2^64 ≤ ending s then ⟨l.overflow, ending s % (2^64), s.frame.mem⟩
  else if limit o s < ending s then ⟨l.overflow, ending s, s.frame.mem⟩
  else ⟨start entry + 24, ending s, initializeLocals o s⟩

theorem rejects_carry (entry : Nat) (l : Layout) (s : Machine)
    (bad : 2^64 ≤ ending s) :
    setup specOperands entry l s = ⟨l.overflow, ending s % (2^64), s.frame.mem⟩ := by
  simp only [setup, ite_eq_left bad]

theorem rejects_limit (entry : Nat) (l : Layout) (s : Machine)
    (nowrap : ending s < 2^64) (bad : limit specOperands s < ending s) :
    setup specOperands entry l s = ⟨l.overflow, ending s, s.frame.mem⟩ := by
  simp only [setup, ite_eq_right (Nat.not_le.mpr nowrap), ite_eq_left bad]

theorem setup_accepts (entry : Nat) (l : Layout) (s : Machine)
    (nowrap : ending s < 2^64) (bound : ending s ≤ limit specOperands s) :
    setup specOperands entry l s = ⟨start entry + 24, ending s, initializeLocals specOperands s⟩ := by
  simp only [setup, ite_eq_right (Nat.not_le.mpr nowrap), ite_eq_right (Nat.not_lt.mpr bound)]

theorem initialized_end (s : Machine) (nowrap : ending s < 2^64) :
    readLE (initializeLocals specOperands s) (sp s) 8 = ending s := by
  let first := writeLE s.frame.mem (sp s) 8 (ending s)
  have same : readLE (initializeLocals specOperands s) (sp s) 8 = readLE first (sp s) 8 := by
    apply readLE_congr
    intro a lo hi
    change writeLE first (sp s + 8) 8 (base s) a = first a
    exact writeLE_outside _ _ _ _ _ (by omega)
  rw [same]
  exact readLE_writeLE _ _ _ _ nowrap

theorem initialized_cursor (s : Machine) (width : base s < 2^64) :
    readLE (initializeLocals specOperands s) (sp s + 8) 8 = base s := by
  change readLE (writeLE (writeLE s.frame.mem (sp s) 8 (ending s))
    (sp s + 8) 8 (base s)) (sp s + 8) 8 = base s
  exact readLE_writeLE _ _ _ _ width

theorem initialize_outside (s : Machine) (a : Nat)
    (outside : a < sp s ∨ sp s + 16 ≤ a) :
    initializeLocals specOperands s a = s.frame.mem a := by
  change writeLE (writeLE s.frame.mem (sp s) 8 (ending s))
    (sp s + 8) 8 (base s) a = s.frame.mem a
  rw [writeLE_outside _ _ _ _ _ (by omega), writeLE_outside _ _ _ _ _ (by omega)]

/-- The helper receives the actual local cursor, a pointer to the
NEXT slot, and the cache-policy context. Stack mapping, alignment,
call/return semantics and helper correctness remain separate premises. -/
structure CallArgs where
  rdi : Nat
  rsi : Nat
  rdx : Nat
  deriving DecidableEq

def callArgs (o : Operands) (s : Machine) (m : ByteMemory) : CallArgs :=
  ⟨s.frame.regs.rbx, readLE m (sp s + o.cursorLoadOffset) 8,
    sp s + o.nextPointerOffset⟩

theorem initial_call (s : Machine) (width : base s < 2^64) :
    callArgs specOperands s (initializeLocals specOperands s) =
      ⟨s.frame.regs.rbx, base s, sp s + 16⟩ := by
  change (⟨s.frame.regs.rbx, readLE (initializeLocals specOperands s) (sp s + 8) 8,
    sp s + 16⟩ : CallArgs) = _
  rw [initialized_cursor s width]

structure Reply where
  rax : Nat
  next : Nat

def typeMatches (expected : Nat) (v : Reply) : Prop :=
  v.rax % (2^32) = expected % (2^32)

instance (expected : Nat) (v : Reply) : Decidable (typeMatches expected v) := by
  unfold typeMatches
  infer_instance

def clamp (next finish : Nat) : Nat := if next ≤ finish then next else finish

theorem clamp_bounds (cursor next finish : Nat) (cur : cursor < finish)
    (progress : cursor < next) : cursor < clamp next finish ∧ clamp next finish ≤ finish := by
  by_cases h : next ≤ finish
  · rw [clamp, ite_eq_left h]
    exact ⟨progress, h⟩
  · rw [clamp, ite_eq_right h]
    exact ⟨cur, Nat.le_refl _⟩

inductive Step where
  | wrongType | stalled | again (cursor : Nat) | complete
  deriving DecidableEq, Repr

/-- Grouped caller semantics following the linked CALL. A mismatch
is rejected before reading NEXT; a nonadvancing NEXT is rejected
before storing the cursor; an accepted NEXT is clamped to END. -/
def step (expected cursor finish : Nat) (v : Reply) : Step :=
  if typeMatches expected v then
    if v.next ≤ cursor then .stalled
    else if clamp v.next finish < finish then .again (clamp v.next finish)
    else .complete
  else .wrongType

theorem rejects_type (expected cursor finish : Nat) (v : Reply)
    (bad : ¬ typeMatches expected v) :
    step expected cursor finish v = .wrongType := by
  simp only [step, ite_eq_right bad]

theorem rejects_nonadvance (expected cursor finish : Nat) (v : Reply)
    (same : typeMatches expected v) (bad : v.next ≤ cursor) :
    step expected cursor finish v = .stalled := by
  simp only [step, ite_eq_left same, ite_eq_left bad]

theorem good_step (expected cursor finish : Nat) (v : Reply)
    (same : typeMatches expected v) (progress : cursor < v.next) :
    step expected cursor finish v =
      if clamp v.next finish < finish then .again (clamp v.next finish) else .complete := by
  simp only [step, ite_eq_left same, ite_eq_right (Nat.not_le.mpr progress)]

theorem again_bounds (expected cursor finish next : Nat) (v : Reply)
    (cur : cursor < finish) (h : step expected cursor finish v = .again next) :
    cursor < next ∧ next < finish := by
  unfold step at h
  split at h
  · split at h
    · contradiction
    · rename_i progress
      split at h
      · rename_i inside
        have eq : clamp v.next finish = next := Step.again.inj h
        have b := clamp_bounds cursor v.next finish cur (Nat.lt_of_not_ge progress)
        rw [← eq]
        exact ⟨b.1, inside⟩
      · contradiction
  · contradiction

theorem complete_clamps (expected cursor finish : Nat) (v : Reply)
    (cur : cursor < finish) (h : step expected cursor finish v = .complete) :
    clamp v.next finish = finish := by
  unfold step at h
  split at h
  · split at h
    · contradiction
    · rename_i progress
      split at h
      · contradiction
      · rename_i done
        have b := clamp_bounds cursor v.next finish cur (Nat.lt_of_not_ge progress)
        omega
  · contradiction

/-- The callback's post-return snapshot may include its own private
stack effects. Only stable END/CURSOR reads and restored calling-frame
registers are required here; NEXT is read from that snapshot. -/
structure CallbackLocals (m : ByteMemory) (s : Machine) (cursor finish : Nat) : Prop where
  endValue : readLE m (sp s) 8 = finish
  cursorValue : readLE m (sp s + 8) 8 = cursor

def stepFromMemory (o : Operands) (s : Machine) (m : ByteMemory) (rax : Nat) : Step :=
  step s.frame.regs.rbp (readLE m (sp s + o.cursorCompareOffset) 8)
    (readLE m (sp s) 8) ⟨rax, readLE m (sp s + o.nextLoadOffset) 8⟩

theorem callback_step (s : Machine) (m : ByteMemory) (rax cursor finish : Nat)
    (stable : CallbackLocals m s cursor finish) :
    stepFromMemory specOperands s m rax =
      step s.frame.regs.rbp cursor finish ⟨rax, readLE m (sp s + 16) 8⟩ := by
  change step s.frame.regs.rbp (readLE m (sp s + 8) 8)
    (readLE m (sp s) 8) ⟨rax, readLE m (sp s + 16) 8⟩ = _
  rw [stable.endValue, stable.cursorValue]

def advanceMemory (o : Operands) (s : Machine) (m : ByteMemory) (next : Nat) : ByteMemory :=
  writeLE m (sp s + o.advanceOffset) 8 next

theorem advance_value (s : Machine) (m : ByteMemory) (next : Nat) (width : next < 2^64) :
    readLE (advanceMemory specOperands s m next) (sp s + 8) 8 = next := by
  change readLE (writeLE m (sp s + 8) 8 next) (sp s + 8) 8 = next
  exact readLE_writeLE _ _ _ _ width

theorem advance_outside (s : Machine) (m : ByteMemory) (next a : Nat)
    (outside : a < sp s + 8 ∨ sp s + 16 ≤ a) :
    advanceMemory specOperands s m next a = m a := by
  change writeLE m (sp s + 8) 8 next a = m a
  exact writeLE_outside _ _ _ _ _ (by omega)

theorem advance_preserves_end (s : Machine) (m : ByteMemory) (next : Nat) :
    readLE (advanceMemory specOperands s m next) (sp s) 8 = readLE m (sp s) 8 := by
  apply readLE_congr
  intro a lo hi
  exact advance_outside s m next a (Or.inl (by omega))

inductive Outcome where
  | complete | wrongType | stalled | exhausted
  deriving DecidableEq, Repr

/-- The exact remaining byte distance is a bound on successful
iterations, since each backedge advances the unsigned cursor by at
least one. Exhaustion is a model-only sentinel, not a kernel exit. -/
def iterate (expected finish : Nat) (reply : Nat → Reply) : Nat → Nat → Outcome
  | 0, _ => .exhausted
  | n + 1, cursor =>
    match step expected cursor finish (reply cursor) with
    | .wrongType => .wrongType
    | .stalled => .stalled
    | .complete => .complete
    | .again next => iterate expected finish reply n next

theorem no_exhaustion (expected finish : Nat) (reply : Nat → Reply) (fuel cursor : Nat)
    (inside : cursor < finish) (enough : finish - cursor ≤ fuel) :
    iterate expected finish reply fuel cursor ≠ .exhausted := by
  induction fuel generalizing cursor with
  | zero => omega
  | succ n ih =>
    cases h : step expected cursor finish (reply cursor) with
    | wrongType => simp [iterate, h]
    | stalled => simp [iterate, h]
    | complete => simp [iterate, h]
    | again next =>
      have b := again_bounds expected cursor finish next (reply cursor) inside h
      simp only [iterate, h]
      exact ih next b.2 (by omega)

theorem all_good (expected finish : Nat) (reply : Nat → Reply) (fuel cursor : Nat)
    (inside : cursor < finish) (enough : finish - cursor ≤ fuel)
    (good : ∀ c, cursor ≤ c → c < finish →
      typeMatches expected (reply c) ∧ c < (reply c).next) :
    iterate expected finish reply fuel cursor = .complete := by
  induction fuel generalizing cursor with
  | zero => omega
  | succ n ih =>
    obtain ⟨same, progress⟩ := good cursor (Nat.le_refl _) inside
    have b := clamp_bounds cursor (reply cursor).next finish inside progress
    by_cases h : clamp (reply cursor).next finish < finish
    · rw [iterate, good_step expected cursor finish (reply cursor) same progress, ite_eq_left h]
      apply ih _ h (by omega)
      intro c lo hi
      exact good c (by omega) hi
    · rw [iterate, good_step expected cursor finish (reply cursor) same progress, ite_eq_right h]

/-- A linked model returns preflight effects and the conditional
loop outcome. The reply oracle must represent the actual helper
calls with stable locals and restored callee-saved registers.
Actual helper refinement and complete architectural call state
remain outstanding; the model does not assert them. -/
def run (o : Operands) (entry : Nat) (l : Layout) (s : Machine)
    (reply : Nat → Reply) : SetupResult × Option Outcome :=
  let pre := setup o entry l s
  if 2^64 ≤ ending s then (pre, none)
  else if limit o s < ending s then (pre, none)
  else (pre, some (iterate s.frame.regs.rbp (ending s) reply
    (ending s - base s) (base s)))

theorem run_no_exhaustion (entry : Nat) (l : Layout) (s : Machine)
    (reply : Nat → Reply) (inside : base s < ending s) :
    (run specOperands entry l s reply).2 ≠ some .exhausted := by
  unfold run
  split
  · change (none : Option Outcome) ≠ some .exhausted
    decide
  · split
    · change (none : Option Outcome) ≠ some .exhausted
      decide
    · intro h
      have bad : iterate s.frame.regs.rbp (ending s) reply (ending s - base s) (base s) =
          .exhausted := Option.some.inj h
      exact no_exhaustion _ _ _ _ _ inside (Nat.le_refl _) bad

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (s : Machine) (reply : Nat → Reply) : Option (SetupResult × Option Outcome) :=
  if (kernel.drop (start entry)).take 83 = image ∧
    destinations entry = expectedTargets entry l then
    some (run decodedOperands entry l s reply)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : Machine) (reply : Nat → Reply) :
    linkedRun kernel entry l s reply = some (run specOperands entry l s reply) := by
  have h : (kernel.drop (start entry)).take 83 = image ∧
      destinations entry = expectedTargets entry l := ⟨linked.bytes, linked.targetsMatch⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCacheSegmentLoop
