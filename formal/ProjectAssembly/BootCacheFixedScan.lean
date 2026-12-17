import ProjectAssembly.BootCacheArrayStorage

namespace ProjectAssembly.BootCacheFixedScan

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheCr0Width (Machine)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0xf7, 0x03, 0x04, 0x00, 0x00, 0x00],
   [0x74, 0x5c],
   [0x45, 0x31, 0xff],
   [0x41, 0x83, 0xff, 0x0b],
   [0x73, 0x53],
   [0x4a, 0x8b, 0x44, 0xfb, 0x38],
   [0x45, 0x31, 0xdb],
   [0x44, 0x89, 0xd9],
   [0xc1, 0xe1, 0x03],
   [0x48, 0x89, 0xc2],
   [0x48, 0xd3, 0xea],
   [0x81, 0xe2, 0xff, 0x00, 0x00, 0x00],
   [0x83, 0xfa, 0x00],
   [0x74, 0x18],
   [0x83, 0xfa, 0x01],
   [0x74, 0x21],
   [0x83, 0xfa, 0x04],
   [0x74, 0x0e],
   [0x83, 0xfa, 0x05],
   [0x74, 0x09],
   [0x83, 0xfa, 0x06],
   [0x0f, 0x85, 0x39, 0x01, 0x00, 0x00],
   [0x41, 0xff, 0xc3],
   [0x41, 0x83, 0xfb, 0x08],
   [0x72, 0xc8],
   [0x41, 0xff, 0xc7],
   [0xeb, 0xb5],
   [0xf7, 0x03, 0x10, 0x00, 0x00, 0x00],
   [0x0f, 0x84, 0x1f, 0x01, 0x00, 0x00],
   [0xeb, 0xe4],
   [0x45, 0x31, 0xff]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheFixedScan.hex") := by decide +kernel

theorem image_length : image.length = 103 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 625

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 8) (byte 7) 256,
    signedTarget (p + 17) (byte 16) 256,
    signedTarget (p + 48) (byte 47) 256,
    signedTarget (p + 53) (byte 52) 256,
    signedTarget (p + 58) (byte 57) 256,
    signedTarget (p + 63) (byte 62) 256,
    signedTarget (p + 72) (dword 68) (2^32),
    signedTarget (p + 81) (byte 80) 256,
    signedTarget (p + 86) (byte 85) 256,
    signedTarget (p + 98) (dword 94) (2^32),
    signedTarget (p + 100) (byte 99) 256]

structure Layout where
  ledger : Nat
  ready : Nat

def expectedTargets (entry : Nat) (l : Layout) : List Nat :=
  let p := start entry
  [p + 100, p + 100, p + 72, p + 86, p + 72, p + 72,
    l.ledger, p + 25, p + 11, l.ledger, p + 72]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 103 = image
  targetsMatch : destinations entry = expectedTargets entry l
  readyEntry : start entry + 103 = l.ready

theorem destination_fixture :
    destinations 0x30f78 = expectedTargets 0x30f78 ⟨0x3136a, 0x31250⟩ := by decide +kernel

structure Operands where
  fixedMask : Nat
  registers : Nat
  fixedOffset : Nat
  stride : Nat
  shift : Nat
  typeMask : Nat
  uc : Nat
  wc : Nat
  wt : Nat
  wp : Nat
  wb : Nat
  bytesPerReg : Nat
  wcMask : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 2, byte 14, byte 21, 2 ^ (byte 20 / 64), byte 30, dword 39,
    byte 45, byte 50, byte 55, byte 60, byte 65, byte 78, dword 88⟩

def specOperands : Operands := ⟨4, 11, 56, 8, 3, 255, 0, 1, 4, 5, 6, 8, 16⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

def flags (s : Machine) : Nat := readLE s.frame.mem s.frame.regs.rbx 4

def fixedEnabled (o : Operands) (s : Machine) : Prop := (flags s &&& o.fixedMask) ≠ 0
instance (o : Operands) (s : Machine) : Decidable (fixedEnabled o s) := by
  unfold fixedEnabled
  infer_instance

def wcEnabled (o : Operands) (s : Machine) : Prop := (flags s &&& o.wcMask) ≠ 0
instance (o : Operands) (s : Machine) : Decidable (wcEnabled o s) := by
  unfold wcEnabled
  infer_instance

def regIndex (o : Operands) (k : Nat) : Nat := k / o.bytesPerReg
def byteIndex (o : Operands) (k : Nat) : Nat := k % o.bytesPerReg

def registerWord (o : Operands) (s : Machine) (i : Nat) : Nat :=
  readLE s.frame.mem (s.frame.regs.rbx + o.fixedOffset + o.stride * i) 8

def shiftCount (o : Operands) (k : Nat) : Nat :=
  (byteIndex o k * 2 ^ (o.shift % 32)) % (2^32)

def selectedType (o : Operands) (s : Machine) (k : Nat) : Nat :=
  (registerWord o s (regIndex o k) >>> (shiftCount o k % 64)) &&& o.typeMask

def validType (o : Operands) (s : Machine) (k : Nat) : Prop :=
  selectedType o s k = o.uc ∨
    (selectedType o s k = o.wc ∧ wcEnabled o s) ∨
    selectedType o s k = o.wt ∨ selectedType o s k = o.wp ∨ selectedType o s k = o.wb

instance (o : Operands) (s : Machine) (k : Nat) : Decidable (validType o s k) := by
  unfold validType
  infer_instance

/-- Flatten the two bounded counters into register-major order.
Each step corresponds to one group of byte extraction and comparisons.
The mapped register words and flags are stable throughout the scan. -/
def scan (o : Operands) (s : Machine) : Nat → Nat → Option Nat
  | 0, _ => none
  | n + 1, k =>
    if validType o s k then scan o s n (k + 1) else some k

theorem scan_none (o : Operands) (s : Machine) (n j : Nat) :
    scan o s n j = none ↔ ∀ k, j ≤ k → k < j + n → validType o s k := by
  induction n generalizing j with
  | zero =>
    constructor
    · intro _ k hlo hhi
      omega
    · intro _
      rfl
  | succ n ih =>
    by_cases h : validType o s j
    · rw [scan, ite_eq_left h, ih]
      constructor
      · intro rest k hlo hhi
        by_cases eq : k = j
        · subst k
          exact h
        · exact rest k (by omega) (by omega)
      · intro all k hlo hhi
        exact all k (by omega) (by omega)
    · constructor
      · intro hscan
        simp only [scan, ite_eq_right h] at hscan
        cases hscan
      · intro all
        exact False.elim (h (all j (by omega) (by omega)))

theorem scan_bad (o : Operands) (s : Machine) (n j k : Nat)
    (h : scan o s n j = some k) :
    j ≤ k ∧ k < j + n ∧ ¬ validType o s k ∧
      (∀ i, j ≤ i → i < k → validType o s i) := by
  induction n generalizing j with
  | zero =>
    simp [scan] at h
  | succ n ih =>
    by_cases good : validType o s j
    · have next : scan o s n (j + 1) = some k := by
        simpa only [scan, ite_eq_left good] using h
      obtain ⟨lo, hi, bad, prev⟩ := ih (j + 1) next
      refine ⟨by omega, by omega, bad, ?_⟩
      intro i ilo ihi
      by_cases eq : i = j
      · subst i
        exact good
      · exact prev i (by omega) ihi
    · have eq : j = k := by
        simpa only [scan, ite_eq_right good, Option.some.injEq] using h
      subst k
      exact ⟨by omega, by omega, good, by intro i lo hi; omega⟩

theorem counters_in_range (k : Nat) (h : k < 88) :
    regIndex specOperands k < 11 ∧ byteIndex specOperands k < 8 := by
  change k / 8 < 11 ∧ k % 8 < 8
  omega

theorem counters_reconstruct (k : Nat) :
    8 * regIndex specOperands k + byteIndex specOperands k = k := by
  change 8 * (k / 8) + k % 8 = k
  omega

theorem counter_advance (k : Nat) (h : byteIndex specOperands k < 7) :
    regIndex specOperands (k + 1) = regIndex specOperands k ∧
      byteIndex specOperands (k + 1) = byteIndex specOperands k + 1 := by
  change k % 8 < 7 at h
  change (k + 1) / 8 = k / 8 ∧ (k + 1) % 8 = k % 8 + 1
  omega

theorem counter_next_register (k : Nat) (h : byteIndex specOperands k = 7) :
    regIndex specOperands (k + 1) = regIndex specOperands k + 1 ∧
      byteIndex specOperands (k + 1) = 0 := by
  change k % 8 = 7 at h
  change (k + 1) / 8 = k / 8 + 1 ∧ (k + 1) % 8 = 0
  omega

theorem exact_shift (k : Nat) :
    shiftCount specOperands k = 8 * byteIndex specOperands k := by
  change ((k % 8) * 8) % (2^32) = 8 * (k % 8)
  rw [Nat.mod_eq_of_lt (show (k % 8) * 8 < 2^32 by omega), Nat.mul_comm]

theorem exact_selected_type (s : Machine) (k : Nat) :
    selectedType specOperands s k =
      (registerWord specOperands s (regIndex specOperands k) >>>
        (8 * byteIndex specOperands k)) &&& 255 := by
  change (registerWord specOperands s (regIndex specOperands k) >>>
    (shiftCount specOperands k % 64)) &&& 255 = _
  have bound : 8 * byteIndex specOperands k < 64 := by
    change 8 * (k % 8) < 64
    omega
  rw [exact_shift, Nat.mod_eq_of_lt bound]

theorem register_inside_context (k : Nat) (h : k < 88) :
    56 + 8 * regIndex specOperands k + 8 ≤ 152 := by
  have hi := (counters_in_range k h).1
  omega

theorem wc_requires_flag (s : Machine) (k : Nat)
    (h : selectedType specOperands s k = 1) :
    validType specOperands s k ↔ wcEnabled specOperands s := by
  change (selectedType specOperands s k = 0 ∨
    (selectedType specOperands s k = 1 ∧ wcEnabled specOperands s) ∨
    selectedType specOperands s k = 4 ∨ selectedType specOperands s k = 5 ∨
    selectedType specOperands s k = 6) ↔ wcEnabled specOperands s
  simp [h]

def resetReg (s : Machine) : Machine :=
  { s with frame := { s.frame with regs := { s.frame.regs with r15 := 0 } } }

def badState (o : Operands) (s : Machine) (k : Nat) : Machine :=
  let f := s.frame
  let r := regIndex o k
  ⟨{ f with rax := registerWord o s r, regs := { f.regs with r15 := r } },
    shiftCount o k, selectedType o s k, s.r10, byteIndex o k⟩

def doneState (o : Operands) (s : Machine) : Machine :=
  let t := badState o s (o.registers * o.bytesPerReg - 1)
  resetReg { t with r11 := o.bytesPerReg }

/-- The skipped path changes only R15. The enabled path either stops
at the first invalid byte (including WC without capability), or completes
both counters and executes the shared XOR R15D,R15D. -/
def run (o : Operands) (l : Layout) (s : Machine) : Nat × Machine :=
  if fixedEnabled o s then
    match scan o s (o.registers * o.bytesPerReg) 0 with
    | some k => (l.ledger, badState o s k)
    | none => (l.ready, doneState o s)
  else (l.ready, resetReg s)

theorem skips_disabled (l : Layout) (s : Machine) (off : ¬ fixedEnabled specOperands s) :
    run specOperands l s = (l.ready, resetReg s) := by
  simp only [run, ite_eq_right off]

theorem rejects_first (l : Layout) (s : Machine) (k : Nat)
    (on : fixedEnabled specOperands s) (bad : scan specOperands s 88 0 = some k) :
    run specOperands l s = (l.ledger, badState specOperands s k) := by
  change scan specOperands s (specOperands.registers * specOperands.bytesPerReg) 0 = some k at bad
  simp only [run, ite_eq_left on, bad]

theorem accepts_all (l : Layout) (s : Machine) (on : fixedEnabled specOperands s)
    (all : ∀ k, k < 88 → validType specOperands s k) :
    run specOperands l s = (l.ready, doneState specOperands s) := by
  have h : scan specOperands s (specOperands.registers * specOperands.bytesPerReg) 0 = none := by
    apply (scan_none _ _ _ _).2
    intro k _ hi
    change k < 88 at hi
    exact all k hi
  simp only [run, ite_eq_left on, h]

theorem done_counters (s : Machine) :
    (doneState specOperands s).frame.regs.r15 = 0 ∧
    (doneState specOperands s).r11 = 8 ∧
    (doneState specOperands s).rcx = 56 := by
  exact ⟨rfl, rfl, rfl⟩

def MemoryPreserved (out s : Machine) : Prop :=
  out.frame.mem = s.frame.mem ∧ out.frame.rsp = s.frame.rsp

theorem reset_preserves (s : Machine) : MemoryPreserved (resetReg s) s :=
  ⟨rfl, rfl⟩

theorem bad_preserves (o : Operands) (s : Machine) (k : Nat) :
    MemoryPreserved (badState o s k) s :=
  ⟨rfl, rfl⟩

set_option maxHeartbeats 1000000 in
theorem done_preserves (o : Operands) (s : Machine) :
    MemoryPreserved (doneState o s) s := by
  let t := badState o s (o.registers * o.bytesPerReg - 1)
  let u : Machine := { t with r11 := o.bytesPerReg }
  have h₁ : MemoryPreserved t s := bad_preserves o s _
  have h₂ : MemoryPreserved (resetReg u) u := reset_preserves u
  change MemoryPreserved (resetReg u) s
  exact ⟨h₂.1.trans h₁.1, h₂.2.trans h₁.2⟩

set_option maxHeartbeats 1000000 in
theorem preserves_memory (o : Operands) (l : Layout) (s : Machine) :
    (run o l s).2.frame.mem = s.frame.mem ∧ (run o l s).2.frame.rsp = s.frame.rsp := by
  change MemoryPreserved (run o l s).2 s
  by_cases on : fixedEnabled o s
  · cases h : scan o s (o.registers * o.bytesPerReg) 0 with
    | none =>
      rw [run, ite_eq_left on, h]
      exact done_preserves o s
    | some k =>
      rw [run, ite_eq_left on, h]
      exact bad_preserves o s k
  · rw [run, ite_eq_right on]
    exact reset_preserves s

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (s : Machine) :
    Option (Nat × Machine) :=
  if (kernel.drop (start entry)).take 103 = image ∧
    destinations entry = expectedTargets entry l ∧ start entry + 103 = l.ready then
    some (run decodedOperands l s)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : Machine) :
    linkedRun kernel entry l s = some (run specOperands l s) := by
  have h : (kernel.drop (start entry)).take 103 = image ∧
      destinations entry = expectedTargets entry l ∧ start entry + 103 = l.ready :=
    ⟨linked.bytes, linked.targetsMatch, linked.readyEntry⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCacheFixedScan
