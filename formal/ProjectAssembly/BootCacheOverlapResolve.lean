import ProjectAssembly.BootCacheVariableSelection

namespace ProjectAssembly.BootCacheOverlapResolve

open ProjectAssembly.BootCacheVariableSelection (State)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x45, 0x85, 0xc9],
   [0x74, 0x41],
   [0x41, 0x39, 0xcf],
   [0x74, 0x37],
   [0x41, 0x83, 0xff, 0x00],
   [0x74, 0x2b],
   [0x83, 0xf9, 0x00],
   [0x74, 0x26],
   [0x41, 0x83, 0xff, 0x06],
   [0x75, 0x0d],
   [0x83, 0xf9, 0x04],
   [0x75, 0x59],
   [0x41, 0xbf, 0x04, 0x00, 0x00, 0x00],
   [0xeb, 0x19],
   [0x41, 0x83, 0xff, 0x04],
   [0x75, 0x4b],
   [0x83, 0xf9, 0x06],
   [0x75, 0x46],
   [0x41, 0xbf, 0x04, 0x00, 0x00, 0x00],
   [0xeb, 0x06],
   [0x41, 0xbf, 0x00, 0x00, 0x00, 0x00],
   [0x41, 0xff, 0xc1],
   [0xeb, 0x09],
   [0x41, 0x89, 0xcf],
   [0x41, 0xb9, 0x01, 0x00, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheOverlapResolve.hex") := by decide +kernel

theorem image_length : image.length = 79 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 376

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 5) (byte 4) 256,
    signedTarget (p + 10) (byte 9) 256,
    signedTarget (p + 16) (byte 15) 256,
    signedTarget (p + 21) (byte 20) 256,
    signedTarget (p + 27) (byte 26) 256,
    signedTarget (p + 32) (byte 31) 256,
    signedTarget (p + 40) (byte 39) 256,
    signedTarget (p + 46) (byte 45) 256,
    signedTarget (p + 51) (byte 50) 256,
    signedTarget (p + 59) (byte 58) 256,
    signedTarget (p + 70) (byte 69) 256]

structure Layout where
  undefinedEntry : Nat
  updateEntry : Nat

def expectedTargets (entry : Nat) (l : Layout) : List Nat :=
  let p := start entry
  [p + 70, p + 65, p + 59, p + 59, p + 40, l.undefinedEntry,
    p + 65, l.undefinedEntry, l.undefinedEntry, p + 65, l.updateEntry]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 79 = image
  targetsMatch : destinations entry = expectedTargets entry l
  updateEntry : start entry + 79 = l.updateEntry

theorem destination_fixture :
    destinations 0x3083e = expectedTargets 0x3083e ⟨0x30a2f, 0x30a05⟩ := by decide +kernel

structure Operands where
  currentUC : Nat
  incomingUC : Nat
  currentWB : Nat
  incomingWT : Nat
  forwardWT : Nat
  currentWT : Nat
  incomingWB : Nat
  reverseWT : Nat
  resultUC : Nat
  initialCount : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨byte 13, byte 18, byte 24, byte 29, dword 34, byte 43, byte 48, dword 53, dword 61, dword 75⟩

def specOperands : Operands := ⟨0, 0, 6, 4, 4, 4, 6, 4, 0, 1⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

/-- The comparison order is identical to the linked branches. Equal
types bypass the UC and WT assignments. The reverse branch is
taken only when the current type is not WB. -/
def combine (o : Operands) (current incoming : Nat) : Option Nat :=
  if current = incoming then some current
  else if current = o.currentUC then some o.resultUC
  else if incoming = o.incomingUC then some o.resultUC
  else if current = o.currentWB then
    if incoming = o.incomingWT then some o.forwardWT else none
  else if current = o.currentWT then
    if incoming = o.incomingWB then some o.reverseWT else none
  else none

def definedPair (a b : Nat) : Prop :=
  a = b ∨ a = 0 ∨ b = 0 ∨ (a = 6 ∧ b = 4) ∨ (a = 4 ∧ b = 6)

instance (a b : Nat) : Decidable (definedPair a b) := by
  unfold definedPair
  infer_instance

theorem same_type (a : Nat) : combine specOperands a a = some a := by
  simp only [combine, ite_eq_left (Eq.refl a)]

theorem uc_left (a : Nat) : combine specOperands 0 a = some 0 := by
  by_cases h : a = 0
  · subst a
    decide +kernel
  · have neq : (0 : Nat) ≠ a := Ne.symm h
    simp only [combine, ite_eq_right neq, specOperands]
    <;> rfl

theorem uc_right (a : Nat) : combine specOperands a 0 = some 0 := by
  by_cases h : a = 0
  · subst a
    decide +kernel
  · simp only [combine, specOperands, ite_eq_right h]
    <;> rfl

theorem wb_wt : combine specOperands 6 4 = some 4 := by decide +kernel
theorem wt_wb : combine specOperands 4 6 = some 4 := by decide +kernel

/-- All 25 architecturally admitted MTRR type pairs, in the order
UC, WC, WT, WP, WB. This is a finite proof of this explicit two-type
table, not a claim about arbitrary multi-record ordering. -/
def admitted : List Nat := [0, 1, 4, 5, 6]

def pairTable : List (List (Option Nat)) :=
  [[some 0, some 0, some 0, some 0, some 0],
   [some 0, some 1, none, none, none],
   [some 0, none, some 4, none, some 4],
   [some 0, none, none, some 5, none],
   [some 0, none, some 4, none, some 6]]

theorem admitted_table :
    admitted.map (fun a => admitted.map (combine specOperands a)) = pairTable := by
  decide +kernel

theorem rejects_undefined (a b : Nat) (bad : ¬ definedPair a b) :
    combine specOperands a b = none := by
  have ne : a ≠ b := fun h => bad (Or.inl h)
  have na : a ≠ 0 := fun h => bad (Or.inr (Or.inl h))
  have nb : b ≠ 0 := fun h => bad (Or.inr (Or.inr (Or.inl h)))
  by_cases wb : a = 6
  · have nw : b ≠ 4 := fun h => bad (Or.inr (Or.inr (Or.inr (Or.inl ⟨wb, h⟩))))
    simp only [combine, specOperands, ite_eq_right ne, ite_eq_right na, ite_eq_right nb,
      ite_eq_left wb, ite_eq_right nw]
  · by_cases wt : a = 4
    · have nw : b ≠ 6 := fun h => bad (Or.inr (Or.inr (Or.inr (Or.inr ⟨wt, h⟩))))
      simp only [combine, specOperands, ite_eq_right ne, ite_eq_right na, ite_eq_right nb,
        ite_eq_right wb, ite_eq_left wt, ite_eq_right nw]
    · simp only [combine, specOperands, ite_eq_right ne, ite_eq_right na, ite_eq_right nb,
        ite_eq_right wb, ite_eq_right wt]

def resolved (o : Operands) (current incoming count : Nat) : Option (Nat × Nat) :=
  if count = 0 then some (incoming, o.initialCount)
  else (combine o current incoming).map (fun ty => (ty, (count + 1) % (2^32)))

theorem first_match (a b : Nat) : resolved specOperands a b 0 = some (b, 1) := rfl

theorem subsequent_match (a b n ty : Nat) (positive : n ≠ 0)
    (small : n < 32) (selected : combine specOperands a b = some ty) :
    resolved specOperands a b n = some (ty, n + 1) := by
  have width : n + 1 < 2^32 := by omega
  simp only [resolved, ite_eq_right positive, selected, Option.map_some, Nat.mod_eq_of_lt width]

theorem subsequent_undefined (a b n : Nat) (positive : n ≠ 0)
    (bad : ¬ definedPair a b) :
    resolved specOperands a b n = none := by
  simp only [resolved, ite_eq_right positive, rejects_undefined a b bad, Option.map_none]

/-- The inputs are zero-extended DWORD values from the preceding
entry and record-load instructions. In particular an equal-type
path that omits a write to R15 has no nonzero high half to preserve. -/
def update (s : State) (ty n : Nat) : State :=
  { s with frame := { s.frame with regs := { s.frame.regs with r15 := ty } }, r9 := n }

def run (o : Operands) (l : Layout) (s : State) : Nat × State :=
  match resolved o s.frame.regs.r15 s.rcx s.r9 with
  | none => (l.undefinedEntry, s)
  | some (ty, n) => (l.updateEntry, update s ty n)

theorem run_first (l : Layout) (s : State) (zero : s.r9 = 0) :
    run specOperands l s = (l.updateEntry, update s s.rcx 1) := by
  simp only [run, zero, first_match]

theorem run_subsequent (l : Layout) (s : State) (ty : Nat)
    (positive : s.r9 ≠ 0) (small : s.r9 < 32)
    (selected : combine specOperands s.frame.regs.r15 s.rcx = some ty) :
    run specOperands l s = (l.updateEntry, update s ty (s.r9 + 1)) := by
  simp only [run, subsequent_match _ _ _ _ positive small selected]

theorem run_undefined (l : Layout) (s : State) (positive : s.r9 ≠ 0)
    (bad : ¬ definedPair s.frame.regs.r15 s.rcx) :
    run specOperands l s = (l.undefinedEntry, s) := by
  simp only [run, subsequent_undefined _ _ _ positive bad]

def Preserved (out : Nat × State) (s : State) : Prop :=
  out.2.frame.mem = s.frame.mem ∧ out.2.frame.rsp = s.frame.rsp ∧
  out.2.r8 = s.r8 ∧ out.2.rcx = s.rcx ∧ out.2.r10 = s.r10

set_option maxHeartbeats 2000000 in
theorem update_preserved (s : State) (pc ty n : Nat) :
    Preserved (pc, update s ty n) s := by
  unfold Preserved update
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

set_option maxHeartbeats 2000000 in
theorem run_preserved (o : Operands) (l : Layout) (s : State) :
    Preserved (run o l s) s := by
  unfold run
  cases h : resolved o s.frame.regs.r15 s.rcx s.r9 with
  | none =>
    rw [h]
    exact ⟨rfl, rfl, rfl, rfl, rfl⟩
  | some v =>
    rcases v with ⟨ty, n⟩
    rw [h]
    exact update_preserved s _ ty n

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (s : State) :
    Option (Nat × State) :=
  if (kernel.drop (start entry)).take 79 = image ∧
    destinations entry = expectedTargets entry l ∧ start entry + 79 = l.updateEntry ∧
    s.frame.regs.r15 < 2^32 ∧ s.rcx < 2^32 ∧ s.r9 < 2^32 then
    some (run decodedOperands l s)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : State)
    (current : s.frame.regs.r15 < 2^32) (incoming : s.rcx < 2^32) (count : s.r9 < 2^32) :
    linkedRun kernel entry l s = some (run specOperands l s) := by
  have h : (kernel.drop (start entry)).take 79 = image ∧
    destinations entry = expectedTargets entry l ∧ start entry + 79 = l.updateEntry ∧
    s.frame.regs.r15 < 2^32 ∧ s.rcx < 2^32 ∧ s.r9 < 2^32 :=
    ⟨linked.bytes, linked.targetsMatch, linked.updateEntry, current, incoming, count⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCacheOverlapResolve
