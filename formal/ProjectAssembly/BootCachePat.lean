import ProjectAssembly.BootCacheCr0Width

namespace ProjectAssembly.BootCachePat

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheCr0Width (Machine)

def listing : List (List Nat) :=
  [[0x44, 0x89, 0xd9],
   [0xc1, 0xe1, 0x03],
   [0x4c, 0x89, 0xd2],
   [0x48, 0xd3, 0xea],
   [0x81, 0xe2, 0xff, 0x00, 0x00, 0x00],
   [0x83, 0xfa, 0x00],
   [0x74, 0x21],
   [0x83, 0xfa, 0x01],
   [0x0f, 0x84, 0xd4, 0x02, 0x00, 0x00],
   [0x83, 0xfa, 0x04],
   [0x74, 0x13],
   [0x83, 0xfa, 0x05],
   [0x74, 0x0e],
   [0x83, 0xfa, 0x06],
   [0x74, 0x09],
   [0x83, 0xfa, 0x07],
   [0x0f, 0x85, 0xdc, 0x02, 0x00, 0x00],
   [0x41, 0xff, 0xc3],
   [0x41, 0x83, 0xfb, 0x08],
   [0x72, 0xbf],
   [0x8b, 0x43, 0x20],
   [0x25, 0xff, 0x00, 0x00, 0x00],
   [0x83, 0xf8, 0x06],
   [0x0f, 0x85, 0xb4, 0x02, 0x00, 0x00],
   [0xb9, 0x77, 0x02, 0x00, 0x00],
   [0x0f, 0x32],
   [0x48, 0xc1, 0xe2, 0x20],
   [0x48, 0x09, 0xd0],
   [0x48, 0x3b, 0x43, 0x20],
   [0x0f, 0x85, 0xaa, 0x02, 0x00, 0x00]]

def wcListing : List (List Nat) := [[0xe9, 0x3f, 0xfd, 0xff, 0xff]]

def image := listing.flatten
def wcImage := wcListing.flatten

theorem certificate_matches :
    String.ofList ((listing ++ wcListing).flatMap BootSection.renderLine) =
      (include_str "BootCachePat.hex") := by decide +kernel

theorem lengths : image.length = 106 ∧ wcImage.length = 5 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0

def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def signedTarget (next value modulus : Nat) : Nat :=
  if value < modulus / 2 then next + value else next - (modulus - value)

def start (entry : Nat) : Nat := entry + 222

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 23) (byte 22) 256,
    signedTarget (p + 32) (dword 28) (2^32),
    signedTarget (p + 37) (byte 36) 256,
    signedTarget (p + 42) (byte 41) 256,
    signedTarget (p + 47) (byte 46) 256,
    signedTarget (p + 56) (dword 52) (2^32),
    signedTarget (p + 65) (byte 64) 256,
    signedTarget (p + 82) (dword 78) (2^32),
    signedTarget (p + 106) (dword 102) (2^32)]

def wcByte (p : Nat) : Nat := (wcImage[p]?).getD 0

def wcDestination (wc : Nat) : Nat :=
  signedTarget (wc + 5)
    (wcByte 1 + 256 * wcByte 2 + 65536 * wcByte 3 + 16777216 * wcByte 4) (2^32)

theorem destination_fixture :
    destinations 0x30f78 =
      [0x3108e, 0x3134a, 0x3108e, 0x3108e, 0x3108e,
        0x3136a, 0x31056, 0x3135c, 0x3136a] ∧
    wcDestination 0x3134a = 0x3108e := by decide +kernel

structure Layout where
  typeOK : Nat
  wc : Nat
  ledger : Nat
  notWB : Nat
  ready : Nat

def expectedTargets (entry : Nat) (l : Layout) : List Nat :=
  [l.typeOK, l.wc, l.typeOK, l.typeOK, l.typeOK, l.ledger,
    start entry, l.notWB, l.ledger]

def layoutValid (entry : Nat) (l : Layout) : Prop :=
  destinations entry = expectedTargets entry l ∧
  wcDestination l.wc = l.typeOK ∧
  start entry + 56 = l.typeOK ∧
  start entry + 106 = l.ready

instance (entry : Nat) (l : Layout) : Decidable (layoutValid entry l) := by
  unfold layoutValid
  infer_instance

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 106 = image
  wcBytes : (kernel.drop l.wc).take 5 = wcImage
  layout : layoutValid entry l

structure Operands where
  indexShift : Nat
  typeMask : Nat
  types : List Nat
  count : Nat
  patLowOffset : Nat
  lowMask : Nat
  required : Nat
  msr : Nat
  highShift : Nat
  patFullOffset : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨byte 5, dword 14, [byte 20, byte 25, byte 34, byte 39, byte 44, byte 49],
    byte 62, byte 67, dword 69, byte 75, dword 83, byte 92, byte 99⟩

def specOperands : Operands :=
  ⟨3, 255, [0, 1, 4, 5, 6, 7], 8, 32, 255, 6, 631, 32, 32⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

/-- MOV ECX,R11D; SHL ECX,3; MOV RDX,R10; SHR RDX,CL; AND EDX,255.
The loop invariant bounds the counter to 0..7 before these instructions.
The two shift-count masks reflect the operand widths. -/
def indexShift (o : Operands) (j : Nat) : Nat :=
  (j * 2 ^ (o.indexShift % 32)) % (2^32)

def patByte (o : Operands) (pat j : Nat) : Nat :=
  (pat >>> (indexShift o j % 64)) &&& o.typeMask

def validType (o : Operands) (pat j : Nat) : Prop :=
  o.types.contains (patByte o pat j) = true

instance (o : Operands) (pat j : Nat) : Decidable (validType o pat j) := by
  unfold validType
  infer_instance

/-- The six comparisons admit exactly the listed types. WC takes the
certified out-of-line JMP to the same increment as the other valid
types; there is no MTRR WC-capability test in this PAT branch. -/
def scan (o : Operands) (pat : Nat) : Nat → Nat → Option Nat
  | 0, _ => none
  | n + 1, j =>
    if validType o pat j then scan o pat n (j + 1) else some j

theorem scan_none (o : Operands) (pat n j : Nat) :
    scan o pat n j = none ↔
      ∀ k, j ≤ k → k < j + n → validType o pat k := by
  induction n generalizing j with
  | zero =>
    constructor
    · intro _ k hlo hhi
      omega
    · intro _
      rfl
  | succ n ih =>
    by_cases h : validType o pat j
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

theorem scan_bad (o : Operands) (pat n j k : Nat)
    (h : scan o pat n j = some k) :
    j ≤ k ∧ k < j + n ∧ ¬ validType o pat k ∧
      (∀ i, j ≤ i → i < k → validType o pat i) := by
  induction n generalizing j with
  | zero =>
    simp [scan] at h
  | succ n ih =>
    by_cases good : validType o pat j
    · have next : scan o pat n (j + 1) = some k := by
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

theorem exact_byte_index (pat j : Nat) (h : j < 8) :
    patByte specOperands pat j = (pat >>> (8 * j)) &&& 255 := by
  change (pat >>> (indexShift specOperands j % 64)) &&& 255 =
    (pat >>> (8 * j)) &&& 255
  have small : j * 8 < 2^32 := by omega
  have smallShift : j * 8 < 64 := by omega
  have idx : indexShift specOperands j = j * 8 := by
    change (j * 8) % (2^32) = j * 8
    exact Nat.mod_eq_of_lt small
  rw [idx, Nat.mod_eq_of_lt smallShift, Nat.mul_comm j 8]

/-- Architectural EDX:EAX outputs of RDMSR at the decoded selector.
Both halves are zero-extended DWORDs. The actual read must succeed and
correspond to these supplied values. -/
structure MsrRead where
  low : Fin (2^32)
  high : Fin (2^32)

def highWord (o : Operands) (v : MsrRead) : Nat :=
  v.high.val <<< (o.highShift % 64)

def fullWord (o : Operands) (v : MsrRead) : Nat :=
  v.low.val ||| highWord o v

def lowType (o : Operands) (s : Machine) : Nat :=
  readLE s.frame.mem (s.frame.regs.rbx + o.patLowOffset) 4 &&& o.lowMask

def expectedPat (o : Operands) (s : Machine) : Nat :=
  readLE s.frame.mem (s.frame.regs.rbx + o.patFullOffset) 8

def invalidState (o : Operands) (s : Machine) (j : Nat) : Machine :=
  ⟨s.frame, indexShift o j, patByte o s.r10 j, s.r10, j⟩

def checkedState (o : Operands) (s : Machine) : Machine :=
  ⟨{ s.frame with rax := lowType o s }, indexShift o (o.count - 1),
    patByte o s.r10 (o.count - 1), s.r10, o.count⟩

def liveState (o : Operands) (s : Machine) (v : MsrRead) : Machine :=
  ⟨{ s.frame with rax := fullWord o v }, o.msr, highWord o v, s.r10, o.count⟩

/-- Start at the PAT loop with R11D=0 (the preceding certified slice).
All mapped snapshot reads are stable. The grouped semantics distinguish
invalid type, non-WB entry zero, and live MSR mismatch. No memory stores
occur in either linked window. -/
def run (o : Operands) (l : Layout) (s : Machine) (v : MsrRead) : Nat × Machine :=
  match scan o s.r10 o.count 0 with
  | some j => (l.ledger, invalidState o s j)
  | none =>
    if lowType o s = o.required then
      if fullWord o v = expectedPat o s then (l.ready, liveState o s v)
      else (l.ledger, liveState o s v)
    else (l.notWB, checkedState o s)

theorem rejects_type (l : Layout) (s : Machine) (v : MsrRead) (j : Nat)
    (bad : scan specOperands s.r10 8 0 = some j) :
    run specOperands l s v = (l.ledger, invalidState specOperands s j) := by
  change scan specOperands s.r10 specOperands.count 0 = some j at bad
  simp only [run, bad]

theorem rejects_pat0 (l : Layout) (s : Machine) (v : MsrRead)
    (all : ∀ j, j < 8 → validType specOperands s.r10 j)
    (bad : lowType specOperands s ≠ 6) :
    run specOperands l s v = (l.notWB, checkedState specOperands s) := by
  have scanned : scan specOperands s.r10 specOperands.count 0 = none := by
    apply (scan_none _ _ _ _).2
    intro j _ hi
    change j < 8 at hi
    exact all j hi
  have bad' : lowType specOperands s ≠ specOperands.required := bad
  simp only [run, scanned, ite_eq_right bad']

theorem rejects_live_pat (l : Layout) (s : Machine) (v : MsrRead)
    (all : ∀ j, j < 8 → validType specOperands s.r10 j)
    (wb : lowType specOperands s = 6)
    (bad : fullWord specOperands v ≠ expectedPat specOperands s) :
    run specOperands l s v = (l.ledger, liveState specOperands s v) := by
  have scanned : scan specOperands s.r10 specOperands.count 0 = none := by
    apply (scan_none _ _ _ _).2
    intro j _ hi
    change j < 8 at hi
    exact all j hi
  have wb' : lowType specOperands s = specOperands.required := wb
  simp only [run, scanned, ite_eq_left wb', ite_eq_right bad]

theorem accepts (l : Layout) (s : Machine) (v : MsrRead)
    (all : ∀ j, j < 8 → validType specOperands s.r10 j)
    (wb : lowType specOperands s = 6)
    (same : fullWord specOperands v = expectedPat specOperands s) :
    run specOperands l s v = (l.ready, liveState specOperands s v) := by
  have scanned : scan specOperands s.r10 specOperands.count 0 = none := by
    apply (scan_none _ _ _ _).2
    intro j _ hi
    change j < 8 at hi
    exact all j hi
  have wb' : lowType specOperands s = specOperands.required := wb
  simp only [run, scanned, ite_eq_left wb', ite_eq_left same]

theorem preserves_frame (o : Operands) (l : Layout) (s : Machine) (v : MsrRead) :
    (run o l s v).2.frame.mem = s.frame.mem ∧
    (run o l s v).2.frame.rsp = s.frame.rsp ∧
    (run o l s v).2.frame.regs = s.frame.regs := by
  unfold run
  split
  · exact ⟨rfl, rfl, rfl⟩
  · split
    · split <;> exact ⟨rfl, rfl, rfl⟩
    · exact ⟨rfl, rfl, rfl⟩

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (s : Machine) (v : MsrRead) : Option (Nat × Machine) :=
  if (kernel.drop (start entry)).take 106 = image ∧
    (kernel.drop l.wc).take 5 = wcImage ∧ layoutValid entry l ∧ s.r11 = 0 then
    some (run decodedOperands l s v)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : Machine) (v : MsrRead) (zero : s.r11 = 0) :
    linkedRun kernel entry l s v = some (run specOperands l s v) := by
  have h : (kernel.drop (start entry)).take 106 = image ∧
      (kernel.drop l.wc).take 5 = wcImage ∧ layoutValid entry l ∧ s.r11 = 0 :=
    ⟨linked.bytes, linked.wcBytes, linked.layout, zero⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCachePat
