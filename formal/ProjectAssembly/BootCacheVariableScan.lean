import ProjectAssembly.BootCacheFixedScan

namespace ProjectAssembly.BootCacheVariableScan

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheCr0Width (Machine)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x44, 0x3b, 0x7b, 0x0c],
   [0x0f, 0x83, 0x9d, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xf8],
   [0x48, 0x6b, 0xc0, 0x18],
   [0x4c, 0x01, 0xf0],
   [0x8b, 0x48, 0x14],
   [0x83, 0xf9, 0x00],
   [0x0f, 0x84, 0x7f, 0x00, 0x00, 0x00],
   [0x83, 0xf9, 0x01],
   [0x0f, 0x85, 0xf1, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x10],
   [0x4c, 0x8b, 0x40, 0x08],
   [0x48, 0xf7, 0xc2, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0xdd, 0x00, 0x00, 0x00],
   [0x49, 0x39, 0xd0],
   [0x0f, 0x86, 0xd4, 0x00, 0x00, 0x00],
   [0x4c, 0x3b, 0x44, 0x24, 0x18],
   [0x0f, 0x87, 0xc9, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xc1],
   [0x48, 0x29, 0xd1],
   [0x49, 0x89, 0xc9],
   [0x49, 0xff, 0xc9],
   [0x4c, 0x85, 0xc9],
   [0x0f, 0x85, 0xb4, 0x00, 0x00, 0x00],
   [0x49, 0x89, 0xc9],
   [0x49, 0xff, 0xc9],
   [0x4c, 0x85, 0xca],
   [0x0f, 0x85, 0xa5, 0x00, 0x00, 0x00],
   [0x8b, 0x48, 0x10],
   [0x83, 0xf9, 0x00],
   [0x74, 0x18],
   [0x83, 0xf9, 0x01],
   [0x74, 0x15],
   [0x83, 0xf9, 0x04],
   [0x74, 0x0e],
   [0x83, 0xf9, 0x05],
   [0x74, 0x09],
   [0x83, 0xf9, 0x06],
   [0x0f, 0x85, 0x85, 0x00, 0x00, 0x00],
   [0xeb, 0x08],
   [0xf7, 0x03, 0x10, 0x00, 0x00, 0x00],
   [0x74, 0x7b],
   [0x41, 0xff, 0xc7],
   [0xe9, 0x59, 0xff, 0xff, 0xff]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheVariableScan.hex") := by decide +kernel

theorem image_length : image.length = 167 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 728

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 10) (dword 6) (2^32),
    signedTarget (p + 32) (dword 28) (2^32),
    signedTarget (p + 41) (dword 37) (2^32),
    signedTarget (p + 61) (dword 57) (2^32),
    signedTarget (p + 70) (dword 66) (2^32),
    signedTarget (p + 81) (dword 77) (2^32),
    signedTarget (p + 102) (dword 98) (2^32),
    signedTarget (p + 117) (dword 113) (2^32),
    signedTarget (p + 125) (byte 124) 256,
    signedTarget (p + 130) (byte 129) 256,
    signedTarget (p + 135) (byte 134) 256,
    signedTarget (p + 140) (byte 139) 256,
    signedTarget (p + 149) (dword 145) (2^32),
    signedTarget (p + 151) (byte 150) 256,
    signedTarget (p + 159) (byte 158) 256,
    signedTarget (p + 167) (dword 163) (2^32)]

structure Layout where
  ledger : Nat
  ready : Nat

def expectedTargets (entry : Nat) (l : Layout) : List Nat :=
  let p := start entry
  [l.ready, p + 159, l.ledger, l.ledger, l.ledger, l.ledger,
    l.ledger, l.ledger, p + 149, p + 151, p + 149, p + 149,
    l.ledger, p + 159, l.ledger, p]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 167 = image
  targetsMatch : destinations entry = expectedTargets entry l
  readyEntry : start entry + 167 = l.ready

theorem destination_fixture :
    destinations 0x30f78 = expectedTargets 0x30f78 ⟨0x3136a, 0x312f7⟩ := by decide +kernel

structure Operands where
  countOffset : Nat
  stride : Nat
  flagOffset : Nat
  disabled : Nat
  enabled : Nat
  endOffset : Nat
  pageMask : Nat
  limitOffset : Nat
  typeOffset : Nat
  uc : Nat
  wc : Nat
  wt : Nat
  wp : Nat
  wb : Nat
  wcMask : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨byte 3, byte 16, byte 22, byte 25, byte 34, byte 47, dword 51,
    byte 74, byte 119, byte 122, byte 127, byte 132, byte 137, byte 142, dword 153⟩

def specOperands : Operands := ⟨12, 24, 20, 0, 1, 8, 4095, 24, 16, 0, 1, 4, 5, 6, 16⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

def count (o : Operands) (s : Machine) : Nat :=
  readLE s.frame.mem (s.frame.regs.rbx + o.countOffset) 4

def address (o : Operands) (s : Machine) (j : Nat) : Nat :=
  (s.frame.regs.r14 + j * o.stride) % (2^64)

def limit (o : Operands) (s : Machine) : Nat :=
  readLE s.frame.mem (s.frame.rsp + o.limitOffset) 8

def wcFlag (o : Operands) (s : Machine) : Bool :=
  (readLE s.frame.mem s.frame.regs.rbx 4 &&& o.wcMask) != 0

structure Row where
  flags : Nat
  base : Nat
  ending : Nat
  ty : Nat

def row (o : Operands) (s : Machine) (j : Nat) : Row :=
  let a := address o s j
  ⟨readLE s.frame.mem (a + o.flagOffset) 4, readLE s.frame.mem a 8,
    readLE s.frame.mem (a + o.endOffset) 8, readLE s.frame.mem (a + o.typeOffset) 4⟩

def span (r : Row) : Nat := r.ending - r.base
def sizeMask (r : Row) : Nat := span r &&& (span r - 1)
def baseMask (r : Row) : Nat := r.base &&& (span r - 1)

/-- The two distinct WC and ordinary-type paths share the same next edge.
All inputs are from the stable, mapped byte snapshot. -/
def validType (o : Operands) (wc : Bool) (ty : Nat) : Bool :=
  if ty = o.uc then true
  else if ty = o.wc then wc
  else if ty = o.wt then true
  else if ty = o.wp then true
  else ty == o.wb

theorem wc_type (wc : Bool) : validType specOperands wc 1 = wc := by
  cases wc <;> decide +kernel

theorem ordinary_types (wc : Bool) :
    validType specOperands wc 0 = true ∧ validType specOperands wc 4 = true ∧
    validType specOperands wc 5 = true ∧ validType specOperands wc 6 = true := by
  cases wc <;> decide +kernel

inductive Decision where
  | skip | badFlags | badPage | badOrder | badLimit | badSize | badAlign | badType | active
  deriving DecidableEq, Repr

/-- Ordered instruction groups. Subtraction and DEC are reached only
after ending > base; width bounds and successful mapped loads are
architectural premises. The bit tests use the actual size-minus-one mask. -/
def classify (o : Operands) (wc : Bool) (lim : Nat) (r : Row) : Decision :=
  if r.flags = o.disabled then .skip
  else if r.flags ≠ o.enabled then .badFlags
  else if (r.base &&& o.pageMask) ≠ 0 then .badPage
  else if r.ending ≤ r.base then .badOrder
  else if lim < r.ending then .badLimit
  else if sizeMask r ≠ 0 then .badSize
  else if baseMask r ≠ 0 then .badAlign
  else if validType o wc r.ty = true then .active
  else .badType

def accepted (d : Decision) : Prop := d = .skip ∨ d = .active

instance (d : Decision) : Decidable (accepted d) := by
  unfold accepted
  infer_instance

def ValidActive (o : Operands) (wc : Bool) (lim : Nat) (r : Row) : Prop :=
  r.flags ≠ o.disabled ∧ r.flags = o.enabled ∧
  (r.base &&& o.pageMask) = 0 ∧ r.base < r.ending ∧ r.ending ≤ lim ∧
  sizeMask r = 0 ∧ baseMask r = 0 ∧ validType o wc r.ty = true

theorem skip_disabled (o : Operands) (wc : Bool) (lim : Nat) (r : Row)
    (h : r.flags = o.disabled) : classify o wc lim r = .skip := by
  simp only [classify, ite_eq_left h]

theorem classify_active (o : Operands) (wc : Bool) (lim : Nat) (r : Row)
    (h : ValidActive o wc lim r) : classify o wc lim r = .active := by
  obtain ⟨nonzero, enabled, page, order, bound, sz, al, ty⟩ := h
  have en : ¬ r.flags ≠ o.enabled := fun bad => bad enabled
  have pg : ¬ (r.base &&& o.pageMask) ≠ 0 := fun bad => bad page
  have ord : ¬ r.ending ≤ r.base := Nat.not_le.mpr order
  have limOK : ¬ lim < r.ending := Nat.not_lt.mpr bound
  have sm : ¬ sizeMask r ≠ 0 := fun bad => bad sz
  have bm : ¬ baseMask r ≠ 0 := fun bad => bad al
  simp only [classify, ite_eq_right nonzero, ite_eq_right en, ite_eq_right pg,
    ite_eq_right ord, ite_eq_right limOK, ite_eq_right sm, ite_eq_right bm, ite_eq_left ty]

theorem active_contract (o : Operands) (wc : Bool) (lim : Nat) (r : Row)
    (h : classify o wc lim r = .active) : ValidActive o wc lim r := by
  unfold classify at h
  split at h
  · contradiction
  · rename_i nonzero
    split at h
    · contradiction
    · rename_i en
      split at h
      · contradiction
      · rename_i pg
        split at h
        · contradiction
        · rename_i ord
          split at h
          · contradiction
          · rename_i bound
            split at h
            · contradiction
            · rename_i sz
              split at h
              · contradiction
              · rename_i al
                split at h
                · rename_i ty
                  exact ⟨nonzero, by simpa using en, by simpa using pg,
                    Nat.lt_of_not_ge ord, Nat.le_of_not_gt bound,
                    by simpa using sz, by simpa using al, ty⟩
                · contradiction

/-- The loop changes only these five scratch registers and the R15D
counter. Other registers, memory and RSP are unchanged. The grouping
assumes fault-free reads only on the executed path. -/
structure Scratch where
  rax : Nat
  rcx : Nat
  rdx : Nat
  r8 : Nat
  r9 : Nat

def initial (s : Machine) (r8 r9 : Nat) : Scratch :=
  ⟨s.frame.rax, s.rcx, s.rdx, r8, r9⟩

def stepState (a : Nat) (r : Row) (d : Decision) (old : Scratch) : Scratch :=
  match d with
  | .skip | .badFlags => ⟨a, r.flags, old.rdx, old.r8, old.r9⟩
  | .badPage | .badOrder | .badLimit => ⟨a, r.flags, r.base, r.ending, old.r9⟩
  | .badSize | .badAlign => ⟨a, span r, r.base, r.ending, span r - 1⟩
  | .badType | .active => ⟨a, r.ty, r.base, r.ending, span r - 1⟩

def decision (o : Operands) (s : Machine) (j : Nat) : Decision :=
  classify o (wcFlag o s) (limit o s) (row o s j)

def nextState (o : Operands) (s : Machine) (j : Nat) (old : Scratch) : Scratch :=
  stepState (address o s j) (row o s j) (decision o s j) old

/-- Bounded execution starts at the certified R15D=0 entry; the
count is stable and bounded by the preceding storage preflight.
The fuel is the actual remaining count, not an arbitrary cutoff. -/
def scan (o : Operands) (s : Machine) : Nat → Nat → Scratch → Option Nat × Scratch
  | 0, _, old => (none, old)
  | n + 1, j, old =>
    if accepted (decision o s j) then scan o s n (j + 1) (nextState o s j old)
    else (some j, nextState o s j old)

theorem scan_none (o : Operands) (s : Machine) (n j : Nat) (old : Scratch) :
    (scan o s n j old).1 = none ↔
      ∀ k, j ≤ k → k < j + n → accepted (decision o s k) := by
  induction n generalizing j old with
  | zero =>
    constructor
    · intro _ k lo hi
      omega
    · intro _
      rfl
  | succ n ih =>
    by_cases good : accepted (decision o s j)
    · rw [scan, ite_eq_left good, ih]
      constructor
      · intro rest k lo hi
        by_cases eq : k = j
        · subst k
          exact good
        · exact rest k (by omega) (by omega)
      · intro all k lo hi
        exact all k (by omega) (by omega)
    · constructor
      · intro h
        simp only [scan, ite_eq_right good] at h
        cases h
      · intro all
        exact False.elim (good (all j (by omega) (by omega)))

theorem scan_bad (o : Operands) (s : Machine) (n j k : Nat) (old : Scratch)
    (h : (scan o s n j old).1 = some k) :
    j ≤ k ∧ k < j + n ∧ ¬ accepted (decision o s k) ∧
      (∀ i, j ≤ i → i < k → accepted (decision o s i)) := by
  induction n generalizing j old with
  | zero =>
    simp [scan] at h
  | succ n ih =>
    by_cases good : accepted (decision o s j)
    · have next : (scan o s n (j + 1) (nextState o s j old)).1 = some k := by
        simpa only [scan, ite_eq_left good] using h
      obtain ⟨lo, hi, bad, prev⟩ := ih (j + 1) (nextState o s j old) next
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

structure Result where
  target : Nat
  index : Nat
  scratch : Scratch

def run (o : Operands) (l : Layout) (s : Machine) (r8 r9 : Nat) : Result :=
  let out := scan o s (count o s) 0 (initial s r8 r9)
  match out.1 with
  | none => ⟨l.ready, count o s, out.2⟩
  | some j => ⟨l.ledger, j, out.2⟩

theorem run_accepts (l : Layout) (s : Machine) (r8 r9 : Nat)
    (all : ∀ j, j < count specOperands s → accepted (decision specOperands s j)) :
    (run specOperands l s r8 r9).target = l.ready ∧
      (run specOperands l s r8 r9).index = count specOperands s := by
  have h : (scan specOperands s (count specOperands s) 0 (initial s r8 r9)).1 = none :=
    (scan_none _ _ _ _ _).2 (by intro k _ hi; exact all k (by simpa using hi))
  simp only [run, h] <;> exact ⟨True.intro, True.intro⟩

theorem run_rejects (l : Layout) (s : Machine) (r8 r9 j : Nat)
    (bad : (scan specOperands s (count specOperands s) 0 (initial s r8 r9)).1 = some j) :
    (run specOperands l s r8 r9).target = l.ledger ∧
      (run specOperands l s r8 r9).index = j := by
  simp only [run, bad] <;> exact ⟨True.intro, True.intro⟩

theorem exact_address (s : Machine) (j : Nat)
    (noCarry : s.frame.regs.r14 + 24 * j < 2^64) :
    address specOperands s j = s.frame.regs.r14 + 24 * j := by
  change (s.frame.regs.r14 + j * 24) % (2^64) = _
  rw [Nat.mul_comm j 24, Nat.mod_eq_of_lt noCarry]

theorem bounded_index (s : Machine) (j : Nat)
    (bounded : count specOperands s ≤ 32) (inCount : j < count specOperands s) :
    j < 32 ∧ j * 24 + 24 ≤ 768 := by omega

def resultMachine (s : Machine) (out : Result) : Machine :=
  let f := s.frame
  ⟨{ f with rax := out.scratch.rax, regs := { f.regs with r15 := out.index } },
    out.scratch.rcx, out.scratch.rdx, s.r10, s.r11⟩

theorem preserves_memory (s : Machine) (out : Result) :
    (resultMachine s out).frame.mem = s.frame.mem ∧
    (resultMachine s out).frame.rsp = s.frame.rsp := ⟨rfl, rfl⟩

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (s : Machine) (r8 r9 : Nat) : Option Result :=
  if (kernel.drop (start entry)).take 167 = image ∧
    destinations entry = expectedTargets entry l ∧ start entry + 167 = l.ready ∧
    s.frame.regs.r15 = 0 ∧ count specOperands s ≤ 32 then
    some (run decodedOperands l s r8 r9)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : Machine) (r8 r9 : Nat)
    (zero : s.frame.regs.r15 = 0) (bounded : count specOperands s ≤ 32) :
    linkedRun kernel entry l s r8 r9 = some (run specOperands l s r8 r9) := by
  have h : (kernel.drop (start entry)).take 167 = image ∧
      destinations entry = expectedTargets entry l ∧ start entry + 167 = l.ready ∧
      s.frame.regs.r15 = 0 ∧ count specOperands s ≤ 32 :=
    ⟨linked.bytes, linked.targetsMatch, linked.readyEntry, zero, bounded⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCacheVariableScan
