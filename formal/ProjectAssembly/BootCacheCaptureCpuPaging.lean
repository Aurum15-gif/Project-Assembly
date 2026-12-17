import ProjectAssembly.BootCacheCaptureExtents

namespace ProjectAssembly.BootCacheCaptureCpuPaging

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCachePat (signedTarget)

inductive Op where
  | testMsr
  | jeCpu
  | testMtrr
  | testPat
  | testPaging
  | jePaging
  | loadWidth
  | cmpLow
  | jbCpu
  | cmpHigh
  | jaCpu
  | cmpPaging
  | jnePaging
  deriving DecidableEq, Repr

def Op.encode : Op → List Nat
  | .testMsr => [0x49, 0xf7, 0x44, 0x24, 0x34, 0x04, 0x00, 0x00, 0x00]
  | .jeCpu => [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00]
  | .testMtrr => [0x49, 0xf7, 0x44, 0x24, 0x34, 0x00, 0x00, 0x04, 0x00]
  | .testPat => [0x49, 0xf7, 0x44, 0x24, 0x34, 0x00, 0x00, 0x08, 0x00]
  | .testPaging => [0x41, 0xf7, 0x45, 0x00, 0x01, 0x00, 0x00, 0x00]
  | .jePaging => [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00]
  | .loadWidth => [0x45, 0x0f, 0xb6, 0x74, 0x24, 0x30]
  | .cmpLow => [0x41, 0x83, 0xfe, 0x20]
  | .jbCpu => [0x0f, 0x82, 0x00, 0x00, 0x00, 0x00]
  | .cmpHigh => [0x41, 0x83, 0xfe, 0x34]
  | .jaCpu => [0x0f, 0x87, 0x00, 0x00, 0x00, 0x00]
  | .cmpPaging => [0x45, 0x3b, 0x75, 0x30]
  | .jnePaging => [0x0f, 0x85, 0x00, 0x00, 0x00, 0x00]

def listing : List Op :=
  [.testMsr, .jeCpu, .testMtrr, .jeCpu, .testPat, .jeCpu, .testPaging, .jePaging, .loadWidth, .cmpLow, .jbCpu, .cmpHigh, .jaCpu, .cmpPaging, .jnePaging]

def imageLines : List (List Nat) := listing.map Op.encode
def image : List Nat := imageLines.flatten

theorem certificate_matches :
    String.ofList (imageLines.flatMap BootSection.renderLine) =
      (include_str "BootCacheCaptureCpuPaging.hex") := by decide +kernel

theorem image_length : image.length = 95 := by decide +kernel

theorem instruction_lengths :
    imageLines.map List.length = [9, 6, 9, 6, 9, 6, 8, 6, 6, 4, 6, 4, 6, 4, 6] :=
  by decide +kernel

/-- Caller records are read through the same byte-memory abstraction as the
other cache certificates. Addresses must be mapped and nonwrapping and
memory bytes valid; this slice does not establish those premises. -/
structure Context where
  r12 : Nat
  r13 : Nat
  mem : ByteMemory

structure State where
  r14 : Nat
  carry : Bool
  zero : Bool

def features (c : Context) : Nat := readLE c.mem (c.r12 + 52) 8
def pagingFlags (c : Context) : Nat := readLE c.mem c.r13 4
def cpuWidth (c : Context) : Nat := readLE c.mem (c.r12 + 48) 1
def pagingWidth (c : Context) : Nat := readLE c.mem (c.r13 + 48) 4

inductive Route where
  | cpuError
  | pagingError
  | ready
  deriving DecidableEq, Repr

/-- Execute each typed instruction in address order. Taken near branches
leave the certified slice immediately; untaken branches continue to the
next encoded instruction. TEST clears CF; CMP sets CF/ZF for unsigned
comparison. MOVZX writes R14D and therefore zero-extends into R14.
The context is read-only, and other registers and unused flags are omitted. -/
def run (c : Context) : List Op → State → Route × State
  | [], s => (.ready, s)
  | op :: rest, s =>
    match op with
    | .testMsr => run c rest { s with carry := false, zero := decide ((features c &&& 4) = 0) }
    | .testMtrr => run c rest { s with carry := false, zero := decide ((features c &&& 262144) = 0) }
    | .testPat => run c rest { s with carry := false, zero := decide ((features c &&& 524288) = 0) }
    | .testPaging => run c rest { s with carry := false, zero := decide ((pagingFlags c &&& 1) = 0) }
    | .loadWidth => run c rest { s with r14 := cpuWidth c }
    | .cmpLow => run c rest { s with carry := decide (s.r14 < 32), zero := decide (s.r14 = 32) }
    | .cmpHigh => run c rest { s with carry := decide (s.r14 < 52), zero := decide (s.r14 = 52) }
    | .cmpPaging => run c rest { s with carry := decide (s.r14 < pagingWidth c), zero := decide (s.r14 = pagingWidth c) }
    | .jeCpu => if s.zero then (.cpuError, s) else run c rest s
    | .jePaging => if s.zero then (.pagingError, s) else run c rest s
    | .jbCpu => if s.carry then (.cpuError, s) else run c rest s
    | .jaCpu => if s.carry || s.zero then run c rest s else (.cpuError, s)
    | .jnePaging => if s.zero then run c rest s else (.pagingError, s)

/-- Independent ordered contract: preserve the incoming R14 on early
rejection, otherwise publish the loaded CPU width, including on rejection. -/
def expected (c : Context) (s : State) : Route × Nat :=
  if (features c &&& 4) = 0 then (.cpuError, s.r14)
  else if (features c &&& 262144) = 0 then (.cpuError, s.r14)
  else if (features c &&& 524288) = 0 then (.cpuError, s.r14)
  else if (pagingFlags c &&& 1) = 0 then (.pagingError, s.r14)
  else if cpuWidth c < 32 then (.cpuError, cpuWidth c)
  else if 52 < cpuWidth c then (.cpuError, cpuWidth c)
  else if cpuWidth c = pagingWidth c then (.ready, cpuWidth c)
  else (.pagingError, cpuWidth c)

theorem execution_spec (c : Context) (s : State) :
    ((run c listing s).1, (run c listing s).2.r14) = expected c s := by
  by_cases a : (features c &&& 4) = 0
  · simp_all [listing, run, expected]
  by_cases b : (features c &&& 262144) = 0
  · simp_all [listing, run, expected]
  by_cases d : (features c &&& 524288) = 0
  · simp_all [listing, run, expected]
  by_cases p : (pagingFlags c &&& 1) = 0
  · simp_all [listing, run, expected]
  by_cases lo : cpuWidth c < 32
  · simp_all [listing, run, expected]
  by_cases hi : 52 < cpuWidth c
  · have lower : 32 ≤ cpuWidth c := by omega
    have lowCarryFalse : decide (cpuWidth c < 32) = false := by
      simp [Nat.not_lt.mpr lower]
    have lower52 : 52 ≤ cpuWidth c := by omega
    have highCarryFalse : decide (cpuWidth c < 52) = false := by
      simp [Nat.not_lt.mpr lower52]
    have highZeroFalse : decide (cpuWidth c = 52) = false := by
      have h : cpuWidth c ≠ 52 := by omega
      simp [h]
    simp_all [listing, run, expected, Nat.not_lt.mpr lower, Nat.not_lt.mpr lower52]
  · by_cases lt : cpuWidth c < 52
    · have lower : 32 ≤ cpuWidth c := by omega
      have lowCarryFalse : decide (cpuWidth c < 32) = false := by
        simp [Nat.not_lt.mpr lower]
      have highCarryTrue : decide (cpuWidth c < 52) = true := by
        simp [lt]
      have highZeroFalse : decide (cpuWidth c = 52) = false := by
        have h : cpuWidth c ≠ 52 := by omega
        simp [h]
      have upper : cpuWidth c ≤ 52 := by omega
      by_cases eq : cpuWidth c = pagingWidth c
      · have lowerPaging : 32 ≤ pagingWidth c := by omega
        have upperPaging : pagingWidth c ≤ 52 := by omega
        have pagingZeroTrue : decide (cpuWidth c = pagingWidth c) = true := by
          simp [eq]
        simp_all [listing, run, expected, Nat.not_lt.mpr lower,
          Nat.not_lt.mpr upper, Nat.not_lt.mpr lowerPaging, Nat.not_lt.mpr upperPaging]
      · have pagingZeroFalse : decide (cpuWidth c = pagingWidth c) = false := by
          simp [eq]
        simp_all [listing, run, expected, Nat.not_lt.mpr lower, Nat.not_lt.mpr upper]
    · have eq52 : cpuWidth c = 52 := by omega
      have lower : 32 ≤ cpuWidth c := by omega
      have upper : cpuWidth c ≤ 52 := by omega
      have lowCarryFalse : decide (cpuWidth c < 32) = false := by
        simp [Nat.not_lt.mpr lower]
      have lower52 : 52 ≤ cpuWidth c := by omega
      have highCarryFalse : decide (cpuWidth c < 52) = false := by
        simp [Nat.not_lt.mpr lower52]
      have highZeroTrue : decide (cpuWidth c = 52) = true := by
        simp [eq52]
      by_cases eq : cpuWidth c = pagingWidth c
      · have lowerPaging : 32 ≤ pagingWidth c := by omega
        have upperPaging : pagingWidth c ≤ 52 := by omega
        have pagingZeroTrue : decide (cpuWidth c = pagingWidth c) = true := by
          simp [eq]
        simp_all [listing, run, expected, Nat.not_lt.mpr lower,
          Nat.not_lt.mpr upper, Nat.not_lt.mpr lowerPaging, Nat.not_lt.mpr upperPaging]
      · have pagingZeroFalse : decide (cpuWidth c = pagingWidth c) = false := by
          simp [eq]
        simp_all [listing, run, expected, Nat.not_lt.mpr lower, Nat.not_lt.mpr upper]

def accepted (c : Context) : Prop :=
  (features c &&& 4) ≠ 0 ∧
  (features c &&& 262144) ≠ 0 ∧
  (features c &&& 524288) ≠ 0 ∧
  (pagingFlags c &&& 1) ≠ 0 ∧
  32 ≤ cpuWidth c ∧ cpuWidth c ≤ 52 ∧ cpuWidth c = pagingWidth c

theorem ready_iff (c : Context) (s : State) :
    (run c listing s).1 = .ready ↔ accepted c := by
  have h := congrArg Prod.fst (execution_spec c s)
  change (run c listing s).1 = (expected c s).1 at h
  rw [h]
  by_cases a : (features c &&& 4) = 0
  · simp_all [expected, accepted]
  by_cases b : (features c &&& 262144) = 0
  · simp_all [expected, accepted]
  by_cases d : (features c &&& 524288) = 0
  · simp_all [expected, accepted]
  by_cases p : (pagingFlags c &&& 1) = 0
  · simp_all [expected, accepted]
  by_cases lo : cpuWidth c < 32
  · have n : ¬ 32 ≤ cpuWidth c := by omega
    simp_all [expected, accepted] <;> omega
  by_cases hi : 52 < cpuWidth c
  · have n : ¬ cpuWidth c ≤ 52 := by omega
    simp_all [expected, accepted] <;> omega
  · have lower : 32 ≤ cpuWidth c := by omega
    have upper : cpuWidth c ≤ 52 := by omega
    by_cases eq : cpuWidth c = pagingWidth c
    · have lowerPaging : 32 ≤ pagingWidth c := by omega
      have upperPaging : pagingWidth c ≤ 52 := by omega
      simp_all [expected, accepted, Nat.not_lt.mpr lower, Nat.not_lt.mpr upper,
        Nat.not_lt.mpr lowerPaging, Nat.not_lt.mpr upperPaging]
    · simp_all [expected, accepted, Nat.not_lt.mpr lower, Nat.not_lt.mpr upper]

theorem accepted_width (c : Context) (s : State) (h : accepted c) :
    (run c listing s).2.r14 = cpuWidth c := by
  have hspec := congrArg Prod.snd (execution_spec c s)
  change (run c listing s).2.r14 = (expected c s).2 at hspec
  rw [hspec]
  rcases h with ⟨a, b, d, p, lo, hi, eq⟩
  have lowerPaging : 32 ≤ pagingWidth c := by omega
  have upperPaging : pagingWidth c ≤ 52 := by omega
  simp_all [expected, Nat.not_lt.mpr lo, Nat.not_lt.mpr hi,
    Nat.not_lt.mpr lowerPaging, Nat.not_lt.mpr upperPaging]

def window (kernel : List Nat) (entry : Nat) : List Nat :=
  (kernel.drop (entry + 418)).take 95

def displacementPositions : List Nat := [11, 26, 41, 55, 71, 81, 91]

def normalized (raw : List Nat) : List Nat :=
  (List.range 95).map fun i =>
    if displacementPositions.any (fun p => decide (p ≤ i ∧ i < p + 4))
    then 0 else BootCacheCaptureExtents.byte raw i

def destinations (raw : List Nat) (start : Nat) : List Nat :=
  displacementPositions.map fun p =>
    signedTarget (start + p + 4) (BootCacheCaptureExtents.dword raw p) (2 ^ 32)

structure Layout where
  cpuError : Nat
  pagingError : Nat
  ready : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.cpuError, l.cpuError, l.cpuError, l.pagingError, l.cpuError, l.cpuError, l.pagingError]

def routePC (l : Layout) : Route → Nat
  | .cpuError => l.cpuError
  | .pagingError => l.pagingError
  | .ready => l.ready

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  size : (window kernel entry).length = 95
  bytes : normalized (window kernel entry) = image
  targets : destinations (window kernel entry) (entry + 418) = expectedTargets l
  ready : entry + 513 = l.ready

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (c : Context) (s : State) :
    Option (Nat × State) :=
  if (window kernel entry).length = 95 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 418) = expectedTargets l ∧
      entry + 513 = l.ready then
    let result := run c listing s
    some (routePC l result.1, result.2)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (h : Linked kernel entry l) (c : Context) (s : State) :
    linkedRun kernel entry l c s =
      some (routePC l (run c listing s).1, (run c listing s).2) := by
  have certified : (window kernel entry).length = 95 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 418) = expectedTargets l ∧
      entry + 513 = l.ready := ⟨h.size, h.bytes, h.targets, h.ready⟩
  simp [linkedRun, certified]

end ProjectAssembly.BootCacheCaptureCpuPaging
