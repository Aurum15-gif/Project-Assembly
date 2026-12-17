import ProjectAssembly.BootCacheCaptureExtents

namespace ProjectAssembly.BootCacheCaptureCpuPaging

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheCaptureExtents (byte dword)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) := [
  [0x49, 0xf7, 0x44, 0x24, 0x34, 0x04, 0x00, 0x00, 0x00],
  [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00],
  [0x49, 0xf7, 0x44, 0x24, 0x34, 0x00, 0x00, 0x04, 0x00],
  [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00],
  [0x49, 0xf7, 0x44, 0x24, 0x34, 0x00, 0x00, 0x08, 0x00],
  [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00],
  [0x41, 0xf7, 0x45, 0x00, 0x01, 0x00, 0x00, 0x00],
  [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00],
  [0x45, 0x0f, 0xb6, 0x74, 0x24, 0x30],
  [0x41, 0x83, 0xfe, 0x20],
  [0x0f, 0x82, 0x00, 0x00, 0x00, 0x00],
  [0x41, 0x83, 0xfe, 0x34],
  [0x0f, 0x87, 0x00, 0x00, 0x00, 0x00],
  [0x45, 0x3b, 0x75, 0x30],
  [0x0f, 0x85, 0x00, 0x00, 0x00, 0x00]]

def image := listing.flatten

set_option maxRecDepth 4096 in
theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheCaptureCpuPaging.hex") := by decide +kernel

theorem image_length : image.length = 95 := by decide +kernel

def displacementPositions : List Nat := [11, 26, 41, 55, 71, 81, 91]

def normalized (raw : List Nat) : List Nat :=
  (List.range 95).map fun i =>
    if displacementPositions.any (fun p => decide (p ≤ i ∧ i < p + 4))
    then 0 else byte raw i

def destinations (raw : List Nat) (start : Nat) : List Nat :=
  displacementPositions.map fun p =>
    signedTarget (start + p + 4) (dword raw p) (2 ^ 32)

structure Layout where
  cpuError : Nat
  pagingError : Nat
  ready : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.cpuError, l.cpuError, l.cpuError, l.pagingError,
   l.cpuError, l.cpuError, l.pagingError]

structure Operands where
  msrMask : Nat
  mtrrMask : Nat
  patMask : Nat
  validMask : Nat
  minWidth : Nat
  maxWidth : Nat
  deriving DecidableEq

def operands (raw : List Nat) : Operands :=
  ⟨dword raw 5, dword raw 20, dword raw 35, dword raw 49,
    byte raw 68, byte raw 78⟩

def specOperands : Operands := ⟨4, 262144, 524288, 1, 32, 52⟩

set_option maxRecDepth 4096 in
theorem operands_match : operands image = specOperands := by decide +kernel

/-- The values loaded by TEST, MOVZX, and CMP, interpreted little-endian.
Mapped, nonwrapping addresses and architectural byte values are premises. -/
def readLE (mem : ByteMemory) (address : Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => mem address + 256 * readLE mem (address + 1) n

structure Inputs where
  features : Nat
  pagingFlags : Nat
  cpuWidth : Nat
  pagingWidth : Nat

def inputs (mem : ByteMemory) (cpu paging : Nat) : Inputs :=
  ⟨readLE mem (cpu + 52) 8, readLE mem paging 4,
    readLE mem (cpu + 48) 1, readLE mem (paging + 48) 4⟩

inductive Route where
  | cpuError
  | pagingError
  | ready
  deriving DecidableEq

/-- Short-circuit order matches the seven linked conditional branches. -/
def route (o : Operands) (s : Inputs) : Route :=
  if (s.features &&& o.msrMask) = 0 then .cpuError
  else if (s.features &&& o.mtrrMask) = 0 then .cpuError
  else if (s.features &&& o.patMask) = 0 then .cpuError
  else if (s.pagingFlags &&& o.validMask) = 0 then .pagingError
  else if s.cpuWidth < o.minWidth then .cpuError
  else if o.maxWidth < s.cpuWidth then .cpuError
  else if s.cpuWidth ≠ s.pagingWidth then .pagingError
  else .ready

def accepted (s : Inputs) : Prop :=
  (s.features &&& 4) ≠ 0 ∧ (s.features &&& 262144) ≠ 0 ∧
  (s.features &&& 524288) ≠ 0 ∧ (s.pagingFlags &&& 1) ≠ 0 ∧
  32 ≤ s.cpuWidth ∧ s.cpuWidth ≤ 52 ∧ s.cpuWidth = s.pagingWidth

theorem ready_iff (s : Inputs) :
    route specOperands s = .ready ↔ accepted s := by
  unfold route accepted
  simp only [specOperands]
  by_cases h1 : (s.features &&& 4) = 0
  · simp [h1]
  · simp only [if_neg h1, h1, not_false_eq_true, true_and]
    by_cases h2 : (s.features &&& 262144) = 0
    · simp [h2]
    · simp only [if_neg h2, h2, not_false_eq_true, true_and]
      by_cases h3 : (s.features &&& 524288) = 0
      · simp [h3]
      · simp only [if_neg h3, h3, not_false_eq_true, true_and]
        by_cases h4 : (s.pagingFlags &&& 1) = 0
        · simp [h4]
        · simp only [if_neg h4, h4, not_false_eq_true, true_and]
          by_cases h5 : s.cpuWidth < 32
          · simp [h5, show ¬ 32 ≤ s.cpuWidth by omega]
          · simp only [if_neg h5, show 32 ≤ s.cpuWidth by omega, true_and]
            by_cases h6 : 52 < s.cpuWidth
            · simp [h6, show ¬ s.cpuWidth ≤ 52 by omega]
            · simp only [if_neg h6, show s.cpuWidth ≤ 52 by omega, true_and]
              by_cases h7 : s.cpuWidth = s.pagingWidth <;> simp [h7]

def routePC (l : Layout) : Route → Nat
  | .cpuError => l.cpuError
  | .pagingError => l.pagingError
  | .ready => l.ready

/-- MOVZX executes only after all four feature/validity TESTs accept.
Earlier failures preserve the incoming R14. The whole window is read-only. -/
def widthResult (o : Operands) (s : Inputs) (oldR14 : Nat) : Nat :=
  if (s.features &&& o.msrMask) = 0 ∨
      (s.features &&& o.mtrrMask) = 0 ∨
      (s.features &&& o.patMask) = 0 ∨
      (s.pagingFlags &&& o.validMask) = 0
  then oldR14 else s.cpuWidth

theorem accepted_width (s : Inputs) (oldR14 : Nat) (h : accepted s) :
    widthResult specOperands s oldR14 = s.cpuWidth := by
  rcases h with ⟨h1, h2, h3, h4, _, _, _⟩
  simp [widthResult, specOperands, h1, h2, h3, h4]

def run (o : Operands) (l : Layout) (mem : ByteMemory)
    (cpu paging oldR14 : Nat) : Nat × Nat × ByteMemory :=
  let s := inputs mem cpu paging
  (routePC l (route o s), widthResult o s oldR14, mem)

def window (kernel : List Nat) (entry : Nat) : List Nat :=
  (kernel.drop (entry + 418)).take 95

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  size : (window kernel entry).length = 95
  bytes : normalized (window kernel entry) = image
  targets : destinations (window kernel entry) (entry + 418) = expectedTargets l
  ready : entry + 513 = l.ready

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (mem : ByteMemory) (cpu paging oldR14 : Nat) :
    Option (Nat × Nat × ByteMemory) :=
  if (window kernel entry).length = 95 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 418) = expectedTargets l ∧
      entry + 513 = l.ready then
    some (run (operands (normalized (window kernel entry))) l mem cpu paging oldR14)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (mem : ByteMemory) (cpu paging oldR14 : Nat) :
    linkedRun kernel entry l mem cpu paging oldR14 =
      some (run specOperands l mem cpu paging oldR14) := by
  have certified : (window kernel entry).length = 95 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 418) = expectedTargets l ∧
      entry + 513 = l.ready :=
    ⟨linked.size, linked.bytes, linked.targets, linked.ready⟩
  rw [linkedRun, ite_eq_left certified, linked.bytes, operands_match]

theorem accepted_run (l : Layout) (mem : ByteMemory) (cpu paging oldR14 : Nat)
    (h : accepted (inputs mem cpu paging)) :
    run specOperands l mem cpu paging oldR14 =
      (l.ready, (inputs mem cpu paging).cpuWidth, mem) := by
  unfold run
  rw [(ready_iff _).2 h, accepted_width _ _ h]
  rfl

end ProjectAssembly.BootCacheCaptureCpuPaging
