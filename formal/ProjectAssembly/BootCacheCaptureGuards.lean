import ProjectAssembly.BootCacheCaptureEntry
import ProjectAssembly.BootCachePat

namespace ProjectAssembly.BootCacheCaptureGuards

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheCaptureEntry (State)
open ProjectAssembly.BootCachePat (signedTarget)

-- Only the ten rel32 displacement fields are normalized. Their actual
-- values are separately decoded and bound to the linked rejection labels.
def listing : List (List Nat) :=
  [[0x48, 0xc7, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0x4d, 0x85, 0xe4],
   [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00],
   [0x49, 0xf7, 0xc4, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x00, 0x00, 0x00, 0x00],
   [0x4d, 0x85, 0xed],
   [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00],
   [0x49, 0xf7, 0xc5, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x00, 0x00, 0x00, 0x00],
   [0x48, 0x85, 0xdb],
   [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00],
   [0x48, 0xf7, 0xc3, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x00, 0x00, 0x00, 0x00],
   [0x48, 0x85, 0xed],
   [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00],
   [0x48, 0xf7, 0xc5, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x00, 0x00, 0x00, 0x00],
   [0x45, 0x85, 0xff],
   [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00],
   [0x41, 0x83, 0xff, 0x20],
   [0x0f, 0x87, 0x00, 0x00, 0x00, 0x00]]

def image := listing.flatten

set_option maxRecDepth 4096 in
theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheCaptureGuards.hex") := by decide +kernel

theorem image_length : image.length = 119 := by decide +kernel

def displacementPositions : List Nat :=
  [17, 30, 39, 52, 61, 74, 83, 96, 105, 115]

def byte (raw : List Nat) (p : Nat) : Nat := (raw[p]?).getD 0

def dword (raw : List Nat) (p : Nat) : Nat :=
  byte raw p + 256 * byte raw (p + 1) +
    65536 * byte raw (p + 2) + 16777216 * byte raw (p + 3)

def normalized (raw : List Nat) : List Nat :=
  (List.range 119).map fun i =>
    if displacementPositions.any (fun p => decide (p ≤ i ∧ i < p + 4))
    then 0 else byte raw i

def destinations (raw : List Nat) (start : Nat) : List Nat :=
  displacementPositions.map fun p => signedTarget (start + p + 4) (dword raw p) (2^32)

structure Layout where
  inputError : Nat
  capacityError : Nat
  ready : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.inputError, l.inputError, l.inputError, l.inputError,
   l.inputError, l.inputError, l.inputError, l.inputError,
   l.capacityError, l.capacityError]

structure Operands where
  localOffset : Nat
  initialValue : Nat
  cpuMask : Nat
  pagingMask : Nat
  infoMask : Nat
  rangesMask : Nat
  capacityLimit : Nat
  deriving DecidableEq

def operands (raw : List Nat) : Operands :=
  ⟨dword raw 4, dword raw 8, dword raw 24, dword raw 46,
    dword raw 68, dword raw 90, byte raw 112⟩

def specOperands : Operands := ⟨128, 0, 7, 7, 7, 7, 32⟩

set_option maxRecDepth 4096 in
theorem operands_match : operands image = specOperands := by decide +kernel

inductive Route where
  | inputError
  | capacityError
  | ready
  deriving DecidableEq

/-- TEST/JZ and TEST/JNZ pairs share their input rejection target. The
capacity DWORD is already zero-extended by the preceding prologue. No
external record is read or written in this slice. -/
def route (o : Operands) (s : State) : Route :=
  if s.r12 = 0 ∨ (s.r12 &&& o.cpuMask) ≠ 0 then .inputError
  else if s.r13 = 0 ∨ (s.r13 &&& o.pagingMask) ≠ 0 then .inputError
  else if s.rbx = 0 ∨ (s.rbx &&& o.infoMask) ≠ 0 then .inputError
  else if s.rbp = 0 ∨ (s.rbp &&& o.rangesMask) ≠ 0 then .inputError
  else if s.r15 = 0 ∨ o.capacityLimit < s.r15 then .capacityError
  else .ready

def routePC (l : Layout) (r : Route) : Nat :=
  match r with
  | .inputError => l.inputError
  | .capacityError => l.capacityError
  | .ready => l.ready

def run (o : Operands) (l : Layout) (s : State) : Nat × ByteMemory :=
  (routePC l (route o s), writeLE s.mem (s.rsp + o.localOffset) 8 o.initialValue)

theorem ready_iff (s : State) :
    route specOperands s = .ready ↔
      (s.r12 ≠ 0 ∧ (s.r12 &&& 7) = 0) ∧
      (s.r13 ≠ 0 ∧ (s.r13 &&& 7) = 0) ∧
      (s.rbx ≠ 0 ∧ (s.rbx &&& 7) = 0) ∧
      (s.rbp ≠ 0 ∧ (s.rbp &&& 7) = 0) ∧
      s.r15 ≠ 0 ∧ s.r15 ≤ 32 := by
  constructor
  · intro h
    have h12nz : s.r12 ≠ 0 := by
      intro hz
      simp [route, specOperands, hz] at h
    have h12align : (s.r12 &&& 7) = 0 := by
      by_cases hmask : (s.r12 &&& 7) = 0
      · exact hmask
      · simp [route, specOperands, h12nz, hmask] at h
    have h13nz : s.r13 ≠ 0 := by
      intro hz
      simp [route, specOperands, h12nz, h12align, hz] at h
    have h13align : (s.r13 &&& 7) = 0 := by
      by_cases hmask : (s.r13 &&& 7) = 0
      · exact hmask
      · simp [route, specOperands, h12nz, h12align, h13nz, hmask] at h
    have hbnz : s.rbx ≠ 0 := by
      intro hz
      simp [route, specOperands, h12nz, h12align, h13nz, h13align, hz] at h
    have hbalign : (s.rbx &&& 7) = 0 := by
      by_cases hmask : (s.rbx &&& 7) = 0
      · exact hmask
      · simp [route, specOperands, h12nz, h12align, h13nz, h13align, hbnz, hmask] at h
    have hpnz : s.rbp ≠ 0 := by
      intro hz
      simp [route, specOperands, h12nz, h12align, h13nz, h13align,
        hbnz, hbalign, hz] at h
    have hpalign : (s.rbp &&& 7) = 0 := by
      by_cases hmask : (s.rbp &&& 7) = 0
      · exact hmask
      · simp [route, specOperands, h12nz, h12align, h13nz, h13align,
          hbnz, hbalign, hpnz, hmask] at h
    have h15nz : s.r15 ≠ 0 := by
      intro hz
      simp [route, specOperands, h12nz, h12align, h13nz, h13align,
        hbnz, hbalign, hpnz, hpalign, hz] at h
    have h15le : s.r15 ≤ 32 := by
      by_cases hlarge : 32 < s.r15
      · simp [route, specOperands, h12nz, h12align, h13nz, h13align,
          hbnz, hbalign, hpnz, hpalign, hlarge] at h
      · omega
    exact ⟨⟨h12nz, h12align⟩, ⟨h13nz, h13align⟩,
      ⟨hbnz, hbalign⟩, ⟨hpnz, hpalign⟩, h15nz, h15le⟩
  · intro h
    have h12nz := h.1.1
    have h12align := h.1.2
    have h13nz := h.2.1.1
    have h13align := h.2.1.2
    have hbnz := h.2.2.1.1
    have hbalign := h.2.2.1.2
    have hpnz := h.2.2.2.1.1
    have hpalign := h.2.2.2.1.2
    have h15nz := h.2.2.2.2.1
    have h15le := h.2.2.2.2.2
    have h15not : ¬ 32 < s.r15 := by omega
    simp [route, specOperands, h12nz, h12align, h13nz, h13align,
      hbnz, hbalign, hpnz, hpalign, h15nz, h15not]

theorem local_zero (l : Layout) (s : State) (i : Nat) (hi : i < 8) :
    (run specOperands l s).2 (s.rsp + 128 + i) = 0 := by
  change writeLE s.mem (s.rsp + 128) 8 0 (s.rsp + 128 + i) = 0
  rw [writeLE_inside _ _ _ _ _ (by omega) (by omega)]
  simp [digit]

theorem outside_local (l : Layout) (s : State) (a : Nat)
    (outside : a < s.rsp + 128 ∨ s.rsp + 136 ≤ a) :
    (run specOperands l s).2 a = s.mem a := by
  change writeLE s.mem (s.rsp + 128) 8 0 a = s.mem a
  exact writeLE_outside _ _ _ _ _ (by omega)

def window (kernel : List Nat) (entry : Nat) : List Nat :=
  (kernel.drop (entry + 32)).take 119

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  size : (window kernel entry).length = 119
  bytes : normalized (window kernel entry) = image
  targets : destinations (window kernel entry) (entry + 32) = expectedTargets l
  ready : entry + 151 = l.ready

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (s : State) :
    Option (Nat × ByteMemory) :=
  if (window kernel entry).length = 119 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 32) = expectedTargets l ∧
      entry + 151 = l.ready then
    some (run (operands (normalized (window kernel entry))) l s)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : State) :
    linkedRun kernel entry l s = some (run specOperands l s) := by
  have certified : (window kernel entry).length = 119 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 32) = expectedTargets l ∧
      entry + 151 = l.ready :=
    ⟨linked.size, linked.bytes, linked.targets, linked.ready⟩
  rw [linkedRun, ite_eq_left certified, linked.bytes, operands_match]

end ProjectAssembly.BootCacheCaptureGuards
