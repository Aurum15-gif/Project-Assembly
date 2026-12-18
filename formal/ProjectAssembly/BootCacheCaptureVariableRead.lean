import ProjectAssembly.BootCachePat
import ProjectAssembly.BootSection

namespace ProjectAssembly.BootCacheCaptureVariableRead

open ProjectAssembly.BootCachePat (signedTarget)

def word32 : Nat := 2 ^ 32
def word64 : Nat := 2 ^ 64

inductive Op where
  | movIndex
  | cmpCount
  | jaeSuccess
  | movEcxIndex
  | shlEcx
  | addEcxBase
  | rdmsr
  | shlRdx32
  | orRaxRdx
  | storeBase
  | incEcx
  | storeMask
  | btMaskValid
  | jncNext
  deriving DecidableEq, Repr

def Op.encode : Op → List Nat
  | .movIndex => [0x44, 0x8b, 0x5c, 0x24, 0x68]
  | .cmpCount => [0x44, 0x3b, 0x5b, 0x0c]
  | .jaeSuccess => [0x0f, 0x83, 0x00, 0x00, 0x00, 0x00]
  | .movEcxIndex => [0x44, 0x89, 0xd9]
  | .shlEcx => [0xd1, 0xe1]
  | .addEcxBase => [0x81, 0xc1, 0x00, 0x02, 0x00, 0x00]
  | .rdmsr => [0x0f, 0x32]
  | .shlRdx32 => [0x48, 0xc1, 0xe2, 0x20]
  | .orRaxRdx => [0x48, 0x09, 0xd0]
  | .storeBase => [0x48, 0x89, 0x44, 0x24, 0x70]
  | .incEcx => [0xff, 0xc1]
  | .storeMask => [0x48, 0x89, 0x44, 0x24, 0x78]
  | .btMaskValid => [0x48, 0x0f, 0xba, 0x64, 0x24, 0x78, 0x0b]
  | .jncNext => [0x0f, 0x83, 0x00, 0x00, 0x00, 0x00]

def listing : List Op :=
  [.movIndex, .cmpCount, .jaeSuccess, .movEcxIndex, .shlEcx,
   .addEcxBase, .rdmsr, .shlRdx32, .orRaxRdx, .storeBase,
   .incEcx, .rdmsr, .shlRdx32, .orRaxRdx, .storeMask,
   .btMaskValid, .jncNext]

def imageLines : List (List Nat) := listing.map Op.encode
def image : List Nat := imageLines.flatten

theorem certificate_matches :
    String.ofList (imageLines.flatMap BootSection.renderLine) =
      (include_str "BootCacheCaptureVariableRead.hex") := by decide +kernel

theorem image_length : image.length = 69 := by decide +kernel

theorem instruction_lengths :
    imageLines.map List.length =
      [5, 4, 6, 3, 2, 6, 2, 4, 3, 5, 2, 2, 4, 3, 5, 7, 6] := by
  decide +kernel

structure Context where
  index : Nat
  variableCount : Nat
  msr : Nat → Nat

inductive Route where
  | continue
  | success
  | normalize
  | next
  deriving DecidableEq, Repr

structure State where
  r11 : Nat
  rcx : Nat
  rax : Nat
  rdx : Nat
  baseRaw : Nat
  maskRaw : Nat
  carry : Bool
  route : Route
  deriving DecidableEq, Repr

def initial : State :=
  ⟨0, 0, 0, 0, 0, 0, false, .continue⟩

/-- RDMSR exposes a 32-bit low and high half. The following SHL/OR
instructions reconstruct exactly this split-word expression. -/
def fullWord (value : Nat) : Nat :=
  (value % word32) ||| (((value / word32) % word32) * word32)

def execute (c : Context) (op : Op) (s : State) : State :=
  match op with
  | .movIndex => { s with r11 := c.index % word32 }
  | .cmpCount => { s with carry := s.r11 < c.variableCount % word32 }
  | .jaeSuccess =>
      { s with route := if s.carry then .continue else .success }
  | .movEcxIndex => { s with rcx := s.r11 }
  | .shlEcx => { s with rcx := (s.rcx * 2) % word32 }
  | .addEcxBase => { s with rcx := (s.rcx + 0x200) % word32 }
  | .rdmsr =>
      let value := c.msr s.rcx
      { s with rax := value % word32, rdx := (value / word32) % word32 }
  | .shlRdx32 => { s with rdx := s.rdx * word32 }
  | .orRaxRdx => { s with rax := s.rax ||| s.rdx }
  | .storeBase => { s with baseRaw := s.rax }
  | .incEcx => { s with rcx := (s.rcx + 1) % word32 }
  | .storeMask => { s with maskRaw := s.rax }
  | .btMaskValid => { s with carry := (s.maskRaw &&& 2048) != 0 }
  | .jncNext =>
      { s with route := if s.carry then .normalize else .next }

/-- Execute the certified instruction sequence. Conditional transfers leave
this slice at the exact success, invalid-slot, or normalization continuation. -/
def run (c : Context) : List Op → State → State
  | [], s => s
  | op :: rest, s =>
      let next := execute c op s
      if next.route == .continue then run c rest next else next

/-- The active slot's raw IA32_MTRR_PHYSBASE/PHYSMASK pair is fetched at
MSR indices 0x200+2*i and 0x201+2*i, reconstructed from RDMSR halves,
stored in the two frame locals, and routed by the mask's valid bit. -/
theorem active_slot_spec (c : Context)
    (hIndex : c.index < c.variableCount)
    (hCount : c.variableCount ≤ 32) :
    let out := run c listing initial
    out.r11 = c.index ∧
    out.rcx = 0x201 + 2 * c.index ∧
    out.baseRaw = fullWord (c.msr (0x200 + 2 * c.index)) ∧
    out.maskRaw = fullWord (c.msr (0x201 + 2 * c.index)) ∧
    out.route =
      (if (fullWord (c.msr (0x201 + 2 * c.index)) &&& 2048) != 0
       then .normalize else .next) := by
  have hIndex32 : c.index < word32 := by
    dsimp [word32]
    omega
  have hCount32 : c.variableCount < word32 := by
    dsimp [word32]
    omega
  have hIndexMod : c.index % word32 = c.index :=
    Nat.mod_eq_of_lt hIndex32
  have hCountMod : c.variableCount % word32 = c.variableCount :=
    Nat.mod_eq_of_lt hCount32
  have hBoundIndex : c.index % word32 < c.variableCount % word32 := by
    rw [hIndexMod, hCountMod]
    exact hIndex
  have hBoundBool :
      decide (c.index % word32 < c.variableCount % word32) = true := by
    simp [hBoundIndex]
  have hBase : (c.index * 2 + 0x200) % word32 =
      0x200 + 2 * c.index := by
    calc
      (c.index * 2 + 0x200) % word32 =
          c.index * 2 + 0x200 :=
        Nat.mod_eq_of_lt (by dsimp [word32]; omega)
      _ = 0x200 + 2 * c.index := by omega
  have hMask : (0x200 + 2 * c.index + 1) % word32 =
      0x201 + 2 * c.index := by
    calc
      (0x200 + 2 * c.index + 1) % word32 =
          0x200 + 2 * c.index + 1 :=
        Nat.mod_eq_of_lt (by dsimp [word32]; omega)
      _ = 0x201 + 2 * c.index := by omega
  simp [run, listing, initial, execute, hIndexMod, hCountMod,
    hBoundIndex, hBoundBool, hBase, hMask, fullWord, word32]

/-- An invalid variable slot still has both raw MSRs read and stored, but
its clear V bit branches around all normalization and publication work. -/
theorem invalid_slot_skips_normalization (c : Context)
    (hIndex : c.index < c.variableCount)
    (hCount : c.variableCount ≤ 32)
    (hInvalid :
      (fullWord (c.msr (0x201 + 2 * c.index)) &&& 2048) = 0) :
    (run c listing initial).route = .next := by
  have h := active_slot_spec c hIndex hCount
  simp [hInvalid] at h
  exact h.2.2.2.2

/-- A valid variable slot falls through into the checked normalization path;
the validity bit itself is not confused with a zero base or mask address. -/
theorem valid_slot_enters_normalization (c : Context)
    (hIndex : c.index < c.variableCount)
    (hCount : c.variableCount ≤ 32)
    (hValid :
      (fullWord (c.msr (0x201 + 2 * c.index)) &&& 2048) != 0) :
    (run c listing initial).route = .normalize := by
  have h := active_slot_spec c hIndex hCount
  simp [hValid] at h
  exact h.2.2.2.2

structure Layout where
  success : Nat
  next : Nat

def specLayout : Layout := ⟨0x159, 0x150⟩

def window (kernel : List Nat) (entry : Nat) : List Nat :=
  (kernel.drop entry).take 69

def byte (raw : List Nat) (p : Nat) : Nat := (raw[p]?).getD 0

def dword (raw : List Nat) (p : Nat) : Nat :=
  byte raw p + 256 * byte raw (p + 1) +
    65536 * byte raw (p + 2) + 16777216 * byte raw (p + 3)

def destinations (raw : List Nat) (start : Nat) : List Nat :=
  [signedTarget (start + 15) (dword raw 11) (2 ^ 32),
   signedTarget (start + 69) (dword raw 65) (2 ^ 32)]

def expectedTargets (l : Layout) (start : Nat) : List Nat :=
  [start + l.success, start + l.next]

def normalized (raw : List Nat) : List Nat :=
  (List.range 69).map fun i =>
    if (11 ≤ i ∧ i < 15) ∨ (65 ≤ i ∧ i < 69) then 0 else byte raw i

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  size : (window kernel entry).length = 69
  bytes : normalized (window kernel entry) = image
  targets : destinations (window kernel entry) entry = expectedTargets l entry

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (c : Context) : Option State :=
  if (window kernel entry).length = 69 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) entry = expectedTargets l entry then
    some (run c listing initial)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (c : Context) :
    linkedRun kernel entry l c = some (run c listing initial) := by
  simp [linkedRun, linked.size, linked.bytes, linked.targets]

end ProjectAssembly.BootCacheCaptureVariableRead
