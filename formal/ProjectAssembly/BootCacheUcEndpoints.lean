import ProjectAssembly.BootCacheUcPreflight

namespace ProjectAssembly.BootCacheUcEndpoints

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheCr0Width (Machine)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x48, 0x8b, 0x83, 0x90, 0x00, 0x00, 0x00],
   [0xb9, 0x00, 0x00, 0x00, 0xe0],
   [0x48, 0x21, 0xc8],
   [0x0f, 0x20, 0xc2],
   [0x48, 0x21, 0xca],
   [0x48, 0x39, 0xd0],
   [0x0f, 0x85, 0x7c, 0x00, 0x00, 0x00],
   [0xf7, 0xc2, 0x00, 0x00, 0x00, 0x80],
   [0x74, 0x74],
   [0x48, 0xf7, 0xc2, 0x00, 0x00, 0x00, 0x60],
   [0x75, 0x6b],
   [0x8b, 0x43, 0x08],
   [0x83, 0xf8, 0x20],
   [0x72, 0x63],
   [0x83, 0xf8, 0x34],
   [0x77, 0x5e],
   [0x89, 0xc1],
   [0x41, 0xbf, 0x01, 0x00, 0x00, 0x00],
   [0x49, 0xd3, 0xe7],
   [0x4d, 0x89, 0xe6],
   [0x4d, 0x01, 0xee],
   [0x72, 0x52],
   [0x4d, 0x39, 0xfc],
   [0x73, 0x4d],
   [0x4d, 0x39, 0xfe],
   [0x77, 0x48]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheUcEndpoints.hex") := by decide +kernel

theorem image_length : image.length = 89 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 112

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 30) (dword 26) (2^32),
    signedTarget (p + 38) (byte 37) 256,
    signedTarget (p + 47) (byte 46) 256,
    signedTarget (p + 55) (byte 54) 256,
    signedTarget (p + 60) (byte 59) 256,
    signedTarget (p + 79) (byte 78) 256,
    signedTarget (p + 84) (byte 83) 256,
    signedTarget (p + 89) (byte 88) 256]

structure Layout where
  ledger : Nat
  overflow : Nat
  ready : Nat

def expectedTargets (l : Layout) : List Nat :=
  List.replicate 5 l.ledger ++ List.replicate 3 l.overflow

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 89 = image
  targetsMatch : destinations entry = expectedTargets l
  readyEntry : start entry + 89 = l.ready

theorem destination_fixture :
    destinations 0x3138c = expectedTargets ⟨0x31496, 0x3149d, 0x31455⟩ := by
  decide +kernel

structure Operands where
  snapshotOffset : Nat
  cr0Mask : Nat
  pgMask : Nat
  disableMask : Nat
  widthOffset : Nat
  minimum : Nat
  maximum : Nat
  shiftBase : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 3, dword 8, dword 32, dword 41, byte 49, byte 52, byte 57, dword 64⟩

def specOperands : Operands := ⟨144, 0xe0000000, 0x80000000, 0x60000000, 8, 32, 52, 1⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

/-- The common CR0 and width instruction groups share the WB operand
semantics, but the UC path has no stack-local limit store. -/
def guardOperands (o : Operands) : BootCacheCr0Width.Operands :=
  ⟨o.snapshotOffset, o.cr0Mask, o.pgMask, o.disableMask, o.widthOffset,
    o.minimum, o.maximum, o.shiftBase, 24, 32⟩

theorem guard_operands_match :
    guardOperands specOperands = BootCacheCr0Width.specOperands := by decide +kernel

def snapshot (o : Operands) (s : Machine) : Nat :=
  BootCacheCr0Width.snapshot (guardOperands o) s
def live (o : Operands) (cr0 : Nat) : Nat :=
  BootCacheCr0Width.live (guardOperands o) cr0
def width (o : Operands) (s : Machine) : Nat :=
  BootCacheCr0Width.width (guardOperands o) s
def shifted (o : Operands) (s : Machine) : Nat :=
  BootCacheCr0Width.shifted (guardOperands o) s

def cr0State (o : Operands) (cr0 : Nat) (s : Machine) : Machine :=
  BootCacheCr0Width.cr0State (guardOperands o) cr0 s
def widthState (o : Operands) (cr0 : Nat) (s : Machine) : Machine :=
  BootCacheCr0Width.widthState (guardOperands o) cr0 s

def base (s : Machine) : Nat := s.frame.regs.r12
def ending (s : Machine) : Nat := base s + s.frame.regs.r13

def endpointState (o : Operands) (cr0 : Nat) (s : Machine) : Machine :=
  let t := widthState o cr0 s
  let f := t.frame
  ⟨{ f with regs := { f.regs with r14 := ending s % (2^64), r15 := shifted o s } },
    width o s, t.rdx, s.r10, s.r11⟩

/-- R15D is initialized by the decoded imm32; SHL R15,CL masks its
count to six bits. ADD R14,R13 wraps architecturally, but carry is
rejected before the subsequent unsigned endpoint comparisons. -/
def endpoint (o : Operands) (l : Layout) (cr0 : Nat) (s : Machine) : Nat × Machine :=
  let t := endpointState o cr0 s
  if 2^64 ≤ ending s then (l.overflow, t)
  else if shifted o s ≤ base s then (l.overflow, t)
  else if shifted o s < ending s then (l.overflow, t)
  else (l.ready, t)

def run (o : Operands) (l : Layout) (cr0 : Nat) (s : Machine) : Nat × Machine :=
  if snapshot o s = live o cr0 then
    if (live o cr0 &&& o.pgMask) = 0 then (l.ledger, cr0State o cr0 s)
    else if (live o cr0 &&& o.disableMask) = 0 then
      if width o s < o.minimum then (l.ledger, widthState o cr0 s)
      else if o.maximum < width o s then (l.ledger, widthState o cr0 s)
      else endpoint o l cr0 s
    else (l.ledger, cr0State o cr0 s)
  else (l.ledger, cr0State o cr0 s)

structure ModeValid (cr0 : Nat) (s : Machine) : Prop where
  same : snapshot specOperands s = live specOperands cr0
  paging : (live specOperands cr0 &&& specOperands.pgMask) ≠ 0
  enabled : (live specOperands cr0 &&& specOperands.disableMask) = 0
  lower : 32 ≤ width specOperands s
  upper : width specOperands s ≤ 52

theorem rejects_snapshot (l : Layout) (cr0 : Nat) (s : Machine)
    (bad : snapshot specOperands s ≠ live specOperands cr0) :
    run specOperands l cr0 s = (l.ledger, cr0State specOperands cr0 s) := by
  simp only [run, ite_eq_right bad]

theorem rejects_paging (l : Layout) (cr0 : Nat) (s : Machine)
    (same : snapshot specOperands s = live specOperands cr0)
    (bad : (live specOperands cr0 &&& specOperands.pgMask) = 0) :
    run specOperands l cr0 s = (l.ledger, cr0State specOperands cr0 s) := by
  simp only [run, ite_eq_left same, ite_eq_left bad]

theorem rejects_cache_disabled (l : Layout) (cr0 : Nat) (s : Machine)
    (same : snapshot specOperands s = live specOperands cr0)
    (pg : (live specOperands cr0 &&& specOperands.pgMask) ≠ 0)
    (bad : (live specOperands cr0 &&& specOperands.disableMask) ≠ 0) :
    run specOperands l cr0 s = (l.ledger, cr0State specOperands cr0 s) := by
  simp only [run, ite_eq_left same, ite_eq_right pg, ite_eq_right bad]

theorem rejects_width_low (l : Layout) (cr0 : Nat) (s : Machine)
    (same : snapshot specOperands s = live specOperands cr0)
    (pg : (live specOperands cr0 &&& specOperands.pgMask) ≠ 0)
    (enabled : (live specOperands cr0 &&& specOperands.disableMask) = 0)
    (bad : width specOperands s < 32) :
    run specOperands l cr0 s = (l.ledger, widthState specOperands cr0 s) := by
  have lo : width specOperands s < specOperands.minimum := bad
  simp only [run, ite_eq_left same, ite_eq_right pg, ite_eq_left enabled, ite_eq_left lo]

theorem rejects_width_high (l : Layout) (cr0 : Nat) (s : Machine)
    (same : snapshot specOperands s = live specOperands cr0)
    (pg : (live specOperands cr0 &&& specOperands.pgMask) ≠ 0)
    (enabled : (live specOperands cr0 &&& specOperands.disableMask) = 0)
    (bad : 52 < width specOperands s) :
    run specOperands l cr0 s = (l.ledger, widthState specOperands cr0 s) := by
  have lo : ¬ width specOperands s < specOperands.minimum := by
    change ¬ width specOperands s < 32
    omega
  have hi : specOperands.maximum < width specOperands s := bad
  simp only [run, ite_eq_left same, ite_eq_right pg, ite_eq_left enabled,
    ite_eq_right lo, ite_eq_left hi]

theorem after_mode (l : Layout) (cr0 : Nat) (s : Machine) (v : ModeValid cr0 s) :
    run specOperands l cr0 s = endpoint specOperands l cr0 s := by
  have lo : ¬ width specOperands s < specOperands.minimum := Nat.not_lt.mpr v.lower
  have hi : ¬ specOperands.maximum < width specOperands s := Nat.not_lt.mpr v.upper
  simp only [run, ite_eq_left v.same, ite_eq_right v.paging, ite_eq_left v.enabled,
    ite_eq_right lo, ite_eq_right hi]

theorem physical_limit (s : Machine) (upper : width specOperands s ≤ 52) :
    shifted specOperands s = 2 ^ width specOperands s ∧ 2 ^ width specOperands s < 2^64 :=
  BootCacheCr0Width.physical_limit s upper

theorem rejects_carry (l : Layout) (cr0 : Nat) (s : Machine)
    (v : ModeValid cr0 s) (bad : 2^64 ≤ ending s) :
    run specOperands l cr0 s = (l.overflow, endpointState specOperands cr0 s) := by
  rw [after_mode l cr0 s v]
  simp only [endpoint, ite_eq_left bad]

theorem rejects_base (l : Layout) (cr0 : Nat) (s : Machine)
    (v : ModeValid cr0 s) (nowrap : ending s < 2^64)
    (bad : shifted specOperands s ≤ base s) :
    run specOperands l cr0 s = (l.overflow, endpointState specOperands cr0 s) := by
  rw [after_mode l cr0 s v]
  simp only [endpoint, ite_eq_right (Nat.not_le.mpr nowrap), ite_eq_left bad]

theorem rejects_end (l : Layout) (cr0 : Nat) (s : Machine)
    (v : ModeValid cr0 s) (nowrap : ending s < 2^64)
    (inside : base s < shifted specOperands s) (bad : shifted specOperands s < ending s) :
    run specOperands l cr0 s = (l.overflow, endpointState specOperands cr0 s) := by
  rw [after_mode l cr0 s v]
  simp only [endpoint, ite_eq_right (Nat.not_le.mpr nowrap),
    ite_eq_right (Nat.not_le.mpr inside), ite_eq_left bad]

theorem accepts (l : Layout) (cr0 : Nat) (s : Machine)
    (v : ModeValid cr0 s) (inside : base s < 2 ^ width specOperands s)
    (bound : ending s ≤ 2 ^ width specOperands s) :
    run specOperands l cr0 s = (l.ready, endpointState specOperands cr0 s) := by
  obtain ⟨eq, lim⟩ := physical_limit s v.upper
  have nowrap : ending s < 2^64 := by omega
  have b : base s < shifted specOperands s := by rw [eq]; exact inside
  have e : ending s ≤ shifted specOperands s := by rw [eq]; exact bound
  rw [after_mode l cr0 s v]
  simp only [endpoint, ite_eq_right (Nat.not_le.mpr nowrap),
    ite_eq_right (Nat.not_le.mpr b), ite_eq_right (Nat.not_lt.mpr e)]

theorem exact_registers (cr0 : Nat) (s : Machine)
    (upper : width specOperands s ≤ 52) (nowrap : ending s < 2^64) :
    (endpointState specOperands cr0 s).frame.regs.r14 = ending s ∧
    (endpointState specOperands cr0 s).frame.regs.r15 = 2 ^ width specOperands s := by
  change ending s % (2^64) = ending s ∧ shifted specOperands s = 2 ^ width specOperands s
  exact ⟨Nat.mod_eq_of_lt nowrap, (physical_limit s upper).1⟩

def Preserved (out : Nat × Machine) (s : Machine) : Prop :=
  out.2.frame.mem = s.frame.mem ∧ out.2.frame.rsp = s.frame.rsp

theorem preserved_if (p : Prop) [Decidable p] (a b : Nat × Machine) (s : Machine)
    (ha : Preserved a s) (hb : Preserved b s) : Preserved (if p then a else b) s := by
  by_cases h : p
  · rw [ite_eq_left h]; exact ha
  · rw [ite_eq_right h]; exact hb

theorem endpoint_preserved (o : Operands) (l : Layout) (cr0 : Nat) (s : Machine) :
    Preserved (endpoint o l cr0 s) s := by
  have a : Preserved (l.overflow, endpointState o cr0 s) s := ⟨rfl, rfl⟩
  have b : Preserved (l.ready, endpointState o cr0 s) s := ⟨rfl, rfl⟩
  unfold endpoint
  exact preserved_if _ _ _ _ a (preserved_if _ _ _ _ a (preserved_if _ _ _ _ a b))

set_option maxHeartbeats 1000000 in
theorem preserves_memory (o : Operands) (l : Layout) (cr0 : Nat) (s : Machine) :
    Preserved (run o l cr0 s) s := by
  have a : Preserved (l.ledger, cr0State o cr0 s) s := ⟨rfl, rfl⟩
  have b : Preserved (l.ledger, widthState o cr0 s) s := ⟨rfl, rfl⟩
  have c := endpoint_preserved o l cr0 s
  unfold run
  exact preserved_if _ _ _ _
    (preserved_if _ _ _ _ a
      (preserved_if _ _ _ _ (preserved_if _ _ _ _ b (preserved_if _ _ _ _ b c)) a)) a

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (cr0 : Nat)
    (s : Machine) : Option (Nat × Machine) :=
  if (kernel.drop (start entry)).take 89 = image ∧
    destinations entry = expectedTargets l ∧ start entry + 89 = l.ready then
    some (run decodedOperands l cr0 s)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (cr0 : Nat) (s : Machine) :
    linkedRun kernel entry l cr0 s = some (run specOperands l cr0 s) := by
  have h : (kernel.drop (start entry)).take 89 = image ∧
      destinations entry = expectedTargets l ∧ start entry + 89 = l.ready :=
    ⟨linked.bytes, linked.targetsMatch, linked.readyEntry⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCacheUcEndpoints
