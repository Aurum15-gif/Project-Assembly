import ProjectAssembly.BootCacheRangePreflight

namespace ProjectAssembly.BootCacheCr0Width

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack

def listing : List (List Nat) :=
  [[0x48, 0x8b, 0x83, 0x90, 0x00, 0x00, 0x00],
   [0xb9, 0x00, 0x00, 0x00, 0xe0],
   [0x48, 0x21, 0xc8],
   [0x0f, 0x20, 0xc2],
   [0x48, 0x21, 0xca],
   [0x48, 0x39, 0xd0],
   [0x0f, 0x85, 0x5b, 0x03, 0x00, 0x00],
   [0xf7, 0xc2, 0x00, 0x00, 0x00, 0x80],
   [0x0f, 0x84, 0x4f, 0x03, 0x00, 0x00],
   [0x48, 0xf7, 0xc2, 0x00, 0x00, 0x00, 0x60],
   [0x0f, 0x85, 0x42, 0x03, 0x00, 0x00],
   [0x8b, 0x43, 0x08],
   [0x83, 0xf8, 0x20],
   [0x0f, 0x82, 0x36, 0x03, 0x00, 0x00],
   [0x83, 0xf8, 0x34],
   [0x0f, 0x87, 0x2d, 0x03, 0x00, 0x00],
   [0x89, 0xc1],
   [0xb8, 0x01, 0x00, 0x00, 0x00],
   [0x48, 0xd3, 0xe0],
   [0x48, 0x89, 0x44, 0x24, 0x18],
   [0x48, 0x8b, 0x43, 0x20],
   [0x49, 0x89, 0xc2],
   [0x45, 0x31, 0xdb]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheCr0Width.hex") := by decide +kernel

theorem image_length : image.length = 101 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0

def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 121

def destinations (entry : Nat) : List Nat :=
  [start entry + 30 + dword 26, start entry + 42 + dword 38,
    start entry + 55 + dword 51, start entry + 67 + dword 63,
    start entry + 76 + dword 72]

theorem destination_fixture :
    destinations 0x30f78 = List.replicate 5 0x3136a := by decide +kernel

structure Linked (kernel : List Nat) (entry ledger patLoop : Nat) : Prop where
  bytes : (kernel.drop (start entry)).take 101 = image
  targetsMatch : destinations entry = List.replicate 5 ledger
  patEntry : start entry + 101 = patLoop

structure Operands where
  snapshotOffset : Nat
  cr0Mask : Nat
  pgMask : Nat
  disableMask : Nat
  widthOffset : Nat
  minimum : Nat
  maximum : Nat
  shiftBase : Nat
  limitOffset : Nat
  patOffset : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 3, dword 8, dword 32, dword 45, byte 57, byte 60, byte 69,
    dword 79, byte 90, byte 94⟩

def specOperands : Operands :=
  ⟨144, 0xe0000000, 0x80000000, 0x60000000, 8, 32, 52, 1, 24, 32⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Machine where
  frame : BootCacheRangePreflight.Frame
  rcx : Nat
  rdx : Nat
  r10 : Nat
  r11 : Nat

def snapshot (o : Operands) (s : Machine) : Nat :=
  readLE s.frame.mem (s.frame.regs.rbx + o.snapshotOffset) 8 &&& o.cr0Mask

def live (o : Operands) (cr0 : Nat) : Nat := cr0 &&& o.cr0Mask

def width (o : Operands) (s : Machine) : Nat :=
  readLE s.frame.mem (s.frame.regs.rbx + o.widthOffset) 4

def cr0State (o : Operands) (cr0 : Nat) (s : Machine) : Machine :=
  ⟨{ s.frame with rax := snapshot o s }, o.cr0Mask, live o cr0, s.r10, s.r11⟩

def widthState (o : Operands) (cr0 : Nat) (s : Machine) : Machine :=
  let t := cr0State o cr0 s
  { t with frame := { t.frame with rax := width o s } }

/-- SHL RAX,CL uses the low six bits of the count and a 64-bit
result. The guards prove the accepted count is within 32..52. -/
def shifted (o : Operands) (s : Machine) : Nat :=
  (o.shiftBase * 2 ^ (width o s % 64)) % (256 ^ 8)

def finish (o : Operands) (cr0 : Nat) (s : Machine) : Machine :=
  let t := widthState o cr0 s
  let mem := writeLE t.frame.mem (t.frame.rsp + o.limitOffset) 8 (shifted o s)
  let pat := readLE mem (t.frame.regs.rbx + o.patOffset) 8
  ⟨{ t.frame with mem := mem, rax := pat }, width o s, t.rdx, pat, 0⟩

/-- Grouped execution of the masked snapshot comparison, PG/CD/NW
tests, unsigned width comparisons, SHL/local store and PAT setup.
The live CR0 value is an input from the hardware execution context.
All byte addresses are interpreted under mapped/nonwrap premises. -/
def run (o : Operands) (ledger patLoop cr0 : Nat) (s : Machine) : Nat × Machine :=
  let t := cr0State o cr0 s
  if snapshot o s = live o cr0 then
    if (live o cr0 &&& o.pgMask) = 0 then (ledger, t)
    else if (live o cr0 &&& o.disableMask) = 0 then
      let u := widthState o cr0 s
      if width o s < o.minimum then (ledger, u)
      else if o.maximum < width o s then (ledger, u)
      else (patLoop, finish o cr0 s)
    else (ledger, t)
  else (ledger, t)

theorem rejects_snapshot (ledger patLoop cr0 : Nat) (s : Machine)
    (bad : snapshot specOperands s ≠ live specOperands cr0) :
    run specOperands ledger patLoop cr0 s = (ledger, cr0State specOperands cr0 s) := by
  simp only [run, ite_eq_right bad]

theorem rejects_paging (ledger patLoop cr0 : Nat) (s : Machine)
    (same : snapshot specOperands s = live specOperands cr0)
    (bad : (live specOperands cr0 &&& specOperands.pgMask) = 0) :
    run specOperands ledger patLoop cr0 s = (ledger, cr0State specOperands cr0 s) := by
  simp only [run, ite_eq_left same, ite_eq_left bad]

theorem rejects_cache_disabled (ledger patLoop cr0 : Nat) (s : Machine)
    (same : snapshot specOperands s = live specOperands cr0)
    (pg : (live specOperands cr0 &&& specOperands.pgMask) ≠ 0)
    (bad : (live specOperands cr0 &&& specOperands.disableMask) ≠ 0) :
    run specOperands ledger patLoop cr0 s = (ledger, cr0State specOperands cr0 s) := by
  simp only [run, ite_eq_left same, ite_eq_right pg, ite_eq_right bad]

theorem rejects_width_low (ledger patLoop cr0 : Nat) (s : Machine)
    (same : snapshot specOperands s = live specOperands cr0)
    (pg : (live specOperands cr0 &&& specOperands.pgMask) ≠ 0)
    (enabled : (live specOperands cr0 &&& specOperands.disableMask) = 0)
    (bad : width specOperands s < 32) :
    run specOperands ledger patLoop cr0 s = (ledger, widthState specOperands cr0 s) := by
  have lo : width specOperands s < specOperands.minimum := bad
  simp only [run, ite_eq_left same, ite_eq_right pg, ite_eq_left enabled, ite_eq_left lo]

theorem rejects_width_high (ledger patLoop cr0 : Nat) (s : Machine)
    (same : snapshot specOperands s = live specOperands cr0)
    (pg : (live specOperands cr0 &&& specOperands.pgMask) ≠ 0)
    (enabled : (live specOperands cr0 &&& specOperands.disableMask) = 0)
    (bad : 52 < width specOperands s) :
    run specOperands ledger patLoop cr0 s = (ledger, widthState specOperands cr0 s) := by
  have lo : ¬ width specOperands s < specOperands.minimum := by
    change ¬ width specOperands s < 32
    omega
  have hi : specOperands.maximum < width specOperands s := bad
  simp only [run, ite_eq_left same, ite_eq_right pg, ite_eq_left enabled,
    ite_eq_right lo, ite_eq_left hi]

theorem accepts (ledger patLoop cr0 : Nat) (s : Machine)
    (same : snapshot specOperands s = live specOperands cr0)
    (pg : (live specOperands cr0 &&& specOperands.pgMask) ≠ 0)
    (enabled : (live specOperands cr0 &&& specOperands.disableMask) = 0)
    (lower : 32 ≤ width specOperands s) (upper : width specOperands s ≤ 52) :
    run specOperands ledger patLoop cr0 s = (patLoop, finish specOperands cr0 s) := by
  have lo : ¬ width specOperands s < specOperands.minimum := Nat.not_lt.mpr lower
  have hi : ¬ specOperands.maximum < width specOperands s := Nat.not_lt.mpr upper
  simp only [run, ite_eq_left same, ite_eq_right pg, ite_eq_left enabled,
    ite_eq_right lo, ite_eq_right hi]

theorem physical_limit (s : Machine) (upper : width specOperands s ≤ 52) :
    shifted specOperands s = 2 ^ width specOperands s ∧
    2 ^ width specOperands s < 256 ^ 8 := by
  have w : width specOperands s < 64 := by omega
  have bound : 2 ^ width specOperands s < 256 ^ 8 := by
    change 2 ^ width specOperands s < 2 ^ 64
    exact Nat.pow_lt_pow_right (by decide : 1 < (2 : Nat)) w
  refine ⟨?_, bound⟩
  change (1 * 2 ^ (width specOperands s % 64)) % (256 ^ 8) =
    2 ^ width specOperands s
  rw [Nat.mod_eq_of_lt w, Nat.one_mul, Nat.mod_eq_of_lt bound]

theorem stored_limit (cr0 : Nat) (s : Machine) (upper : width specOperands s ≤ 52) :
    readLE (finish specOperands cr0 s).frame.mem (s.frame.rsp + 24) 8 =
      2 ^ width specOperands s := by
  obtain ⟨eq, bound⟩ := physical_limit s upper
  change readLE (writeLE s.frame.mem (s.frame.rsp + 24) 8 (shifted specOperands s))
    (s.frame.rsp + 24) 8 = 2 ^ width specOperands s
  rw [eq]
  exact readLE_writeLE _ _ _ _ bound

theorem finish_outside (cr0 : Nat) (s : Machine) (a : Nat)
    (outside : a < s.frame.rsp + 24 ∨ s.frame.rsp + 32 ≤ a) :
    (finish specOperands cr0 s).frame.mem a = s.frame.mem a := by
  change writeLE s.frame.mem (s.frame.rsp + 24) 8 (shifted specOperands s) a = s.frame.mem a
  exact writeLE_outside _ _ _ _ _ (by omega)

theorem preserves_saved_area (cr0 : Nat) (s : Machine) (a : Nat)
    (aboveLocals : s.frame.rsp + 40 ≤ a) :
    (finish specOperands cr0 s).frame.mem a = s.frame.mem a :=
  finish_outside cr0 s a (Or.inr (by omega))

theorem pat_snapshot (cr0 : Nat) (s : Machine)
    (separate : s.frame.regs.rbx + 40 ≤ s.frame.rsp + 24 ∨
      s.frame.rsp + 32 ≤ s.frame.regs.rbx + 32) :
    (finish specOperands cr0 s).r10 = readLE s.frame.mem (s.frame.regs.rbx + 32) 8 ∧
    (finish specOperands cr0 s).frame.rax = readLE s.frame.mem (s.frame.regs.rbx + 32) 8 ∧
    (finish specOperands cr0 s).r11 = 0 := by
  have same : readLE (finish specOperands cr0 s).frame.mem (s.frame.regs.rbx + 32) 8 =
      readLE s.frame.mem (s.frame.regs.rbx + 32) 8 := by
    apply readLE_congr
    intro b lo hi
    exact finish_outside cr0 s b (by omega)
  change readLE (finish specOperands cr0 s).frame.mem (s.frame.regs.rbx + 32) 8 =
      readLE s.frame.mem (s.frame.regs.rbx + 32) 8 ∧
    readLE (finish specOperands cr0 s).frame.mem (s.frame.regs.rbx + 32) 8 =
      readLE s.frame.mem (s.frame.regs.rbx + 32) 8 ∧ 0 = 0
  exact ⟨same, same, rfl⟩

def linkedRun (kernel : List Nat) (entry ledger patLoop cr0 : Nat) (s : Machine) :
    Option (Nat × Machine) :=
  if (kernel.drop (start entry)).take 101 = image ∧
      destinations entry = List.replicate 5 ledger ∧ start entry + 101 = patLoop then
    some (run decodedOperands ledger patLoop cr0 s)
  else none

theorem linked_refines {kernel : List Nat} {entry ledger patLoop : Nat}
    (linked : Linked kernel entry ledger patLoop) (cr0 : Nat) (s : Machine) :
    linkedRun kernel entry ledger patLoop cr0 s =
      some (run specOperands ledger patLoop cr0 s) := by
  have certified : (kernel.drop (start entry)).take 101 = image ∧
      destinations entry = List.replicate 5 ledger ∧ start entry + 101 = patLoop :=
    ⟨linked.bytes, linked.targetsMatch, linked.patEntry⟩
  rw [linkedRun, ite_eq_left certified, operands_match]

end ProjectAssembly.BootCacheCr0Width
