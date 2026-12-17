import ProjectAssembly.BootCacheMtrrCapability

namespace ProjectAssembly.BootCacheArrayStorage

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCacheCr0Width (Machine)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x8b, 0x43, 0x0c],
   [0x3b, 0x43, 0x10],
   [0x0f, 0x87, 0xe0, 0x01, 0x00, 0x00],
   [0x83, 0xf8, 0x20],
   [0x0f, 0x87, 0xd7, 0x01, 0x00, 0x00],
   [0x4c, 0x8b, 0x73, 0x18],
   [0x4d, 0x85, 0xf6],
   [0x0f, 0x84, 0xca, 0x01, 0x00, 0x00],
   [0x49, 0xf7, 0xc6, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0xbd, 0x01, 0x00, 0x00],
   [0x8b, 0x43, 0x10],
   [0x48, 0x6b, 0xc0, 0x18],
   [0x4c, 0x01, 0xf0],
   [0x0f, 0x82, 0xad, 0x01, 0x00, 0x00],
   [0x4c, 0x89, 0x34, 0x24],
   [0x48, 0x89, 0x44, 0x24, 0x08],
   [0x48, 0x89, 0xda],
   [0x48, 0x89, 0xd8],
   [0x48, 0x05, 0x98, 0x00, 0x00, 0x00],
   [0x0f, 0x82, 0x92, 0x01, 0x00, 0x00],
   [0x48, 0x3b, 0x54, 0x24, 0x08],
   [0x73, 0x0a],
   [0x49, 0x39, 0xc6],
   [0x73, 0x05],
   [0xe9, 0x81, 0x01, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheArrayStorage.hex") := by decide +kernel

theorem image_length : image.length = 107 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 518

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 12) (dword 8) (2^32),
    signedTarget (p + 21) (dword 17) (2^32),
    signedTarget (p + 34) (dword 30) (2^32),
    signedTarget (p + 47) (dword 43) (2^32),
    signedTarget (p + 63) (dword 59) (2^32),
    signedTarget (p + 90) (dword 86) (2^32),
    signedTarget (p + 97) (byte 96) 256,
    signedTarget (p + 102) (byte 101) 256,
    signedTarget (p + 107) (dword 103) (2^32)]

structure Layout where
  ledger : Nat
  ready : Nat

def expectedTargets (l : Layout) : List Nat :=
  List.replicate 6 l.ledger ++ [l.ready, l.ready, l.ledger]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 107 = image
  targetsMatch : destinations entry = expectedTargets l
  readyEntry : start entry + 107 = l.ready

theorem destination_fixture :
    destinations 0x30f78 = expectedTargets ⟨0x3136a, 0x311e9⟩ := by decide +kernel

structure Operands where
  countOffset : Nat
  capacityOffset : Nat
  maxCount : Nat
  pointerOffset : Nat
  alignMask : Nat
  multiplyCapacityOffset : Nat
  stride : Nat
  endStoreOffset : Nat
  contextSize : Nat
  endReadOffset : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨byte 2, byte 5, byte 14, byte 24, dword 37, byte 49, byte 53,
    byte 71, dword 80, byte 94⟩

def specOperands : Operands := ⟨12, 16, 32, 24, 7, 16, 24, 8, 152, 8⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

def context (s : Machine) : Nat := s.frame.regs.rbx
def sp (s : Machine) : Nat := s.frame.rsp
def readField (s : Machine) (offset size : Nat) : Nat :=
  readLE s.frame.mem (context s + offset) size

def count (o : Operands) (s : Machine) : Nat := readField s o.countOffset 4
def capacity (o : Operands) (s : Machine) : Nat := readField s o.capacityOffset 4
def pointer (o : Operands) (s : Machine) : Nat := readField s o.pointerOffset 8
def extent (o : Operands) (s : Machine) : Nat :=
  (readField s o.multiplyCapacityOffset 4 * o.stride) % (2^64)
def arrayEnd (o : Operands) (s : Machine) : Nat := pointer o s + extent o s
def contextEnd (o : Operands) (s : Machine) : Nat := context s + o.contextSize

/-- The two QWORD stores occur after the array ADD carry guard, but
before the context ADD carry guard. The later CMP reads the actual
post-store byte snapshot. Nonwrapping stack addresses and mapped memory
are external premises. -/
def stores (o : Operands) (s : Machine) : ByteMemory :=
  writeLE (writeLE s.frame.mem (sp s) 8 (pointer o s))
    (sp s + o.endStoreOffset) 8 (arrayEnd o s % (2^64))

def loadedEnd (o : Operands) (s : Machine) : Nat :=
  readLE (stores o s) (sp s + o.endReadOffset) 8

def countState (o : Operands) (s : Machine) : Machine :=
  { s with frame := { s.frame with rax := count o s } }

def pointerState (o : Operands) (s : Machine) : Machine :=
  let f := (countState o s).frame
  { s with frame := { f with regs := { f.regs with r14 := pointer o s } } }

def arrayState (o : Operands) (s : Machine) : Machine :=
  let t := pointerState o s
  { t with frame := { t.frame with rax := arrayEnd o s % (2^64) } }

def endState (o : Operands) (s : Machine) : Machine :=
  let t := pointerState o s
  ⟨{ t.frame with rax := contextEnd o s % (2^64), mem := stores o s },
    s.rcx, context s, s.r10, s.r11⟩

/-- Grouped execution of the linked instructions. Count, capacity and
pointer reads come from the same stable snapshot. IMUL and both ADDs
use 64-bit results; unsigned carry is tested before proceeding. -/
def run (o : Operands) (l : Layout) (s : Machine) : Nat × Machine :=
  if capacity o s < count o s then (l.ledger, countState o s)
  else if o.maxCount < count o s then (l.ledger, countState o s)
  else if pointer o s = 0 then (l.ledger, pointerState o s)
  else if (pointer o s &&& o.alignMask) ≠ 0 then (l.ledger, pointerState o s)
  else if 2^64 ≤ arrayEnd o s then (l.ledger, arrayState o s)
  else if 2^64 ≤ contextEnd o s then (l.ledger, endState o s)
  else if loadedEnd o s ≤ context s then (l.ready, endState o s)
  else if contextEnd o s ≤ pointer o s then (l.ready, endState o s)
  else (l.ledger, endState o s)

structure EarlyValid (s : Machine) : Prop where
  fits : count specOperands s ≤ capacity specOperands s
  maximum : count specOperands s ≤ 32
  nonzero : pointer specOperands s ≠ 0
  aligned : (pointer specOperands s &&& 7) = 0

theorem rejects_capacity (l : Layout) (s : Machine)
    (bad : capacity specOperands s < count specOperands s) :
    run specOperands l s = (l.ledger, countState specOperands s) := by
  simp only [run, ite_eq_left bad]

theorem rejects_maximum (l : Layout) (s : Machine)
    (fits : count specOperands s ≤ capacity specOperands s)
    (bad : 32 < count specOperands s) :
    run specOperands l s = (l.ledger, countState specOperands s) := by
  have h : ¬ capacity specOperands s < count specOperands s := Nat.not_lt.mpr fits
  have b : specOperands.maxCount < count specOperands s := bad
  simp only [run, ite_eq_right h, ite_eq_left b]

theorem rejects_null (l : Layout) (s : Machine)
    (fits : count specOperands s ≤ capacity specOperands s)
    (maximum : count specOperands s ≤ 32) (bad : pointer specOperands s = 0) :
    run specOperands l s = (l.ledger, pointerState specOperands s) := by
  have h : ¬ capacity specOperands s < count specOperands s := Nat.not_lt.mpr fits
  have b : ¬ specOperands.maxCount < count specOperands s := Nat.not_lt.mpr maximum
  simp only [run, ite_eq_right h, ite_eq_right b, ite_eq_left bad]

theorem rejects_alignment (l : Layout) (s : Machine)
    (fits : count specOperands s ≤ capacity specOperands s)
    (maximum : count specOperands s ≤ 32) (nonzero : pointer specOperands s ≠ 0)
    (bad : (pointer specOperands s &&& 7) ≠ 0) :
    run specOperands l s = (l.ledger, pointerState specOperands s) := by
  have h : ¬ capacity specOperands s < count specOperands s := Nat.not_lt.mpr fits
  have b : ¬ specOperands.maxCount < count specOperands s := Nat.not_lt.mpr maximum
  have a : (pointer specOperands s &&& specOperands.alignMask) ≠ 0 := bad
  simp only [run, ite_eq_right h, ite_eq_right b, ite_eq_right nonzero, ite_eq_left a]

theorem after_early (l : Layout) (s : Machine) (v : EarlyValid s) :
    run specOperands l s =
      if 2^64 ≤ arrayEnd specOperands s then (l.ledger, arrayState specOperands s)
      else if 2^64 ≤ contextEnd specOperands s then (l.ledger, endState specOperands s)
      else if loadedEnd specOperands s ≤ context s then (l.ready, endState specOperands s)
      else if contextEnd specOperands s ≤ pointer specOperands s then (l.ready, endState specOperands s)
      else (l.ledger, endState specOperands s) := by
  have h : ¬ capacity specOperands s < count specOperands s := Nat.not_lt.mpr v.fits
  have b : ¬ specOperands.maxCount < count specOperands s := Nat.not_lt.mpr v.maximum
  have a : ¬ (pointer specOperands s &&& specOperands.alignMask) ≠ 0 :=
    fun bad => bad v.aligned
  simp only [run, ite_eq_right h, ite_eq_right b, ite_eq_right v.nonzero, ite_eq_right a]

theorem exact_extent (s : Machine) (capWidth : capacity specOperands s < 2^32) :
    extent specOperands s = 24 * capacity specOperands s := by
  change readField s 16 4 < 2^32 at capWidth
  change (readField s 16 4 * 24) % (2^64) = 24 * readField s 16 4
  rw [Nat.mod_eq_of_lt (show readField s 16 4 * 24 < 2^64 by omega), Nat.mul_comm]

theorem stored_end (s : Machine) (noCarry : arrayEnd specOperands s < 2^64) :
    loadedEnd specOperands s = arrayEnd specOperands s := by
  change readLE (writeLE (writeLE s.frame.mem (sp s) 8 (pointer specOperands s))
    (sp s + 8) 8 (arrayEnd specOperands s % (2^64))) (sp s + 8) 8 =
      arrayEnd specOperands s
  rw [Nat.mod_eq_of_lt noCarry]
  exact readLE_writeLE _ _ _ _ noCarry

theorem stored_base (s : Machine) (width : pointer specOperands s < 2^64) :
    readLE (stores specOperands s) (sp s) 8 = pointer specOperands s := by
  let first := writeLE s.frame.mem (sp s) 8 (pointer specOperands s)
  have same : readLE (stores specOperands s) (sp s) 8 = readLE first (sp s) 8 := by
    apply readLE_congr
    intro b lo hi
    change writeLE first (sp s + 8) 8 (arrayEnd specOperands s % (2^64)) b = first b
    exact writeLE_outside _ _ _ _ _ (by omega)
  rw [same]
  exact readLE_writeLE _ _ _ _ width

theorem stores_outside (s : Machine) (a : Nat)
    (outside : a < sp s ∨ sp s + 16 ≤ a) :
    stores specOperands s a = s.frame.mem a := by
  change writeLE (writeLE s.frame.mem (sp s) 8 (pointer specOperands s))
    (sp s + 8) 8 (arrayEnd specOperands s % (2^64)) a = s.frame.mem a
  rw [writeLE_outside _ _ _ _ _ (by omega), writeLE_outside _ _ _ _ _ (by omega)]

theorem rejects_array_carry (l : Layout) (s : Machine) (v : EarlyValid s)
    (bad : 2^64 ≤ arrayEnd specOperands s) :
    run specOperands l s = (l.ledger, arrayState specOperands s) := by
  rw [after_early l s v, ite_eq_left bad]

theorem rejects_context_carry (l : Layout) (s : Machine) (v : EarlyValid s)
    (arr : arrayEnd specOperands s < 2^64) (bad : 2^64 ≤ contextEnd specOperands s) :
    run specOperands l s = (l.ledger, endState specOperands s) := by
  rw [after_early l s v, ite_eq_right (Nat.not_le.mpr arr), ite_eq_left bad]

def Disjoint (s : Machine) : Prop :=
  arrayEnd specOperands s ≤ context s ∨ contextEnd specOperands s ≤ pointer specOperands s

instance (s : Machine) : Decidable (Disjoint s) := by
  unfold Disjoint
  infer_instance

theorem disjoint_result (l : Layout) (s : Machine) (v : EarlyValid s)
    (arr : arrayEnd specOperands s < 2^64) (ctx : contextEnd specOperands s < 2^64) :
    run specOperands l s =
      (if Disjoint s then l.ready else l.ledger, endState specOperands s) := by
  rw [after_early l s v, ite_eq_right (Nat.not_le.mpr arr),
    ite_eq_right (Nat.not_le.mpr ctx), stored_end s arr]
  by_cases left : arrayEnd specOperands s ≤ context s
  · have good : Disjoint s := Or.inl left
    rw [ite_eq_left left, ite_eq_left good]
  · rw [ite_eq_right left]
    by_cases right : contextEnd specOperands s ≤ pointer specOperands s
    · have good : Disjoint s := Or.inr right
      rw [ite_eq_left right, ite_eq_left good]
    · have bad : ¬ Disjoint s := fun h => h.elim left right
      rw [ite_eq_right right, ite_eq_right bad]

/-- Successful disjointness excludes every allocated array byte from
the entire cache-policy record, even when count is zero. -/
theorem disjoint_addresses (s : Machine) (h : Disjoint s) (a : Nat)
    (lo : pointer specOperands s ≤ a) (hi : a < arrayEnd specOperands s) :
    a < context s ∨ contextEnd specOperands s ≤ a := by
  rcases h with h | h
  · exact Or.inl (by omega)
  · exact Or.inr (by omega)

theorem record_bounds (s : Machine) (v : EarlyValid s)
    (capWidth : capacity specOperands s < 2^32) (j : Nat)
    (inCount : j < count specOperands s) :
    pointer specOperands s ≤ pointer specOperands s + 24 * j ∧
    pointer specOperands s + 24 * j + 24 ≤ arrayEnd specOperands s := by
  have fit := v.fits
  unfold arrayEnd
  rw [exact_extent s capWidth]
  omega

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (s : Machine) :
    Option (Nat × Machine) :=
  if (kernel.drop (start entry)).take 107 = image ∧
    destinations entry = expectedTargets l ∧ start entry + 107 = l.ready then
    some (run decodedOperands l s)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : Machine) :
    linkedRun kernel entry l s = some (run specOperands l s) := by
  have h : (kernel.drop (start entry)).take 107 = image ∧
      destinations entry = expectedTargets l ∧ start entry + 107 = l.ready :=
    ⟨linked.bytes, linked.targetsMatch, linked.readyEntry⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCacheArrayStorage
