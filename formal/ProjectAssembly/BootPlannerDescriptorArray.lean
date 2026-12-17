import ProjectAssembly.BootPlannerRawOverlap

namespace ProjectAssembly.BootPlannerDescriptorArray
open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [[0x41, 0x83, 0x7d, 0x00, 0x00],
   [0x0f, 0x84, 0xd4, 0x07, 0x00, 0x00],
   [0x41, 0xf7, 0x45, 0x00, 0x01, 0x00, 0x00, 0x00],
   [0x0f, 0x84, 0xc6, 0x07, 0x00, 0x00],
   [0x41, 0xf7, 0x45, 0x00, 0x3e, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0xb8, 0x07, 0x00, 0x00],
   [0x41, 0x8b, 0x45, 0x10],
   [0x41, 0x3b, 0x45, 0x04],
   [0x0f, 0x85, 0xaa, 0x07, 0x00, 0x00],
   [0x41, 0x3b, 0x45, 0x58],
   [0x0f, 0x87, 0xa0, 0x07, 0x00, 0x00],
   [0x3d, 0x00, 0x02, 0x00, 0x00],
   [0x0f, 0x87, 0x95, 0x07, 0x00, 0x00],
   [0x49, 0x8b, 0x45, 0x48],
   [0x48, 0x85, 0xc0],
   [0x0f, 0x84, 0x88, 0x07, 0x00, 0x00],
   [0x48, 0xa9, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x7c, 0x07, 0x00, 0x00],
   [0x41, 0x8b, 0x4d, 0x10],
   [0x41, 0x3b, 0x4d, 0x58],
   [0x0f, 0x87, 0x6e, 0x07, 0x00, 0x00],
   [0x48, 0x6b, 0xd1, 0x20],
   [0x48, 0x01, 0xc2],
   [0x0f, 0x82, 0x84, 0x07, 0x00, 0x00],
   [0x48, 0x89, 0x44, 0x24, 0x10],
   [0x48, 0x89, 0x54, 0x24, 0x18]]
def image := listing.flatten
theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerDescriptorArray.hex") := by decide +kernel
theorem image_length : image.length = 136 := by decide +kernel
def start (planner : Nat) : Nat := planner + 0x468

structure Linked (kernel : List Nat) (planner memoryMapReject overflowReject : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 136 = image
  branch1 : start planner + 11 + 2004 = memoryMapReject
  branch2 : start planner + 25 + 1990 = memoryMapReject
  branch3 : start planner + 39 + 1976 = memoryMapReject
  branch4 : start planner + 53 + 1962 = memoryMapReject
  branch5 : start planner + 63 + 1952 = memoryMapReject
  branch6 : start planner + 74 + 1941 = memoryMapReject
  branch7 : start planner + 87 + 1928 = memoryMapReject
  branch8 : start planner + 99 + 1916 = memoryMapReject
  branch9 : start planner + 113 + 1902 = memoryMapReject
  branch10 : start planner + 126 + 1924 = overflowReject

/-- Repeated DWORD loads refer to one stable mapped record and zero extend.
The QWORD pointer and physical stack correspondence are premises. -/
structure Inputs where
  flags : Fin (2^32)
  storedCount : Fin (2^32)
  descriptorCount : Fin (2^32)
  capacity : Fin (2^32)
  pointer : Nat

structure Machine where
  rax : Nat
  rcx : Nat
  rdx : Nat
  r13 : Nat
  rsp : Nat
  carry : Bool
  localWrites : List (Nat × Nat)
  deriving DecidableEq, Repr

structure Guards (i : Inputs) : Prop where
  flagsNonzero : i.flags.val ≠ 0
  validBit : (i.flags.val &&& 1) ≠ 0
  noFailureBits : (i.flags.val &&& 62) = 0
  countMatches : i.storedCount.val = i.descriptorCount.val
  withinCapacity : i.storedCount.val ≤ i.capacity.val
  withinMaximum : i.storedCount.val ≤ 512
  pointerNonzero : i.pointer ≠ 0
  pointerAligned : i.pointer % 8 = 0

def byteLength (i : Inputs) : Nat := i.storedCount.val * 32
def endAddress (i : Inputs) : Nat := byteLength i + i.pointer

theorem length_bound (i : Inputs) (g : Guards i) : byteLength i ≤ 16384 := by
  have h := g.withinMaximum
  unfold byteLength
  omega

theorem length_fits (i : Inputs) (g : Guards i) : byteLength i < word64Modulus := by
  have h := length_bound i g
  have m : 16384 < word64Modulus := by decide
  omega

/-- Value semantics of linked CMP/TEST/branch pairs, MOVs, IMUL,
ADD with carry and two local writes. PCs are planner relative. -/
def step (i : Inputs) (pc : Nat) (s : Machine) : Option (Nat × Machine) :=
  match pc with
  | 0x468 => some (if i.flags.val = 0 then 0xc47 else 0x473, s)
  | 0x473 => some (if (i.flags.val &&& 1) = 0 then 0xc47 else 0x481, s)
  | 0x481 => some (if (i.flags.val &&& 62) ≠ 0 then 0xc47 else 0x48f, s)
  | 0x48f => some (0x493, { s with rax := i.storedCount.val })
  | 0x493 => some (if s.rax ≠ i.descriptorCount.val then 0xc47 else 0x49d, s)
  | 0x49d => some (if i.capacity.val < s.rax then 0xc47 else 0x4a7, s)
  | 0x4a7 => some (if 512 < s.rax then 0xc47 else 0x4b2, s)
  | 0x4b2 => some (0x4b6, { s with rax := i.pointer })
  | 0x4b6 => some (if s.rax = 0 then 0xc47 else 0x4bf, s)
  | 0x4bf => some (if s.rax % 8 ≠ 0 then 0xc47 else 0x4cb, s)
  | 0x4cb => some (0x4cf, { s with rcx := i.storedCount.val })
  | 0x4cf => some (if i.capacity.val < s.rcx then 0xc47 else 0x4d9, s)
  | 0x4d9 => some (0x4dd, { s with rdx := (s.rcx * 32) % word64Modulus })
  | 0x4dd =>
    let total := s.rdx + s.rax
    some (0x4e0, { s with rdx := total % word64Modulus,
      carry := decide (word64Modulus ≤ total) })
  | 0x4e0 => some (if s.carry then 0xc6a else 0x4e6, s)
  | 0x4e6 => some (0x4eb, { s with localWrites := (s.rsp + 16, s.rax) :: s.localWrites })
  | 0x4eb => some (0x4f0, { s with localWrites := (s.rsp + 24, s.rdx) :: s.localWrites })
  | _ => none

def run (i : Inputs) : Nat → Nat → Machine → Option (Nat × Machine)
  | 0, _, _ => none
  | fuel + 1, pc, s =>
    if pc = 0x4f0 ∨ pc = 0xc47 ∨ pc = 0xc6a then some (pc, s)
    else match step i pc s with
    | none => none
    | some (next, t) => run i fuel next t

def acceptedState (i : Inputs) (s : Machine) : Machine :=
  { s with rax := i.pointer, rcx := i.storedCount.val, rdx := endAddress i,
    carry := false,
    localWrites := (s.rsp + 24, endAddress i) :: (s.rsp + 16, i.pointer) :: s.localWrites }

theorem run_accepts (i : Inputs) (s : Machine) (g : Guards i)
    (noWrap : endAddress i < word64Modulus) :
    run i 32 0x468 s = some (0x4f0, acceptedState i s) := by
  have cap := Nat.not_lt.mpr g.withinCapacity
  have maxCount := Nat.not_lt.mpr g.withinMaximum
  have lenMod := Nat.mod_eq_of_lt (length_fits i g)
  have endMod := Nat.mod_eq_of_lt noWrap
  have noCarry := Nat.not_le.mpr noWrap
  simp only [byteLength, endAddress] at lenMod endMod noCarry
  simp [run, step, acceptedState, g.flagsNonzero, g.validBit, g.noFailureBits,
    g.countMatches, cap, maxCount, g.pointerNonzero, g.pointerAligned,
    byteLength, endAddress, lenMod, endMod, noCarry]

theorem run_rejects_zero_flags (i : Inputs) (s : Machine) (h : i.flags.val = 0) :
    run i 32 0x468 s = some (0xc47, s) := by
  simp [run, step, h]

theorem run_rejects_failure_flags (i : Inputs) (s : Machine)
    (nonzero : i.flags.val ≠ 0) (validBit : (i.flags.val &&& 1) ≠ 0)
    (bad : (i.flags.val &&& 62) ≠ 0) :
    run i 32 0x468 s = some (0xc47, s) := by
  simp [run, step, nonzero, validBit, bad]

theorem run_rejects_overflow (i : Inputs) (s : Machine) (g : Guards i)
    (overflow : word64Modulus ≤ endAddress i) :
    ∃ final, run i 32 0x468 s = some (0xc6a, final) := by
  have cap := Nat.not_lt.mpr g.withinCapacity
  have maxCount := Nat.not_lt.mpr g.withinMaximum
  have lenMod := Nat.mod_eq_of_lt (length_fits i g)
  simp only [byteLength] at lenMod
  simp only [endAddress, byteLength] at overflow
  simp [run, step, g.flagsNonzero, g.validBit, g.noFailureBits,
    g.countMatches, cap, maxCount, g.pointerNonzero, g.pointerAligned,
    lenMod, overflow]

def linkedRun (kernel : List Nat) (planner : Nat) (i : Inputs) (s : Machine) :
    Option (Nat × Machine) :=
  if (kernel.drop (start planner)).take 136 = image then run i 32 0x468 s else none

theorem linked_accepts {kernel : List Nat} {planner memoryMapReject overflowReject : Nat}
    (h : Linked kernel planner memoryMapReject overflowReject)
    (i : Inputs) (s : Machine) (g : Guards i) (noWrap : endAddress i < word64Modulus) :
    linkedRun kernel planner i s = some (0x4f0, acceptedState i s) ∧
    memoryMapReject = planner + 0xc47 ∧ overflowReject = planner + 0xc6a := by
  constructor
  · simp [linkedRun, h.bytes, run_accepts i s g noWrap]
  · have hm := h.branch1
    have ho := h.branch10
    unfold start at hm ho
    constructor <;> omega

theorem accepted_extent (i : Inputs) (s : Machine) :
    (s.rsp + 16, i.pointer) ∈ (acceptedState i s).localWrites ∧
    (s.rsp + 24, endAddress i) ∈ (acceptedState i s).localWrites := by
  simp [acceptedState]

end ProjectAssembly.BootPlannerDescriptorArray
