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

structure Linked (kernel : List Nat) (planner memoryReject overflowReject : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 136 = image
  branch1 : start planner + 11 + 2004 = memoryReject
  branch2 : start planner + 25 + 1990 = memoryReject
  branch3 : start planner + 39 + 1976 = memoryReject
  branch4 : start planner + 53 + 1962 = memoryReject
  branch5 : start planner + 63 + 1952 = memoryReject
  branch6 : start planner + 74 + 1941 = memoryReject
  branch7 : start planner + 87 + 1928 = memoryReject
  branch8 : start planner + 99 + 1916 = memoryReject
  branch9 : start planner + 113 + 1902 = memoryReject
  branch10 : start planner + 126 + 1924 = overflowReject

structure Inputs where
  raw : BootPlannerRawMap.Inputs
  flags : Fin (2^32)
  storedCount : Fin (2^32)
  capacity : Fin (2^32)
  pointer : Nat

def byteCount (i : Inputs) : Nat := i.storedCount.val * 32

def endAddress (i : Inputs) : Nat := i.pointer + byteCount i

structure Valid (i : Inputs) : Prop where
  flagsNonzero : i.flags.val ≠ 0
  validBit : i.flags.val &&& 1 ≠ 0
  noBadBits : i.flags.val &&& 62 = 0
  countMatches : i.storedCount.val = i.raw.descriptorCount.val
  withinCapacity : i.storedCount.val ≤ i.capacity.val
  withinMaximum : i.storedCount.val ≤ 512
  pointerNonzero : i.pointer ≠ 0
  aligned : i.pointer &&& 7 = 0
  endNoWrap : endAddress i < word64Modulus

theorem byteCountFits (i : Inputs) : byteCount i < word64Modulus := by
  have h := i.storedCount.isLt
  unfold byteCount word64Modulus
  omega

abbrev Machine := BootPlannerRawMap.Machine

/-- Snapshot loads are abstract memory reads at the certified offsets.
TEST/CMP and branches are grouped, as in M544. -/
def step (i : Inputs) (pc : Nat) (s : Machine) : Option (Nat × Machine) :=
  match pc with
  | 1128 => some (if i.flags.val = 0 then 0xc47 else 1139, s)
  | 1139 => some (if i.flags.val &&& 1 = 0 then 0xc47 else 1153, s)
  | 1153 => some (if i.flags.val &&& 62 ≠ 0 then 0xc47 else 1167, s)
  | 1167 => some (1171, { s with rax := i.storedCount.val })
  | 1171 => some (if s.rax ≠ i.raw.descriptorCount.val then 0xc47 else 1181, s)
  | 1181 => some (if s.rax > i.capacity.val then 0xc47 else 1191, s)
  | 1191 => some (if s.rax > 512 then 0xc47 else 1202, s)
  | 1202 => some (1206, { s with rax := i.pointer })
  | 1206 => some (if s.rax = 0 then 0xc47 else 1215, s)
  | 1215 => some (if s.rax &&& 7 ≠ 0 then 0xc47 else 1227, s)
  | 1227 => some (1231, { s with rcx := i.storedCount.val })
  | 1231 => some (if s.rcx > i.capacity.val then 0xc47 else 1241, s)
  | 1241 => some (1245, { s with rdx := (s.rcx * 32) % word64Modulus })
  | 1245 =>
    let total := s.rax + s.rdx
    some (1248, { s with
      rdx := total % word64Modulus
      carry := decide (word64Modulus ≤ total) })
  | 1248 => some (if s.carry then 0xc6a else 1254, s)
  | 1254 => some (1259, { s with localWrites := (s.rsp + 16, s.rax) :: s.localWrites })
  | 1259 => some (1264, { s with localWrites := (s.rsp + 24, s.rdx) :: s.localWrites })
  | _ => none

def run (i : Inputs) : Nat → Nat → Machine → Option (Nat × Machine)
  | 0, _, _ => none
  | fuel + 1, pc, s =>
    if pc = 1264 ∨ pc = 0xc47 ∨ pc = 0xc6a then some (pc, s)
    else match step i pc s with
      | none => none
      | some (next, t) => run i fuel next t

def acceptedState (i : Inputs) (s : Machine) : Machine :=
  { s with
    rax := i.pointer
    rcx := i.storedCount.val
    rdx := endAddress i
    carry := false
    localWrites := (s.rsp + 24, endAddress i) ::
      (s.rsp + 16, i.pointer) :: s.localWrites }

theorem run_accepts (i : Inputs) (s : Machine) (valid : Valid i) :
    run i 32 1128 s = some (1264, acceptedState i s) := by
  have hValidBit : i.flags.val % 2 ≠ 0 := by simpa using valid.validBit
  have hAligned : i.pointer % 8 = 0 := by simpa using valid.aligned
  have hCap := Nat.not_lt.mpr valid.withinCapacity
  have hMax := Nat.not_lt.mpr valid.withinMaximum
  have hMul : (i.storedCount.val * 32) % word64Modulus = i.storedCount.val * 32 :=
    Nat.mod_eq_of_lt (byteCountFits i)
  have hEnd : i.pointer + i.storedCount.val * 32 < word64Modulus := valid.endNoWrap
  have hAdd := Nat.mod_eq_of_lt hEnd
  have hCarry := Nat.not_le.mpr hEnd
  simp [run, step, acceptedState, endAddress, byteCount, valid.flagsNonzero,
    hValidBit, valid.noBadBits, ← valid.countMatches, hCap, hMax,
    valid.pointerNonzero, hAligned, hMul, hAdd, hCarry]

theorem run_rejects_zero_flags (i : Inputs) (s : Machine) (bad : i.flags.val = 0) :
    run i 32 1128 s = some (0xc47, s) := by
  simp [run, step, bad]

theorem run_rejects_count (i : Inputs) (s : Machine)
    (nonzero : i.flags.val ≠ 0) (validBit : i.flags.val &&& 1 ≠ 0)
    (noBadBits : i.flags.val &&& 62 = 0)
    (bad : i.storedCount.val ≠ i.raw.descriptorCount.val) :
    ∃ final, run i 32 1128 s = some (0xc47, final) := by
  have hValidBit : i.flags.val % 2 ≠ 0 := by simpa using validBit
  simp [run, step, nonzero, hValidBit, noBadBits, bad]

theorem run_rejects_overflow (i : Inputs) (s : Machine)
    (nonzero : i.flags.val ≠ 0) (validBit : i.flags.val &&& 1 ≠ 0)
    (noBadBits : i.flags.val &&& 62 = 0)
    (countMatches : i.storedCount.val = i.raw.descriptorCount.val)
    (capacity : i.storedCount.val ≤ i.capacity.val) (maximum : i.storedCount.val ≤ 512)
    (pointerNonzero : i.pointer ≠ 0) (aligned : i.pointer &&& 7 = 0)
    (overflow : word64Modulus ≤ endAddress i) :
    ∃ final, run i 32 1128 s = some (0xc6a, final) := by
  have hValidBit : i.flags.val % 2 ≠ 0 := by simpa using validBit
  have hAligned : i.pointer % 8 = 0 := by simpa using aligned
  have hCap := Nat.not_lt.mpr capacity
  have hMax := Nat.not_lt.mpr maximum
  have hMul : (i.storedCount.val * 32) % word64Modulus = i.storedCount.val * 32 :=
    Nat.mod_eq_of_lt (byteCountFits i)
  have hCarry : word64Modulus ≤ i.pointer + i.storedCount.val * 32 := overflow
  simp [run, step, nonzero, hValidBit, noBadBits, ← countMatches, hCap, hMax,
    pointerNonzero, hAligned, hMul, hCarry]

def linkedRun (kernel : List Nat) (planner : Nat) (i : Inputs) (s : Machine) :
    Option (Nat × Machine) :=
  if (kernel.drop (start planner)).take 136 = image then run i 32 1128 s else none

theorem linked_accepts {kernel : List Nat} {planner memoryReject overflowReject : Nat}
    (linked : Linked kernel planner memoryReject overflowReject) (i : Inputs)
    (s : Machine) (valid : Valid i) :
    linkedRun kernel planner i s = some (1264, acceptedState i s) ∧
    memoryReject = planner + 0xc47 ∧ overflowReject = planner + 0xc6a := by
  constructor
  · simp [linkedRun, linked.bytes, run_accepts i s valid]
  · have h1 := linked.branch1
    have h2 := linked.branch10
    unfold start at h1 h2
    exact ⟨by omega, by omega⟩

theorem acceptedLocals (i : Inputs) (s : Machine) :
    (s.rsp + 16, i.pointer) ∈ (acceptedState i s).localWrites ∧
    (s.rsp + 24, endAddress i) ∈ (acceptedState i s).localWrites := by
  simp [acceptedState]

end ProjectAssembly.BootPlannerDescriptorArray
