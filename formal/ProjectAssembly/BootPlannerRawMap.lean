import ProjectAssembly.BootPlannerPreflight
import ProjectAssembly.BootPlannerOverlapRest

namespace ProjectAssembly.BootPlannerRawMap

open ProjectAssembly.Ext4

/-- The exact linked boot-info and raw UEFI map validation slice, from
planner PC 0x2b0 through the first raw-map overlap CALL boundary. -/
def listing : List (List Nat) :=
  [[0x49, 0x8b, 0x04, 0x24],
   [0x48, 0xba, 0x50, 0x52, 0x4a, 0x2d, 0x41, 0x53, 0x4d, 0x31],
   [0x48, 0x39, 0xd0],
   [0x0f, 0x85, 0x6b, 0x09, 0x00, 0x00],
   [0x41, 0x83, 0x7c, 0x24, 0x08, 0x02],
   [0x0f, 0x85, 0x5f, 0x09, 0x00, 0x00],
   [0x41, 0x81, 0x7c, 0x24, 0x0c, 0xb0, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x50, 0x09, 0x00, 0x00],
   [0x41, 0x83, 0xbc, 0x24, 0x9c, 0x00, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x41, 0x09, 0x00, 0x00],
   [0x41, 0x83, 0x7c, 0x24, 0x30, 0x01],
   [0x0f, 0x85, 0x51, 0x09, 0x00, 0x00],
   [0x49, 0x8b, 0x44, 0x24, 0x28],
   [0x48, 0x83, 0xf8, 0x28],
   [0x0f, 0x82, 0x42, 0x09, 0x00, 0x00],
   [0x48, 0x3d, 0x00, 0x10, 0x00, 0x00],
   [0x0f, 0x87, 0x36, 0x09, 0x00, 0x00],
   [0x49, 0x8b, 0x74, 0x24, 0x18],
   [0x48, 0x85, 0xf6],
   [0x0f, 0x84, 0x28, 0x09, 0x00, 0x00],
   [0x49, 0x8b, 0x4c, 0x24, 0x20],
   [0x48, 0x85, 0xc9],
   [0x0f, 0x84, 0x1a, 0x09, 0x00, 0x00],
   [0x48, 0x81, 0xf9, 0x00, 0x00, 0x10, 0x00],
   [0x0f, 0x87, 0x0d, 0x09, 0x00, 0x00],
   [0x48, 0x89, 0xf2],
   [0x48, 0x01, 0xca],
   [0x0f, 0x82, 0x1d, 0x09, 0x00, 0x00],
   [0x48, 0x89, 0x74, 0x24, 0x28],
   [0x48, 0x89, 0x54, 0x24, 0x30],
   [0x48, 0x89, 0xc8],
   [0x31, 0xd2],
   [0x49, 0xf7, 0x74, 0x24, 0x28],
   [0x48, 0x85, 0xd2],
   [0x0f, 0x85, 0xe4, 0x08, 0x00, 0x00],
   [0x41, 0x3b, 0x45, 0x04],
   [0x0f, 0x85, 0xd3, 0x08, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerRawMap.hex") := by decide +kernel

theorem image_length : image.length = 196 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x2b0

/-- Every conditional branch in the certified slice resolves to its
specific linked rejection handler. PCs are relative to the planner. -/
structure Linked (kernel : List Nat)
    (planner inputReject descriptorReject overflowReject memoryMapReject : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 196 = image
  inputMagic : start planner + 23 + 0x96b = inputReject
  inputVersion : start planner + 35 + 0x95f = inputReject
  inputSize : start planner + 50 + 0x950 = inputReject
  inputReserved : start planner + 65 + 0x941 = inputReject
  descriptorVersion : start planner + 77 + 0x951 = descriptorReject
  descriptorSizeLow : start planner + 92 + 0x942 = descriptorReject
  descriptorSizeHigh : start planner + 104 + 0x936 = descriptorReject
  nullMapPointer : start planner + 118 + 0x928 = descriptorReject
  emptyMap : start planner + 132 + 0x91a = descriptorReject
  oversizedMap : start planner + 145 + 0x90d = descriptorReject
  mapEndCarry : start planner + 157 + 0x91d = overflowReject
  partialDescriptor : start planner + 186 + 0x8e4 = descriptorReject
  descriptorCountMismatch : start planner + 196 + 0x8d3 = memoryMapReject

structure BootInfo where
  magic : Nat
  version : Nat
  size : Nat
  reserved : Nat
  descriptorVersion : Nat
  descriptorSize : Nat
  memoryMapPointer : Nat
  memoryMapSize : Nat

structure Inputs where
  preflight : BootPlannerPreflight.Inputs
  bootInfo : BootInfo
  descriptorCount : Nat

def bootInfoMagic : Nat := 0x314d53412d4a5250

structure Machine where
  rax : Nat
  rdx : Nat
  rsi : Nat
  rcx : Nat
  r12 : Nat
  r13 : Nat
  rsp : Nat
  carry : Bool
  localWrites : List (Nat × Nat)
  deriving DecidableEq, Repr

/-- The planner frame and callee-saved context after M543's eight helper
calls. The calls' physical stack effects are an explicit premise here. -/
structure AfterM543 (i : Inputs) (s : Machine) : Prop where
  bootInfoPointer : s.r12 = i.preflight.entry.context.bootInfo
  memoryMapInfoPointer : s.r13 = i.preflight.entry.context.memoryMapInfo
  frame : s.rsp = (BootPlannerPreflight.readyState i.preflight).rsp
  planLocal : (s.rsp + 32, i.preflight.entry.context.planInfo) ∈ s.localWrites
  rangesBaseLocal : (s.rsp, i.preflight.rangesPointer) ∈ s.localWrites
  rangesEndLocal :
    (s.rsp + 8, i.preflight.rangesPointer +
      i.preflight.rangesCapacity * 24) ∈ s.localWrites

structure HeaderValid (i : Inputs) : Prop where
  magic : i.bootInfo.magic = bootInfoMagic
  version : i.bootInfo.version = 2
  size : i.bootInfo.size = 176
  reserved : i.bootInfo.reserved = 0
  descriptorVersion : i.bootInfo.descriptorVersion = 1
  descriptorSizeMin : 40 ≤ i.bootInfo.descriptorSize
  descriptorSizeMax : i.bootInfo.descriptorSize ≤ 4096

structure Valid (i : Inputs) : Prop where
  header : HeaderValid i
  mapPointerNonzero : i.bootInfo.memoryMapPointer ≠ 0
  mapSizeNonzero : i.bootInfo.memoryMapSize ≠ 0
  mapSizeBound : i.bootInfo.memoryMapSize ≤ 0x100000
  mapEndNoWrap :
    i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize < word64Modulus
  mapSizeDivisible :
    i.bootInfo.memoryMapSize % i.bootInfo.descriptorSize = 0
  descriptorCountMatches :
    i.bootInfo.memoryMapSize / i.bootInfo.descriptorSize = i.descriptorCount

/-- The 1 MiB map bound and minimum 40-byte descriptor size ensure the
quotient compared through EAX is representable in 32 bits. -/
theorem quotientFitsDword (i : Inputs) (valid : Valid i) :
    i.bootInfo.memoryMapSize / i.bootInfo.descriptorSize < 2^32 := by
  have hdiv :
      i.bootInfo.memoryMapSize / i.bootInfo.descriptorSize ≤
        i.bootInfo.memoryMapSize := Nat.div_le_self _ _
  have hBound := valid.mapSizeBound
  omega

/-- Model the checked input sequence. CMP/TEST and their conditional
branches share a PC boundary; register loads, the checked end addition,
stack stores, and DIV retain their linked instruction offsets. -/
def step (i : Inputs) (pc : Nat) (s : Machine) :
    Option (Nat × Machine) :=
  match pc with
  | 688 => some (692, { s with rax := i.bootInfo.magic })
  | 692 => some (702, { s with rdx := bootInfoMagic })
  | 702 => some (705, s)
  | 705 => some (if s.rax = s.rdx then 711 else 0xc32, s)
  | 711 => some (if i.bootInfo.version = 2 then 723 else 0xc32, s)
  | 723 => some (if i.bootInfo.size = 176 then 738 else 0xc32, s)
  | 738 => some (if i.bootInfo.reserved = 0 then 753 else 0xc32, s)
  | 753 => some (if i.bootInfo.descriptorVersion = 1 then 765 else 0xc4e, s)
  | 765 => some (770, { s with rax := i.bootInfo.descriptorSize })
  | 770 => some (if s.rax < 40 then 0xc4e else 780, s)
  | 780 => some (if s.rax > 4096 then 0xc4e else 792, s)
  | 792 => some (797, { s with rsi := i.bootInfo.memoryMapPointer })
  | 797 => some (if s.rsi = 0 then 0xc4e else 806, s)
  | 806 => some (811, { s with rcx := i.bootInfo.memoryMapSize })
  | 811 => some (if s.rcx = 0 then 0xc4e else 820, s)
  | 820 => some (if s.rcx > 0x100000 then 0xc4e else 833, s)
  | 833 => some (836, { s with rdx := s.rsi })
  | 836 =>
      let total := s.rdx + s.rcx
      some (839, { s with
        rdx := total % word64Modulus
        carry := decide (word64Modulus ≤ total) })
  | 839 => some (if s.carry then 0xc6a else 845, s)
  | 845 => some (850, { s with
      localWrites := (s.rsp + 40, s.rsi) :: s.localWrites })
  | 850 => some (855, { s with
      localWrites := (s.rsp + 48, s.rdx) :: s.localWrites })
  | 855 => some (858, { s with rax := s.rcx })
  | 858 => some (860, { s with rdx := 0 })
  | 860 =>
      if i.bootInfo.descriptorSize = 0 then none
      else some (865, { s with
        rax := s.rcx / i.bootInfo.descriptorSize
        rdx := s.rcx % i.bootInfo.descriptorSize })
  | 865 => some (if s.rdx = 0 then 874 else 0xc4e, s)
  | 874 => some (if s.rax % (2^32) = i.descriptorCount then 884 else 0xc47, s)
  | _ => none

/-- Return at the certified end or one of the four linked rejection
handlers. -/
def run (i : Inputs) : Nat → Nat → Machine → Option (Nat × Machine)
  | 0, _, _ => none
  | fuel + 1, pc, s =>
      if pc = 884 ∨ pc = 0xc32 ∨ pc = 0xc4e ∨
          pc = 0xc6a ∨ pc = 0xc47 then some (pc, s)
      else
        match step i pc s with
        | none => none
        | some (next, t) => run i fuel next t

def acceptedState (i : Inputs) (s : Machine) : Machine :=
  { s with
    rax := i.bootInfo.memoryMapSize / i.bootInfo.descriptorSize
    rdx := 0
    rsi := i.bootInfo.memoryMapPointer
    rcx := i.bootInfo.memoryMapSize
    carry := false
    localWrites :=
      (s.rsp + 48, i.bootInfo.memoryMapPointer +
        i.bootInfo.memoryMapSize) ::
      (s.rsp + 40, i.bootInfo.memoryMapPointer) :: s.localWrites }

theorem run_accepts (i : Inputs) (s : Machine) (valid : Valid i) :
    run i 48 688 s = some (884, acceptedState i s) := by
  have hDescMin := valid.header.descriptorSizeMin
  have hDescMax := valid.header.descriptorSizeMax
  have hDescNonzero : i.bootInfo.descriptorSize ≠ 0 := by omega
  have hDescLow : ¬ i.bootInfo.descriptorSize < 40 := by omega
  have hDescHigh : ¬ i.bootInfo.descriptorSize > 4096 := by omega
  have hMapSizeBound := valid.mapSizeBound
  have hMapSizeLow : ¬ 0x100000 < i.bootInfo.memoryMapSize := by omega
  have hEndMod :
      (i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize) %
        word64Modulus =
      i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize :=
    Nat.mod_eq_of_lt valid.mapEndNoWrap
  have hNoCarry : ¬ word64Modulus ≤
      i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize :=
    Nat.not_le.mpr valid.mapEndNoWrap
  have hNoCarryDecide :
      decide (word64Modulus ≤
        i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize) = false := by
    simp [hNoCarry]
  have hQuotientFits := quotientFitsDword i valid
  have hQuotientMod :
      (i.bootInfo.memoryMapSize / i.bootInfo.descriptorSize) % (2^32) =
        i.bootInfo.memoryMapSize / i.bootInfo.descriptorSize :=
    Nat.mod_eq_of_lt hQuotientFits
  simp [run, step, acceptedState, valid.header.magic,
    valid.header.version, valid.header.size, valid.header.reserved,
    valid.header.descriptorVersion, valid.header.descriptorSizeMin,
    valid.header.descriptorSizeMax, valid.mapPointerNonzero,
    valid.mapSizeNonzero, hMapSizeLow, valid.mapSizeDivisible,
    valid.descriptorCountMatches, hDescNonzero, hDescLow, hDescHigh,
    hEndMod, hNoCarryDecide, hQuotientMod]

theorem run_rejects_bad_magic (i : Inputs) (s : Machine)
    (badMagic : i.bootInfo.magic ≠ bootInfoMagic) :
    ∃ final, run i 48 688 s = some (0xc32, final) := by
  simp [run, step, badMagic]

theorem run_rejects_bad_descriptor_version (i : Inputs) (s : Machine)
    (magic : i.bootInfo.magic = bootInfoMagic)
    (version : i.bootInfo.version = 2)
    (size : i.bootInfo.size = 176)
    (reserved : i.bootInfo.reserved = 0)
    (badVersion : i.bootInfo.descriptorVersion ≠ 1) :
    ∃ final, run i 48 688 s = some (0xc4e, final) := by
  simp [run, step, magic, version, size, reserved, badVersion]

theorem run_rejects_map_end_overflow (i : Inputs) (s : Machine)
    (header : HeaderValid i)
    (pointerNonzero : i.bootInfo.memoryMapPointer ≠ 0)
    (sizeNonzero : i.bootInfo.memoryMapSize ≠ 0)
    (sizeBound : i.bootInfo.memoryMapSize ≤ 0x100000)
    (overflow : word64Modulus ≤
      i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize) :
    ∃ final, run i 48 688 s = some (0xc6a, final) := by
  have hDescMin := header.descriptorSizeMin
  have hDescMax := header.descriptorSizeMax
  have hDescLow : ¬ i.bootInfo.descriptorSize < 40 := by omega
  have hDescHigh : ¬ i.bootInfo.descriptorSize > 4096 := by omega
  have hMapSizeLow : ¬ 0x100000 < i.bootInfo.memoryMapSize := by omega
  simp [run, step, header.magic, header.version, header.size,
    header.reserved, header.descriptorVersion, pointerNonzero,
    sizeNonzero, hMapSizeLow, hDescLow, hDescHigh, overflow]

theorem run_rejects_partial_descriptor (i : Inputs) (s : Machine)
    (header : HeaderValid i)
    (pointerNonzero : i.bootInfo.memoryMapPointer ≠ 0)
    (sizeNonzero : i.bootInfo.memoryMapSize ≠ 0)
    (sizeBound : i.bootInfo.memoryMapSize ≤ 0x100000)
    (endNoWrap : i.bootInfo.memoryMapPointer +
      i.bootInfo.memoryMapSize < word64Modulus)
    (remainderNonzero : i.bootInfo.memoryMapSize %
      i.bootInfo.descriptorSize ≠ 0) :
    ∃ final, run i 48 688 s = some (0xc4e, final) := by
  have hNoCarry : ¬ word64Modulus ≤
      i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize :=
    Nat.not_le.mpr endNoWrap
  have hNoCarryDecide :
      decide (word64Modulus ≤
        i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize) = false := by
    simp [hNoCarry]
  have hDescMin := header.descriptorSizeMin
  have hDescMax := header.descriptorSizeMax
  have hDescNonzero : i.bootInfo.descriptorSize ≠ 0 := by omega
  have hDescLow : ¬ i.bootInfo.descriptorSize < 40 := by omega
  have hDescHigh : ¬ i.bootInfo.descriptorSize > 4096 := by omega
  have hMapSizeLow : ¬ 0x100000 < i.bootInfo.memoryMapSize := by omega
  simp [run, step, header.magic, header.version, header.size,
    header.reserved, header.descriptorVersion, pointerNonzero,
    sizeNonzero, hMapSizeLow, hNoCarryDecide, hDescNonzero,
    hDescLow, hDescHigh, remainderNonzero]

theorem run_rejects_descriptor_count_mismatch (i : Inputs) (s : Machine)
    (header : HeaderValid i)
    (pointerNonzero : i.bootInfo.memoryMapPointer ≠ 0)
    (sizeNonzero : i.bootInfo.memoryMapSize ≠ 0)
    (sizeBound : i.bootInfo.memoryMapSize ≤ 0x100000)
    (endNoWrap : i.bootInfo.memoryMapPointer +
      i.bootInfo.memoryMapSize < word64Modulus)
    (divisible : i.bootInfo.memoryMapSize %
      i.bootInfo.descriptorSize = 0)
    (countMismatch : i.bootInfo.memoryMapSize /
      i.bootInfo.descriptorSize ≠ i.descriptorCount) :
    ∃ final, run i 48 688 s = some (0xc47, final) := by
  have hNoCarry : ¬ word64Modulus ≤
      i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize :=
    Nat.not_le.mpr endNoWrap
  have hNoCarryDecide :
      decide (word64Modulus ≤
        i.bootInfo.memoryMapPointer + i.bootInfo.memoryMapSize) = false := by
    simp [hNoCarry]
  have hDescMin := header.descriptorSizeMin
  have hDescMax := header.descriptorSizeMax
  have hDescNonzero : i.bootInfo.descriptorSize ≠ 0 := by omega
  have hDescLow : ¬ i.bootInfo.descriptorSize < 40 := by omega
  have hDescHigh : ¬ i.bootInfo.descriptorSize > 4096 := by omega
  have hMapSizeLow : ¬ 0x100000 < i.bootInfo.memoryMapSize := by omega
  have hQuotientFits : i.bootInfo.memoryMapSize /
      i.bootInfo.descriptorSize < 2^32 := by
    have hdiv :
        i.bootInfo.memoryMapSize / i.bootInfo.descriptorSize ≤
          i.bootInfo.memoryMapSize := Nat.div_le_self _ _
    have hBound := sizeBound
    omega
  have hQuotientMod :
      (i.bootInfo.memoryMapSize / i.bootInfo.descriptorSize) % (2^32) =
        i.bootInfo.memoryMapSize / i.bootInfo.descriptorSize :=
    Nat.mod_eq_of_lt hQuotientFits
  simp [run, step, header.magic, header.version, header.size,
    header.reserved, header.descriptorVersion, pointerNonzero,
    sizeNonzero, hMapSizeLow, hNoCarryDecide, hDescNonzero,
    hDescLow, hDescHigh, divisible,
    hQuotientMod, countMismatch]

/-- A successful preceding M542 preflight reaches the exact state from
which the eight M543 overlap calls are modeled. -/
theorem preflight_accepts (i : Inputs)
    (valid : BootPlannerPreflight.PointerValid i.preflight)
    (capacityMinimum : 520 ≤ i.preflight.rangesCapacity)
    (rangesEndNoWrap :
      i.preflight.rangesPointer +
        i.preflight.rangesCapacity * 24 < word64Modulus) :
    BootPlannerPreflight.run i.preflight 48 120
      (BootPlannerPreflight.initial i.preflight) =
      some (324, BootPlannerPreflight.readyState i.preflight) :=
  BootPlannerPreflight.run_accepts i.preflight valid capacityMinimum
    rangesEndNoWrap

def linkedRun (kernel : List Nat) (planner : Nat)
    (i : Inputs) (s : Machine) : Option (Nat × Machine) :=
  if (kernel.drop (start planner)).take 196 = image then
    run i 48 688 s
  else none

theorem linkedTargets {kernel : List Nat} {planner inputReject
    descriptorReject overflowReject memoryMapReject : Nat}
    (linked : Linked kernel planner inputReject descriptorReject
      overflowReject memoryMapReject) :
    inputReject = planner + 0xc32 ∧
    descriptorReject = planner + 0xc4e ∧
    overflowReject = planner + 0xc6a ∧
    memoryMapReject = planner + 0xc47 := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · have h := linked.inputMagic
    unfold start at h
    omega
  · have h := linked.descriptorVersion
    unfold start at h
    omega
  · have h := linked.mapEndCarry
    unfold start at h
    omega
  · have h := linked.descriptorCountMismatch
    unfold start at h
    omega

theorem linkedAccepts {kernel : List Nat} {planner inputReject
    descriptorReject overflowReject memoryMapReject : Nat}
    (linked : Linked kernel planner inputReject descriptorReject
      overflowReject memoryMapReject)
    (i : Inputs) (s : Machine) (after : AfterM543 i s)
    (valid : Valid i) :
    linkedRun kernel planner i s = some (884, acceptedState i s) ∧
    inputReject = planner + 0xc32 ∧
    descriptorReject = planner + 0xc4e ∧
    overflowReject = planner + 0xc6a ∧
    memoryMapReject = planner + 0xc47 ∧
    AfterM543 i s := by
  have hrun := run_accepts i s valid
  have targets := linkedTargets linked
  refine ⟨?_, targets.1, targets.2.1, targets.2.2.1,
    targets.2.2.2, after⟩
  simp [linkedRun, linked.bytes, hrun]

end ProjectAssembly.BootPlannerRawMap
