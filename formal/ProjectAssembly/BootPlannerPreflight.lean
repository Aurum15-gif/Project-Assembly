import ProjectAssembly.BootPlannerEntry
import ProjectAssembly.BootOverlapCalls

namespace ProjectAssembly.BootPlannerPreflight

open ProjectAssembly.Ext4
open ProjectAssembly.BootAllocation
open ProjectAssembly.BootOverlapCalls

abbrev Machine := BootPlannerEntry.Machine

/-- The linked preflight between the initial context/frame slice and the
first overlap-call setup: source-pointer validation, range-array capacity,
and checked exclusive-end calculation. -/
def listing : List (List Nat) :=
  [[0x4d, 0x85, 0xe4],
   [0x0f, 0x84, 0xb8, 0x0b, 0x00, 0x00],
   [0x4d, 0x85, 0xed],
   [0x0f, 0x84, 0xaf, 0x0b, 0x00, 0x00],
   [0x4d, 0x85, 0xf6],
   [0x0f, 0x84, 0xa6, 0x0b, 0x00, 0x00],
   [0x4d, 0x85, 0xff],
   [0x0f, 0x84, 0x9d, 0x0b, 0x00, 0x00],
   [0x49, 0xf7, 0xc4, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x90, 0x0b, 0x00, 0x00],
   [0x49, 0xf7, 0xc5, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x83, 0x0b, 0x00, 0x00],
   [0x49, 0xf7, 0xc6, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x76, 0x0b, 0x00, 0x00],
   [0x49, 0xf7, 0xc7, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x69, 0x0b, 0x00, 0x00],
   [0x4c, 0x89, 0xe0],
   [0x48, 0x05, 0xb0, 0x00, 0x00, 0x00],
   [0x0f, 0x82, 0x5a, 0x0b, 0x00, 0x00],
   [0x4c, 0x89, 0xe8],
   [0x48, 0x83, 0xc0, 0x68],
   [0x0f, 0x82, 0x4d, 0x0b, 0x00, 0x00],
   [0x4c, 0x89, 0xf0],
   [0x48, 0x05, 0x98, 0x00, 0x00, 0x00],
   [0x0f, 0x82, 0x3e, 0x0b, 0x00, 0x00],
   [0x4c, 0x89, 0xf8],
   [0x48, 0x83, 0xc0, 0x40],
   [0x0f, 0x82, 0x31, 0x0b, 0x00, 0x00],
   [0x48, 0x8b, 0x43, 0x60],
   [0x48, 0x85, 0xc0],
   [0x0f, 0x84, 0x24, 0x0b, 0x00, 0x00],
   [0x48, 0xa9, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x18, 0x0b, 0x00, 0x00],
   [0x81, 0x7b, 0x68, 0x08, 0x02, 0x00, 0x00],
   [0x0f, 0x82, 0x12, 0x0b, 0x00, 0x00],
   [0x8b, 0x53, 0x68],
   [0x48, 0x6b, 0xd2, 0x18],
   [0x0f, 0x80, 0x2f, 0x0b, 0x00, 0x00],
   [0x48, 0x01, 0xc2],
   [0x0f, 0x82, 0x26, 0x0b, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerPreflight.hex") := by decide +kernel

theorem image_length : image.length = 204 := by decide +kernel

/-- Every conditional branch is bound to the local rejection label in the
linked map. PCs are relative to boot_map_plan_build. -/
structure Linked (kernel : List Nat)
    (planner contextReject capacityReject overflowReject : Nat) : Prop where
  bytes : (kernel.drop (planner + 0x78)).take 204 = image
  nullBoot : planner + 129 + 0xbb8 = contextReject
  nullMemoryMap : planner + 138 + 0xbaf = contextReject
  nullCache : planner + 147 + 0xba6 = contextReject
  nullPaging : planner + 156 + 0xb9d = contextReject
  alignBoot : planner + 169 + 0xb90 = contextReject
  alignMemoryMap : planner + 182 + 0xb83 = contextReject
  alignCache : planner + 195 + 0xb76 = contextReject
  alignPaging : planner + 208 + 0xb69 = contextReject
  bootEnd : planner + 223 + 0xb5a = contextReject
  memoryMapEnd : planner + 236 + 0xb4d = contextReject
  cacheEnd : planner + 251 + 0xb3e = contextReject
  pagingEnd : planner + 264 + 0xb31 = contextReject
  nullRanges : planner + 277 + 0xb24 = contextReject
  alignRanges : planner + 289 + 0xb18 = contextReject
  capacityLow : planner + 302 + 0xb12 = capacityReject
  multiplyOverflow : planner + 315 + 0xb2f = overflowReject
  rangesEndOverflow : planner + 324 + 0xb26 = overflowReject

structure Inputs where
  entry : BootPlannerEntry.Inputs
  rangesPointer : Nat
  rangesCapacity : Nat

def initial (i : Inputs) : Machine :=
  BootPlannerEntry.acceptedState i.entry

def signed64Limit : Nat := 2^63

/-- The model retains M541's machine state. TEST/CMP and their conditional
branches are combined at the branch boundary; register loads, checked
arithmetic, capacity multiplication and final endpoint calculation retain
their instruction offsets. -/
def step (i : Inputs) (pc : Nat) (s : Machine) : Option (Nat × Machine) :=
  match pc with
  | 120 => some (123, s)
  | 123 => some (if s.r12 = 0 then 0xc39 else 129, s)
  | 129 => some (132, s)
  | 132 => some (if s.r13 = 0 then 0xc39 else 138, s)
  | 138 => some (141, s)
  | 141 => some (if s.r14 = 0 then 0xc39 else 147, s)
  | 147 => some (150, s)
  | 150 => some (if s.r15 = 0 then 0xc39 else 156, s)
  | 156 => some (163, s)
  | 163 => some (if s.r12 % 8 = 0 then 169 else 0xc39, s)
  | 169 => some (176, s)
  | 176 => some (if s.r13 % 8 = 0 then 182 else 0xc39, s)
  | 182 => some (189, s)
  | 189 => some (if s.r14 % 8 = 0 then 195 else 0xc39, s)
  | 195 => some (202, s)
  | 202 => some (if s.r15 % 8 = 0 then 208 else 0xc39, s)
  | 208 => some (211, { s with rax := s.r12 })
  | 211 =>
      let total := s.rax + 176
      some (217, { s with
        rax := total % word64Modulus
        carry := decide (word64Modulus ≤ total) })
  | 217 => some (if s.carry then 0xc39 else 223, s)
  | 223 => some (226, { s with rax := s.r13 })
  | 226 =>
      let total := s.rax + 104
      some (230, { s with
        rax := total % word64Modulus
        carry := decide (word64Modulus ≤ total) })
  | 230 => some (if s.carry then 0xc39 else 236, s)
  | 236 => some (239, { s with rax := s.r14 })
  | 239 =>
      let total := s.rax + 152
      some (245, { s with
        rax := total % word64Modulus
        carry := decide (word64Modulus ≤ total) })
  | 245 => some (if s.carry then 0xc39 else 251, s)
  | 251 => some (254, { s with rax := s.r15 })
  | 254 =>
      let total := s.rax + 64
      some (258, { s with
        rax := total % word64Modulus
        carry := decide (word64Modulus ≤ total) })
  | 258 => some (if s.carry then 0xc39 else 264, s)
  | 264 => some (268, { s with rax := i.rangesPointer })
  | 268 => some (271, s)
  | 271 => some (if s.rax = 0 then 0xc39 else 277, s)
  | 277 => some (283, s)
  | 283 => some (if s.rax % 8 = 0 then 289 else 0xc39, s)
  | 289 => some (296, s)
  | 296 => some (if i.rangesCapacity < 520 then 0xc40 else 302, s)
  | 302 => some (305, { s with rdx := i.rangesCapacity })
  | 305 =>
      let product := s.rdx * 24
      some (309, { s with
        rdx := product % word64Modulus
        carry := decide (signed64Limit ≤ product) })
  | 309 => some (if s.carry then 0xc6a else 315, s)
  | 315 =>
      let total := s.rax + s.rdx
      some (318, { s with
        rdx := total % word64Modulus
        carry := decide (word64Modulus ≤ total) })
  | 318 => some (if s.carry then 0xc6a else 324, s)
  | _ => none

def run (i : Inputs) : Nat → Nat → Machine → Option (Nat × Machine)
  | 0, _, _ => none
  | fuel + 1, pc, s =>
      if pc = 324 ∨ pc = 0xc39 ∨ pc = 0xc40 ∨ pc = 0xc6a then some (pc, s)
      else
        match step i pc s with
        | none => none
        | some (next, t) => run i fuel next t

def readyState (i : Inputs) : Machine :=
  { (initial i) with
    rax := i.rangesPointer
    rdx := i.rangesPointer + i.rangesCapacity * 24
    carry := false }

structure EntryValid (e : BootPlannerEntry.Inputs) : Prop where
  contextNonzero : e.contextPtr ≠ 0
  contextAligned : e.contextPtr % 8 = 0
  contextValid : e.context.flags = 1
  reservedZero : e.context.reserved = 0
  planNonzero : e.context.planInfo ≠ 0
  planAligned : e.context.planInfo % 8 = 0
  planNoWrap : e.context.planInfo + 88 < word64Modulus
  stackRoom : 104 ≤ e.entryRsp

structure PointerValid (i : Inputs) : Prop where
  bootNonzero : i.entry.context.bootInfo ≠ 0
  bootAligned : i.entry.context.bootInfo % 8 = 0
  bootNoWrap : i.entry.context.bootInfo + 176 < word64Modulus
  memoryMapNonzero : i.entry.context.memoryMapInfo ≠ 0
  memoryMapAligned : i.entry.context.memoryMapInfo % 8 = 0
  memoryMapNoWrap : i.entry.context.memoryMapInfo + 104 < word64Modulus
  cacheNonzero : i.entry.context.cachePolicyInfo ≠ 0
  cacheAligned : i.entry.context.cachePolicyInfo % 8 = 0
  cacheNoWrap : i.entry.context.cachePolicyInfo + 152 < word64Modulus
  pagingNonzero : i.entry.context.targetPagingInfo ≠ 0
  pagingAligned : i.entry.context.targetPagingInfo % 8 = 0
  pagingNoWrap : i.entry.context.targetPagingInfo + 64 < word64Modulus
  rangesNonzero : i.rangesPointer ≠ 0
  rangesAligned : i.rangesPointer % 8 = 0
  capacityFitsDword : i.rangesCapacity < 2^32

theorem capacityProductFitsSigned64 (capacity : Nat)
    (capacityFitsDword : capacity < 2^32) :
    capacity * 24 < signed64Limit ∧ capacity * 24 < word64Modulus := by
  constructor
  · unfold signed64Limit
    omega
  · unfold ProjectAssembly.Ext4.word64Modulus
    omega

theorem run_accepts (i : Inputs) (valid : PointerValid i)
    (capacityMinimum : 520 ≤ i.rangesCapacity)
    (rangesEndNoWrap : i.rangesPointer + i.rangesCapacity * 24 < word64Modulus) :
    run i 48 120 (initial i) = some (324, readyState i) := by
  have bootMod : (i.entry.context.bootInfo + 176) % word64Modulus =
      i.entry.context.bootInfo + 176 := Nat.mod_eq_of_lt valid.bootNoWrap
  have memoryMapMod : (i.entry.context.memoryMapInfo + 104) % word64Modulus =
      i.entry.context.memoryMapInfo + 104 := Nat.mod_eq_of_lt valid.memoryMapNoWrap
  have cacheMod : (i.entry.context.cachePolicyInfo + 152) % word64Modulus =
      i.entry.context.cachePolicyInfo + 152 := Nat.mod_eq_of_lt valid.cacheNoWrap
  have pagingMod : (i.entry.context.targetPagingInfo + 64) % word64Modulus =
      i.entry.context.targetPagingInfo + 64 := Nat.mod_eq_of_lt valid.pagingNoWrap
  have productBounds := capacityProductFitsSigned64 i.rangesCapacity valid.capacityFitsDword
  have productMod : (i.rangesCapacity * 24) % word64Modulus =
      i.rangesCapacity * 24 := Nat.mod_eq_of_lt productBounds.2
  have rangeEndMod : (i.rangesPointer + i.rangesCapacity * 24) % word64Modulus =
      i.rangesPointer + i.rangesCapacity * 24 := Nat.mod_eq_of_lt rangesEndNoWrap
  have noBootCarry : ¬ word64Modulus ≤ i.entry.context.bootInfo + 176 :=
    Nat.not_le.mpr valid.bootNoWrap
  have noMemoryMapCarry : ¬ word64Modulus ≤ i.entry.context.memoryMapInfo + 104 :=
    Nat.not_le.mpr valid.memoryMapNoWrap
  have noCacheCarry : ¬ word64Modulus ≤ i.entry.context.cachePolicyInfo + 152 :=
    Nat.not_le.mpr valid.cacheNoWrap
  have noPagingCarry : ¬ word64Modulus ≤ i.entry.context.targetPagingInfo + 64 :=
    Nat.not_le.mpr valid.pagingNoWrap
  have noProductOverflow : ¬ signed64Limit ≤ i.rangesCapacity * 24 :=
    Nat.not_le.mpr productBounds.1
  have noRangeEndCarry : ¬ word64Modulus ≤ i.rangesPointer + i.rangesCapacity * 24 :=
    Nat.not_le.mpr rangesEndNoWrap
  have noBootCarryDecide : decide (word64Modulus ≤ i.entry.context.bootInfo + 176) = false := by
    simp [noBootCarry]
  have noMemoryMapCarryDecide : decide (word64Modulus ≤ i.entry.context.memoryMapInfo + 104) = false := by
    simp [noMemoryMapCarry]
  have noCacheCarryDecide : decide (word64Modulus ≤ i.entry.context.cachePolicyInfo + 152) = false := by
    simp [noCacheCarry]
  have noPagingCarryDecide : decide (word64Modulus ≤ i.entry.context.targetPagingInfo + 64) = false := by
    simp [noPagingCarry]
  have noProductOverflowDecide : decide (signed64Limit ≤ i.rangesCapacity * 24) = false := by
    simp [noProductOverflow]
  have noRangeEndCarryDecide : decide (word64Modulus ≤ i.rangesPointer + i.rangesCapacity * 24) = false := by
    simp [noRangeEndCarry]
  have capacityNotLow : ¬ i.rangesCapacity < 520 := Nat.not_lt.mpr capacityMinimum
  simp [run, step, initial, BootPlannerEntry.acceptedState, readyState, valid.bootNonzero, valid.bootAligned,
    valid.memoryMapNonzero, valid.memoryMapAligned, valid.cacheNonzero,
    valid.cacheAligned, valid.pagingNonzero, valid.pagingAligned,
    valid.rangesNonzero, valid.rangesAligned, capacityNotLow,
    bootMod, memoryMapMod, cacheMod, pagingMod, productMod, rangeEndMod,
    noBootCarryDecide, noMemoryMapCarryDecide, noCacheCarryDecide,
    noPagingCarryDecide, noProductOverflowDecide, noRangeEndCarryDecide]

theorem run_rejects_null_boot_info (i : Inputs)
    (bootInfoNull : i.entry.context.bootInfo = 0) :
    run i 3 120 (initial i) = some (0xc39, initial i) := by
  simp [run, step, initial, BootPlannerEntry.acceptedState, bootInfoNull]

theorem run_rejects_capacity (i : Inputs) (valid : PointerValid i)
    (capacityTooSmall : i.rangesCapacity < 520) :
    ∃ s, run i 48 120 (initial i) = some (0xc40, s) := by
  have noBootCarry : ¬ word64Modulus ≤ i.entry.context.bootInfo + 176 :=
    Nat.not_le.mpr valid.bootNoWrap
  have noMemoryMapCarry : ¬ word64Modulus ≤ i.entry.context.memoryMapInfo + 104 :=
    Nat.not_le.mpr valid.memoryMapNoWrap
  have noCacheCarry : ¬ word64Modulus ≤ i.entry.context.cachePolicyInfo + 152 :=
    Nat.not_le.mpr valid.cacheNoWrap
  have noPagingCarry : ¬ word64Modulus ≤ i.entry.context.targetPagingInfo + 64 :=
    Nat.not_le.mpr valid.pagingNoWrap
  have noBootCarryDecide : decide (word64Modulus ≤ i.entry.context.bootInfo + 176) = false := by
    simp [noBootCarry]
  have noMemoryMapCarryDecide : decide (word64Modulus ≤ i.entry.context.memoryMapInfo + 104) = false := by
    simp [noMemoryMapCarry]
  have noCacheCarryDecide : decide (word64Modulus ≤ i.entry.context.cachePolicyInfo + 152) = false := by
    simp [noCacheCarry]
  have noPagingCarryDecide : decide (word64Modulus ≤ i.entry.context.targetPagingInfo + 64) = false := by
    simp [noPagingCarry]
  simp [run, step, initial, BootPlannerEntry.acceptedState,
    valid.bootNonzero, valid.bootAligned, valid.memoryMapNonzero,
    valid.memoryMapAligned, valid.cacheNonzero, valid.cacheAligned,
    valid.pagingNonzero, valid.pagingAligned, valid.rangesNonzero,
    valid.rangesAligned, capacityTooSmall, noBootCarryDecide,
    noMemoryMapCarryDecide, noCacheCarryDecide, noPagingCarryDecide]

theorem run_rejects_ranges_end_overflow (i : Inputs) (valid : PointerValid i)
    (capacityMinimum : 520 ≤ i.rangesCapacity)
    (rangesEndOverflow : word64Modulus ≤ i.rangesPointer + i.rangesCapacity * 24) :
    ∃ s, run i 48 120 (initial i) = some (0xc6a, s) := by
  have productBounds := capacityProductFitsSigned64 i.rangesCapacity valid.capacityFitsDword
  have productMod : (i.rangesCapacity * 24) % word64Modulus =
      i.rangesCapacity * 24 := Nat.mod_eq_of_lt productBounds.2
  have noProductOverflow : ¬ signed64Limit ≤ i.rangesCapacity * 24 :=
    Nat.not_le.mpr productBounds.1
  have noProductOverflowDecide :
      decide (signed64Limit ≤ i.rangesCapacity * 24) = false := by
    simp [noProductOverflow]
  have noBootCarry : ¬ word64Modulus ≤ i.entry.context.bootInfo + 176 :=
    Nat.not_le.mpr valid.bootNoWrap
  have noMemoryMapCarry : ¬ word64Modulus ≤ i.entry.context.memoryMapInfo + 104 :=
    Nat.not_le.mpr valid.memoryMapNoWrap
  have noCacheCarry : ¬ word64Modulus ≤ i.entry.context.cachePolicyInfo + 152 :=
    Nat.not_le.mpr valid.cacheNoWrap
  have noPagingCarry : ¬ word64Modulus ≤ i.entry.context.targetPagingInfo + 64 :=
    Nat.not_le.mpr valid.pagingNoWrap
  have noBootCarryDecide : decide (word64Modulus ≤ i.entry.context.bootInfo + 176) = false := by
    simp [noBootCarry]
  have noMemoryMapCarryDecide : decide (word64Modulus ≤ i.entry.context.memoryMapInfo + 104) = false := by
    simp [noMemoryMapCarry]
  have noCacheCarryDecide : decide (word64Modulus ≤ i.entry.context.cachePolicyInfo + 152) = false := by
    simp [noCacheCarry]
  have noPagingCarryDecide : decide (word64Modulus ≤ i.entry.context.targetPagingInfo + 64) = false := by
    simp [noPagingCarry]
  have capacityNotLow : ¬ i.rangesCapacity < 520 := Nat.not_lt.mpr capacityMinimum
  simp [run, step, initial, BootPlannerEntry.acceptedState,
    valid.bootNonzero, valid.bootAligned, valid.memoryMapNonzero,
    valid.memoryMapAligned, valid.cacheNonzero, valid.cacheAligned,
    valid.pagingNonzero, valid.pagingAligned, valid.rangesNonzero,
    valid.rangesAligned, capacityNotLow, productMod,
    noProductOverflowDecide, noBootCarryDecide,
    noMemoryMapCarryDecide, noCacheCarryDecide,
    noPagingCarryDecide, rangesEndOverflow]

def linkedRun (kernel : List Nat) (planner : Nat) (i : Inputs) :
    Option (Nat × Machine) :=
  if (kernel.drop (planner + 0x78)).take 204 = image then
    run i 48 120 (initial i)
  else none

theorem linkedRejectionTargets {kernel : List Nat}
    {planner contextReject capacityReject overflowReject : Nat}
    (linked : Linked kernel planner contextReject capacityReject overflowReject) :
    planner + 0xc39 = contextReject ∧
    planner + 0xc40 = capacityReject ∧
    planner + 0xc6a = overflowReject := by
  have hContext := linked.nullBoot
  have hCapacity := linked.capacityLow
  have hOverflow := linked.multiplyOverflow
  constructor
  · omega
  constructor <;> omega

theorem linkedAccepts {kernel : List Nat}
    {planner contextReject earlyReject capacityReject overflowReject : Nat}
    (entryLinked : BootPlannerEntry.Linked kernel planner contextReject earlyReject)
    (linked : Linked kernel planner contextReject capacityReject overflowReject)
    (i : Inputs) (entryValid : EntryValid i.entry) (valid : PointerValid i)
    (capacityMinimum : 520 ≤ i.rangesCapacity)
    (rangesEndNoWrap : i.rangesPointer + i.rangesCapacity * 24 < word64Modulus) :
    BootPlannerEntry.linkedRun kernel planner i.entry =
      some (120, BootPlannerEntry.acceptedState i.entry) ∧
    planner + 0xc94 = earlyReject ∧
    linkedRun kernel planner i = some (324, readyState i) ∧
    planner + 0xc39 = contextReject ∧
    planner + 0xc40 = capacityReject ∧
    planner + 0xc6a = overflowReject := by
  have hEntry := BootPlannerEntry.linkedAccepts entryLinked i.entry
    entryValid.contextNonzero entryValid.contextAligned entryValid.contextValid
    entryValid.reservedZero entryValid.planNonzero entryValid.planAligned
    entryValid.planNoWrap entryValid.stackRoom
  have hRun : linkedRun kernel planner i = some (324, readyState i) := by
    simp [linkedRun, linked.bytes,
      (run_accepts i valid capacityMinimum rangesEndNoWrap)]
  have hTargets := linkedRejectionTargets linked
  exact ⟨hEntry.1, hEntry.2.1, hRun, hTargets.1, hTargets.2.1, hTargets.2.2⟩

def callInputs (i : Inputs) : BootOverlapCalls.Inputs :=
  ⟨(readyState i).rax, (readyState i).rdx,
    i.entry.contextPtr, i.entry.context.planInfo⟩

theorem callInputs_static (i : Inputs) (layout : Layout) (base : Nat)
    (rangesBase : i.rangesPointer = base + layout.arrayOffset)
    (capacity : i.rangesCapacity = 520)
    (contextBase : i.entry.contextPtr = base + layout.contextOffset)
    (planBase : i.entry.context.planInfo = base + layout.planOffset) :
    callInputs i = BootOverlapCalls.staticInputs layout base := by
  simp [callInputs, readyState, initial, rangesBase, capacity,
    contextBase, planBase, BootOverlapCalls.staticInputs]

end ProjectAssembly.BootPlannerPreflight
