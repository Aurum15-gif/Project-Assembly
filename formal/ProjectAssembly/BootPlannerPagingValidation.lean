import ProjectAssembly.BootPlannerDescriptorOverlap

namespace ProjectAssembly.BootPlannerPagingValidation

open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [
   [0x48, 0x8b, 0x6c, 0x24, 0x20],
   [0xc7, 0x44, 0x24, 0x24, 0x00, 0x00, 0x00, 0x00],
   [0xc7, 0x05, 0xeb, 0x2e, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0x48, 0xc7, 0x05, 0xe8, 0x2e, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0xc7, 0x05, 0xda, 0x2e, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0x48, 0xc7, 0x05, 0xdb, 0x2e, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0xc7, 0x05, 0xbd, 0x2e, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00],
   [0x41, 0x83, 0x3f, 0x00],
   [0x75, 0x0f],
   [0xc7, 0x05, 0xad, 0x2e, 0x23, 0x00, 0x01, 0x00, 0x00, 0x00],
   [0xe9, 0xcc, 0x06, 0x00, 0x00],
   [0x41, 0x8b, 0x07],
   [0xa9, 0x01, 0x00, 0x00, 0x00],
   [0x75, 0x0f],
   [0xc7, 0x05, 0x94, 0x2e, 0x23, 0x00, 0x02, 0x00, 0x00, 0x00],
   [0xe9, 0xb3, 0x06, 0x00, 0x00],
   [0xa9, 0x00, 0xff, 0xff, 0xff],
   [0x74, 0x0f],
   [0xc7, 0x05, 0x7e, 0x2e, 0x23, 0x00, 0x03, 0x00, 0x00, 0x00],
   [0xe9, 0x9d, 0x06, 0x00, 0x00],
   [0x41, 0x8b, 0x47, 0x38],
   [0x83, 0xf8, 0x04],
   [0x74, 0x4c],
   [0x83, 0xf8, 0x05],
   [0x74, 0x0f],
   [0xc7, 0x05, 0x61, 0x2e, 0x23, 0x00, 0x04, 0x00, 0x00, 0x00],
   [0xe9, 0x80, 0x06, 0x00, 0x00],
   [0x41, 0x83, 0x7f, 0x34, 0x39],
   [0x74, 0x0f],
   [0xc7, 0x05, 0x4b, 0x2e, 0x23, 0x00, 0x05, 0x00, 0x00, 0x00],
   [0xe9, 0x6a, 0x06, 0x00, 0x00],
   [0x41, 0xf7, 0x07, 0x04, 0x00, 0x00, 0x00],
   [0x75, 0x0f],
   [0xc7, 0x05, 0x33, 0x2e, 0x23, 0x00, 0x06, 0x00, 0x00, 0x00],
   [0xe9, 0x52, 0x06, 0x00, 0x00],
   [0xc7, 0x44, 0x24, 0x20, 0x05, 0x00, 0x00, 0x00],
   [0xeb, 0x36],
   [0x41, 0x83, 0x7f, 0x34, 0x30],
   [0x74, 0x0f],
   [0xc7, 0x05, 0x13, 0x2e, 0x23, 0x00, 0x07, 0x00, 0x00, 0x00],
   [0xe9, 0x32, 0x06, 0x00, 0x00],
   [0x41, 0xf7, 0x07, 0x04, 0x00, 0x00, 0x00],
   [0x74, 0x0f],
   [0xc7, 0x05, 0xfb, 0x2d, 0x23, 0x00, 0x08, 0x00, 0x00, 0x00],
   [0xe9, 0x1a, 0x06, 0x00, 0x00],
   [0xc7, 0x44, 0x24, 0x20, 0x04, 0x00, 0x00, 0x00],
   [0x41, 0x8b, 0x4f, 0x30],
   [0x83, 0xf9, 0x20],
   [0x73, 0x0f],
   [0xc7, 0x05, 0xdb, 0x2d, 0x23, 0x00, 0x09, 0x00, 0x00, 0x00],
   [0xe9, 0xfa, 0x05, 0x00, 0x00],
   [0x83, 0xf9, 0x34],
   [0x76, 0x0f],
   [0xc7, 0x05, 0xc7, 0x2d, 0x23, 0x00, 0x0a, 0x00, 0x00, 0x00],
   [0xe9, 0xe6, 0x05, 0x00, 0x00]
]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerPagingValidation.hex") := by decide +kernel

theorem image_length : image.length = 316 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x53a

def branchTargets (planner : Nat) : List Nat :=
  [ start planner + 0x45 + 2 + 0x0f,
    start planner + 0x51 + 5 + 0x6cc,
    start planner + 0x5e + 2 + 0x0f,
    start planner + 0x6a + 5 + 0x6b3,
    start planner + 0x74 + 2 + 0x0f,
    start planner + 0x80 + 5 + 0x69d,
    start planner + 0x8c + 2 + 0x4c,
    start planner + 0x91 + 2 + 0x0f,
    start planner + 0x9d + 5 + 0x680,
    start planner + 0xa7 + 2 + 0x0f,
    start planner + 0xb3 + 5 + 0x66a,
    start planner + 0xbf + 2 + 0x0f,
    start planner + 0xcb + 5 + 0x652,
    start planner + 0xd8 + 2 + 0x36,
    start planner + 0xdf + 2 + 0x0f,
    start planner + 0xeb + 5 + 0x632,
    start planner + 0xf7 + 2 + 0x0f,
    start planner + 0x103 + 5 + 0x61a,
    start planner + 0x117 + 2 + 0x0f,
    start planner + 0x123 + 5 + 0x5fa,
    start planner + 0x12b + 2 + 0x0f,
    start planner + 0x137 + 5 + 0x5e6 ]

def expectedBranchTargets (planner pagingReject : Nat) : List Nat :=
  [ planner + 0x590, pagingReject,
    planner + 0x5a9, pagingReject,
    planner + 0x5bf, pagingReject,
    planner + 0x614, planner + 0x5dc,
    pagingReject, planner + 0x5f2,
    pagingReject, planner + 0x60a,
    pagingReject, planner + 0x64a,
    planner + 0x62a, pagingReject,
    planner + 0x642, pagingReject,
    planner + 0x662, pagingReject,
    planner + 0x676, pagingReject ]

def storeTargets (planner : Nat) : List Nat :=
  [ start planner + 0x0d + 10 + 0x232eeb,
    start planner + 0x17 + 11 + 0x232ee8,
    start planner + 0x22 + 10 + 0x232eda,
    start planner + 0x2c + 11 + 0x232edb,
    start planner + 0x37 + 10 + 0x232ebd,
    start planner + 0x47 + 10 + 0x232ead,
    start planner + 0x60 + 10 + 0x232e94,
    start planner + 0x76 + 10 + 0x232e7e,
    start planner + 0x93 + 10 + 0x232e61,
    start planner + 0xa9 + 10 + 0x232e4b,
    start planner + 0xc1 + 10 + 0x232e33,
    start planner + 0xe1 + 10 + 0x232e13,
    start planner + 0xf9 + 10 + 0x232dfb,
    start planner + 0x119 + 10 + 0x232ddb,
    start planner + 0x12d + 10 + 0x232dc7 ]

def expectedStoreTargets (helperStatus pagesDiag rangesDiag tablesDiag pagingDetail : Nat) :
    List Nat :=
  [helperStatus, pagesDiag, rangesDiag, tablesDiag,
   pagingDetail, pagingDetail, pagingDetail, pagingDetail, pagingDetail,
   pagingDetail, pagingDetail, pagingDetail, pagingDetail, pagingDetail, pagingDetail]

/-- The certificate binds all 22 relative control-flow edges and all 15
RIP-relative diagnostic stores, in addition to the exact linked bytes. -/
structure Linked (kernel : List Nat)
    (planner helperStatus pagesDiag rangesDiag tablesDiag pagingDetail pagingReject : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 316 = image
  branches : branchTargets planner =
    expectedBranchTargets planner pagingReject
  stores : storeTargets planner =
    expectedStoreTargets helperStatus pagesDiag rangesDiag tablesDiag pagingDetail
  rejectAddress : pagingReject = planner + 0xc5c

structure Inputs where
  planner : BootPlannerDescriptorArray.Inputs
  flags : Fin (2^32)
  levelCount : Fin (2^32)
  virtualAddressBits : Fin (2^32)
  physicalAddressBits : Fin (2^32)

def planPointer (i : Inputs) : Nat :=
  i.planner.raw.preflight.entry.context.planInfo

def pagingPointer (i : Inputs) : Nat :=
  i.planner.raw.preflight.entry.context.targetPagingInfo

structure FlagsValid (i : Inputs) : Prop where
  flagsNonzero : i.flags.val ≠ 0
  validBit : i.flags.val % 2 ≠ 0
  supportedFlags : (i.flags.val &&& 0xffffff00) = 0

structure ModeValid (i : Inputs) : Prop where
  flags : FlagsValid i
  levelFourOrFive : i.levelCount.val = 4 ∨ i.levelCount.val = 5
  fourVirtualWidth : i.levelCount.val = 4 → i.virtualAddressBits.val = 48
  fiveVirtualWidth : i.levelCount.val = 5 → i.virtualAddressBits.val = 57
  fourLa57Clear : i.levelCount.val = 4 → (i.flags.val &&& 4) = 0
  fiveLa57Set : i.levelCount.val = 5 → (i.flags.val &&& 4) ≠ 0

structure Valid (i : Inputs) : Prop where
  mode : ModeValid i
  physicalMin : 32 ≤ i.physicalAddressBits.val
  physicalMax : i.physicalAddressBits.val ≤ 52
  entry : BootPlannerPreflight.EntryValid i.planner.raw.preflight.entry
  preflight : BootPlannerPreflight.PointerValid i.planner.raw.preflight

structure Machine where
  planLocal : Nat
  rbp : Nat
  scratchFlag36 : Nat
  helperStatus : Nat
  pagesDiag : Nat
  rangesDiag : Nat
  tablesDiag : Nat
  pagingDetail : Nat
  deriving DecidableEq, Repr

/-- M548 reads the plan pointer previously saved at [RSP+32], then
initializes a local scratch flag and global diagnostics. -/
def initializedState (s : Machine) : Machine :=
  { planLocal := s.planLocal, rbp := s.planLocal, scratchFlag36 := 0,
    helperStatus := 0, pagesDiag := 0, rangesDiag := 0,
    tablesDiag := 0, pagingDetail := 0 }

def acceptedState (i : Inputs) (s : Machine) : Machine :=
  let base := initializedState s
  { base with rbp := planPointer i, planLocal := i.levelCount.val }

def rejectedState (i : Inputs) (s : Machine) (detail : Nat) : Machine :=
  let base := initializedState s
  { base with rbp := planPointer i, pagingDetail := detail }

/-- Physical-width failures occur after the mode DWORD has replaced the
saved plan local; RBP still retains the previously loaded plan pointer. -/
def rejectedAfterMode (i : Inputs) (s : Machine) (detail : Nat) : Machine :=
  { acceptedState i s with pagingDetail := detail }

theorem initializedRbp (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i) :
    (initializedState s).rbp = planPointer i := by
  simp [initializedState, stackRead]

/-- M541's validated context pointers and M543's saved plan local supply
the bounds and stack provenance used by this slice. -/
theorem contextPointersNoWrap (i : Inputs) (valid : Valid i) :
    planPointer i + 88 < word64Modulus ∧
    pagingPointer i + 64 < word64Modulus :=
  ⟨valid.entry.planNoWrap, valid.preflight.pagingNoWrap⟩

theorem savedPlanPointer (i : Inputs) (s : BootPlannerDescriptorArray.Machine)
    (prior : BootPlannerRawMap.AfterM543 i.planner.raw s) :
    (s.rsp + 32, planPointer i) ∈
      (BootPlannerDescriptorArray.acceptedState i.planner s).localWrites :=
  (BootPlannerDescriptorOverlap.savedCallLocals i.planner s prior).1

/-- Instruction-indexed value semantics. The mapped PAGING_INFO snapshot,
DWORD zero-extension, and physical stack/global stores are explicit inputs
or refinement assumptions. PCs are planner-relative. -/
def step (i : Inputs) (pc : Nat) (s : Machine) : Option (Nat × Machine) :=
  match pc with
  | 0x53a => some (0x57b, initializedState s)
  | 0x57b =>
      some (if i.flags.val = 0 then 0xc5c else 0x590,
        if i.flags.val = 0 then { s with pagingDetail := 1 } else s)
  | 0x590 =>
      some (if i.flags.val % 2 = 0 then 0xc5c else 0x5a9,
        if i.flags.val % 2 = 0 then { s with pagingDetail := 2 } else s)
  | 0x5a9 =>
      some (if (i.flags.val &&& 0xffffff00) ≠ 0 then 0xc5c else 0x5bf,
        if (i.flags.val &&& 0xffffff00) ≠ 0 then { s with pagingDetail := 3 } else s)
  | 0x5bf =>
      if i.levelCount.val = 4 then some (0x614, s)
      else if i.levelCount.val = 5 then some (0x5dc, s)
      else some (0xc5c, { s with pagingDetail := 4 })
  | 0x5dc =>
      some (if i.virtualAddressBits.val ≠ 57 then 0xc5c else 0x5f2,
        if i.virtualAddressBits.val ≠ 57 then { s with pagingDetail := 5 } else s)
  | 0x5f2 =>
      if (i.flags.val &&& 4) = 0 then
        some (0xc5c, { s with pagingDetail := 6 })
      else some (0x64a, { s with planLocal := 5 })
  | 0x614 =>
      some (if i.virtualAddressBits.val ≠ 48 then 0xc5c else 0x62a,
        if i.virtualAddressBits.val ≠ 48 then { s with pagingDetail := 7 } else s)
  | 0x62a =>
      if (i.flags.val &&& 4) ≠ 0 then
        some (0xc5c, { s with pagingDetail := 8 })
      else some (0x64a, { s with planLocal := 4 })
  | 0x64a =>
      some (if i.physicalAddressBits.val < 32 then 0xc5c else 0x662,
        if i.physicalAddressBits.val < 32 then { s with pagingDetail := 9 } else s)
  | 0x662 =>
      some (if 52 < i.physicalAddressBits.val then 0xc5c else 0x676,
        if 52 < i.physicalAddressBits.val then { s with pagingDetail := 10 } else s)
  | _ => none

def run (i : Inputs) : Nat → Nat → Machine → Option (Nat × Machine)
  | 0, _, _ => none
  | fuel + 1, pc, s =>
      if pc = 0x676 ∨ pc = 0xc5c then some (pc, s)
      else
        match step i pc s with
        | none => none
        | some (next, t) => run i fuel next t

theorem run_accepts (i : Inputs) (s : Machine) (valid : Valid i)
    (stackRead : s.planLocal = planPointer i) :
    run i 24 0x53a s = some (0x676, acceptedState i s) := by
  rcases valid.mode.levelFourOrFive with h4 | h5
  · have width := valid.mode.fourVirtualWidth h4
    have la57 := valid.mode.fourLa57Clear h4
    have min := valid.physicalMin
    have max := valid.physicalMax
    have noLow : ¬ i.physicalAddressBits.val < 32 := by omega
    have noHigh : ¬ 52 < i.physicalAddressBits.val := by omega
    simp [run, step, initializedState, acceptedState, stackRead,
      valid.mode.flags.flagsNonzero, valid.mode.flags.validBit,
      valid.mode.flags.supportedFlags, h4, width, la57, noLow, noHigh]
  · have width := valid.mode.fiveVirtualWidth h5
    have la57 := valid.mode.fiveLa57Set h5
    have min := valid.physicalMin
    have max := valid.physicalMax
    have noLow : ¬ i.physicalAddressBits.val < 32 := by omega
    have noHigh : ¬ 52 < i.physicalAddressBits.val := by omega
    simp [run, step, initializedState, acceptedState, stackRead,
      valid.mode.flags.flagsNonzero, valid.mode.flags.validBit,
      valid.mode.flags.supportedFlags, h5, width, la57, noLow, noHigh]

theorem run_rejects_zero_flags (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i) (zero : i.flags.val = 0) :
    run i 24 0x53a s = some (0xc5c, rejectedState i s 1) := by
  simp [run, step, initializedState, rejectedState, stackRead, zero]

theorem run_rejects_missing_valid_flag (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i)
    (nonzero : i.flags.val ≠ 0) (missing : i.flags.val % 2 = 0) :
    run i 24 0x53a s = some (0xc5c, rejectedState i s 2) := by
  simp [run, step, initializedState, rejectedState, stackRead, nonzero, missing]

theorem run_rejects_unsupported_flags (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i)
    (nonzero : i.flags.val ≠ 0) (validBit : i.flags.val % 2 ≠ 0)
    (unsupported : (i.flags.val &&& 0xffffff00) ≠ 0) :
    run i 24 0x53a s = some (0xc5c, rejectedState i s 3) := by
  simp [run, step, initializedState, rejectedState, stackRead,
    nonzero, validBit, unsupported]

theorem run_rejects_invalid_level_count (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i) (flags : FlagsValid i)
    (notFour : i.levelCount.val ≠ 4) (notFive : i.levelCount.val ≠ 5) :
    run i 24 0x53a s = some (0xc5c, rejectedState i s 4) := by
  simp [run, step, initializedState, rejectedState, stackRead,
    flags.flagsNonzero, flags.validBit, flags.supportedFlags, notFour, notFive]

theorem run_rejects_five_level_width (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i) (flags : FlagsValid i)
    (five : i.levelCount.val = 5) (badWidth : i.virtualAddressBits.val ≠ 57) :
    run i 24 0x53a s = some (0xc5c, rejectedState i s 5) := by
  simp [run, step, initializedState, rejectedState, stackRead,
    flags.flagsNonzero, flags.validBit, flags.supportedFlags, five, badWidth]

theorem run_rejects_five_level_la57 (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i) (flags : FlagsValid i)
    (five : i.levelCount.val = 5) (width : i.virtualAddressBits.val = 57)
    (la57Clear : (i.flags.val &&& 4) = 0) :
    run i 24 0x53a s = some (0xc5c, rejectedState i s 6) := by
  simp [run, step, initializedState, rejectedState, stackRead,
    flags.flagsNonzero, flags.validBit, flags.supportedFlags, five, width, la57Clear]

theorem run_rejects_four_level_width (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i) (flags : FlagsValid i)
    (four : i.levelCount.val = 4) (badWidth : i.virtualAddressBits.val ≠ 48) :
    run i 24 0x53a s = some (0xc5c, rejectedState i s 7) := by
  simp [run, step, initializedState, rejectedState, stackRead,
    flags.flagsNonzero, flags.validBit, flags.supportedFlags, four, badWidth]

theorem run_rejects_four_level_la57 (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i) (flags : FlagsValid i)
    (four : i.levelCount.val = 4) (width : i.virtualAddressBits.val = 48)
    (la57Set : (i.flags.val &&& 4) ≠ 0) :
    run i 24 0x53a s = some (0xc5c, rejectedState i s 8) := by
  simp [run, step, initializedState, rejectedState, stackRead,
    flags.flagsNonzero, flags.validBit, flags.supportedFlags, four, width, la57Set]

theorem run_rejects_physical_width_low (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i) (mode : ModeValid i)
    (low : i.physicalAddressBits.val < 32) :
    run i 24 0x53a s = some (0xc5c, rejectedAfterMode i s 9) := by
  rcases mode.levelFourOrFive with h4 | h5
  · simp [run, step, initializedState, rejectedAfterMode, acceptedState, stackRead,
      mode.flags.flagsNonzero, mode.flags.validBit, mode.flags.supportedFlags,
      h4, mode.fourVirtualWidth h4, mode.fourLa57Clear h4, low]
  · simp [run, step, initializedState, rejectedAfterMode, acceptedState, stackRead,
      mode.flags.flagsNonzero, mode.flags.validBit, mode.flags.supportedFlags,
      h5, mode.fiveVirtualWidth h5, mode.fiveLa57Set h5, low]

theorem run_rejects_physical_width_high (i : Inputs) (s : Machine)
    (stackRead : s.planLocal = planPointer i) (mode : ModeValid i)
    (high : 52 < i.physicalAddressBits.val) :
    run i 24 0x53a s = some (0xc5c, rejectedAfterMode i s 10) := by
  have noLow : ¬ i.physicalAddressBits.val < 32 := by omega
  rcases mode.levelFourOrFive with h4 | h5
  · simp [run, step, initializedState, rejectedAfterMode, acceptedState, stackRead,
      mode.flags.flagsNonzero, mode.flags.validBit, mode.flags.supportedFlags,
      h4, mode.fourVirtualWidth h4, mode.fourLa57Clear h4, noLow, high]
  · simp [run, step, initializedState, rejectedAfterMode, acceptedState, stackRead,
      mode.flags.flagsNonzero, mode.flags.validBit, mode.flags.supportedFlags,
      h5, mode.fiveVirtualWidth h5, mode.fiveLa57Set h5, noLow, high]

def linkedRun (kernel : List Nat) (planner : Nat) (i : Inputs) (s : Machine) :
    Option (Nat × Machine) :=
  if (kernel.drop (start planner)).take 316 = image then run i 24 0x53a s else none

theorem linkedRun_refines {kernel : List Nat}
    {planner helperStatus pagesDiag rangesDiag tablesDiag pagingDetail pagingReject : Nat}
    (linked : Linked kernel planner helperStatus pagesDiag rangesDiag tablesDiag pagingDetail pagingReject)
    (i : Inputs) (s : Machine) :
    linkedRun kernel planner i s = run i 24 0x53a s ∧
    pagingReject = planner + 0xc5c := by
  constructor
  · simp [linkedRun, linked.bytes]
  · exact linked.rejectAddress

theorem linked_transports {kernel : List Nat}
    {planner helperStatus pagesDiag rangesDiag tablesDiag pagingDetail pagingReject : Nat}
    (linked : Linked kernel planner helperStatus pagesDiag rangesDiag tablesDiag pagingDetail pagingReject)
    (i : Inputs) (s : Machine) {pc : Nat} {final : Machine}
    (model : run i 24 0x53a s = some (pc, final)) :
    linkedRun kernel planner i s = some (pc, final) ∧
    pagingReject = planner + 0xc5c := by
  have h := linkedRun_refines linked i s
  exact ⟨by rw [h.1]; exact model, h.2⟩

theorem linked_accepts {kernel : List Nat}
    {planner helperStatus pagesDiag rangesDiag tablesDiag pagingDetail pagingReject : Nat}
    (linked : Linked kernel planner helperStatus pagesDiag rangesDiag tablesDiag pagingDetail pagingReject)
    (i : Inputs) (s : Machine) (valid : Valid i)
    (stackRead : s.planLocal = planPointer i) :
    linkedRun kernel planner i s = some (0x676, acceptedState i s) ∧
    pagingReject = planner + 0xc5c :=
  linked_transports linked i s (run_accepts i s valid stackRead)

end ProjectAssembly.BootPlannerPagingValidation
