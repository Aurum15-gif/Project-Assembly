import ProjectAssembly.BootPlannerCacheImage
import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.BootPlannerOutputInit

open ProjectAssembly.Ext4
open ProjectAssembly.BootRangeBytes

def listing : List (List Nat) :=
  [[0x48, 0x89, 0xef],
   [0x31, 0xc0],
   [0xb9, 0x0b, 0x00, 0x00, 0x00],
   [0xfc],
   [0xf3, 0x48, 0xab],
   [0x8b, 0x44, 0x24, 0x20],
   [0x89, 0x45, 0x10],
   [0x8b, 0x43, 0x68],
   [0x89, 0x45, 0x0c],
   [0x48, 0x8b, 0x04, 0x24],
   [0x48, 0x89, 0x45, 0x18],
   [0x48, 0x89, 0xc7],
   [0x8b, 0x4b, 0x68],
   [0x48, 0x6b, 0xc9, 0x03],
   [0x31, 0xc0],
   [0xfc],
   [0xf3, 0x48, 0xab]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerOutputInit.hex") := by decide +kernel

theorem image_length : image.length = 51 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x6f8

structure Linked (kernel : List Nat) (planner : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 51 = image

/-- Abstract nonwrapping forward zero STOSQ span. Each iteration is
one eight-byte little-endian store. -/
def clearWords (m : ByteMemory) (base count : Nat) : ByteMemory :=
  writeLE m base (8 * count) 0

theorem clear_inside (m : ByteMemory) (base count a : Nat)
    (lo : base ≤ a) (hi : a < base + 8 * count) :
    clearWords m base count a = 0 := by
  rw [clearWords, writeLE_inside _ _ _ _ _ lo hi]
  simp [digit]

theorem clear_outside (m : ByteMemory) (base count a : Nat)
    (outside : a < base ∨ base + 8 * count ≤ a) :
    clearWords m base count a = m a :=
  writeLE_outside m base (8 * count) 0 a outside

theorem clear_zero (m : ByteMemory) (base : Nat) :
    clearWords m base 0 = m := by
  funext a
  exact clear_outside m base 0 a (by omega)

theorem clear_succ (m : ByteMemory) (base n : Nat) :
    clearWords m base (n + 1) =
      writeLE (clearWords m base n) (base + 8 * n) 8 0 := by
  funext a
  by_cases last : base + 8 * n ≤ a ∧ a < base + 8 * n + 8
  · rw [clear_inside _ _ _ _ (by omega) (by omega),
      writeLE_inside _ _ _ _ _ last.1 last.2]
    simp [digit]
  · rw [writeLE_outside _ _ _ _ _ (by omega)]
    by_cases earlier : base ≤ a ∧ a < base + 8 * n
    · rw [clear_inside _ _ _ _ (by omega) (by omega),
        clear_inside _ _ _ _ earlier.1 earlier.2]
    · rw [clear_outside _ _ _ _ (by omega), clear_outside _ _ _ _ (by omega)]

structure Inputs where
  plan : Nat
  ranges : Nat
  capacity : Nat
  level : Nat

def fromPrior (i : BootPlannerPagingValidation.Inputs) : Inputs :=
  ⟨BootPlannerPagingValidation.planPointer i,
    BootPlannerDescriptorOverlap.outputStart i.planner,
    i.planner.raw.preflight.rangesCapacity, i.levelCount.val⟩

def rangeEnd (i : Inputs) : Nat := i.ranges + i.capacity * 24

structure Valid (i : Inputs) : Prop where
  planNoWrap : i.plan + 88 < word64Modulus
  rangesNoWrap : rangeEnd i < word64Modulus
  capacityDword : i.capacity < 2^32
  levelValid : i.level = 4 ∨ i.level = 5
  separate : i.plan + 88 ≤ i.ranges ∨ rangeEnd i ≤ i.plan

theorem priorValid (i : BootPlannerPagingValidation.Inputs)
    (paging : BootPlannerPagingValidation.Valid i)
    (rangesEnd : BootPlannerDescriptorOverlap.outputEnd i.planner < word64Modulus)
    (separate : BootPlannerPagingValidation.planPointer i + 88 ≤
        BootPlannerDescriptorOverlap.outputStart i.planner ∨
      BootPlannerDescriptorOverlap.outputEnd i.planner ≤
        BootPlannerPagingValidation.planPointer i) :
    Valid (fromPrior i) :=
  ⟨paging.entry.planNoWrap, rangesEnd, paging.preflight.capacityFitsDword,
    paging.mode.levelFourOrFive, separate⟩

/-- The saved plan pointer is in RBP, the low DWORD of the reused
RSP+32 slot is the selected level, and the RSP+0 range pointer and
RBX-relative capacity are supplied by the stable mapped inputs. -/
theorem priorPagingLocals (i : BootPlannerPagingValidation.Inputs)
    (s : BootPlannerPagingValidation.Machine) :
    (BootPlannerPagingValidation.acceptedState i s).rbp = (fromPrior i).plan ∧
    (BootPlannerPagingValidation.acceptedState i s).planLocal % 2^32 =
      (fromPrior i).level := by
  constructor
  · rfl
  · change i.levelCount.val % 2^32 = i.levelCount.val
    exact Nat.mod_eq_of_lt i.levelCount.isLt

def planMemory (i : Inputs) (m : ByteMemory) : ByteMemory :=
  let zeroed := clearWords m i.plan 11
  let level := writeLE zeroed (i.plan + 16) 4 i.level
  let capacity := writeLE level (i.plan + 12) 4 i.capacity
  writeLE capacity (i.plan + 24) 8 i.ranges

def finalMemory (i : Inputs) (m : ByteMemory) : ByteMemory :=
  clearWords (planMemory i m) i.ranges (i.capacity * 3)

structure Machine where
  rax : Nat
  rdi : Nat
  rcx : Nat
  df : Bool
  mem : ByteMemory

/-- REP STOSQ in the two certified zero/forward cases. The physical
memory mapping, absence of faults and hardware iteration refinement
are premises; clear_succ proves the abstract per-iteration effect. -/
def repZero (s : Machine) : Option Machine :=
  if s.rax = 0 ∧ s.df = false then
    some { rax := s.rax, rdi := (s.rdi + 8 * s.rcx) % word64Modulus,
           rcx := 0, df := s.df, mem := clearWords s.mem s.rdi s.rcx }
  else none

def step (i : Inputs) (pc : Nat) (s : Machine) : Option (Nat × Machine) :=
  match pc with
  | 0x6f8 => some (0x6fb, { s with rdi := i.plan })
  | 0x6fb => some (0x6fd, { s with rax := 0 })
  | 0x6fd => some (0x702, { s with rcx := 11 })
  | 0x702 => some (0x703, { s with df := false })
  | 0x703 => (repZero s).map (fun t => (0x706, t))
  | 0x706 => some (0x70a, { s with rax := i.level % 2^32 })
  | 0x70a => some (0x70d, { s with mem := writeLE s.mem (i.plan + 16) 4 s.rax })
  | 0x70d => some (0x710, { s with rax := i.capacity % 2^32 })
  | 0x710 => some (0x713, { s with mem := writeLE s.mem (i.plan + 12) 4 s.rax })
  | 0x713 => some (0x717, { s with rax := i.ranges })
  | 0x717 => some (0x71b, { s with mem := writeLE s.mem (i.plan + 24) 8 s.rax })
  | 0x71b => some (0x71e, { s with rdi := s.rax })
  | 0x71e => some (0x721, { s with rcx := i.capacity % 2^32 })
  | 0x721 => some (0x725, { s with rcx := (s.rcx * 3) % word64Modulus })
  | 0x725 => some (0x727, { s with rax := 0 })
  | 0x727 => some (0x728, { s with df := false })
  | 0x728 => (repZero s).map (fun t => (0x72b, t))
  | _ => none

def run (i : Inputs) : Nat → Nat → Machine → Option (Nat × Machine)
  | 0, _, _ => none
  | fuel + 1, pc, s =>
    if pc = 0x72b then some (pc, s)
    else match step i pc s with
      | none => none
      | some (next, t) => run i fuel next t

def acceptedState (i : Inputs) (s : Machine) : Machine :=
  { rax := 0, rdi := rangeEnd i, rcx := 0, df := false,
    mem := finalMemory i s.mem }

theorem run_accepts (i : Inputs) (s : Machine) (valid : Valid i) :
    run i 18 0x6f8 s = some (0x72b, acceptedState i s) := by
  have levelBound : i.level < 2^32 := by
    have h := valid.levelValid
    omega
  have capBound := valid.capacityDword
  have productBound := (BootPlannerPreflight.capacityProductFitsSigned64 i.capacity capBound).2
  have tripleBound : i.capacity * 3 < word64Modulus := by omega
  have levelMod := Nat.mod_eq_of_lt levelBound
  have capMod := Nat.mod_eq_of_lt capBound
  have tripleMod := Nat.mod_eq_of_lt tripleBound
  have endNoWrap := valid.rangesNoWrap
  have endMod : (i.ranges + 8 * (i.capacity * 3)) % word64Modulus = rangeEnd i := by
    have h : i.ranges + 8 * (i.capacity * 3) = rangeEnd i := by
      unfold rangeEnd
      omega
    rw [h, Nat.mod_eq_of_lt endNoWrap]
  simp [run, step, repZero, acceptedState, finalMemory, planMemory,
    levelMod, capMod, tripleMod, endMod]

/-- Exact byte specification for the 88-byte plan record. -/
def planByte (i : Inputs) (off : Nat) : Nat :=
  if 12 ≤ off ∧ off < 16 then digit i.capacity (off - 12)
  else if 16 ≤ off ∧ off < 20 then digit i.level (off - 16)
  else if 24 ≤ off ∧ off < 32 then digit i.ranges (off - 24)
  else 0

theorem planMemory_outside (i : Inputs) (m : ByteMemory) (a : Nat)
    (outside : a < i.plan ∨ i.plan + 88 ≤ a) :
    planMemory i m a = m a := by
  unfold planMemory
  rw [writeLE_outside _ _ _ _ _ (by omega),
    writeLE_outside _ _ _ _ _ (by omega),
    writeLE_outside _ _ _ _ _ (by omega),
    clear_outside _ _ _ _ (by omega)]

theorem planMemory_inside (i : Inputs) (m : ByteMemory) (off : Nat)
    (inside : off < 88) :
    planMemory i m (i.plan + off) = planByte i off := by
  unfold planMemory planByte
  by_cases h12 : 12 ≤ off ∧ off < 16
  · rw [ite_eq_left h12, writeLE_outside _ _ _ _ _ (by omega),
      writeLE_inside _ _ _ _ _ (by omega) (by omega)]
    congr 1 <;> omega
  · rw [ite_eq_right h12]
    by_cases h16 : 16 ≤ off ∧ off < 20
    · rw [ite_eq_left h16, writeLE_outside _ _ _ _ _ (by omega),
        writeLE_outside _ _ _ _ _ (by omega),
        writeLE_inside _ _ _ _ _ (by omega) (by omega)]
      congr 1 <;> omega
    · rw [ite_eq_right h16]
      by_cases h24 : 24 ≤ off ∧ off < 32
      · rw [ite_eq_left h24, writeLE_inside _ _ _ _ _ (by omega) (by omega)]
        congr 1 <;> omega
      · rw [ite_eq_right h24, writeLE_outside _ _ _ _ _ (by omega),
          writeLE_outside _ _ _ _ _ (by omega),
          writeLE_outside _ _ _ _ _ (by omega),
          clear_inside _ _ _ _ (by omega) (by omega)]

theorem final_plan (i : Inputs) (m : ByteMemory) (valid : Valid i)
    (off : Nat) (inside : off < 88) :
    finalMemory i m (i.plan + off) = planByte i off := by
  have sep := valid.separate
  unfold rangeEnd at sep
  unfold finalMemory
  rw [clear_outside _ _ _ _ (by omega)]
  exact planMemory_inside i m off inside

theorem final_ranges (i : Inputs) (m : ByteMemory) (off : Nat)
    (inside : off < i.capacity * 24) :
    finalMemory i m (i.ranges + off) = 0 := by
  unfold finalMemory
  exact clear_inside _ _ _ _ (by omega) (by omega)

theorem final_outside (i : Inputs) (m : ByteMemory) (a : Nat)
    (outsidePlan : a < i.plan ∨ i.plan + 88 ≤ a)
    (outsideRanges : a < i.ranges ∨ rangeEnd i ≤ a) :
    finalMemory i m a = m a := by
  unfold rangeEnd at outsideRanges
  unfold finalMemory
  rw [clear_outside _ _ _ _ (by omega)]
  exact planMemory_outside i m a outsidePlan

def linkedRun (kernel : List Nat) (planner : Nat) (i : Inputs) (s : Machine) :
    Option (Nat × Machine) :=
  if (kernel.drop (start planner)).take 51 = image then run i 18 0x6f8 s else none

theorem linked_accepts {kernel : List Nat} {planner : Nat}
    (linked : Linked kernel planner) (i : Inputs) (s : Machine) (valid : Valid i) :
    linkedRun kernel planner i s = some (0x72b, acceptedState i s) := by
  unfold linkedRun
  rw [ite_eq_left linked.bytes]
  exact run_accepts i s valid

end ProjectAssembly.BootPlannerOutputInit
