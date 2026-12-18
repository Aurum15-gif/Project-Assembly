import ProjectAssembly.BootCacheCaptureCpuPaging
import ProjectAssembly.BootRangeByteStack

namespace ProjectAssembly.BootCacheCaptureCr0Init

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCachePat (signedTarget)

inductive Op where
  | readCr0
  | saveCr0
  | loadPagingCr0
  | loadMask
  | andRax
  | andRdx
  | cmpMasked
  | jnePaging
  | testPg
  | jePaging
  | testCdnw
  | setOutputPointer
  | zeroEax
  | loadOutputQwords
  | cld
  | repStosq
  | storeRangesPointer
  | storeCapacity
  | storeWidth
  | loadSavedCr0
  | storeCr0Snapshot
  | setInfoSafe
  | setRangesPointer
  | loadCapacity
  | scaleCapacity
  deriving DecidableEq, Repr

def Op.encode : Op → List Nat
  | .readCr0 => [0x0f, 0x20, 0xc0]
  | .saveCr0 => [0x48, 0x89, 0x84, 0x24, 0x88, 0x00, 0x00, 0x00]
  | .loadPagingCr0 => [0x49, 0x8b, 0x55, 0x08]
  | .loadMask => [0xb9, 0x00, 0x00, 0x00, 0xe0]
  | .andRax => [0x48, 0x21, 0xc8]
  | .andRdx => [0x48, 0x21, 0xca]
  | .cmpMasked => [0x48, 0x39, 0xd0]
  | .jnePaging => [0x0f, 0x85, 0x00, 0x00, 0x00, 0x00]
  | .testPg => [0xa9, 0x00, 0x00, 0x00, 0x80]
  | .jePaging => [0x0f, 0x84, 0x00, 0x00, 0x00, 0x00]
  | .testCdnw => [0x48, 0xa9, 0x00, 0x00, 0x00, 0x60]
  | .setOutputPointer => [0x48, 0x89, 0xdf]
  | .zeroEax => [0x31, 0xc0]
  | .loadOutputQwords => [0xb9, 0x13, 0x00, 0x00, 0x00]
  | .cld => [0xfc]
  | .repStosq => [0xf3, 0x48, 0xab]
  | .storeRangesPointer => [0x48, 0x89, 0x6b, 0x18]
  | .storeCapacity => [0x44, 0x89, 0x7b, 0x10]
  | .storeWidth => [0x44, 0x89, 0x73, 0x08]
  | .loadSavedCr0 => [0x48, 0x8b, 0x84, 0x24, 0x88, 0x00, 0x00, 0x00]
  | .storeCr0Snapshot => [0x48, 0x89, 0x83, 0x90, 0x00, 0x00, 0x00]
  | .setInfoSafe => [0xc7, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
  | .setRangesPointer => [0x48, 0x89, 0xef]
  | .loadCapacity => [0x44, 0x89, 0xf9]
  | .scaleCapacity => [0x48, 0x6b, 0xc9, 0x03]

def guardListing : List Op :=
  [.readCr0, .saveCr0, .loadPagingCr0, .loadMask, .andRax, .andRdx,
   .cmpMasked, .jnePaging, .testPg, .jePaging, .testCdnw, .jnePaging]

def initListing : List Op :=
  [.setOutputPointer, .zeroEax, .loadOutputQwords, .cld, .repStosq,
   .storeRangesPointer, .storeCapacity, .storeWidth, .loadSavedCr0,
   .storeCr0Snapshot, .setInfoSafe, .setRangesPointer, .loadCapacity,
   .scaleCapacity, .zeroEax, .cld, .repStosq]

def listing : List Op := guardListing ++ initListing

def imageLines : List (List Nat) := listing.map Op.encode
def image : List Nat := imageLines.flatten

theorem certificate_matches :
    String.ofList (imageLines.flatMap BootSection.renderLine) =
      (include_str "BootCacheCaptureCr0Init.hex") := by decide +kernel

theorem image_length : image.length = 126 := by decide +kernel

theorem instruction_lengths :
    imageLines.map List.length =
      [3, 8, 4, 5, 3, 3, 3, 6, 5, 6, 6, 6, 3, 2, 5, 1, 3,
       4, 4, 4, 8, 7, 11, 3, 3, 4, 2, 1, 3] := by decide +kernel

def branchFields : List Op → Nat → List Nat
  | [], _ => []
  | op :: rest, pc =>
    let tail := branchFields rest (pc + op.encode.length)
    match op with
    | .jnePaging | .jePaging => (pc + 2) :: tail
    | _ => tail

def displacementPositions : List Nat := branchFields listing 0

theorem branch_fields : displacementPositions = [31, 42, 54] := by decide +kernel

open ProjectAssembly.BootCacheCaptureExtents (byte dword)

def normalized (raw : List Nat) : List Nat :=
  (List.range 126).map fun i =>
    if displacementPositions.any (fun p => decide (p ≤ i ∧ i < p + 4))
    then 0 else byte raw i

def destinations (raw : List Nat) (start : Nat) : List Nat :=
  displacementPositions.map fun p =>
    signedTarget (start + p + 4) (dword raw p) (2 ^ 32)

structure Layout where
  pagingError : Nat
  ready : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.pagingError, l.pagingError, l.pagingError]

def window (kernel : List Nat) (entry : Nat) : List Nat :=
  (kernel.drop (entry + 513)).take 126

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  size : (window kernel entry).length = 126
  bytes : normalized (window kernel entry) = image
  targets : destinations (window kernel entry) (entry + 513) = expectedTargets l
  ready : entry + 639 = l.ready

structure State where
  rsp : Nat
  rbx : Nat
  rbp : Nat
  r13 : Nat
  r14 : Nat
  r15 : Nat
  rax : Nat
  rdx : Nat
  rcx : Nat
  rdi : Nat
  mem : ByteMemory
  carry : Bool
  zero : Bool
  direction : Bool

inductive Route where
  | pagingError
  | ready
  deriving DecidableEq, Repr

def maskedCr0 (value : Nat) : Nat := value &&& 0xe0000000

def accepted (live snapshot : Nat) : Prop :=
  maskedCr0 live = maskedCr0 snapshot ∧
  (maskedCr0 live &&& 0x80000000) ≠ 0 ∧
  (maskedCr0 live &&& 0x60000000) = 0

def snapshotAfterSave (s : State) (liveCr0 : Nat) : Nat :=
  readLE (writeLE s.mem (s.rsp + 136) 8 liveCr0) (s.r13 + 8) 8

/-- REP STOSQ writes copies of the little-endian accumulator. Both uses
in the listing follow CLD and XOR EAX,EAX. As with the scalar stores,
the addressed span must be mapped, writable and nonwrapping. -/
def repStosq (s : State) : State :=
  let n := 8 * s.rcx
  let start := if s.direction then s.rdi - 8 * (s.rcx - 1) else s.rdi
  let finish := if s.direction then s.rdi - n else s.rdi + n
  let filled := fun a => if start ≤ a ∧ a < start + n then
      digit s.rax ((a - start) % 8) else s.mem a
  {s with mem := filled, rdi := finish, rcx := 0}

/-- The flags used by the conditional jumps are produced by CMP and TEST.
The two ANDs and the IMUL also set flags, overwritten before any use by
CMP and XOR respectively. A taken branch stops execution immediately. -/
def execute (live : Nat) : List Op → State → Route × State
  | [], s => (.ready, s)
  | op :: rest, s =>
    match op with
    | .readCr0 => execute live rest {s with rax := live}
    | .saveCr0 => execute live rest {s with mem := writeLE s.mem (s.rsp + 136) 8 s.rax}
    | .loadPagingCr0 => execute live rest {s with rdx := readLE s.mem (s.r13 + 8) 8}
    | .loadMask => execute live rest {s with rcx := 0xe0000000}
    | .andRax => execute live rest {s with rax := s.rax &&& s.rcx}
    | .andRdx => execute live rest {s with rdx := s.rdx &&& s.rcx}
    | .cmpMasked => execute live rest {s with
        carry := decide (s.rax < s.rdx), zero := decide (s.rax = s.rdx)}
    | .jnePaging => if s.zero then execute live rest s else (.pagingError, s)
    | .testPg => execute live rest {s with
        carry := false, zero := decide ((s.rax &&& 0x80000000) = 0)}
    | .jePaging => if s.zero then (.pagingError, s) else execute live rest s
    | .testCdnw => execute live rest {s with
        carry := false, zero := decide ((s.rax &&& 0x60000000) = 0)}
    | .setOutputPointer => execute live rest {s with rdi := s.rbx}
    | .zeroEax => execute live rest {s with rax := 0, carry := false, zero := true}
    | .loadOutputQwords => execute live rest {s with rcx := 19}
    | .cld => execute live rest {s with direction := false}
    | .repStosq => execute live rest (repStosq s)
    | .storeRangesPointer => execute live rest {s with mem := writeLE s.mem (s.rbx + 24) 8 s.rbp}
    | .storeCapacity => execute live rest {s with
        mem := writeLE s.mem (s.rbx + 16) 4 (s.r15 % 2 ^ 32)}
    | .storeWidth => execute live rest {s with
        mem := writeLE s.mem (s.rbx + 8) 4 (s.r14 % 2 ^ 32)}
    | .loadSavedCr0 => execute live rest {s with rax := readLE s.mem (s.rsp + 136) 8}
    | .storeCr0Snapshot => execute live rest {s with mem := writeLE s.mem (s.rbx + 144) 8 s.rax}
    | .setInfoSafe => execute live rest {s with mem := writeLE s.mem (s.rsp + 128) 4 1}
    | .setRangesPointer => execute live rest {s with rdi := s.rbp}
    | .loadCapacity => execute live rest {s with rcx := s.r15 % 2 ^ 32}
    | .scaleCapacity => execute live rest {s with rcx := 3 * s.rcx}

def run (live : Nat) (s : State) := execute live listing s

def guardState (s : State) (live : Nat) : State :=
  let a := maskedCr0 live
  let b := maskedCr0 (snapshotAfterSave s live)
  {s with
    mem := writeLE s.mem (s.rsp + 136) 8 live,
    rax := a, rdx := b, rcx := 0xe0000000, carry := decide (a < b), zero := decide (a = b)}

def clearBytes (m : ByteMemory) (address width : Nat) : ByteMemory :=
  fun a => if address ≤ a ∧ a < address + width then 0 else m a

def rangeBytes (s : State) : Nat := 8 * (3 * (s.r15 % 2 ^ 32))

def outputBeforeSnapshot (s : State) : ByteMemory :=
  let cleared := clearBytes s.mem s.rbx 152
  let ranges := writeLE cleared (s.rbx + 24) 8 s.rbp
  let capacity := writeLE ranges (s.rbx + 16) 4 (s.r15 % 2 ^ 32)
  writeLE capacity (s.rbx + 8) 4 (s.r14 % 2 ^ 32)

def initializedMemory (s : State) : ByteMemory :=
  let beforeSnapshot := outputBeforeSnapshot s
  let withSnapshot := writeLE beforeSnapshot (s.rbx + 144) 8
    (readLE beforeSnapshot (s.rsp + 136) 8)
  let withSafeFlag := writeLE withSnapshot (s.rsp + 128) 4 1
  clearBytes withSafeFlag s.rbp (rangeBytes s)

def initializeState (s : State) : State :=
  {s with
    mem := initializedMemory s, rax := 0, rcx := 0,
    rdi := s.rbp + rangeBytes s, carry := false, zero := true, direction := false}

theorem clear_rep (s : State) (zero : s.rax = 0) (forward : s.direction = false) :
    repStosq s = {s with
      mem := clearBytes s.mem s.rdi (8 * s.rcx),
      rdi := s.rdi + 8 * s.rcx, rcx := 0} := by
  simp [repStosq, zero, forward, digit]
  rfl

theorem init_execution (live : Nat) (s : State) :
    execute live initListing s = (.ready, initializeState s) := by
  simp only [initListing, execute, clear_rep]
  rfl

/-- Each error edge has its own flags. In particular a failed TEST of PG
sets ZF, while a failed TEST of CD/NW clears ZF. -/
theorem execution_spec (live : Nat) (s : State) :
    run live s =
      let g := guardState s live
      if maskedCr0 live = maskedCr0 (snapshotAfterSave s live) then
        if (maskedCr0 live &&& 0x80000000) = 0 then
          (.pagingError, {g with carry := false, zero := true})
        else if (maskedCr0 live &&& 0x60000000) = 0 then
          (.ready, initializeState g)
        else (.pagingError, {g with carry := false, zero := false})
      else (.pagingError, g) := by
  unfold run listing guardListing guardState maskedCr0 snapshotAfterSave
  simp only [List.cons_append, List.nil_append, execute, init_execution,
    decide_eq_true_eq]
  split
  · split
    · rename_i pg
      rw [decide_eq_true pg]
    · split
      · rfl
      · rename_i cdnw
        rw [decide_eq_false cdnw]
  · rfl

def StackPagingSeparate (s : State) : Prop :=
  s.rsp + 144 ≤ s.r13 + 8 ∨ s.r13 + 16 ≤ s.rsp + 136

theorem snapshot_stable (s : State) (liveCr0 : Nat)
    (separate : StackPagingSeparate s) :
    snapshotAfterSave s liveCr0 = readLE s.mem (s.r13 + 8) 8 := by
  unfold snapshotAfterSave
  apply readLE_congr
  intro a lo hi
  apply writeLE_outside
  rcases separate with before | after
  · exact Or.inr (by omega)
  · exact Or.inl (by omega)

theorem ready_iff (live : Nat) (s : State) :
    (run live s).1 = .ready ↔ accepted live (snapshotAfterSave s live) := by
  rw [execution_spec]
  unfold accepted
  split
  · split
    · simp_all
    · split <;> simp_all
  · simp_all

theorem ready_iff_snapshot (live : Nat) (s : State)
    (separate : StackPagingSeparate s) :
    (run live s).1 = .ready ↔ accepted live (readLE s.mem (s.r13 + 8) 8) := by
  rw [ready_iff, snapshot_stable s live separate]

theorem accepted_initialization (live : Nat) (s : State)
    (h : accepted live (snapshotAfterSave s live)) :
    run live s = (.ready, initializeState (guardState s live)) := by
  rw [execution_spec]
  simp only [ite_eq_left h.1, ite_eq_right h.2.1, ite_eq_left h.2.2]

theorem rejected_memory (live : Nat) (s : State)
    (h : ¬ accepted live (snapshotAfterSave s live)) :
    (run live s).2.mem = writeLE s.mem (s.rsp + 136) 8 live := by
  rw [execution_spec]
  split
  · rename_i same
    split
    · rfl
    · rename_i pg
      split
      · rename_i cdnw
        exact False.elim (h ⟨same, pg, cdnw⟩)
      · rfl
  · rfl

def StackOutputSeparate (s : State) : Prop :=
  s.rsp + 144 ≤ s.rbx ∨ s.rbx + 152 ≤ s.rsp + 136

theorem rejected_output_unchanged (live : Nat) (s : State)
    (h : ¬ accepted live (snapshotAfterSave s live))
    (separate : StackOutputSeparate s) (i : Nat) (hi : i < 152) :
    (run live s).2.mem (s.rbx + i) = s.mem (s.rbx + i) := by
  rw [rejected_memory live s h]
  unfold StackOutputSeparate at separate
  exact writeLE_outside _ _ _ _ _ (by omega)

theorem accepted_ranges_zero (live : Nat) (s : State)
    (h : accepted live (snapshotAfterSave s live)) (i : Nat) (hi : i < rangeBytes s) :
    (run live s).2.mem (s.rbp + i) = 0 := by
  rw [accepted_initialization live s h]
  change clearBytes _ s.rbp (rangeBytes s) (s.rbp + i) = 0
  exact ite_eq_left ⟨by omega, by omega⟩

theorem clear_outside (m : ByteMemory) (base size a : Nat)
    (outside : a < base ∨ base + size ≤ a) :
    clearBytes m base size a = m a := by
  unfold clearBytes
  exact ite_eq_right (by omega)

theorem before_snapshot_outside (s : State) (a : Nat)
    (outside : a < s.rbx ∨ s.rbx + 152 ≤ a) :
    outputBeforeSnapshot s a = s.mem a := by
  unfold outputBeforeSnapshot
  rw [writeLE_outside _ _ _ _ _ (by omega), writeLE_outside _ _ _ _ _ (by omega),
    writeLE_outside _ _ _ _ _ (by omega), clear_outside _ _ _ _ outside]

/-- When the output record and saved CR0 slot are disjoint, CR0
survives the initial REP STOSQ and all three field stores before the load. -/
theorem saved_reload (live : Nat) (s : State) (fits : live < 2 ^ 64)
    (separate : StackOutputSeparate s) :
    readLE (outputBeforeSnapshot (guardState s live)) (s.rsp + 136) 8 = live := by
  refine Eq.trans ?_ (BootRangeByteStack.readLE_writeLE s.mem (s.rsp + 136) 8 live fits)
  apply readLE_congr
  intro a lo hi
  apply before_snapshot_outside
  change a < s.rbx ∨ s.rbx + 152 ≤ a
  unfold StackOutputSeparate at separate
  omega

/-- Byte layout independent of write order. Every byte of the unused
fields (including flags and variable_count) is initially zero. -/
def infoByte (s : State) (live i : Nat) : Nat :=
  if 8 ≤ i ∧ i < 12 then digit (s.r14 % 2 ^ 32) (i - 8)
  else if 16 ≤ i ∧ i < 20 then digit (s.r15 % 2 ^ 32) (i - 16)
  else if 24 ≤ i ∧ i < 32 then digit s.rbp (i - 24)
  else if 144 ≤ i then digit live (i - 144)
  else 0

theorem accepted_output (live : Nat) (s : State)
    (h : accepted live (snapshotAfterSave s live)) (fits : live < 2 ^ 64)
    (locals : s.rsp + 144 ≤ s.rbx ∨ s.rbx + 152 ≤ s.rsp + 128)
    (ranges : s.rbp + rangeBytes s ≤ s.rbx ∨ s.rbx + 152 ≤ s.rbp)
    (i : Nat) (hi : i < 152) :
    (run live s).2.mem (s.rbx + i) = infoByte s live i := by
  have reload := saved_reload live s fits (by unfold StackOutputSeparate; omega)
  rw [accepted_initialization live s h]
  change clearBytes (writeLE (writeLE (outputBeforeSnapshot (guardState s live))
    (s.rbx + 144) 8 (readLE (outputBeforeSnapshot (guardState s live)) (s.rsp + 136) 8))
    (s.rsp + 128) 4 1) s.rbp (rangeBytes s) (s.rbx + i) = _
  rw [clear_outside _ _ _ _ (by omega), writeLE_outside _ _ _ _ _ (by omega), reload]
  simp only [outputBeforeSnapshot, guardState, writeLE, clearBytes, infoByte, Nat.add_sub_add_left]
  repeat
    first | (solve | omega) | split

theorem accepted_safe_flag (live : Nat) (s : State)
    (h : accepted live (snapshotAfterSave s live))
    (ranges : s.rbp + rangeBytes s ≤ s.rsp + 128 ∨ s.rsp + 132 ≤ s.rbp) :
    readLE (run live s).2.mem (s.rsp + 128) 4 = 1 := by
  rw [accepted_initialization live s h]
  change readLE (clearBytes (writeLE _ (s.rsp + 128) 4 1) s.rbp (rangeBytes s)) _ _ = _
  apply BootRangeByteStack.readLE_of_digits _ _ _ _ (by decide)
  intro i hi
  rw [clear_outside _ _ _ _ (by omega), writeLE_inside _ _ _ _ _ (by omega) (by omega),
    Nat.add_sub_cancel_left]

/-- No alignment or object separation premise is needed for the frame
property. Even overlapping writes cannot affect bytes outside their union. -/
theorem accepted_outside (live : Nat) (s : State)
    (h : accepted live (snapshotAfterSave s live)) (a : Nat)
    (info : a < s.rbx ∨ s.rbx + 152 ≤ a)
    (ranges : a < s.rbp ∨ s.rbp + rangeBytes s ≤ a)
    (safe : a < s.rsp + 128 ∨ s.rsp + 132 ≤ a)
    (saved : a < s.rsp + 136 ∨ s.rsp + 144 ≤ a) :
    (run live s).2.mem a = s.mem a := by
  rw [accepted_initialization live s h]
  change initializedMemory (guardState s live) a = s.mem a
  unfold initializedMemory
  refine Eq.trans (clear_outside _ _ _ _ ranges) ?_
  refine Eq.trans (writeLE_outside _ _ _ _ _ safe) ?_
  refine Eq.trans (writeLE_outside _ _ _ _ _ (show a < s.rbx + 144 ∨ s.rbx + 144 + 8 ≤ a by omega)) ?_
  refine Eq.trans (before_snapshot_outside (guardState s live) a info) ?_
  exact writeLE_outside _ _ _ _ _ saved

def routePC (l : Layout) : Route → Nat
  | .pagingError => l.pagingError
  | .ready => l.ready

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (liveCr0 : Nat) (s : State) : Option (Nat × State) :=
  if (window kernel entry).length = 126 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 513) = expectedTargets l ∧
      entry + 639 = l.ready then
    let result := run liveCr0 s
    some (routePC l result.1, result.2)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (liveCr0 : Nat) (s : State) :
    linkedRun kernel entry l liveCr0 s =
      some (routePC l (run liveCr0 s).1, (run liveCr0 s).2) := by
  have certified : (window kernel entry).length = 126 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 513) = expectedTargets l ∧
      entry + 639 = l.ready :=
    ⟨linked.size, linked.bytes, linked.targets, linked.ready⟩
  simp [linkedRun, certified]

/-- Link the observable result to the original paging record. The caller
must supply the entry registers and valid memory mappings. -/
theorem linked_accepts {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (live : Nat) (s : State)
    (paging : StackPagingSeparate s) (fits : live < 2 ^ 64)
    (locals : s.rsp + 144 ≤ s.rbx ∨ s.rbx + 152 ≤ s.rsp + 128)
    (ranges : s.rbp + rangeBytes s ≤ s.rbx ∨ s.rbx + 152 ≤ s.rbp)
    (flag : s.rbp + rangeBytes s ≤ s.rsp + 128 ∨ s.rsp + 132 ≤ s.rbp)
    (ok : accepted live (readLE s.mem (s.r13 + 8) 8)) :
    ∃ out, linkedRun kernel entry l live s = some (entry + 639, out) ∧
      (∀ i, i < 152 → out.mem (s.rbx + i) = infoByte s live i) ∧
      (∀ i, i < rangeBytes s → out.mem (s.rbp + i) = 0) ∧
      readLE out.mem (s.rsp + 128) 4 = 1 ∧
      out.rax = 0 ∧ out.rcx = 0 ∧ out.rdi = s.rbp + rangeBytes s ∧ out.direction = false := by
  have h : accepted live (snapshotAfterSave s live) := by
    rwa [snapshot_stable s live paging]
  refine ⟨(run live s).2, ?_, accepted_output live s h fits locals ranges,
    accepted_ranges_zero live s h, accepted_safe_flag live s h flag, ?_⟩
  · rw [linked_refines linked, (ready_iff_snapshot live s paging).mpr ok, linked.ready]
    rfl
  · rw [accepted_initialization live s h]
    exact ⟨rfl, rfl, rfl, rfl⟩

theorem linked_rejects {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (live : Nat) (s : State)
    (paging : StackPagingSeparate s)
    (bad : ¬ accepted live (readLE s.mem (s.r13 + 8) 8)) :
    ∃ out, linkedRun kernel entry l live s = some (l.pagingError, out) ∧
      out.mem = writeLE s.mem (s.rsp + 136) 8 live := by
  rw [← snapshot_stable s live paging] at bad
  refine ⟨(run live s).2, ?_, rejected_memory live s bad⟩
  rw [linked_refines linked]
  cases r : (run live s).1 with
  | pagingError => rfl
  | ready => exact False.elim (bad ((ready_iff live s).mp r))

end ProjectAssembly.BootCacheCaptureCr0Init
