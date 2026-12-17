import ProjectAssembly.BootCacheCaptureCpuPaging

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

def displacementPositions : List Nat := [31, 42, 54]

def byte (raw : List Nat) (p : Nat) : Nat := (raw[p]?).getD 0

def dword (raw : List Nat) (p : Nat) : Nat :=
  byte raw p + 256 * byte raw (p + 1) +
    65536 * byte raw (p + 2) + 16777216 * byte raw (p + 3)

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

def expectedRoute (live snapshot : Nat) : Route :=
  if maskedCr0 live ≠ maskedCr0 snapshot then .pagingError
  else if (maskedCr0 live &&& 0x80000000) = 0 then .pagingError
  else if (maskedCr0 live &&& 0x60000000) ≠ 0 then .pagingError
  else .ready

def snapshotAfterSave (s : State) (liveCr0 : Nat) : Nat :=
  readLE (writeLE s.mem (s.rsp + 136) 8 liveCr0) (s.r13 + 8) 8

def clearBytes (m : ByteMemory) (address width : Nat) : ByteMemory :=
  fun a => if address ≤ a ∧ a < address + width then 0 else m a

/-- The guard's first store saves live CR0 in CAP_CR0. The remaining
fields record the masked operands and CMP flags. The stack slot must not
overlap PAGING_INFO.cr0. -/
def guardState (s : State) (liveCr0 : Nat) : State :=
  let saved := writeLE s.mem (s.rsp + 136) 8 liveCr0
  let snapshot := readLE saved (s.r13 + 8) 8
  let maskedLive := maskedCr0 liveCr0
  let maskedSnapshot := maskedCr0 snapshot
  let withMemory := {s with mem := saved}
  let withRax := {withMemory with rax := maskedLive}
  let withRdx := {withRax with rdx := maskedSnapshot}
  let withMask := {withRdx with rcx := 0xe0000000}
  let withCarry := {withMask with carry := decide (maskedLive < maskedSnapshot)}
  {withCarry with zero := decide (maskedLive = maskedSnapshot)}

/-- Clear the 152-byte CACHE_POLICY_INFO record, then publish its ranges
pointer, capacity, and physical width. -/
def outputBeforeSnapshot (s : State) : ByteMemory :=
  let cleared := clearBytes s.mem s.rbx 152
  let ranges := writeLE cleared (s.rbx + 24) 8 s.rbp
  let capacity := writeLE ranges (s.rbx + 16) 4 (s.r15 % (2 ^ 32))
  writeLE capacity (s.rbx + 8) 4 (s.r14 % (2 ^ 32))

/-- Reload the saved CR0 into CACHE_POLICY_INFO, set CAP_INFO_SAFE, then
zero 3*capacity QWORDs (24*capacity bytes) in caller range storage. -/
def initializedMemory (s : State) : ByteMemory :=
  let beforeSnapshot := outputBeforeSnapshot s
  let withSnapshot := writeLE beforeSnapshot (s.rbx + 144) 8
    (readLE beforeSnapshot (s.rsp + 136) 8)
  let withSafeFlag := writeLE withSnapshot (s.rsp + 128) 4 1
  clearBytes withSafeFlag s.rbp (8 * (3 * (s.r15 % (2 ^ 32))))

/-- Big-step semantics of the accepted-path initialization suffix. The
linked typed listing fixes the exact instruction sequence and encodings. -/
def initializeState (s : State) : State :=
  let withMemory := {s with mem := initializedMemory s}
  let withRax := {withMemory with rax := 0}
  let withRcx := {withRax with rcx := 0}
  let withRdi := {withRcx with rdi := s.rbp + 8 * (3 * (s.r15 % (2 ^ 32)))}
  let withCarry := {withRdi with carry := false}
  let withZero := {withCarry with zero := true}
  {withZero with direction := false}

/-- The linked CR0 guards reject a mismatched PG/CD/NW snapshot, missing
CR0.PG, or either CR0.CD/CR0.NW bit. Only acceptance reaches initialization. -/
def run (liveCr0 : Nat) (s : State) : Route × State :=
  let guarded := guardState s liveCr0
  match expectedRoute liveCr0 (snapshotAfterSave s liveCr0) with
  | .pagingError => (.pagingError, guarded)
  | .ready => (.ready, initializeState guarded)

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

theorem execution_route (liveCr0 : Nat) (s : State) :
    (run liveCr0 s).1 =
      expectedRoute liveCr0 (snapshotAfterSave s liveCr0) := by
  simp [run]

theorem ready_iff (liveCr0 : Nat) (s : State) :
    (run liveCr0 s).1 = .ready ↔
      accepted liveCr0 (snapshotAfterSave s liveCr0) := by
  rw [execution_route]
  by_cases same : maskedCr0 liveCr0 = maskedCr0 (snapshotAfterSave s liveCr0)
  · by_cases pgZero : (maskedCr0 liveCr0 &&& 0x80000000) = 0
    · simp [expectedRoute, accepted, maskedCr0, same, pgZero]
    · by_cases cdZero : (maskedCr0 liveCr0 &&& 0x60000000) = 0
      · simp [expectedRoute, accepted, maskedCr0, same, pgZero, cdZero]
      · simp [expectedRoute, accepted, maskedCr0, same, pgZero, cdZero]
  · simp [expectedRoute, accepted, maskedCr0, same]

theorem ready_iff_snapshot (liveCr0 : Nat) (s : State)
    (separate : StackPagingSeparate s) :
    (run liveCr0 s).1 = .ready ↔
      accepted liveCr0 (readLE s.mem (s.r13 + 8) 8) := by
  rw [ready_iff, snapshot_stable s liveCr0 separate]

theorem accepted_initialization (liveCr0 : Nat) (s : State)
    (h : accepted liveCr0 (snapshotAfterSave s liveCr0)) :
    (run liveCr0 s).2.mem = initializedMemory (guardState s liveCr0) := by
  rcases h with ⟨same, pg, cdnw⟩
  have ready : expectedRoute liveCr0 (snapshotAfterSave s liveCr0) = .ready := by
    simp [expectedRoute, maskedCr0, same, pg, cdnw]
  simp [run, ready, initializeState]

theorem rejected_memory (liveCr0 : Nat) (s : State)
    (h : ¬ accepted liveCr0 (snapshotAfterSave s liveCr0)) :
    (run liveCr0 s).2.mem =
      writeLE s.mem (s.rsp + 136) 8 liveCr0 := by
  have rejected : expectedRoute liveCr0 (snapshotAfterSave s liveCr0) = .pagingError := by
    by_cases same : maskedCr0 liveCr0 = maskedCr0 (snapshotAfterSave s liveCr0)
    · by_cases pgZero : (maskedCr0 liveCr0 &&& 0x80000000) = 0
      · simp [expectedRoute, maskedCr0, same, pgZero]
      · by_cases cdZero : (maskedCr0 liveCr0 &&& 0x60000000) = 0
        · exact False.elim (h ⟨same, pgZero, cdZero⟩)
        · simp [expectedRoute, maskedCr0, same, pgZero, cdZero]
    · simp [expectedRoute, maskedCr0, same]
  simp [run, rejected, guardState]

def StackOutputSeparate (s : State) : Prop :=
  s.rsp + 144 ≤ s.rbx ∨ s.rbx + 152 ≤ s.rsp + 136

theorem rejected_output_unchanged (liveCr0 : Nat) (s : State)
    (h : ¬ accepted liveCr0 (snapshotAfterSave s liveCr0))
    (separate : StackOutputSeparate s) (i : Nat) (hi : i < 152) :
    (run liveCr0 s).2.mem (s.rbx + i) = s.mem (s.rbx + i) := by
  rw [rejected_memory liveCr0 s h]
  exact writeLE_outside s.mem (s.rsp + 136) 8 liveCr0 (s.rbx + i) (by
    rcases separate with before | after
    · exact Or.inr (by omega)
    · exact Or.inl (by omega))

theorem accepted_ranges_zero (liveCr0 : Nat) (s : State)
    (h : accepted liveCr0 (snapshotAfterSave s liveCr0))
    (i : Nat) (hi : i < 8 * (3 * (s.r15 % (2 ^ 32)))) :
    (run liveCr0 s).2.mem (s.rbp + i) = 0 := by
  rw [accepted_initialization liveCr0 s h]
  have lo : s.rbp ≤ s.rbp + i := by omega
  have upper : s.rbp + i < s.rbp + 8 * (3 * (s.r15 % (2 ^ 32))) := by omega
  simp [initializedMemory, clearBytes, guardState, lo, upper]

def routePC (l : Layout) : Route → Nat
  | .pagingError => l.pagingError
  | .ready => l.ready

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (liveCr0 : Nat) (s : State) : Option (Nat × State) :=
  if (window kernel entry).length = 126 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 513) = expectedTargets l ∧
      entry + 639 = l.ready then
    let result := run liveCr0 listing s
    some (routePC l result.1, result.2)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (liveCr0 : Nat) (s : State) :
    linkedRun kernel entry l liveCr0 s =
      some (routePC l (run liveCr0 listing s).1, (run liveCr0 listing s).2) := by
  have certified : (window kernel entry).length = 126 ∧
      normalized (window kernel entry) = image ∧
      destinations (window kernel entry) (entry + 513) = expectedTargets l ∧
      entry + 639 = l.ready :=
    ⟨linked.size, linked.bytes, linked.targets, linked.ready⟩
  simp [linkedRun, certified]

end ProjectAssembly.BootCacheCaptureCr0Init
