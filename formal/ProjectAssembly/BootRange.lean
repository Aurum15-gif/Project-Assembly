import ProjectAssembly.BootSection

namespace ProjectAssembly.BootRange

open ProjectAssembly.Ext4
open ProjectAssembly.Ext4.Validator

/-- From the cache-valid boundary to the shared epilogue. Includes the
owner/context/capacity branches, four record stores, count increment and
all five error status instructions. -/
def tailListing : List (List Nat) :=
  [[0x45, 0x85, 0xff],
   [0x74, 0x47],
   [0x48, 0x8b, 0x6b, 0x48],
   [0x48, 0x85, 0xed],
   [0x74, 0x4c],
   [0x48, 0x8b, 0x73, 0x60],
   [0x48, 0x85, 0xf6],
   [0x74, 0x43],
   [0x48, 0xf7, 0xc6, 0x07, 0x00, 0x00, 0x00],
   [0x75, 0x3a],
   [0x8b, 0x45, 0x08],
   [0x3b, 0x43, 0x68],
   [0x73, 0x40],
   [0x3d, 0x08, 0x02, 0x00, 0x00],
   [0x73, 0x39],
   [0x48, 0x6b, 0xd0, 0x18],
   [0x48, 0x01, 0xf2],
   [0x4c, 0x89, 0x22],
   [0x4c, 0x89, 0x6a, 0x08],
   [0x44, 0x89, 0x72, 0x10],
   [0x44, 0x89, 0x7a, 0x14],
   [0xff, 0x45, 0x08],
   [0x31, 0xc0],
   [0xeb, 0x21],
   [0xb8, 0x01, 0x00, 0x00, 0x00],
   [0xeb, 0x1a],
   [0xb8, 0x08, 0x00, 0x00, 0x00],
   [0xeb, 0x13],
   [0xb8, 0x02, 0x00, 0x00, 0x00],
   [0xeb, 0x0c],
   [0xb8, 0x07, 0x00, 0x00, 0x00],
   [0xeb, 0x05],
   [0xb8, 0x09, 0x00, 0x00, 0x00]]

def callListing : List (List Nat) :=
  [[0x48, 0x89, 0xdf],
   [0x4c, 0x89, 0xe6],
   [0x4c, 0x89, 0xea],
   [0x4c, 0x29, 0xe2],
   [0x44, 0x89, 0xf1],
   [0x45, 0x89, 0xf8],
   [0xe8, 0xe3, 0xfd, 0xff, 0xff]]

def tailImage := tailListing.flatten
def callImage := callListing.flatten

theorem certificate_matches :
    String.ofList ((tailListing ++ callListing).flatMap BootSection.renderLine) =
      (include_str "BootRange.hex") := by decide +kernel

theorem window_lengths : tailImage.length = 109 ∧ callImage.length = 23 := by
  decide +kernel

structure Linked (kernel : List Nat) (emitEntry sectionEntry : Nat) : Prop where
  tailBytes : (kernel.drop (emitEntry + 0x108)).take 109 = tailImage
  callBytes : (kernel.drop (sectionEntry + 0x7c)).take 23 = callImage
  callTarget : emitEntry + 0x21d = sectionEntry + 0x7c + 23

structure RangeRow where
  base : Nat
  length : Nat
  flags : Nat
  owner : Nat
  deriving DecidableEq, Repr

/-- Abstract nonaliasing record memory. Each slot represents a 24-byte
record with QWORD fields at offsets 0/8 and DWORD fields at 16/20.
Count is the DWORD at plan_info+8. Byte-level memory correspondence,
mappedness and ownership of these separate objects are premises. -/
structure PlanState where
  count : Nat
  rows : Nat → RangeRow

structure Context where
  planPointer : Nat
  rangesPointer : Nat
  capacity : Nat

def slotAddress (ctx : Context) (count : Nat) : Nat :=
  ctx.rangesPointer + 24 * count

def modifySlot (s : PlanState) (i : Nat) (f : RangeRow → RangeRow) : PlanState :=
  { s with rows := fun j => if j = i then f (s.rows j) else s.rows j }

/-- Store each field in instruction order, then publish the count.
The earlier guards supply the low-width register values; no physical
loads/stores or stack effects are represented by this abstraction. -/
def publish (s : PlanState) (row : RangeRow) : PlanState :=
  let a := modifySlot s s.count (fun r => { r with base := row.base })
  let b := modifySlot a s.count (fun r => { r with length := row.length })
  let c := modifySlot b s.count (fun r => { r with flags := row.flags })
  let d := modifySlot c s.count (fun r => { r with owner := row.owner })
  { d with count := s.count + 1 }

def executeTail (ctx : Context) (s : PlanState) (row : RangeRow) : Nat × PlanState :=
  if row.owner = 0 then (1, s)
  else if ctx.planPointer = 0 ∨ ctx.rangesPointer = 0 ∨ ctx.rangesPointer % 8 ≠ 0 then
    (2, s)
  else if ctx.capacity ≤ s.count ∨ 520 ≤ s.count then (9, s)
  else (0, publish s row)

def linkedTail (kernel : List Nat) (entry : Nat) (ctx : Context)
    (s : PlanState) (row : RangeRow) : Option (Nat × PlanState) :=
  if (kernel.drop (entry + 0x108)).take 109 = tailImage then
    some (executeTail ctx s row)
  else none

theorem publish_count (s : PlanState) (row : RangeRow) :
    (publish s row).count = s.count + 1 := rfl

theorem publish_row (s : PlanState) (row : RangeRow) :
    (publish s row).rows s.count = row := by
  cases row
  simp [publish, modifySlot]

theorem publish_preserves (s : PlanState) (row : RangeRow) (j : Nat)
    (other : j ≠ s.count) : (publish s row).rows j = s.rows j := by
  simp [publish, modifySlot, other]

theorem slot_geometry (ctx : Context) (s : PlanState)
    (capacity : s.count < ctx.capacity) (limit : s.count < 520)
    (noWrap : ctx.rangesPointer + 24 * ctx.capacity < word64Modulus) :
    slotAddress ctx s.count + 24 ≤ ctx.rangesPointer + 24 * ctx.capacity ∧
    slotAddress ctx s.count + 24 < word64Modulus ∧
    s.count + 1 < word32Modulus := by
  unfold slotAddress
  have h32 : 521 < word32Modulus := by decide
  omega

theorem linkedTail_success {kernel : List Nat} {emitEntry sectionEntry : Nat}
    (linked : Linked kernel emitEntry sectionEntry)
    (ctx : Context) (s : PlanState) (row : RangeRow)
    (owner : row.owner ≠ 0)
    (plan : ctx.planPointer ≠ 0) (ranges : ctx.rangesPointer ≠ 0)
    (align : ctx.rangesPointer % 8 = 0)
    (capacity : s.count < ctx.capacity) (limit : s.count < 520) :
    linkedTail kernel emitEntry ctx s row = some (0, publish s row) := by
  have cap : ¬ ctx.capacity ≤ s.count := by omega
  have lim : ¬ 520 ≤ s.count := by omega
  simp [linkedTail, linked.tailBytes, executeTail, owner, plan, ranges, align, cap, lim]

theorem linkedTail_owner_error {kernel : List Nat} {emitEntry sectionEntry : Nat}
    (linked : Linked kernel emitEntry sectionEntry)
    (ctx : Context) (s : PlanState) (row : RangeRow) (owner : row.owner = 0) :
    linkedTail kernel emitEntry ctx s row = some (1, s) := by
  simp [linkedTail, linked.tailBytes, executeTail, owner]

theorem linkedTail_context_error {kernel : List Nat} {emitEntry sectionEntry : Nat}
    (linked : Linked kernel emitEntry sectionEntry)
    (ctx : Context) (s : PlanState) (row : RangeRow)
    (owner : row.owner ≠ 0)
    (bad : ctx.planPointer = 0 ∨ ctx.rangesPointer = 0 ∨ ctx.rangesPointer % 8 ≠ 0) :
    linkedTail kernel emitEntry ctx s row = some (2, s) := by
  simp [linkedTail, linked.tailBytes, executeTail, owner, bad]

theorem linkedTail_capacity_error {kernel : List Nat} {emitEntry sectionEntry : Nat}
    (linked : Linked kernel emitEntry sectionEntry)
    (ctx : Context) (s : PlanState) (row : RangeRow)
    (owner : row.owner ≠ 0)
    (good : ¬ (ctx.planPointer = 0 ∨ ctx.rangesPointer = 0 ∨ ctx.rangesPointer % 8 ≠ 0))
    (bad : ctx.capacity ≤ s.count ∨ 520 ≤ s.count) :
    linkedTail kernel emitEntry ctx s row = some (9, s) := by
  simp [linkedTail, linked.tailBytes, executeTail, owner, good, bad]

/-- Final MOV/SUB/MOV/CALL setup in the section helper. The two external
descriptor/cache checks have already returned successfully. -/
def linkedEmitCall (kernel : List Nat) (entry lo hi flags owner : Nat) :
    Option (Nat × RangeRow) :=
  if (kernel.drop (entry + 0x7c)).take 23 = callImage then
    some (entry + 0x7c + 23 - 0x21d, ⟨lo, hi - lo, flags, owner⟩)
  else none

theorem linkedEmitCall_refines {kernel : List Nat} {emitEntry sectionEntry : Nat}
    (linked : Linked kernel emitEntry sectionEntry) (lo hi flags owner : Nat) :
    linkedEmitCall kernel sectionEntry lo hi flags owner =
      some (emitEntry, ⟨lo, hi - lo, flags, owner⟩) := by
  have h := linked.callTarget
  have eq : sectionEntry + 0x7c + 23 - 0x21d = emitEntry := by omega
  simp [linkedEmitCall, linked.callBytes, eq]

/-- Compose M530 with the final call setup and publication tail. This
is conditional on reaching the cache-valid boundary with the supplied
registers and separate abstract plan/array objects. The preceding
emit-range validation, descriptor/cache callbacks and physical memory
refinement remain open. No installed page table is claimed. -/
theorem linkedDataPublication {kernel : List Nat}
    {emitEntry sectionEntry planEntry dataOffset : Nat}
    (layout : KernelScratchLayout)
    (sectionLinked : BootSection.Linked kernel sectionEntry planEntry dataOffset layout.memoryEndOffset)
    (linked : Linked kernel emitEntry sectionEntry)
    (dataBeforeBss : dataOffset ≤ layout.bssStartOffset)
    (noCarry : layout.imageBase + layout.memoryEndOffset + 4095 < word64Modulus)
    (ctx : Context) (s : PlanState)
    (plan : ctx.planPointer ≠ 0) (ranges : ctx.rangesPointer ≠ 0)
    (align : ctx.rangesPointer % 8 = 0)
    (capacity : s.count < ctx.capacity) (limit : s.count < 520)
    (noWrap : ctx.rangesPointer + 24 * ctx.capacity < word64Modulus) :
    ∃ lo hi out, BootSection.linkedRound kernel sectionEntry
      (layout.imageBase + dataOffset) (layout.imageBase + layout.memoryEndOffset) =
        some (.ready lo hi) ∧
      linkedEmitCall kernel sectionEntry lo hi 5 0x4b444154 =
        some (emitEntry, ⟨lo, hi - lo, 5, 0x4b444154⟩) ∧
      linkedTail kernel emitEntry ctx s ⟨lo, hi - lo, 5, 0x4b444154⟩ = some (0, out) ∧
      out.count = s.count + 1 ∧
      out.rows s.count = ⟨lo, hi - lo, 5, 0x4b444154⟩ ∧
      (∀ j, j ≠ s.count → out.rows j = s.rows j) ∧
      lo ≤ layout.scratchAddress ∧ layout.scratchAddress + 4096 ≤ lo + (hi - lo) ∧
      slotAddress ctx s.count + 24 < word64Modulus := by
  obtain ⟨lo, hi, _call, round, _loAligned, _hiAligned, before, after⟩ :=
    BootSection.linkedDataScratchCoverage layout sectionLinked dataBeforeBss noCarry
  let row : RangeRow := ⟨lo, hi - lo, 5, 0x4b444154⟩
  have ownerNonzero : row.owner ≠ 0 := by
    change (0x4b444154 : Nat) ≠ 0
    decide
  have success := linkedTail_success linked ctx s row ownerNonzero plan ranges align capacity limit
  refine ⟨lo, hi, publish s row, round, linkedEmitCall_refines linked lo hi 5 0x4b444154,
    success, publish_count s row, publish_row s row, ?_, before, ?_, ?_⟩
  · intro j other
    exact publish_preserves s row j other
  · omega
  · exact (slot_geometry ctx s capacity limit noWrap).2.1

end ProjectAssembly.BootRange
