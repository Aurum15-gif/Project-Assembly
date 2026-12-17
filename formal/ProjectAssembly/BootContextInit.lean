import ProjectAssembly.BootAllocation

namespace ProjectAssembly.BootContextInit

open ProjectAssembly.Ext4
open ProjectAssembly.BootRange
open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootAllocation

/-- Final startup context initialization: two LEA/MOV pairs, the
capacity/flags DWORD stores, context LEA and relative planner CALL. -/
def listing : List (List Nat) :=
  [[0x48, 0x8d, 0x05, 0x7b, 0x0d, 0x1c, 0x00],
   [0x48, 0x89, 0x05, 0x6c, 0x0e, 0x1c, 0x00],
   [0x48, 0x8d, 0x05, 0x9d, 0x0e, 0x1c, 0x00],
   [0x48, 0x89, 0x05, 0x76, 0x0e, 0x1c, 0x00],
   [0xc7, 0x05, 0x74, 0x0e, 0x1c, 0x00, 0x08, 0x02, 0x00, 0x00],
   [0xc7, 0x05, 0x6e, 0x0e, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00],
   [0x48, 0x8d, 0x3d, 0xfb, 0x0d, 0x1c, 0x00],
   [0xe8, 0xb2, 0xc7, 0x03, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootContextInit.hex") := by decide +kernel

theorem image_length : image.length = 60 := by decide +kernel

def setupStart (entry : Nat) : Nat := entry + 0xb9e

/-- Checked in the final image, including every RIP-relative destination.
The allocator layout is the same layout used by M536. -/
structure Linked (kernel : List Nat) (entry planner : Nat) (layout : Layout) : Prop where
  bytes : (kernel.drop (setupStart entry)).take 60 = image
  planLEA : setupStart entry + 7 + 0x1c0d7b = layout.planOffset
  planStore : setupStart entry + 14 + 0x1c0e6c = layout.contextOffset + 72
  arrayLEA : setupStart entry + 21 + 0x1c0e9d = layout.arrayOffset
  arrayStore : setupStart entry + 28 + 0x1c0e76 = layout.contextOffset + 96
  capacityStore : setupStart entry + 38 + 0x1c0e74 = layout.contextOffset + 104
  flagsStore : setupStart entry + 48 + 0x1c0e6e = layout.contextOffset + 108
  contextLEA : setupStart entry + 55 + 0x1c0dfb = layout.contextOffset
  callTarget : setupStart entry + 60 + 0x3c7b2 = planner

def writeFields (m : ByteMemory) (plan array planField arrayField capField flagField : Nat) :
    ByteMemory :=
  let a := writeLE m planField 8 plan
  let b := writeLE a arrayField 8 array
  let c := writeLE b capField 4 520
  writeLE c flagField 4 1

def initContextBytes (m : ByteMemory) (context plan array : Nat) : ByteMemory :=
  writeFields m plan array (context + 72) (context + 96)
    (context + 104) (context + 108)

/-- Model the certified RIP-relative instructions in order. Return
the resulting bytes, the RDI argument and the near CALL destination.
CALL's stack effect, other startup instructions and intervening planner
execution are not represented here. -/
def executeSetup (m : ByteMemory) (imageBase entry : Nat) : ByteMemory × Nat × Nat :=
  let pc := setupStart entry
  (writeFields m (imageBase + (pc + 7 + 0x1c0d7b))
    (imageBase + (pc + 21 + 0x1c0e9d))
    (imageBase + (pc + 14 + 0x1c0e6c))
    (imageBase + (pc + 28 + 0x1c0e76))
    (imageBase + (pc + 38 + 0x1c0e74))
    (imageBase + (pc + 48 + 0x1c0e6e)),
   imageBase + (pc + 55 + 0x1c0dfb), imageBase + (pc + 60 + 0x3c7b2))

def linkedSetup (kernel : List Nat) (m : ByteMemory) (imageBase entry : Nat) :
    Option (ByteMemory × Nat × Nat) :=
  if (kernel.drop (setupStart entry)).take 60 = image then
    some (executeSetup m imageBase entry)
  else none

theorem linkedSetup_refines {kernel : List Nat} {entry planner : Nat} {layout : Layout}
    (linked : Linked kernel entry planner layout) (m : ByteMemory) (imageBase : Nat) :
    linkedSetup kernel m imageBase entry =
      some (initContextBytes m (imageBase + layout.contextOffset)
        (imageBase + layout.planOffset) (imageBase + layout.arrayOffset),
        imageBase + layout.contextOffset, imageBase + planner) := by
  simp [linkedSetup, linked.bytes, executeSetup, initContextBytes, linked.planLEA,
    linked.planStore, linked.arrayLEA, linked.arrayStore, linked.capacityStore,
    linked.flagsStore, linked.contextLEA, linked.callTarget, Nat.add_assoc]

theorem readLE_writeLE_separate (m : ByteMemory) (address width value dest size : Nat)
    (separate : address + width ≤ dest ∨ dest + size ≤ address) :
    readLE (writeLE m dest size value) address width = readLE m address width := by
  apply readLE_congr
  intro a lo hi
  exact writeLE_outside m dest size value a (by omega)

/-- These are precisely the QWORD/QWORD/DWORD loads of the M531 tail.
The adjacent flags DWORD must not be included in the capacity load. -/
def loadContext (m : ByteMemory) (context : Nat) : Context :=
  ⟨readLE m (context + 72) 8, readLE m (context + 96) 8,
    readLE m (context + 104) 4⟩

theorem initialize_reads (m : ByteMemory) (context plan array : Nat)
    (planWidth : plan < 256 ^ 8) (arrayWidth : array < 256 ^ 8) :
    loadContext (initContextBytes m context plan array) context = ⟨plan, array, 520⟩ ∧
    readLE (initContextBytes m context plan array) (context + 108) 4 = 1 := by
  have p : readLE (initContextBytes m context plan array) (context + 72) 8 = plan := by
    unfold initContextBytes writeFields
    rw [readLE_writeLE_separate _ _ _ _ _ _ (by omega),
      readLE_writeLE_separate _ _ _ _ _ _ (by omega),
      readLE_writeLE_separate _ _ _ _ _ _ (by omega)]
    exact readLE_writeLE m (context + 72) 8 plan planWidth
  have a : readLE (initContextBytes m context plan array) (context + 96) 8 = array := by
    unfold initContextBytes writeFields
    rw [readLE_writeLE_separate _ _ _ _ _ _ (by omega),
      readLE_writeLE_separate _ _ _ _ _ _ (by omega)]
    exact readLE_writeLE _ (context + 96) 8 array arrayWidth
  have c : readLE (initContextBytes m context plan array) (context + 104) 4 = 520 := by
    unfold initContextBytes writeFields
    rw [readLE_writeLE_separate _ _ _ _ _ _ (by omega)]
    exact readLE_writeLE _ (context + 104) 4 520 (by decide)
  have f : readLE (initContextBytes m context plan array) (context + 108) 4 = 1 := by
    unfold initContextBytes writeFields
    exact readLE_writeLE _ (context + 108) 4 1 (by decide)
  exact ⟨by simp [loadContext, p, a, c], f⟩

theorem initialize_outside (m : ByteMemory) (context plan array address : Nat)
    (outside : address < context ∨ context + 120 ≤ address) :
    initContextBytes m context plan array address = m address := by
  unfold initContextBytes writeFields
  rw [writeLE_outside _ _ _ _ _ (by omega),
    writeLE_outside _ _ _ _ _ (by omega),
    writeLE_outside _ _ _ _ _ (by omega),
    writeLE_outside _ _ _ _ _ (by omega)]

/-- The linked startup slice writes the intended context, with exact
widths and no disturbance to the plan or range-array byte encoding.
Later reads require that the planner and callbacks preserve those fields.
This theorem stops at CALL setup; it does not claim the runtime stack
position, hardware mappings, or execution of the planner. -/
theorem linkedStartupContext {kernel : List Nat} {entry planner : Nat} {layout : Layout}
    (linked : Linked kernel entry planner layout) (m : ByteMemory)
    (imageBase : Nat) (s : PlanState)
    (imageBound : imageBase + layout.bssEnd < word64Modulus)
    (encoded : PlanBytes m (bootContext layout imageBase) s) :
    let ctx := bootContext layout imageBase
    let context := imageBase + layout.contextOffset
    let out := initContextBytes m context ctx.planPointer ctx.rangesPointer
    linkedSetup kernel m imageBase entry = some (out, context, imageBase + planner) ∧
    loadContext out context = ctx ∧ readLE out (context + 108) 4 = 1 ∧
    PlanBytes out ctx s := by
  let ctx := bootContext layout imageBase
  let context := imageBase + layout.contextOffset
  let out := initContextBytes m context ctx.planPointer ctx.rangesPointer
  have planOrder := layout.planBeforeContext
  have contextOrder := layout.contextBeforeArray
  have arrayOrder := layout.arrayBeforeStack
  have stackSize := layout.stackSize
  have stackEnd := layout.stackInside
  have planWidth : ctx.planPointer < 256 ^ 8 := by
    change imageBase + layout.planOffset < word64Modulus
    omega
  have arrayWidth : ctx.rangesPointer < 256 ^ 8 := by
    change imageBase + layout.arrayOffset < word64Modulus
    omega
  have reads := initialize_reads m context ctx.planPointer ctx.rangesPointer planWidth arrayWidth
  have fields : loadContext out context = ctx := reads.1
  have flags : readLE out (context + 108) 4 = 1 := reads.2
  have unchanged : PlanBytes out ctx s := by
    constructor
    · intro i hi
      have outside : ctx.planPointer + 8 + i < context := by
        change imageBase + layout.planOffset + 8 + i < imageBase + layout.contextOffset
        omega
      exact (initialize_outside m context ctx.planPointer ctx.rangesPointer
        (ctx.planPointer + 8 + i) (Or.inl outside)).trans (encoded.countBytes i hi)
    · intro j hj i hi
      have outside : context + 120 ≤ slotAddress ctx j + i := by
        change imageBase + layout.contextOffset + 120 ≤ imageBase + layout.arrayOffset + 24 * j + i
        omega
      exact (initialize_outside m context ctx.planPointer ctx.rangesPointer
        (slotAddress ctx j + i) (Or.inr outside)).trans (encoded.rowBytes j hj i hi)
  exact ⟨linkedSetup_refines linked m imageBase, fields, flags, unchanged⟩

end ProjectAssembly.BootContextInit
