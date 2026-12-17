import ProjectAssembly.BootRangeByteStack

namespace ProjectAssembly.BootAllocation

open ProjectAssembly.Ext4
open ProjectAssembly.BootRange
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack

/-- Linker-relative offsets of the four fixed allocations in kernel/entry.asm.
The native artifact checker verifies the actual BSS symbols, exact extents
(88, 120, 520*24, 16384 bytes), alignments and ordering. These are external
certificate facts, not a proof of the linker or of current page mappings. -/
structure Layout where
  bssStart : Nat
  bssEnd : Nat
  planOffset : Nat
  contextOffset : Nat
  arrayOffset : Nat
  stackBottom : Nat
  stackTop : Nat
  bssPositive : 0 < bssStart
  planInside : bssStart ≤ planOffset
  planBeforeContext : planOffset + 88 ≤ contextOffset
  contextBeforeArray : contextOffset + 120 ≤ arrayOffset
  arrayBeforeStack : arrayOffset + 12480 ≤ stackBottom
  stackSize : stackTop = stackBottom + 16384
  stackInside : stackTop ≤ bssEnd
  planAligned : planOffset % 16 = 0
  contextAligned : contextOffset % 16 = 0
  arrayAligned : arrayOffset % 16 = 0
  stackAligned : stackBottom % 16 = 0

/-- The concrete values intended by the startup context initialization.
Their correspondence to the context loads is still a runtime premise. -/
def bootContext (layout : Layout) (imageBase : Nat) : Context :=
  ⟨imageBase + layout.planOffset, imageBase + layout.arrayOffset, 520⟩

/-- For a frame contained in the actual startup stack allocation, the
linked allocation certificate suffices for all output-memory separation
and address-bound obligations of M535. No physical aliasing or mapping
claim follows from virtual interval separation alone. -/
theorem allocationPremises (layout : Layout) (imageBase sp : Nat)
    (baseAlign : imageBase % 16 = 0)
    (imageBound : imageBase + layout.bssEnd < word64Modulus)
    (room : imageBase + layout.stackBottom + 56 ≤ sp)
    (top : sp + 8 ≤ imageBase + layout.stackTop) :
    let ctx := bootContext layout imageBase
    CountSeparate ctx ∧ PlanFrameSeparate ctx sp ∧
    56 ≤ sp ∧ sp + 8 < word64Modulus ∧
    ctx.planPointer ≠ 0 ∧ ctx.rangesPointer ≠ 0 ∧
    ctx.rangesPointer % 8 = 0 ∧
    ctx.rangesPointer + 24 * ctx.capacity < word64Modulus ∧
    ctx.planPointer + 12 < word64Modulus := by
  have positive := layout.bssPositive
  have inside := layout.planInside
  have planOrder := layout.planBeforeContext
  have contextOrder := layout.contextBeforeArray
  have arrayOrder := layout.arrayBeforeStack
  have stackSize := layout.stackSize
  have stackInside := layout.stackInside
  have arrayAlign := layout.arrayAligned
  refine ⟨?_, ?_, by omega, by omega, ?_, ?_, ?_, ?_, ?_⟩
  · apply Or.inr
    change imageBase + layout.planOffset + 12 ≤ imageBase + layout.arrayOffset
    omega
  · constructor
    · apply Or.inl
      change imageBase + layout.arrayOffset + 24 * 520 ≤ sp - 48
      omega
    · apply Or.inl
      change imageBase + layout.planOffset + 12 ≤ sp - 48
      omega
  · change imageBase + layout.planOffset ≠ 0
    omega
  · change imageBase + layout.arrayOffset ≠ 0
    omega
  · change (imageBase + layout.arrayOffset) % 8 = 0
    omega
  · change imageBase + layout.arrayOffset + 24 * 520 < word64Modulus
    omega
  · change imageBase + layout.planOffset + 12 < word64Modulus
    omega

/-- The entire context allocation is also disjoint from the output
objects and the whole stack allocation. This addresses the context
loads' virtual footprint, not the validity of loaded pointer values. -/
theorem contextSeparated (layout : Layout) (imageBase : Nat) :
    imageBase + layout.planOffset + 88 ≤ imageBase + layout.contextOffset ∧
    imageBase + layout.contextOffset + 120 ≤ imageBase + layout.arrayOffset ∧
    imageBase + layout.contextOffset + 120 ≤ imageBase + layout.stackBottom := by
  have plan := layout.planBeforeContext
  have context := layout.contextBeforeArray
  have array := layout.arrayBeforeStack
  omega

/-- Instantiate M535 for the linked startup allocation. The equality of
the runtime context fields to bootContext and the actual RSP bounds are
still required at the call boundary. -/
theorem linkedStaticPublicationFrame {kernel : List Nat} {entry sectionEntry : Nat}
    (tailLinked : BootRange.Linked kernel entry sectionEntry)
    (stackLinked : BootRangeStack.Linked kernel entry)
    (layout : Layout) (imageBase : Nat) (m : ByteMemory) (s : PlanState)
    (row : RangeRow) (sp : Nat) (r : SavedRegisters) (width : SavedWidth r)
    (encoded : PlanBytes m (bootContext layout imageBase) s)
    (baseAlign : imageBase % 16 = 0)
    (imageBound : imageBase + layout.bssEnd < word64Modulus)
    (room : imageBase + layout.stackBottom + 56 ≤ sp)
    (top : sp + 8 ≤ imageBase + layout.stackTop)
    (abi : sp % 16 = 8) (owner : row.owner ≠ 0) (limit : s.count < 520) :
    let ctx := bootContext layout imageBase
    let saved := saveBytes m sp r
    let out := publishBytes saved ctx s row
    linkedSave kernel entry (wordView m) sp r =
      some (sp - 56, saveWords (wordView m) sp r) ∧
    readLE saved (ctx.planPointer + 8) 4 = s.count ∧
    linkedTail kernel entry ctx s row = some (0, publish s row) ∧
    PlanBytes out ctx (publish s row) ∧
    linkedRestore kernel entry (wordView out) (sp - 56) =
      some ⟨sp + 8, readLE m sp 8, r⟩ ∧ sp + 8 < word64Modulus := by
  obtain ⟨countSep, frameSep, stackRoom, stackWrap, plan, ranges, align, noWrap, countWrap⟩ :=
    allocationPremises layout imageBase sp baseAlign imageBound room top
  exact linkedBytePublicationFrame tailLinked stackLinked m (bootContext layout imageBase)
    s row sp r width encoded countSep frameSep stackRoom abi stackWrap owner plan ranges
    align limit limit noWrap countWrap

end ProjectAssembly.BootAllocation
