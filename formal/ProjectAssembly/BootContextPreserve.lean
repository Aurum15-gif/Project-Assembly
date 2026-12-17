import ProjectAssembly.BootContextInit

namespace ProjectAssembly.BootContextPreserve

open ProjectAssembly.Ext4
open ProjectAssembly.BootRange
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootAllocation
open ProjectAssembly.BootContextInit

/-- Agreement on all 120 bytes of the startup context. -/
def ContextAgreement (before after : ByteMemory) (address : Nat) : Prop :=
  ∀ a, address ≤ a → a < address + 120 → after a = before a

theorem agreement_trans {a b c : ByteMemory} {address : Nat}
    (ab : ContextAgreement a b address) (bc : ContextAgreement b c address) :
    ContextAgreement a c address := by
  intro p lo hi
  exact (bc p lo hi).trans (ab p lo hi)

theorem agreement_reads {before after : ByteMemory} {address : Nat}
    (agree : ContextAgreement before after address) :
    loadContext after address = loadContext before address ∧
    readLE after (address + 108) 4 = readLE before (address + 108) 4 := by
  have p : readLE after (address + 72) 8 = readLE before (address + 72) 8 := by
    apply readLE_congr
    intro a lo hi
    exact agree a (by omega) (by omega)
  have r : readLE after (address + 96) 8 = readLE before (address + 96) 8 := by
    apply readLE_congr
    intro a lo hi
    exact agree a (by omega) (by omega)
  have c : readLE after (address + 104) 4 = readLE before (address + 104) 4 := by
    apply readLE_congr
    intro a lo hi
    exact agree a (by omega) (by omega)
  have f : readLE after (address + 108) 4 = readLE before (address + 108) 4 := by
    apply readLE_congr
    intro a lo hi
    exact agree a (by omega) (by omega)
  exact ⟨by simp [loadContext, p, r, c], f⟩

/-- The six certified PUSH stores cannot touch the context when the
emitter's complete frame lies inside the checked startup stack. -/
theorem save_preservesContext (layout : Layout) (imageBase : Nat)
    (m : ByteMemory) (sp : Nat) (r : SavedRegisters)
    (room : imageBase + layout.stackBottom + 56 ≤ sp) :
    ContextAgreement m (saveBytes m sp r) (imageBase + layout.contextOffset) := by
  have contextStack := (contextSeparated layout imageBase).2.2
  intro a _lo hi
  exact saveBytes_outside m sp r a (Or.inl (by omega)) (by omega)

/-- The certified record writes and count INC cannot modify any byte of
the context allocation: the plan is below it and the array above it. -/
theorem publish_preservesContext (layout : Layout) (imageBase : Nat)
    (m : ByteMemory) (s : PlanState) (row : RangeRow) :
    ContextAgreement m (publishBytes m (bootContext layout imageBase) s row)
      (imageBase + layout.contextOffset) := by
  obtain ⟨planBefore, arrayAfter, _stackAfter⟩ := contextSeparated layout imageBase
  intro a lo hi
  change publishAt m (slotAddress (bootContext layout imageBase) s.count)
    ((bootContext layout imageBase).planPointer + 8) s.count row a = m a
  apply publishAt_outside
  · apply Or.inl
    change a < imageBase + layout.arrayOffset + 24 * s.count
    omega
  · apply Or.inr
    change imageBase + layout.planOffset + 8 + 4 ≤ a
    omega

/-- A single modeled emit-range execution preserves all context bytes,
not just the fields currently consumed by the publication tail. The
linked save, tail and return results are those of M536. The entry
snapshot must already contain the context established by M537. The
guard boundary, intervening planner/callback execution and physical
mapping/nonaliasing are still separate obligations. -/
theorem linkedStaticContextPreserved {kernel : List Nat} {entry sectionEntry : Nat}
    (tailLinked : BootRange.Linked kernel entry sectionEntry)
    (stackLinked : BootRangeStack.Linked kernel entry)
    (layout : Layout) (imageBase : Nat) (m : ByteMemory) (s : PlanState)
    (row : RangeRow) (sp : Nat) (r : SavedRegisters) (width : SavedWidth r)
    (encoded : PlanBytes m (bootContext layout imageBase) s)
    (contextLoaded : loadContext m (imageBase + layout.contextOffset) =
      bootContext layout imageBase)
    (flags : readLE m (imageBase + layout.contextOffset + 108) 4 = 1)
    (baseAlign : imageBase % 16 = 0)
    (imageBound : imageBase + layout.bssEnd < word64Modulus)
    (room : imageBase + layout.stackBottom + 56 ≤ sp)
    (top : sp + 8 ≤ imageBase + layout.stackTop)
    (abi : sp % 16 = 8) (owner : row.owner ≠ 0) (limit : s.count < 520) :
    let ctx := bootContext layout imageBase
    let address := imageBase + layout.contextOffset
    let saved := saveBytes m sp r
    let out := publishBytes saved ctx s row
    linkedSave kernel entry (wordView m) sp r =
      some (sp - 56, saveWords (wordView m) sp r) ∧
    loadContext saved address = ctx ∧
    readLE saved (address + 108) 4 = 1 ∧
    readLE saved (ctx.planPointer + 8) 4 = s.count ∧
    linkedTail kernel entry (loadContext saved address) s row = some (0, publish s row) ∧
    PlanBytes out ctx (publish s row) ∧
    ContextAgreement m out address ∧
    loadContext out address = ctx ∧
    readLE out (address + 108) 4 = 1 ∧
    linkedRestore kernel entry (wordView out) (sp - 56) =
      some ⟨sp + 8, readLE m sp 8, r⟩ ∧ sp + 8 < word64Modulus := by
  let ctx := bootContext layout imageBase
  let address := imageBase + layout.contextOffset
  let saved := saveBytes m sp r
  let out := publishBytes saved ctx s row
  obtain ⟨save, count, tail, bytes, restored, stackBound⟩ :=
    linkedStaticPublicationFrame tailLinked stackLinked layout imageBase m s row sp r width
      encoded baseAlign imageBound room top abi owner limit
  have saveAgree : ContextAgreement m saved address :=
    save_preservesContext layout imageBase m sp r room
  have outAgree : ContextAgreement m out address :=
    agreement_trans saveAgree (publish_preservesContext layout imageBase saved s row)
  have savedReads := agreement_reads saveAgree
  have outReads := agreement_reads outAgree
  have loaded : loadContext saved address = ctx := savedReads.1.trans contextLoaded
  have savedFlags : readLE saved (address + 108) 4 = 1 := savedReads.2.trans flags
  have loadedTail : linkedTail kernel entry (loadContext saved address) s row =
      some (0, publish s row) := by
    rw [loaded]
    exact tail
  exact ⟨save, loaded, savedFlags, count, loadedTail, bytes, outAgree,
    outReads.1.trans contextLoaded, outReads.2.trans flags, restored, stackBound⟩

/-- The initialization certificate supplies the context values for the
emission model, without requiring a separate symbolic pointer equality.
This composition is over the stated slices, not a continuous execution
of the planner; the unmodeled interval must preserve the input snapshot. -/
theorem linkedInitializedContextPreserved {kernel : List Nat}
    {startup planner entry sectionEntry : Nat} {layout : Layout}
    (initLinked : BootContextInit.Linked kernel startup planner layout)
    (tailLinked : BootRange.Linked kernel entry sectionEntry)
    (stackLinked : BootRangeStack.Linked kernel entry)
    (imageBase : Nat) (m : ByteMemory) (s : PlanState)
    (row : RangeRow) (sp : Nat) (r : SavedRegisters) (width : SavedWidth r)
    (encoded : PlanBytes m (bootContext layout imageBase) s)
    (baseAlign : imageBase % 16 = 0)
    (imageBound : imageBase + layout.bssEnd < word64Modulus)
    (room : imageBase + layout.stackBottom + 56 ≤ sp)
    (top : sp + 8 ≤ imageBase + layout.stackTop)
    (abi : sp % 16 = 8) (owner : row.owner ≠ 0) (limit : s.count < 520) :
    let ctx := bootContext layout imageBase
    let address := imageBase + layout.contextOffset
    let initialized := initContextBytes m address ctx.planPointer ctx.rangesPointer
    let saved := saveBytes initialized sp r
    let out := publishBytes saved ctx s row
    linkedSetup kernel m imageBase startup =
      some (initialized, address, imageBase + planner) ∧
    linkedTail kernel entry (loadContext saved address) s row = some (0, publish s row) ∧
    PlanBytes out ctx (publish s row) ∧
    ContextAgreement initialized out address ∧
    loadContext out address = ctx ∧
    readLE out (address + 108) 4 = 1 ∧
    linkedRestore kernel entry (wordView out) (sp - 56) =
      some ⟨sp + 8, readLE initialized sp 8, r⟩ := by
  obtain ⟨setup, loaded, flags, initPlan⟩ :=
    linkedStartupContext initLinked m imageBase s imageBound encoded
  obtain ⟨_save, _loaded, _flags, _count, tail, bytes, agree, outLoad, outFlags,
    restored, _stackBound⟩ :=
    linkedStaticContextPreserved tailLinked stackLinked layout imageBase
      (initContextBytes m (imageBase + layout.contextOffset)
        (bootContext layout imageBase).planPointer (bootContext layout imageBase).rangesPointer)
      s row sp r width initPlan loaded flags baseAlign imageBound room top abi owner limit
  exact ⟨setup, tail, bytes, agree, outLoad, outFlags, restored⟩

end ProjectAssembly.BootContextPreserve
