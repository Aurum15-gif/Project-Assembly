import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfInterpreterEntryStore

open ProjectAssembly.BootRangeBytes

/-- NASM encoding of MOV [RIP+disp32],RAX. The artifact verifier separately
checks that disp32 resolves to ELF64_PROCESS_STATE.entry_point. -/
def entryStoreListing : List (List Nat) :=
  [[0x48, 0x89, 0x05, 0x00, 0x00, 0x00, 0x00]]

def entryStoreImage : List Nat := entryStoreListing.flatten

theorem certificate_matches :
    String.ofList (entryStoreListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfInterpreterEntryStore.hex") := by
  decide +kernel

theorem window_length : entryStoreImage.length = 7 := by
  decide +kernel

structure Linked (kernel : List Nat) (storeOffset : Nat) : Prop where
  storeBytes : (kernel.drop storeOffset).take 7 = entryStoreImage

/-- Abstract effect of the linked RIP-relative store. The linker displacement
is checked against the process-state field by verify_artifacts.py. -/
def executeEntryStore (memory : ByteMemory) (processStateBase value : Nat) : ByteMemory :=
  writeLE memory (processStateBase + 24) 8 value

def executeCertifiedInstruction (instruction : List Nat)
    (memory : ByteMemory) (processStateBase value : Nat) : ByteMemory :=
  if instruction = entryStoreImage then executeEntryStore memory processStateBase value else memory

theorem entry_store_writes_value (memory : ByteMemory)
    (processStateBase value i : Nat) (inside : i < 8) :
    executeEntryStore memory processStateBase value (processStateBase + 24 + i) =
      digit value i := by
  unfold executeEntryStore
  have lo : processStateBase + 24 ≤ processStateBase + 24 + i := by omega
  have hi : processStateBase + 24 + i < processStateBase + 24 + 8 := by omega
  rw [writeLE_inside memory (processStateBase + 24) 8 value
    (processStateBase + 24 + i) lo hi]
  simp

theorem linked_instruction_matches {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) :
    (kernel.drop storeOffset).take 7 = entryStoreImage :=
  linked.storeBytes

theorem linked_entry_store_writes_value {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) (memory : ByteMemory)
    (processStateBase value i : Nat) (inside : i < 8) :
    executeCertifiedInstruction ((kernel.drop storeOffset).take 7) memory processStateBase value
      (processStateBase + 24 + i) = digit value i := by
  rw [linked.storeBytes]
  simpa [executeCertifiedInstruction, entryStoreImage] using
    entry_store_writes_value memory processStateBase value i inside

end ProjectAssembly.ElfInterpreterEntryStore
