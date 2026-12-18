import ProjectAssembly.BootRangeByteStack

namespace ProjectAssembly.ElfRelativeRelocationStore

open ProjectAssembly.BootRangeBytes

/-- NASM encoding of MOV qword [RDI],RAX, the final write to an
allocator-owned, verified page-access alias. -/
def storeListing : List (List Nat) :=
  [[0x48, 0x89, 0x07]]

def storeImage : List Nat := storeListing.flatten

theorem certificate_matches :
    String.ofList (storeListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfRelativeRelocationStore.hex") := by
  decide +kernel

theorem window_length : storeImage.length = 3 := by
  decide +kernel

/-- The artifact verifier binds this exact window to the linked kernel image. -/
structure Linked (kernel : List Nat) (storeOffset : Nat) : Prop where
  storeBytes : (kernel.drop storeOffset).take 3 = storeImage

/-- Abstract effect of MOV [RDI],RAX. RDI is assumed to be the verified
writable page-access alias and RAX the preflighted rebased relocation value. -/
def executeRelativeStore (memory : ByteMemory) (target value : Nat) : ByteMemory :=
  writeLE memory target 8 value

def executeCertifiedInstruction (instruction : List Nat)
    (memory : ByteMemory) (target value : Nat) : ByteMemory :=
  if instruction = storeImage then executeRelativeStore memory target value else memory

theorem relative_store_writes_value (memory : ByteMemory)
    (target value i : Nat) (inside : i < 8) :
    executeRelativeStore memory target value (target + i) = digit value i := by
  unfold executeRelativeStore
  have lo : target ≤ target + i := by omega
  have hi : target + i < target + 8 := by omega
  rw [writeLE_inside memory target 8 value (target + i) lo hi]
  simp

theorem linked_instruction_matches {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) :
    (kernel.drop storeOffset).take 3 = storeImage :=
  linked.storeBytes

theorem linked_relative_store_writes_value {kernel : List Nat}
    {storeOffset : Nat} (linked : Linked kernel storeOffset)
    (memory : ByteMemory) (target value i : Nat) (inside : i < 8) :
    executeCertifiedInstruction ((kernel.drop storeOffset).take 3) memory target value
      (target + i) = digit value i := by
  rw [linked.storeBytes]
  simpa [executeCertifiedInstruction, storeImage] using
    relative_store_writes_value memory target value i inside

/-- A user mapping that preserves the eight stored bytes exposes the entire
rebased word. The alias correspondence itself remains a paging premise. -/
theorem linked_relative_store_user_read {kernel : List Nat}
    {storeOffset : Nat} (linked : Linked kernel storeOffset)
    (memory user : ByteMemory) (target address value : Nat)
    (fits : value < 256 ^ 8)
    (mapped : ∀ i, i < 8 → user (address + i) =
      executeCertifiedInstruction ((kernel.drop storeOffset).take 3)
        memory target value (target + i)) :
    readLE user address 8 = value := by
  apply ProjectAssembly.BootRangeByteStack.readLE_of_digits user address 8 value fits
  intro i inside
  exact (mapped i inside).trans
    (linked_relative_store_writes_value linked memory target value i inside)

end ProjectAssembly.ElfRelativeRelocationStore
