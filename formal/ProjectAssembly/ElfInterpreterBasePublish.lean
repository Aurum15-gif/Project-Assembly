import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfInterpreterBasePublish

open ProjectAssembly.BootRangeBytes

/-- NASM encoding of MOV [R13+64],RAX, publishing the validated
ELF64_LOAD_PLAN.load_bias into ELF64_EXEC_ARGS.interp_base. -/
def baseStoreListing : List (List Nat) :=
  [[0x49, 0x89, 0x45, 0x40]]

def baseStoreImage : List Nat := baseStoreListing.flatten

theorem certificate_matches :
    String.ofList (baseStoreListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfInterpreterBasePublish.hex") := by
  decide +kernel

theorem window_length : baseStoreImage.length = 4 := by
  decide +kernel

structure Linked (kernel : List Nat) (storeOffset : Nat) : Prop where
  storeBytes : (kernel.drop storeOffset).take 4 = baseStoreImage

/-- Abstract effect of MOV [R13+64],RAX. The caller supplies the validated
interpreter load bias in RAX and R13 points to the kernel-owned exec args. -/
def executeBaseStore (memory : ByteMemory) (argsBase value : Nat) : ByteMemory :=
  writeLE memory (argsBase + 64) 8 value

def executeCertifiedInstruction (instruction : List Nat)
    (memory : ByteMemory) (argsBase value : Nat) : ByteMemory :=
  if instruction = baseStoreImage then executeBaseStore memory argsBase value else memory

theorem base_store_writes_value (memory : ByteMemory)
    (argsBase value i : Nat) (inside : i < 8) :
    executeBaseStore memory argsBase value (argsBase + 64 + i) = digit value i := by
  unfold executeBaseStore
  have lo : argsBase + 64 ≤ argsBase + 64 + i := by omega
  have hi : argsBase + 64 + i < argsBase + 64 + 8 := by omega
  rw [writeLE_inside memory (argsBase + 64) 8 value
    (argsBase + 64 + i) lo hi]
  simp

theorem linked_instruction_matches {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) :
    (kernel.drop storeOffset).take 4 = baseStoreImage :=
  linked.storeBytes

theorem linked_base_store_writes_value {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) (memory : ByteMemory)
    (argsBase value i : Nat) (inside : i < 8) :
    executeCertifiedInstruction ((kernel.drop storeOffset).take 4) memory argsBase value
      (argsBase + 64 + i) = digit value i := by
  rw [linked.storeBytes]
  simpa [executeCertifiedInstruction, baseStoreImage] using
    base_store_writes_value memory argsBase value i inside

end ProjectAssembly.ElfInterpreterBasePublish
